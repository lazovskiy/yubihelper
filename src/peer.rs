//! Who is on the other end of an agent connection.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::upstream::FORMER_SOCKET_VARIABLE;

/// How many ancestors of the client are reported.
const MAX_DEPTH: usize = 3;

/// How far up from the client its agent is looked for.
const MAX_ANCESTORS: usize = 16;

/// The variables that name an agent, in the order they are trusted for
/// one process: the agent it uses, then the one its shell used before the
/// start commands of this agent.
const AGENT_SOCKET_VARIABLES: [&str; 2] = ["SSH_AUTH_SOCK", FORMER_SOCKET_VARIABLE];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    pub cmdline: Vec<String>,
}

impl Process {
    /// Command line, or the process name when the command line is not readable.
    pub fn display(&self) -> String {
        if self.cmdline.is_empty() {
            self.name.clone()
        } else {
            self.cmdline.join(" ")
        }
    }
}

/// A process as it stays the same over time: the pid alone gets reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessId {
    pub pid: u32,
    /// Start time in seconds since the epoch.
    pub started: u64,
}

struct Seen {
    id: ProcessId,
    cmdline: Vec<String>,
    parent: Option<u32>,
}

fn look_up(pid: u32) -> Option<Seen> {
    let mut system = System::new().ok()?;
    let pid = Pid::from_u32(pid);
    let kind = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, kind);
    let process = system.process(pid)?;
    Some(Seen {
        id: ProcessId {
            pid: pid.as_u32(),
            started: process.start_time(),
        },
        cmdline: process
            .cmd()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect(),
        parent: process.parent().map(Pid::as_u32),
    })
}

/// Identifies a running process.
pub fn identify(pid: u32) -> Option<ProcessId> {
    look_up(pid).map(|seen| seen.id)
}

/// The program that ran the helper `pid`.
///
/// `ssh` runs the commands of its configuration as `$SHELL -c <command>`.
/// The shell may replace itself with the command or stay as its parent; in
/// the second case the program asked about is one step further up.
pub fn invoker(pid: u32) -> Option<ProcessId> {
    let parent = look_up(look_up(pid)?.parent?)?;
    let is_wrapper = matches!(parent.cmdline.as_slice(), [_, flag, _] if flag == "-c");
    match (is_wrapper, parent.parent) {
        (true, Some(above)) => identify(above),
        _ => Some(parent.id),
    }
}

/// Whether the process `pid` runs the program this process runs: the same
/// file, under whatever name it was started.
pub fn runs_this_program(pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;

    let file = |path: &Path| {
        let found = std::fs::metadata(path).ok()?;
        Some((found.dev(), found.ino()))
    };
    // On Linux the kernel names the file itself, also one that has been
    // replaced on disk since; elsewhere it is found by its path.
    #[cfg(target_os = "linux")]
    let (theirs, ours) = (
        file(&PathBuf::from(format!("/proc/{pid}/exe"))),
        file(Path::new("/proc/self/exe")),
    );
    #[cfg(not(target_os = "linux"))]
    let (theirs, ours) = {
        let theirs = System::new().ok().and_then(|mut system| {
            let pid = Pid::from_u32(pid);
            let kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always);
            system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, kind);
            file(system.process(pid)?.exe()?)
        });
        let ours = std::env::current_exe().ok().and_then(|path| file(&path));
        (theirs, ours)
    };
    theirs.is_some() && theirs == ours
}

/// The client process followed by its ancestors, nearest first.
///
/// The session manager and init are left out: they say nothing about who
/// started the request.
pub fn process_chain(pid: u32) -> Vec<Process> {
    let Ok(mut system) = System::new() else {
        return Vec::new();
    };
    let kind = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    let mut chain = Vec::new();
    let mut next = Some(Pid::from_u32(pid));
    while let Some(pid) = next.take() {
        if pid.as_u32() <= 1 || chain.len() > MAX_DEPTH {
            break;
        }
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, kind);
        let Some(process) = system.process(pid) else {
            break;
        };
        let name = process.name().to_string_lossy().into_owned();
        if !chain.is_empty() && name.starts_with("systemd") {
            break;
        }
        chain.push(Process {
            pid: pid.as_u32(),
            name,
            cmdline: process
                .cmd()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
        });
        next = process.parent();
    }
    chain
}

/// The agent sockets the client and its ancestors were started with, the
/// nearest first and each one once.
///
/// What a process was started with stays on record whatever it does to its
/// own variables later. A shell that ran `eval $(yubihelper agent)` was
/// started with the agent of the session; so was an `ssh` that is pointed
/// here by `IdentityAgent`.
///
/// A shell may have changed agents before it took the start commands, as
/// one whose profile starts `ssh-agent` does: that agent is in none of the
/// records, and the start commands keep it in a variable of its own for
/// what the shell starts next.
pub fn agent_sockets(pid: u32) -> Vec<PathBuf> {
    let Ok(mut system) = System::new() else {
        return Vec::new();
    };
    let kind = ProcessRefreshKind::nothing().with_environ(UpdateKind::Always);
    let mut sockets: Vec<PathBuf> = Vec::new();
    let mut next = Some(Pid::from_u32(pid));
    for _ in 0..MAX_ANCESTORS {
        let Some(pid) = next.take().filter(|pid| pid.as_u32() > 1) else {
            break;
        };
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, kind);
        let Some(process) = system.process(pid) else {
            break;
        };
        for name in AGENT_SOCKET_VARIABLES {
            let socket = process
                .environ()
                .iter()
                .find_map(|variable| {
                    variable
                        .as_bytes()
                        .strip_prefix(name.as_bytes())?
                        .strip_prefix(b"=")
                })
                .filter(|path| !path.is_empty())
                .map(|path| PathBuf::from(OsStr::from_bytes(path)));
            if let Some(socket) = socket
                && !sockets.contains(&socket)
            {
                sockets.push(socket);
            }
        }
        next = process.parent();
    }
    sockets
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Starts `sh -c <script>` with `SSH_AUTH_SOCK` set to `socket` and
    /// returns it with the pid its script printed.
    fn shell(socket: &str, script: &str) -> (std::process::Child, u32) {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let mut shell = Command::new("sh")
            .args(["-c", script])
            .env("SSH_AUTH_SOCK", socket)
            .env_remove(FORMER_SOCKET_VARIABLE)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(shell.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let pid = line.trim().parse().expect("a pid");
        (shell, pid)
    }

    fn stop(mut shell: std::process::Child, pid: u32) {
        let _ = std::process::Command::new("kill")
            .arg(pid.to_string())
            .status();
        let _ = shell.kill();
        shell.wait().unwrap();
    }

    #[test]
    fn agent_socket_is_the_one_a_process_was_started_with() {
        // The shell changes the variable for itself, as `eval` of the start
        // commands of an agent does, and stays.
        let (shell, pid) = shell(
            "/run/first.sock",
            "SSH_AUTH_SOCK=/run/taken-over.sock; export SSH_AUTH_SOCK; echo $$; sleep 5; :",
        );
        assert_eq!(pid, shell.id());
        let sockets = agent_sockets(pid);
        assert_eq!(
            sockets.first(),
            Some(&PathBuf::from("/run/first.sock")),
            "{sockets:?}"
        );
        stop(shell, pid);
    }

    #[test]
    fn agent_sockets_are_listed_from_the_client_up() {
        // The child is started with what the shell has changed the variable
        // to; the shell itself was started with the first value.
        let (shell, child) = shell(
            "/run/of-the-session.sock",
            "SSH_AUTH_SOCK=/run/of-the-shell.sock sleep 5 & echo $!; wait",
        );
        // The pid is printed when the shell has forked; what the child was
        // started with is there once it has become `sleep`.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while process_chain(child)
            .first()
            .is_none_or(|process| process.name != "sleep")
        {
            assert!(std::time::Instant::now() < deadline, "sleep did not start");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let sockets = agent_sockets(child);
        assert_eq!(
            sockets.get(..2),
            Some(
                &[
                    PathBuf::from("/run/of-the-shell.sock"),
                    PathBuf::from("/run/of-the-session.sock")
                ][..]
            ),
            "{sockets:?}"
        );
        stop(shell, child);
    }

    #[test]
    fn agent_kept_by_the_shell_comes_after_the_one_a_process_uses() {
        // What a shell that changed agents twice starts: the last agent in
        // `SSH_AUTH_SOCK`, the one before it in the variable of its own.
        let (shell, child) = shell(
            "/run/of-the-session.sock",
            "SSH_AUTH_SOCK=/run/of-the-shell.sock FORMER_SSH_AUTH_SOCK=/run/kept.sock sleep 5 & \
             echo $!; wait",
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while process_chain(child)
            .first()
            .is_none_or(|process| process.name != "sleep")
        {
            assert!(std::time::Instant::now() < deadline, "sleep did not start");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let sockets = agent_sockets(child);
        assert_eq!(
            sockets.get(..3),
            Some(
                &[
                    PathBuf::from("/run/of-the-shell.sock"),
                    PathBuf::from("/run/kept.sock"),
                    PathBuf::from("/run/of-the-session.sock")
                ][..]
            ),
            "{sockets:?}"
        );
        stop(shell, child);
    }

    #[test]
    fn same_agent_socket_is_listed_once() {
        let (shell, child) = shell("/run/same.sock", "sleep 5 & echo $!; wait");
        let sockets = agent_sockets(child);
        let same = PathBuf::from("/run/same.sock");
        assert_eq!(sockets.iter().filter(|socket| **socket == same).count(), 1);
        assert_eq!(sockets.first(), Some(&same));
        stop(shell, child);
    }

    #[test]
    fn program_of_a_process_is_told_from_this_one() {
        assert!(runs_this_program(std::process::id()));

        let mut other = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        assert!(!runs_this_program(other.id()));
        other.kill().unwrap();
        other.wait().unwrap();

        assert!(!runs_this_program(u32::MAX - 1));
    }

    #[test]
    fn process_that_is_gone_has_no_agent_sockets() {
        assert!(agent_sockets(u32::MAX - 1).is_empty());
    }

    #[test]
    fn own_process_is_found() {
        let chain = process_chain(std::process::id());
        let me = chain.first().expect("own process is visible");
        assert_eq!(me.pid, std::process::id());
        assert!(!me.cmdline.is_empty());
        assert!(chain.len() <= MAX_DEPTH + 1);
    }

    #[test]
    fn helper_run_directly_or_through_a_shell_has_the_same_invoker() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let me = identify(std::process::id()).expect("own process is visible");

        let mut direct = Command::new("sleep").arg("5").spawn().unwrap();
        assert_eq!(invoker(direct.id()), Some(me));
        direct.kill().unwrap();
        direct.wait().unwrap();

        // The shell stays as the parent of `sleep` and reports its pid.
        let mut shell = Command::new("sh")
            .args(["-c", "sleep 5 & echo $!; wait"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(shell.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let helper: u32 = line.trim().parse().expect("the pid of sleep");
        assert_eq!(invoker(helper), Some(me));
        let _ = Command::new("kill").arg(helper.to_string()).status();
        shell.wait().unwrap();
    }

    #[test]
    fn missing_process_has_no_identity() {
        assert_eq!(identify(u32::MAX - 1), None);
        assert_eq!(invoker(u32::MAX - 1), None);
    }

    #[test]
    fn missing_process_gives_an_empty_chain() {
        assert!(process_chain(u32::MAX - 1).is_empty());
    }
}
