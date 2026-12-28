//! Starting the agent the way `ssh-agent` is started: in the background,
//! with shell commands on the standard output that tell where it is.

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::time::Duration;

use crate::upstream::FORMER_SOCKET_VARIABLE;

/// The shell the printed commands are for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Sh,
    Csh,
}

impl Shell {
    /// As `ssh-agent` chooses: csh syntax when `$SHELL` looks like a csh.
    pub fn detect(shell: Option<&OsStr>) -> Self {
        match shell.and_then(OsStr::to_str) {
            Some(shell) if shell.ends_with("csh") => Self::Csh,
            _ => Self::Sh,
        }
    }

    /// Commands that make a shell use the agent.
    pub fn start_commands(self, socket: &Path, pid: u32) -> String {
        let socket = quote(&socket.to_string_lossy());
        match self {
            Self::Sh => format!(
                "SSH_AUTH_SOCK={socket}; export SSH_AUTH_SOCK;\n\
                 SSH_AGENT_PID={pid}; export SSH_AGENT_PID;\n\
                 echo Agent pid {pid};\n"
            ),
            Self::Csh => format!(
                "setenv SSH_AUTH_SOCK {socket};\n\
                 setenv SSH_AGENT_PID {pid};\n\
                 echo Agent pid {pid};\n"
            ),
        }
    }

    /// Commands that make a shell remember the agent this one takes the
    /// place of. After the start commands its `SSH_AUTH_SOCK` names this
    /// agent, and the programs it starts would not know of the other one.
    pub fn former_socket_commands(self, other: &Path) -> String {
        let (name, other) = (FORMER_SOCKET_VARIABLE, quote(&other.to_string_lossy()));
        match self {
            Self::Sh => format!("{name}={other}; export {name};\n"),
            Self::Csh => format!("setenv {name} {other};\n"),
        }
    }

    /// Commands that make a shell forget the agent.
    pub fn kill_commands(self, pid: u32) -> String {
        match self {
            Self::Sh => format!(
                "unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid {pid} killed;\n"
            ),
            Self::Csh => format!(
                "unsetenv SSH_AUTH_SOCK;\nunsetenv SSH_AGENT_PID;\necho Agent pid {pid} killed;\n"
            ),
        }
    }
}

/// A word both sh and csh read as the text itself.
pub(crate) fn quote(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+:@%,".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        return text.to_owned();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// A time span as `ssh-agent -t` takes it: seconds, or numbers with the
/// units `s`, `m`, `h`, `d`, `w`, as in `1h30m`.
pub fn parse_life(text: &str) -> Result<Duration, String> {
    let mut total: u64 = 0;
    let mut digits = String::new();
    let add = |total: u64, digits: &str, unit: u64| {
        digits
            .parse::<u64>()
            .ok()
            .and_then(|number| number.checked_mul(unit))
            .and_then(|seconds| total.checked_add(seconds))
            .ok_or_else(|| format!("not a time span: {text}"))
    };
    for c in text.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604_800,
            _ => return Err(format!("not a time span: {text}")),
        };
        total = add(total, &digits, unit)?;
        digits.clear();
    }
    if !digits.is_empty() {
        total = add(total, &digits, 1)?;
    } else if text.is_empty() {
        return Err("an empty time span".to_owned());
    }
    Ok(Duration::from_secs(total))
}

/// Which side of a fork this is.
pub enum Fork {
    Parent { child: u32 },
    Child,
}

/// Splits the process in two. Only for a process with a single thread.
pub fn fork() -> io::Result<Fork> {
    // SAFETY: the caller has not started any threads, so the child is a
    // complete copy of the process.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Fork::Child),
        child => Ok(Fork::Parent {
            child: child as u32,
        }),
    }
}

/// Leaves the terminal and the session of whoever started the process, and
/// lets go of its standard streams: a shell reading the output of the start
/// command must not wait for the agent to exit.
pub fn detach() -> io::Result<()> {
    // SAFETY: plain system calls on descriptors this process owns.
    unsafe {
        if libc::setsid() == -1 {
            return Err(io::Error::last_os_error());
        }
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null == -1 {
            return Err(io::Error::last_os_error());
        }
        for fd in 0..=2 {
            if libc::dup2(null, fd) == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        if null > 2 {
            libc::close(null);
        }
    }
    std::env::set_current_dir("/")
}

/// Asks the process to stop.
pub fn terminate(pid: u32) -> io::Result<()> {
    let pid = libc::pid_t::try_from(pid)
        .ok()
        .filter(|&pid| pid > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a process id"))?;
    // SAFETY: sends a signal, nothing else.
    match unsafe { libc::kill(pid, libc::SIGTERM) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The process that started this one, while it is alive.
pub fn parent() -> u32 {
    std::os::unix::process::parent_id()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_commands_are_those_of_ssh_agent() {
        let socket = Path::new("/run/user/1000/yubihelper/agent.sock");
        assert_eq!(
            Shell::Sh.start_commands(socket, 4242),
            "SSH_AUTH_SOCK=/run/user/1000/yubihelper/agent.sock; export SSH_AUTH_SOCK;\n\
             SSH_AGENT_PID=4242; export SSH_AGENT_PID;\n\
             echo Agent pid 4242;\n"
        );
        assert_eq!(
            Shell::Csh.start_commands(socket, 4242),
            "setenv SSH_AUTH_SOCK /run/user/1000/yubihelper/agent.sock;\n\
             setenv SSH_AGENT_PID 4242;\n\
             echo Agent pid 4242;\n"
        );
    }

    #[test]
    fn kill_commands_are_those_of_ssh_agent() {
        assert_eq!(
            Shell::Sh.kill_commands(7),
            "unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid 7 killed;\n"
        );
        assert_eq!(
            Shell::Csh.kill_commands(7),
            "unsetenv SSH_AUTH_SOCK;\nunsetenv SSH_AGENT_PID;\necho Agent pid 7 killed;\n"
        );
    }

    #[test]
    fn other_agent_is_remembered_in_a_variable_of_its_own() {
        let other = Path::new("/tmp/ssh-XXXXuWt5Qm/agent.4242");
        assert_eq!(
            Shell::Sh.former_socket_commands(other),
            "FORMER_SSH_AUTH_SOCK=/tmp/ssh-XXXXuWt5Qm/agent.4242; export FORMER_SSH_AUTH_SOCK;\n"
        );
        assert_eq!(
            Shell::Csh.former_socket_commands(other),
            "setenv FORMER_SSH_AUTH_SOCK /tmp/ssh-XXXXuWt5Qm/agent.4242;\n"
        );
    }

    #[test]
    fn other_agent_path_with_a_space_or_a_quote_stays_one_word() {
        let other = Path::new("/home/a b/it's.sock");
        assert_eq!(
            Shell::Sh.former_socket_commands(other),
            "FORMER_SSH_AUTH_SOCK='/home/a b/it'\\''s.sock'; export FORMER_SSH_AUTH_SOCK;\n"
        );
        assert_eq!(
            Shell::Csh.former_socket_commands(other),
            "setenv FORMER_SSH_AUTH_SOCK '/home/a b/it'\\''s.sock';\n"
        );
    }

    #[test]
    fn socket_path_with_a_space_or_a_quote_stays_one_word() {
        let commands = Shell::Sh.start_commands(Path::new("/home/a b/it's.sock"), 1);
        assert!(
            commands.starts_with("SSH_AUTH_SOCK='/home/a b/it'\\''s.sock'; export"),
            "{commands}"
        );
    }

    #[test]
    fn shell_syntax_follows_the_login_shell() {
        assert_eq!(Shell::detect(Some(OsStr::new("/bin/tcsh"))), Shell::Csh);
        assert_eq!(Shell::detect(Some(OsStr::new("/bin/csh"))), Shell::Csh);
        assert_eq!(Shell::detect(Some(OsStr::new("/bin/bash"))), Shell::Sh);
        assert_eq!(Shell::detect(None), Shell::Sh);
    }

    #[test]
    fn life_is_seconds_or_numbers_with_units() {
        assert_eq!(parse_life("600"), Ok(Duration::from_secs(600)));
        assert_eq!(parse_life("10m"), Ok(Duration::from_secs(600)));
        assert_eq!(parse_life("1h30m"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse_life("1d"), Ok(Duration::from_secs(86400)));
        assert_eq!(parse_life("1w"), Ok(Duration::from_secs(604_800)));
        assert_eq!(parse_life("1H"), Ok(Duration::from_secs(3600)));
        assert_eq!(parse_life("0"), Ok(Duration::ZERO));
        for wrong in ["", "h", "10x", "1.5h", "-5", "99999999999999999999"] {
            assert!(parse_life(wrong).is_err(), "{wrong:?}");
        }
    }
}
