//! The agent started the way `ssh-agent` is started.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_yubihelper");

/// A place for one agent, which is stopped however the test ends.
struct Place {
    dir: tempfile::TempDir,
    agents: Vec<u32>,
}

impl Place {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "").unwrap();
        Self {
            dir,
            agents: Vec::new(),
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("agent.sock")
    }

    /// `yubihelper --config <empty> agent -a <socket> <args>`.
    fn agent(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command
            .arg("--config")
            .arg(self.dir.path().join("config.toml"))
            .args(["agent", "-a"])
            .arg(self.socket())
            .args(args)
            .env("SHELL", "/bin/sh")
            .env_remove("SSH_AGENT_PID")
            .env_remove("SSH_AUTH_SOCK");
        command
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        for pid in &self.agents {
            let _ = Command::new("kill").arg(pid.to_string()).output();
        }
    }
}

fn alive(pid: u32) -> bool {
    // A process that has exited but was not collected yet is not alive.
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        !stat
            .rsplit(')')
            .next()
            .unwrap()
            .trim_start()
            .starts_with('Z')
    })
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

/// The pid in `SSH_AGENT_PID=<pid>; export SSH_AGENT_PID;`.
fn announced_pid(stdout: &str) -> u32 {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("SSH_AGENT_PID="))
        .and_then(|rest| rest.split(';').next())
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("no agent pid in {stdout:?}"))
}

/// Asks whoever listens on the socket for its keys and returns the type of
/// the answer: an agent answers with the list (12) or with a failure (5).
fn answer_to_request_identities(socket: &Path) -> u8 {
    let mut stream = UnixStream::connect(socket).expect("connecting to the agent");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(&[0, 0, 0, 1, 11]).unwrap();
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).expect("an answer");
    reply[4]
}

fn started(place: &mut Place, args: &[&str]) -> (Output, u32) {
    let output = place.agent(args).output().unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    let pid = announced_pid(text(&output.stdout));
    place.agents.push(pid);
    (output, pid)
}

#[test]
fn agent_goes_to_the_background_and_prints_sh_commands() {
    let mut place = Place::new();
    let (output, pid) = started(&mut place, &[]);
    let socket = place.socket();
    assert_eq!(
        text(&output.stdout),
        format!(
            "SSH_AUTH_SOCK={0}; export SSH_AUTH_SOCK;\n\
             SSH_AGENT_PID={pid}; export SSH_AGENT_PID;\n\
             echo Agent pid {pid};\n",
            socket.display()
        )
    );
    // The command has returned, the agent has not.
    assert!(alive(pid));
    // The socket is ready by the time the command returns.
    assert!(matches!(answer_to_request_identities(&socket), 5 | 12));

    let killed = place
        .agent(&["-k"])
        .env("SSH_AGENT_PID", pid.to_string())
        .output()
        .unwrap();
    assert!(killed.status.success(), "{}", text(&killed.stderr));
    assert_eq!(
        text(&killed.stdout),
        format!("unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid {pid} killed;\n")
    );
    wait_until("the agent did not stop", || !alive(pid));
    wait_until("the socket was left behind", || !socket.exists());
}

#[test]
fn shell_can_eval_the_start_and_the_kill() {
    let place = Place::new();
    let script = r#"
        eval $("$BIN" --config "$CONFIG" agent -a "$SOCK") || exit 1
        echo "sock=$SSH_AUTH_SOCK"
        kill -0 "$SSH_AGENT_PID" && echo running
        pid=$SSH_AGENT_PID
        eval $("$BIN" agent -k) || exit 1
        echo "after=[$SSH_AUTH_SOCK][$SSH_AGENT_PID]"
        i=0
        while kill -0 "$pid" 2>/dev/null && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
        kill -0 "$pid" 2>/dev/null && { kill "$pid"; echo "still running"; }
        true
    "#;
    let output = Command::new("sh")
        .args(["-c", script])
        .env("BIN", BIN)
        .env("CONFIG", place.dir.path().join("config.toml"))
        .env("SOCK", place.socket())
        .env("SHELL", "/bin/sh")
        .env_remove("SSH_AGENT_PID")
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap();
    let lines: Vec<&str> = text(&output.stdout).lines().collect();
    assert_eq!(lines.len(), 5, "{lines:?} {}", text(&output.stderr));
    let pid = lines[0].strip_prefix("Agent pid ").expect("the pid line");
    assert_eq!(
        lines[1..],
        [
            &format!("sock={}", place.socket().display()),
            "running",
            &format!("Agent pid {pid} killed"),
            "after=[][]",
        ]
    );
}

#[test]
fn csh_commands_are_printed_on_request_and_for_a_csh_user() {
    for (args, shell) in [(&["-c"][..], "/bin/sh"), (&[][..], "/usr/bin/tcsh")] {
        let mut place = Place::new();
        let output = place.agent(args).env("SHELL", shell).output().unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
        let stdout = text(&output.stdout);
        let pid: u32 = stdout
            .lines()
            .find_map(|line| line.strip_prefix("setenv SSH_AGENT_PID "))
            .and_then(|rest| rest.trim_end_matches(';').parse().ok())
            .unwrap_or_else(|| panic!("no agent pid in {stdout:?}"));
        place.agents.push(pid);
        assert_eq!(
            stdout,
            format!(
                "setenv SSH_AUTH_SOCK {};\nsetenv SSH_AGENT_PID {pid};\necho Agent pid {pid};\n",
                place.socket().display()
            )
        );
        let killed = place
            .agent(args)
            .arg("-k")
            .env("SHELL", shell)
            .env("SSH_AGENT_PID", pid.to_string())
            .output()
            .unwrap();
        assert_eq!(
            text(&killed.stdout),
            format!(
                "unsetenv SSH_AUTH_SOCK;\nunsetenv SSH_AGENT_PID;\necho Agent pid {pid} killed;\n"
            )
        );
    }
}

/// `-s` wins over what `$SHELL` suggests.
#[test]
fn sh_commands_can_be_asked_for_by_a_csh_user() {
    let mut place = Place::new();
    let output = place
        .agent(&["-s"])
        .env("SHELL", "/bin/csh")
        .output()
        .unwrap();
    let stdout = text(&output.stdout);
    place.agents.push(announced_pid(stdout));
    assert!(stdout.starts_with("SSH_AUTH_SOCK="), "{stdout:?}");
}

#[test]
fn foreground_agent_stays_and_names_itself() {
    for flag in ["-D", "-d"] {
        let mut place = Place::new();
        let mut child = place
            .agent(&[flag])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        place.agents.push(child.id());
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let first = lines.next().unwrap().unwrap();
        let second = lines.next().unwrap().unwrap();
        assert_eq!(
            first,
            format!(
                "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;",
                place.socket().display()
            )
        );
        assert_eq!(
            second,
            format!("SSH_AGENT_PID={}; export SSH_AGENT_PID;", child.id()),
            "{flag}"
        );
        assert!(matches!(
            answer_to_request_identities(&place.socket()),
            5 | 12
        ));
        assert_eq!(
            child.try_wait().unwrap(),
            None,
            "{flag}: the agent has exited"
        );
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

#[test]
fn command_runs_with_the_agent_and_the_agent_ends_with_it() {
    let place = Place::new();
    let output = place
        .agent(&[
            "sh",
            "-c",
            r#"echo "$SSH_AUTH_SOCK"; echo "$SSH_AGENT_PID"; kill -0 "$SSH_AGENT_PID" && echo running; exit 7"#,
        ])
        .output()
        .unwrap();
    // The command takes the place of the program: its status is the status.
    assert_eq!(output.status.code(), Some(7), "{}", text(&output.stderr));
    let lines: Vec<&str> = text(&output.stdout).lines().collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0], place.socket().to_str().unwrap());
    assert_eq!(lines[2], "running");
    let pid: u32 = lines[1].parse().expect("the agent pid");
    wait_until("the agent outlived its command", || !alive(pid));
    wait_until("the socket was left behind", || !place.socket().exists());
}

/// Options of the command are the command's, not the agent's.
#[test]
fn command_keeps_its_own_options() {
    let place = Place::new();
    let output = place.agent(&["echo", "-k", "-D"]).output().unwrap();
    assert_eq!(text(&output.stdout), "-k -D\n", "{}", text(&output.stderr));
}

#[test]
fn command_is_not_restricted_by_the_protection_of_the_agent() {
    let limit = |command: &mut Command| {
        let output = command.output().unwrap();
        text(&output.stdout).trim().to_owned()
    };
    let place = Place::new();
    let own = limit(Command::new("sh").args(["-c", "ulimit -c; ulimit -Hc"]));
    let under_agent = limit(&mut place.agent(&["sh", "-c", "ulimit -c; ulimit -Hc"]));
    assert_eq!(under_agent, own);
}

#[test]
fn background_agent_and_agent_of_a_command_keep_their_memory_closed() {
    let check = |pid: u32| {
        // The files of a process that is not dumpable belong to root.
        assert_eq!(
            std::fs::metadata(format!("/proc/{pid}/mem")).unwrap().uid(),
            0
        );
        let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
        let core: Vec<&str> = limits
            .lines()
            .find_map(|line| line.strip_prefix("Max core file size"))
            .expect("the core file limit is listed")
            .split_whitespace()
            .collect();
        assert_eq!(core[..2], ["0", "0"], "soft and hard core file limits");
    };
    let mut place = Place::new();
    let (_, pid) = started(&mut place, &[]);
    check(pid);

    let place = Place::new();
    let mut child = place
        .agent(&["sh", "-c", "echo $SSH_AGENT_PID; read wait"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let pid: u32 = line.trim().parse().expect("the agent pid");
    wait_until("the agent did not start listening", || {
        UnixStream::connect(place.socket()).is_ok()
    });
    // The socket is bound before the agent is split off from the command,
    // so it answers a moment before the agent has closed its memory.
    wait_until("the agent did not close its memory", || {
        std::fs::metadata(format!("/proc/{pid}/mem")).is_ok_and(|mem| mem.uid() == 0)
    });
    check(pid);
    drop(child.stdin.take());
    child.wait().unwrap();
}

#[test]
fn second_start_reports_the_agent_that_is_already_running() {
    let mut place = Place::new();
    let (first, pid) = started(&mut place, &[]);
    for _ in 0..2 {
        let again = place.agent(&[]).output().unwrap();
        assert!(again.status.success(), "{}", text(&again.stderr));
        assert_eq!(text(&again.stdout), text(&first.stdout));
    }
    assert!(alive(pid));
    assert!(matches!(
        answer_to_request_identities(&place.socket()),
        5 | 12
    ));
    // In the syntax asked for this time.
    let csh = place.agent(&["-c"]).output().unwrap();
    assert_eq!(
        text(&csh.stdout),
        format!(
            "setenv SSH_AUTH_SOCK {};\nsetenv SSH_AGENT_PID {pid};\necho Agent pid {pid};\n",
            place.socket().display()
        )
    );

    // There is one agent: stopping it leaves nobody on the socket.
    let killed = place
        .agent(&["-k"])
        .env("SSH_AGENT_PID", pid.to_string())
        .output()
        .unwrap();
    assert!(killed.status.success());
    wait_until("the agent did not stop", || !alive(pid));
    wait_until("something still listens", || {
        UnixStream::connect(place.socket()).is_err()
    });
}

#[test]
fn command_uses_the_agent_that_is_already_running_and_leaves_it() {
    let mut place = Place::new();
    let (_, pid) = started(&mut place, &[]);
    let output = place
        .agent(&["sh", "-c", r#"echo "$SSH_AUTH_SOCK $SSH_AGENT_PID""#])
        .output()
        .unwrap();
    assert_eq!(
        text(&output.stdout),
        format!("{} {pid}\n", place.socket().display()),
        "{}",
        text(&output.stderr)
    );
    // Long enough for an agent that watches its command to notice the end.
    std::thread::sleep(Duration::from_secs(2));
    assert!(alive(pid));
    assert!(matches!(
        answer_to_request_identities(&place.socket()),
        5 | 12
    ));
}

/// A foreground agent is the one its supervisor watches: it must not pass
/// for running when it is another process that serves the socket.
#[test]
fn second_foreground_agent_refuses_and_prints_no_commands() {
    let mut place = Place::new();
    let (_, pid) = started(&mut place, &[]);
    for flag in ["-D", "-d"] {
        let second = place.agent(&[flag]).output().unwrap();
        assert!(!second.status.success(), "{flag}");
        assert_eq!(text(&second.stdout), "", "{flag}");
        assert!(
            text(&second.stderr).contains(&format!("another agent, pid {pid}, is listening")),
            "{}",
            text(&second.stderr)
        );
    }
    assert!(alive(pid));
}

/// Some other agent on the socket is not ours to report or to replace.
#[test]
fn socket_of_another_program_is_refused_and_left_alone() {
    let place = Place::new();
    let listener = std::os::unix::net::UnixListener::bind(place.socket()).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0u8; 64];
            // An agent that does not know the question: SSH_AGENT_FAILURE.
            if stream.read(&mut request).is_ok_and(|n| n > 0) {
                let _ = stream.write_all(&[0, 0, 0, 1, 5]);
            }
        }
    });
    for args in [&[][..], &["-D"][..], &["true"][..]] {
        let output = place.agent(args).output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert_eq!(text(&output.stdout), "", "{args:?}");
        assert!(
            text(&output.stderr).contains("another agent is listening"),
            "{}",
            text(&output.stderr)
        );
    }
    assert!(UnixStream::connect(place.socket()).is_ok());
}

#[test]
fn kill_without_an_agent_in_the_environment_fails_and_prints_no_commands() {
    let place = Place::new();
    for pid in [None, Some("abc"), Some("0"), Some("1")] {
        let mut command = place.agent(&["-k"]);
        if let Some(pid) = pid {
            command.env("SSH_AGENT_PID", pid);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success(), "{pid:?}");
        assert_eq!(text(&output.stdout), "", "{pid:?}");
    }
}

#[test]
fn life_of_the_pin_is_taken_in_the_forms_of_ssh_agent() {
    for (life, accepted) in [
        ("3600", true),
        ("8h", true),
        ("1h30m", true),
        ("soon", false),
    ] {
        let place = Place::new();
        let output = place.agent(&["-t", life, "true"]).output().unwrap();
        assert_eq!(output.status.success(), accepted, "{life}");
    }
}

#[test]
fn relative_socket_path_is_announced_and_removed_as_the_full_one() {
    let mut place = Place::new();
    // What the agent finds as its current directory has no links in it.
    let dir = std::fs::canonicalize(place.dir.path()).unwrap();
    let socket = dir.join("agent.sock");
    let output = Command::new(BIN)
        .arg("--config")
        .arg(dir.join("config.toml"))
        .args(["agent", "-a", "agent.sock"])
        .current_dir(&dir)
        .env("SHELL", "/bin/sh")
        .env_remove("SSH_AGENT_PID")
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    let pid = announced_pid(text(&output.stdout));
    place.agents.push(pid);
    // The background agent has left `dir`: only the full path leads back.
    assert!(
        text(&output.stdout).starts_with(&format!(
            "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\n",
            socket.display()
        )),
        "{}",
        text(&output.stdout)
    );
    assert!(matches!(answer_to_request_identities(&socket), 5 | 12));

    let killed = place
        .agent(&["-k"])
        .env("SSH_AGENT_PID", pid.to_string())
        .output()
        .unwrap();
    assert!(killed.status.success(), "{}", text(&killed.stderr));
    wait_until("the agent removes its socket", || !socket.exists());
}

/// What a command that ends by itself printed. A test fails here, rather
/// than hangs, when an agent that had to refuse to start stays in the
/// foreground.
fn output_of(command: &mut Command) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > Duration::from_secs(10) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the command did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn file_at_the_socket_path_is_refused_and_kept() {
    let mut place = Place::new();
    std::fs::write(place.socket(), "not a socket").unwrap();

    for args in [&["-D"][..], &[][..], &["true"][..]] {
        let output = output_of(&mut place.agent(args));
        // An agent that went to the background all the same ends with the test.
        place.agents.extend(
            text(&output.stdout)
                .lines()
                .find_map(|line| line.strip_prefix("SSH_AGENT_PID=")?.split(';').next())
                .and_then(|pid| pid.parse::<u32>().ok()),
        );
        assert!(!output.status.success(), "{args:?}");
        assert_eq!(text(&output.stdout), "", "{args:?}");
        assert!(
            text(&output.stderr).contains("is not a socket"),
            "{}",
            text(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(place.socket()).unwrap(),
            "not a socket",
            "{args:?}"
        );
    }
}

#[test]
fn pin_can_be_kept_forever_on_request() {
    let place = Place::new();
    let output = place.agent(&["-t", "forever", "true"]).output().unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
}

/// `desktop-entry` gives a desktop what it needs to show the icon of the
/// dialogs: an entry named after their application id that points to the
/// picture, both under the data directory of the user; `--remove` takes
/// them away again.
#[test]
fn desktop_entry_installs_and_removes_the_icon() {
    let data = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(BIN)
            .args(args)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
    };
    let entry = data.path().join("applications/yubihelper.desktop");
    let icon = data
        .path()
        .join("icons/hicolor/scalable/apps/yubihelper.svg");

    run(&["desktop-entry"]);
    let entry_text = std::fs::read_to_string(&entry).unwrap();
    assert!(entry_text.starts_with("[Desktop Entry]\n"), "{entry_text}");
    for line in [
        "Type=Application".to_string(),
        "StartupWMClass=yubihelper".to_string(),
        "NoDisplay=true".to_string(),
        format!("Icon={}", icon.display()),
        format!("Exec=\"{BIN}\" --version"),
    ] {
        assert!(
            entry_text.lines().any(|l| l == line),
            "no «{line}» in\n{entry_text}"
        );
    }
    let picture = std::fs::read_to_string(&icon).unwrap();
    assert!(picture.starts_with("<svg "), "{picture}");

    run(&["desktop-entry", "--remove"]);
    assert!(!entry.exists() && !icon.exists());
    // Nothing to remove is not an error.
    run(&["desktop-entry", "--remove"]);
}

/// The three lines `ssh-agent` prints, for the agent `pid` of `place`.
fn usual_start_commands(place: &Place, pid: u32) -> String {
    format!(
        "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\n\
         SSH_AGENT_PID={pid}; export SSH_AGENT_PID;\n\
         echo Agent pid {pid};\n",
        place.socket().display()
    )
}

/// A shell that used another agent until now is told to keep it in a
/// variable of its own: the one place the programs it starts can learn of
/// an agent the shell itself was not started with.
#[test]
fn start_commands_keep_the_agent_the_shell_used_until_now() {
    let mut place = Place::new();
    let other = "/tmp/ssh-XXXXuWt5Qm/agent.4242";
    let keeping = format!("FORMER_SSH_AUTH_SOCK={other}; export FORMER_SSH_AUTH_SOCK;\n");

    let first = place
        .agent(&[])
        .env("SSH_AUTH_SOCK", other)
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", text(&first.stderr));
    let pid = announced_pid(text(&first.stdout));
    place.agents.push(pid);
    let usual = usual_start_commands(&place, pid);
    assert_eq!(text(&first.stdout), format!("{usual}{keeping}"));

    // The next shell that asks gets the agent that runs and keeps its own.
    let next = place
        .agent(&[])
        .env("SSH_AUTH_SOCK", "/run/user/1000/gcr/ssh")
        .output()
        .unwrap();
    assert_eq!(
        text(&next.stdout),
        format!(
            "{usual}FORMER_SSH_AUTH_SOCK=/run/user/1000/gcr/ssh; export FORMER_SSH_AUTH_SOCK;\n"
        )
    );
    let csh = place
        .agent(&["-c"])
        .env("SSH_AUTH_SOCK", other)
        .output()
        .unwrap();
    assert_eq!(
        text(&csh.stdout),
        format!(
            "setenv SSH_AUTH_SOCK {};\nsetenv SSH_AGENT_PID {pid};\necho Agent pid {pid};\n\
             setenv FORMER_SSH_AUTH_SOCK {other};\n",
            place.socket().display()
        )
    );

    // A shell that already uses this agent has nothing new to keep, and
    // what it has kept before is not touched; neither has a shell whose
    // variable names no place that holds anywhere else.
    for named in [place.socket().to_str().unwrap(), "agent.sock", ""] {
        let again = place
            .agent(&[])
            .env("SSH_AUTH_SOCK", named)
            .env("FORMER_SSH_AUTH_SOCK", other)
            .output()
            .unwrap();
        assert_eq!(text(&again.stdout), usual, "{named:?}");
    }
}

#[test]
fn command_is_told_of_the_agent_it_would_have_used() {
    let mut place = Place::new();
    let other = "/tmp/ssh-XXXXuWt5Qm/agent.4242";
    let script = r#"echo "$FORMER_SSH_AUTH_SOCK""#;
    let told = |place: &Place| {
        let output = place
            .agent(&["sh", "-c", script])
            .env("SSH_AUTH_SOCK", other)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
        text(&output.stdout).to_owned()
    };

    // With an agent of its own, which ends with the command.
    assert_eq!(told(&place), format!("{other}\n"));
    wait_until("the agent outlived its command", || {
        !place.socket().exists()
    });
    // With the agent that is already running.
    started(&mut place, &[]);
    assert_eq!(told(&place), format!("{other}\n"));

    // Started where this agent is the one in use already: what the shell
    // has kept is passed on as it is.
    let output = place
        .agent(&["sh", "-c", script])
        .env("SSH_AUTH_SOCK", place.socket())
        .env("FORMER_SSH_AUTH_SOCK", "/run/kept.sock")
        .output()
        .unwrap();
    assert_eq!(text(&output.stdout), "/run/kept.sock\n");
}

/// An `ssh-agent` with one key in it, stopped when the test is over.
struct SshAgent {
    process: std::process::Child,
    socket: PathBuf,
    /// The public key line of its key.
    key: String,
}

impl SshAgent {
    fn start(dir: &Path, name: &str) -> Self {
        let socket = dir.join(format!("{name}.sock"));
        let process = Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("starting ssh-agent");
        wait_until("ssh-agent does not listen", || socket.exists());
        let key = dir.join(name);
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
            .arg(&key)
            .output()
            .unwrap();
        assert!(made.status.success(), "{}", text(&made.stderr));
        let added = Command::new("ssh-add")
            .arg(&key)
            .env("SSH_AUTH_SOCK", &socket)
            .output()
            .unwrap();
        assert!(added.status.success(), "{}", text(&added.stderr));
        let key = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        Self {
            process,
            socket,
            key: key.trim().to_owned(),
        }
    }
}

impl Drop for SshAgent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// A shell profile that starts an agent of its own and then this one:
///
/// ```sh
/// eval $(keychain --eval -q)
/// eval $(yubihelper agent)
/// ```
///
/// The terminal started the shell with the agent of the desktop. The keys
/// the user has put into the agent of the profile are the ones `ssh` used
/// to get in such a shell, and the ones it gets through this agent.
#[test]
fn keys_of_an_agent_started_from_the_profile_are_offered() {
    let mut place = Place::new();
    let desktop = SshAgent::start(place.dir.path(), "desktop");
    let profile = SshAgent::start(place.dir.path(), "profile");
    let script = r#"
        SSH_AUTH_SOCK="$PROFILE"; export SSH_AUTH_SOCK
        eval $("$BIN" --config "$CONFIG" agent -a "$SOCK") > /dev/null || exit 1
        echo "pid=$SSH_AGENT_PID"
        echo "sock=$SSH_AUTH_SOCK"
        echo "kept=$FORMER_SSH_AUTH_SOCK"
        ssh-add -L
        true
    "#;
    let output = Command::new("sh")
        .args(["-c", script])
        .env("BIN", BIN)
        .env("CONFIG", place.dir.path().join("config.toml"))
        .env("SOCK", place.socket())
        .env("PROFILE", &profile.socket)
        .env("SHELL", "/bin/sh")
        .env("SSH_AUTH_SOCK", &desktop.socket)
        // No agent of a real desktop is to be found, or woken up.
        .env("XDG_RUNTIME_DIR", place.dir.path())
        .env_remove("SSH_AGENT_PID")
        .env_remove("FORMER_SSH_AUTH_SOCK")
        .output()
        .unwrap();
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    let pid = lines
        .first()
        .and_then(|line| line.strip_prefix("pid="))
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("no agent pid in {stdout:?} {}", text(&output.stderr)));
    place.agents.push(pid);
    assert_eq!(
        lines[1..3],
        [
            &format!("sock={}", place.socket().display()),
            &format!("kept={}", profile.socket.display()),
        ]
    );
    let listed = &lines[3..];
    assert!(listed.contains(&profile.key.as_str()), "{listed:?}");
    assert!(!listed.contains(&desktop.key.as_str()), "{listed:?}");
}

/// `yubihelper --config <empty> accept --socket <socket>`.
fn accept_command(place: &Place) -> Command {
    let mut command = Command::new(BIN);
    command
        .arg("--config")
        .arg(place.dir.path().join("config.toml"))
        .args(["accept", "--socket"])
        .arg(place.socket())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// The agent of this test has no YubiKey, so what it says is that there is
/// nothing to accept. It says so to the program it runs itself: what it
/// tells anybody else is a failure, and the command would report that it
/// could not ask.
#[test]
fn accept_asks_the_agent_and_wants_no_pin_when_there_is_nothing_to_accept() {
    use std::os::unix::process::CommandExt;

    let mut place = Place::new();
    started(&mut place, &[]);

    let mut command = accept_command(&place);
    // SAFETY: the call between fork and exec is one system call that
    // takes no memory: the process leaves the session, and with it the
    // terminal the tests were started from.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let output = command.output().unwrap();

    assert!(!output.status.success());
    let said = text(&output.stderr);
    assert!(said.contains("the agent says: "), "{said}");
    assert!(!said.contains("asking the agent"), "{said}");
    // It did not get as far as the PIN, which it has no terminal for.
    assert!(!said.contains("reading the PIN"), "{said}");
    assert_eq!(text(&output.stdout), "");
}

const ACCEPT_EXTENSION: &[u8] = b"accept-no-touch@yubihelper";

/// Stands in for the agent: reads one request of `yubihelper accept` and
/// returns what follows the name of the extension, or `None` when the
/// program went away instead.
fn accept_request(stream: &mut UnixStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).ok()?;
    let mut message = vec![0u8; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut message).ok()?;
    let mut header = vec![27];
    header.extend_from_slice(&(ACCEPT_EXTENSION.len() as u32).to_be_bytes());
    header.extend_from_slice(ACCEPT_EXTENSION);
    Some(
        message
            .strip_prefix(header.as_slice())
            .expect("the extension request")
            .to_vec(),
    )
}

/// The answer of the agent: done or not, and a line for the user.
fn accept_answer(stream: &mut UnixStream, done: bool, line: &str) {
    let mut message = vec![29];
    message.extend_from_slice(&(ACCEPT_EXTENSION.len() as u32).to_be_bytes());
    message.extend_from_slice(ACCEPT_EXTENSION);
    message.push(u8::from(done));
    message.extend_from_slice(&(line.len() as u32).to_be_bytes());
    message.extend_from_slice(line.as_bytes());
    stream
        .write_all(&(message.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&message).unwrap();
}

/// A length and the bytes, as the protocol writes a string.
fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

#[test]
fn accept_without_a_terminal_gives_the_agent_no_pin() {
    use std::os::unix::process::CommandExt;

    let place = Place::new();
    let listener = std::os::unix::net::UnixListener::bind(place.socket()).unwrap();
    let agent = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let asked = accept_request(&mut stream).unwrap();
        accept_answer(
            &mut stream,
            true,
            "work: prod would sign unasked for 90 days",
        );
        (asked, accept_request(&mut stream))
    });

    let mut command = accept_command(&place);
    command.arg("SHA256:abc");
    // SAFETY: as in the test above.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let output = command.output().unwrap();

    assert!(!output.status.success());
    let said = text(&output.stderr);
    assert!(said.contains("reading the PIN"), "{said}");
    // The user was told which key and what the PIN would accept.
    assert!(
        said.contains("work: prod would sign unasked for 90 days"),
        "{said}"
    );
    assert!(said.contains("signs for any program of yours"), "{said}");
    let (asked, then) = agent.join().unwrap();
    // The first step: which key, by the fingerprint given to the command.
    assert_eq!(asked, [&[0u8][..], &string(b"SHA256:abc")].concat());
    assert_eq!(then, None, "the program went away");
}

#[test]
fn accept_hands_the_pin_typed_in_the_terminal_to_the_agent() {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;

    let place = Place::new();
    let listener = std::os::unix::net::UnixListener::bind(place.socket()).unwrap();
    let agent = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let asked = accept_request(&mut stream).unwrap();
        accept_answer(
            &mut stream,
            true,
            "work: prod would sign unasked for 90 days",
        );
        let given = accept_request(&mut stream).unwrap();
        accept_answer(
            &mut stream,
            true,
            "work: prod signs unasked for 90 days from now",
        );
        (asked, given)
    });

    let (mut keyboard, mut screen) = (0, 0);
    // SAFETY: the call fills in the two descriptors and is given nothing
    // else to write to.
    let opened = unsafe {
        libc::openpty(
            &mut keyboard,
            &mut screen,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(opened, 0, "opening a terminal");
    // SAFETY: both descriptors are open and owned by nobody else.
    let (mut keyboard, screen) = unsafe {
        (
            std::fs::File::from_raw_fd(keyboard),
            std::fs::File::from_raw_fd(screen),
        )
    };

    let mut command = accept_command(&place);
    let terminal = screen.as_raw_fd();
    // SAFETY: two system calls between fork and exec that take no memory:
    // the process gets a session of its own with the test's terminal as
    // the terminal of that session, which is what `/dev/tty` then names.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 || libc::ioctl(terminal, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();

    // The PIN is typed once it is asked for, and is not shown.
    let mut shown = Vec::new();
    let mut byte = [0u8; 1];
    while !shown.ends_with(b"PIN of the YubiKey: ") {
        keyboard.read_exact(&mut byte).unwrap();
        shown.push(byte[0]);
    }
    keyboard.write_all(b"246810\n").unwrap();
    while !shown.ends_with(b"\n") {
        keyboard.read_exact(&mut byte).unwrap();
        shown.push(byte[0]);
    }
    let output = child.wait_with_output().unwrap();
    assert!(!text(&shown).contains("246810"), "{:?}", text(&shown));
    drop(screen);

    assert!(output.status.success(), "{}", text(&output.stderr));
    // The last word of the agent is what the command prints.
    assert_eq!(
        text(&output.stdout),
        "work: prod signs unasked for 90 days from now\n"
    );
    assert!(!text(&output.stderr).contains("246810"));
    let (asked, given) = agent.join().unwrap();
    // No fingerprint was given to the command: the only key there is.
    assert_eq!(asked, [&[0u8][..], &string(b"")].concat());
    assert_eq!(given, [&[1u8][..], &string(b"246810")].concat());
}

#[test]
fn accept_reports_what_the_agent_says_against_the_pin() {
    let place = Place::new();
    let listener = std::os::unix::net::UnixListener::bind(place.socket()).unwrap();
    let agent = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_request(&mut stream).unwrap();
        accept_answer(
            &mut stream,
            false,
            "no key of the YubiKey signs without a touch",
        );
        accept_request(&mut stream)
    });

    let output = accept_command(&place).output().unwrap();

    assert!(!output.status.success());
    let said = text(&output.stderr);
    assert!(
        said.contains("the agent says: no key of the YubiKey signs without a touch"),
        "{said}"
    );
    assert_eq!(text(&output.stdout), "");
    assert_eq!(agent.join().unwrap(), None, "no PIN was sent");
}
