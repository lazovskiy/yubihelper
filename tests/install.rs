//! `yubihelper install` as a user runs it: the real program, a home
//! directory of its own and a program named `systemctl` that stands in for
//! the session manager.

#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_yubihelper");

/// A home directory and a session manager for one test.
struct Machine {
    dir: tempfile::TempDir,
}

impl Machine {
    /// A machine whose session manager knows the two agents Ubuntu has and
    /// a GNOME desktop on Wayland.
    fn new() -> Self {
        let machine = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(machine.home()).unwrap();
        let state = machine.dir.path().join("manager");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(
            state.join("environment"),
            "HOME=/home/user\nXDG_CURRENT_DESKTOP=ubuntu:GNOME\nWAYLAND_DISPLAY=wayland-0\n",
        )
        .unwrap();
        std::fs::write(
            state.join("unit-files"),
            "gcr-ssh-agent.service enabled enabled\nssh-agent.service     static  -\n",
        )
        .unwrap();
        // Answers what `install` asks of `systemctl --user`, keeps which
        // units are enabled, and writes down every call.
        let script = format!(
            r#"#!/bin/sh
state='{state}'
echo "$*" >> "$state/asked"
[ "$1" = --user ] && shift
if [ -e "$state/absent" ]; then
    echo "Failed to connect to user scope bus via local transport" >&2
    exit 1
fi
case "$1" in
    show-environment) cat "$state/environment" ;;
    list-unit-files) cat "$state/unit-files" ;;
    is-enabled)
        if [ -e "$state/enabled-$2" ]; then echo enabled; else echo not-found; exit 4; fi ;;
    enable) : > "$state/enabled-$2" ;;
    disable) rm -f "$state/enabled-$2" ;;
    daemon-reload) ;;
    *) echo "unexpected: $*" >&2; exit 1 ;;
esac
"#,
            state = state.display()
        );
        let bin = machine.dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let program = bin.join("systemctl");
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        machine
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn units(&self) -> PathBuf {
        self.home().join(".config/systemd/user")
    }

    /// The session manager cannot be reached from now on.
    fn lose_the_session_manager(&self) {
        std::fs::write(self.dir.path().join("manager/absent"), "").unwrap();
    }

    /// Runs `yubihelper install` with these options.
    fn install(&self, options: &[&str]) -> Output {
        let mut path = std::ffi::OsString::from(self.dir.path().join("bin"));
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        Command::new(BIN)
            .arg("install")
            .args(options)
            .env("PATH", path)
            .env("HOME", self.home())
            // The desktop is the one the session manager names.
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("XDG_CURRENT_DESKTOP")
            .env_remove("XDG_SESSION_TYPE")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("DISPLAY")
            .output()
            .unwrap()
    }

    /// What the session manager was asked, without the questions that
    /// change nothing.
    fn changes_asked_for(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("manager/asked"))
            .unwrap_or_default()
            .lines()
            .filter(|asked| {
                !["show-environment", "list-unit-files", "is-enabled"]
                    .iter()
                    .any(|question| asked.starts_with(&format!("--user {question}")))
            })
            .map(str::to_owned)
            .collect()
    }

    /// Every file under the home directory with its text, and every link
    /// with where it leads. Directories are not listed.
    fn files(&self) -> Vec<(String, String)> {
        let home = self.home();
        let mut found = Vec::new();
        let mut directories = vec![home.clone()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
                let name = path.strip_prefix(&home).unwrap().display().to_string();
                if kind.is_symlink() {
                    let target = std::fs::read_link(&path).unwrap();
                    found.push((name, format!("-> {}", target.display())));
                } else if kind.is_dir() {
                    directories.push(path);
                } else {
                    found.push((name, std::fs::read_to_string(&path).unwrap()));
                }
            }
        }
        found.sort();
        found
    }

    fn names(&self) -> Vec<String> {
        self.files().into_iter().map(|(name, _)| name).collect()
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The lines of a unit file that are settings.
fn settings(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// The path the program has when it looks itself up.
fn program() -> String {
    std::fs::canonicalize(BIN).unwrap().display().to_string()
}

#[test]
fn nothing_is_changed_without_apply() {
    let machine = Machine::new();
    for options in [&[][..], &["--show-actions"], &["--remove"]] {
        let output = machine.install(options);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(
            stdout(&output).contains("Nothing was changed."),
            "{}",
            stdout(&output)
        );
    }
    assert_eq!(machine.files(), []);
    assert_eq!(std::fs::read_dir(machine.home()).unwrap().count(), 0);
    assert_eq!(machine.changes_asked_for(), [] as [&str; 0]);
}

#[test]
fn system_and_every_step_are_told_before_anything_is_done() {
    let machine = Machine::new();
    let output = machine.install(&[]);
    let text = stdout(&output);
    for line in [
        "  Desktop:         GNOME on Wayland\n",
        "  Service manager: systemd, user session\n",
        "  Other agents:    gcr-ssh-agent.service, ssh-agent.service\n",
        &format!("  This binary:     {}\n", program()),
        "     create   ~/.config/systemd/user/yubihelper.service\n",
        "     run      systemctl --user enable yubihelper.service\n",
        "     create   ~/.config/systemd/user/yubihelper-auth-sock.service\n",
        "     run      systemctl --user enable yubihelper-auth-sock.service\n",
        &format!(
            "     link     ~/.local/bin/yubihelper-askpass -> {}\n",
            program()
        ),
        "     create   ~/.config/systemd/user/gcr-ssh-agent.service.d/yubihelper.conf\n",
        "     create   ~/.config/systemd/user/ssh-agent.service.d/yubihelper.conf\n",
        "     create   ~/.ssh/config\n",
        "     create   ~/.local/share/applications/yubihelper.desktop\n",
        "     run      systemctl --user daemon-reload\n",
    ] {
        assert!(text.contains(line), "no «{line}» in\n{text}");
    }
    // The files themselves are for `--show-actions`.
    assert!(!text.contains("ExecStart="), "{text}");
    assert!(!text.contains("HOME=/nonexistent"), "{text}");

    let text = stdout(&machine.install(&["--show-actions"]));
    for line in [
        format!("       | ExecStart={} agent -D\n", program()),
        "       | Environment=HOME=/nonexistent\n".to_owned(),
        "       | Environment=SSH_ASKPASS_REQUIRE=force\n".to_owned(),
        format!("       | Match exec \"{} tag %h\"\n", program()),
    ] {
        assert!(text.contains(&line), "no «{line}» in\n{text}");
    }
}

#[test]
fn apply_sets_up_what_was_tried_on_ubuntu() {
    let machine = Machine::new();
    std::fs::create_dir_all(machine.home().join(".ssh")).unwrap();
    std::fs::write(machine.home().join(".ssh/config"), "Host a\n    User b\n").unwrap();

    let output = machine.install(&["--apply"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("Done. Restart the computer"),
        "{}",
        stdout(&output)
    );

    assert_eq!(
        machine.names(),
        [
            ".config/systemd/user/gcr-ssh-agent.service.d/yubihelper.conf",
            ".config/systemd/user/ssh-agent.service.d/yubihelper.conf",
            ".config/systemd/user/yubihelper-auth-sock.service",
            ".config/systemd/user/yubihelper.service",
            ".local/bin/yubihelper-askpass",
            ".local/share/applications/yubihelper.desktop",
            ".local/share/icons/hicolor/scalable/apps/yubihelper.svg",
            ".ssh/config",
        ]
    );
    let read = |name: &str| std::fs::read_to_string(machine.home().join(name)).unwrap();
    let askpass = machine.home().join(".local/bin/yubihelper-askpass");

    let unit = read(".config/systemd/user/yubihelper.service");
    let run = format!("ExecStart={} agent -D", program());
    assert!(settings(&unit).contains(&run.as_str()), "{unit}");
    assert!(
        settings(&unit).contains(&"WantedBy=graphical-session.target"),
        "{unit}"
    );

    let unit = read(".config/systemd/user/yubihelper-auth-sock.service");
    for setting in [
        "After=ssh-agent.socket gcr-ssh-agent.socket gpg-agent-ssh.socket",
        "DefaultDependencies=no",
        "Before=basic.target",
        "Type=oneshot",
        "ExecStart=/usr/bin/systemctl --user set-environment \
         SSH_AUTH_SOCK=%t/yubihelper/agent.sock",
        "WantedBy=basic.target",
    ] {
        assert!(
            settings(&unit).contains(&setting),
            "no «{setting}» in\n{unit}"
        );
    }

    let ask = format!("Environment=SSH_ASKPASS={}", askpass.display());
    assert_eq!(
        settings(&read(
            ".config/systemd/user/gcr-ssh-agent.service.d/yubihelper.conf"
        )),
        [
            "[Service]",
            ask.as_str(),
            "Environment=SSH_ASKPASS_REQUIRE=force",
            "Environment=HOME=/nonexistent",
        ]
    );
    // The agent of OpenSSH loads no keys by itself: its home stays.
    assert_eq!(
        settings(&read(
            ".config/systemd/user/ssh-agent.service.d/yubihelper.conf"
        )),
        [
            "[Service]",
            ask.as_str(),
            "Environment=SSH_ASKPASS_REQUIRE=force"
        ]
    );
    assert_eq!(
        std::fs::read_link(&askpass).unwrap().display().to_string(),
        program()
    );
    assert_eq!(
        read(".ssh/config"),
        format!(
            "Host a\n    User b\n\n\
             # >>> yubihelper >>>\n\
             # Added by `yubihelper install`. Keep this block at the end of the file.\n\
             Match exec \"{} tag %h\"\n\
             # <<< yubihelper <<<\n",
            program()
        )
    );
    // Units are enabled and read. Nothing is started, stopped or restarted.
    assert_eq!(
        machine.changes_asked_for(),
        [
            "--user enable yubihelper.service",
            "--user enable yubihelper-auth-sock.service",
            "--user daemon-reload",
        ]
    );
}

#[test]
fn second_apply_changes_nothing() {
    let machine = Machine::new();
    assert!(machine.install(&["--apply"]).status.success());
    let files = machine.files();
    let asked = machine.changes_asked_for();

    let output = machine.install(&["--apply"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("Everything is in place already. Nothing was changed."),
        "{text}"
    );
    assert!(
        text.contains("     skip     ~/.config/systemd/user/yubihelper.service: up to date\n"),
        "{text}"
    );
    assert_eq!(machine.files(), files);
    assert_eq!(machine.changes_asked_for(), asked);
}

#[test]
fn removal_brings_the_home_directory_back() {
    let machine = Machine::new();
    std::fs::create_dir_all(machine.home().join(".ssh")).unwrap();
    std::fs::write(machine.home().join(".ssh/config"), "Host a\n    User b\n").unwrap();
    // A unit of the user that has nothing to do with this program.
    std::fs::create_dir_all(machine.units()).unwrap();
    std::fs::write(machine.units().join("mine.service"), "[Service]\n").unwrap();
    let before = machine.files();

    assert!(machine.install(&["--apply"]).status.success());
    assert_ne!(machine.files(), before);

    let output = machine.install(&["--remove", "--apply"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(machine.files(), before);
    assert_eq!(
        machine.changes_asked_for()[3..],
        [
            "--user disable yubihelper-auth-sock.service",
            "--user disable yubihelper.service",
            "--user daemon-reload",
        ]
    );

    let again = machine.install(&["--remove", "--apply"]);
    assert!(
        stdout(&again).contains("Nothing of this setup is here."),
        "{}",
        stdout(&again)
    );
}

#[test]
fn removal_keeps_a_file_that_was_changed_by_hand() {
    let machine = Machine::new();
    assert!(machine.install(&["--apply"]).status.success());
    let unit = machine.units().join("yubihelper.service");
    let changed = std::fs::read_to_string(&unit)
        .unwrap()
        .replace("Restart=on-failure", "Restart=always");
    std::fs::write(&unit, &changed).unwrap();

    let output = machine.install(&["--remove", "--apply"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains(
            "     skip     ~/.config/systemd/user/yubihelper.service: changed by hand, kept\n"
        ),
        "{}",
        stdout(&output)
    );
    assert_eq!(
        machine.files(),
        [(
            ".config/systemd/user/yubihelper.service".to_owned(),
            changed
        )]
    );
}

#[test]
fn file_in_the_place_of_the_askpass_link_is_not_replaced() {
    let machine = Machine::new();
    let bin = machine.home().join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("yubihelper-askpass"), "#!/bin/sh\n").unwrap();
    let before = machine.files();

    let preview = machine.install(&[]);
    assert!(preview.status.success(), "{}", stderr(&preview));
    assert!(
        stdout(&preview).contains("     blocked  ~/.local/bin/yubihelper-askpass -> "),
        "{}",
        stdout(&preview)
    );

    let output = machine.install(&["--apply"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("nothing was changed"),
        "{}",
        stderr(&output)
    );
    assert_eq!(machine.files(), before);
    assert_eq!(machine.changes_asked_for(), [] as [&str; 0]);
}

#[test]
fn socket_of_the_session_is_where_the_configuration_puts_the_agent() {
    let machine = Machine::new();
    let directory = machine.home().join(".config/yubihelper");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join("config.toml"),
        "socket = \"/run/elsewhere/agent.sock\"\n",
    )
    .unwrap();

    assert!(machine.install(&["--apply"]).status.success());
    let unit =
        std::fs::read_to_string(machine.units().join("yubihelper-auth-sock.service")).unwrap();
    assert!(
        settings(&unit).contains(
            &"ExecStart=/usr/bin/systemctl --user set-environment \
              SSH_AUTH_SOCK=/run/elsewhere/agent.sock"
        ),
        "{unit}"
    );
}

#[test]
fn units_are_looked_for_where_the_session_manager_reads_them() {
    let machine = Machine::new();
    let config = machine.dir.path().join("settings");
    let mut path = std::ffi::OsString::from(machine.dir.path().join("bin"));
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    let output = Command::new(BIN)
        .args(["install", "--apply"])
        .env("PATH", path)
        .env("HOME", machine.home())
        .env("XDG_CONFIG_HOME", &config)
        .env_remove("XDG_DATA_HOME")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(config.join("systemd/user/yubihelper.service").is_file());
    assert!(!machine.home().join(".config/systemd").exists());
}

#[test]
fn machine_without_a_session_manager_is_left_alone() {
    let machine = Machine::new();
    machine.lose_the_session_manager();

    let output = machine.install(&[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    for part in [
        "  Service manager: no user session of systemd found\n",
        "`yubihelper install` has no setup for this system: no user session of systemd was \
         found.\n",
        "eval $(yubihelper agent)",
        "IdentityAgent ${XDG_RUNTIME_DIR}/yubihelper/agent.sock",
    ] {
        assert!(text.contains(part), "no «{part}» in\n{text}");
    }

    for options in [&["--apply"][..], &["--remove", "--apply"]] {
        let output = machine.install(options);
        assert!(!output.status.success(), "{}", stdout(&output));
        assert!(
            stderr(&output).contains("nothing was changed"),
            "{}",
            stderr(&output)
        );
    }
    assert_eq!(std::fs::read_dir(machine.home()).unwrap().count(), 0);
    assert_eq!(machine.changes_asked_for(), [] as [&str; 0]);
}

/// The agent of GNOME is given a home directory that does not exist, and
/// starts the askpass with it. The askpass still has to find the
/// configuration of the user, so it takes the home the system has on
/// record.
#[test]
fn home_on_record_is_the_one_the_system_names() {
    let id = yubihelper::platform::user_id().to_string();
    let record = Command::new("getent")
        .args(["passwd", &id])
        .output()
        .unwrap();
    let expected = String::from_utf8_lossy(&record.stdout)
        .trim()
        .split(':')
        .nth(5)
        .map(PathBuf::from);
    assert_eq!(yubihelper::platform::account_home(), expected);
    if let Some(home) = expected {
        assert!(Path::new(&home).is_absolute());
    }
}
