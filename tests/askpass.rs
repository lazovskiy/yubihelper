//! The question of the other agent, asked by this program.
//!
//! A real `ssh-agent` holds a key added with `ssh-add -c` and asks about
//! it through the program `SSH_ASKPASS` names. Here that program hands the
//! question to the test and waits for the answer, and the test does what
//! `yubihelper-askpass` does with a question: it gets the dialog to show
//! from the agent under test.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use signature::Signer;
use ssh_key::public::KeyData;
use ssh_key::{PrivateKey, Signature};
use tempfile::TempDir;
use tokio::process::{Child, Command};
use yubihelper::agent::{self, Agent, Settings};
use yubihelper::askpass::{self, Kind};
use yubihelper::i18n::Lang;
use yubihelper::pin::PinEntry;
use yubihelper::prompt::{Dialog, Text};
use yubihelper::token::{Attendant, KeyInfo, Token, TokenError, TouchPolicy};
use yubihelper::upstream::{Confirm, Source, Upstream};

/// Signs in software, without a touch.
struct SoftToken {
    key: PrivateKey,
}

impl Token for SoftToken {
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
        Ok(vec![KeyInfo {
            key: self.key.public_key().key_data().clone(),
            comment: "key of the token".to_string(),
            touch: TouchPolicy::Never,
        }])
    }

    fn sign(
        &self,
        key: &KeyData,
        data: &[u8],
        _flags: u32,
        _attendant: &mut dyn Attendant,
    ) -> Result<Signature, TokenError> {
        if key != self.key.public_key().key_data() {
            return Err(TokenError::UnknownKey);
        }
        self.key
            .try_sign(data)
            .map_err(|e| TokenError::Device(e.to_string()))
    }
}

/// A question the other agent has asked and that waits for its answer.
struct Question {
    /// The process that asks, which is how its answer is addressed.
    pid: u32,
    prompt: String,
    /// `SSH_ASKPASS_PROMPT` as the agent set it.
    hint: String,
}

struct Harness {
    dir: TempDir,
    socket: PathBuf,
    /// Where the `ssh-agent` with the software keys listens.
    other: PathBuf,
    _ssh_agent: Child,
}

impl Harness {
    async fn start(confirm: Confirm) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        let executable = |name: &str, script: String| {
            std::fs::write(path(name), script).unwrap();
            std::fs::set_permissions(path(name), std::fs::Permissions::from_mode(0o755)).unwrap();
            path(name).to_string_lossy().into_owned()
        };
        let here = dir.path().display();

        new_key(&path("token_key"), "key of the token").await;
        let token = Arc::new(SoftToken {
            key: PrivateKey::read_openssh_file(&path("token_key")).unwrap(),
        });

        // What the other agent runs to ask: the question goes into a file
        // named after the asking process, and the exit status comes from
        // another such file once the test has written it.
        let askpass = executable(
            "askpass",
            format!(
                "#!/bin/sh\n\
                 printf '%s' \"$SSH_ASKPASS_PROMPT\" > '{here}/hint.'$$\n\
                 printf '%s' \"$1\" > '{here}/question.'$$.tmp\n\
                 mv '{here}/question.'$$.tmp '{here}/question.'$$\n\
                 n=0\n\
                 while [ ! -e '{here}/answer.'$$ ] && [ $n -lt 500 ]; do\n\
                 sleep 0.02; n=$((n+1))\n\
                 done\n\
                 [ -e '{here}/answer.'$$ ] || exit 1\n\
                 exit \"$(cat '{here}/answer.'$$)\"\n"
            ),
        );
        let other = path("other.sock");
        let ssh_agent = Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&other)
            .env("SSH_ASKPASS", askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("starting ssh-agent");
        eventually("ssh-agent listens", || other.exists()).await;

        // The question of the agent under test itself: each one leaves its
        // text in `asked.<pid>` and is answered with a yes.
        let dialog = executable(
            "confirm-dialog",
            format!("#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{here}/asked.'$$\nexit 0\n"),
        );
        let settings = Settings {
            refuse: Vec::new(),
            dialog: None,
            pin: PinEntry::Program(vec!["false".to_string()]),
            touch_delay: Duration::from_millis(100),
            known_hosts: vec![path("known_hosts")],
            resolve_with_ssh: false,
            // The texts these tests look for are the Russian ones.
            lang: Lang::Ru,
        };
        let socket = path("agent.sock");
        let upstream = Upstream {
            source: Source::Socket(other.clone()),
            confirm,
            own_socket: Some(socket.clone()),
            fallbacks: Vec::new(),
            dialog: Dialog::new(vec![dialog]),
        };
        let listener = agent::bind(&socket).unwrap();
        tokio::spawn(Agent::with_upstream(token, settings, upstream).serve(listener));
        Self {
            dir,
            socket,
            other,
            _ssh_agent: ssh_agent,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, program: &str, socket: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env("SSH_AUTH_SOCK", socket)
            .current_dir(self.dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    /// Makes a key and puts it into the other agent, with `-c` when the
    /// agent is to ask about each use of it. Returns the fingerprint
    /// `ssh-add -l` shows for it. That is asked now: while the agent waits
    /// for an answer to its question it answers nobody else.
    async fn other_key(&self, name: &str, comment: &str, guarded: bool) -> String {
        new_key(&self.path(name), comment).await;
        let mut add = self.command("ssh-add", &self.other);
        if guarded {
            add.arg("-c");
        }
        let added = add.arg(name).output().await.unwrap();
        assert!(added.status.success(), "{added:?}");
        let listed = self
            .command("ssh-add", &self.other)
            .arg("-l")
            .output()
            .await
            .unwrap();
        let listed = String::from_utf8(listed.stdout).unwrap();
        listed.split_whitespace().nth(1).unwrap().to_string()
    }

    /// Starts `ssh-keygen -Y sign` with the key `name` over the agent at
    /// `socket`. Whether it signed is told by [`Harness::signed`].
    fn sign(&self, name: &str, socket: &Path) -> Child {
        std::fs::write(self.path("note"), "what is signed").unwrap();
        self.command("ssh-keygen", socket)
            .args(["-Y", "sign", "-n", "test", "-f"])
            .arg(format!("{name}.pub"))
            .arg("note")
            .spawn()
            .unwrap()
    }

    /// Waits for the client and tells whether it got a valid signature.
    async fn signed(&self, client: Child, name: &str) -> bool {
        let output = client.wait_with_output().await.unwrap();
        if !output.status.success() {
            return false;
        }
        let check = self
            .command("ssh-keygen", &self.socket)
            .args(["-Y", "check-novalidate", "-n", "test", "-f"])
            .arg(format!("{name}.pub"))
            .args(["-s", "note.sig"])
            .stdin(std::fs::File::open(self.path("note")).unwrap())
            .output()
            .await
            .unwrap();
        check.status.success()
    }

    fn records(&self, prefix: &str) -> Vec<(u32, String)> {
        let mut found: Vec<_> = std::fs::read_dir(self.dir.path())
            .unwrap()
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let pid = path
                    .file_name()?
                    .to_str()?
                    .strip_prefix(prefix)?
                    .parse()
                    .ok()?;
                Some((pid, std::fs::read_to_string(path).ok()?))
            })
            .collect();
        found.sort();
        found
    }

    /// What the agent under test has asked the user itself.
    fn own_questions(&self) -> Vec<String> {
        let asked = self.records("asked.");
        asked.into_iter().map(|(_, text)| text).collect()
    }

    /// How many times the other agent has asked.
    fn questions_of_the_other_agent(&self) -> usize {
        self.records("question.").len()
    }

    /// The question the other agent asks next.
    async fn question(&self) -> Question {
        let unanswered = || {
            let answered = self.records("answer.");
            self.records("question.")
                .into_iter()
                .find(|(pid, _)| !answered.iter().any(|(done, _)| done == pid))
        };
        eventually("the other agent asks", || unanswered().is_some()).await;
        let (pid, prompt) = unanswered().unwrap();
        Question {
            pid,
            prompt,
            hint: std::fs::read_to_string(self.path(&format!("hint.{pid}"))).unwrap(),
        }
    }

    /// Lets the program the other agent runs end with `status`.
    fn answer(&self, question: &Question, status: i32) {
        let written = self.path("answer.tmp");
        std::fs::write(&written, status.to_string()).unwrap();
        std::fs::rename(written, self.path(&format!("answer.{}", question.pid))).unwrap();
    }

    /// What `yubihelper-askpass` shows for the question: the agent under
    /// test is asked the way that program asks it.
    async fn dialog_for(&self, question: &Question) -> Text {
        let prompt = question.prompt.clone();
        let kind = Kind::from_hint(Some(&question.hint));
        let socket = self.socket.clone();
        tokio::task::spawn_blocking(move || askpass::dialog(&prompt, kind, &socket, Lang::Ru))
            .await
            .unwrap()
    }
}

async fn new_key(path: &Path, comment: &str) {
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(path)
        .output()
        .await
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The other agent tells its askpass the key and nothing else. The dialog
/// has what this agent knows of the request: who asks and for what.
#[tokio::test(flavor = "multi_thread")]
async fn question_of_the_other_agent_is_asked_with_the_facts_of_the_request() {
    let harness = Harness::start(Confirm::Always).await;
    let fingerprint = harness.other_key("guarded", "guarded key", true).await;

    let client = harness.sign("guarded", &harness.socket);
    let question = harness.question().await;
    assert_eq!(question.hint, "confirm");
    assert_eq!(
        question.prompt,
        format!("Allow use of key guarded key?\nKey fingerprint {fingerprint}.")
    );

    let dialog = harness.dialog_for(&question).await;
    assert_eq!(dialog.title, "SSH-ключ: разрешить использование");
    let lines: Vec<&str> = dialog.body.lines().collect();
    assert_eq!(lines[0], "Разрешить использовать ключ guarded key?");
    // Nothing is wrong with this request: no alert follows the question.
    assert_eq!(lines[1], "");
    assert!(
        lines[2].starts_with("Кто:  ssh-keygen -Y sign -n test -f guarded.pub note (pid "),
        "{}",
        lines[2]
    );
    assert!(
        lines.contains(&"Что:  подпись данных, namespace «test»"),
        "{lines:?}"
    );
    assert_eq!(
        lines.last(),
        Some(&format!("Ключ: guarded key ({fingerprint})").as_str())
    );

    harness.answer(&question, 0);
    assert!(harness.signed(client, "guarded").await);
    // One question for one signature: the user answered it already.
    assert_eq!(harness.own_questions(), Vec::<String>::new());
    assert_eq!(harness.questions_of_the_other_agent(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_to_the_question_of_the_other_agent_is_a_refusal() {
    let harness = Harness::start(Confirm::Always).await;
    harness.other_key("guarded", "guarded key", true).await;

    let client = harness.sign("guarded", &harness.socket);
    let question = harness.question().await;
    harness.dialog_for(&question).await;
    harness.answer(&question, 1);

    assert!(!harness.signed(client, "guarded").await);
    assert_eq!(harness.own_questions(), Vec::<String>::new());
}

/// The facts of the request are worth showing also when this agent itself
/// asks about nothing.
#[tokio::test(flavor = "multi_thread")]
async fn question_of_the_other_agent_has_the_facts_when_this_agent_never_asks() {
    let harness = Harness::start(Confirm::Never).await;
    harness.other_key("guarded", "guarded key", true).await;

    let client = harness.sign("guarded", &harness.socket);
    let question = harness.question().await;
    let dialog = harness.dialog_for(&question).await;
    assert!(
        dialog.body.contains("\nКто:  ssh-keygen -Y sign"),
        "{}",
        dialog.body
    );
    harness.answer(&question, 0);
    assert!(harness.signed(client, "guarded").await);
}

/// A program that goes to the other agent itself is stopped by that agent's
/// question, and the dialog says what the question is about.
#[tokio::test(flavor = "multi_thread")]
async fn question_about_a_request_that_went_past_this_agent_says_so() {
    let harness = Harness::start(Confirm::Always).await;
    let fingerprint = harness.other_key("guarded", "guarded key", true).await;

    let client = harness.sign("guarded", &harness.other);
    let question = harness.question().await;
    let dialog = harness.dialog_for(&question).await;
    assert_eq!(
        dialog.body.lines().collect::<Vec<_>>(),
        [
            "Разрешить использовать ключ guarded key?",
            "ОПАСНО: ключом пользуются напрямую, в обход yubihelper",
            "",
            &format!("Ключ: guarded key ({fingerprint})"),
        ]
    );

    harness.answer(&question, 1);
    assert!(!harness.signed(client, "guarded").await);
}

/// One dialog is for one request. A second question about the same key
/// while the request still waits is about something else.
#[tokio::test(flavor = "multi_thread")]
async fn dialog_of_a_request_is_shown_for_one_question() {
    let harness = Harness::start(Confirm::Always).await;
    harness.other_key("guarded", "guarded key", true).await;

    let client = harness.sign("guarded", &harness.socket);
    let question = harness.question().await;
    let first = harness.dialog_for(&question).await;
    let second = harness.dialog_for(&question).await;
    assert!(first.body.contains("\nКто:  "), "{}", first.body);
    assert!(
        second.body.contains("ОПАСНО: ключом пользуются напрямую"),
        "{}",
        second.body
    );

    harness.answer(&question, 0);
    assert!(harness.signed(client, "guarded").await);
}

/// A key added without `-c` is signed with by its agent for whoever asks.
/// This agent asks about what comes through it, and says what that is
/// worth.
#[tokio::test(flavor = "multi_thread")]
async fn key_its_agent_does_not_ask_about_is_asked_about_with_an_alert() {
    let harness = Harness::start(Confirm::Always).await;
    harness.other_key("plain", "plain key", false).await;

    let client = harness.sign("plain", &harness.socket);
    assert!(harness.signed(client, "plain").await);
    assert_eq!(harness.questions_of_the_other_agent(), 0);

    let asked = harness.own_questions();
    assert_eq!(asked.len(), 1, "{asked:?}");
    let lines: Vec<&str> = asked[0].lines().collect();
    assert_eq!(lines[0], "Разрешить использовать ключ plain key?");
    assert_eq!(
        lines[1],
        "ОПАСНО: агент этого ключа не спрашивал yubihelper"
    );
    assert!(lines[2].contains("ssh-add -c"), "{}", lines[2]);
    assert!(lines[2].contains("yubihelper-askpass"), "{}", lines[2]);
    assert_eq!(lines[3], "");
    assert!(
        lines[4].starts_with("Кто:  ssh-keygen -Y sign"),
        "{}",
        lines[4]
    );
}

/// The program itself, run under the name that makes it an askpass.
#[cfg(target_os = "linux")]
mod program {
    use std::process::{Command, Output};

    use super::*;

    const BIN: &str = env!("CARGO_BIN_EXE_yubihelper");

    /// `yubihelper-askpass` in a place of its own, with no display to show
    /// a dialog on and no agent of this program to ask.
    fn askpass(dir: &Path) -> Command {
        let link = dir.join("yubihelper-askpass");
        if !link.exists() {
            std::os::unix::fs::symlink(BIN, &link).unwrap();
        }
        let mut command = Command::new(link);
        command
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_RUNTIME_DIR", dir)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET")
            .stdin(Stdio::null());
        command
    }

    fn text(output: &Output) -> String {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// Anything but a zero is a no to OpenSSH, and a question that nobody
    /// saw must not be a yes.
    #[test]
    fn question_that_cannot_be_shown_is_answered_with_a_no() {
        let dir = tempfile::tempdir().unwrap();
        for hint in [Some("confirm"), Some("none"), None] {
            let mut command = askpass(dir.path());
            match hint {
                Some(hint) => command.env("SSH_ASKPASS_PROMPT", hint),
                None => command.env_remove("SSH_ASKPASS_PROMPT"),
            };
            let output = command
                .arg("Allow use of key work laptop?\nKey fingerprint SHA256:abc.")
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(3), "{hint:?}: {}", text(&output));
            assert!(output.stdout.is_empty(), "{}", text(&output));
            assert!(
                text(&output).contains("the dialog could not be shown"),
                "{}",
                text(&output)
            );
        }
    }

    /// A program named `systemctl` that answers as the manager of a session
    /// with the given variables does, and writes down how it was asked.
    /// Returns the `PATH` it comes first in.
    fn session_manager(dir: &Path, environment: &str) -> std::ffi::OsString {
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\ncat <<'END'\n{environment}\nEND\n",
            dir.join("asked").display()
        );
        let program = bin.join("systemctl");
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut path = std::ffi::OsString::from(bin);
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        path
    }

    /// What the session manager was asked, one line a time.
    fn asked(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("asked"))
            .map(|asked| asked.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    /// An agent of the session is started before the desktop and has no
    /// display to give its askpass; the session manager is told of the
    /// display later. The dialog has to go where the manager says.
    #[test]
    fn dialog_goes_to_the_display_the_session_manager_names() {
        let dir = tempfile::tempdir().unwrap();
        // A Wayland display is a socket of that name in the runtime
        // directory.
        let display =
            std::os::unix::net::UnixListener::bind(dir.path().join("wayland-of-test")).unwrap();
        display.set_nonblocking(true).unwrap();
        let path = session_manager(
            dir.path(),
            "LANG=C\nWAYLAND_DISPLAY=wayland-of-test\nHOME=/home/user",
        );
        let mut program = askpass(dir.path())
            .env("PATH", path)
            .env("SSH_ASKPASS_PROMPT", "confirm")
            .arg("Allow use of key work laptop?\nKey fingerprint SHA256:abc.")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let connected = loop {
            match display.accept() {
                Ok(_) => break true,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(_) => break false,
            }
        };
        // Nothing answers there: the dialog is not shown, and that is a no.
        drop(display);
        let status = program.wait().unwrap();
        assert!(connected, "the dialog did not go to the display");
        assert_eq!(asked(dir.path()), ["--user show-environment"]);
        assert_ne!(status.code(), Some(0));
    }

    /// The display an agent does name is the one it was started on: the
    /// session manager is not asked for another.
    #[test]
    fn display_its_agent_names_is_the_one_the_dialog_goes_to() {
        let dir = tempfile::tempdir().unwrap();
        let named =
            std::os::unix::net::UnixListener::bind(dir.path().join("wayland-of-agent")).unwrap();
        named.set_nonblocking(true).unwrap();
        let path = session_manager(dir.path(), "WAYLAND_DISPLAY=wayland-of-session");
        let mut program = askpass(dir.path())
            .env("PATH", path)
            .env("WAYLAND_DISPLAY", "wayland-of-agent")
            .env("SSH_ASKPASS_PROMPT", "confirm")
            .arg("Allow use of key work laptop?\nKey fingerprint SHA256:abc.")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let connected = loop {
            match named.accept() {
                Ok(_) => break true,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(_) => break false,
            }
        };
        drop(named);
        let status = program.wait().unwrap();
        assert!(
            connected,
            "the dialog did not go to the display of the agent"
        );
        assert_eq!(asked(dir.path()), [] as [&str; 0]);
        assert_ne!(status.code(), Some(0));
    }

    /// A session manager that knows no display, or that cannot be asked,
    /// leaves the question as it was: nobody saw it, and that is a no.
    #[test]
    fn question_is_answered_with_a_no_when_the_session_has_no_display() {
        let dir = tempfile::tempdir().unwrap();
        let path = session_manager(dir.path(), "LANG=C\nHOME=/home/user");
        let output = askpass(dir.path())
            .env("PATH", path)
            .env("SSH_ASKPASS_PROMPT", "confirm")
            .arg("Allow use of key work laptop?\nKey fingerprint SHA256:abc.")
            .output()
            .unwrap();
        assert_eq!(asked(dir.path()), ["--user show-environment"]);
        assert_eq!(output.status.code(), Some(3), "{}", text(&output));
        assert!(output.stdout.is_empty(), "{}", text(&output));
    }

    /// The name is what makes the program an askpass: under its own name
    /// the same words are a command line it does not know.
    #[test]
    fn program_is_an_askpass_only_under_that_name() {
        let dir = tempfile::tempdir().unwrap();
        let output = Command::new(BIN)
            .env("HOME", dir.path())
            .env("SSH_ASKPASS_PROMPT", "confirm")
            .arg("Allow use of key work laptop?")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{}", text(&output));
        assert!(text(&output).contains("Usage:"), "{}", text(&output));
    }

    /// The agent hands the dialog of a request to this program and to no
    /// other, and tells by the file the asking process runs. That has to
    /// work between the two as they really run: each a process of its own
    /// that guards its memory.
    #[test]
    fn agent_knows_its_own_askpass() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let config = dir.path().join(".config/yubihelper");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("config.toml"),
            format!(
                "socket = \"{}\"\n[upstream]\nsocket = \"none\"\n",
                socket.display()
            ),
        )
        .unwrap();
        let log = dir.path().join("agent.log");
        let mut agent = Command::new(BIN)
            .args(["agent", "-d"])
            .env("HOME", dir.path())
            .env_remove("SSH_AUTH_SOCK")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the agent did not start");
            std::thread::sleep(Duration::from_millis(20));
        }

        let output = askpass(dir.path())
            .env("SSH_ASKPASS_PROMPT", "confirm")
            .arg("Allow use of key work laptop?\nKey fingerprint SHA256:abc.")
            .output()
            .unwrap();
        agent.kill().unwrap();
        agent.wait().unwrap();
        // No display: the question is not shown. What it would have said
        // is in what the agent made of being asked.
        assert_eq!(output.status.code(), Some(3), "{}", text(&output));
        let log = std::fs::read_to_string(log).unwrap();
        assert!(
            log.contains(
                "the other agent asks about the key SHA256:abc, \
                 which no request passed on to it waits for"
            ),
            "{log}"
        );
        assert!(!log.contains("a program that is not this one"), "{log}");
    }

    /// The whole way: `ssh-agent` runs the program for a key added with
    /// `ssh-add -c`. Where no dialog can be shown the key is not used.
    #[tokio::test(flavor = "multi_thread")]
    async fn key_is_not_used_when_its_question_cannot_be_shown() {
        let dir = tempfile::tempdir().unwrap();
        let program = askpass(dir.path());
        let socket = dir.path().join("other.sock");
        let mut agent = tokio::process::Command::new("ssh-agent");
        agent
            .arg("-D")
            .arg("-a")
            .arg(&socket)
            .env_clear()
            .envs(
                program
                    .get_envs()
                    .filter_map(|(name, value)| Some((name, value?))),
            )
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("SSH_ASKPASS", program.get_program())
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // What the dynamic loader needs to find the libraries of the
        // program is not a display.
        if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
            agent.env("LD_LIBRARY_PATH", path);
        }
        let _agent = agent.spawn().expect("starting ssh-agent");
        eventually("ssh-agent listens", || socket.exists()).await;

        let run = |program: &str, args: &[&str]| {
            let mut command = tokio::process::Command::new(program);
            command
                .args(args)
                .env("SSH_AUTH_SOCK", &socket)
                .current_dir(dir.path())
                .stdin(Stdio::null())
                .kill_on_drop(true);
            async move { command.output().await.unwrap() }
        };
        new_key(&dir.path().join("guarded"), "guarded key").await;
        new_key(&dir.path().join("plain"), "plain key").await;
        assert!(run("ssh-add", &["-c", "guarded"]).await.status.success());
        assert!(run("ssh-add", &["plain"]).await.status.success());
        std::fs::write(dir.path().join("note"), "what is signed").unwrap();
        let sign = |name: &str| {
            let key = format!("{name}.pub");
            let run = &run;
            async move {
                run(
                    "ssh-keygen",
                    &["-Y", "sign", "-n", "test", "-f", &key, "note"],
                )
                .await
                .status
                .success()
            }
        };

        assert!(!sign("guarded").await);
        // The agent is fine, and so is a key it does not ask about.
        assert!(sign("plain").await);
    }
}
