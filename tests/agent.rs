//! The agent against real OpenSSH clients, with a software token instead of
//! the YubiKey and a script instead of the dialog.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use signature::Signer;
use ssh_key::public::KeyData;
use ssh_key::{PrivateKey, Signature};
use tempfile::TempDir;
use tokio::process::Command;
use yubihelper::agent::{self, Agent, Refuse, Settings};
use yubihelper::consent;
use yubihelper::i18n::Lang;
use yubihelper::pin::{Pin, PinEntry};
use yubihelper::prompt::Dialog;
use yubihelper::token::{Attendant, KeyInfo, Stage, Token, TokenError, TouchPolicy};
use yubihelper::upstream::Upstream;

const KEY_COMMENT: &str = "software test key";

/// What the software token says when it asks for its PIN.
const PIN_REQUEST: &str = "Введите PIN для программного ключа.";

/// What the stand-in PIN dialog answers.
const TYPED_PIN: &str = "246810";

/// Signs in software after a pause that stands in for the touch wait.
struct SoftToken {
    key: PrivateKey,
    touch: TouchPolicy,
    /// Stands in for the time the PIN prompt stays open; zero means no prompt.
    pin_wait: Duration,
    touch_wait: Duration,
    /// Nobody touches the key: the wait ends in a refusal.
    never_touched: AtomicBool,
    /// The device takes no PIN any more.
    pin_blocked: AtomicBool,
    /// The key wants its PIN before every signature.
    asks_for_pin: AtomicBool,
    /// PINs the token was given.
    pins: std::sync::Mutex<Vec<String>>,
    /// What the key is called.
    name: std::sync::Mutex<String>,
    /// What the key is called once it has taken a PIN: the user gave it
    /// aliases in the PIN dialog.
    renamed_with_the_pin: std::sync::Mutex<Option<String>>,
    busy: AtomicBool,
    overlaps: AtomicUsize,
    signatures: AtomicUsize,
    /// How many times the token was told to forget the PIN.
    forgets: AtomicUsize,
    /// The user said that this key may sign without a touch unasked.
    accepted: AtomicBool,
    /// How many times the token was told so.
    accepts: AtomicUsize,
    /// PINs the token was given with such a word in a terminal.
    accept_pins: std::sync::Mutex<Vec<String>>,
}

/// For how many days the stand-in token keeps the user's "do not ask me
/// again". Not the default of the program, to tell the two apart.
const ACCEPTANCE_DAYS: u32 = 30;

impl Token for SoftToken {
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
        Ok(vec![KeyInfo {
            key: self.key.public_key().key_data().clone(),
            comment: self.name.lock().unwrap().clone(),
            touch: self.touch,
        }])
    }

    fn sign(
        &self,
        key: &KeyData,
        data: &[u8],
        _flags: u32,
        attendant: &mut dyn Attendant,
    ) -> Result<Signature, TokenError> {
        if key != self.key.public_key().key_data() {
            return Err(TokenError::UnknownKey);
        }
        if self.pin_blocked.load(Ordering::SeqCst) {
            return Err(TokenError::PinBlocked);
        }
        if self.busy.swap(true, Ordering::SeqCst) {
            self.overlaps.fetch_add(1, Ordering::SeqCst);
        }
        if self.asks_for_pin.load(Ordering::SeqCst) {
            let pin = attendant.pin(PIN_REQUEST, None).inspect_err(|_| {
                self.busy.store(false, Ordering::SeqCst);
            })?;
            self.pins.lock().unwrap().push(pin.to_string());
            if let Some(name) = self.renamed_with_the_pin.lock().unwrap().clone() {
                *self.name.lock().unwrap() = name;
            }
        }
        let pin_accepted = self.pin_wait.is_zero() || {
            std::thread::sleep(self.pin_wait);
            attendant.proceed(Stage::Pin)
        };
        let result = if pin_accepted && attendant.proceed(Stage::Touch) {
            std::thread::sleep(self.touch_wait);
            if self.never_touched.load(Ordering::SeqCst) {
                self.busy.store(false, Ordering::SeqCst);
                return Err(TokenError::NotTouched);
            }
            self.signatures.fetch_add(1, Ordering::SeqCst);
            // The user's "do not ask me again" comes with the signature.
            if attendant.accepts_untouched() {
                self.accepts.fetch_add(1, Ordering::SeqCst);
                self.accepted.store(true, Ordering::SeqCst);
            }
            self.key
                .try_sign(data)
                .map_err(|e| TokenError::Device(e.to_string()))
        } else {
            Err(TokenError::Abandoned)
        };
        self.busy.store(false, Ordering::SeqCst);
        result
    }

    fn forget(&self) {
        self.forgets.fetch_add(1, Ordering::SeqCst);
    }

    fn asks_before(&self, _key: &KeyData) -> bool {
        self.touch.signs_untouched() && !self.accepted.load(Ordering::SeqCst)
    }

    fn acceptance_days(&self) -> u32 {
        ACCEPTANCE_DAYS
    }

    fn accept_with_pin(&self, key: &KeyData, pin: &Pin) -> Result<(), TokenError> {
        if key != self.key.public_key().key_data() {
            return Err(TokenError::UnknownKey);
        }
        self.accept_pins.lock().unwrap().push(pin.to_string());
        if pin.as_str() != TYPED_PIN {
            return Err(TokenError::Device("wrong PIN, 2 tries left".into()));
        }
        self.accepts.fetch_add(1, Ordering::SeqCst);
        self.accepted.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// What the stand-in dialog does once it is on screen.
#[derive(Clone, Copy)]
enum DialogBehaviour {
    /// Stays until closed by the agent.
    Stay,
    /// The user dismisses it after half a second.
    Dismiss,
    /// The user dismisses the touch dialog after half a second and leaves
    /// every other window open.
    DismissTouch,
    /// Fails to start.
    Broken,
}

struct Harness {
    dir: TempDir,
    socket: PathBuf,
    token: Arc<SoftToken>,
    agent: Arc<Agent>,
}

impl Harness {
    async fn start(touch: TouchPolicy, touch_wait: Duration, behaviour: DialogBehaviour) -> Self {
        Self::start_with_pin(Duration::ZERO, touch, touch_wait, behaviour).await
    }

    async fn start_with_pin(
        pin_wait: Duration,
        touch: TouchPolicy,
        touch_wait: Duration,
        behaviour: DialogBehaviour,
    ) -> Self {
        // What an agent without a configuration file does.
        let refuse = vec![Refuse::NoDialog];
        Self::start_with(pin_wait, touch, touch_wait, behaviour, refuse, true).await
    }

    /// `refuse` is the policy of the agent; without `with_dialog` the user
    /// has turned the touch dialog off.
    async fn start_with(
        pin_wait: Duration,
        touch: TouchPolicy,
        touch_wait: Duration,
        behaviour: DialogBehaviour,
        refuse: Vec<Refuse>,
        with_dialog: bool,
    ) -> Self {
        Self::start_full(
            pin_wait,
            touch,
            touch_wait,
            behaviour,
            refuse,
            with_dialog,
            false,
        )
        .await
    }

    /// An agent that can ask the user a question, as the real one can: the
    /// stand-in for that dialog writes its text to `asked.<pid>` and what
    /// `YKH_ACCEPT` said to `asked-accept.<pid>`. It ends with the status
    /// the file `answer` holds, zero without the file; `stay` in the file
    /// keeps it open.
    async fn start_asking(touch: TouchPolicy, touch_wait: Duration, refuse: Vec<Refuse>) -> Self {
        Self::start_full(
            Duration::ZERO,
            touch,
            touch_wait,
            DialogBehaviour::Stay,
            refuse,
            true,
            true,
        )
        .await
    }

    async fn start_full(
        pin_wait: Duration,
        touch: TouchPolicy,
        touch_wait: Duration,
        behaviour: DialogBehaviour,
        refuse: Vec<Refuse>,
        with_dialog: bool,
        asking: bool,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);

        run(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f"])
            .arg(path("key")))
        .await
        .expect("generating the test key");
        let token = Arc::new(SoftToken {
            key: PrivateKey::read_openssh_file(&path("key")).unwrap(),
            touch,
            pin_wait,
            touch_wait,
            never_touched: AtomicBool::new(false),
            pin_blocked: AtomicBool::new(false),
            asks_for_pin: AtomicBool::new(false),
            pins: std::sync::Mutex::new(Vec::new()),
            name: std::sync::Mutex::new(KEY_COMMENT.to_string()),
            renamed_with_the_pin: std::sync::Mutex::new(None),
            busy: AtomicBool::new(false),
            overlaps: AtomicUsize::new(0),
            signatures: AtomicUsize::new(0),
            forgets: AtomicUsize::new(0),
            accepted: AtomicBool::new(false),
            accepts: AtomicUsize::new(0),
            accept_pins: std::sync::Mutex::new(Vec::new()),
        });
        // From here on the private key exists only inside the token.
        std::fs::remove_file(path("key")).unwrap();

        // Each run of the dialog writes its text to `shown.<pid>`.
        let ending = match behaviour {
            DialogBehaviour::Stay => "exec sleep 60",
            DialogBehaviour::Dismiss => "sleep 0.5; exit 0",
            DialogBehaviour::DismissTouch => {
                "case \"$YKH_TEXT\" in Коснись*) sleep 0.5; exit 0;; esac; exec sleep 60"
            }
            DialogBehaviour::Broken => "exit 3",
        };
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{dir}/shown.'$$\n\
             printf '%s %s' \"$YKH_TOUCH_TOTAL_MS\" \"$YKH_TOUCH_LEFT_MS\" > '{dir}/time.'$$\n\
             {ending}\n",
            dir = dir.path().display()
        );
        std::fs::write(path("dialog"), script).unwrap();
        std::fs::set_permissions(path("dialog"), std::fs::Permissions::from_mode(0o755)).unwrap();

        // The stand-in PIN dialog records its text in `pin-shown.<pid>` and
        // answers at once, unless the file `pin-stay` tells it to stay open.
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{dir}/pin-shown.'$$\n\
             if [ -e '{dir}/pin-stay' ]; then exec sleep 60; fi\necho {TYPED_PIN}\n",
            dir = dir.path().display()
        );
        std::fs::write(path("pin-dialog"), script).unwrap();
        std::fs::set_permissions(path("pin-dialog"), std::fs::Permissions::from_mode(0o755))
            .unwrap();

        let settings = Settings {
            refuse,
            dialog: Dialog::new(vec![path("dialog").to_string_lossy().into_owned()])
                .filter(|_| with_dialog),
            pin: PinEntry::Program(vec![path("pin-dialog").to_string_lossy().into_owned()]),
            touch_delay: Duration::from_millis(100),
            known_hosts: vec![path("known_hosts")],
            resolve_with_ssh: false,
            // The texts these tests look for are the Russian ones.
            lang: Lang::Ru,
        };
        let socket = path("agent.sock");
        let listener = agent::bind(&socket).unwrap();
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{dir}/asked.'$$\n\
             printf '%s' \"$YKH_ACCEPT\" > '{dir}/asked-accept.'$$\n\
             answer=$(cat '{dir}/answer' 2>/dev/null || echo 0)\n\
             if [ \"$answer\" = stay ]; then exec sleep 60; fi\nexit \"$answer\"\n",
            dir = dir.path().display()
        );
        std::fs::write(path("question"), script).unwrap();
        std::fs::set_permissions(path("question"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let upstream = Upstream {
            dialog: Dialog::new(vec![
                "/bin/sh".to_string(),
                path("question").to_string_lossy().into_owned(),
            ])
            .filter(|_| asking),
            ..Upstream::off()
        };
        let agent = Agent::with_upstream(token.clone(), settings, upstream);
        tokio::spawn(agent.clone().serve(listener));
        Self {
            dir,
            socket,
            token,
            agent,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env("SSH_AUTH_SOCK", &self.socket)
            .current_dir(self.dir.path())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// `ssh-keygen -Y sign` over the agent; the signature lands next to the file.
    fn sign_command(&self, file: &str) -> Command {
        std::fs::write(self.path(file), format!("content of {file}")).unwrap();
        let mut command = self.command("ssh-keygen");
        command.args(["-Y", "sign", "-n", "test", "-f", "key.pub", file]);
        command
    }

    async fn signature_is_valid(&self, file: &str) -> bool {
        let mut command = self.command("ssh-keygen");
        command
            .args([
                "-Y",
                "check-novalidate",
                "-n",
                "test",
                "-f",
                "key.pub",
                "-s",
            ])
            .arg(format!("{file}.sig"))
            .stdin(std::fs::File::open(self.path(file)).unwrap());
        run(&mut command).await.is_ok()
    }

    /// Texts and process ids of the dialogs shown so far.
    fn dialogs(&self) -> Vec<(u32, String)> {
        self.records("shown.")
    }

    /// Texts and process ids of the questions asked so far.
    fn questions(&self) -> Vec<(u32, String)> {
        self.records("asked.")
    }

    /// What the files `<prefix><pid>` hold, by the process that wrote them.
    fn records(&self, prefix: &str) -> Vec<(u32, String)> {
        let mut shown: Vec<_> = std::fs::read_dir(self.dir.path())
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
        shown.sort();
        shown
    }

    /// How the stand-in for the question answers from now on.
    fn answer(&self, status: &str) {
        std::fs::write(self.path("answer"), status).unwrap();
    }
}

/// Runs a command to completion; `Err` carries what it printed.
async fn run(command: &mut Command) -> Result<String, String> {
    let output = command
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if output.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
}

#[cfg(target_os = "linux")]
fn process_is_alive(pid: u32) -> bool {
    // A killed child that the agent has not reaped yet is a zombie, state `Z`.
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        !stat
            .rsplit(')')
            .next()
            .unwrap_or("")
            .trim_start()
            .starts_with('Z')
    })
}

/// Without `/proc`: `ps` prints the state of the process, nothing if it is
/// gone, and a state that starts with `Z` for a zombie.
#[cfg(not(target_os = "linux"))]
fn process_is_alive(pid: u32) -> bool {
    let output = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("running ps");
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    !state.is_empty() && !state.starts_with('Z')
}

async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_are_listed() {
    let harness = Harness::start(TouchPolicy::Always, Duration::ZERO, DialogBehaviour::Stay).await;
    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    let expected = harness.token.key.public_key().to_openssh().unwrap();
    assert_eq!(listed.trim(), expected);
    assert!(listed.contains(KEY_COMMENT));
}

#[tokio::test(flavor = "multi_thread")]
async fn touch_delivers_the_signature_and_closes_the_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(700),
        DialogBehaviour::Stay,
    )
    .await;
    run(harness
        .command("ssh-add")
        .arg("-L")
        .stdout(std::fs::File::create(harness.path("key.pub")).unwrap()))
    .await
    .ok();
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1, "exactly one dialog per signature");
    let (pid, text) = &dialogs[0];
    assert!(text.contains("Коснись ключа"), "{text}");
    assert!(
        text.contains("ssh-keygen -Y sign"),
        "the client is named: {text}"
    );
    assert!(
        text.contains("namespace «test»"),
        "the purpose is named: {text}"
    );
    assert!(text.contains(KEY_COMMENT), "the key is named: {text}");
    eventually("the dialog is closed", || !process_is_alive(*pid)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dismissing_the_dialog_refuses_the_client_at_once() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_secs(3),
        DialogBehaviour::Dismiss,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let started = Instant::now();
    let refused = run(&mut harness.sign_command("message")).await;
    let took = started.elapsed();
    assert!(refused.is_err(), "the client must not get a signature");
    assert!(
        took < Duration::from_millis(2500),
        "refused without waiting for the touch timeout, took {took:?}"
    );
    assert!(!harness.path("message.sig").exists());

    // The simulated key is "touched" after the cancellation: the token does
    // produce a signature, and it must reach nobody.
    eventually("the abandoned operation finishes", || {
        harness.token.signatures.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(!harness.path("message.sig").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn client_hanging_up_closes_the_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_secs(3),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let mut client = harness
        .sign_command("message")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    eventually("the dialog is shown", || harness.dialogs().len() == 1).await;
    let pid = harness.dialogs()[0].0;
    assert!(process_is_alive(pid));

    client.kill().await.unwrap();
    eventually("the dialog is closed", || !process_is_alive(pid)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dialog_that_fails_to_start_does_not_block_signing() {
    // With a policy that does not require the dialog.
    let harness = Harness::start_with(
        Duration::ZERO,
        TouchPolicy::Always,
        Duration::from_millis(600),
        DialogBehaviour::Broken,
        Vec::new(),
        true,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);
    assert_eq!(
        harness.dialogs().len(),
        2,
        "the dialog is tried once more, then given up"
    );
}

/// The dialog is what tells the user whose request the key blinks for. By
/// default a signature that would be made without it is not handed out.
#[tokio::test(flavor = "multi_thread")]
async fn required_dialog_that_cannot_be_shown_refuses_the_request() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(600),
        DialogBehaviour::Broken,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let started = Instant::now();
    run(&mut harness.sign_command("message"))
        .await
        .expect_err("the request is refused");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "refused without waiting for the key: {:?}",
        started.elapsed()
    );
    assert!(!harness.path("message.sig").exists());
    assert_eq!(
        harness.dialogs().len(),
        2,
        "the dialog is tried once more before the request is refused"
    );

    // The key was waiting already and cannot be stopped: it comes to its
    // end by itself, and the signature it makes goes nowhere.
    eventually("the key finishes the abandoned operation", || {
        harness.token.signatures.load(Ordering::SeqCst) == 1
    })
    .await;
}

/// `command = []` in the configuration: no dialog is wanted, none is missing.
#[tokio::test(flavor = "multi_thread")]
async fn dialog_that_is_turned_off_is_not_required() {
    let harness = Harness::start_with(
        Duration::ZERO,
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
        vec![Refuse::NoDialog],
        false,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);
    assert!(harness.dialogs().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn request_abandoned_during_pin_entry_never_reaches_the_key() {
    let harness = Harness::start_with_pin(
        Duration::from_millis(800),
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let mut client = harness
        .sign_command("message")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    eventually("the token is asked", || {
        harness.token.busy.load(Ordering::SeqCst)
    })
    .await;
    client.kill().await.unwrap();

    // The "PIN prompt" closes after the client is gone: the token must stop there.
    eventually("the token is released", || {
        !harness.token.busy.load(Ordering::SeqCst)
    })
    .await;
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert!(harness.dialogs().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn key_without_touch_shows_no_dialog() {
    let harness = Harness::start(
        TouchPolicy::Never,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.dialogs().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_touch_policy_shows_the_dialog_only_when_signing_is_slow() {
    let fast = Harness::start(TouchPolicy::Unknown, Duration::ZERO, DialogBehaviour::Stay).await;
    std::fs::write(
        fast.path("key.pub"),
        fast.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();
    run(&mut fast.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(
        fast.dialogs().is_empty(),
        "an instant signature needs no dialog"
    );

    let slow = Harness::start(
        TouchPolicy::Unknown,
        Duration::from_millis(700),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        slow.path("key.pub"),
        slow.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();
    run(&mut slow.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert_eq!(
        slow.dialogs().len(),
        1,
        "a signature that waits gets a dialog"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn signatures_are_made_one_at_a_time() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(500),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let mut first = harness.sign_command("first");
    let mut second = harness.sign_command("second");
    let (a, b) = tokio::join!(run(&mut first), run(&mut second));
    a.expect("first signature");
    b.expect("second signature");
    assert!(harness.signature_is_valid("first").await);
    assert!(harness.signature_is_valid("second").await);
    assert_eq!(harness.token.overlaps.load(Ordering::SeqCst), 0);
    assert_eq!(harness.dialogs().len(), 2);
}

/// A throwaway `sshd` that accepts the test key, for login scenarios.
struct Server {
    port: u16,
    _process: tokio::process::Child,
}

impl Server {
    async fn start(harness: &Harness) -> Option<Self> {
        let sshd = Path::new("/usr/sbin/sshd");
        if !sshd.exists() {
            eprintln!("SKIPPED: {} is not installed", sshd.display());
            return None;
        }
        let dir = harness.dir.path().display();
        run(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(harness.path("host_key")))
        .await
        .unwrap();
        std::fs::write(
            harness.path("authorized_keys"),
            harness.token.key.public_key().to_openssh().unwrap(),
        )
        .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        std::fs::write(
            harness.path("sshd_config"),
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {dir}/host_key\n\
                 AuthorizedKeysFile {dir}/authorized_keys\nStrictModes no\nUsePAM no\n\
                 PidFile {dir}/sshd.pid\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            ),
        )
        .unwrap();
        // Everything the client needs is in a config file: the process that
        // `-J` starts for the jump host inherits `-F` but not `-o` options.
        std::fs::write(
            harness.path("ssh_config"),
            format!(
                "Host *\n  IdentityAgent {}\n  UserKnownHostsFile {dir}/known_hosts\n\
                 \x20 GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking accept-new\n\
                 \x20 HashKnownHosts yes\n  BatchMode yes\n  PreferredAuthentications publickey\n\
                 \x20 IdentityFile none\n  LogLevel ERROR\n",
                harness.socket.display()
            ),
        )
        .unwrap();
        let process = Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(harness.path("sshd_config"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let address = format!("127.0.0.1:{port}");
        eventually("sshd accepts connections", || {
            std::net::TcpStream::connect(&address).is_ok()
        })
        .await;
        Some(Self {
            port,
            _process: process,
        })
    }
}

fn current_user() -> String {
    std::env::var("USER").expect("USER is set")
}

#[tokio::test(flavor = "multi_thread")]
async fn login_dialog_names_the_user_and_the_verified_host() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();

    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-p",
        &port,
        "localhost",
        "echo",
        "logged-in",
    ]))
    .await
    .expect("login succeeds");
    assert!(output.contains("logged-in"), "{output}");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1);
    let text = &dialogs[0].1;
    // `known_hosts` is hashed here: the name can only come from confirming
    // the command line against the hash.
    let expected = format!("Куда: {}@[localhost]:{port}", current_user());
    assert!(
        text.contains(&expected),
        "expected {expected:?} in:\n{text}"
    );
    assert!(text.contains("есть в known_hosts"), "{text}");
    assert!(!text.contains("хост назван клиентом"), "{text}");
    assert!(
        text.contains(&format!("Кто:  ssh -F ssh_config -p {port} localhost")),
        "{text}"
    );
    // No warning lines; the ancestors' command lines are not ours to judge.
    let warnings: Vec<&str> = text
        .lines()
        .filter(|line| line.trim_start().starts_with("ВНИМАНИЕ"))
        .collect();
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_through_a_jump_host_asks_twice_and_needs_no_clicks() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();

    // The same server plays both roles under two names.
    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-J",
        &format!("localhost:{port}"),
        "-p",
        &port,
        "127.0.0.1",
        "echo",
        "logged-in",
    ]))
    .await
    .expect("login through the jump host succeeds");
    assert!(output.contains("logged-in"), "{output}");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2, "one dialog per hop");
    let user = current_user();
    let texts: Vec<&str> = dialogs.iter().map(|(_, text)| text.as_str()).collect();
    assert!(
        texts
            .iter()
            .any(|t| t.contains(&format!("Куда: {user}@[localhost]:{port}"))),
        "a dialog for the jump host: {texts:#?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains(&format!("Куда: {user}@[127.0.0.1]:{port}"))),
        "a dialog for the destination: {texts:#?}"
    );
    for (pid, _) in &dialogs {
        eventually("the dialog is closed", || !process_is_alive(*pid)).await;
    }
    assert_eq!(harness.token.overlaps.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn host_missing_from_known_hosts_is_called_out() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();

    // The client accepts the host key without recording it anywhere.
    run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "StrictHostKeyChecking=no",
        "-p",
        &port,
        "localhost",
        "true",
    ]))
    .await
    .expect("login succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1);
    let text = &dialogs[0].1;
    assert!(text.contains("<неизвестный хост>"), "{text}");
    assert!(text.contains("ВНИМАНИЕ: host key"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_certificate_of_a_trusted_authority_names_the_host() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    // Reuse the server setup for its keys and configuration files.
    let Some(_plain) = Server::start(&harness).await else {
        return;
    };
    // Issue a certificate for the host key and start a server that presents it.
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(harness.path("ca")))
    .await
    .unwrap();
    run(harness.command("ssh-keygen").args([
        "-q",
        "-s",
        "ca",
        "-h",
        "-I",
        "test-host",
        "-n",
        "localhost,db.example.com",
        "host_key.pub",
    ]))
    .await
    .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = harness.dir.path().display().to_string();
    let config = std::fs::read_to_string(harness.path("sshd_config")).unwrap();
    let config = config
        .lines()
        .filter(|line| !line.starts_with("Port ") && !line.starts_with("PidFile "))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(
        harness.path("sshd_cert_config"),
        format!(
            "{config}\nPort {port}\nPidFile {dir}/sshd-cert.pid\n\
             HostCertificate {dir}/host_key-cert.pub\n"
        ),
    )
    .unwrap();
    let _server = Command::new("/usr/sbin/sshd")
        .args(["-D", "-e", "-f"])
        .arg(harness.path("sshd_cert_config"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let address = format!("127.0.0.1:{port}");
    eventually("sshd accepts connections", || {
        std::net::TcpStream::connect(&address).is_ok()
    })
    .await;

    // The client trusts the authority, not the host key itself.
    let ca = std::fs::read_to_string(harness.path("ca.pub")).unwrap();
    std::fs::write(
        harness.path("known_hosts"),
        format!("@cert-authority * {ca}"),
    )
    .unwrap();

    let port = port.to_string();
    run(harness
        .command("ssh")
        .args(["-F", "ssh_config", "-p", &port, "localhost", "true"]))
    .await
    .expect("login succeeds");

    let text = only_dialog(&harness);
    let expected = format!("Куда: {}@localhost, db.example.com", current_user());
    assert!(
        text.contains(&expected),
        "expected {expected:?} in:\n{text}"
    );
    assert!(
        text.contains("сертификат хоста подписан доверенным CA SHA256:"),
        "{text}"
    );
    assert!(!text.contains("хост назван клиентом"), "{text}");
}

/// Speaks the agent protocol directly, to say things no honest client says.
struct RawClient {
    stream: tokio::net::UnixStream,
}

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_EXTENSION: u8 = 27;
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn key_blob(key: &KeyData) -> Vec<u8> {
    use ssh_agent_lib::ssh_encoding::Encode;
    let mut blob = Vec::new();
    key.encode(&mut blob).unwrap();
    blob
}

/// A session announcement for `host`, signed with `signer` as a server would.
fn bind_message(
    host: &PrivateKey,
    signer: &PrivateKey,
    session_id: &[u8],
    forwarding: bool,
) -> Vec<u8> {
    use ssh_agent_lib::ssh_encoding::Encode;
    let signature: Signature = signer.try_sign(session_id).unwrap();
    let mut signature_blob = Vec::new();
    signature.encode(&mut signature_blob).unwrap();

    let mut message = vec![SSH_AGENTC_EXTENSION];
    put_string(&mut message, b"session-bind@openssh.com");
    put_string(&mut message, &key_blob(host.public_key().key_data()));
    put_string(&mut message, session_id);
    put_string(&mut message, &signature_blob);
    message.push(forwarding as u8);
    message
}

impl RawClient {
    async fn connect(harness: &Harness) -> Self {
        Self {
            stream: tokio::net::UnixStream::connect(&harness.socket)
                .await
                .unwrap(),
        }
    }

    /// Sends one message and returns the type of the reply.
    async fn request(&mut self, message: &[u8]) -> u8 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut frame = Vec::new();
        put_string(&mut frame, message);
        self.stream.write_all(&frame).await.unwrap();
        let len = self.stream.read_u32().await.unwrap() as usize;
        let mut reply = vec![0; len];
        self.stream.read_exact(&mut reply).await.unwrap();
        reply[0]
    }

    async fn bind(&mut self, host: &PrivateKey, session_id: &[u8], forwarding: bool) -> u8 {
        self.request(&bind_message(host, host, session_id, forwarding))
            .await
    }

    /// Asks for a login signature; `host` makes it a host-bound request.
    async fn sign_login(
        &mut self,
        harness: &Harness,
        session_id: &[u8],
        host: Option<&PrivateKey>,
    ) -> u8 {
        let key = key_blob(harness.token.key.public_key().key_data());
        let method: &[u8] = match host {
            Some(_) => b"publickey-hostbound-v00@openssh.com",
            None => b"publickey",
        };
        let mut data = Vec::new();
        put_string(&mut data, session_id);
        data.push(SSH_MSG_USERAUTH_REQUEST);
        put_string(&mut data, b"root");
        put_string(&mut data, b"ssh-connection");
        put_string(&mut data, method);
        data.push(1);
        put_string(&mut data, b"ssh-ed25519");
        put_string(&mut data, &key);
        if let Some(host) = host {
            put_string(&mut data, &key_blob(host.public_key().key_data()));
        }

        let mut message = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut message, &key);
        put_string(&mut message, &data);
        message.extend_from_slice(&0u32.to_be_bytes());
        self.request(&message).await
    }
}

/// A host the user trusts: its key is in `known_hosts` under `name`.
async fn trusted_host(harness: &Harness, name: &str) -> PrivateKey {
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(harness.path(name)))
    .await
    .unwrap();
    let public = std::fs::read_to_string(harness.path(&format!("{name}.pub"))).unwrap();
    let mut known = std::fs::read_to_string(harness.path("known_hosts")).unwrap_or_default();
    known.push_str(&format!("{name} {public}"));
    std::fs::write(harness.path("known_hosts"), known).unwrap();
    PrivateKey::read_openssh_file(&harness.path(name)).unwrap()
}

fn only_dialog(harness: &Harness) -> String {
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1, "{dialogs:#?}");
    dialogs[0].1.clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_login_without_host_in_the_signature_is_marked_as_client_claim() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await;
    let server = trusted_host(&harness, "db.example.com").await;
    let mut client = RawClient::connect(&harness).await;

    assert_eq!(
        client.bind(&server, b"session-1", false).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.sign_login(&harness, b"session-1", None).await,
        SSH_AGENT_SIGN_RESPONSE
    );

    let text = only_dialog(&harness);
    assert!(text.contains("Куда: root@db.example.com"), "{text}");
    assert!(
        text.contains("хост назван клиентом, в самой подписи его нет"),
        "{text}"
    );
}

/// A session announcement for a host that presented `host_blob`, a key or a
/// certificate, and proved the session with `signer`.
fn bind_message_for(host_blob: &[u8], signer: &PrivateKey, session_id: &[u8]) -> Vec<u8> {
    use ssh_agent_lib::ssh_encoding::Encode;
    let signature: Signature = signer.try_sign(session_id).unwrap();
    let mut signature_blob = Vec::new();
    signature.encode(&mut signature_blob).unwrap();

    let mut message = vec![SSH_AGENTC_EXTENSION];
    put_string(&mut message, b"session-bind@openssh.com");
    put_string(&mut message, host_blob);
    put_string(&mut message, session_id);
    put_string(&mut message, &signature_blob);
    message.push(0);
    message
}

fn base64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for byte in text.bytes().filter(|b| *b != b'=') {
        let value = ALPHABET.iter().position(|a| *a == byte).unwrap() as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

/// A host whose key `name` has a certificate for `principals` from an
/// authority of its own, `name-ca`.
struct CertifiedHost {
    key: PrivateKey,
    /// The certificate as the host presents it.
    certificate: Vec<u8>,
    /// The public key of the host and of the authority, as `known_hosts` has them.
    public: String,
    authority: String,
}

async fn certified_host(harness: &Harness, name: &str, principals: &str) -> CertifiedHost {
    let authority = format!("{name}-ca");
    for file in [name, authority.as_str()] {
        run(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(harness.path(file)))
        .await
        .unwrap();
    }
    run(harness.command("ssh-keygen").args([
        "-q",
        "-s",
        &authority,
        "-h",
        "-I",
        "test-host",
        "-n",
        principals,
        &format!("{name}.pub"),
    ]))
    .await
    .unwrap();
    let read = |file: String| std::fs::read_to_string(harness.path(&file)).unwrap();
    let certificate = read(format!("{name}-cert.pub"));
    CertifiedHost {
        key: PrivateKey::read_openssh_file(&harness.path(name)).unwrap(),
        certificate: base64_decode(certificate.split_whitespace().nth(1).unwrap()),
        public: read(format!("{name}.pub")),
        authority: read(format!("{authority}.pub")),
    }
}

/// The dialog of a login that a direct client announced for `host_blob`.
async fn dialog_of_a_login_to(harness: &Harness, host_blob: &[u8], signer: &PrivateKey) -> String {
    let mut client = RawClient::connect(harness).await;
    assert_eq!(
        client
            .request(&bind_message_for(host_blob, signer, b"session-1"))
            .await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.sign_login(harness, b"session-1", None).await,
        SSH_AGENT_SIGN_RESPONSE
    );
    only_dialog(harness)
}

async fn host_trust_harness() -> Harness {
    Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await
}

/// `ssh` refuses a revoked host key even when an older line still lists it:
/// that is the key somebody may have stolen.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_host_key_is_called_out_though_known_hosts_also_lists_it() {
    let harness = host_trust_harness().await;
    let server = trusted_host(&harness, "db.example.com").await;
    let public = std::fs::read_to_string(harness.path("db.example.com.pub")).unwrap();
    let mut known = std::fs::read_to_string(harness.path("known_hosts")).unwrap();
    known.push_str(&format!("@revoked * {public}"));
    std::fs::write(harness.path("known_hosts"), known).unwrap();

    let blob = key_blob(server.public_key().key_data());
    let text = dialog_of_a_login_to(&harness, &blob, &server).await;
    let fingerprint = server.public_key().fingerprint(Default::default());
    assert!(
        text.contains(&format!("ключ {fingerprint} отозван в known_hosts")),
        "{text}"
    );
    assert!(text.contains("ВНИМАНИЕ"), "{text}");
    assert!(!text.contains("db.example.com"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_of_a_revoked_authority_names_no_host() {
    let harness = host_trust_harness().await;
    let host = certified_host(&harness, "db", "db.example.com").await;
    std::fs::write(
        harness.path("known_hosts"),
        format!("@cert-authority * {0}@revoked * {0}", host.authority),
    )
    .unwrap();

    let text = dialog_of_a_login_to(&harness, &host.certificate, &host.key).await;
    assert!(text.contains("отозван в known_hosts"), "{text}");
    assert!(text.contains("ВНИМАНИЕ"), "{text}");
    assert!(!text.contains("db.example.com"), "{text}");
}

/// An authority trusted for some hosts cannot vouch for others.
#[tokio::test(flavor = "multi_thread")]
async fn authority_names_only_the_hosts_it_is_trusted_for() {
    let harness = host_trust_harness().await;
    let host = certified_host(&harness, "db", "db.prod.example.com,db.dev.example.com").await;
    std::fs::write(
        harness.path("known_hosts"),
        format!("@cert-authority *.dev.example.com {}", host.authority),
    )
    .unwrap();

    let text = dialog_of_a_login_to(&harness, &host.certificate, &host.key).await;
    assert!(text.contains("Куда: root@db.dev.example.com\n"), "{text}");
    assert!(!text.contains("db.prod.example.com"), "{text}");
    assert!(text.contains("подписан доверенным CA SHA256:"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_for_hosts_outside_its_authority_is_not_trusted() {
    let harness = host_trust_harness().await;
    let host = certified_host(&harness, "db", "db.prod.example.com").await;
    std::fs::write(
        harness.path("known_hosts"),
        format!("@cert-authority *.dev.example.com {}", host.authority),
    )
    .unwrap();

    let text = dialog_of_a_login_to(&harness, &host.certificate, &host.key).await;
    assert!(text.contains("не прошёл проверку"), "{text}");
    assert!(text.contains("ВНИМАНИЕ"), "{text}");
    assert!(!text.contains("db.prod.example.com"), "{text}");
}

/// As `ssh` does: a certificate it has no authority for is no reason to
/// distrust a host whose key `known_hosts` lists.
#[tokio::test(flavor = "multi_thread")]
async fn host_with_a_certificate_of_an_unknown_authority_is_named_by_its_key() {
    let harness = host_trust_harness().await;
    let host = certified_host(&harness, "db", "db.internal").await;
    std::fs::write(
        harness.path("known_hosts"),
        format!("db.example.com {}", host.public),
    )
    .unwrap();

    let text = dialog_of_a_login_to(&harness, &host.certificate, &host.key).await;
    assert!(text.contains("Куда: root@db.example.com\n"), "{text}");
    assert!(text.contains("есть в known_hosts"), "{text}");
    assert!(!text.contains("ВНИМАНИЕ"), "{text}");
    assert!(!text.contains("db.internal"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarding_host_cannot_pass_itself_off_as_the_destination() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await;
    // The user forwarded the agent to `jump`, which they trust. `jump` is
    // compromised: it opened its own session to some victim server and now
    // announces that session under its own, trusted, host key.
    let jump = trusted_host(&harness, "jump.example.com").await;
    let mut client = RawClient::connect(&harness).await;
    assert_eq!(
        client.bind(&jump, b"session-to-jump", true).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.bind(&jump, b"session-to-victim", false).await,
        SSH_AGENT_SUCCESS
    );

    client
        .sign_login(&harness, b"session-to-victim", None)
        .await;

    let text = only_dialog(&harness);
    assert!(
        !text.contains("jump.example.com"),
        "the trusted name must not be shown:\n{text}"
    );
    assert!(text.contains("Куда: root@<хост не определён>"), "{text}");
    assert!(
        text.contains("ВНИМАНИЕ: клиент заявил другую сессию, чем подписывает"),
        "{text}"
    );
    assert!(
        text.contains("ВНИМАНИЕ: запрос пришёл через проброшенный агент"),
        "{text}"
    );
}

/// A request to sign `data`, which is no login and no SSH signature.
fn sign_message(harness: &Harness, data: &[u8]) -> Vec<u8> {
    let mut message = vec![SSH_AGENTC_SIGN_REQUEST];
    put_string(
        &mut message,
        &key_blob(harness.token.key.public_key().key_data()),
    );
    put_string(&mut message, data);
    message.extend_from_slice(&0u32.to_be_bytes());
    message
}

async fn harness_refusing(refuse: Vec<Refuse>) -> Harness {
    Harness::start_with(
        Duration::ZERO,
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
        refuse,
        true,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn data_that_is_no_login_and_no_signature_is_signed_unless_the_policy_refuses_it() {
    let lenient = harness_refusing(vec![Refuse::NoDialog]).await;
    let mut client = RawClient::connect(&lenient).await;
    assert_eq!(
        client.request(&sign_message(&lenient, b"anything")).await,
        SSH_AGENT_SIGN_RESPONSE
    );
    assert!(only_dialog(&lenient).contains("подпись произвольных данных, 8 байт"));

    let strict = harness_refusing(vec![Refuse::UnknownData]).await;
    let mut client = RawClient::connect(&strict).await;
    assert_eq!(
        client.request(&sign_message(&strict, b"anything")).await,
        SSH_AGENT_FAILURE
    );
    // Refused for what it is: the key was not asked, nothing was shown.
    assert!(strict.dialogs().is_empty());
    assert_eq!(strict.token.signatures.load(Ordering::SeqCst), 0);
    // A login is not that kind of data.
    let server = trusted_host(&strict, "db.example.com").await;
    assert_eq!(
        client.bind(&server, b"session-1", false).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client
            .sign_login(&strict, b"session-1", Some(&server))
            .await,
        SSH_AGENT_SIGN_RESPONSE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn login_to_an_undetermined_host_is_refused_when_the_policy_says_so() {
    let harness = harness_refusing(vec![Refuse::HostMismatch]).await;
    // As in the test above: a forwarding host announces a session of its
    // own choosing, and the signed data does not name the server.
    let jump = trusted_host(&harness, "jump.example.com").await;
    let mut client = RawClient::connect(&harness).await;
    assert_eq!(
        client.bind(&jump, b"session-to-jump", true).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.bind(&jump, b"session-to-victim", false).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client
            .sign_login(&harness, b"session-to-victim", None)
            .await,
        SSH_AGENT_FAILURE
    );
    assert!(harness.dialogs().is_empty());
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);

    // A login whose server the signed data names is served on the same
    // forwarded connection.
    assert_eq!(
        client
            .sign_login(&harness, b"session-to-victim", Some(&jump))
            .await,
        SSH_AGENT_SIGN_RESPONSE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn announced_host_must_agree_with_the_signed_one() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await;
    let trusted = trusted_host(&harness, "db.example.com").await;
    let other = trusted_host(&harness, "other.example.com").await;
    let mut client = RawClient::connect(&harness).await;

    // The announcement names one host, the data to be signed another.
    assert_eq!(
        client.bind(&trusted, b"session-1", false).await,
        SSH_AGENT_SUCCESS
    );
    client
        .sign_login(&harness, b"session-1", Some(&other))
        .await;

    let text = only_dialog(&harness);
    assert!(!text.contains("example.com"), "{text}");
    assert!(text.contains("Куда: root@<хост не определён>"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_or_misplaced_session_binds_are_refused() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await;
    let server = trusted_host(&harness, "db.example.com").await;
    let impostor = trusted_host(&harness, "other.example.com").await;

    // A signature made by another key does not bind the session.
    let mut client = RawClient::connect(&harness).await;
    let forged = bind_message(&server, &impostor, b"session-1", false);
    assert_eq!(client.request(&forged).await, SSH_AGENT_FAILURE);

    // A connection bound for authentication cannot be bound again.
    let mut client = RawClient::connect(&harness).await;
    assert_eq!(
        client.bind(&server, b"session-1", false).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.bind(&server, b"session-2", false).await,
        SSH_AGENT_FAILURE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dialog_states_the_touch_timeout_and_learns_the_real_one() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(1300),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    // Nobody touches the key: the request fails when the key gives up.
    harness.token.never_touched.store(true, Ordering::SeqCst);
    assert!(run(&mut harness.sign_command("first")).await.is_err());
    harness.token.never_touched.store(false, Ordering::SeqCst);
    run(&mut harness.sign_command("second"))
        .await
        .expect("signing succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2);
    let stated: Vec<bool> = ["На касание около 15 с.", "На касание около 1 с."]
        .iter()
        .map(|line| {
            dialogs
                .iter()
                .filter(|(_, text)| text.contains(line))
                .count()
                == 1
        })
        .collect();
    assert_eq!(
        stated,
        [true, true],
        "the documented timeout first, the observed one afterwards: {dialogs:#?}"
    );
    for (_, text) in &dialogs {
        assert!(text.contains("После «Отмены» ключ занят"), "{text}");
    }
}

/// Adds the mark helper to the client configuration, the way a user would
/// in `~/.ssh/config`. `ending` is appended to the command line.
fn configure_marks(harness: &Harness, ending: &str) {
    std::fs::write(harness.path("empty.toml"), "").unwrap();
    let mut config = std::fs::read_to_string(harness.path("ssh_config")).unwrap();
    config.push_str(&format!(
        "Match exec \"{} --config {} tag --always --socket {} %h{ending}\"\n",
        env!("CARGO_BIN_EXE_yubihelper"),
        harness.path("empty.toml").display(),
        harness.socket.display(),
    ));
    std::fs::write(harness.path("ssh_config"), config).unwrap();
}

/// Marks that `ssh` printed, each with the label that followed it.
fn printed_marks(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|line| line.strip_prefix("yubihelper: "))
        .map(|rest| {
            let (mark, label) = rest.split_once("  ").expect("a mark and a label");
            (mark.to_string(), label.to_string())
        })
        .collect()
}

fn assert_is_a_mark(mark: &str) {
    let emoji: Vec<&str> = mark.split(' ').collect();
    assert_eq!(emoji.len(), 3, "{mark:?}");
    for one in emoji {
        let mut chars = one.chars();
        let known = chars
            .next()
            .is_some_and(|c| yubihelper::tags::ALPHABET.contains(&c));
        assert!(known && chars.next().is_none(), "{mark:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mark_printed_by_ssh_is_shown_in_its_dialog_and_in_no_other() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    // Nobody has asked for a mark yet: dialogs do not mention marks.
    run(&mut harness.sign_command("before"))
        .await
        .expect("signing succeeds");
    assert!(!only_dialog(&harness).contains("Метка"));

    configure_marks(&harness, "");
    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-p",
        &port,
        "localhost",
        "echo",
        "logged-in",
    ]))
    .await
    .expect("login succeeds");
    assert!(output.contains("logged-in"), "{output}");
    let printed = printed_marks(&output);
    assert_eq!(printed.len(), 1, "one mark per ssh process: {output}");
    let (mark, label) = &printed[0];
    assert_is_a_mark(mark);
    assert_eq!(label, "localhost");

    // A request from a program that showed no mark says so.
    run(&mut harness.sign_command("after"))
        .await
        .expect("signing succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 3);
    let with_mark: Vec<&String> = dialogs
        .iter()
        .map(|(_, text)| text)
        .filter(|text| text.contains(&format!("Метка: {mark}\n")))
        .collect();
    assert_eq!(with_mark.len(), 1, "{dialogs:#?}");
    assert!(
        with_mark[0].contains("Куда: "),
        "the login dialog: {dialogs:#?}"
    );
    let without: Vec<&String> = dialogs
        .iter()
        .map(|(_, text)| text)
        .filter(|text| text.contains("Метка: нет"))
        .collect();
    assert_eq!(without.len(), 1, "{dialogs:#?}");
    assert!(without[0].contains("namespace «test»"), "{dialogs:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_hop_of_a_jump_has_its_own_mark() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();
    // The shell cannot replace itself with the helper here: it stays as the
    // helper's parent, between it and ssh.
    configure_marks(&harness, "; true");

    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-J",
        &format!("localhost:{port}"),
        "-p",
        &port,
        "127.0.0.1",
        "echo",
        "logged-in",
    ]))
    .await
    .expect("login through the jump host succeeds");
    assert!(output.contains("logged-in"), "{output}");

    let printed = printed_marks(&output);
    assert_eq!(printed.len(), 2, "one mark per ssh process: {output}");
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2);
    let user = current_user();
    for (mark, host) in &printed {
        assert_is_a_mark(mark);
        let dialog = dialogs
            .iter()
            .map(|(_, text)| text)
            .find(|text| text.contains(&format!("Куда: {user}@[{host}]:{port}")))
            .unwrap_or_else(|| panic!("a dialog for {host}: {dialogs:#?}"));
        assert!(
            dialog.contains(&format!("Метка: {mark}\n")),
            "the dialog for {host} shows the mark printed for {host}: {mark}\n{dialog}"
        );
    }
}

/// Texts and process ids of the PIN dialogs shown so far.
fn pin_dialogs(harness: &Harness) -> Vec<(u32, String)> {
    std::fs::read_dir(harness.dir.path())
        .unwrap()
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let pid = path
                .file_name()?
                .to_str()?
                .strip_prefix("pin-shown.")?
                .parse()
                .ok()?;
            Some((pid, std::fs::read_to_string(path).ok()?))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn pin_dialog_says_what_the_pin_is_for_and_its_answer_reaches_the_key() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("letter"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("letter").await);

    assert_eq!(*harness.token.pins.lock().unwrap(), [TYPED_PIN]);
    let dialogs = pin_dialogs(&harness);
    assert_eq!(dialogs.len(), 1);
    let text = &dialogs[0].1;
    // What the key asks, then the same facts as in the touch dialog.
    assert!(text.starts_with(&format!("{PIN_REQUEST}\n\n")), "{text}");
    assert!(text.contains("Кто:  ssh-keygen -Y sign"), "{text}");
    assert!(
        text.contains("Что:  подпись данных, namespace «test»"),
        "{text}"
    );
    assert!(text.contains(&format!("Ключ: {KEY_COMMENT}")), "{text}");
    assert!(!text.contains("Коснись ключа"), "{text}");
    // The touch dialog comes after the PIN, not together with it.
    assert_eq!(harness.dialogs().len(), 1);
}

/// Nothing makes a key stop waiting for the touch of a cancelled request,
/// so the next request waits for the key. A window says so meanwhile, and
/// the request goes on when the key is free.
#[tokio::test(flavor = "multi_thread")]
async fn request_that_waits_for_a_busy_key_says_so_and_goes_on() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_secs(3),
        DialogBehaviour::DismissTouch,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("first"))
        .await
        .expect_err("dismissed");
    assert_eq!(harness.dialogs().len(), 1);
    let second = {
        let mut command = harness.sign_command("second");
        tokio::spawn(async move { run(&mut command).await })
    };

    eventually("the window about the busy key is shown", || {
        harness.dialogs().len() == 2
    })
    .await;
    let dialogs = harness.dialogs();
    let (pid, text) = dialogs
        .iter()
        .find(|(_, text)| text.contains("ещё занят"))
        .expect("the window about the busy key");
    let heading = text.lines().next().unwrap();
    assert!(heading.contains("Не касайся"), "{text}");
    assert!(!text.contains("Коснись"), "it asks for no touch: {text}");
    // The facts are those of the request that waits.
    assert!(text.contains("second"), "{text}");
    // It counts down what is left of the wait of the key.
    let told = std::fs::read_to_string(harness.path(&format!("time.{pid}"))).unwrap();
    let (total, left) = told.split_once(' ').expect("two numbers");
    let (total, left): (u64, u64) = (total.parse().unwrap(), left.parse().unwrap());
    assert_eq!(total, 15_000);
    assert!(left < total && left > 10_000, "{left}");
    assert_eq!(harness.token.overlaps.load(Ordering::SeqCst), 0);

    // The key is free: the window goes, the request gets its touch dialog.
    eventually("the window is closed", || !process_is_alive(*pid)).await;
    eventually("the touch dialog of the second request", || {
        harness.dialogs().len() == 3
    })
    .await;
    second
        .await
        .unwrap()
        .expect_err("dismissed as the first was");
    assert_eq!(harness.token.overlaps.load(Ordering::SeqCst), 0);
}

/// Closing the window about the busy key gives up the request that waits.
#[tokio::test(flavor = "multi_thread")]
async fn closing_the_window_about_a_busy_key_gives_the_request_up() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_secs(3),
        DialogBehaviour::Dismiss,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("first"))
        .await
        .expect_err("dismissed");
    let started = Instant::now();
    run(&mut harness.sign_command("second"))
        .await
        .expect_err("given up");
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(2000),
        "refused before the key was free, took {took:?}"
    );
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2, "{dialogs:?}");
    assert!(dialogs.iter().any(|(_, text)| text.contains("ещё занят")));
    // The key was asked for the first request alone.
    eventually("the abandoned operation finishes", || {
        harness.token.signatures.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 1);
}

/// A request that finds the key free shows no such window.
#[tokio::test(flavor = "multi_thread")]
async fn free_key_shows_no_window_about_a_busy_one() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();
    for name in ["first", "second"] {
        run(&mut harness.sign_command(name))
            .await
            .expect("signing succeeds");
    }
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2);
    assert!(dialogs.iter().all(|(_, text)| !text.contains("ещё занят")));
}

/// A blocked PIN is a reason the client cannot pass on: `ssh` only says
/// that the agent refused. A window says it, with what to do.
#[tokio::test(flavor = "multi_thread")]
async fn user_is_told_when_the_pin_is_blocked() {
    let harness = Harness::start(TouchPolicy::Always, Duration::ZERO, DialogBehaviour::Stay).await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();
    harness.token.pin_blocked.store(true, Ordering::SeqCst);

    run(&mut harness.sign_command("letter"))
        .await
        .expect_err("refused");

    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert!(
        harness.token.pins.lock().unwrap().is_empty(),
        "no PIN asked"
    );
    for _ in 0..100 {
        if !harness.dialogs().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1, "one window");
    let text = &dialogs[0].1;
    let first = text.lines().next().unwrap();
    assert!(
        first.contains("PIN") && first.contains("заблокирован"),
        "{text}"
    );
    assert!(text.contains("ykman piv access unblock-pin"), "{text}");
    // It is not the touch dialog: nothing in it asks for a touch.
    assert!(!text.contains("Коснись"), "{text}");
}

/// The touch dialog is told how long the key waits in all and how much of
/// that is left, so that it can count the time down.
#[tokio::test(flavor = "multi_thread")]
async fn touch_dialog_is_told_how_long_the_key_still_waits() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();
    run(&mut harness.sign_command("letter"))
        .await
        .expect("signing succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1);
    let told = std::fs::read_to_string(harness.path(&format!("time.{}", dialogs[0].0))).unwrap();
    let (total, left) = told.split_once(' ').expect("two numbers");
    let (total, left): (u64, u64) = (total.parse().unwrap(), left.parse().unwrap());
    // A key that has not timed out yet is taken to wait fifteen seconds;
    // the text says the same.
    assert_eq!(total, 15_000);
    assert!(
        dialogs[0].1.contains("На касание около 15 с."),
        "{}",
        dialogs[0].1
    );
    // The dialog was started as soon as the key began to wait.
    assert!((10_000..=15_000).contains(&left), "{left}");
}

/// Aliases typed in the PIN dialog are in the touch dialog that follows it,
/// not only in the dialogs of later requests.
#[tokio::test(flavor = "multi_thread")]
async fn touch_dialog_after_the_pin_shows_the_name_the_key_got_with_it() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    *harness.token.renamed_with_the_pin.lock().unwrap() = Some("work: prod".to_string());
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("letter"))
        .await
        .expect("signing succeeds");

    // The PIN was asked for the key under the name it had then.
    let pin_dialogs = pin_dialogs(&harness);
    assert_eq!(pin_dialogs.len(), 1);
    assert!(
        pin_dialogs[0].1.contains(&format!("Ключ: {KEY_COMMENT}")),
        "{}",
        pin_dialogs[0].1
    );
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1);
    let text = &dialogs[0].1;
    assert!(
        text.starts_with("Коснись ключа work: prod для подписи.\n"),
        "{text}"
    );
    assert!(text.contains("Ключ: work: prod ("), "{text}");
    assert!(!text.contains(KEY_COMMENT), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn client_hanging_up_closes_the_pin_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    std::fs::write(harness.path("pin-stay"), "").unwrap();
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let mut client = harness.sign_command("letter").spawn().unwrap();
    eventually("the PIN dialog is shown", || {
        !pin_dialogs(&harness).is_empty()
    })
    .await;
    let dialog = pin_dialogs(&harness)[0].0;
    assert!(process_is_alive(dialog));

    client.kill().await.unwrap();
    eventually("the PIN dialog is closed", || !process_is_alive(dialog)).await;
    // The request is over: the next one is served, and nothing was signed
    // or even asked of the key for the abandoned one.
    std::fs::remove_file(harness.path("pin-stay")).unwrap();
    run(&mut harness.sign_command("second"))
        .await
        .expect("signing succeeds");
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 1);
    assert_eq!(
        harness.dialogs().len(),
        1,
        "one touch dialog, for the second"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_pin_dialog_refuses_the_request_without_a_touch_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    // The dialog exits the way a cancelled one does.
    std::fs::write(harness.path("pin-dialog"), "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    assert!(run(&mut harness.sign_command("letter")).await.is_err());
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert!(harness.token.pins.lock().unwrap().is_empty());
    assert!(harness.dialogs().is_empty());
}

/// The dialog of the `ssh` that a jump starts for the jump host, the one
/// with `-W`, or of the `ssh` the user ran, for the destination.
fn dialog_of_hop(dialogs: &[(u32, String)], jump_host: bool) -> &str {
    let found: Vec<&str> = dialogs
        .iter()
        .map(|(_, text)| text.as_str())
        .filter(|text| {
            let client = text.lines().find(|line| line.starts_with("Кто:")).unwrap();
            client.contains(" -W ") == jump_host
        })
        .collect();
    assert_eq!(found.len(), 1, "{dialogs:#?}");
    found[0]
}

#[tokio::test(flavor = "multi_thread")]
async fn dialog_for_a_jump_host_says_where_the_client_goes_on() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();

    // The same server plays both roles under two names.
    run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-J",
        &format!("localhost:{port}"),
        "-p",
        &port,
        "127.0.0.1",
        "true",
    ]))
    .await
    .expect("login through the jump host succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2, "one dialog per hop");
    let jump = dialog_of_hop(&dialogs, true);
    assert!(jump.contains("\n      дальше: 127.0.0.1\n"), "{jump}");
    let destination = dialog_of_hop(&dialogs, false);
    assert!(!destination.contains("дальше:"), "{destination}");
}

#[tokio::test(flavor = "multi_thread")]
async fn port_given_after_the_host_confirms_the_hashed_name() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();

    run(harness
        .command("ssh")
        .args(["-F", "ssh_config", "localhost", "-p", &port, "true"]))
    .await
    .expect("login succeeds");

    let text = only_dialog(&harness);
    let expected = format!("Куда: {}@[localhost]:{port}", current_user());
    assert!(
        text.contains(&expected),
        "expected {expected:?} in:\n{text}"
    );
}

/// A configuration that gives the server of the harness the name `app`,
/// for `ssh -F`. The path is absolute: that is the file the agent reads.
fn config_with_an_alias(harness: &Harness, server: &Server) -> String {
    let file = harness.path("ssh_config_with_alias");
    std::fs::write(
        &file,
        format!(
            "Include {}\nHost app\n  HostName 127.0.0.1\n  Port {}\n",
            harness.path("ssh_config").display(),
            server.port
        ),
    )
    .unwrap();
    file.to_string_lossy().into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn host_under_a_hashed_name_is_named_by_the_alias_of_ssh_config() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let config = config_with_an_alias(&harness, &server);

    // Nothing on the command line is a name `known_hosts` has: the key is
    // recorded under the hash of `[127.0.0.1]:port`.
    run(harness.command("ssh").args(["-F", &config, "app", "true"]))
        .await
        .expect("login succeeds");

    let text = only_dialog(&harness);
    let expected = format!(
        "Куда: {}@app ([127.0.0.1]:{})\n",
        current_user(),
        server.port
    );
    assert!(
        text.contains(&expected),
        "expected {expected:?} in:\n{text}"
    );
    assert!(text.contains("есть в known_hosts"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_behind_a_jump_host_has_the_name_the_user_typed() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let config = config_with_an_alias(&harness, &server);

    run(harness.command("ssh").args([
        "-F",
        &config,
        "-J",
        &format!("localhost:{}", server.port),
        "app",
        "true",
    ]))
    .await
    .expect("login through the jump host succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2, "one dialog per hop");
    let jump = dialog_of_hop(&dialogs, true);
    assert!(jump.contains("\n      дальше: app (127.0.0.1)\n"), "{jump}");
}

/// The public key of the token, where `ssh-keygen -Y sign` looks for it.
fn write_public_key(harness: &Harness) {
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_refuses_the_request_that_waits_for_a_touch() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_secs(2),
        DialogBehaviour::Stay,
    )
    .await;
    write_public_key(&harness);

    let mut command = harness.sign_command("message");
    let client = tokio::spawn(async move { run(&mut command).await });
    eventually("the dialog is shown", || harness.dialogs().len() == 1).await;
    let dialog = harness.dialogs()[0].0;

    let locked_at = Instant::now();
    harness.agent.session_locked();

    // The client is refused at once, not when the key stops waiting.
    let refused = client.await.unwrap();
    assert!(refused.is_err(), "the client got {refused:?}");
    assert!(
        locked_at.elapsed() < Duration::from_secs(1),
        "the refusal took {:?}",
        locked_at.elapsed()
    );
    eventually("the dialog is closed", || !process_is_alive(dialog)).await;

    // Somebody touches the key of the locked computer: the signature is
    // made, and it reaches nobody.
    eventually("the key stops waiting", || {
        harness.token.signatures.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(!harness.path("message.sig").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_refuses_the_request_that_waits_for_the_pin() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    std::fs::write(harness.path("pin-stay"), "").unwrap();
    write_public_key(&harness);

    let mut command = harness.sign_command("letter");
    let client = tokio::spawn(async move { run(&mut command).await });
    eventually("the PIN dialog is shown", || {
        !pin_dialogs(&harness).is_empty()
    })
    .await;
    let dialog = pin_dialogs(&harness)[0].0;

    let locked_at = Instant::now();
    harness.agent.session_locked();

    // The client is refused at once, not when the dialog gives up.
    let refused = client.await.unwrap();
    assert!(refused.is_err(), "the client got {refused:?}");
    assert!(
        locked_at.elapsed() < Duration::from_secs(2),
        "the refusal took {:?}",
        locked_at.elapsed()
    );
    eventually("the PIN dialog is closed", || !process_is_alive(dialog)).await;
    // The key was not given a PIN and was not asked to sign.
    assert!(harness.token.pins.lock().unwrap().is_empty());
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert!(harness.dialogs().is_empty(), "no touch dialog was shown");
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_refuses_the_request_that_waits_for_its_turn() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_secs(2),
        DialogBehaviour::Stay,
    )
    .await;
    write_public_key(&harness);

    let mut first = harness.sign_command("first");
    let first = tokio::spawn(async move { run(&mut first).await });
    eventually("the dialog of the first is shown", || {
        harness.dialogs().len() == 1
    })
    .await;
    // The second has no dialog: the key is busy with the first.
    let mut second = harness.sign_command("second");
    let second = tokio::spawn(async move { run(&mut second).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(harness.dialogs().len(), 1);

    harness.agent.session_locked();

    assert!(first.await.unwrap().is_err());
    assert!(second.await.unwrap().is_err());
    // The key ends the wait of the first. The second never gets to it.
    eventually("the key stops waiting", || {
        harness.token.signatures.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 1);
    assert_eq!(harness.dialogs().len(), 1, "no dialog for the second");
    assert!(!harness.path("first.sig").exists());
    assert!(!harness.path("second.sig").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn request_that_comes_after_the_lock_is_served() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    write_public_key(&harness);

    // Locked with nothing waiting, and locked again: each lock gives up
    // only what waited when it came.
    harness.agent.session_locked();
    harness.agent.session_locked();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_makes_the_token_forget_the_pin() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    assert_eq!(harness.token.forgets.load(Ordering::SeqCst), 0);

    harness.agent.session_locked();

    assert_eq!(harness.token.forgets.load(Ordering::SeqCst), 1);
}

/// What the question dialog ends with for "OK" with the box ticked.
const YES_FOR_GOOD: &str = "4";
/// And for "Cancel".
const NO: &str = "1";

#[tokio::test(flavor = "multi_thread")]
async fn key_that_never_waits_for_a_touch_asks_before_it_signs() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    write_public_key(&harness);

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);

    let questions = harness.questions();
    assert_eq!(questions.len(), 1, "one question per signature");
    let text = &questions[0].1;
    assert!(
        text.contains("ОПАСНО: этот ключ подписывает без касания"),
        "{text}"
    );
    assert!(text.contains(KEY_COMMENT), "the key is named: {text}");
    assert!(
        text.contains("ssh-keygen -Y sign"),
        "the client is named: {text}"
    );
    // The dialog is told to offer "do not ask me again", and for how many
    // days the token keeps that answer.
    assert_eq!(harness.records("asked-accept.")[0].1, "30");
    // A plain yes is for this once.
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);
    assert!(harness.dialogs().is_empty(), "no touch dialog: no touch");

    run(&mut harness.sign_command("second"))
        .await
        .expect("signing succeeds");
    assert_eq!(harness.questions().len(), 2, "asked again");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_to_the_question_keeps_the_key_from_signing() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    harness.answer(NO);
    write_public_key(&harness);

    run(&mut harness.sign_command("message"))
        .await
        .expect_err("refused");
    assert_eq!(harness.questions().len(), 1);
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert!(!harness.path("message.sig").exists());
    // The question comes before the PIN: a no costs no PIN.
    assert!(pin_dialogs(&harness).is_empty());
    assert!(harness.token.pins.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn question_comes_before_the_pin_and_a_yes_goes_on_to_it() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    write_public_key(&harness);

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert_eq!(harness.questions().len(), 1);
    assert_eq!(pin_dialogs(&harness).len(), 1);
    assert_eq!(*harness.token.pins.lock().unwrap(), [TYPED_PIN]);
}

#[tokio::test(flavor = "multi_thread")]
async fn yes_for_good_is_recorded_and_the_key_is_not_asked_about_again() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    harness.answer(YES_FOR_GOOD);
    write_public_key(&harness);

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);
    assert_eq!(harness.questions().len(), 1);
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 1);

    // Whatever the dialog would say now, it is not shown.
    harness.answer(NO);
    run(&mut harness.sign_command("second"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("second").await);
    assert_eq!(harness.questions().len(), 1, "not asked again");
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_that_remembers_a_touch_asks_and_then_shows_the_touch_dialog() {
    let harness = Harness::start_asking(
        TouchPolicy::Cached,
        Duration::from_millis(700),
        vec![Refuse::NoDialog],
    )
    .await;
    write_public_key(&harness);

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);

    let questions = harness.questions();
    assert_eq!(questions.len(), 1);
    assert!(
        questions[0]
            .1
            .contains("ОПАСНО: 15 секунд после касания этот ключ подписывает без него"),
        "{}",
        questions[0].1
    );
    // The key then waited for a touch: the dialog for that came too.
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1);
    assert!(dialogs[0].1.contains("Коснись ключа"), "{}", dialogs[0].1);
}

#[tokio::test(flavor = "multi_thread")]
async fn accepted_key_that_remembers_a_touch_still_shows_the_touch_dialog() {
    let harness = Harness::start_asking(
        TouchPolicy::Cached,
        Duration::from_millis(700),
        vec![Refuse::NoDialog],
    )
    .await;
    harness.token.accepted.store(true, Ordering::SeqCst);
    write_public_key(&harness);

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.questions().is_empty());
    assert_eq!(harness.dialogs().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_that_needs_a_touch_or_does_not_say_is_not_asked_about() {
    for touch in [TouchPolicy::Always, TouchPolicy::Unknown] {
        let harness =
            Harness::start_asking(touch, Duration::from_millis(300), vec![Refuse::NoDialog]).await;
        // Were it asked, the answer would be a no.
        harness.answer(NO);
        write_public_key(&harness);

        run(&mut harness.sign_command("message"))
            .await
            .expect("signing succeeds");
        assert!(harness.questions().is_empty(), "{touch:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn question_that_cannot_be_shown_refuses_the_signature() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    // The status of a dialog that found no display.
    harness.answer("3");
    write_public_key(&harness);

    run(&mut harness.sign_command("message"))
        .await
        .expect_err("refused");
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn question_that_cannot_be_shown_refuses_whatever_the_policy_of_dialogs() {
    // Without "no-dialog" a touch dialog that cannot be shown is done
    // without. The question is not: with it gone, the key would sign for
    // whoever asks.
    let harness = Harness::start_asking(TouchPolicy::Never, Duration::ZERO, Vec::new()).await;
    harness.answer("3");
    write_public_key(&harness);

    run(&mut harness.sign_command("message"))
        .await
        .expect_err("refused");
    assert_eq!(harness.questions().len(), 1, "the question was tried");
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_against_keys_without_touch_hides_them_and_refuses_to_sign() {
    for touch in [TouchPolicy::Never, TouchPolicy::Cached] {
        let harness = Harness::start_asking(
            touch,
            Duration::ZERO,
            vec![Refuse::NoDialog, Refuse::NoTouch],
        )
        .await;
        // Even a key the user had accepted before.
        harness.token.accepted.store(true, Ordering::SeqCst);
        write_public_key(&harness);

        // `ssh-add -L` fails when the agent has no keys, and says so.
        let listed = run(harness.command("ssh-add").arg("-L")).await;
        let listed = listed.expect_err("no keys");
        assert!(
            !listed.contains(KEY_COMMENT) && !listed.contains("ssh-ed25519 "),
            "{touch:?}: {listed}"
        );

        run(&mut harness.sign_command("message"))
            .await
            .expect_err("refused");
        assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
        assert!(harness.questions().is_empty(), "{touch:?}: nothing to ask");
        assert!(pin_dialogs(&harness).is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_against_keys_without_touch_leaves_the_other_keys_alone() {
    for touch in [TouchPolicy::Always, TouchPolicy::Unknown] {
        let harness = Harness::start_asking(
            touch,
            Duration::from_millis(300),
            vec![Refuse::NoDialog, Refuse::NoTouch],
        )
        .await;
        write_public_key(&harness);

        let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
        assert!(listed.contains(KEY_COMMENT), "{touch:?}: {listed}");
        run(&mut harness.sign_command("message"))
            .await
            .expect("signing succeeds");
        assert!(harness.signature_is_valid("message").await);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_takes_the_question_about_touch_off_the_screen() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    harness.answer("stay");
    write_public_key(&harness);

    let mut command = harness.sign_command("message");
    let client = tokio::spawn(async move { run(&mut command).await });
    eventually("the question is asked", || harness.questions().len() == 1).await;
    let question = harness.questions()[0].0;
    assert!(process_is_alive(question));

    let locked_at = Instant::now();
    harness.agent.session_locked();

    client.await.unwrap().expect_err("refused");
    assert!(
        locked_at.elapsed() < Duration::from_secs(2),
        "the refusal took {:?}",
        locked_at.elapsed()
    );
    eventually("the question is closed", || !process_is_alive(question)).await;
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_that_goes_away_takes_the_question_about_touch_with_it() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    harness.answer("stay");
    write_public_key(&harness);

    let mut client = harness
        .sign_command("message")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    eventually("the question is asked", || harness.questions().len() == 1).await;
    let question = harness.questions()[0].0;

    client.kill().await.unwrap();
    eventually("the question is closed", || !process_is_alive(question)).await;
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    // The next request is not kept waiting behind it.
    harness.answer("0");
    run(&mut harness.sign_command("second"))
        .await
        .expect("signing succeeds");
}

/// A client need not list the keys before it asks for a signature: hiding
/// a key is not what refuses it.
#[tokio::test(flavor = "multi_thread")]
async fn client_that_knows_a_hidden_key_gets_no_signature_with_it() {
    for touch in [TouchPolicy::Never, TouchPolicy::Cached] {
        let harness = Harness::start_asking(
            touch,
            Duration::ZERO,
            vec![Refuse::NoDialog, Refuse::NoTouch],
        )
        .await;
        harness.token.accepted.store(true, Ordering::SeqCst);

        let message = sign_message(&harness, b"some data");
        let mut client = RawClient::connect(&harness).await;
        assert_eq!(
            client.request(&message).await,
            SSH_AGENT_FAILURE,
            "{touch:?}"
        );
        assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
        assert!(harness.questions().is_empty());
    }

    // The same request without that policy is signed.
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    harness.token.accepted.store(true, Ordering::SeqCst);
    let message = sign_message(&harness, b"some data");
    let mut client = RawClient::connect(&harness).await;
    assert_eq!(client.request(&message).await, SSH_AGENT_SIGN_RESPONSE);
}

/// `yubihelper accept`: what the command sends the agent from a terminal.
async fn accept_in_terminal(
    harness: &Harness,
    fingerprint: &str,
    pin: &str,
) -> std::io::Result<(bool, String)> {
    let (socket, fingerprint, pin) = (
        harness.socket.clone(),
        fingerprint.to_string(),
        Pin::new(pin.to_string()),
    );
    tokio::task::spawn_blocking(move || consent::tell_agent(&socket, &fingerprint, &pin))
        .await
        .unwrap()
}

fn fingerprint_of(harness: &Harness) -> String {
    harness
        .token
        .key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn word_given_in_a_terminal_with_the_pin_ends_the_question() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    // Whatever the dialog would say, it is not to be needed.
    harness.answer("3");
    write_public_key(&harness);

    let (recorded, line) = accept_in_terminal(&harness, "", TYPED_PIN).await.unwrap();
    assert!(recorded, "{line}");
    // The user is told which key and for how long.
    assert!(line.contains(KEY_COMMENT), "{line}");
    assert!(line.contains("30 days"), "{line}");
    assert_eq!(*harness.token.accept_pins.lock().unwrap(), [TYPED_PIN]);
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 1);
    // The word is no signature for anybody.
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);
    assert!(harness.questions().is_empty(), "not asked");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_pin_in_a_terminal_records_no_word() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    write_public_key(&harness);

    let (recorded, line) = accept_in_terminal(&harness, "", "000000").await.unwrap();
    assert!(!recorded);
    assert!(line.contains("wrong PIN"), "{line}");
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert_eq!(harness.questions().len(), 1, "still asked");
}

#[tokio::test(flavor = "multi_thread")]
async fn word_in_a_terminal_names_the_key_by_its_fingerprint() {
    let harness =
        Harness::start_asking(TouchPolicy::Cached, Duration::ZERO, vec![Refuse::NoDialog]).await;

    // Another key: nothing is recorded, and the PIN does not reach the
    // device, where a wrong one would cost a try.
    let other = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (recorded, line) = accept_in_terminal(&harness, other, TYPED_PIN)
        .await
        .unwrap();
    assert!(!recorded);
    assert!(line.contains("fingerprint"), "{line}");
    assert!(harness.token.accept_pins.lock().unwrap().is_empty());
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);

    let (recorded, line) = accept_in_terminal(&harness, &fingerprint_of(&harness), TYPED_PIN)
        .await
        .unwrap();
    assert!(recorded, "{line}");
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn there_is_no_word_to_give_about_a_key_that_waits_for_a_touch() {
    for touch in [TouchPolicy::Always, TouchPolicy::Unknown] {
        let harness = Harness::start_asking(touch, Duration::ZERO, vec![Refuse::NoDialog]).await;

        for fingerprint in [String::new(), fingerprint_of(&harness)] {
            let (recorded, line) = accept_in_terminal(&harness, &fingerprint, TYPED_PIN)
                .await
                .unwrap();
            assert!(!recorded, "{touch:?}: {line}");
            assert!(line.contains("without a touch"), "{touch:?}: {line}");
        }
        assert!(harness.token.accept_pins.lock().unwrap().is_empty());
        assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_against_keys_without_touch_takes_no_word_about_them() {
    let harness = Harness::start_asking(
        TouchPolicy::Never,
        Duration::ZERO,
        vec![Refuse::NoDialog, Refuse::NoTouch],
    )
    .await;

    let (recorded, line) = accept_in_terminal(&harness, "", TYPED_PIN).await.unwrap();
    assert!(!recorded);
    assert!(line.contains("no-touch"), "{line}");
    assert!(harness.token.accept_pins.lock().unwrap().is_empty());
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);
}

/// The first message of `yubihelper accept`: which key.
fn ask_message(fingerprint: &str) -> Vec<u8> {
    let mut message = vec![SSH_AGENTC_EXTENSION];
    put_string(&mut message, consent::EXTENSION.as_bytes());
    message.push(0);
    put_string(&mut message, fingerprint.as_bytes());
    message
}

/// Its second message: the PIN.
fn pin_message(pin: &str) -> Vec<u8> {
    let mut message = vec![SSH_AGENTC_EXTENSION];
    put_string(&mut message, consent::EXTENSION.as_bytes());
    message.push(1);
    put_string(&mut message, pin.as_bytes());
    message
}

const SSH_AGENT_EXTENSION_RESPONSE: u8 = 29;

#[tokio::test(flavor = "multi_thread")]
async fn word_about_a_key_is_not_taken_over_a_connection_ssh_forwards() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;
    let host = trusted_host(&harness, "jump.example.com").await;

    // The same messages over a connection nobody announced a session on
    // are taken: the refusals below are of the connection.
    let mut plain = RawClient::connect(&harness).await;
    assert_eq!(
        plain.request(&ask_message("")).await,
        SSH_AGENT_EXTENSION_RESPONSE
    );
    assert_eq!(
        plain.request(&pin_message("000000")).await,
        SSH_AGENT_EXTENSION_RESPONSE
    );
    assert_eq!(*harness.token.accept_pins.lock().unwrap(), ["000000"]);

    let mut forwarded = RawClient::connect(&harness).await;
    assert_eq!(
        forwarded.bind(&host, b"session", true).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(forwarded.request(&ask_message("")).await, SSH_AGENT_FAILURE);
    assert_eq!(
        forwarded.request(&pin_message(TYPED_PIN)).await,
        SSH_AGENT_FAILURE
    );

    // Nor when the session is announced between the question and the PIN.
    let mut later = RawClient::connect(&harness).await;
    assert_eq!(
        later.request(&ask_message("")).await,
        SSH_AGENT_EXTENSION_RESPONSE
    );
    assert_eq!(later.bind(&host, b"other", true).await, SSH_AGENT_SUCCESS);
    assert_eq!(
        later.request(&pin_message(TYPED_PIN)).await,
        SSH_AGENT_FAILURE
    );

    // The PIN did not reach the key: a host cannot spend the tries.
    assert_eq!(*harness.token.accept_pins.lock().unwrap(), ["000000"]);
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn pin_is_taken_once_for_the_key_that_was_asked_about_on_the_connection() {
    let harness =
        Harness::start_asking(TouchPolicy::Never, Duration::ZERO, vec![Refuse::NoDialog]).await;

    // No key was asked about on this connection.
    let mut client = RawClient::connect(&harness).await;
    assert_eq!(
        client.request(&pin_message(TYPED_PIN)).await,
        SSH_AGENT_FAILURE
    );
    // Another connection asking does not make up for it.
    let mut other = RawClient::connect(&harness).await;
    assert_eq!(
        other.request(&ask_message("")).await,
        SSH_AGENT_EXTENSION_RESPONSE
    );
    assert_eq!(
        client.request(&pin_message(TYPED_PIN)).await,
        SSH_AGENT_FAILURE
    );
    assert!(harness.token.accept_pins.lock().unwrap().is_empty());

    // One question is good for one PIN: a second try asks again.
    assert_eq!(
        other.request(&pin_message("000000")).await,
        SSH_AGENT_EXTENSION_RESPONSE
    );
    assert_eq!(
        other.request(&pin_message(TYPED_PIN)).await,
        SSH_AGENT_FAILURE
    );
    assert_eq!(*harness.token.accept_pins.lock().unwrap(), ["000000"]);
    assert_eq!(harness.token.accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_gets_no_signature_over_what_a_record_of_the_users_word_signs() {
    let harness = Harness::start(TouchPolicy::Always, Duration::ZERO, DialogBehaviour::Stay).await;
    let key = harness.token.key.public_key().key_data().clone();
    let mut client = RawClient::connect(&harness).await;

    // The very words of a record, and anything that starts like one.
    let record = consent::message(12345678, "9a", &key, u64::MAX);
    let mut longer = consent::PREFIX.to_vec();
    longer.extend_from_slice(b"anything");
    for data in [record.as_slice(), consent::PREFIX, longer.as_slice()] {
        assert_eq!(
            client.request(&sign_message(&harness, data)).await,
            SSH_AGENT_FAILURE
        );
    }
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert!(harness.dialogs().is_empty(), "the key is not asked");

    // Other data is signed for the same client.
    assert_eq!(
        client.request(&sign_message(&harness, b"yubihelper")).await,
        SSH_AGENT_SIGN_RESPONSE
    );
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 1);
}
