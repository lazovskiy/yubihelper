//! The agent in front of another agent: a real `ssh-agent` holds software
//! keys, a software token stands in for the YubiKey, and real OpenSSH
//! clients talk to the agent under test.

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
use tokio::process::{Child, Command};
use yubihelper::agent::{self, Agent, Refuse, Settings};
use yubihelper::i18n::Lang;
use yubihelper::pin::PinEntry;
use yubihelper::prompt::Dialog;
use yubihelper::token::{Attendant, KeyInfo, Token, TokenError, TouchPolicy};
use yubihelper::upstream::{Confirm, FORMER_SOCKET_VARIABLE, Source, Upstream};

const TOKEN_KEY: &str = "key of the token";
const OTHER_KEY: &str = "work laptop";

/// Signs in software, without a touch: no touch dialog gets in the way of
/// what these tests look at.
struct SoftToken {
    key: PrivateKey,
    /// The YubiKey is not plugged in.
    gone: AtomicBool,
    signatures: AtomicUsize,
    /// How many times the token was told to forget its PIN.
    forgotten: AtomicUsize,
}

impl Token for SoftToken {
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
        if self.gone.load(Ordering::SeqCst) {
            return Err(TokenError::Device("no YubiKey is connected".into()));
        }
        Ok(vec![KeyInfo {
            key: self.key.public_key().key_data().clone(),
            comment: TOKEN_KEY.to_string(),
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
        self.signatures.fetch_add(1, Ordering::SeqCst);
        self.key
            .try_sign(data)
            .map_err(|e| TokenError::Device(e.to_string()))
    }

    fn forget(&self) {
        self.forgotten.fetch_add(1, Ordering::SeqCst);
    }
}

/// What the stand-in dialog answers to the question it is asked.
#[derive(Clone, Copy)]
enum Answer {
    Yes,
    No,
    /// The dialog fails to come up.
    Broken,
    /// Nobody answers.
    Stay,
}

/// Where the agent under test is told to look for the other agent.
enum Other {
    /// At the socket of the `ssh-agent` of the test.
    Configured,
    /// Wherever it finds one: by the client, then at the given place.
    Auto { fallback: bool },
    /// At a socket nobody listens on.
    Missing,
    /// Nowhere: the other agent is turned off.
    Off,
    /// At the socket of the agent under test itself.
    Itself,
}

struct Harness {
    dir: TempDir,
    socket: PathBuf,
    /// Where the `ssh-agent` with the software keys listens.
    other: PathBuf,
    token: Arc<SoftToken>,
    agent: Arc<Agent>,
    _ssh_agent: Child,
}

impl Harness {
    /// The usual setup: the other agent is named in the configuration.
    async fn start(confirm: Confirm, answer: Answer) -> Self {
        Self::start_with(confirm, answer, Other::Configured, Vec::new()).await
    }

    async fn start_with(
        confirm: Confirm,
        answer: Answer,
        other: Other,
        refuse: Vec<Refuse>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        let executable = |name: &str, script: String| {
            std::fs::write(path(name), script).unwrap();
            std::fs::set_permissions(path(name), std::fs::Permissions::from_mode(0o755)).unwrap();
            path(name).to_string_lossy().into_owned()
        };

        new_key(&path("token_key"), TOKEN_KEY).await;
        let token = Arc::new(SoftToken {
            key: PrivateKey::read_openssh_file(&path("token_key")).unwrap(),
            gone: AtomicBool::new(false),
            signatures: AtomicUsize::new(0),
            forgotten: AtomicUsize::new(0),
        });

        // The other agent asks about a key added with `ssh-add -c` through
        // this program, which leaves a file behind and says yes.
        let askpass = executable(
            "askpass",
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$1\" > '{}/agent-asked.'$$\nexit 0\n",
                dir.path().display()
            ),
        );
        let other_socket = path("other.sock");
        let ssh_agent = Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&other_socket)
            .env("SSH_ASKPASS", askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("starting ssh-agent");
        eventually("ssh-agent listens", || other_socket.exists()).await;

        // Each run of the dialog writes its question to `asked.<pid>`.
        let ending = match answer {
            Answer::Yes => "exit 0",
            Answer::No => "exit 1",
            Answer::Broken => "exit 3",
            Answer::Stay => "exec sleep 60",
        };
        let dialog = executable(
            "confirm-dialog",
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{}/asked.'$$\n{ending}\n",
                dir.path().display()
            ),
        );

        let settings = Settings {
            refuse,
            // The token needs no touch, so no touch dialog is ever due.
            dialog: None,
            pin: PinEntry::Program(vec!["false".to_string()]),
            touch_delay: Duration::from_millis(100),
            known_hosts: vec![path("known_hosts")],
            resolve_with_ssh: false,
            // The texts these tests look for are the Russian ones.
            lang: Lang::Ru,
        };
        let socket = path("agent.sock");
        let (source, fallbacks) = match other {
            Other::Configured => (Source::Socket(other_socket.clone()), Vec::new()),
            Other::Auto { fallback: true } => (Source::Auto, vec![other_socket.clone()]),
            Other::Auto { fallback: false } => (Source::Auto, Vec::new()),
            Other::Missing => (Source::Socket(path("nobody.sock")), Vec::new()),
            Other::Off => (Source::Off, vec![other_socket.clone()]),
            Other::Itself => (Source::Socket(socket.clone()), Vec::new()),
        };
        let upstream = Upstream {
            source,
            confirm,
            own_socket: Some(socket.clone()),
            fallbacks,
            dialog: Dialog::new(vec![dialog]),
        };
        let listener = agent::bind(&socket).unwrap();
        let agent = Agent::with_upstream(token.clone(), settings, upstream);
        tokio::spawn(agent.clone().serve(listener));
        Self {
            dir,
            socket,
            other: other_socket,
            token,
            agent,
            _ssh_agent: ssh_agent,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command_for(&self, program: &str, socket: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env("SSH_AUTH_SOCK", socket)
            // Whatever agent the shell these tests are run from has kept.
            .env_remove(FORMER_SOCKET_VARIABLE)
            .current_dir(self.dir.path())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// A client of the agent under test.
    fn command(&self, program: &str) -> Command {
        self.command_for(program, &self.socket)
    }

    /// A client that talks to the other agent directly.
    fn directly(&self, program: &str) -> Command {
        self.command_for(program, &self.other)
    }

    /// Makes a key and puts it into the other agent, as its owner would
    /// have done before this agent came along. Returns its public key line.
    async fn other_key(&self, name: &str, comment: &str) -> String {
        new_key(&self.path(name), comment).await;
        run(self.directly("ssh-add").arg(name))
            .await
            .expect("adding a key to the other agent");
        self.public(name)
    }

    fn public(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(&format!("{name}.pub")))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn token_public(&self) -> String {
        self.public("token_key")
    }

    /// `ssh-keygen -Y sign` with the key `name` over the agent under test.
    fn sign_command(&self, name: &str, file: &str) -> Command {
        std::fs::write(self.path(file), format!("content of {file}")).unwrap();
        let mut command = self.command("ssh-keygen");
        command
            .args(["-Y", "sign", "-n", "test", "-f"])
            .arg(format!("{name}.pub"))
            .arg(file);
        command
    }

    async fn signature_is_valid(&self, name: &str, file: &str) -> bool {
        let mut command = self.command("ssh-keygen");
        command
            .args(["-Y", "check-novalidate", "-n", "test", "-f"])
            .arg(format!("{name}.pub"))
            .arg("-s")
            .arg(format!("{file}.sig"))
            .stdin(std::fs::File::open(self.path(file)).unwrap());
        run(&mut command).await.is_ok()
    }

    fn records(&self, prefix: &str) -> Vec<String> {
        let mut found: Vec<_> = std::fs::read_dir(self.dir.path())
            .unwrap()
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let pid: u32 = path
                    .file_name()?
                    .to_str()?
                    .strip_prefix(prefix)?
                    .parse()
                    .ok()?;
                Some((pid, std::fs::read_to_string(path).ok()?))
            })
            .collect();
        found.sort();
        found.into_iter().map(|(_, text)| text).collect()
    }

    /// The questions the agent under test has put to the user.
    fn questions(&self) -> Vec<String> {
        self.records("asked.")
    }

    /// The questions the other agent has asked on its own.
    fn questions_of_the_other_agent(&self) -> Vec<String> {
        self.records("agent-asked.")
    }
}

async fn new_key(path: &Path, comment: &str) {
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(path))
    .await
    .expect("generating a key");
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

async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The keys an agent lists, one public key line each.
fn lines(listed: &str) -> Vec<&str> {
    listed.lines().map(str::trim).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_of_the_token_come_first_and_those_of_the_other_agent_after() {
    let harness = Harness::start(Confirm::Always, Answer::Yes).await;
    let first = harness.other_key("first", OTHER_KEY).await;
    let second = harness.other_key("second", "second key").await;

    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    let listed = lines(&listed);
    assert_eq!(listed[0], harness.token_public());
    // The other agent decides the order of its own.
    assert_eq!(listed.len(), 3, "{listed:?}");
    assert!(listed[1..].contains(&first.as_str()), "{listed:?}");
    assert!(listed[1..].contains(&second.as_str()), "{listed:?}");
    // Listing asks nobody anything.
    assert!(harness.questions().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn key_both_agents_have_is_listed_once_and_is_signed_by_the_token() {
    let harness = Harness::start(Confirm::Always, Answer::No).await;
    // The key of the token is in the other agent as well, as it is when
    // the YubiKey was once added there through PKCS#11.
    run(harness.directly("ssh-add").arg("token_key"))
        .await
        .unwrap();

    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    assert_eq!(lines(&listed), [harness.token_public()]);

    run(&mut harness.sign_command("token_key", "note"))
        .await
        .expect("signed by the token");
    assert!(harness.signature_is_valid("token_key", "note").await);
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 1);
    // Not a key of the other agent: the question is not asked, and its
    // answer, which would have been a no, does not matter.
    assert!(harness.questions().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn key_of_the_other_agent_signs_once_the_user_says_yes() {
    let harness = Harness::start(Confirm::Always, Answer::Yes).await;
    harness.other_key("laptop", OTHER_KEY).await;

    run(&mut harness.sign_command("laptop", "note"))
        .await
        .expect("signed by the other agent");
    assert!(harness.signature_is_valid("laptop", "note").await);
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);

    let questions = harness.questions();
    assert_eq!(questions.len(), 1, "{questions:?}");
    let question: Vec<&str> = questions[0].lines().collect();
    assert_eq!(question[0], "Разрешить использовать ключ work laptop?");
    let who = question
        .iter()
        .find(|line| line.starts_with("Кто:"))
        .expect("the question says who asks");
    assert!(
        who.starts_with("Кто:  ssh-keygen -Y sign -n test -f laptop.pub note (pid "),
        "{who}"
    );
    assert!(
        questions[0].contains("Что:  подпись данных, namespace «test»"),
        "{}",
        questions[0]
    );
    let key_line = question.last().unwrap();
    assert!(
        key_line.starts_with("Ключ: work laptop (SHA256:"),
        "{key_line}"
    );
    // The fingerprint is the one `ssh-add -l` shows for the key.
    let listed = run(harness.directly("ssh-add").arg("-l")).await.unwrap();
    let fingerprint = listed.split_whitespace().nth(1).unwrap();
    assert!(key_line.contains(fingerprint), "{key_line} / {listed}");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_from_the_user_keeps_the_signature_back() {
    let harness = Harness::start(Confirm::Always, Answer::No).await;
    harness.other_key("laptop", OTHER_KEY).await;

    run(&mut harness.sign_command("laptop", "note"))
        .await
        .expect_err("refused");
    assert!(!harness.path("note.sig").exists());
    assert_eq!(harness.questions().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn question_that_cannot_be_shown_is_not_answered_with_a_yes() {
    let harness = Harness::start(Confirm::Always, Answer::Broken).await;
    harness.other_key("laptop", OTHER_KEY).await;

    run(&mut harness.sign_command("laptop", "note"))
        .await
        .expect_err("refused");
    assert!(!harness.path("note.sig").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn client_that_goes_away_takes_its_question_off_the_screen() {
    let harness = Harness::start(Confirm::Always, Answer::Stay).await;
    harness.other_key("laptop", OTHER_KEY).await;

    let mut client = harness
        .sign_command("laptop", "note")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    eventually("the question is asked", || harness.questions().len() == 1).await;
    let asking = |harness: &Harness| {
        std::fs::read_dir(harness.dir.path())
            .unwrap()
            .filter_map(|entry| {
                entry
                    .ok()?
                    .file_name()
                    .to_str()?
                    .strip_prefix("asked.")?
                    .parse::<u32>()
                    .ok()
            })
            .next()
            .unwrap()
    };
    let dialog = asking(&harness);
    assert!(process_is_alive(dialog));

    client.kill().await.unwrap();
    eventually("the question is gone", || !process_is_alive(dialog)).await;
    // The next request is not kept waiting behind a dialog nobody sees.
    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    assert_eq!(lines(&listed).len(), 2);
}

fn process_is_alive(pid: u32) -> bool {
    let output = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("running ps");
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    // A killed child that was not collected yet is a zombie, state `Z`.
    !state.is_empty() && !state.starts_with('Z')
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_asked_when_the_configuration_says_never() {
    // The dialog would say no, were it asked.
    let harness = Harness::start(Confirm::Never, Answer::No).await;
    harness.other_key("laptop", OTHER_KEY).await;

    run(&mut harness.sign_command("laptop", "note"))
        .await
        .expect("signed without a question");
    assert!(harness.signature_is_valid("laptop", "note").await);
    assert!(harness.questions().is_empty());
}

const SSH_AGENT_FAILURE: u8 = 5;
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

fn blob_of(harness: &Harness, name: &str) -> Vec<u8> {
    let key = ssh_key::PublicKey::from_openssh(&harness.public(name)).unwrap();
    key_blob(key.key_data())
}

/// Speaks the agent protocol directly, to say things no honest client says.
struct RawClient {
    stream: tokio::net::UnixStream,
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

    /// Announces a session with `host`, as `ssh` does: for its own login,
    /// or, with `forwarding`, for a host it lets use the agent.
    async fn bind(&mut self, host: &PrivateKey, session_id: &[u8], forwarding: bool) -> u8 {
        use ssh_agent_lib::ssh_encoding::Encode;
        let signature: Signature = host.try_sign(session_id).unwrap();
        let mut signature_blob = Vec::new();
        signature.encode(&mut signature_blob).unwrap();
        let mut message = vec![SSH_AGENTC_EXTENSION];
        put_string(&mut message, b"session-bind@openssh.com");
        put_string(&mut message, &key_blob(host.public_key().key_data()));
        put_string(&mut message, session_id);
        put_string(&mut message, &signature_blob);
        message.push(forwarding as u8);
        self.request(&message).await
    }

    async fn sign(&mut self, key: &[u8], data: &[u8]) -> u8 {
        let mut message = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut message, key);
        put_string(&mut message, data);
        message.extend_from_slice(&0u32.to_be_bytes());
        self.request(&message).await
    }

    /// Asks for the signature of a login to `host` with the key `key`.
    async fn sign_login(&mut self, key: &[u8], session_id: &[u8], host: &PrivateKey) -> u8 {
        let mut data = Vec::new();
        put_string(&mut data, session_id);
        data.push(SSH_MSG_USERAUTH_REQUEST);
        put_string(&mut data, b"root");
        put_string(&mut data, b"ssh-connection");
        put_string(&mut data, b"publickey-hostbound-v00@openssh.com");
        data.push(1);
        put_string(&mut data, b"ssh-ed25519");
        put_string(&mut data, key);
        put_string(&mut data, &key_blob(host.public_key().key_data()));
        self.sign(key, &data).await
    }
}

async fn host_key(harness: &Harness, name: &str) -> PrivateKey {
    new_key(&harness.path(name), name).await;
    PrivateKey::read_openssh_file(&harness.path(name)).unwrap()
}

/// With `confirm = "forwarded"` a program on this machine is not asked
/// about, and a host that was let use the agent is.
#[tokio::test(flavor = "multi_thread")]
async fn request_of_a_forwarded_agent_is_asked_about_when_only_those_are() {
    let harness = Harness::start(Confirm::Forwarded, Answer::Yes).await;
    harness.other_key("laptop", OTHER_KEY).await;
    let key = blob_of(&harness, "laptop");
    let host = host_key(&harness, "host").await;

    // A login of an `ssh` on this machine.
    let mut direct = RawClient::connect(&harness).await;
    direct.bind(&host, b"session one", false).await;
    assert_eq!(
        direct.sign_login(&key, b"session one", &host).await,
        SSH_AGENT_SIGN_RESPONSE
    );
    assert!(harness.questions().is_empty());

    // The same asked for by the host `ssh` forwards the agent to.
    let mut forwarded = RawClient::connect(&harness).await;
    forwarded.bind(&host, b"session two", true).await;
    assert_eq!(
        forwarded.sign_login(&key, b"session two", &host).await,
        SSH_AGENT_SIGN_RESPONSE
    );
    let questions = harness.questions();
    assert_eq!(questions.len(), 1, "{questions:?}");
    assert!(
        questions[0].contains("ВНИМАНИЕ: запрос пришёл через проброшенный агент"),
        "{}",
        questions[0]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarded_request_is_refused_when_the_user_says_no() {
    let harness = Harness::start(Confirm::Forwarded, Answer::No).await;
    harness.other_key("laptop", OTHER_KEY).await;
    let key = blob_of(&harness, "laptop");
    let host = host_key(&harness, "host").await;

    let mut forwarded = RawClient::connect(&harness).await;
    forwarded.bind(&host, b"session", true).await;
    assert_eq!(
        forwarded.sign_login(&key, b"session", &host).await,
        SSH_AGENT_FAILURE
    );
    assert_eq!(harness.questions().len(), 1);
}

/// `ssh-add` works as it does with the other agent alone: the key goes
/// there, not into this agent.
#[tokio::test(flavor = "multi_thread")]
async fn keys_are_added_to_and_removed_from_the_other_agent() {
    let harness = Harness::start(Confirm::Always, Answer::Yes).await;
    new_key(&harness.path("added"), "added later").await;

    run(harness.command("ssh-add").arg("added"))
        .await
        .expect("added through the agent under test");
    let there = run(harness.directly("ssh-add").arg("-L")).await.unwrap();
    assert_eq!(lines(&there), [harness.public("added")]);
    // The key arrived whole: it signs.
    run(&mut harness.sign_command("added", "note"))
        .await
        .expect("signed");
    assert!(harness.signature_is_valid("added", "note").await);

    run(harness.command("ssh-add").args(["-d", "added.pub"]))
        .await
        .expect("removed through the agent under test");
    run(harness.directly("ssh-add").arg("-L"))
        .await
        .expect_err("the other agent has no keys left");
    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    assert_eq!(lines(&listed), [harness.token_public()]);
}

/// `ssh-add -D` is for both: the token forgets its PIN, the other agent
/// its keys.
#[tokio::test(flavor = "multi_thread")]
async fn removing_all_keys_drops_the_pin_and_empties_the_other_agent() {
    let harness = Harness::start(Confirm::Always, Answer::Yes).await;
    harness.other_key("laptop", OTHER_KEY).await;

    run(harness.command("ssh-add").arg("-D")).await.unwrap();
    assert_eq!(harness.token.forgotten.load(Ordering::SeqCst), 1);
    run(harness.directly("ssh-add").arg("-L"))
        .await
        .expect_err("the other agent has no keys left");
}

#[tokio::test(flavor = "multi_thread")]
async fn other_keys_are_there_without_the_token() {
    let harness = Harness::start(Confirm::Always, Answer::Yes).await;
    let laptop = harness.other_key("laptop", OTHER_KEY).await;
    harness.token.gone.store(true, Ordering::SeqCst);

    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    assert_eq!(lines(&listed), [laptop]);
    run(&mut harness.sign_command("laptop", "note"))
        .await
        .expect("signed by the other agent");
    assert!(harness.signature_is_valid("laptop", "note").await);
}

/// What the agent did before it knew of other agents.
async fn only_the_token_is_served(harness: &Harness) {
    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    assert_eq!(lines(&listed), [harness.token_public()]);
    new_key(&harness.path("added"), "added later").await;
    run(harness.command("ssh-add").arg("added"))
        .await
        .expect_err("there is nowhere to add a key to");
    run(&mut harness.sign_command("token_key", "note"))
        .await
        .expect("the token signs");
    assert!(harness.signature_is_valid("token_key", "note").await);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_another_agent_the_token_is_served_as_before() {
    let harness =
        Harness::start_with(Confirm::Always, Answer::Yes, Other::Missing, Vec::new()).await;
    only_the_token_is_served(&harness).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn other_agent_that_is_turned_off_is_not_used() {
    let harness = Harness::start_with(Confirm::Always, Answer::Yes, Other::Off, Vec::new()).await;
    harness.other_key("laptop", OTHER_KEY).await;
    only_the_token_is_served(&harness).await;
    // The key that could not be added through this agent did not get there.
    let there = run(harness.directly("ssh-add").arg("-L")).await.unwrap();
    assert_eq!(lines(&there), [harness.public("laptop")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_is_not_another_agent_to_itself() {
    let harness =
        Harness::start_with(Confirm::Always, Answer::Yes, Other::Itself, Vec::new()).await;
    let started = Instant::now();
    only_the_token_is_served(&harness).await;
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// The policy speaks before anything is asked of anybody.
#[tokio::test(flavor = "multi_thread")]
async fn request_the_policy_refuses_does_not_reach_the_other_agent() {
    let harness = Harness::start_with(
        Confirm::Always,
        Answer::Yes,
        Other::Configured,
        vec![Refuse::UnknownData],
    )
    .await;
    // A key the other agent asks about by itself: its question tells
    // whether it was ever asked to sign.
    new_key(&harness.path("guarded"), "guarded key").await;
    run(harness.directly("ssh-add").args(["-c", "guarded"]))
        .await
        .unwrap();
    let key = blob_of(&harness, "guarded");

    let mut client = RawClient::connect(&harness).await;
    assert_eq!(
        client.sign(&key, b"neither a login nor a signature").await,
        SSH_AGENT_FAILURE
    );
    assert!(harness.questions_of_the_other_agent().is_empty());
    assert!(harness.questions().is_empty());

    // What the policy lets through does reach it.
    run(&mut harness.sign_command("guarded", "note"))
        .await
        .expect("signed");
    assert_eq!(harness.questions_of_the_other_agent().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_nobody_has_is_refused_without_a_question() {
    let harness = Harness::start(Confirm::Always, Answer::Yes).await;
    harness.other_key("laptop", OTHER_KEY).await;
    new_key(&harness.path("stranger"), "nobody's").await;

    let mut client = RawClient::connect(&harness).await;
    let stranger = blob_of(&harness, "stranger");
    assert_eq!(client.sign(&stranger, b"data").await, SSH_AGENT_FAILURE);
    assert!(harness.questions().is_empty());
}

/// A client is found the agent it was itself started with. A shell that was
/// started with the other agent and then points itself at this one by hand,
/// without the start commands, starts its `ssh` with this agent alone: what
/// the shell was started with is not looked at.
#[tokio::test(flavor = "multi_thread")]
async fn other_agent_is_not_the_one_a_parent_of_the_client_was_started_with() {
    let harness = Harness::start_with(
        Confirm::Always,
        Answer::Yes,
        Other::Auto { fallback: false },
        Vec::new(),
    )
    .await;
    harness.other_key("laptop", OTHER_KEY).await;

    let script = format!(
        "SSH_AUTH_SOCK='{}'; export SSH_AUTH_SOCK; ssh-add -L",
        harness.socket.display()
    );
    let listed = run(harness.directly("sh").args(["-c", &script]))
        .await
        .unwrap();
    assert_eq!(lines(&listed), [harness.token_public()]);
}

/// A client that names no other agent gets the one this agent knows of:
/// the one it was started with, or the one of the desktop.
#[tokio::test(flavor = "multi_thread")]
async fn other_agent_of_a_client_that_names_none_is_the_known_one() {
    let harness = Harness::start_with(
        Confirm::Always,
        Answer::Yes,
        Other::Auto { fallback: true },
        Vec::new(),
    )
    .await;
    let laptop = harness.other_key("laptop", OTHER_KEY).await;

    // The client outlives the shell that started it: whatever agent this
    // test and its parents were started with is nothing the client names.
    let script = "(sleep 0.3; exec ssh-add -L > listed 2>&1) &";
    run(harness.command("sh").args(["-c", script]))
        .await
        .unwrap();
    let listed = harness.path("listed");
    let expected = format!("{}\n{laptop}\n", harness.token_public());
    eventually("the keys are listed", || {
        std::fs::read_to_string(&listed).is_ok_and(|text| text == expected)
    })
    .await;
}

/// One more `ssh-agent`, with one key of its own: the agent of the desktop
/// in a session whose shell has started another one from its profile.
async fn agent_of_the_desktop(harness: &Harness) -> (Child, PathBuf, String) {
    let socket = harness.path("desktop.sock");
    let process = Command::new("ssh-agent")
        .arg("-D")
        .arg("-a")
        .arg(&socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("starting ssh-agent");
    eventually("the agent of the desktop listens", || socket.exists()).await;
    new_key(&harness.path("desktop"), "key of the desktop").await;
    run(harness.command_for("ssh-add", &socket).arg("desktop"))
        .await
        .expect("adding a key to the agent of the desktop");
    (process, socket, harness.public("desktop"))
}

/// A profile that starts an agent of its own and then this one, as in
/// `eval $(keychain --eval); eval $(yubihelper agent)`: the terminal
/// started the shell with the agent of the desktop, and the agent of the
/// profile is where the start commands of this agent have kept it.
#[tokio::test(flavor = "multi_thread")]
async fn other_agent_is_the_one_the_shell_used_when_it_took_the_start_commands() {
    let harness = Harness::start_with(
        Confirm::Always,
        Answer::Yes,
        Other::Auto { fallback: false },
        Vec::new(),
    )
    .await;
    let laptop = harness.other_key("laptop", OTHER_KEY).await;
    let (_desktop, desktop_socket, desktop_key) = agent_of_the_desktop(&harness).await;

    let script = format!(
        "SSH_AUTH_SOCK='{}'; {FORMER_SOCKET_VARIABLE}='{}'; \
         export SSH_AUTH_SOCK {FORMER_SOCKET_VARIABLE}; ssh-add -L; :",
        harness.socket.display(),
        harness.other.display()
    );
    let listed = run(harness
        .command_for("sh", &desktop_socket)
        .args(["-c", &script]))
    .await
    .unwrap();
    assert_eq!(lines(&listed), [harness.token_public(), laptop]);
    assert!(!listed.contains(&desktop_key), "{listed}");
}

/// The other order, `eval $(yubihelper agent); eval $(keychain --eval)`:
/// the shell ends up with the agent of the profile in `SSH_AUTH_SOCK`, and
/// `ssh` comes here because `IdentityAgent` says so. The agent `ssh` was
/// started with is the other one, not the one the shell had kept before.
#[tokio::test(flavor = "multi_thread")]
async fn other_agent_is_the_one_ssh_would_have_used_without_identity_agent() {
    let harness = Harness::start_with(
        Confirm::Always,
        Answer::Yes,
        Other::Auto { fallback: false },
        Vec::new(),
    )
    .await;
    harness.other_key("laptop", OTHER_KEY).await;
    let (_desktop, desktop_socket, _) = agent_of_the_desktop(&harness).await;
    let Some(server) = Server::start(&harness, "laptop").await else {
        return;
    };

    let output = run(server
        .login(&harness)
        .env("SSH_AUTH_SOCK", &harness.other)
        .env(FORMER_SOCKET_VARIABLE, &desktop_socket))
    .await
    .expect("login succeeds");
    assert!(output.contains("logged-in"), "{output}");
}

/// A throwaway `sshd` that accepts the key `name`.
struct Server {
    port: u16,
    _process: Child,
}

impl Server {
    async fn start(harness: &Harness, name: &str) -> Option<Self> {
        let sshd = Path::new("/usr/sbin/sshd");
        if !sshd.exists() {
            eprintln!("SKIPPED: {} is not installed", sshd.display());
            return None;
        }
        let dir = harness.dir.path().display();
        new_key(&harness.path("host_key"), "host").await;
        std::fs::write(harness.path("authorized_keys"), harness.public(name)).unwrap();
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
        // The host is known by an alias: what limits a key to a host is the
        // key of that host, and `ssh-add -h` looks it up by name.
        std::fs::write(
            harness.path("known_hosts"),
            format!("testhost {}\n", harness.public("host_key")),
        )
        .unwrap();
        std::fs::write(
            harness.path("ssh_config"),
            format!(
                "Host *\n  IdentityAgent {}\n  UserKnownHostsFile {dir}/known_hosts\n\
                 \x20 GlobalKnownHostsFile /dev/null\n  HostKeyAlias testhost\n\
                 \x20 StrictHostKeyChecking yes\n  BatchMode yes\n\
                 \x20 PreferredAuthentications publickey\n  IdentityFile none\n  LogLevel ERROR\n",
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

    fn login(&self, harness: &Harness) -> Command {
        let mut command = harness.command("ssh");
        command.args(["-F", "ssh_config", "-p", &self.port.to_string()]);
        command.args(["127.0.0.1", "echo", "logged-in"]);
        command
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn login_with_a_key_of_the_other_agent_names_the_host_in_the_question() {
    let harness = Harness::start(Confirm::Always, Answer::Yes).await;
    harness.other_key("laptop", OTHER_KEY).await;
    let Some(server) = Server::start(&harness, "laptop").await else {
        return;
    };

    let output = run(&mut server.login(&harness))
        .await
        .expect("login succeeds");
    assert!(output.contains("logged-in"), "{output}");
    // The key of the token was offered first and not accepted: no
    // signature was asked of it.
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);

    let questions = harness.questions();
    assert_eq!(questions.len(), 1, "{questions:?}");
    let user = std::env::var("USER").expect("USER is set");
    assert!(
        questions[0].contains(&format!("Куда: {user}@testhost")),
        "{}",
        questions[0]
    );
    assert!(
        questions[0].contains("есть в known_hosts"),
        "{}",
        questions[0]
    );
}

/// A key added with `ssh-add -h` is for logins to that host only, and the
/// other agent tells the host from what `ssh` announces on the connection.
/// The key is usable through this agent only if the announcement is passed
/// on, on the connection the request follows on.
#[tokio::test(flavor = "multi_thread")]
async fn key_limited_to_a_host_works_through_this_agent() {
    let harness = Harness::start(Confirm::Never, Answer::Yes).await;
    new_key(&harness.path("limited"), "for testhost only").await;
    let Some(server) = Server::start(&harness, "limited").await else {
        return;
    };
    run(harness
        .directly("ssh-add")
        .args(["-h", "testhost", "-H", "known_hosts", "limited"]))
    .await
    .expect("adding a key limited to a host");

    // The limit is in force: the other agent signs nothing with this key
    // on a connection that announced no session.
    run(&mut harness.sign_command("limited", "note"))
        .await
        .expect_err("the key is not for signing files");

    let output = run(&mut server.login(&harness))
        .await
        .expect("login succeeds");
    assert!(output.contains("logged-in"), "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_takes_the_question_off_the_screen_and_answers_no() {
    let harness = Harness::start(Confirm::Always, Answer::Stay).await;
    harness.other_key("laptop", OTHER_KEY).await;

    let mut command = harness.sign_command("laptop", "note");
    let client = tokio::spawn(async move { run(&mut command).await });
    eventually("the question is asked", || harness.questions().len() == 1).await;
    let question = std::fs::read_dir(harness.dir.path())
        .unwrap()
        .find_map(|entry| {
            entry
                .ok()?
                .file_name()
                .to_str()?
                .strip_prefix("asked.")?
                .parse::<u32>()
                .ok()
        })
        .expect("the process of the question");
    assert!(process_is_alive(question));

    let locked_at = std::time::Instant::now();
    harness.agent.session_locked();

    // Refused at once, not when the question gives up.
    client.await.unwrap().expect_err("refused");
    assert!(
        locked_at.elapsed() < Duration::from_secs(2),
        "the refusal took {:?}",
        locked_at.elapsed()
    );
    eventually("the question is closed", || !process_is_alive(question)).await;
    assert!(!harness.path("note.sig").exists());
}
