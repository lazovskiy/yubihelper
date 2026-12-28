//! User certificates for the keys of the token: the agent finds them in a
//! directory, offers them after the key and signs for them with the key.
//! Real OpenSSH programs are the clients and the authority.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use signature::Signer;
use ssh_key::public::KeyData;
use ssh_key::{PrivateKey, Signature};
use tempfile::TempDir;
use tokio::process::Command;
use yubihelper::agent::{self, Agent, Refuse, Settings};
use yubihelper::i18n::Lang;
use yubihelper::pin::PinEntry;
use yubihelper::prompt::Dialog;
use yubihelper::token::{Attendant, KeyInfo, Stage, Token, TokenError, TouchPolicy};
use yubihelper::upstream::Upstream;

const KEY_COMMENT: &str = "software test key";
/// The name the authority gives the certificates it issues here.
const KEY_ID: &str = "issued-for-the-test";

/// Signs in software after a short pause that stands in for the touch.
struct SoftToken {
    key: PrivateKey,
    signatures: AtomicUsize,
}

impl Token for SoftToken {
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
        Ok(vec![KeyInfo {
            key: self.key.public_key().key_data().clone(),
            comment: KEY_COMMENT.to_string(),
            touch: TouchPolicy::Always,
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
        if !attendant.proceed(Stage::Touch) {
            return Err(TokenError::Abandoned);
        }
        std::thread::sleep(Duration::from_millis(300));
        self.signatures.fetch_add(1, Ordering::SeqCst);
        self.key
            .try_sign(data)
            .map_err(|e| TokenError::Device(e.to_string()))
    }
}

struct Harness {
    dir: TempDir,
    socket: PathBuf,
    token: Arc<SoftToken>,
}

impl Harness {
    /// An agent that looks for certificates in the directory `dot-ssh`.
    /// The public key of the token is there as `key.pub`, and next to the
    /// directory is the key of an authority, `ca`.
    async fn start() -> Self {
        Self::start_looking_in("dot-ssh").await
    }

    /// As [`Harness::start`], with the agent looking for certificates in
    /// another directory than the one the key is in.
    async fn start_looking_in(certificates: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::create_dir(path("dot-ssh")).unwrap();

        keygen(&["-t", "ed25519", "-C", KEY_COMMENT], &path("key")).await;
        keygen(&["-t", "ed25519"], &path("ca")).await;
        let token = Arc::new(SoftToken {
            key: PrivateKey::read_openssh_file(&path("key")).unwrap(),
            signatures: AtomicUsize::new(0),
        });
        // From here on the private key exists only inside the token.
        std::fs::remove_file(path("key")).unwrap();
        std::fs::rename(path("key.pub"), path("dot-ssh/key.pub")).unwrap();

        // Each run of the dialog writes its text to `shown.<pid>`.
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{}/shown.'$$\nexec sleep 60\n",
            dir.path().display()
        );
        std::fs::write(path("dialog"), script).unwrap();
        std::fs::set_permissions(path("dialog"), std::fs::Permissions::from_mode(0o755)).unwrap();

        let settings = Settings {
            refuse: vec![Refuse::NoDialog],
            dialog: Dialog::new(vec![path("dialog").to_string_lossy().into_owned()]),
            pin: PinEntry::builtin(),
            touch_delay: Duration::from_millis(100),
            known_hosts: vec![path("known_hosts")],
            resolve_with_ssh: false,
            lang: Lang::En,
        };
        let socket = path("agent.sock");
        let listener = agent::bind(&socket).unwrap();
        let agent =
            Agent::with_certificates(token.clone(), settings, Upstream::off(), path(certificates));
        tokio::spawn(agent.serve(listener));
        Self { dir, socket, token }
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

    /// Has the authority issue a certificate for `key` with the options
    /// `more`; it lands next to the key, as `NAME-cert.pub`.
    async fn certify(&self, key: &str, more: &[&str]) {
        run(self
            .command("ssh-keygen")
            .args(["-q", "-s", "ca", "-I", KEY_ID])
            .args(more)
            .arg(key))
        .await
        .expect("issuing a certificate");
    }

    /// What `ssh-add -L` prints: the keys the agent offers, one per line.
    async fn listed(&self) -> Vec<String> {
        let listed = run(self.command("ssh-add").arg("-L")).await.unwrap();
        listed.lines().map(str::to_owned).collect()
    }

    /// The key of the token as `ssh-add -L` prints it.
    fn key_line(&self) -> String {
        self.token.key.public_key().to_openssh().unwrap()
    }

    /// The first two fields of a certificate file: what the agent hands out.
    fn certificate(&self, file: &str) -> String {
        let text = std::fs::read_to_string(self.path(file)).unwrap();
        let fields: Vec<&str> = text.split_whitespace().take(2).collect();
        fields.join(" ")
    }

    /// Texts of the dialogs shown so far.
    fn dialogs(&self) -> Vec<String> {
        std::fs::read_dir(self.dir.path())
            .unwrap()
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                path.file_name()?.to_str()?.strip_prefix("shown.")?;
                std::fs::read_to_string(path).ok()
            })
            .collect()
    }
}

async fn keygen(kind: &[&str], file: &Path) {
    run(Command::new("ssh-keygen")
        .args(["-q", "-N", ""])
        .args(kind)
        .arg("-f")
        .arg(file))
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

fn current_user() -> String {
    std::env::var("USER").expect("USER is set")
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_is_listed_after_its_key() {
    let harness = Harness::start().await;
    harness
        .certify("dot-ssh/key.pub", &["-n", "alice", "-V", "+1h"])
        .await;

    let listed = harness.listed().await;

    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(listed[0], harness.key_line());
    assert_eq!(
        listed[1],
        format!(
            "{} {KEY_COMMENT}",
            harness.certificate("dot-ssh/key-cert.pub")
        )
    );
}

/// `ssh-keygen` issues such a certificate when no period is asked for.
#[tokio::test(flavor = "multi_thread")]
async fn certificate_that_never_expires_is_listed() {
    let harness = Harness::start().await;
    harness.certify("dot-ssh/key.pub", &["-n", "alice"]).await;

    let listed = harness.listed().await;

    assert_eq!(listed.len(), 2, "{listed:?}");
    assert!(
        listed[1].starts_with(&harness.certificate("dot-ssh/key-cert.pub")),
        "{listed:?}"
    );
}

/// Nothing is told to the agent when a certificate is issued or replaced:
/// the next request for the keys finds what is in the directory then.
#[tokio::test(flavor = "multi_thread")]
async fn certificate_issued_while_the_agent_runs_is_found() {
    let harness = Harness::start().await;
    assert_eq!(harness.listed().await, [harness.key_line()]);

    harness
        .certify("dot-ssh/key.pub", &["-n", "alice", "-V", "+1h"])
        .await;
    let first = harness.certificate("dot-ssh/key-cert.pub");
    assert!(harness.listed().await[1].starts_with(&first));

    harness
        .certify("dot-ssh/key.pub", &["-n", "bob", "-V", "+2h"])
        .await;
    let second = harness.certificate("dot-ssh/key-cert.pub");
    assert_ne!(first, second);
    let listed = harness.listed().await;
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert!(listed[1].starts_with(&second), "{listed:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_out_of_its_period_is_not_listed() {
    let harness = Harness::start().await;
    harness
        .certify("dot-ssh/key.pub", &["-n", "alice", "-V", "-2h:-1h"])
        .await;
    std::fs::rename(
        harness.path("dot-ssh/key-cert.pub"),
        harness.path("dot-ssh/expired-cert.pub"),
    )
    .unwrap();
    harness
        .certify("dot-ssh/key.pub", &["-n", "alice", "-V", "+1h:+2h"])
        .await;

    assert_eq!(harness.listed().await, [harness.key_line()]);
}

/// Only a user certificate for a key of the token is offered.
#[tokio::test(flavor = "multi_thread")]
async fn other_files_are_not_listed() {
    let harness = Harness::start().await;
    // A certificate for a key that is not on the token.
    keygen(&["-t", "ed25519"], &harness.path("dot-ssh/other")).await;
    harness
        .certify("dot-ssh/other.pub", &["-n", "alice", "-V", "+1h"])
        .await;
    // A host certificate for the key of the token.
    harness
        .certify(
            "dot-ssh/key.pub",
            &["-h", "-n", "host.example", "-V", "+1h"],
        )
        .await;
    // Files that only have the name of a certificate.
    std::fs::write(harness.path("dot-ssh/junk-cert.pub"), "not a certificate\n").unwrap();
    std::fs::copy(
        harness.path("dot-ssh/key.pub"),
        harness.path("dot-ssh/plain-cert.pub"),
    )
    .unwrap();
    std::fs::create_dir(harness.path("dot-ssh/directory-cert.pub")).unwrap();

    assert_eq!(harness.listed().await, [harness.key_line()]);
}

/// A user certificate under a name that is not a certificate's is left
/// alone: `ssh-add` would not have picked it up either.
#[tokio::test(flavor = "multi_thread")]
async fn certificate_under_another_name_is_not_listed() {
    let harness = Harness::start().await;
    harness
        .certify("dot-ssh/key.pub", &["-n", "alice", "-V", "+1h"])
        .await;
    std::fs::rename(
        harness.path("dot-ssh/key-cert.pub"),
        harness.path("dot-ssh/key-cert.pub.old"),
    )
    .unwrap();

    assert_eq!(harness.listed().await, [harness.key_line()]);
}

/// A throwaway `sshd` that trusts the authority of the harness and no key:
/// a login that succeeds was made with a certificate.
struct Server {
    port: String,
    _process: tokio::process::Child,
}

impl Server {
    /// `client_options` are lines for the `ssh_config` the client is to use.
    async fn start(harness: &Harness, client_options: &str) -> Option<Self> {
        let sshd = Path::new("/usr/sbin/sshd");
        if !sshd.exists() {
            eprintln!("SKIPPED: {} is not installed", sshd.display());
            return None;
        }
        let dir = harness.dir.path().display();
        keygen(&["-t", "ed25519"], &harness.path("host_key")).await;
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        std::fs::write(
            harness.path("sshd_config"),
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {dir}/host_key\n\
                 TrustedUserCAKeys {dir}/ca.pub\nAuthorizedKeysFile none\nStrictModes no\n\
                 UsePAM no\nPidFile {dir}/sshd.pid\nPasswordAuthentication no\n\
                 KbdInteractiveAuthentication no\n"
            ),
        )
        .unwrap();
        std::fs::write(
            harness.path("ssh_config"),
            format!(
                "Host *\n  IdentityAgent {}\n  UserKnownHostsFile {dir}/known_hosts\n\
                 \x20 GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking accept-new\n\
                 \x20 BatchMode yes\n  PreferredAuthentications publickey\n\
                 \x20 LogLevel ERROR\n{client_options}",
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
            port: port.to_string(),
            _process: process,
        })
    }

    /// Logs in and runs `echo logged-in` there.
    async fn login(&self, harness: &Harness) -> Result<String, String> {
        run(harness.command("ssh").args([
            "-F",
            "ssh_config",
            "-p",
            &self.port,
            "localhost",
            "echo",
            "logged-in",
        ]))
        .await
    }
}

/// The client is told nothing but the agent: no key file, no certificate
/// file. That is how it was with a key and a certificate added by `ssh-add`.
#[tokio::test(flavor = "multi_thread")]
async fn login_with_the_certificate_from_the_agent() {
    let harness = Harness::start().await;
    let user = current_user();
    harness.certify("dot-ssh/key.pub", &["-n", &user]).await;
    let options = "  IdentityFile none\n  CertificateFile none\n";
    let Some(server) = Server::start(&harness, options).await else {
        return;
    };

    let output = server.login(&harness).await.expect("login succeeds");

    assert_eq!(output.trim(), "logged-in");
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 1);
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    let expected = format!("Certificate: {KEY_ID}\n       Issued for: {user}\n");
    assert!(dialogs[0].contains(&expected), "{}", dialogs[0]);
    assert!(dialogs[0].contains(KEY_COMMENT), "{}", dialogs[0]);
}

/// Without a certificate the same server lets nobody in: what the test
/// above shows is the certificate at work, not a server that accepts the key.
#[tokio::test(flavor = "multi_thread")]
async fn login_without_a_certificate_is_refused_by_that_server() {
    let harness = Harness::start().await;
    let options = "  IdentityFile none\n  CertificateFile none\n";
    let Some(server) = Server::start(&harness, options).await else {
        return;
    };

    let refused = server.login(&harness).await.expect_err("no way in");

    assert!(refused.contains("Permission denied"), "{refused}");
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
}

/// The certificate is a file the client is pointed at and the agent does
/// not find: the agent signs with the key all the same, and the dialog says
/// which certificate the login presents.
#[tokio::test(flavor = "multi_thread")]
async fn login_with_a_certificate_the_client_has_as_a_file() {
    let harness = Harness::start_looking_in("no-such-directory").await;
    let user = current_user();
    harness.certify("dot-ssh/key.pub", &["-n", &user]).await;
    assert_eq!(harness.listed().await, [harness.key_line()]);
    let dir = harness.dir.path().display();
    let options = format!(
        "  IdentityFile {dir}/dot-ssh/key.pub\n  CertificateFile {dir}/dot-ssh/key-cert.pub\n"
    );
    let Some(server) = Server::start(&harness, &options).await else {
        return;
    };

    let output = server.login(&harness).await.expect("login succeeds");

    assert_eq!(output.trim(), "logged-in");
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    let expected = format!("Certificate: {KEY_ID}\n       Issued for: {user}\n");
    assert!(dialogs[0].contains(&expected), "{}", dialogs[0]);
}

/// A client may ask for a signature and name the certificate instead of
/// the key. `ssh-keygen -Y sign` does when it is given the certificate.
#[tokio::test(flavor = "multi_thread")]
async fn signature_asked_for_with_the_certificate_is_made_with_the_key() {
    let harness = Harness::start().await;
    harness
        .certify("dot-ssh/key.pub", &["-n", "alice", "-V", "+1h"])
        .await;
    std::fs::write(harness.path("letter"), "content of the letter").unwrap();

    run(harness.command("ssh-keygen").args([
        "-Y",
        "sign",
        "-n",
        "test",
        "-f",
        "dot-ssh/key-cert.pub",
        "letter",
    ]))
    .await
    .expect("the agent signs");

    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 1);
    let mut check = harness.command("ssh-keygen");
    check
        .args(["-Y", "check-novalidate", "-n", "test", "-f"])
        .arg("dot-ssh/key-cert.pub")
        .args(["-s", "letter.sig"])
        .stdin(std::fs::File::open(harness.path("letter")).unwrap());
    run(&mut check).await.expect("the signature is good");
}
