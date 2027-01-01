//! The SSH agent protocol server.
//!
//! One connection is one client process. A signature request reserves the
//! token, shows the touch dialog and then waits for whichever comes first:
//! the signature, the user dismissing the dialog, or the client hanging up.
//!
//! What is asked about a key that is not on the token goes to the other
//! agent, see `upstream`.

use std::collections::HashSet;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use ssh_agent_lib::proto::{Extension, PublicCredential, Request, Response, SignRequest};
use ssh_agent_lib::ssh_encoding::{Decode, Encode};
use ssh_key::public::KeyData;
use ssh_key::{Certificate, Fingerprint, HashAlg, Signature};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Child;
use tokio::sync::{Mutex, OwnedMutexGuard, mpsc};
use tokio::task::{JoinHandle, spawn_blocking};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use crate::askpass::{self, Waiting};
use crate::consent;
use crate::hosts::{ClientTarget, HostKeys, HostMatch};
use crate::i18n::Lang;
use crate::locked;
use crate::peer::{self, Process};
use crate::pin::{self, Pin, PinEntry};
use crate::platform;
use crate::prompt::{self, Details, Dialog, Host, Target};
use crate::request::{self, Bind, HostIdentity, HostKey, Purpose};
use crate::sshconfig::SshConfig;
use crate::tags::{self, Marks};
use crate::token::{Attendant, KeyInfo, PinAnswer, PinAsk, Stage, Token, TokenError, TouchPolicy};
use crate::upstream::{Confirm, Link, Upstream};
use crate::usercert::{self, UserCertificate};
use crate::wire::{self, Identity, MAX_MESSAGE_LEN};

/// How long the other agent is given for what takes it no time: its list
/// of keys, taking note of a session. A signature is not among these: the
/// other agent may be asking its user.
const OTHER_AGENT_TIMEOUT: Duration = Duration::from_secs(2);

/// A dialog that exits with an error this soon most likely never got on screen.
const DIALOG_STARTUP: Duration = Duration::from_millis(300);

/// How many times the dialog is started for one request before giving up on it.
const DIALOG_ATTEMPTS: u32 = 2;

/// Sessions one connection may announce, the same as in OpenSSH.
const MAX_BINDS: usize = 16;

const SESSION_BIND: &str = "session-bind@openssh.com";

/// Touch timeout of a YubiKey as documented by Yubico.
const DEFAULT_TOUCH_TIMEOUT: Duration = Duration::from_secs(15);

/// A refusal that comes sooner than this is not a touch timeout.
const SHORTEST_TOUCH_TIMEOUT: Duration = Duration::from_secs(1);

/// A request the agent refuses instead of only saying what is wrong with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refuse {
    /// The touch dialog is configured and could not be shown: the key
    /// would blink with nothing on screen that says for whom.
    NoDialog,
    /// The data is neither an SSH login nor an SSH signature.
    UnknownData,
    /// A login whose server cannot be determined: the session the client
    /// announced is not the one it signs, or a forwarded agent relays a
    /// request that does not name the server in the signed data.
    HostMismatch,
    /// A key of the token that can sign without a touch: its slot has the
    /// touch policy "never" or "cached". Such a key is not offered either.
    NoTouch,
}

pub struct Settings {
    /// What is refused, see [`Refuse`].
    pub refuse: Vec<Refuse>,
    /// `None` disables the dialog.
    pub dialog: Option<Dialog>,
    /// How the PIN is asked for.
    pub pin: PinEntry,
    /// How long a signature with an unknown touch policy may take before the
    /// dialog is shown.
    pub touch_delay: Duration,
    pub known_hosts: Vec<PathBuf>,
    pub resolve_with_ssh: bool,
    /// The language of the dialogs.
    pub lang: Lang,
}

/// The files of the user the agent reads on top of its own settings.
#[derive(Clone, Debug, Default)]
pub struct Files {
    /// The directory with the user's certificates, `~/.ssh`. `None`: the
    /// agent offers no certificates for the keys of the token.
    pub certificates: Option<PathBuf>,
    /// The `ssh_config` files, the user's first. Their hosts are tried
    /// against the hashed names of `known_hosts`, and their aliases are
    /// shown next to an address. Empty: none is read.
    pub ssh_config: Vec<PathBuf>,
}

pub struct Agent {
    token: Arc<dyn Token>,
    settings: Settings,
    /// Held by the request whose signature is being made, from before the
    /// PIN is asked for until the key has answered: there is one dialog at
    /// a time. Access to the device itself is the token's to guard.
    signing: Arc<Mutex<()>>,
    /// How long the key waits for a touch, in milliseconds. The key does not
    /// tell; this starts as the documented value and is replaced by what is
    /// observed when a request runs into the timeout.
    touch_timeout_ms: Arc<AtomicU64>,
    /// When the key began to wait for the touch of a request that was
    /// cancelled since, and is still waiting: see `leave_to_finish`.
    waits_out: Arc<std::sync::Mutex<Option<Instant>>>,
    /// Marks handed out to `ssh` processes, see `tags`.
    marks: Arc<std::sync::Mutex<Marks>>,
    /// Where the keys that are not on the token come from.
    upstream: Upstream,
    /// The requests the other agent is working on, for its askpass to
    /// find the dialog of the one it is asked about.
    waiting: Arc<std::sync::Mutex<Waiting>>,
    files: Files,
    /// A window that tells of something, see [`Agent::tell`], is on screen.
    telling: Arc<AtomicBool>,
    /// The certificates the user was told are out of date. A renewed file
    /// holds another certificate.
    stale_told: Arc<std::sync::Mutex<HashSet<Vec<u8>>>>,
    /// Cancelled when the screen is locked or the computer goes to sleep,
    /// and replaced then: the requests that came before the lock are given
    /// up, those that come after it are not.
    unlocked: std::sync::Mutex<CancellationToken>,
}

/// Says when nobody should get the answer to a request any more: its
/// client went away, or the screen was locked while it waited.
#[derive(Clone)]
struct Cancel {
    /// Cancelled in both cases.
    token: CancellationToken,
    /// Cancelled by the lock alone.
    lock: CancellationToken,
}

impl Cancel {
    /// For a request that arrives while `lock` is not cancelled.
    fn until(lock: CancellationToken) -> Self {
        Self {
            token: lock.child_token(),
            lock,
        }
    }

    /// Why the request is given up.
    fn why(&self) -> &'static str {
        if self.lock.is_cancelled() {
            "the screen was locked or the computer goes to sleep"
        } else {
            "the client went away"
        }
    }
}

/// A request that only its client can give up: no lock reaches it.
impl From<CancellationToken> for Cancel {
    fn from(token: CancellationToken) -> Self {
        Self {
            token,
            lock: CancellationToken::new(),
        }
    }
}

impl std::ops::Deref for Cancel {
    type Target = CancellationToken;

    fn deref(&self) -> &CancellationToken {
        &self.token
    }
}

/// How long a window that only tells of something stays when nobody
/// closes it.
const TELLING_TIME: Duration = Duration::from_secs(5 * 60);

/// The agent's side of a signature in progress, on the token's thread.
struct Attending {
    /// Cancelled once nobody waits for the signature any more.
    abandoned: CancellationToken,
    /// Tells the request's task that the key is about to wait for a touch.
    touch_tx: mpsc::UnboundedSender<()>,
    pin: PinEntry,
    details: Details,
    /// The user said "do not ask me again" when asked about this request.
    accept: bool,
}

impl Attendant for Attending {
    fn accepts_untouched(&self) -> bool {
        self.accept
    }

    fn proceed(&mut self, stage: Stage) -> bool {
        let proceed = !self.abandoned.is_cancelled();
        if proceed && stage == Stage::Touch {
            let _ = self.touch_tx.send(());
        }
        proceed
    }

    fn pin(&mut self, request: &str, error: Option<&str>) -> Result<Pin, TokenError> {
        let text = prompt::render_pin(&self.details, request, error);
        let abandoned = &self.abandoned;
        self.pin.ask(&text, &|| abandoned.is_cancelled())
    }

    fn pin_with_names(&mut self, ask: &PinAsk<'_>) -> Result<PinAnswer, TokenError> {
        let text = prompt::render_pin(&self.details, ask.request, ask.error);
        let abandoned = &self.abandoned;
        self.pin
            .ask_with_names(&text, ask.names, ask.defaults, ask.renaming, &|| {
                abandoned.is_cancelled()
            })
    }
}

/// State of one client connection.
struct Session {
    peer_pid: Option<u32>,
    /// Sessions the client announced with `session-bind@openssh.com`, verified.
    binds: Vec<Bind>,
    other: Other,
    /// The keys the other agent listed when it was last asked.
    other_keys: Vec<Identity>,
    /// The key `yubihelper accept` asked about over this connection and
    /// has not given the PIN for yet.
    accepting: Option<KeyInfo>,
}

/// The connection of one client to its other agent.
enum Other {
    /// Not looked for yet: most clients never ask for anything but a key of
    /// the token.
    Untried,
    Open(Link),
    /// There is none, or it failed: this client goes on without it.
    Closed,
}

#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("the certificate is for a key that is not on the token")]
    Certificate,
    #[error("cancelled: {0}")]
    Cancelled(&'static str),
    #[error("refused by the policy: {0}")]
    Policy(&'static str),
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("the other agent: {0}")]
    OtherAgent(&'static str),
    #[error("internal error: {0}")]
    Internal(String),
}

impl Agent {
    /// An agent for the keys of the token alone.
    pub fn new(token: Arc<dyn Token>, settings: Settings) -> Arc<Self> {
        Self::with_upstream(token, settings, Upstream::off())
    }

    /// An agent that also offers the keys of another agent, see `upstream`.
    pub fn with_upstream(
        token: Arc<dyn Token>,
        settings: Settings,
        upstream: Upstream,
    ) -> Arc<Self> {
        Self::with_files(token, settings, upstream, Files::default())
    }

    /// An agent that, on top of [`Agent::with_upstream`], offers the user
    /// certificates it finds in `directory` for the keys of the token.
    pub fn with_certificates(
        token: Arc<dyn Token>,
        settings: Settings,
        upstream: Upstream,
        directory: PathBuf,
    ) -> Arc<Self> {
        let files = Files {
            certificates: Some(directory),
            ..Files::default()
        };
        Self::with_files(token, settings, upstream, files)
    }

    /// An agent that, on top of [`Agent::with_upstream`], reads `files`.
    pub fn with_files(
        token: Arc<dyn Token>,
        settings: Settings,
        upstream: Upstream,
        files: Files,
    ) -> Arc<Self> {
        Arc::new(Self {
            token,
            settings,
            signing: Arc::new(Mutex::new(())),
            touch_timeout_ms: Arc::new(AtomicU64::new(DEFAULT_TOUCH_TIMEOUT.as_millis() as u64)),
            waits_out: Arc::default(),
            marks: Arc::default(),
            upstream,
            waiting: Arc::default(),
            files,
            telling: Arc::default(),
            stale_told: Arc::default(),
            unlocked: std::sync::Mutex::default(),
        })
    }

    /// The screen is locked or the computer goes to sleep: whoever is at
    /// the machine from now on is not known to be the user.
    ///
    /// The PIN is forgotten, and every request that waits is refused: one
    /// in the queue, one with a dialog on screen, one whose key waits for a
    /// touch. The dialogs are closed. A key that blinks keeps blinking, as
    /// nothing can stop it, but the signature of a touch goes nowhere. The
    /// requests that come after this are served as before.
    pub fn session_locked(&self) {
        let before = std::mem::take(&mut *locked(&self.unlocked));
        before.cancel();
        self.token.forget();
    }

    /// Accepts connections until the listener fails for good.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> io::Result<()> {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let agent = self.clone();
                    tokio::spawn(async move { agent.connection(stream).await });
                }
                Err(e) => {
                    // Typically a file descriptor shortage; it passes.
                    log::error!("accepting a connection: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    async fn connection(self: Arc<Self>, stream: UnixStream) {
        // The mode of the socket file keeps other users out, but the file is
        // only as private as its directory. Who is really there, the kernel
        // tells.
        let peer = match stream.peer_cred() {
            Ok(peer) if peer_allowed(peer.uid(), platform::user_id()) => peer,
            Ok(peer) => {
                log::warn!("connection of another user (uid {}) refused", peer.uid());
                return;
            }
            Err(e) => {
                log::warn!("connection refused, who connected is not known: {e}");
                return;
            }
        };
        let peer_pid = peer.pid().and_then(|pid| u32::try_from(pid).ok());
        let mut session = Session {
            peer_pid,
            binds: Vec::new(),
            other: Other::Untried,
            other_keys: Vec::new(),
            accepting: None,
        };
        let mut codec = LengthDelimitedCodec::new();
        codec.set_max_frame_length(MAX_MESSAGE_LEN);
        let mut frames = Framed::new(stream, codec);
        // The message that arrived while another was being answered. One at
        // most: reading stops there until the answer is sent.
        let mut read_ahead = None;
        let mut hung_up = false;

        loop {
            let mut frame = match read_ahead.take() {
                Some(frame) => frame,
                None => match frames.next().await {
                    Some(Ok(frame)) => frame,
                    _ => return,
                },
            };
            // An answer may take as long as a touch, or as the other agent
            // takes: meanwhile the client is watched, and its going away
            // ends the work.
            let cancel = Cancel::until(locked(&self.unlocked).clone());
            let response = {
                let work = self.respond(&mut session, &mut frame, cancel.clone());
                tokio::pin!(work);
                let mut watching = true;
                loop {
                    tokio::select! {
                        response = &mut work => break response,
                        next = frames.next(), if watching => {
                            watching = false;
                            match next {
                                Some(Ok(frame)) => read_ahead = Some(frame),
                                _ => {
                                    hung_up = true;
                                    cancel.cancel();
                                }
                            }
                        }
                    }
                }
            };
            if hung_up {
                return;
            }
            if frames.send(Bytes::from(response)).await.is_err() {
                return;
            }
        }
    }

    /// Answers one message of the client.
    ///
    /// The message is told by its first byte and decoded only when it is
    /// for this agent. One for the other agent goes there as it came: among
    /// those are the private key of `ssh-add` and the passphrase of
    /// `ssh-add -x`, which have no business in more memory than they
    /// arrived in.
    async fn respond(
        &self,
        session: &mut Session,
        frame: &mut [u8],
        cancel: impl Into<Cancel>,
    ) -> Vec<u8> {
        let cancel = cancel.into();
        match frame.first().copied() {
            Some(wire::SIGN_REQUEST) => self.sign_message(session, frame, cancel).await,
            Some(wire::REQUEST_IDENTITIES) => self.list(session, &cancel).await,
            Some(wire::EXTENSION) => match wire::extension(frame) {
                Some((name, details)) if name == consent::EXTENSION.as_bytes() => {
                    let answer = self.word_about_untouched(session, details).await;
                    // The PIN came in this message and goes no further.
                    frame.zeroize();
                    answer
                }
                _ => self.extension(session, frame, &cancel).await,
            },
            // `ssh-add -D`: the keys of the token live on the device, what
            // can be dropped is the PIN. The other agent drops its keys.
            Some(wire::REMOVE_ALL_IDENTITIES) => {
                self.token.forget();
                log::info!("cached PIN dropped on client request");
                let _ = self
                    .relay(session, frame, &cancel, Some(OTHER_AGENT_TIMEOUT))
                    .await;
                vec![wire::SUCCESS]
            }
            Some(_) => {
                let answer = self.relay(session, frame, &cancel, None).await;
                frame.zeroize();
                answer.unwrap_or_else(failure)
            }
            None => failure(),
        }
    }

    /// The connection of this client to its other agent, looked for and
    /// opened when it is first needed.
    async fn other<'a>(&self, session: &'a mut Session) -> Option<&'a mut Link> {
        if matches!(session.other, Other::Untried) {
            session.other = match self.upstream.connect(session.peer_pid).await {
                Some(link) => Other::Open(link),
                None => Other::Closed,
            };
        }
        match &mut session.other {
            Other::Open(link) => Some(link),
            Other::Untried | Other::Closed => None,
        }
    }

    /// Passes a message on to the other agent and returns its answer.
    /// `None` when there is no such agent, when it failed, took longer
    /// than `limit` or when the client went away meanwhile: after any of
    /// these the client goes on without the other agent.
    async fn relay(
        &self,
        session: &mut Session,
        message: &[u8],
        cancel: &Cancel,
        limit: Option<Duration>,
    ) -> Option<Vec<u8>> {
        let link = self.other(session).await?;
        let path = link.path().to_path_buf();
        let call = link.call(message);
        let answer = tokio::select! {
            answer = async {
                match limit {
                    Some(limit) => tokio::time::timeout(limit, call)
                        .await
                        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time"))),
                    None => call.await,
                }
            } => answer,
            _ = cancel.cancelled() => Err(io::Error::other(cancel.why())),
        };
        match answer {
            Ok(answer) => Some(answer),
            Err(e) => {
                // The answer to what was sent may still come: nothing more
                // can be asked on this connection.
                session.other = Other::Closed;
                log::warn!(
                    "the agent at {} is left out for this client: {e}",
                    path.display()
                );
                None
            }
        }
    }

    /// The keys of the token and, after them, those of the other agent. A
    /// key both have is the token's: its use is the one that is seen.
    async fn list(&self, session: &mut Session, cancel: &Cancel) -> Vec<u8> {
        let own = self.keys().await;
        let other_answered = self.ask_other_for_keys(session, cancel).await;
        let hidden = self.settings.refuse.contains(&Refuse::NoTouch);
        let own = match own {
            // What would be refused is not offered.
            Ok(own) => own
                .into_iter()
                .filter(|key| !(hidden && key.touch.signs_untouched()))
                .collect(),
            Err(e) if other_answered => {
                // Without the YubiKey the other keys are still there.
                log::warn!("listing the keys of the token: {e}");
                Vec::new()
            }
            Err(e) => {
                log::warn!("listing keys: {e}");
                return failure();
            }
        };
        let own_keys: Vec<KeyData> = own.iter().map(|key| key.key.clone()).collect();
        let certificates = match own.is_empty() {
            true => Vec::new(),
            false => self.current_certificates(own_keys).await,
        };
        // As in `ssh-agent` after `ssh-add`: a key, then its certificates.
        let mut keys = Vec::new();
        for key in own {
            let Some(blob) = key_blob(&key.key) else {
                continue;
            };
            let issued = certificates.iter().filter(|c| c.public_key == key.key);
            let certified: Vec<Identity> = issued
                .map(|certificate| Identity {
                    blob: certificate.blob.clone(),
                    comment: key.comment.clone(),
                })
                .collect();
            keys.push(Identity {
                blob,
                comment: key.comment,
            });
            keys.extend(certified);
        }
        for key in &session.other_keys {
            if !keys.iter().any(|own| own.blob == key.blob) {
                keys.push(key.clone());
            }
        }
        wire::identities_answer(&keys)
    }

    /// The user certificates of the directory that a server would accept
    /// now. Read at every request: a certificate that was issued a moment
    /// ago is offered without anything being told to the agent.
    ///
    /// One that is out of date is left out, and `ssh` then says no more
    /// than that the login was refused. The user is told why, once for
    /// each such certificate of a key in `own`.
    async fn current_certificates(&self, own: Vec<KeyData>) -> Vec<UserCertificate> {
        let Some(directory) = self.files.certificates.clone() else {
            return Vec::new();
        };
        let found = spawn_blocking(move || usercert::in_directory(&directory))
            .await
            .unwrap_or_default();
        let mut current = Vec::new();
        for (file, certificate) in found {
            if certificate.is_current() {
                current.push(certificate);
            } else if own.contains(&certificate.public_key) {
                self.tell_of_stale(&file, &certificate);
            }
        }
        current
    }

    /// Tells the user that the certificate in `file` is out of date,
    /// unless they were told of this very certificate before.
    fn tell_of_stale(&self, file: &Path, certificate: &UserCertificate) {
        if locked(&self.stale_told).contains(&certificate.blob) {
            return;
        }
        log::warn!(
            "the certificate \"{}\" in {} is out of date and is not offered",
            certificate.key_id,
            file.display()
        );
        let text = prompt::render_stale(self.settings.lang, &described(certificate), file);
        // Said once, if it could be said at all: with another window in
        // the way the next listing of the keys tries again.
        if self.settings.dialog.is_none() || self.tell(&text) {
            locked(&self.stale_told).insert(certificate.blob.clone());
        }
    }

    /// Shows a window that asks for nothing and waits for nobody: it
    /// stays until the user closes it. One at a time, so that a client
    /// that tries again and again does not fill the screen. Tells whether
    /// the window was shown.
    fn tell(&self, text: &prompt::Text) -> bool {
        let Some(dialog) = &self.settings.dialog else {
            return false;
        };
        if self.telling.swap(true, Ordering::SeqCst) {
            return false;
        }
        let telling = self.telling.clone();
        match dialog.spawn(text) {
            Ok(mut child) => {
                tokio::spawn(async move {
                    // Dropping the child closes the window.
                    let _ = tokio::time::timeout(TELLING_TIME, child.wait()).await;
                    telling.store(false, Ordering::SeqCst);
                });
                true
            }
            Err(e) => {
                log::warn!("cannot show the window: {e}");
                telling.store(false, Ordering::SeqCst);
                false
            }
        }
    }

    /// Refuses a login whose certificate is out of date by the clock of
    /// this machine, and tells the user. A server that keeps the same
    /// time would refuse it after the touch; `sshd` refuses it before it
    /// lets the client ask for a signature at all.
    fn refuse_stale_certificate(&self, details: &Details) -> Result<(), Refusal> {
        let stale = details
            .certificate
            .as_ref()
            .is_some_and(|certificate| certificate.validity.is_out_of_date());
        if !stale {
            return Ok(());
        }
        self.tell(&prompt::render_refused(details));
        Err(Refusal::Policy("the certificate is out of date"))
    }

    /// Asks the other agent for its keys and keeps them with the session.
    /// Tells whether it answered with a list.
    async fn ask_other_for_keys(&self, session: &mut Session, cancel: &Cancel) -> bool {
        session.other_keys.clear();
        let answer = self
            .relay(
                session,
                &[wire::REQUEST_IDENTITIES],
                cancel,
                Some(OTHER_AGENT_TIMEOUT),
            )
            .await;
        match answer.as_deref().and_then(wire::identities) {
            Some(keys) => {
                session.other_keys = keys;
                true
            }
            None => false,
        }
    }

    async fn extension(&self, session: &mut Session, frame: &[u8], cancel: &Cancel) -> Vec<u8> {
        let Ok(Request::Extension(extension)) = Request::decode(&mut &frame[..]) else {
            log::debug!("undecodable extension request");
            return failure();
        };
        match extension.name.as_str() {
            tags::EXTENSION => encode(self.issue_mark(session).await),
            // For a second start of the agent, which reports this one instead.
            tags::PID_EXTENSION => encode(Response::ExtensionResponse(Extension {
                name: tags::PID_EXTENSION.to_string(),
                details: std::process::id().to_be_bytes().to_vec().into(),
            })),
            askpass::EXTENSION => self.dialog_for_askpass(session, &extension),
            SESSION_BIND => {
                let response = bind_session(session, &extension);
                // The other agent keeps its own record of the session: its
                // keys may be limited to certain hosts. What it makes of
                // the announcement is its own business.
                let _ = self
                    .relay(session, frame, cancel, Some(OTHER_AGENT_TIMEOUT))
                    .await;
                encode(response)
            }
            _ => self
                .relay(session, frame, cancel, None)
                .await
                .unwrap_or_else(failure),
        }
    }

    /// Hands `yubihelper-askpass`, which the other agent runs to ask about
    /// a key, the dialog of the request that waits for that key.
    ///
    /// Whoever takes the dialog is trusted to have shown it: the request
    /// is not asked about again. So it is handed only to this program, and
    /// not over a connection `ssh` has announced a session on: a host that
    /// a forwarded agent serves must not take the dialog of its own request.
    fn dialog_for_askpass(&self, session: &Session, extension: &Extension) -> Vec<u8> {
        let is_askpass =
            session.binds.is_empty() && session.peer_pid.is_some_and(peer::runs_this_program);
        if !is_askpass {
            log::warn!("the dialog of a request asked for by a program that is not this one");
            return failure();
        }
        let Some(fingerprint) = askpass::decode_request(extension.details.as_ref()) else {
            log::debug!("undecodable request for the dialog of a request");
            return failure();
        };
        let dialog = locked(&self.waiting).take(fingerprint);
        if dialog.is_none() {
            log::warn!(
                "the other agent asks about the key {fingerprint}, which no request passed on to it waits for"
            );
        }
        encode(Response::ExtensionResponse(Extension {
            name: askpass::EXTENSION.to_string(),
            details: askpass::encode_reply(dialog.as_ref()).into(),
        }))
    }

    /// Hands the program that ran the asking helper its mark.
    async fn issue_mark(&self, session: &Session) -> Response {
        let Some(helper) = session.peer_pid else {
            return Response::Failure;
        };
        let marks = self.marks.clone();
        let issued = spawn_blocking(move || {
            let owner = peer::invoker(helper)
                .ok_or_else(|| io::Error::other("the asking process is gone"))?;
            locked(&marks).issue(owner, tags::system_random, |process| {
                peer::identify(process.pid) == Some(process)
            })
        })
        .await;
        match issued {
            Ok(Ok((mark, fresh))) => Response::ExtensionResponse(Extension {
                name: tags::EXTENSION.to_string(),
                details: tags::encode_reply(&mark, fresh).into(),
            }),
            Ok(Err(e)) => {
                log::warn!("no mark issued: {e}");
                Response::Failure
            }
            Err(e) => {
                log::error!("issuing a mark: {e}");
                Response::Failure
            }
        }
    }

    async fn keys(&self) -> Result<Vec<KeyInfo>, Refusal> {
        let token = self.token.clone();
        spawn_blocking(move || token.keys())
            .await
            .map_err(|e| Refusal::Internal(e.to_string()))?
            .map_err(Refusal::Token)
    }

    /// A signature request: for the token when the key is its own, for the
    /// other agent otherwise.
    async fn sign_message(&self, session: &mut Session, frame: &[u8], cancel: Cancel) -> Vec<u8> {
        // A certificate for a key of the token: the client names the
        // certificate, the signature is made with the key, as `ssh-agent`
        // does. Whether the certificate is any good is for the server.
        if let Some((blob, data)) = wire::sign_request(&frame[1..])
            && let Some(flags) = wire::sign_flags(&frame[1..])
            && let Some(certificate) = UserCertificate::decode(blob)
            && let Some(key) = key_blob(&certificate.public_key)
            && self.is_own(&key).await
        {
            let request = SignRequest {
                credential: PublicCredential::Key(certificate.public_key.clone()),
                data: data.to_vec(),
                flags,
            };
            return encode(self.sign(session, request, cancel).await);
        }
        if !self.upstream.is_off()
            && let Some((blob, data)) = wire::sign_request(&frame[1..])
            && !self.is_own(blob).await
        {
            return match self
                .try_sign_with_other(session, frame, blob, data, cancel)
                .await
            {
                Ok(answer) => answer,
                Err(e) => {
                    log::warn!("signature refused: {e}");
                    failure()
                }
            };
        }
        match Request::decode(&mut &frame[..]) {
            Ok(Request::SignRequest(request)) => encode(self.sign(session, request, cancel).await),
            Ok(_) => failure(),
            Err(e) => {
                log::debug!("undecodable request: {e}");
                failure()
            }
        }
    }

    /// Whether the key is one of the token. With the token gone it is
    /// nobody's here, and the other agent will not know it either.
    async fn is_own(&self, blob: &[u8]) -> bool {
        self.keys().await.is_ok_and(|keys| {
            keys.iter()
                .any(|key| key_blob(&key.key).as_deref() == Some(blob))
        })
    }

    /// Has the other agent sign, and hands the signature out once the user
    /// has allowed it.
    ///
    /// The request goes to the other agent first and the question is asked
    /// with the signature already made: a signature that is not handed out
    /// is worth nothing to the client, and the agent that holds the key may
    /// have its own question to ask before it signs.
    async fn try_sign_with_other(
        &self,
        session: &mut Session,
        frame: &[u8],
        blob: &[u8],
        data: &[u8],
        cancel: Cancel,
    ) -> Result<Vec<u8>, Refusal> {
        let listed = |session: &Session| {
            session
                .other_keys
                .iter()
                .find(|key| key.blob == blob)
                .cloned()
        };
        let key = match listed(session) {
            Some(key) => key,
            // A client need not have asked for the list on this connection.
            None => {
                self.ask_other_for_keys(session, &cancel).await;
                listed(session).ok_or(Refusal::OtherAgent("it has no such key"))?
            }
        };
        let details = self
            .describe(
                session,
                key_name(&key),
                key_fingerprint(blob),
                presented_certificate(data, blob),
                data,
            )
            .await;
        log::info!(
            "signature requested of the other agent: {}",
            prompt::summary(&details)
        );
        if let Some(reason) = self.refused(&details.target) {
            return Err(Refusal::Policy(reason));
        }
        self.refuse_stale_certificate(&details)?;

        // The other agent may ask about the key through the askpass of
        // this program: the dialog of the request is there for it to take.
        let request = locked(&self.waiting).add(
            &details.key_fingerprint,
            prompt::render_confirm(&details, None),
        );
        let answer = self.relay(session, frame, &cancel, None).await;
        let user_was_asked = locked(&self.waiting).done(request);
        let answer = answer.ok_or(Refusal::OtherAgent("it gave no answer"))?;
        if answer.first() != Some(&wire::SIGN_RESPONSE) {
            return Err(Refusal::OtherAgent("it refused to sign"));
        }
        let to_be_asked = match self.upstream.confirm {
            Confirm::Always => true,
            Confirm::Forwarded => session.is_forwarded(),
            Confirm::Never => false,
        };
        if to_be_asked && !user_was_asked {
            // The other agent signed without a question of its own that
            // this program saw: the question is asked here, and says so.
            self.confirm(&prompt::render_unguarded(&details), &cancel)
                .await?;
        }
        Ok(answer)
    }

    /// Asks the user to allow the use of a key that needs no touch.
    ///
    /// Anything but a yes is a no: a question that could not be put on
    /// screen was not answered.
    async fn confirm(&self, text: &prompt::Text, cancel: &Cancel) -> Result<(), Refusal> {
        let dialog = self.upstream.dialog.as_ref().ok_or(Refusal::OtherAgent(
            "there is no dialog to ask the user with",
        ))?;
        // One dialog at a time, as with the touch.
        let _reservation = tokio::select! {
            guard = self.signing.clone().lock_owned() => guard,
            _ = cancel.cancelled() => return Err(Refusal::Cancelled(cancel.why())),
        };
        log::debug!("the question of that request:\n{}", text.body);
        let mut child = dialog
            .spawn(text)
            .map_err(|e| Refusal::Internal(format!("the dialog that asks did not start: {e}")))?;
        match Self::answer(&mut child, cancel).await? {
            Ok((Some(0), _)) => Ok(()),
            Ok((Some(pin::EXIT_CANCELLED), _)) => Err(Refusal::Cancelled("refused in the dialog")),
            Ok((_, status)) => Err(Refusal::Internal(format!(
                "the dialog that asks failed ({status})"
            ))),
            Err(e) => Err(Refusal::Internal(format!(
                "the dialog that asks was lost: {e}"
            ))),
        }
    }

    /// How a dialog that asks ended: its exit status, or the reason it
    /// could not be waited for. A request given up meanwhile closes it.
    async fn answer(
        child: &mut Child,
        cancel: &Cancel,
    ) -> Result<io::Result<(Option<i32>, std::process::ExitStatus)>, Refusal> {
        tokio::select! {
            status = child.wait() => Ok(status.map(|status| (status.code(), status))),
            _ = cancel.cancelled() => {
                let _ = child.kill().await;
                Err(Refusal::Cancelled(cancel.why()))
            }
        }
    }

    /// Asks the user before a key of the token signs without a touch,
    /// unless a word of theirs that they need not be asked still holds.
    /// `true`: they said "do not ask me again" now, which the token is to
    /// record with the signature.
    ///
    /// Such a key signs for any program of the user, with nothing to see
    /// and nothing to do: this question is the only thing in the way. So
    /// a question that cannot be shown is a no, whatever the policy says
    /// of dialogs: the policy is a file any program of the user can write.
    /// The caller holds `signing`, so no other dialog is on screen.
    ///
    /// An agent that was given no dialog to ask with asks nothing.
    async fn ask_before_untouched(
        &self,
        info: &KeyInfo,
        details: &Details,
        cancel: &Cancel,
    ) -> Result<bool, Refusal> {
        let Some(dialog) = self.upstream.dialog.as_ref() else {
            return Ok(false);
        };
        if !info.touch.signs_untouched() || !self.token.asks_before(&info.key) {
            return Ok(false);
        }
        let text = prompt::render_untouched(details, info.touch);
        log::debug!("the question of that request:\n{}", text.body);
        let failed = match dialog.spawn_with_acceptance(&text, self.token.acceptance_days()) {
            Ok(mut child) => match Self::answer(&mut child, cancel).await? {
                Ok((Some(0), _)) => return Ok(false),
                Ok((Some(pin::EXIT_ACCEPTED), _)) => return Ok(true),
                Ok((Some(pin::EXIT_CANCELLED), _)) => {
                    return Err(Refusal::Cancelled("refused in the dialog"));
                }
                Ok((_, status)) => format!("it failed ({status})"),
                Err(e) => format!("it was lost: {e}"),
            },
            Err(e) => format!("it did not start: {e}"),
        };
        log::warn!(
            "the question about {}, which signs without a touch: {failed}. \
             `yubihelper accept` takes the answer in a terminal",
            details.key
        );
        Err(Refusal::Policy(
            "the question about a key that signs without a touch could not be shown",
        ))
    }

    /// `yubihelper accept`: the user says in a terminal, with the PIN, that
    /// a key may sign without a touch unasked. The program first asks which
    /// key that would be and then gives the PIN, see [`consent::EXTENSION`].
    /// The answer to each step is one byte, 1 for "done", and a line for
    /// the user.
    ///
    /// The PIN is what shows who asks, and a wrong one costs a try. So it
    /// is taken only from this program, and not over a connection `ssh`
    /// has announced a session on: a host that a forwarded agent serves is
    /// not to spend the tries. Which program asks is looked at in the first
    /// step: by the second it holds the PIN and has closed its memory,
    /// and the system does not show what such a process runs.
    async fn word_about_untouched(&self, session: &mut Session, details: &[u8]) -> Vec<u8> {
        let answer = |done: bool, line: &str| {
            let mut details = vec![u8::from(done)];
            wire::put_string(&mut details, line.as_bytes());
            encode(Response::ExtensionResponse(Extension {
                name: consent::EXTENSION.to_string(),
                details: details.into(),
            }))
        };
        let asked_about = session.accepting.take();
        if !session.binds.is_empty() {
            log::warn!("a word about a key that signs without a touch, over a forwarded agent");
            return failure();
        }
        let fingerprint = |key: &KeyInfo| key.key.fingerprint(HashAlg::Sha256).to_string();
        match details.split_first() {
            Some((&consent::ASK, mut rest)) => {
                if !session.peer_pid.is_some_and(peer::runs_this_program) {
                    log::warn!(
                        "a word about a key that signs without a touch, not from this program"
                    );
                    return failure();
                }
                let Some(wanted) = wire::take_string(&mut rest) else {
                    return failure();
                };
                match self.key_to_accept(wanted).await {
                    Ok(key) => {
                        let line = format!(
                            "{} ({}) would sign unasked for {} days",
                            key.comment,
                            fingerprint(&key),
                            self.token.acceptance_days()
                        );
                        session.accepting = Some(key);
                        answer(true, &line)
                    }
                    Err(line) => answer(false, &line),
                }
            }
            Some((&consent::ACCEPT, mut rest)) => {
                let (Some(key), Some(pin)) = (asked_about, wire::take_string(&mut rest)) else {
                    log::warn!("a PIN for a key that signs without a touch, with no key named");
                    return failure();
                };
                let Ok(pin) = std::str::from_utf8(pin) else {
                    return answer(false, "the PIN is not text");
                };
                let pin = Pin::new(pin.to_owned());
                let token = self.token.clone();
                let days = token.acceptance_days();
                let accepted = {
                    let key = key.key.clone();
                    spawn_blocking(move || token.accept_with_pin(&key, &pin)).await
                };
                match accepted {
                    Ok(Ok(())) => {
                        log::info!(
                            "the user accepts that {} signs without a touch unasked",
                            key.comment
                        );
                        answer(
                            true,
                            &format!("{} signs unasked for {days} days from now", key.comment),
                        )
                    }
                    Ok(Err(e)) => answer(false, &e.to_string()),
                    Err(e) => answer(false, &e.to_string()),
                }
            }
            _ => failure(),
        }
    }

    /// The key a word of the user would be about: the one that signs
    /// without a touch and has the fingerprint `wanted`, or the only such
    /// key when `wanted` is empty. `Err` is the line that says why none.
    async fn key_to_accept(&self, wanted: &[u8]) -> Result<KeyInfo, String> {
        if self.settings.refuse.contains(&Refuse::NoTouch) {
            return Err(
                "\"no-touch\" in `refuse` of the configuration leaves such keys out".to_string(),
            );
        }
        let keys = self
            .keys()
            .await
            .map_err(|e| format!("reading the keys: {e}"))?;
        let fingerprint = |key: &KeyInfo| key.key.fingerprint(HashAlg::Sha256).to_string();
        let candidates: Vec<&KeyInfo> = keys
            .iter()
            .filter(|key| key.touch.signs_untouched())
            .filter(|key| wanted.is_empty() || fingerprint(key).as_bytes() == wanted)
            .collect();
        match candidates.as_slice() {
            [key] => Ok((*key).clone()),
            [] if wanted.is_empty() => Err("no key of the YubiKey signs without a touch".into()),
            [] => Err("no key that signs without a touch has this fingerprint".into()),
            several => {
                let named: Vec<String> = several
                    .iter()
                    .map(|key| format!("{} ({})", fingerprint(key), key.comment))
                    .collect();
                Err(format!(
                    "say which key by its fingerprint: {}",
                    named.join(", ")
                ))
            }
        }
    }

    async fn sign(&self, session: &Session, request: SignRequest, cancel: Cancel) -> Response {
        match self.try_sign(session, request, cancel).await {
            Ok(signature) => Response::SignResponse(signature),
            Err(e) => {
                log::warn!("signature refused: {e}");
                Response::Failure
            }
        }
    }

    async fn try_sign(
        &self,
        session: &Session,
        request: SignRequest,
        cancel: Cancel,
    ) -> Result<Signature, Refusal> {
        let PublicCredential::Key(key) = request.credential else {
            return Err(Refusal::Certificate);
        };
        let info = self
            .keys()
            .await?
            .into_iter()
            .find(|k| k.key == key)
            .ok_or(TokenError::UnknownKey)?;
        let details = self
            .describe(
                session,
                info.comment.clone(),
                info.key.fingerprint(HashAlg::Sha256).to_string(),
                key_blob(&info.key).and_then(|key| presented_certificate(&request.data, &key)),
                &request.data,
            )
            .await;
        let device = self.token.device_name(&info.key);
        let text = prompt::render_touch(&details, device.as_deref());
        log::info!("signature requested: {}", prompt::summary(&details));
        log::debug!("the dialog of that request:\n{}", text.body);
        // Before the device is reserved: a request that is refused for
        // what it is does not make the key blink.
        if let Some(reason) = self.refused(&details.target) {
            return Err(Refusal::Policy(reason));
        }
        if info.touch.signs_untouched() && self.settings.refuse.contains(&Refuse::NoTouch) {
            return Err(Refusal::Policy("the key can sign without a touch"));
        }
        // What the key signs for the agent alone, see `consent`: no client
        // gets a signature that reads as the word of the user.
        if consent::is_consent(&request.data) {
            return Err(Refusal::Policy(
                "the data reads as the user's word about a key, which only the agent has signed",
            ));
        }
        self.refuse_stale_certificate(&details)?;

        let reservation = self.reserve_key(&info, &details, &cancel).await?;
        // Before the PIN: a no costs the user nothing more.
        let accept = self.ask_before_untouched(&info, &details, &cancel).await?;

        // Cancelled when the request is given up for any reason: with the
        // client gone, which `cancel` says, or by the user in the dialog.
        let abandoned = cancel.child_token();
        let (touch_tx, mut touch_rx) = mpsc::unbounded_channel();
        let mut job = {
            let token = self.token.clone();
            let mut attending = Attending {
                abandoned: abandoned.clone(),
                touch_tx,
                pin: self.settings.pin.clone(),
                details: details.clone(),
                accept,
            };
            spawn_blocking(move || token.sign(&key, &request.data, request.flags, &mut attending))
        };

        let mut dialog = TouchDialog::new(
            self.settings.dialog.as_ref(),
            &text,
            self.settings.refuse.contains(&Refuse::NoDialog),
        );
        dialog.timeout = Some(details.touch_timeout);
        let mut touch_started: Option<Instant> = None;
        let reason = loop {
            tokio::select! {
                result = &mut job => {
                    dialog.close().await;
                    let result = result.map_err(|e| Refusal::Internal(e.to_string()))?;
                    note_touch_timeout(&self.touch_timeout_ms, touch_started, &result);
                    if let Err(TokenError::PinBlocked) = &result {
                        // Nothing else tells the user why: the client
                        // only says that the agent refused.
                        self.tell(&prompt::render_pin_blocked(&details));
                    }
                    return result.map_err(Refusal::Token);
                }
                Some(()) = touch_rx.recv(), if touch_started.is_none() => {
                    touch_started = Some(Instant::now());
                    // The PIN dialog of this very request may have given
                    // the key new aliases: the touch dialog shows those.
                    let name = self.keys().await.ok().and_then(|keys| {
                        keys.into_iter()
                            .find(|known| known.key == info.key)
                            .map(|known| known.comment)
                    });
                    let device_now = self.token.device_name(&info.key);
                    let name = name.unwrap_or_else(|| details.key.clone());
                    if name != details.key || device_now != device {
                        let renamed = Details {
                            key: name,
                            ..details.clone()
                        };
                        dialog.text = prompt::render_touch(&renamed, device_now.as_deref());
                    }
                    dialog.key_waits(info.touch, self.settings.touch_delay);
                }
                end = dialog.ended() => break match end {
                    DialogEnd::Dismissed => "dismissed in the dialog",
                    DialogEnd::NotShown => "the touch dialog could not be shown",
                },
                _ = cancel.cancelled() => break cancel.why(),
            }
        };

        abandoned.cancel();
        dialog.close().await;
        self.leave_to_finish(job, reservation, touch_started);
        Err(Refusal::Cancelled(reason))
    }

    /// Why the policy refuses a request for `target`, if it does.
    fn refused(&self, target: &Target) -> Option<&'static str> {
        let refuses = |what| self.settings.refuse.contains(&what);
        match target {
            Target::Other { .. } if refuses(Refuse::UnknownData) => {
                Some("the data is neither a login nor an SSH signature")
            }
            Target::Login {
                host: Host::Mismatch,
                ..
            } if refuses(Refuse::HostMismatch) => Some("the server of the login is not determined"),
            _ => None,
        }
    }

    /// Waits for the turn of this request at the key.
    ///
    /// A key that still waits for the touch of a cancelled request can be
    /// busy for many seconds, and nothing on the screen would say why the
    /// new request does not go on. A window says it meanwhile. Closing
    /// that window gives this request up.
    async fn reserve_key(
        &self,
        info: &KeyInfo,
        details: &Details,
        cancel: &Cancel,
    ) -> Result<OwnedMutexGuard<()>, Refusal> {
        let mut told = None;
        if self.signing.try_lock().is_err()
            && let Some(left) = self.wait_of_cancelled()
            && let Some(dialog) = &self.settings.dialog
        {
            let device = self.token.device_name(&info.key);
            let text = prompt::render_busy(details, device.as_deref(), left);
            let time = prompt::TouchTime {
                total: Duration::from_millis(self.touch_timeout_ms.load(Ordering::Relaxed)),
                left,
            };
            // Without the window the request waits as it did before.
            told = dialog
                .spawn_timed(&text, Some(time))
                .inspect_err(|e| log::debug!("cannot say that the key is busy: {e}"))
                .ok();
        }
        let dismissed = async {
            match &mut told {
                Some(child) => {
                    let _ = child.wait().await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            // Dropping the child closes the window.
            guard = self.signing.clone().lock_owned() => Ok(guard),
            _ = dismissed => Err(Refusal::Cancelled("dismissed while the key was busy")),
            _ = cancel.cancelled() => Err(Refusal::Cancelled(cancel.why())),
        }
    }

    /// How long the key may still wait for the touch of a request that
    /// was cancelled, when that is long enough to be worth a window.
    fn wait_of_cancelled(&self) -> Option<Duration> {
        /// A wait shorter than this is over before a window could say it.
        const WORTH_TELLING: Duration = Duration::from_millis(700);
        let since = (*locked(&self.waits_out))?;
        let total = Duration::from_millis(self.touch_timeout_ms.load(Ordering::Relaxed));
        total
            .checked_sub(since.elapsed())
            .filter(|left| *left >= WORTH_TELLING)
    }

    /// Lets an abandoned signature come to its end by itself.
    ///
    /// Nothing can interrupt a key that is waiting for a touch (see
    /// "Cancelling a touch wait" in HOW_IT_WORKS.md). The device stays reserved
    /// until the operation returns on its own, and whatever it returns goes
    /// nowhere.
    fn leave_to_finish(
        &self,
        job: JoinHandle<Result<Signature, TokenError>>,
        reservation: OwnedMutexGuard<()>,
        touch_started: Option<Instant>,
    ) {
        let touch_timeout_ms = self.touch_timeout_ms.clone();
        // A request that was given up before the key waited for a touch is
        // over at once: there is nothing to wait out.
        let waits_out = self.waits_out.clone();
        *locked(&waits_out) = touch_started;
        tokio::spawn(async move {
            let result = job.await;
            *locked(&waits_out) = None;
            if let Ok(result) = result {
                note_touch_timeout(&touch_timeout_ms, touch_started, &result);
                if result.is_ok() {
                    log::warn!(
                        "the key was touched after the request was cancelled; the signature was discarded"
                    );
                }
            }
            drop(reservation);
        });
    }

    async fn describe(
        &self,
        session: &Session,
        key: String,
        key_fingerprint: String,
        certificate: Option<prompt::Certificate>,
        data: &[u8],
    ) -> Details {
        let (chain, client) = match session.peer_pid {
            Some(pid) => spawn_blocking(move || (peer::process_chain(pid), peer::identify(pid)))
                .await
                .unwrap_or_default(),
            None => (Vec::new(), None),
        };
        let mark = locked(&self.marks).of(client);
        let target = match request::purpose(data) {
            Purpose::UserAuth {
                user,
                session_id,
                host_key,
            } => {
                let host_is_signed = host_key.is_some();
                Target::Login {
                    user,
                    host: self.host(session, &session_id, host_key, &chain).await,
                    host_is_signed,
                }
            }
            Purpose::SshSig { namespace } => Target::Signature { namespace },
            Purpose::Unknown => Target::Other { len: data.len() },
        };
        Details {
            key,
            key_fingerprint,
            certificate,
            chain,
            target,
            forwarded: session.is_forwarded(),
            touch_timeout: Duration::from_millis(self.touch_timeout_ms.load(Ordering::Relaxed)),
            mark,
            lang: self.settings.lang,
        }
    }

    /// Works out which server a login request is for.
    ///
    /// Two sources name the server: the signed data, when the client used
    /// the host-bound method, and the session the client announced last.
    /// Only the first is covered by the signature. An announcement alone is
    /// accepted for a direct connection; through a forwarded agent it proves
    /// nothing, because the host in the middle can announce a session of its
    /// own choosing under its own key.
    async fn host(
        &self,
        session: &Session,
        session_id: &[u8],
        signed: Option<HostKey>,
        chain: &[Process],
    ) -> Host {
        let host_key = match (session.binds.last(), signed) {
            (Some(bind), _) if bind.session_id != session_id => return Host::Mismatch,
            (Some(bind), Some(signed)) if bind.host != signed => return Host::Mismatch,
            (Some(_), None) if session.is_forwarded() => return Host::Mismatch,
            (Some(bind), None) => bind.host.clone(),
            (_, Some(signed)) => signed,
            (None, None) => return Host::Unbound,
        };

        let client = chain
            .first()
            .map(|client| ClientTarget::from_cmdline(&client.cmdline))
            .unwrap_or_default();
        let known_hosts = self.settings.known_hosts.clone();
        // The file the client itself was pointed at comes first, as it
        // does for `ssh`. A relative path is relative to a directory that
        // is not known here.
        let ssh_config: Vec<PathBuf> = client
            .config
            .iter()
            .map(PathBuf::from)
            .filter(|file| file.is_absolute())
            .chain(self.files.ssh_config.iter().cloned())
            .collect();
        let (known, config) =
            spawn_blocking(move || (HostKeys::load(&known_hosts), SshConfig::load(&ssh_config)))
                .await
                .unwrap_or_else(|_| (HostKeys::load(&[]), SshConfig::default()));
        let names = Names {
            known: &known,
            config: &config,
            client: &client,
        };
        let fingerprint = |key: &KeyData| key.fingerprint(HashAlg::Sha256).to_string();
        // A revoked key is refused by `ssh` wherever else it is listed, be
        // it the key of the host or of the authority that vouches for it.
        let revoked = match &host_key.identity {
            HostIdentity::Key(key) => vec![key],
            HostIdentity::Certificate(certificate) => {
                vec![&certificate.public_key, &certificate.authority]
            }
        }
        .into_iter()
        .find(|key| known.is_revoked(key));
        if let Some(key) = revoked {
            return Host::Revoked {
                fingerprint: fingerprint(key),
            };
        }

        match &host_key.identity {
            HostIdentity::Key(key) => self.named(&names, key).await,
            HostIdentity::Certificate(certificate) => {
                let authority = fingerprint(&certificate.authority);
                let principals = certificate
                    .is_valid()
                    .then(|| known.certified(&certificate.authority, &certificate.principals))
                    .flatten();
                if let Some(principals) = principals {
                    return Host::Certified {
                        principals,
                        authority,
                    };
                }
                // As `ssh` does with a certificate it cannot accept: the key
                // in it is looked up like any other host key.
                match self.named(&names, &certificate.public_key).await {
                    Host::NotKnown { .. } => Host::BadCertificate { authority },
                    host => host,
                }
            }
        }
    }

    /// Names a host by its key, as `known_hosts` lists it.
    ///
    /// A hashed line only confirms a name it is given. The names to try
    /// come from the command line of the client, then from the hosts of
    /// `ssh_config`, then from `ssh -G`, which reads the configuration as
    /// `ssh` itself does and costs a process.
    async fn named(&self, names: &Names<'_>, key: &KeyData) -> Host {
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let Names {
            known,
            config,
            client,
        } = names;

        let mut candidates = client.candidates();
        let mut found = known.lookup(key, &candidates);
        if found == HostMatch::KnownHashed {
            candidates.extend(config.candidates().iter().cloned());
            found = known.lookup(key, &candidates);
        }
        if found == HostMatch::KnownHashed && self.settings.resolve_with_ssh {
            candidates.extend(client.resolved_candidates().await);
            found = known.lookup(key, &candidates);
        }
        match found {
            HostMatch::Named(names) => Host::Named {
                names: config.with_aliases(&names),
                fingerprint,
            },
            HostMatch::KnownHashed => Host::KnownHashed { fingerprint },
            HostMatch::Unknown => Host::NotKnown { fingerprint },
        }
    }
}

/// What a host key is named by.
struct Names<'a> {
    known: &'a HostKeys,
    config: &'a SshConfig,
    client: &'a ClientTarget,
}

impl Session {
    /// The connection is a forwarded agent channel: some other host relays
    /// the requests, and what it says about them is not to be trusted.
    fn is_forwarded(&self) -> bool {
        self.binds.len() > 1 || self.binds.iter().any(|bind| bind.is_forwarding)
    }
}

fn failure() -> Vec<u8> {
    vec![wire::FAILURE]
}

/// A response as it goes to the client.
fn encode(response: Response) -> Vec<u8> {
    let mut out = Vec::new();
    match response.encode(&mut out) {
        Ok(()) => out,
        Err(e) => {
            log::error!("encoding a response: {e}");
            failure()
        }
    }
}

/// What the dialog says of the certificate a login presents, see
/// [`usercert::presented`].
fn presented_certificate(data: &[u8], signer: &[u8]) -> Option<prompt::Certificate> {
    usercert::presented(data, signer).map(|certificate| described(&certificate))
}

/// What the dialog says of a certificate, as of now.
fn described(certificate: &UserCertificate) -> prompt::Certificate {
    prompt::Certificate {
        key_id: certificate.key_id.clone(),
        principals: certificate.principals.clone(),
        validity: certificate.validity(),
    }
}

/// A public key as agents exchange it.
fn key_blob(key: &KeyData) -> Option<Vec<u8>> {
    let mut blob = Vec::new();
    key.encode(&mut blob).ok()?;
    Some(blob)
}

/// What a key of the other agent is called: the comment it was added with,
/// or its kind when it has none.
fn key_name(key: &Identity) -> String {
    if !key.comment.trim().is_empty() {
        return key.comment.clone();
    }
    let kind = wire::take_string(&mut key.blob.as_slice()).unwrap_or_default();
    String::from_utf8_lossy(kind).into_owned()
}

/// The fingerprint `ssh-add -l` shows for a key: of the key itself, also
/// when what the agent holds is a certificate for it.
fn key_fingerprint(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    if let Ok(certificate) = Certificate::from_bytes(blob) {
        return certificate
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
    }
    // For a key that is not a certificate this is the hash of what the
    // agent lists, whether or not this program knows the kind of key.
    Fingerprint::Sha256(Sha256::digest(blob).into()).to_string()
}

/// Who may talk to the agent: its own user and root, as with `ssh-agent`.
fn peer_allowed(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid || peer_uid == 0
}

/// Records a session the client announced, after checking the server's signature.
fn bind_session(session: &mut Session, extension: &Extension) -> Response {
    if extension.name != SESSION_BIND {
        return Response::Failure;
    }
    // As in OpenSSH: a connection used for authentication is not rebound,
    // only a forwarding hop may be followed by another session.
    if session.binds.last().is_some_and(|bind| !bind.is_forwarding) {
        log::warn!("session-bind on a connection already bound for authentication");
        return Response::Failure;
    }
    if session.binds.len() >= MAX_BINDS {
        log::warn!("too many session-bind requests on one connection");
        return Response::Failure;
    }
    match Bind::decode(extension.details.as_ref()) {
        Ok(bind) => {
            session.binds.push(bind);
            Response::Success
        }
        Err(e) => {
            log::warn!("session-bind refused: {e}");
            Response::Failure
        }
    }
}

/// Learns the key's touch timeout from a request that ran into it.
fn note_touch_timeout(
    known_ms: &AtomicU64,
    touch_started: Option<Instant>,
    result: &Result<Signature, TokenError>,
) {
    let (Some(started), Err(TokenError::NotTouched)) = (touch_started, result) else {
        return;
    };
    let waited = started.elapsed();
    if waited >= SHORTEST_TOUCH_TIMEOUT {
        known_ms.store(waited.as_millis() as u64, Ordering::Relaxed);
    }
}

/// How a touch dialog came to its end while the key was still waiting.
enum DialogEnd {
    /// The user closed it: the request is cancelled.
    Dismissed,
    /// It is required and could not be shown.
    NotShown,
}

/// The touch dialog of one request: when it is due, the process that shows
/// it, and how many times it was started.
///
/// At any moment the dialog is in one of three states: due at `show_at`,
/// on screen as `shown`, or neither, which is before the key waits and after
/// the dialog was given up.
struct TouchDialog<'a> {
    /// `None` when the user wants no dialog.
    command: Option<&'a Dialog>,
    text: prompt::Text,
    /// A dialog that cannot be shown ends the request, see [`Refuse::NoDialog`].
    required: bool,
    show_at: Option<tokio::time::Instant>,
    /// The dialog process and when it was started.
    shown: Option<(Child, Instant)>,
    attempts: u32,
    /// How long the key waits for a touch, for the dialog to count down.
    timeout: Option<Duration>,
    /// When the key began to wait.
    waits_since: Option<Instant>,
}

impl<'a> TouchDialog<'a> {
    fn new(command: Option<&'a Dialog>, text: &prompt::Text, required: bool) -> Self {
        Self {
            command,
            text: text.clone(),
            required,
            show_at: None,
            shown: None,
            attempts: 0,
            timeout: None,
            waits_since: None,
        }
    }

    /// What is left of the wait of the key at this moment.
    fn touch_time(&self) -> Option<prompt::TouchTime> {
        let total = self.timeout?;
        let waited = self.waits_since?.elapsed();
        Some(prompt::TouchTime {
            total,
            left: total.saturating_sub(waited),
        })
    }

    /// The key has begun to wait for a touch, or may have: `delay` is how
    /// long a key that does not say which is given to answer without one.
    fn key_waits(&mut self, policy: TouchPolicy, delay: Duration) {
        self.waits_since = Some(Instant::now());
        let now = tokio::time::Instant::now();
        self.show_at = match policy {
            TouchPolicy::Never => None,
            TouchPolicy::Always => Some(now),
            TouchPolicy::Cached | TouchPolicy::Unknown => Some(now + delay),
        };
    }

    /// Returns when the dialog is over before the key has answered: the
    /// user dismissed it, or it is required and cannot be shown. Until then
    /// it shows the dialog when it is due, and once more if it fails at
    /// once.
    ///
    /// The caller may drop this future at any time and call again: what was
    /// reached is kept in `self`, and each wait is one that can be resumed.
    async fn ended(&mut self) -> DialogEnd {
        loop {
            if let Some((child, since)) = &mut self.shown {
                let status = child.wait().await;
                let shown_for = since.elapsed();
                self.shown = None;
                match status {
                    Ok(status) if status.success() || shown_for >= DIALOG_STARTUP => {
                        return DialogEnd::Dismissed;
                    }
                    // Either the dialog could not start, or a stray key press
                    // closed it the moment it appeared. One more try tells
                    // the two apart.
                    Ok(status) if self.attempts < DIALOG_ATTEMPTS => {
                        log::warn!("touch dialog exited at once ({status}), showing it again");
                        self.show_at = Some(tokio::time::Instant::now());
                    }
                    Ok(status) => {
                        if self.not_shown(&format!("it failed at startup ({status})")) {
                            return DialogEnd::NotShown;
                        }
                    }
                    Err(e) => {
                        if self.not_shown(&format!("it was lost: {e}")) {
                            return DialogEnd::NotShown;
                        }
                    }
                }
            } else if let Some(due) = self.show_at {
                tokio::time::sleep_until(due).await;
                self.show_at = None;
                self.attempts += 1;
                if let Some(command) = self.command {
                    match command.spawn_timed(&self.text, self.touch_time()) {
                        Ok(child) => self.shown = Some((child, Instant::now())),
                        Err(e) => {
                            if self.not_shown(&format!("it did not start: {e}")) {
                                return DialogEnd::NotShown;
                            }
                        }
                    }
                }
            } else {
                // Nothing to show and nothing on screen to be dismissed.
                std::future::pending::<()>().await;
            }
        }
    }

    /// Logs that the dialog is not on screen and tells whether that ends
    /// the request.
    fn not_shown(&self, why: &str) -> bool {
        if self.required {
            log::warn!(
                "the touch dialog could not be shown, the request is refused: {why}. \
                 To sign without the dialog, leave \"no-dialog\" out of `refuse` \
                 under [policy] in the configuration"
            );
        } else {
            log::warn!("the touch dialog could not be shown, continuing without it: {why}");
        }
        self.required
    }

    /// Takes the dialog off the screen, if it is there.
    async fn close(&mut self) {
        if let Some((mut child, _)) = self.shown.take() {
            let _ = child.kill().await;
        }
    }
}

/// Creates the agent socket, readable and writable by the owner only.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    listen(bind_std(path)?)
}

/// The same outside of an async runtime, for a process that is yet to fork.
pub fn bind_std(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    if let Some(parent) = path.parent().filter(|parent| !parent.exists()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    if let Some(running) = running(path) {
        return Err(match running {
            Ok(pid) => io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "another agent, pid {pid}, is listening on {}",
                    path.display()
                ),
            ),
            Err(e) => io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("another agent is listening on {}: {e}", path.display()),
            ),
        });
    }
    remove_stale_socket(path)?;
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Removes the socket a previous agent left at `path`.
///
/// Nobody listens there, the caller has checked. Only a socket of this user
/// is removed: anything else at that path is not the agent's to delete.
fn remove_stale_socket(path: &Path) -> io::Result<()> {
    let found = match std::fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !found.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", path.display()),
        ));
    }
    if found.uid() != platform::user_id() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the socket {} belongs to another user", path.display()),
        ));
    }
    std::fs::remove_file(path)
}

/// The file of a socket, as told from another file that took its place
/// under the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketFile {
    device: u64,
    inode: u64,
}

impl SocketFile {
    /// The file that is at `path` now.
    pub fn at(path: &Path) -> io::Result<Self> {
        let found = std::fs::symlink_metadata(path)?;
        Ok(Self {
            device: found.dev(),
            inode: found.ino(),
        })
    }

    /// Removes the file at `path` if it is still this one. A socket another
    /// agent has bound there since is that agent's and stays.
    pub fn remove(self, path: &Path) {
        if Self::at(path).is_ok_and(|now| now == self) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Hands a socket made by [`bind_std`] to the async runtime.
pub fn listen(listener: std::os::unix::net::UnixListener) -> io::Result<UnixListener> {
    listener.set_nonblocking(true)?;
    UnixListener::from_std(listener)
}

/// The process id of the agent already listening on `path`, if one is:
/// an error when whatever listens there does not say.
pub fn running(path: &Path) -> Option<io::Result<u32>> {
    let stream = std::os::unix::net::UnixStream::connect(path).ok()?;
    Some(tags::agent_pid(stream))
}

#[cfg(test)]
mod tests {
    use signature::Signer;
    use ssh_key::PrivateKey;
    use ssh_key::private::Ed25519Keypair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::upstream::Source;

    /// A token with one key that is never asked to sign.
    struct OneKey(KeyData);

    impl Token for OneKey {
        fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
            Ok(vec![KeyInfo {
                key: self.0.clone(),
                comment: "key of the token".to_string(),
                touch: TouchPolicy::Never,
            }])
        }

        fn sign(
            &self,
            _key: &KeyData,
            _data: &[u8],
            _flags: u32,
            _attendant: &mut dyn Attendant,
        ) -> Result<Signature, TokenError> {
            Err(TokenError::UnknownKey)
        }
    }

    fn token_key() -> KeyData {
        KeyData::Ed25519(Ed25519Keypair::from_seed(&[1; 32]).public)
    }

    /// A key of the other agent, as the agent lists it.
    fn other_key() -> Identity {
        let mut blob = Vec::new();
        wire::put_string(&mut blob, b"ssh-ed25519");
        wire::put_string(&mut blob, &[9; 32]);
        Identity {
            blob,
            comment: "work laptop".to_string(),
        }
    }

    /// The agent, one client of it and the other agent's end of the
    /// connection that client was given: what the agent sends there is
    /// read, and what it gets from there is written, by the test.
    fn relaying(upstream: bool) -> (Arc<Agent>, Session, UnixStream) {
        served(Upstream {
            source: match upstream {
                true => Source::Auto,
                false => Source::Off,
            },
            // What these tests look at comes before any question.
            confirm: Confirm::Never,
            ..Upstream::off()
        })
    }

    fn served(upstream: Upstream) -> (Arc<Agent>, Session, UnixStream) {
        let settings = Settings {
            refuse: Vec::new(),
            dialog: None,
            pin: PinEntry::Program(vec!["false".to_string()]),
            touch_delay: Duration::from_millis(100),
            known_hosts: Vec::new(),
            resolve_with_ssh: false,
            lang: Lang::En,
        };
        let (near, far) = UnixStream::pair().unwrap();
        let session = Session {
            peer_pid: None,
            binds: Vec::new(),
            other: match upstream.is_off() {
                true => Other::Closed,
                false => Other::Open(Link::over(near)),
            },
            other_keys: Vec::new(),
            accepting: None,
        };
        let agent = Agent::with_upstream(Arc::new(OneKey(token_key())), settings, upstream);
        (agent, session, far)
    }

    async fn received(other: &mut UnixStream) -> Vec<u8> {
        let len = other.read_u32().await.unwrap() as usize;
        let mut message = vec![0; len];
        other.read_exact(&mut message).await.unwrap();
        message
    }

    async fn answer(other: &mut UnixStream, message: &[u8]) {
        other
            .write_all(&(message.len() as u32).to_be_bytes())
            .await
            .unwrap();
        other.write_all(message).await.unwrap();
    }

    /// `SSH_AGENTC_ADD_IDENTITY`, with what stands in for a private key.
    fn add_identity() -> Vec<u8> {
        let mut message = vec![17];
        wire::put_string(&mut message, b"ssh-ed25519");
        message.extend_from_slice(b"the private key, every byte of it \x00\xff");
        message
    }

    fn sign_request(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut message = vec![wire::SIGN_REQUEST];
        wire::put_string(&mut message, key);
        wire::put_string(&mut message, data);
        message.extend_from_slice(&0u32.to_be_bytes());
        message
    }

    /// The announcement of a session with a host, signed by the host.
    fn session_bind() -> Vec<u8> {
        let host = PrivateKey::from(Ed25519Keypair::from_seed(&[2; 32]));
        let session_id = b"the session";
        let signature: Signature = host.try_sign(session_id).unwrap();
        let mut signature_blob = Vec::new();
        signature.encode(&mut signature_blob).unwrap();
        let mut message = vec![wire::EXTENSION];
        wire::put_string(&mut message, SESSION_BIND.as_bytes());
        wire::put_string(
            &mut message,
            &key_blob(host.public_key().key_data()).unwrap(),
        );
        wire::put_string(&mut message, session_id);
        wire::put_string(&mut message, &signature_blob);
        message.push(0);
        message
    }

    #[tokio::test]
    async fn message_for_the_other_agent_gets_there_and_back_as_it_is() {
        let (agent, mut session, mut other) = relaying(true);
        let sent = add_identity();
        let mut frame = sent.clone();
        // Not an answer this program would give to anything.
        let reply = [wire::SUCCESS, 0xde, 0xad];

        let (response, seen) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                let seen = received(&mut other).await;
                answer(&mut other, &reply).await;
                seen
            }
        );
        assert_eq!(seen, sent);
        assert_eq!(response, reply);
    }

    /// The message may be a private key on its way to the other agent.
    #[tokio::test]
    async fn message_for_the_other_agent_is_wiped_once_it_is_passed_on() {
        let (agent, mut session, mut other) = relaying(true);
        let mut frame = add_identity();
        let len = frame.len();

        tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                received(&mut other).await;
                answer(&mut other, &[wire::SUCCESS]).await;
            }
        );
        assert_eq!(frame, vec![0; len]);
    }

    #[tokio::test]
    async fn message_nobody_takes_is_refused_and_wiped() {
        let (agent, mut session, _other) = relaying(false);
        let mut frame = add_identity();
        let len = frame.len();

        let response = agent
            .respond(&mut session, &mut frame, CancellationToken::new())
            .await;
        assert_eq!(response, [wire::FAILURE]);
        assert_eq!(frame, vec![0; len]);
    }

    #[tokio::test]
    async fn keys_of_the_other_agent_are_listed_after_those_of_the_token() {
        let (agent, mut session, mut other) = relaying(true);
        let own = Identity {
            blob: key_blob(&token_key()).unwrap(),
            comment: "key of the token".to_string(),
        };
        // The other agent has the key of the token as well, under a name
        // of its own.
        let same = Identity {
            comment: "the same key, there".to_string(),
            ..own.clone()
        };
        let listed_there = wire::identities_answer(&[same, other_key()]);

        let mut frame = [wire::REQUEST_IDENTITIES];
        let (response, seen) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                let seen = received(&mut other).await;
                answer(&mut other, &listed_there).await;
                seen
            }
        );
        assert_eq!(seen, [wire::REQUEST_IDENTITIES]);
        assert_eq!(response, wire::identities_answer(&[own, other_key()]));
    }

    #[tokio::test]
    async fn answer_that_is_no_list_of_keys_leaves_the_keys_of_the_token() {
        let (agent, mut session, mut other) = relaying(true);

        let mut frame = [wire::REQUEST_IDENTITIES];
        let (response, ()) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                received(&mut other).await;
                answer(&mut other, &[wire::FAILURE]).await;
            }
        );
        let own = Identity {
            blob: key_blob(&token_key()).unwrap(),
            comment: "key of the token".to_string(),
        };
        assert_eq!(response, wire::identities_answer(&[own]));
    }

    /// An agent that hangs must not take the keys of the token with it.
    #[tokio::test]
    async fn other_agent_that_does_not_answer_is_left_out() {
        let (agent, mut session, mut other) = relaying(true);
        let started = Instant::now();

        let response = agent
            .respond(
                &mut session,
                &mut [wire::REQUEST_IDENTITIES],
                CancellationToken::new(),
            )
            .await;
        let own = Identity {
            blob: key_blob(&token_key()).unwrap(),
            comment: "key of the token".to_string(),
        };
        assert_eq!(response, wire::identities_answer(&[own]));
        let waited = started.elapsed();
        assert!(
            waited >= OTHER_AGENT_TIMEOUT && waited < OTHER_AGENT_TIMEOUT + Duration::from_secs(2),
            "waited {waited:?}"
        );

        // Its late answer would be taken for the answer to the next
        // message: the connection is given up.
        assert!(matches!(session.other, Other::Closed));
        assert_eq!(received(&mut other).await, [wire::REQUEST_IDENTITIES]);
        assert_eq!(other.read(&mut [0; 1]).await.unwrap(), 0, "closed");
    }

    #[tokio::test]
    async fn signature_of_the_other_agent_is_asked_for_and_returned_as_it_is() {
        let (agent, mut session, mut other) = relaying(true);
        let key = other_key();
        let sent = sign_request(&key.blob, b"what is signed");
        let mut frame = sent.clone();
        let mut signature = vec![wire::SIGN_RESPONSE];
        wire::put_string(&mut signature, b"a signature this program cannot read");

        let (response, seen) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                // The client did not ask for the list: the agent does,
                // to know whose key this is.
                let first = received(&mut other).await;
                answer(
                    &mut other,
                    &wire::identities_answer(std::slice::from_ref(&key)),
                )
                .await;
                let second = received(&mut other).await;
                answer(&mut other, &signature).await;
                (first, second)
            }
        );
        assert_eq!(seen.0, [wire::REQUEST_IDENTITIES]);
        assert_eq!(seen.1, sent);
        assert_eq!(response, signature);
    }

    /// Only a signature is handed out as one.
    #[tokio::test]
    async fn answer_to_a_signature_request_that_is_no_signature_is_a_refusal() {
        let (agent, mut session, mut other) = relaying(true);
        let key = other_key();
        session.other_keys = vec![key.clone()];
        let mut frame = sign_request(&key.blob, b"what is signed");

        let (response, ()) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                received(&mut other).await;
                answer(&mut other, &wire::identities_answer(&[])).await;
            }
        );
        assert_eq!(response, [wire::FAILURE]);
    }

    #[tokio::test]
    async fn key_of_the_token_is_not_asked_of_the_other_agent() {
        let (agent, mut session, mut other) = relaying(true);
        let mut frame = sign_request(&key_blob(&token_key()).unwrap(), b"what is signed");

        // The token of this test signs nothing: the request ends there.
        let response = agent
            .respond(&mut session, &mut frame, CancellationToken::new())
            .await;
        assert_eq!(response, [wire::FAILURE]);
        drop(session);
        assert_eq!(
            other.read(&mut [0; 1]).await.unwrap(),
            0,
            "nothing was sent"
        );
    }

    #[tokio::test]
    async fn session_is_announced_to_both_agents_and_this_one_answers() {
        let (agent, mut session, mut other) = relaying(true);
        let sent = session_bind();
        let mut frame = sent.clone();

        let (response, seen) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                let seen = received(&mut other).await;
                // What the other agent makes of it is not the answer.
                answer(&mut other, &[wire::FAILURE]).await;
                seen
            }
        );
        assert_eq!(seen, sent);
        assert_eq!(response, [wire::SUCCESS]);
        assert_eq!(session.binds.len(), 1);
    }

    /// A session this agent does not accept is not one for the other agent
    /// to judge differently: both see what the client sent.
    #[tokio::test]
    async fn session_with_a_bad_signature_is_refused_whatever_the_other_agent_says() {
        let (agent, mut session, mut other) = relaying(true);
        let mut frame = session_bind();
        // The last byte of the signature, before the forwarding flag.
        let at = frame.len() - 2;
        frame[at] ^= 1;

        let (response, ()) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                received(&mut other).await;
                answer(&mut other, &[wire::SUCCESS]).await;
            }
        );
        assert_eq!(response, [wire::FAILURE]);
        assert!(session.binds.is_empty());
    }

    #[tokio::test]
    async fn client_that_goes_away_ends_the_wait_for_the_other_agent() {
        let (agent, mut session, mut other) = relaying(true);
        let key = other_key();
        session.other_keys = vec![key.clone()];
        let sent = sign_request(&key.blob, b"what is signed");
        let mut frame = sent.clone();
        let cancel = CancellationToken::new();

        let (response, ()) = tokio::join!(
            agent.respond(&mut session, &mut frame, cancel.clone()),
            async {
                // The other agent got the request and is asking its user.
                assert_eq!(received(&mut other).await, sent);
                cancel.cancel();
            }
        );
        assert_eq!(response, [wire::FAILURE]);
        assert!(matches!(session.other, Other::Closed));
        // The other agent sees its client gone, as it would see `ssh` go.
        assert_eq!(other.read(&mut [0; 1]).await.unwrap(), 0, "closed");
    }

    #[tokio::test]
    async fn removing_all_keys_reaches_the_other_agent() {
        let (agent, mut session, mut other) = relaying(true);

        let mut frame = [wire::REMOVE_ALL_IDENTITIES];
        let (response, seen) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                let seen = received(&mut other).await;
                answer(&mut other, &[wire::SUCCESS]).await;
                seen
            }
        );
        assert_eq!(seen, [wire::REMOVE_ALL_IDENTITIES]);
        assert_eq!(response, [wire::SUCCESS]);
    }

    /// As `relaying`, with the user asked about every signature of the
    /// other agent: the dialog is a script that leaves its text in the
    /// file `asked` of `dir` and answers with a yes.
    fn asking(dir: &Path) -> (Arc<Agent>, Session, UnixStream) {
        let script = dir.join("dialog");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{}/asked'\nexit 0\n",
                dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        served(Upstream {
            source: Source::Auto,
            confirm: Confirm::Always,
            dialog: Dialog::new(vec![script.to_string_lossy().into_owned()]),
            ..Upstream::off()
        })
    }

    /// The connection of the askpass program, which is this program.
    fn askpass_session() -> Session {
        Session {
            peer_pid: Some(std::process::id()),
            binds: Vec::new(),
            other: Other::Closed,
            other_keys: Vec::new(),
            accepting: None,
        }
    }

    /// What the askpass program sends to get the dialog of a request.
    fn dialog_request(fingerprint: &str) -> Vec<u8> {
        let mut message = vec![wire::EXTENSION];
        wire::put_string(&mut message, askpass::EXTENSION.as_bytes());
        wire::put_string(&mut message, fingerprint.as_bytes());
        message
    }

    /// The answer to it without its header: `found`, then the dialog.
    fn dialog_reply(response: &[u8]) -> &[u8] {
        let mut rest = response
            .strip_prefix(&[wire::EXTENSION_RESPONSE])
            .expect("an answer to the extension");
        assert_eq!(
            wire::take_string(&mut rest),
            Some(askpass::EXTENSION.as_bytes())
        );
        rest
    }

    fn signature() -> Vec<u8> {
        let mut signature = vec![wire::SIGN_RESPONSE];
        wire::put_string(&mut signature, b"a signature");
        signature
    }

    /// The other agent asked the user through the askpass of this program,
    /// with the dialog of the request: nobody is asked a second time.
    #[tokio::test]
    async fn request_whose_dialog_the_askpass_took_is_not_asked_about_again() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, mut session, mut other) = asking(dir.path());
        let key = other_key();
        session.other_keys = vec![key.clone()];
        let mut frame = sign_request(&key.blob, b"what is signed");
        let fingerprint = key_fingerprint(&key.blob);

        let (response, reply) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                received(&mut other).await;
                // The other agent is asking: its askpass comes for the dialog.
                let reply = agent
                    .respond(
                        &mut askpass_session(),
                        &mut dialog_request(&fingerprint),
                        CancellationToken::new(),
                    )
                    .await;
                answer(&mut other, &signature()).await;
                reply
            }
        );
        assert_eq!(response, signature());
        assert!(!dir.path().join("asked").exists(), "asked a second time");

        let mut dialog = match dialog_reply(&reply) {
            [1, dialog @ ..] => dialog,
            other => panic!("no dialog in {other:?}"),
        };
        let mut text = || String::from_utf8(wire::take_string(&mut dialog).unwrap().to_vec());
        assert_eq!(text().unwrap(), "SSH key: allow its use");
        let body = text().unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines[0], "Allow use of key work laptop?");
        // The question alone: nothing is wrong with a request that is
        // asked about by the agent that has the key.
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "Who:   process not identified");
        assert_eq!(lines[3], "What:  signature of arbitrary data, 14 bytes");
        assert_eq!(lines[4], format!("Key:   work laptop ({fingerprint})"));
        assert_eq!(lines.len(), 5);
    }

    /// The other agent signed and its askpass never came: this program
    /// asks, and says that it had to.
    #[tokio::test]
    async fn request_nobody_asked_about_is_asked_about_with_an_alert() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, mut session, mut other) = asking(dir.path());
        let key = other_key();
        session.other_keys = vec![key.clone()];
        let mut frame = sign_request(&key.blob, b"what is signed");

        let (response, ()) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                received(&mut other).await;
                answer(&mut other, &signature()).await;
            }
        );
        assert_eq!(response, signature());
        let asked = std::fs::read_to_string(dir.path().join("asked")).expect("asked");
        let lines: Vec<&str> = asked.lines().collect();
        assert_eq!(lines[0], "Allow use of key work laptop?");
        assert_eq!(
            lines[1],
            "DANGER: the agent of this key did not ask yubihelper"
        );
        assert!(lines[2].contains("ssh-add -c"), "{}", lines[2]);
        assert!(lines[2].contains("yubihelper-askpass"), "{}", lines[2]);
        assert_eq!(lines[3], "");
    }

    /// Runs a request to the point where the other agent has it, lets
    /// `intruder` try for its dialog, and returns what the intruder got
    /// and what the user was asked afterwards.
    async fn dialog_asked_for_by(mut intruder: Session, bound: bool) -> (Vec<u8>, String) {
        let dir = tempfile::tempdir().unwrap();
        let (agent, mut session, mut other) = asking(dir.path());
        let key = other_key();
        session.other_keys = vec![key.clone()];
        let mut frame = sign_request(&key.blob, b"what is signed");
        let fingerprint = key_fingerprint(&key.blob);

        let (response, reply) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                received(&mut other).await;
                if bound {
                    let bind = agent
                        .respond(&mut intruder, &mut session_bind(), CancellationToken::new())
                        .await;
                    assert_eq!(bind, [wire::SUCCESS]);
                }
                let reply = agent
                    .respond(
                        &mut intruder,
                        &mut dialog_request(&fingerprint),
                        CancellationToken::new(),
                    )
                    .await;
                answer(&mut other, &signature()).await;
                reply
            }
        );
        assert_eq!(response, signature());
        let asked = std::fs::read_to_string(dir.path().join("asked")).unwrap_or_default();
        (reply, asked)
    }

    /// Taking the dialog of a request is what spares it the question of
    /// this program. A host that a forwarded agent serves would take the
    /// dialog of its own request, were it handed out to it.
    #[tokio::test]
    async fn dialog_of_a_request_is_not_handed_over_a_connection_ssh_announced_a_session_on() {
        let (reply, asked) = dialog_asked_for_by(askpass_session(), true).await;
        assert_eq!(reply, [wire::FAILURE]);
        assert!(
            asked.starts_with("Allow use of key work laptop?\nDANGER: "),
            "{asked}"
        );
    }

    #[tokio::test]
    async fn dialog_of_a_request_is_not_handed_to_another_program() {
        let mut program = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let session = Session {
            peer_pid: Some(program.id()),
            ..askpass_session()
        };
        let (reply, asked) = dialog_asked_for_by(session, false).await;
        program.kill().unwrap();
        program.wait().unwrap();
        assert_eq!(reply, [wire::FAILURE]);
        assert!(
            asked.starts_with("Allow use of key work laptop?\nDANGER: "),
            "{asked}"
        );

        // Nor to one that cannot be told at all.
        let session = Session {
            peer_pid: None,
            ..askpass_session()
        };
        let (reply, _) = dialog_asked_for_by(session, false).await;
        assert_eq!(reply, [wire::FAILURE]);
    }

    /// A question about a key no request waits for is about a program that
    /// went to the other agent itself.
    #[tokio::test]
    async fn askpass_is_told_when_no_request_waits_for_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, mut session, mut other) = asking(dir.path());
        let key = other_key();
        session.other_keys = vec![key.clone()];
        let fingerprint = key_fingerprint(&key.blob);
        let ask = |agent: Arc<Agent>, fingerprint: String| async move {
            agent
                .respond(
                    &mut askpass_session(),
                    &mut dialog_request(&fingerprint),
                    CancellationToken::new(),
                )
                .await
        };

        // Before any request.
        let reply = ask(agent.clone(), fingerprint.clone()).await;
        assert_eq!(dialog_reply(&reply), [0]);

        let mut frame = sign_request(&key.blob, b"what is signed");
        let (_, reply) = tokio::join!(
            agent.respond(&mut session, &mut frame, CancellationToken::new()),
            async {
                received(&mut other).await;
                // While a request waits, but for another key.
                let reply = ask(agent.clone(), "SHA256:another".to_string()).await;
                answer(&mut other, &signature()).await;
                reply
            }
        );
        assert_eq!(dialog_reply(&reply), [0]);

        // After the request got its answer.
        let reply = ask(agent.clone(), fingerprint).await;
        assert_eq!(dialog_reply(&reply), [0]);
    }

    #[test]
    fn key_of_the_other_agent_is_called_by_its_comment_or_its_kind() {
        assert_eq!(key_name(&other_key()), "work laptop");
        let unnamed = Identity {
            comment: "  ".to_string(),
            ..other_key()
        };
        assert_eq!(key_name(&unnamed), "ssh-ed25519");
    }

    /// The fingerprint the question shows is the one `ssh-add -l` and
    /// `ssh-keygen -l` show.
    #[test]
    fn fingerprint_of_a_key_of_the_other_agent_is_the_one_openssh_shows() {
        let key = ssh_key::PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti",
        )
        .unwrap();
        assert_eq!(
            key_fingerprint(&key_blob(key.key_data()).unwrap()),
            key.fingerprint(HashAlg::Sha256).to_string()
        );
    }

    #[test]
    fn only_the_owner_and_root_may_connect() {
        assert!(peer_allowed(1000, 1000));
        assert!(peer_allowed(0, 1000));
        assert!(!peer_allowed(1001, 1000));
        assert!(!peer_allowed(1000, 0));
    }

    #[test]
    fn socket_left_by_a_finished_agent_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists(), "the file outlives its listener");

        let listener = bind_std(&path).expect("the stale socket is replaced");
        drop(listener);
    }

    #[test]
    fn file_in_the_way_of_the_socket_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.txt");
        std::fs::write(&path, "not a socket").unwrap();

        let error = bind_std(&path).expect_err("a file is not replaced");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a socket");
    }

    #[test]
    fn link_in_the_way_of_the_socket_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        let link = dir.path().join("agent.sock");
        std::fs::write(&file, "not a socket").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();

        let error = bind_std(&link).expect_err("a link is not replaced");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not a socket");
    }

    #[test]
    fn agent_removes_its_own_socket_file_and_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");

        let first = bind_std(&path).unwrap();
        let first_file = SocketFile::at(&path).unwrap();
        // The file is deleted behind the back of the first agent, and a
        // second one binds the same path while the first still runs.
        std::fs::remove_file(&path).unwrap();
        let second = bind_std(&path).unwrap();
        let second_file = SocketFile::at(&path).unwrap();
        assert_ne!(first_file, second_file);

        first_file.remove(&path);
        assert!(path.exists(), "the socket of the second agent stays");
        second_file.remove(&path);
        assert!(!path.exists());
        drop((first, second));
    }
}
