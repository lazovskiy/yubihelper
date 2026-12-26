//! The SSH agent protocol server.
//!
//! One connection is one client process. A signature request reserves the
//! token, shows the touch dialog and then waits for whichever comes first:
//! the signature, the user dismissing the dialog, or the client hanging up.

use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use ssh_agent_lib::proto::{Extension, Identity, PublicCredential, Request, Response, SignRequest};
use ssh_agent_lib::ssh_encoding::{Decode, Encode};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, Signature};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Child;
use tokio::sync::{Mutex, OwnedMutexGuard, mpsc};
use tokio::task::{JoinHandle, spawn_blocking};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;

use crate::hosts::{ClientTarget, HostKeys, HostMatch};
use crate::i18n::Lang;
use crate::locked;
use crate::peer::{self, Process};
use crate::pin::{Pin, PinEntry};
use crate::platform;
use crate::prompt::{self, Details, Dialog, Host, Target};
use crate::request::{self, Bind, HostIdentity, HostKey, Purpose};
use crate::tags::{self, Marks};
use crate::token::{Attendant, KeyInfo, Stage, Token, TokenError, TouchPolicy};

/// Upper bound for one protocol message, the same as in OpenSSH.
const MAX_MESSAGE_LEN: usize = 256 * 1024;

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
    /// Marks handed out to `ssh` processes, see `tags`.
    marks: Arc<std::sync::Mutex<Marks>>,
}

/// The agent's side of a signature in progress, on the token's thread.
struct Attending {
    /// Cancelled once nobody waits for the signature any more.
    abandoned: CancellationToken,
    /// Tells the request's task that the key is about to wait for a touch.
    touch_tx: mpsc::UnboundedSender<()>,
    pin: PinEntry,
    details: Details,
}

impl Attendant for Attending {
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
}

/// State of one client connection.
struct Session {
    peer_pid: Option<u32>,
    /// Sessions the client announced with `session-bind@openssh.com`, verified.
    binds: Vec<Bind>,
}

#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("certificates are not supported")]
    Certificate,
    #[error("cancelled: {0}")]
    Cancelled(&'static str),
    #[error("refused by the policy: {0}")]
    Policy(&'static str),
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("internal error: {0}")]
    Internal(String),
}

impl Agent {
    pub fn new(token: Arc<dyn Token>, settings: Settings) -> Arc<Self> {
        Arc::new(Self {
            token,
            settings,
            signing: Arc::new(Mutex::new(())),
            touch_timeout_ms: Arc::new(AtomicU64::new(DEFAULT_TOUCH_TIMEOUT.as_millis() as u64)),
            marks: Arc::default(),
        })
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
        };
        let mut codec = LengthDelimitedCodec::new();
        codec.set_max_frame_length(MAX_MESSAGE_LEN);
        let mut frames = Framed::new(stream, codec);
        // The message that arrived while a signature was pending. One at
        // most: reading stops there until the signature is answered.
        let mut read_ahead = None;
        let mut hung_up = false;

        loop {
            let frame = match read_ahead.take() {
                Some(frame) => frame,
                None => match frames.next().await {
                    Some(Ok(frame)) => frame,
                    _ => return,
                },
            };
            let response = match Request::decode(&mut &frame[..]) {
                Ok(Request::SignRequest(request)) => {
                    let cancel = CancellationToken::new();
                    let work = self.sign(&session, request, cancel.clone());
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
                }
                Ok(request) => self.handle(&mut session, request).await,
                Err(e) => {
                    log::debug!("undecodable request: {e}");
                    Response::Failure
                }
            };
            if hung_up {
                return;
            }
            let mut out = Vec::new();
            if let Err(e) = response.encode(&mut out) {
                log::error!("encoding a response: {e}");
                return;
            }
            if frames.send(Bytes::from(out)).await.is_err() {
                return;
            }
        }
    }

    async fn handle(&self, session: &mut Session, request: Request) -> Response {
        match request {
            Request::RequestIdentities => match self.keys().await {
                Ok(keys) => Response::IdentitiesAnswer(
                    keys.into_iter()
                        .map(|k| Identity {
                            credential: PublicCredential::Key(k.key),
                            comment: k.comment,
                        })
                        .collect(),
                ),
                Err(e) => {
                    log::warn!("listing keys: {e}");
                    Response::Failure
                }
            },
            Request::Extension(extension) if extension.name == tags::EXTENSION => {
                self.issue_mark(session).await
            }
            // For a second start of the agent, which reports this one instead.
            Request::Extension(extension) if extension.name == tags::PID_EXTENSION => {
                Response::ExtensionResponse(Extension {
                    name: tags::PID_EXTENSION.to_string(),
                    details: std::process::id().to_be_bytes().to_vec().into(),
                })
            }
            Request::Extension(extension) => bind_session(session, &extension),
            // `ssh-add -D`: the keys live on the device, what can be dropped is the PIN.
            Request::RemoveAllIdentities => {
                self.token.forget();
                log::info!("cached PIN dropped on client request");
                Response::Success
            }
            _ => Response::Failure,
        }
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

    async fn sign(
        &self,
        session: &Session,
        request: SignRequest,
        cancel: CancellationToken,
    ) -> Response {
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
        cancel: CancellationToken,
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
        let details = self.describe(session, &info, &request.data).await;
        let text = prompt::render(&details);
        log::info!("signature requested: {}", prompt::summary(&details));
        log::debug!("the dialog of that request:\n{}", text.body);
        // Before the device is reserved: a request that is refused for
        // what it is does not make the key blink.
        if let Some(reason) = self.refused(&details.target) {
            return Err(Refusal::Policy(reason));
        }

        let reservation = tokio::select! {
            guard = self.signing.clone().lock_owned() => guard,
            _ = cancel.cancelled() => return Err(Refusal::Cancelled("the client went away")),
        };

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
            };
            spawn_blocking(move || token.sign(&key, &request.data, request.flags, &mut attending))
        };

        let mut dialog = TouchDialog::new(
            self.settings.dialog.as_ref(),
            &text,
            self.settings.refuse.contains(&Refuse::NoDialog),
        );
        let mut touch_started: Option<Instant> = None;
        let reason = loop {
            tokio::select! {
                result = &mut job => {
                    dialog.close().await;
                    let result = result.map_err(|e| Refusal::Internal(e.to_string()))?;
                    note_touch_timeout(&self.touch_timeout_ms, touch_started, &result);
                    return result.map_err(Refusal::Token);
                }
                Some(()) = touch_rx.recv(), if touch_started.is_none() => {
                    touch_started = Some(Instant::now());
                    dialog.key_waits(info.touch, self.settings.touch_delay);
                }
                end = dialog.ended() => break match end {
                    DialogEnd::Dismissed => "dismissed in the dialog",
                    DialogEnd::NotShown => "the touch dialog could not be shown",
                },
                _ = cancel.cancelled() => break "the client went away",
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

    /// Lets an abandoned signature come to its end by itself.
    ///
    /// Nothing can interrupt a key that is waiting for a touch (see
    /// "Cancelling a touch wait" in README.md). The device stays reserved
    /// until the operation returns on its own, and whatever it returns goes
    /// nowhere.
    fn leave_to_finish(
        &self,
        job: JoinHandle<Result<Signature, TokenError>>,
        reservation: OwnedMutexGuard<()>,
        touch_started: Option<Instant>,
    ) {
        let touch_timeout_ms = self.touch_timeout_ms.clone();
        tokio::spawn(async move {
            if let Ok(result) = job.await {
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

    async fn describe(&self, session: &Session, key: &KeyInfo, data: &[u8]) -> Details {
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
            key: key.comment.clone(),
            key_fingerprint: key.key.fingerprint(HashAlg::Sha256).to_string(),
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

        let files = self.settings.known_hosts.clone();
        let known = spawn_blocking(move || HostKeys::load(&files))
            .await
            .unwrap_or_else(|_| HostKeys::load(&[]));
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
            HostIdentity::Key(key) => self.named(&known, key, chain).await,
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
                match self.named(&known, &certificate.public_key, chain).await {
                    Host::NotKnown { .. } => Host::BadCertificate { authority },
                    host => host,
                }
            }
        }
    }

    /// Names a host by its key, as `known_hosts` lists it.
    async fn named(&self, known: &HostKeys, key: &KeyData, chain: &[Process]) -> Host {
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();

        let target = chain
            .first()
            .map(|client| ClientTarget::from_cmdline(&client.cmdline))
            .unwrap_or_default();
        let mut candidates = target.candidates();
        let mut found = known.lookup(key, &candidates);
        if found == HostMatch::KnownHashed && self.settings.resolve_with_ssh {
            candidates.extend(target.resolved_candidates().await);
            found = known.lookup(key, &candidates);
        }
        match found {
            HostMatch::Named(names) => Host::Named { names, fingerprint },
            HostMatch::KnownHashed => Host::KnownHashed { fingerprint },
            HostMatch::Unknown => Host::NotKnown { fingerprint },
        }
    }
}

impl Session {
    /// The connection is a forwarded agent channel: some other host relays
    /// the requests, and what it says about them is not to be trusted.
    fn is_forwarded(&self) -> bool {
        self.binds.len() > 1 || self.binds.iter().any(|bind| bind.is_forwarding)
    }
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
    text: &'a prompt::Text,
    /// A dialog that cannot be shown ends the request, see [`Refuse::NoDialog`].
    required: bool,
    show_at: Option<tokio::time::Instant>,
    /// The dialog process and when it was started.
    shown: Option<(Child, Instant)>,
    attempts: u32,
}

impl<'a> TouchDialog<'a> {
    fn new(command: Option<&'a Dialog>, text: &'a prompt::Text, required: bool) -> Self {
        Self {
            command,
            text,
            required,
            show_at: None,
            shown: None,
            attempts: 0,
        }
    }

    /// The key has begun to wait for a touch, or may have: `delay` is how
    /// long a key that does not say which is given to answer without one.
    fn key_waits(&mut self, policy: TouchPolicy, delay: Duration) {
        let now = tokio::time::Instant::now();
        self.show_at = match policy {
            TouchPolicy::Never => None,
            TouchPolicy::Always => Some(now),
            TouchPolicy::Unknown => Some(now + delay),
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
                    match command.spawn(self.text) {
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
    use super::*;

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
