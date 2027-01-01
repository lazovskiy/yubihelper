//! Notices that the screen was locked or the computer goes to sleep.
//!
//! The one who walks up to a locked or sleeping computer is not known to be
//! the one who typed the PIN. So the PIN is forgotten, and the requests that
//! wait for a PIN or a touch are refused, when:
//!
//! * a session of this user is locked: logind sets `LockedHint` of the
//!   session when the desktop says so (GNOME and KDE do), and sends `Lock`
//!   when it asks the desktop to lock (`loginctl lock-session`);
//! * the computer is about to sleep: logind sends `PrepareForSleep`.
//!
//! logind is asked over the system bus. Sessions of other users are theirs
//! to lock: they change nothing here.

use std::collections::HashMap;
use std::time::Duration;

use futures_util::TryStreamExt;
use futures_util::stream::{SelectAll, select_all};
use zbus::message::Type;
use zbus::{Connection, MatchRule, Message, MessageStream, OwnedObjectPath, OwnedVariant, Variant};

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const SESSIONS: &str = "/org/freedesktop/login1/session";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// How long to wait before connecting to the system bus again.
const RETRY: Duration = Duration::from_secs(30);

/// Calls `locked` whenever a session of this user is locked or the computer
/// is about to sleep. Never returns.
pub async fn tell_when_locked(locked: impl Fn()) {
    // SAFETY: getuid takes nothing, touches no memory and cannot fail.
    let uid = unsafe { libc::getuid() };
    loop {
        let watch = match Connection::system().await {
            Ok(connection) => Watch::on(connection, uid).await,
            Err(e) => Err(e),
        };
        match watch {
            Ok(watch) => {
                log::info!("watching logind for a locked session and for sleep");
                let error = watch.run(&locked).await;
                // What logind says from here on is not heard.
                locked();
                log::warn!(
                    "no longer watching logind, the PIN is forgotten and waiting requests are refused: {error}"
                );
            }
            Err(e) => log::warn!("a locked screen will not make the agent forget the PIN: {e}"),
        }
        tokio::time::sleep(RETRY).await;
    }
}

/// The signals of logind that matter, subscribed to on one connection.
pub struct Watch {
    connection: Connection,
    signals: SelectAll<MessageStream>,
    uid: u32,
}

impl Watch {
    /// Subscribes on `connection`. Signals sent after this returns are not
    /// missed.
    pub async fn on(connection: Connection, uid: u32) -> zbus::Result<Self> {
        let signal = || MatchRule::builder().msg_type(Type::Signal).sender(LOGIND);
        let rules = [
            signal()
                .interface(PROPERTIES)
                .member("PropertiesChanged")
                .path_namespace(SESSIONS)
                .arg(0, SESSION),
            signal()
                .interface(SESSION)
                .member("Lock")
                .path_namespace(SESSIONS),
            signal()
                .interface(MANAGER)
                .member("PrepareForSleep")
                .path(MANAGER_PATH),
        ];
        let mut streams = Vec::new();
        for rule in rules {
            streams.push(MessageStream::for_match_rule(rule.build()?, &connection, None).await?);
        }
        Ok(Self {
            connection,
            signals: select_all(streams),
            uid,
        })
    }

    /// Calls `locked` for every lock and every sleep, until the bus is gone.
    pub async fn run(mut self, locked: &impl Fn()) -> zbus::Error {
        loop {
            let signal = match self.signals.try_next().await {
                Ok(Some(signal)) => signal,
                Ok(None) => return zbus::Error::InputOutput(closed().into()),
                Err(e) => return e,
            };
            if let Some(why) = self.reason(&signal).await {
                log::info!("{why}: the PIN is forgotten, waiting requests are refused");
                locked();
            }
        }
    }

    /// Why `signal` counts as a lock, if it does.
    async fn reason(&self, signal: &Message) -> Option<&'static str> {
        let header = signal.header();
        let body = signal.body();
        match header.member()?.as_str() {
            "PrepareForSleep" => {
                let starts: bool = body.deserialize().ok()?;
                starts.then_some("the computer is about to sleep")
            }
            "Lock" => self
                .is_ours(header.path()?.as_str())
                .await
                .then_some("the session is asked to lock"),
            "PropertiesChanged" => {
                let (_, changed, _): (String, HashMap<String, Variant<'_>>, Vec<String>) =
                    body.deserialize().ok()?;
                let locked = matches!(changed.get("LockedHint"), Some(Variant::Bool(true)));
                (locked && self.is_ours(header.path()?.as_str()).await)
                    .then_some("the session is locked")
            }
            _ => None,
        }
    }

    /// Whether the session at `path` belongs to the user. A session logind
    /// does not tell about counts as theirs: forgetting once too often
    /// costs one typed PIN.
    async fn is_ours(&self, path: &str) -> bool {
        match self.owner(path).await {
            Ok(owner) => owner == self.uid,
            Err(e) => {
                log::debug!("whose session {path} is, logind does not say: {e}");
                true
            }
        }
    }

    async fn owner(&self, path: &str) -> zbus::Result<u32> {
        let reply = self
            .connection
            .call_method(
                Some(LOGIND),
                path,
                Some(PROPERTIES),
                "Get",
                &(SESSION, "User"),
            )
            .await?;
        let value: OwnedVariant = reply.body().deserialize()?;
        let (uid, _): (u32, OwnedObjectPath) = value.try_into()?;
        Ok(uid)
    }
}

fn closed() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "the system bus closed the connection",
    )
}
