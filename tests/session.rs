//! The agent forgets the PIN when the screen is locked or the computer
//! goes to sleep.
//!
//! A `dbus-daemon` of the test's own stands in for the system bus, and the
//! test takes the name of logind on it: the watch subscribes through a real
//! bus, and hears only what logind would be heard saying.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::TryStreamExt;
use tokio::task::JoinHandle;
use yubihelper::session::Watch;
use zbus::message::Type;
use zbus::{Connection, MessageStream, ObjectPath, Variant};

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// The user the agent runs as, and somebody else.
const ME: u32 = 1000;
const THEM: u32 = 1001;

const MINE: &str = "/org/freedesktop/login1/session/_32";
const THEIRS: &str = "/org/freedesktop/login1/session/_37";
/// A session logind has nothing to say about.
const NOBODYS: &str = "/org/freedesktop/login1/session/_39";

/// A message bus that lives as long as the test.
struct Bus {
    daemon: Child,
    address: String,
    _dir: tempfile::TempDir,
}

impl Bus {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = Command::new("dbus-daemon")
            .arg("--session")
            .arg("--nofork")
            .arg("--print-address")
            .arg(format!(
                "--address=unix:path={}",
                dir.path().join("bus").display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon is needed for this test");
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        Self {
            daemon,
            address: address.trim().to_owned(),
            _dir: dir,
        }
    }

    async fn connect(&self) -> Connection {
        zbus::connection::Builder::address(self.address.as_str())
            .build()
            .await
            .unwrap()
    }

    fn stop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        self.stop();
    }
}

/// What the test needs of logind: it says whose a session is, and sends
/// the signals the test tells it to.
struct Logind(Connection);

impl Logind {
    async fn on(bus: &Bus) -> Self {
        let connection = zbus::connection::Builder::address(bus.address.as_str())
            .name(LOGIND)
            .build()
            .await
            .unwrap();
        let owners = HashMap::from([(MINE, ME), (THEIRS, THEM)]);
        let answering = connection.clone();
        tokio::spawn(async move {
            let mut calls = MessageStream::from(&answering);
            while let Ok(Some(call)) = calls.try_next().await {
                let header = call.header();
                if header.message_type() != Type::MethodCall {
                    continue;
                }
                let path = header.path().unwrap().as_str().to_owned();
                match owners.get(path.as_str()) {
                    Some(&uid) => {
                        let user = format!("/org/freedesktop/login1/user/_{uid}");
                        let owner = Variant::from((uid, ObjectPath::try_from(user).unwrap()));
                        answering.reply(&header, &owner).await.unwrap();
                    }
                    None => {
                        answering
                            .reply_error(
                                &header,
                                "org.freedesktop.DBus.Error.UnknownObject",
                                &"no such session",
                            )
                            .await
                            .unwrap();
                    }
                }
            }
        });
        Self(connection)
    }

    async fn sleeps(&self, starts: bool) {
        sleeps(&self.0, starts).await;
    }

    async fn asks_to_lock(&self, session: &str) {
        self.0
            .emit_signal(None::<&str>, session, SESSION, "Lock", &())
            .await
            .unwrap();
    }

    async fn changes(&self, session: &str, property: &str, value: bool) {
        let changed = HashMap::from([(property, Variant::from(value))]);
        self.0
            .emit_signal(
                None::<&str>,
                session,
                PROPERTIES,
                "PropertiesChanged",
                &(SESSION, changed, Vec::<&str>::new()),
            )
            .await
            .unwrap();
    }
}

async fn sleeps(from: &Connection, starts: bool) {
    from.emit_signal(
        None::<&str>,
        MANAGER_PATH,
        MANAGER,
        "PrepareForSleep",
        &starts,
    )
    .await
    .unwrap();
}

/// The agent's side: how many times it was told to forget.
struct Agent {
    forgot: Arc<AtomicUsize>,
    watch: JoinHandle<zbus::Error>,
}

impl Agent {
    async fn on(bus: &Bus) -> Self {
        let watch = Watch::on(bus.connect().await, ME).await.unwrap();
        let forgot = Arc::new(AtomicUsize::new(0));
        let counter = forgot.clone();
        let watch = tokio::spawn(async move {
            watch
                .run(&move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                })
                .await
        });
        Self { forgot, watch }
    }

    /// Waits until the agent has forgotten `times` times, and checks that
    /// it does not go on to forget more.
    async fn forgot(&self, times: usize) {
        let reached = async {
            while self.forgot.load(Ordering::SeqCst) < times {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let in_time = tokio::time::timeout(Duration::from_secs(10), reached).await;
        assert!(
            in_time.is_ok(),
            "forgot {} times, not {times}",
            self.forgot.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(self.forgot.load(Ordering::SeqCst), times);
    }
}

// What must not make the agent forget is followed by a signal of the same
// kind that must: signals of one kind arrive in the order they were sent,
// so the first one was looked at by the time the second one counts.

#[tokio::test(flavor = "multi_thread")]
async fn forgets_when_the_computer_is_about_to_sleep() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.sleeps(true).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn waking_up_is_not_a_reason_to_forget() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.sleeps(false).await;
    logind.sleeps(true).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forgets_when_the_own_session_is_locked() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.changes(MINE, "LockedHint", true).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlocking_is_not_a_reason_to_forget() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.changes(MINE, "LockedHint", false).await;
    logind.changes(MINE, "LockedHint", true).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_property_of_the_session_is_not_a_reason_to_forget() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.changes(MINE, "IdleHint", true).await;
    logind.changes(MINE, "LockedHint", true).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn locked_session_of_another_user_is_not_a_reason_to_forget() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.changes(THEIRS, "LockedHint", true).await;
    logind.changes(MINE, "LockedHint", true).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forgets_when_the_own_session_is_asked_to_lock() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.asks_to_lock(THEIRS).await;
    logind.asks_to_lock(MINE).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forgets_when_logind_does_not_say_whose_the_locked_session_is() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.changes(NOBODYS, "LockedHint", true).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forgets_every_time() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    logind.changes(MINE, "LockedHint", true).await;
    agent.forgot(1).await;
    logind.changes(MINE, "LockedHint", false).await;
    logind.changes(MINE, "LockedHint", true).await;
    agent.forgot(2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn signal_that_does_not_come_from_logind_is_not_heard() {
    let bus = Bus::start();
    let logind = Logind::on(&bus).await;
    let agent = Agent::on(&bus).await;
    let stranger = bus.connect().await;
    sleeps(&stranger, true).await;
    // The bus has taken the stranger's signal once it answers the stranger.
    stranger
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetId",
            &(),
        )
        .await
        .unwrap();
    logind.sleeps(true).await;
    agent.forgot(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn watch_ends_when_the_bus_is_gone() {
    let mut bus = Bus::start();
    let agent = Agent::on(&bus).await;
    bus.stop();
    let ended = tokio::time::timeout(Duration::from_secs(10), agent.watch).await;
    assert!(ended.is_ok(), "the watch goes on without a bus");
}
