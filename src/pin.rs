//! Asking for the PIV PIN and remembering it.

use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::ops::Deref;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pinentry::PassphraseInput;
use secrecy::ExposeSecret;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::alias::{self, Names};
use crate::daemon;
use crate::i18n::Lang;
use crate::locked;
use crate::platform;
use crate::prompt::Text;
use crate::token::{PinAnswer, TokenError};

/// The PIN. Wiped from memory when dropped, and not printable: `{:?}` gives
/// a placeholder and there is no `{}`, so a PIN that ends up in a log line
/// or in the `Debug` of something that holds it does not show.
#[derive(Clone, PartialEq, Eq)]
pub struct Pin(Zeroizing<String>);

impl Pin {
    pub fn new(pin: String) -> Self {
        Self(Zeroizing::new(pin))
    }
}

impl Deref for Pin {
    type Target = String;

    fn deref(&self) -> &String {
        &self.0
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin(..)")
    }
}

/// How long a typed PIN is remembered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinLife {
    /// This long since it was typed; zero is "ask every time".
    For(Duration),
    /// Until the agent exits or is told to forget it.
    Forever,
}

impl PinLife {
    /// A working day: the PIN is typed once in the morning, and an agent
    /// left running does not hold it for weeks.
    pub const DEFAULT: Self = Self::For(Duration::from_secs(8 * 3600));

    /// `forever`, or a time span as `ssh-agent -t` takes it.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "forever" => Ok(Self::Forever),
            span => daemon::parse_life(span).map(Self::For),
        }
    }

    /// As [`PinCache::new`] takes it.
    pub fn ttl(self) -> Option<Duration> {
        match self {
            Self::For(life) => Some(life),
            Self::Forever => None,
        }
    }
}

/// In the configuration file: a number of seconds, or what [`PinLife::parse`] reads.
impl<'de> Deserialize<'de> for PinLife {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Written {
            Seconds(u64),
            Text(String),
        }
        match Written::deserialize(deserializer)? {
            Written::Seconds(seconds) => Ok(Self::For(Duration::from_secs(seconds))),
            Written::Text(text) => Self::parse(&text).map_err(serde::de::Error::custom),
        }
    }
}

/// How long the PIN prompt waits for an answer.
const PROMPT_TIMEOUT_SECS: u16 = 120;

/// How often a running PIN dialog is checked on.
const POLL: Duration = Duration::from_millis(50);

/// Exit status of a PIN dialog that the user cancelled.
pub const EXIT_CANCELLED: i32 = 1;

/// How the user is asked for the PIN.
#[derive(Clone, Debug)]
pub enum PinEntry {
    /// A program that gets the text in `YKH_TITLE`, `YKH_TEXT`, `YKH_LANG` and
    /// `YKH_MARK`, prints the PIN and exits with 0, or exits with
    /// [`EXIT_CANCELLED`]. The built-in dialog is one.
    Program(Vec<String>),
    /// The system pinentry program.
    Pinentry,
}

impl PinEntry {
    /// The dialog that is part of this program.
    pub fn builtin() -> Self {
        Self::Program(platform::builtin_dialog("pin"))
    }

    /// Asks for the PIN. `abandoned` is watched meanwhile: once it says the
    /// request is gone, the dialog is closed.
    pub fn ask(&self, text: &Text, abandoned: &dyn Fn() -> bool) -> Result<Pin, TokenError> {
        match self {
            Self::Program(command) => {
                ask_program(command, text, None, abandoned).map(|answer| answer.pin)
            }
            // pinentry shows one text; it cannot be closed from here.
            Self::Pinentry => ask(&text.body, None, text.lang),
        }
    }

    /// Asks for the PIN of a key and lets the user give the key and its
    /// device aliases on the way, starting from `names`. `renaming`: the
    /// user was at the aliases already, with a PIN that was then refused.
    ///
    /// A dialog program is told of the aliases in `YKH_ALIASES=1`,
    /// `YKH_ALIAS_DEVICE`, `YKH_ALIAS_KEY` and `YKH_ALIAS_OPEN`, and of
    /// `defaults`, the names that stand in for an alias that is not set, in
    /// `YKH_ALIAS_DEVICE_DEFAULT` and `YKH_ALIAS_KEY_DEFAULT`. To change
    /// them it prints two more lines after the PIN: the alias of the device
    /// and the alias of the key. A program that prints the PIN alone leaves
    /// them as they are, and so does pinentry.
    pub fn ask_with_names(
        &self,
        text: &Text,
        names: &Names,
        defaults: &Names,
        renaming: bool,
        abandoned: &dyn Fn() -> bool,
    ) -> Result<PinAnswer, TokenError> {
        match self {
            Self::Program(command) => {
                ask_program(command, text, Some((names, defaults, renaming)), abandoned)
            }
            Self::Pinentry => self
                .ask(text, abandoned)
                .map(|pin| PinAnswer { pin, names: None }),
        }
    }
}

fn ask_program(
    command: &[String],
    text: &Text,
    names: Option<(&Names, &Names, bool)>,
    abandoned: &dyn Fn() -> bool,
) -> Result<PinAnswer, TokenError> {
    let failed = |what: &str| TokenError::Device(format!("PIN dialog: {what}"));
    let (program, args) = command.split_first().ok_or_else(|| failed("no command"))?;
    let mut command = Command::new(program);
    // Whatever the agent itself was started with is not for the dialog.
    for name in [
        "YKH_ALIASES",
        "YKH_ALIAS_DEVICE",
        "YKH_ALIAS_KEY",
        "YKH_ALIAS_DEVICE_DEFAULT",
        "YKH_ALIAS_KEY_DEFAULT",
        "YKH_ALIAS_OPEN",
    ] {
        command.env_remove(name);
    }
    if let Some((names, defaults, renaming)) = names {
        command
            .env("YKH_ALIASES", "1")
            .env("YKH_ALIAS_DEVICE", &names.device)
            .env("YKH_ALIAS_KEY", &names.key)
            .env("YKH_ALIAS_DEVICE_DEFAULT", &defaults.device)
            .env("YKH_ALIAS_KEY_DEFAULT", &defaults.key);
        if renaming {
            command.env("YKH_ALIAS_OPEN", "1");
        }
    }
    let mut child = command
        .args(args)
        .env("YKH_TITLE", &text.title)
        .env("YKH_TEXT", &text.body)
        .env("YKH_MARK", text.mark.as_deref().unwrap_or_default())
        .env("YKH_LANG", text.lang.code())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| failed(&e.to_string()))?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(e) => return Err(failed(&e.to_string())),
        }
        let gone = abandoned();
        if gone || started.elapsed() > Duration::from_secs(PROMPT_TIMEOUT_SECS.into()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(if gone {
                TokenError::Abandoned
            } else {
                TokenError::PinCancelled
            });
        }
        std::thread::sleep(POLL);
    };
    match status.code() {
        Some(0) => {}
        Some(EXIT_CANCELLED) => return Err(TokenError::PinCancelled),
        _ => return Err(failed(&format!("ended with {status}"))),
    }
    // A PIN and two aliases are few bytes: they were waiting in the pipe
    // when the dialog exited.
    let mut buffer = Zeroizing::new([0u8; 512]);
    let mut len = 0;
    if let Some(mut output) = child.stdout.take() {
        while len < buffer.len() {
            match output.read(&mut buffer[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) => return Err(failed(&e.to_string())),
            }
        }
    }
    let answer =
        std::str::from_utf8(&buffer[..len]).map_err(|_| failed("the answer is not text"))?;
    let mut lines = answer.split('\n').map(|line| line.trim_end_matches('\r'));
    let pin = lines.next().unwrap_or_default();
    if pin.is_empty() {
        return Err(TokenError::PinCancelled);
    }
    // Aliases are taken only from a dialog that was offered them, and only
    // when both lines are there: a line break after the PIN is not two.
    let typed = match (names, lines.next(), lines.next()) {
        (Some(_), Some(device), Some(key)) => Some(Names {
            device: alias::clean(device),
            key: alias::clean(key),
        }),
        _ => None,
    };
    Ok(PinAnswer {
        pin: Pin::new(pin.to_owned()),
        names: typed,
    })
}

/// How often the thread that wipes an expired PIN looks at the clock. Its
/// sleep does not count the time the machine was suspended, the clock does:
/// this is how late the wipe can be after a laptop wakes up.
const EXPIRY_CHECK: Duration = Duration::from_secs(30);

/// Keeps the PIN in memory so that the user types it once, not per signature.
///
/// A PIN is remembered for the device it was typed for, identified by its
/// serial number: a PIN sent to another device would cost that device one of
/// its few retries. Several devices have a PIN each.
///
/// A PIN with a time to live is wiped when that time is over, not when it
/// is next asked for. The time is counted on a clock that runs while the
/// machine sleeps.
pub struct PinCache {
    /// `None` keeps the PIN until cleared, zero disables caching.
    ttl: Option<Duration>,
    held: Arc<Mutex<Held>>,
}

#[derive(Default)]
struct Held {
    /// By the serial number of the device.
    entries: HashMap<u32, Entry>,
    /// Counts the times the cache was told to forget, see [`Epoch`].
    cleared: u64,
    /// Counts the PINs stored, to tell one entry from the next.
    stored: u64,
}

struct Entry {
    /// Which of the stored PINs this is.
    serial: u64,
    pin: Pin,
    /// When it was stored, on [`platform::time_through_sleep`].
    stored: Duration,
}

impl Entry {
    fn expired(&self, ttl: Duration) -> bool {
        platform::time_through_sleep().saturating_sub(self.stored) >= ttl
    }
}

/// A stretch of the life of a [`PinCache`] between two calls of
/// [`PinCache::clear`]. A PIN typed in one stretch is not remembered in the
/// next: the user who said "forget the PIN" meant that one as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch(u64);

impl PinCache {
    pub fn new(ttl: Option<Duration>) -> Self {
        Self {
            ttl,
            held: Arc::default(),
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        locked(&self.held)
    }

    /// The remembered PIN of `device`, if there is one and it has not expired.
    pub fn get(&self, device: u32) -> Option<Pin> {
        let mut held = self.held();
        let expired = held
            .entries
            .get(&device)
            .is_some_and(|e| self.ttl.is_some_and(|ttl| e.expired(ttl)));
        if expired {
            held.entries.remove(&device);
        }
        held.entries.get(&device).map(|e| e.pin.clone())
    }

    /// Forgets the PIN of one device: the device has refused it.
    pub fn forget_device(&self, device: u32) {
        self.held().entries.remove(&device);
    }

    /// The present stretch; taken before the PIN is asked for and given to
    /// [`PinCache::store_from`] once the device has accepted it.
    pub fn epoch(&self) -> Epoch {
        Epoch(self.held().cleared)
    }

    pub fn store(&self, device: u32, pin: &Pin) {
        self.store_from(self.epoch(), device, pin);
    }

    /// Remembers a PIN that was typed in `epoch`, unless the cache was
    /// cleared since.
    pub fn store_from(&self, epoch: Epoch, device: u32, pin: &Pin) {
        if self.ttl == Some(Duration::ZERO) {
            return;
        }
        let mut held = self.held();
        if Epoch(held.cleared) != epoch {
            return;
        }
        held.stored += 1;
        let serial = held.stored;
        held.entries.insert(
            device,
            Entry {
                serial,
                pin: pin.clone(),
                stored: platform::time_through_sleep(),
            },
        );
        drop(held);
        if let Some(ttl) = self.ttl {
            self.wipe_when_expired(device, serial, ttl);
        }
    }

    /// Starts the thread that wipes the entry `serial` of `device` once it
    /// is older than `ttl`. The thread ends as soon as that entry is gone.
    fn wipe_when_expired(&self, device: u32, serial: u64, ttl: Duration) {
        let held = self.held.clone();
        let watch = move || {
            loop {
                let mut held = locked(&held);
                let left = match held.entries.get(&device) {
                    Some(entry) if entry.serial == serial => {
                        let age = platform::time_through_sleep().saturating_sub(entry.stored);
                        ttl.saturating_sub(age)
                    }
                    _ => return,
                };
                if left.is_zero() {
                    held.entries.remove(&device);
                    return;
                }
                drop(held);
                std::thread::sleep(left.min(EXPIRY_CHECK));
            }
        };
        if let Err(e) = std::thread::Builder::new()
            .name("pin-expiry".into())
            .spawn(watch)
        {
            // The PIN is still not used past its time: `get` checks that.
            log::warn!("the PIN will be wiped only when it is next asked for: {e}");
        }
    }

    /// Forgets every PIN, and with it any PIN that is being typed or waits
    /// for a touch right now.
    pub fn clear(&self) {
        let mut held = self.held();
        held.entries.clear();
        held.cleared += 1;
    }
}

/// Asks the user for the PIN through the system pinentry program.
pub fn ask(description: &str, error: Option<&str>, lang: Lang) -> Result<Pin, TokenError> {
    let mut input = PassphraseInput::with_default_binary()
        .ok_or_else(|| TokenError::Device("no pinentry program found in PATH".into()))?;
    input
        .with_title("YubiKey PIV")
        .with_description(description)
        .with_prompt("PIN:")
        // An empty answer is asked again without bothering the device.
        .required(lang.texts().pin_empty)
        // An unanswered prompt must not hold the device forever.
        .with_timeout(PROMPT_TIMEOUT_SECS);
    if let Some(error) = error {
        input.with_error(error);
    }
    match input.interact() {
        Ok(pin) => Ok(Pin::new(pin.expose_secret().to_owned())),
        Err(pinentry::Error::Cancelled | pinentry::Error::Timeout) => Err(TokenError::PinCancelled),
        Err(e) => Err(TokenError::Device(format!("pinentry: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: u32 = 1111;

    fn pin(text: &str) -> Pin {
        Pin::new(text.to_owned())
    }

    #[test]
    fn keeps_the_pin_until_cleared() {
        let cache = PinCache::new(None);
        assert!(cache.get(DEVICE).is_none());
        cache.store(DEVICE, &pin("123456"));
        assert_eq!(
            cache.get(DEVICE).as_deref().map(String::as_str),
            Some("123456")
        );
        cache.clear();
        assert!(cache.get(DEVICE).is_none());
    }

    /// A PIN dialog that is a shell script: it notes what it was told of
    /// the aliases and prints `answer`.
    fn dialog(directory: &std::path::Path, answer: &str) -> PinEntry {
        let script = directory.join("pin-dialog");
        let told = directory.join("told");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s|%s|%s|%s' \"$YKH_ALIASES\" \"$YKH_ALIAS_DEVICE\" \
                 \"$YKH_ALIAS_KEY\" \"$YKH_ALIAS_OPEN\" > '{}'\nprintf '%s|%s' \
                 \"$YKH_ALIAS_DEVICE_DEFAULT\" \"$YKH_ALIAS_KEY_DEFAULT\" > '{}'\n\
                 printf '{answer}'\n",
                told.display(),
                directory.join("told-defaults").display()
            ),
        )
        .unwrap();
        // Run by the shell and not by itself: a file written a moment ago
        // cannot be executed while a test on another thread is starting a
        // program of its own ("Text file busy").
        PinEntry::Program(vec![
            "/bin/sh".to_string(),
            script.to_string_lossy().into_owned(),
        ])
    }

    fn text() -> Text {
        Text {
            title: "PIN".to_string(),
            body: "Enter the PIN".to_string(),
            mark: None,
            lang: Lang::En,
        }
    }

    fn names(device: &str, key: &str) -> Names {
        Names {
            device: device.to_string(),
            key: key.to_string(),
        }
    }

    #[test]
    fn dialog_is_told_the_aliases_and_its_answer_brings_new_ones() {
        let directory = tempfile::tempdir().unwrap();
        let entry = dialog(directory.path(), "123456\\nwork\\nprod");
        let answer = entry
            .ask_with_names(
                &text(),
                &names("old", ""),
                &Names::default(),
                false,
                &|| false,
            )
            .unwrap();
        assert_eq!(answer.pin.as_str(), "123456");
        assert_eq!(answer.names, Some(names("work", "prod")));
        let told = std::fs::read_to_string(directory.path().join("told")).unwrap();
        assert_eq!(told, "1|old||");
    }

    /// The dialog shows these names in the fields of aliases that are not
    /// set.
    #[test]
    fn dialog_is_told_how_the_key_is_named_without_aliases() {
        let directory = tempfile::tempdir().unwrap();
        let entry = dialog(directory.path(), "123456");
        entry
            .ask_with_names(
                &text(),
                &names("work", ""),
                &names("YubiKey #12345678", "PIV 9a"),
                false,
                &|| false,
            )
            .unwrap();
        let told = std::fs::read_to_string(directory.path().join("told-defaults")).unwrap();
        assert_eq!(told, "YubiKey #12345678|PIV 9a");
    }

    #[test]
    fn dialog_is_told_when_the_user_was_at_the_aliases_already() {
        let directory = tempfile::tempdir().unwrap();
        let entry = dialog(directory.path(), "123456");
        entry
            .ask_with_names(
                &text(),
                &names("work", "prod"),
                &Names::default(),
                true,
                &|| false,
            )
            .unwrap();
        let told = std::fs::read_to_string(directory.path().join("told")).unwrap();
        assert_eq!(told, "1|work|prod|1");
    }

    /// A dialog program written before there were aliases prints the PIN
    /// and a line break.
    #[test]
    fn pin_alone_leaves_the_aliases_as_they_are() {
        for answer in ["123456", "123456\\n", "123456\\r\\n"] {
            let directory = tempfile::tempdir().unwrap();
            let answer = dialog(directory.path(), answer)
                .ask_with_names(
                    &text(),
                    &names("work", "prod"),
                    &Names::default(),
                    false,
                    &|| false,
                )
                .unwrap();
            assert_eq!(answer.pin.as_str(), "123456");
            assert_eq!(answer.names, None);
        }
    }

    #[test]
    fn empty_lines_after_the_pin_take_the_aliases_away() {
        let directory = tempfile::tempdir().unwrap();
        let answer = dialog(directory.path(), "123456\\n\\n")
            .ask_with_names(
                &text(),
                &names("work", "prod"),
                &Names::default(),
                false,
                &|| false,
            )
            .unwrap();
        assert_eq!(answer.names, Some(names("", "")));
    }

    #[test]
    fn aliases_from_the_dialog_are_cleaned() {
        let directory = tempfile::tempdir().unwrap();
        let long = "a".repeat(60);
        let answer = dialog(directory.path(), &format!("123456\\n  wo\\trk \\n{long}"))
            .ask_with_names(
                &text(),
                &Names::default(),
                &Names::default(),
                false,
                &|| false,
            )
            .unwrap();
        assert_eq!(answer.names, Some(names("work", &"a".repeat(24))));
    }

    /// Asked for the PIN alone, the dialog hears nothing of aliases, and
    /// what it prints after the PIN is not taken for any.
    #[test]
    fn dialog_asked_for_the_pin_alone_is_not_told_of_aliases() {
        let directory = tempfile::tempdir().unwrap();
        let entry = dialog(directory.path(), "123456\\nwork\\nprod");
        let pin = entry.ask(&text(), &|| false).unwrap();
        assert_eq!(pin.as_str(), "123456");
        let told = std::fs::read_to_string(directory.path().join("told")).unwrap();
        assert_eq!(told, "|||");
    }

    #[test]
    fn pin_of_one_device_is_never_offered_to_another() {
        let cache = PinCache::new(None);
        cache.store(DEVICE, &pin("123456"));
        assert!(cache.get(2222).is_none());
    }

    #[test]
    fn every_device_has_a_pin_of_its_own() {
        let cache = PinCache::new(None);
        cache.store(DEVICE, &pin("123456"));
        cache.store(2222, &pin("654321"));
        let of = |device| cache.get(device).map(|pin| String::clone(&pin));
        assert_eq!(of(DEVICE).as_deref(), Some("123456"));
        assert_eq!(of(2222).as_deref(), Some("654321"));
        // Asking for a device that has none takes nothing from the others.
        assert!(cache.get(3333).is_none());
        assert_eq!(of(DEVICE).as_deref(), Some("123456"));
    }

    #[test]
    fn pin_refused_by_one_device_is_forgotten_for_that_device_only() {
        let cache = PinCache::new(None);
        cache.store(DEVICE, &pin("123456"));
        cache.store(2222, &pin("654321"));
        cache.forget_device(DEVICE);
        assert!(cache.get(DEVICE).is_none());
        assert!(cache.get(2222).is_some());
    }

    #[test]
    fn forgetting_the_pin_forgets_it_for_every_device() {
        let cache = PinCache::new(None);
        cache.store(DEVICE, &pin("123456"));
        cache.store(2222, &pin("654321"));
        cache.clear();
        assert!(cache.get(DEVICE).is_none());
        assert!(cache.get(2222).is_none());
    }

    #[test]
    fn pin_of_one_device_expires_apart_from_the_others() {
        // The waits are long next to what a busy machine adds to a sleep:
        // at the end the second PIN is half its time to live away from
        // expiring.
        let cache = PinCache::new(Some(Duration::from_millis(1000)));
        cache.store(DEVICE, &pin("123456"));
        std::thread::sleep(Duration::from_millis(700));
        cache.store(2222, &pin("654321"));
        std::thread::sleep(Duration::from_millis(500));
        assert!(cache.get(DEVICE).is_none());
        assert!(cache.get(2222).is_some());
    }

    #[test]
    fn zero_ttl_disables_caching() {
        let cache = PinCache::new(Some(Duration::ZERO));
        cache.store(DEVICE, &pin("123456"));
        assert!(cache.get(DEVICE).is_none());
    }

    #[test]
    fn expired_pin_is_dropped() {
        let cache = PinCache::new(Some(Duration::from_millis(20)));
        cache.store(DEVICE, &pin("123456"));
        assert!(cache.get(DEVICE).is_some());
        std::thread::sleep(Duration::from_millis(40));
        assert!(cache.get(DEVICE).is_none());
    }

    /// The entry itself, not what `get` would answer: `get` drops an
    /// expired entry on its own.
    fn holds_a_pin(cache: &PinCache) -> bool {
        !cache.held().entries.is_empty()
    }

    #[test]
    fn expired_pin_is_wiped_without_being_asked_for() {
        let cache = PinCache::new(Some(Duration::from_millis(50)));
        cache.store(DEVICE, &pin("123456"));
        assert!(holds_a_pin(&cache));
        let started = Instant::now();
        while holds_a_pin(&cache) {
            assert!(started.elapsed() < Duration::from_secs(5), "the PIN stays");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn wipe_of_an_expired_pin_leaves_the_one_typed_after_it() {
        let cache = PinCache::new(Some(Duration::from_millis(300)));
        cache.store(DEVICE, &pin("111111"));
        std::thread::sleep(Duration::from_millis(200));
        cache.store(DEVICE, &pin("222222"));
        // The first PIN's time is over, the second one's is not.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            cache.get(DEVICE).as_deref().map(String::as_str),
            Some("222222")
        );
    }

    #[test]
    fn pin_kept_until_cleared_is_not_wiped_by_time() {
        let cache = PinCache::new(None);
        cache.store(DEVICE, &pin("123456"));
        std::thread::sleep(Duration::from_millis(60));
        assert!(holds_a_pin(&cache));
    }

    #[test]
    fn pin_typed_before_the_cache_was_cleared_is_not_remembered_after() {
        let cache = PinCache::new(None);
        // The user is asked for the PIN, and while the key waits for the
        // touch tells the agent to forget the PIN.
        let typed_in = cache.epoch();
        cache.clear();
        cache.store_from(typed_in, DEVICE, &pin("123456"));
        assert!(cache.get(DEVICE).is_none());

        // A PIN asked for after that is remembered as usual.
        cache.store_from(cache.epoch(), DEVICE, &pin("123456"));
        assert!(cache.get(DEVICE).is_some());
    }

    #[test]
    fn pin_does_not_show_when_printed() {
        let secret = pin("123456");
        assert!(!format!("{secret:?}").contains("123456"));
        assert!(!format!("{:?}", Some(&secret)).contains("123456"));
    }

    #[test]
    fn life_is_a_time_span_or_forever() {
        assert_eq!(PinLife::parse("forever"), Ok(PinLife::Forever));
        assert_eq!(
            PinLife::parse("8h"),
            Ok(PinLife::For(Duration::from_secs(8 * 3600)))
        );
        assert_eq!(PinLife::parse("0"), Ok(PinLife::For(Duration::ZERO)));
        assert!(PinLife::parse("never").is_err());
        assert!(PinLife::parse("").is_err());

        assert_eq!(PinLife::Forever.ttl(), None);
        assert_eq!(
            PinLife::For(Duration::from_secs(60)).ttl(),
            Some(Duration::from_secs(60))
        );
        assert_eq!(PinLife::DEFAULT.ttl(), Some(Duration::from_secs(8 * 3600)));
    }
}
