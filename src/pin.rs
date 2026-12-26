//! Asking for the PIV PIN and remembering it.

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

use crate::daemon;
use crate::i18n::Lang;
use crate::platform;
use crate::prompt::Text;
use crate::token::TokenError;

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
            Self::Program(command) => ask_program(command, text, abandoned),
            // pinentry shows one text; it cannot be closed from here.
            Self::Pinentry => ask(&text.body, None, text.lang),
        }
    }
}

fn ask_program(
    command: &[String],
    text: &Text,
    abandoned: &dyn Fn() -> bool,
) -> Result<Pin, TokenError> {
    let failed = |what: &str| TokenError::Device(format!("PIN dialog: {what}"));
    let (program, args) = command.split_first().ok_or_else(|| failed("no command"))?;
    let mut child = Command::new(program)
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
    // A PIN is a few bytes: it was waiting in the pipe when the dialog exited.
    let mut buffer = Zeroizing::new([0u8; 64]);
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
    let pin = std::str::from_utf8(&buffer[..len])
        .map_err(|_| failed("the answer is not text"))?
        .trim_end_matches(['\r', '\n']);
    if pin.is_empty() {
        return Err(TokenError::PinCancelled);
    }
    Ok(Pin::new(pin.to_owned()))
}

/// How often the thread that wipes an expired PIN looks at the clock. Its
/// sleep does not count the time the machine was suspended, the clock does:
/// this is how late the wipe can be after a laptop wakes up.
const EXPIRY_CHECK: Duration = Duration::from_secs(30);

/// Keeps the PIN in memory so that the user types it once, not per signature.
///
/// The PIN is remembered for one device, identified by its serial number: a
/// PIN sent to another device would cost that device one of its few retries.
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
    entry: Option<Entry>,
    /// Counts the times the cache was told to forget, see [`Epoch`].
    cleared: u64,
    /// Counts the PINs stored, to tell one entry from the next.
    stored: u64,
}

struct Entry {
    /// Which of the stored PINs this is.
    serial: u64,
    device: u32,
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
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The remembered PIN of `device`, if there is one and it has not expired.
    pub fn get(&self, device: u32) -> Option<Pin> {
        let mut held = self.held();
        let usable = held
            .entry
            .as_ref()
            .is_some_and(|e| e.device == device && self.ttl.is_none_or(|ttl| !e.expired(ttl)));
        if !usable {
            held.entry = None;
        }
        held.entry.as_ref().map(|e| e.pin.clone())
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
        held.entry = Some(Entry {
            serial,
            device,
            pin: pin.clone(),
            stored: platform::time_through_sleep(),
        });
        drop(held);
        if let Some(ttl) = self.ttl {
            self.wipe_when_expired(serial, ttl);
        }
    }

    /// Starts the thread that wipes the entry `serial` once it is older
    /// than `ttl`. The thread ends as soon as that entry is gone.
    fn wipe_when_expired(&self, serial: u64, ttl: Duration) {
        let held = self.held.clone();
        let watch = move || {
            loop {
                let mut held = held.lock().unwrap_or_else(|e| e.into_inner());
                let left = match &held.entry {
                    Some(entry) if entry.serial == serial => {
                        let age = platform::time_through_sleep().saturating_sub(entry.stored);
                        ttl.saturating_sub(age)
                    }
                    _ => return,
                };
                if left.is_zero() {
                    held.entry = None;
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

    /// Forgets the PIN, and with it any PIN that is being typed or waits
    /// for a touch right now.
    pub fn clear(&self) {
        let mut held = self.held();
        held.entry = None;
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

    #[test]
    fn pin_of_one_device_is_never_offered_to_another() {
        let cache = PinCache::new(None);
        cache.store(DEVICE, &pin("123456"));
        assert!(cache.get(2222).is_none());
        // Seeing another device also ends the memory of the first one.
        assert!(cache.get(DEVICE).is_none());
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
        cache.held().entry.is_some()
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
