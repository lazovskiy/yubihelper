//! Abstraction over the device that holds the keys.
//!
//! The agent talks to a [`Token`]; the real one is [`piv::PivToken`], tests
//! plug in a software implementation.

pub mod card;
pub mod encoding;
pub mod piv;
pub mod watch;

use ssh_key::Signature;
use ssh_key::public::KeyData;

use crate::alias::Names;
use crate::pin::Pin;

/// Whether a signature with a key blocks on a physical touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchPolicy {
    /// Never waits for a touch.
    Never,
    /// Every signature waits for a touch.
    Always,
    /// A touch is remembered for 15 seconds: within them the key signs
    /// without another one.
    Cached,
    /// The device does not report the policy: a touch may be needed.
    Unknown,
}

impl TouchPolicy {
    /// Whether the key can sign with nobody touching it at that moment.
    pub fn signs_untouched(self) -> bool {
        matches!(self, Self::Never | Self::Cached)
    }

    /// The policy as the tools of the device name it.
    pub fn word(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Always => "always",
            Self::Cached => "cached",
            Self::Unknown => "unknown",
        }
    }
}

/// Points of no return inside [`Token::sign`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// A PIN is about to be sent to the device.
    Pin,
    /// The operation that may wait for a touch is about to start.
    Touch,
}

/// A key the token can sign with.
#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub key: KeyData,
    pub comment: String,
    pub touch: TouchPolicy,
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("the token has no such key")]
    UnknownKey,
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("PIN entry was cancelled")]
    PinCancelled,
    /// Too many wrong PINs: the device takes no PIN until it is unblocked
    /// with the PUK.
    #[error("the PIN is blocked")]
    PinBlocked,
    #[error("the key refused to sign: it was not touched in time")]
    NotTouched,
    #[error("the request was abandoned before signing started")]
    Abandoned,
    #[error("{0}")]
    Device(String),
}

/// Whoever asked for a signature, as the token sees them while it works.
pub trait Attendant {
    /// Asked before each step that cannot be taken back, see [`Stage`].
    /// `false` means the request was abandoned meanwhile; the token must
    /// stop with [`TokenError::Abandoned`].
    fn proceed(&mut self, stage: Stage) -> bool;

    /// Asks the user for the PIN. `request` says what it is for, `error`
    /// what was wrong with the previous attempt.
    fn pin(&mut self, request: &str, error: Option<&str>) -> Result<Pin, TokenError>;

    /// Whether the user said, when asked about this request, that the key
    /// may from now on sign without a touch unasked. A token that keeps
    /// such a word records it once the signature of the request is made.
    fn accepts_untouched(&self) -> bool {
        false
    }

    /// Asks the user for the PIN of a key that can be given aliases on the
    /// way. Whoever cannot take aliases asks for the PIN alone.
    fn pin_with_names(&mut self, ask: &PinAsk<'_>) -> Result<PinAnswer, TokenError> {
        self.pin(ask.request, ask.error)
            .map(|pin| PinAnswer { pin, names: None })
    }
}

/// What the user is asked when the PIN is needed.
pub struct PinAsk<'a> {
    /// What the PIN is for.
    pub request: &'a str,
    /// What was wrong with the previous attempt.
    pub error: Option<&'a str>,
    /// The aliases to start from: the ones the key has, or the ones typed
    /// with a PIN that was then refused.
    pub names: &'a Names,
    /// How the device and the key are named without aliases: what a field
    /// that is left empty stands for.
    pub defaults: &'a Names,
    /// The user was already at the aliases in the previous attempt.
    pub renaming: bool,
}

pub struct PinAnswer {
    pub pin: Pin,
    /// The aliases the user wants the key and its device to have from now
    /// on. `None`: the aliases were left alone.
    pub names: Option<Names>,
}

/// All methods block and must be called off the async runtime threads.
pub trait Token: Send + Sync + 'static {
    /// Keys currently available. Must not block behind a running [`Token::sign`].
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError>;

    /// Signs `data` with `key`. `flags` are the SSH agent signature flags.
    ///
    /// `attendant` is how the token reaches the requester in the meantime.
    fn sign(
        &self,
        key: &KeyData,
        data: &[u8],
        flags: u32,
        attendant: &mut dyn Attendant,
    ) -> Result<Signature, TokenError>;

    /// What the device that holds `key` is called, so that the user can
    /// tell which one to touch: `YubiKey #12345678`, or with an alias
    /// `work (YubiKey #12345678)`. `None`: the token has no such name.
    fn device_name(&self, _key: &KeyData) -> Option<String> {
        None
    }

    /// Whether the user is to be asked before `key` signs: it can sign
    /// without a touch, and the user has not said that this is fine. A
    /// token that keeps no such word of the user asks for nothing.
    fn asks_before(&self, _key: &KeyData) -> bool {
        false
    }

    /// For how many days the user's "do not ask me again" holds.
    fn acceptance_days(&self) -> u32 {
        crate::consent::DEFAULT_DAYS
    }

    /// Records that the user accepts that `key` signs without a touch
    /// unasked, with no signature for anyone on the way. `pin` is what
    /// shows that it is the user who says so: the token must have the
    /// device check it, whether or not the key wants a PIN to sign.
    fn accept_with_pin(&self, _key: &KeyData, _pin: &Pin) -> Result<(), TokenError> {
        Err(TokenError::Unsupported(
            "the token keeps no word of the user about its keys".into(),
        ))
    }

    /// Drops cached secrets such as the PIN.
    fn forget(&self) {}
}
