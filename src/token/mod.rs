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

use crate::pin::Pin;

/// Whether a signature with a key blocks on a physical touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchPolicy {
    /// Never waits for a touch.
    Never,
    /// Every signature waits for a touch.
    Always,
    /// Cached policy or a device that does not report it: a touch may be needed.
    Unknown,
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

    /// Drops cached secrets such as the PIN.
    fn forget(&self) {}
}
