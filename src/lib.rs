//! SSH agent for YubiKey PIV keys.
//!
//! Every signature that needs a touch is announced by a dialog that names the
//! requesting process and the destination. Touching the key is the approval;
//! the dialog only informs and offers a cancel button.
//!
//! Keys that are not on the YubiKey stay with the agent that has them: this
//! one lists them after its own and passes the requests on.

pub mod agent;
pub mod alias;
pub mod askpass;
pub mod config;
pub mod consent;
pub mod daemon;
pub mod i18n;
pub mod icon;
pub mod install;
pub mod pin;
pub mod platform;
pub mod probe;
pub mod prompt;
#[cfg(target_os = "linux")]
pub mod session;
pub mod tags;
pub mod token;
pub mod ui;
pub mod upstream;

// Parts of the agent that neither the program nor its tests reach into.
mod cert;
mod hostcert;
mod hosts;
mod peer;
mod request;
mod sshconfig;
mod usercert;
mod wire;

use std::sync::{Mutex, MutexGuard};

/// Locks a mutex whether or not a thread panicked while it held the lock.
///
/// A panic while one request is served must not end the agent, which is why
/// the release build unwinds instead of aborting. For the same reason it
/// must not leave behind a lock that can never be taken again. Going on
/// with a poisoned lock is sound for what is guarded this way: a change to
/// it is one assignment, made after the work that can fail, or the removal
/// of entries that are each complete. There is no state in between for a
/// panic to leave behind.
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
