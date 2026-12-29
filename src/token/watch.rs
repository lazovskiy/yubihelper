//! Notices that a card left its reader.
//!
//! The agent remembers the PIN so that the user types it once. That is only
//! right while the YubiKey stays plugged in: a key that was pulled out and
//! put back, here or by someone else, must ask for the PIN again.
//!
//! One thread keeps a connection to the PC/SC service and waits for the
//! readers to change. It forgets on anything it cannot vouch for:
//!
//! * a reader with a card in it is gone (a YubiKey is its own reader);
//! * a card is no longer in its reader;
//! * the reader counted a card going or coming since the last look;
//! * the connection to the PC/SC service broke, so cards may have come and
//!   gone unseen.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::time::Duration;

use pcsc::{Context, Error, PNP_NOTIFICATION, ReaderState, Scope, State};

/// How long to wait before connecting to the PC/SC service again.
const RETRY: Duration = Duration::from_secs(5);

/// How often the readers are listed where the service does not announce a
/// new one.
const POLL: Duration = Duration::from_secs(1);

/// How long the service is given to agree with itself after it named a
/// reader it no longer knows.
const SETTLE: Duration = Duration::from_millis(100);

/// What one look at a reader showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Look {
    /// A card is in the reader.
    card: bool,
    /// How many times a card went in or out, as the reader counts it. A
    /// service that does not count always says zero.
    events: u32,
}

/// What the readers looked like the last time.
#[derive(Default)]
struct Seen(HashMap<CString, Look>);

impl Seen {
    /// Takes in a look at `reader`; `None` is a reader that is gone.
    ///
    /// Says whether a card may have left the reader since the look before.
    /// A reader seen for the first time has nothing to compare with.
    fn look(&mut self, reader: &CStr, now: Option<Look>) -> bool {
        let before = match now {
            Some(now) => self.0.insert(reader.to_owned(), now),
            None => self.0.remove(reader),
        };
        match (before, now) {
            (None, _) => false,
            (Some(before), None) => before.card,
            (Some(before), Some(now)) => (before.card && !now.card) || before.events != now.events,
        }
    }
}

/// Starts the thread that calls `forget` whenever a card may have left a
/// reader. It runs until the process ends.
pub fn forget_when_a_card_leaves(forget: impl Fn() + Send + 'static) -> io::Result<()> {
    std::thread::Builder::new()
        .name("card-watch".into())
        .spawn(move || run(&forget))
        .map(drop)
}

fn run(forget: &dyn Fn()) {
    // Whether there was a time nobody watched the readers.
    let mut blind = false;
    loop {
        match Context::establish(Scope::System) {
            Ok(context) => {
                if blind {
                    forget();
                }
                let error = watch(&context, forget);
                forget();
                log::warn!("no longer watching the card readers, the PIN is forgotten: {error}");
            }
            Err(e) => log::debug!("cannot watch the card readers: {e}"),
        }
        blind = true;
        std::thread::sleep(RETRY);
    }
}

/// Watches the readers until the PC/SC service fails.
fn watch(context: &Context, forget: &dyn Fn()) -> Error {
    let announces = announces_readers(context);
    let mut states = Vec::new();
    if announces {
        states.push(ReaderState::new(PNP_NOTIFICATION(), State::UNAWARE));
    }
    let mut seen = Seen::default();
    loop {
        let readers = match context.list_readers_owned() {
            Ok(readers) => readers,
            Err(e) => return e,
        };
        let mut left = false;
        states.retain(|state| {
            let name = state.name();
            let stays = name == PNP_NOTIFICATION() || readers.iter().any(|r| r.as_c_str() == name);
            if !stays {
                left |= seen.look(name, None);
            }
            stays
        });
        for reader in readers {
            if !states.iter().any(|state| state.name() == reader.as_c_str()) {
                states.push(ReaderState::new(reader, State::UNAWARE));
            }
        }
        if left {
            log::info!("a card reader with a card in it is gone: the PIN is forgotten");
            forget();
        }
        if states.is_empty() {
            std::thread::sleep(POLL);
            continue;
        }
        // Returns at once for a reader it is asked about for the first
        // time, and for anything that changed since the call before.
        match context.get_status_change((!announces).then_some(POLL), &mut states) {
            Ok(()) => {}
            Err(Error::Timeout) => continue,
            // A reader went away after it was listed: the next list tells
            // which one.
            Err(Error::UnknownReader) => {
                std::thread::sleep(SETTLE);
                continue;
            }
            Err(e) => return e,
        }
        let mut left = false;
        for state in &mut states {
            if state.name() != PNP_NOTIFICATION() {
                let name = state.name().to_owned();
                left |= seen.look(&name, look_at(state));
            }
            state.sync_current_state();
        }
        if left {
            log::info!("a card left its reader: the PIN is forgotten");
            forget();
        }
    }
}

/// What the service has just reported about a reader; `None` when it no
/// longer knows the reader.
fn look_at(state: &ReaderState) -> Option<Look> {
    let reported = state.event_state();
    (!reported.intersects(State::UNKNOWN | State::IGNORE)).then(|| Look {
        card: reported.contains(State::PRESENT),
        events: state.event_count(),
    })
}

/// Whether the service takes the name that stands for "a reader was plugged
/// in or out". Without it the readers are listed again every [`POLL`].
fn announces_readers(context: &Context) -> bool {
    let mut probe = [ReaderState::new(PNP_NOTIFICATION(), State::UNAWARE)];
    matches!(
        context.get_status_change(Duration::ZERO, &mut probe),
        Ok(()) | Err(Error::Timeout)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const YUBIKEY: &CStr = c"Yubico YubiKey OTP+FIDO+CCID 00 00";
    const OTHER: &CStr = c"Some Reader 01 00";

    fn with_card(events: u32) -> Option<Look> {
        Some(Look { card: true, events })
    }

    fn empty(events: u32) -> Option<Look> {
        Some(Look {
            card: false,
            events,
        })
    }

    #[test]
    fn reader_seen_for_the_first_time_is_no_removal() {
        let mut seen = Seen::default();
        assert!(!seen.look(YUBIKEY, with_card(1)));
        assert!(!seen.look(OTHER, empty(0)));
    }

    #[test]
    fn nothing_changed_is_no_removal() {
        let mut seen = Seen::default();
        seen.look(YUBIKEY, with_card(1));
        assert!(!seen.look(YUBIKEY, with_card(1)));
    }

    #[test]
    fn unplugged_yubikey_is_a_removal() {
        let mut seen = Seen::default();
        seen.look(YUBIKEY, with_card(1));
        assert!(seen.look(YUBIKEY, None));
    }

    #[test]
    fn yubikey_plugged_in_again_starts_anew() {
        let mut seen = Seen::default();
        seen.look(YUBIKEY, with_card(1));
        seen.look(YUBIKEY, None);
        // The counter of a reader that was away says nothing about before.
        assert!(!seen.look(YUBIKEY, with_card(1)));
        assert!(seen.look(YUBIKEY, None));
    }

    #[test]
    fn card_taken_out_of_a_reader_is_a_removal() {
        let mut seen = Seen::default();
        seen.look(OTHER, with_card(1));
        assert!(seen.look(OTHER, empty(2)));
    }

    #[test]
    fn card_taken_out_is_a_removal_where_the_reader_does_not_count() {
        let mut seen = Seen::default();
        seen.look(OTHER, with_card(0));
        assert!(seen.look(OTHER, empty(0)));
    }

    #[test]
    fn card_out_and_in_between_two_looks_is_a_removal() {
        let mut seen = Seen::default();
        seen.look(OTHER, with_card(1));
        assert!(seen.look(OTHER, with_card(3)));
    }

    #[test]
    fn unplugged_empty_reader_is_no_removal() {
        let mut seen = Seen::default();
        seen.look(OTHER, empty(0));
        assert!(!seen.look(OTHER, None));
    }

    #[test]
    fn one_reader_does_not_answer_for_another() {
        let mut seen = Seen::default();
        seen.look(YUBIKEY, with_card(1));
        seen.look(OTHER, empty(0));
        assert!(!seen.look(YUBIKEY, with_card(1)));
        assert!(seen.look(YUBIKEY, None));
        assert!(!seen.look(OTHER, empty(0)));
    }
}
