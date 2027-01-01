//! The PIV applet of a YubiKey as a [`Token`].
//!
//! Several YubiKeys may be connected: the keys of all of them are offered,
//! and a signature is made on the one that has the key.
//!
//! A device is opened for every operation. The PIN check and the signature
//! are one PC/SC transaction that ends with a card reset, so a verified PIN is
//! never there for other programs to use.

use crate::i18n::{Lang, fill};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use ssh_key::public::KeyData;
use ssh_key::{HashAlg, Signature};
use yubikey::certificate::Certificate;
use yubikey::piv::{RetiredSlotId, SlotId};
use yubikey::reader::Context;
use yubikey::{PinPolicy, Serial, TouchPolicy as PivTouchPolicy, YubiKey};

use super::card::{self, AlgorithmId, CardError};
use super::encoding::{self, rsa_modulus_len};
use super::{Attendant, KeyInfo, PinAsk, Stage, Token, TokenError, TouchPolicy};
use crate::alias::{Aliases, Names};
use crate::consent;
use crate::locked;
use crate::pin::{Pin, PinCache};

/// Wrong PIN entries tolerated per request before giving up.
const MAX_PIN_PROMPTS: usize = 3;

/// Slots that can hold a user key, in the order they are offered.
fn usable_slots() -> Vec<SlotId> {
    let mut slots = vec![
        SlotId::Authentication,
        SlotId::Signature,
        SlotId::KeyManagement,
        SlotId::CardAuthentication,
    ];
    slots
        .extend((0x82..=0x95).filter_map(|n| RetiredSlotId::try_from(n).ok().map(SlotId::Retired)));
    slots
}

/// Parses a slot written as a hex number, for example "9a".
pub fn parse_slot(text: &str) -> Result<SlotId, TokenError> {
    u8::from_str_radix(text.trim_start_matches("0x"), 16)
        .ok()
        .and_then(|n| SlotId::try_from(n).ok())
        .filter(|slot| usable_slots().contains(slot))
        .ok_or_else(|| TokenError::Unsupported(format!("PIV slot {text:?}")))
}

pub fn slot_name(slot: SlotId) -> String {
    format!("{:02x}", u8::from(slot))
}

/// A key found in a slot.
#[derive(Clone, Debug)]
pub struct SlotKey {
    /// The serial number of the device the key is on.
    pub serial: u32,
    pub slot: SlotId,
    pub algorithm: AlgorithmId,
    pub key: KeyData,
    pub comment: String,
    /// `None` when the firmware does not report slot metadata.
    pub pin_policy: Option<PinPolicy>,
    pub touch: TouchPolicy,
}

struct Inventory {
    serial: Serial,
    keys: Vec<SlotKey>,
}

pub struct PivToken {
    /// The devices to use; `None`: every YubiKey that is connected.
    allowed: Option<Vec<Serial>>,
    slots: Vec<SlotId>,
    pins: PinCache,
    aliases: Arc<Aliases>,
    /// The language of what the user is told about the PIN.
    lang: Lang,
    /// For how many days "do not ask me again" holds, see `consent`.
    acceptance_days: u32,
    /// Held for the whole duration of any device access.
    device: Mutex<()>,
    /// The devices seen when they were last looked at, `None` before that.
    inventory: Mutex<Option<Vec<Inventory>>>,
    /// Devices that did not tell the policies of their keys when they were
    /// read: they are read again at the next look.
    reread: Mutex<Vec<Serial>>,
}

impl PivToken {
    pub fn new(
        serial: Option<u32>,
        slots: Option<&[String]>,
        pins: PinCache,
    ) -> Result<Self, TokenError> {
        let slots = match slots {
            Some(names) => names
                .iter()
                .map(|s| parse_slot(s))
                .collect::<Result<_, _>>()?,
            None => usable_slots(),
        };
        Ok(Self {
            allowed: serial.map(|serial| vec![Serial(serial)]),
            slots,
            pins,
            aliases: Arc::new(Aliases::in_memory()),
            lang: Lang::default(),
            acceptance_days: consent::DEFAULT_DAYS,
            device: Mutex::new(()),
            inventory: Mutex::new(None),
            reread: Mutex::new(Vec::new()),
        })
    }

    /// Sets the language of what the user is told about the PIN.
    pub fn with_language(mut self, lang: Lang) -> Self {
        self.lang = lang;
        self
    }

    /// Uses these devices and no other. An empty list: whatever the
    /// constructor was told.
    pub fn with_devices(mut self, serials: &[u32]) -> Self {
        if !serials.is_empty() {
            let mut allowed = self.allowed.take().unwrap_or_default();
            allowed.extend(serials.iter().copied().map(Serial));
            self.allowed = Some(allowed);
        }
        self
    }

    /// Calls the keys by these aliases, and keeps there the ones the user
    /// types with the PIN.
    pub fn with_aliases(mut self, aliases: Arc<Aliases>) -> Self {
        self.aliases = aliases;
        self
    }

    /// For how many days the user's "do not ask me again" about a key that
    /// signs without a touch holds.
    pub fn with_acceptance_days(mut self, days: u32) -> Self {
        self.acceptance_days = days;
        self
    }

    fn open_all(&self) -> Result<Vec<YubiKey>, TokenError> {
        open_all(self.allowed.as_deref())
    }

    fn inventory(&self) -> MutexGuard<'_, Option<Vec<Inventory>>> {
        locked(&self.inventory)
    }

    /// Where `key` is: on the first device that has it, the one that signs
    /// with it.
    fn slot_of(&self, key: &KeyData) -> Option<SlotKey> {
        let inventory = self.inventory();
        let mut keys = inventory.as_ref()?.iter().flat_map(|device| &device.keys);
        keys.find(|known| &known.key == key).cloned()
    }

    /// Returns the keys of the connected devices, reading the slots only of
    /// a device that was not there at the last call.
    fn refresh(&self, yubikeys: &mut [YubiKey]) -> Vec<SlotKey> {
        let mut inventory = self.inventory();
        let mut known = inventory.take().unwrap_or_default();
        let mut reread = locked(&self.reread);
        let mut present = Vec::new();
        for yubikey in yubikeys {
            let serial = yubikey.serial();
            present.push(match remembered(&known, &reread, serial) {
                Some(at) => known.swap_remove(at),
                None => {
                    let (keys, told) = read_device(yubikey, &self.slots);
                    reread.retain(|device| *device != serial);
                    if !told {
                        reread.push(serial);
                    }
                    Inventory { serial, keys }
                }
            });
        }
        let keys = present
            .iter()
            .flat_map(|device| device.keys.iter().cloned())
            .collect();
        *inventory = Some(present);
        without_repeats(keys)
    }

    /// Slot keys of the connected devices, for diagnostics.
    pub fn slot_keys(&self) -> Result<Vec<SlotKey>, TokenError> {
        let _device = locked(&self.device);
        let mut yubikeys = self.open_all()?;
        let keys = self.refresh(&mut yubikeys);
        release_all(yubikeys);
        Ok(keys)
    }

    /// Gives the key in `slot` of `device` the aliases the user typed with
    /// a PIN that the device has taken.
    fn save_names(&self, device: u32, slot: &str, names: Option<Names>) {
        if let Some(names) = names
            && let Err(e) = self.aliases.set(device, slot, &names)
        {
            log::warn!("the aliases are kept until the agent exits only: {e}");
        }
    }

    fn label(&self, key: &SlotKey) -> String {
        self.aliases.label(key.serial, &slot_name(key.slot))
    }
}

/// Where in `known` the device `serial` is, when what is known of it can be
/// used as it is. A device in `reread` is not: its keys are there, but not
/// what the slots say of the PIN and the touch.
fn remembered(known: &[Inventory], reread: &[Serial], serial: Serial) -> Option<usize> {
    known
        .iter()
        .position(|device| device.serial == serial)
        .filter(|_| !reread.contains(&serial))
}

/// The keys to offer out of the keys of every device, in their order. A key
/// that is on two devices, a main one and its spare, is offered once: from
/// the device that comes first.
fn without_repeats(keys: Vec<SlotKey>) -> Vec<SlotKey> {
    let mut offered: Vec<SlotKey> = Vec::new();
    for key in keys {
        if !offered.iter().any(|other| other.key == key.key) {
            offered.push(key);
        }
    }
    offered
}

impl Token for PivToken {
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
        let keys = match self.device.try_lock() {
            // The device is busy. If that is a signature, the keys are
            // already in memory: answer from there instead of queueing
            // behind a touch. If nothing is in memory yet, the device is
            // being read for the first time, which is quick: wait for it.
            Err(TryLockError::WouldBlock) => {
                let known = self.inventory().as_ref().map(|known| {
                    without_repeats(
                        known
                            .iter()
                            .flat_map(|device| device.keys.iter().cloned())
                            .collect(),
                    )
                });
                match known {
                    Some(keys) => keys,
                    None => {
                        let _device = locked(&self.device);
                        self.read_keys()
                    }
                }
            }
            Ok(_device) => self.read_keys(),
            Err(TryLockError::Poisoned(e)) => {
                let _device = e.into_inner();
                self.read_keys()
            }
        };
        Ok(keys
            .into_iter()
            .map(|k| KeyInfo {
                comment: self.label(&k),
                key: k.key,
                touch: k.touch,
            })
            .collect())
    }

    fn device_name(&self, key: &KeyData) -> Option<String> {
        let inventory = self.inventory();
        let keys = inventory.as_ref()?.iter().flat_map(|device| &device.keys);
        // The first device that has the key: the one that signs with it.
        let serial = keys.into_iter().find(|known| &known.key == key)?.serial;
        Some(self.aliases.device_label_with_serial(serial))
    }

    fn asks_before(&self, key: &KeyData) -> bool {
        self.slot_of(key).is_some_and(|known| {
            let slot = slot_name(known.slot);
            let accepted = self.aliases.accepted(known.serial, &slot);
            known.touch.signs_untouched()
                && !accepted.is_some_and(|record| {
                    consent::holds(&record, known.serial, &slot, &known.key, consent::now())
                })
        })
    }

    fn acceptance_days(&self) -> u32 {
        self.acceptance_days
    }

    fn accept_with_pin(&self, key: &KeyData, pin: &Pin) -> Result<(), TokenError> {
        // Said of what was seen of the key, before any device is asked.
        if self
            .slot_of(key)
            .is_some_and(|known| !known.touch.signs_untouched())
        {
            return Err(TokenError::Unsupported(
                "the key does not sign without a touch: there is nothing to accept".into(),
            ));
        }
        let _device = locked(&self.device);
        let (slot_key, reader) = self.locate(key)?;
        if !slot_key.touch.signs_untouched() {
            return Err(TokenError::Unsupported(
                "the key does not sign without a touch: there is nothing to accept".into(),
            ));
        }
        let slot = slot_name(slot_key.slot);
        let until = consent::until(consent::now(), self.acceptance_days);
        let input = encoding::sign_input(
            key,
            &consent::message(slot_key.serial, &slot, key, until),
            consent::FLAGS,
        )?;
        // The PIN goes to the device whatever the key wants to sign: it is
        // the PIN that says who asks.
        let outcome = card::sign_on_reader(
            &reader,
            &card::Request {
                serial: slot_key.serial,
                pin: Some(pin.as_bytes()),
                algorithm: slot_key.algorithm.id(),
                slot: slot_key.slot.into(),
                input: &input,
            },
            &mut || true,
        );
        match outcome.result {
            Ok(raw) => self.keep_consent(&slot_key, until, &raw),
            Err(CardError::WrongPin { tries }) => {
                Err(TokenError::Device(format!("wrong PIN, {tries} tries left")))
            }
            Err(CardError::PinBlocked) => Err(TokenError::PinBlocked),
            Err(CardError::NotTouched) => Err(TokenError::NotTouched),
            Err(e) => Err(TokenError::Device(format!("signing: {e}"))),
        }
    }

    fn sign(
        &self,
        key: &KeyData,
        data: &[u8],
        flags: u32,
        attendant: &mut dyn Attendant,
    ) -> Result<Signature, TokenError> {
        let _device = locked(&self.device);
        let result = self.sign_locked(key, data, flags, attendant);
        if matches!(result, Err(TokenError::Device(_) | TokenError::UnknownKey)) {
            // The slots may have changed under us (a key regenerated with
            // another tool): read them again next time.
            *self.inventory() = None;
        }
        result
    }

    fn forget(&self) {
        self.pins.clear();
        *self.inventory() = None;
    }
}

impl PivToken {
    /// The slot `key` is in and the reader of its device, as they are now.
    ///
    /// The slots are read through the device library; the PIN and the
    /// signature go through `card`, which keeps them in one transaction.
    fn locate(&self, key: &KeyData) -> Result<(SlotKey, String), TokenError> {
        let mut yubikeys = self.open_all()?;
        let keys = self.refresh(&mut yubikeys);
        let readers: Vec<(u32, String)> = yubikeys
            .iter()
            .map(|yubikey| (yubikey.serial().0, yubikey.name().to_owned()))
            .collect();
        release_all(yubikeys);

        let slot_key = keys
            .into_iter()
            .find(|k| &k.key == key)
            .ok_or(TokenError::UnknownKey)?;
        let reader = readers
            .into_iter()
            .find_map(|(serial, reader)| (serial == slot_key.serial).then_some(reader))
            .ok_or(TokenError::UnknownKey)?;
        Ok((slot_key, reader))
    }

    /// Keeps the word of the user about `slot_key`: `raw` is what the key
    /// answered when it signed that word with the end `until`.
    fn keep_consent(&self, slot_key: &SlotKey, until: u64, raw: &[u8]) -> Result<(), TokenError> {
        let slot = slot_name(slot_key.slot);
        let signature = encoding::ssh_signature(&slot_key.key, consent::FLAGS, raw)?;
        let record = consent::record(until, &signature)
            .filter(|record| {
                consent::holds(
                    record,
                    slot_key.serial,
                    &slot,
                    &slot_key.key,
                    consent::now(),
                )
            })
            .ok_or_else(|| TokenError::Device("the key did not sign what it was given".into()))?;
        self.aliases
            .accept(slot_key.serial, &slot, record)
            .map_err(|e| TokenError::Device(format!("writing the file of the aliases: {e}")))
    }

    fn sign_locked(
        &self,
        key: &KeyData,
        data: &[u8],
        flags: u32,
        attendant: &mut dyn Attendant,
    ) -> Result<Signature, TokenError> {
        let (slot_key, reader) = self.locate(key)?;
        let device = slot_key.serial;
        let slot = slot_name(slot_key.slot);
        let input = encoding::sign_input(key, data, flags)?;
        // "Do not ask me again", said in the dialog of this request: the
        // key signs that word too, in the same transaction.
        let consent = (slot_key.touch.signs_untouched() && attendant.accepts_untouched())
            .then(|| {
                let until = consent::until(consent::now(), self.acceptance_days);
                let message = consent::message(device, &slot, key, until);
                encoding::sign_input(key, &message, consent::FLAGS).map(|input| (until, input))
            })
            .and_then(|made| {
                made.inspect_err(|e| log::warn!("\"do not ask me again\" is not recorded: {e}"))
                    .ok()
            });
        let needs_pin = slot_key.pin_policy != Some(PinPolicy::Never);
        let texts = self.lang.texts();
        let description = fill(
            texts.pin_request,
            &[("key", &self.aliases.label_with_device(device, &slot))],
        );
        // A blocked PIN is not asked for: the user would type it for
        // nothing, and the request is refused with the reason instead.
        if needs_pin && self.pins.get(device).is_none() {
            match card::pin_tries_on_reader(&reader, device) {
                Ok(Some(0)) => return Err(TokenError::PinBlocked),
                Ok(_) => {}
                Err(e) => log::debug!("the tries of the PIN are not known: {e}"),
            }
        }
        let mut error: Option<String> = None;
        // The aliases typed with the PIN: kept once the device has taken
        // that PIN, shown again for another try when it has not.
        let mut typed_names = None;
        for _ in 0..MAX_PIN_PROMPTS {
            // A PIN typed now is not to be remembered if the user tells
            // the agent to forget the PIN before the key has answered.
            let typed_in = self.pins.epoch();
            let pin = match needs_pin {
                true => Some(match self.pins.get(device) {
                    Some(pin) => (pin, true),
                    None => {
                        let answer = attendant.pin_with_names(&PinAsk {
                            request: &description,
                            error: error.as_deref(),
                            names: typed_names
                                .as_ref()
                                .unwrap_or(&self.aliases.of(device, &slot)),
                            defaults: &Aliases::defaults(device, &slot),
                            renaming: typed_names.is_some(),
                        })?;
                        typed_names = answer.names.or(typed_names);
                        (answer.pin, false)
                    }
                }),
                false => None,
            };
            // The prompt may have been open for a while; a PIN typed for a
            // request that is gone is not sent anywhere.
            if pin.is_some() && !attendant.proceed(Stage::Pin) {
                return Err(TokenError::Abandoned);
            }
            let typed = pin.as_ref().is_some_and(|(_, cached)| !cached);
            let (outcome, consent_signed) = card::sign_two_on_reader(
                &reader,
                &card::Request {
                    serial: device,
                    pin: pin.as_ref().map(|(pin, _)| pin.as_bytes()),
                    algorithm: slot_key.algorithm.id(),
                    slot: slot_key.slot.into(),
                    input: &input,
                },
                consent.as_ref().map(|(_, input)| input.as_slice()),
                &mut || {
                    // The card asks this once it has taken the PIN, before
                    // it waits for the touch. The aliases typed with that
                    // PIN are saved now, so that the touch dialog of this
                    // very request shows them.
                    if typed {
                        self.save_names(device, &slot, typed_names.take());
                    }
                    attendant.proceed(Stage::Touch)
                },
            );
            let cached = pin.as_ref().is_some_and(|(_, cached)| *cached);
            if let (true, Some((pin, false))) = (outcome.pin_accepted, &pin) {
                // Only a typed PIN starts the clock, so that the time to
                // live counts from when the user entered it.
                self.pins.store_from(typed_in, device, pin);
                // Not saved yet when the request was given up before the
                // touch.
                self.save_names(device, &slot, typed_names.take());
            }
            if let (Some((until, _)), Some(signed)) = (&consent, consent_signed) {
                let kept = signed
                    .map_err(|e| TokenError::Device(format!("signing: {e}")))
                    .and_then(|raw| self.keep_consent(&slot_key, *until, &raw));
                match kept {
                    Ok(()) => log::info!(
                        "the user accepts that {} signs without a touch unasked",
                        self.aliases.label_with_device(device, &slot)
                    ),
                    Err(e) => log::warn!("\"do not ask me again\" is not recorded: {e}"),
                }
            }
            match outcome.result {
                Ok(raw) => return encoding::ssh_signature(key, flags, &raw),
                Err(CardError::WrongPin { tries }) => {
                    // A rejected PIN is never sent again by itself: every
                    // further attempt is typed by the user.
                    self.pins.forget_device(device);
                    log::warn!(
                        "wrong PIN ({}), {tries} tries left",
                        if cached { "remembered" } else { "entered" }
                    );
                    error = Some(fill(texts.pin_wrong, &[("tries", &tries.to_string())]));
                }
                Err(CardError::PinBlocked) => {
                    self.pins.forget_device(device);
                    return Err(TokenError::PinBlocked);
                }
                Err(CardError::NotTouched) => return Err(TokenError::NotTouched),
                Err(CardError::Abandoned) => return Err(TokenError::Abandoned),
                Err(e) => return Err(TokenError::Device(format!("signing: {e}"))),
            }
        }
        Err(TokenError::Device("too many wrong PIN entries".into()))
    }

    fn read_keys(&self) -> Vec<SlotKey> {
        match self.open_all() {
            Ok(mut yubikeys) => {
                let keys = self.refresh(&mut yubikeys);
                release_all(yubikeys);
                keys
            }
            Err(e) => {
                log::debug!("no keys offered: {e}");
                *self.inventory() = None;
                Vec::new()
            }
        }
    }
}

/// What tells a YubiKey from other PC/SC readers by name.
const READER_NAME_MARK: &str = "yubikey";

/// Opens every connected YubiKey, or those of them that are `allowed`, in
/// the order of their serial numbers.
///
/// Only readers named as YubiKeys are touched: a built-in card slot or
/// somebody else's token is none of this program's business.
pub fn open_all(allowed: Option<&[Serial]>) -> Result<Vec<YubiKey>, TokenError> {
    let mut context =
        Context::open().map_err(|e| device_error("connecting to the PC/SC service", e))?;
    let readers = context
        .iter()
        .map_err(|e| device_error("listing PC/SC readers", e))?;
    let mut found = Vec::new();
    let mut failure = None;
    for reader in readers {
        if !reader.name().to_lowercase().contains(READER_NAME_MARK) {
            continue;
        }
        match reader.open() {
            Ok(yubikey) if allowed.is_none_or(|allowed| allowed.contains(&yubikey.serial())) => {
                found.push(yubikey);
            }
            Ok(other) => release(other, false),
            Err(e) => failure = Some(e),
        }
    }
    found.sort_by_key(|yubikey| yubikey.serial().0);
    match (found.is_empty(), failure) {
        (false, _) => Ok(found),
        (true, Some(e)) => Err(device_error("opening the YubiKey", e)),
        (true, None) => Err(TokenError::Device(match allowed {
            Some([serial]) => format!("YubiKey #{serial} is not connected"),
            Some(serials) => format!(
                "none of the YubiKeys {} is connected",
                serials
                    .iter()
                    .map(|serial| format!("#{serial}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            None => "no YubiKey is connected".into(),
        })),
    }
}

fn release_all(yubikeys: Vec<YubiKey>) {
    yubikeys
        .into_iter()
        .for_each(|yubikey| release(yubikey, false));
}

/// Opens the YubiKey with the given serial number, or the only one connected.
///
/// Only readers named as YubiKeys are touched: a built-in card slot or
/// somebody else's token is none of this program's business.
pub fn open(serial: Option<Serial>) -> Result<YubiKey, TokenError> {
    let mut context =
        Context::open().map_err(|e| device_error("connecting to the PC/SC service", e))?;
    let readers = context
        .iter()
        .map_err(|e| device_error("listing PC/SC readers", e))?;
    let mut found = Vec::new();
    let mut failure = None;
    for reader in readers {
        if !reader.name().to_lowercase().contains(READER_NAME_MARK) {
            continue;
        }
        match reader.open() {
            Ok(yubikey) if serial.is_none_or(|wanted| wanted == yubikey.serial()) => {
                found.push(yubikey);
            }
            Ok(other) => release(other, false),
            Err(e) => failure = Some(e),
        }
    }
    match (found.len(), failure) {
        (1, _) => Ok(found.remove(0)),
        (0, Some(e)) => Err(device_error("opening the YubiKey", e)),
        (0, None) => Err(TokenError::Device(match serial {
            Some(serial) => format!("YubiKey #{serial} is not connected"),
            None => "no YubiKey is connected".into(),
        })),
        (n, _) => {
            found
                .into_iter()
                .for_each(|yubikey| release(yubikey, false));
            Err(TokenError::Device(format!(
                "{n} YubiKeys are connected; set `serial` in the configuration"
            )))
        }
    }
}

/// Disconnects from the device.
///
/// After a PIN was verified the card is reset, so that the verification does
/// not stay behind for other programs. Otherwise the card is left alone: a
/// reset also wipes the state other applets keep for their own clients.
pub fn release(yubikey: YubiKey, pin_was_verified: bool) {
    let disposition = if pin_was_verified {
        pcsc::Disposition::ResetCard
    } else {
        pcsc::Disposition::LeaveCard
    };
    if let Err((_, e)) = yubikey.disconnect(disposition) {
        log::debug!("disconnecting from the YubiKey: {e}");
    }
}

fn device_error(what: &str, error: yubikey::Error) -> TokenError {
    TokenError::Device(format!("{what}: {error}"))
}

/// The PIN policy as the tools of the device name it. `None`: the slot does
/// not say.
pub fn pin_word(policy: Option<PinPolicy>) -> &'static str {
    match policy {
        Some(PinPolicy::Never) => "never",
        Some(PinPolicy::Once) => "once",
        Some(PinPolicy::Always) => "always",
        Some(PinPolicy::Default) => "default",
        None => "unknown",
    }
}

/// What the slot says of the touch. `None`: the firmware does not report
/// slot metadata.
fn touch_of(reported: Option<PivTouchPolicy>) -> TouchPolicy {
    match reported {
        Some(PivTouchPolicy::Never) => TouchPolicy::Never,
        Some(PivTouchPolicy::Always) => TouchPolicy::Always,
        Some(PivTouchPolicy::Cached) => TouchPolicy::Cached,
        _ => TouchPolicy::Unknown,
    }
}

/// Reads the certificate of every listed slot and derives the SSH public key.
pub fn read_slots(yubikey: &mut YubiKey, slots: &[SlotId]) -> Vec<SlotKey> {
    read_device(yubikey, slots).0
}

/// As [`read_slots`], and whether the device could be asked what the slots
/// say of the PIN and the touch. A device that could not be is worth
/// another look: until then a key that signs without a touch is not known
/// to be one.
fn read_device(yubikey: &mut YubiKey, slots: &[SlotId]) -> (Vec<SlotKey>, bool) {
    let serial = yubikey.serial();
    let mut found = Vec::new();
    for &slot in slots {
        // An empty slot has no certificate; that is not worth reporting.
        let Ok(certificate) = Certificate::read(yubikey, slot) else {
            continue;
        };
        let spki = &certificate.cert.tbs_certificate.subject_public_key_info;
        let converted = encoding::key_from_spki(
            &spki.algorithm.oid.to_string(),
            spki.subject_public_key.raw_bytes(),
        )
        .and_then(|key| Ok((algorithm_of(&key)?, key)));
        match converted {
            Ok((algorithm, key)) => found.push((slot, algorithm, key)),
            Err(e) => log::warn!("PIV slot {}: key skipped: {e}", slot_name(slot)),
        }
    }
    let (policies, told) = policies_of(yubikey.name(), serial.0, &found);
    let mut keys = Vec::new();
    for ((slot, algorithm, key), (pin_policy, touch)) in found.into_iter().zip(policies) {
        log::info!(
            "PIV slot {}: {} {}, touch {touch:?}",
            slot_name(slot),
            key.algorithm(),
            key.fingerprint(HashAlg::Sha256),
        );
        if touch.signs_untouched() {
            log::warn!(
                "PIV slot {}: the key can sign without a touch. With \"no-touch\" in `refuse` \
                 of the configuration such keys are left out. Without it the user is asked \
                 before each signature, until they say in that dialog that they accept the risk",
                slot_name(slot),
            );
        }
        keys.push(SlotKey {
            serial: serial.0,
            slot,
            algorithm,
            key,
            comment: format!("YubiKey #{serial} PIV {}", slot_name(slot)),
            pin_policy,
            touch,
        });
    }
    (keys, told)
}

/// The PIN policy and the touch policy of each of the slots in `found`, as
/// the device `serial` in `reader` tells them, and whether it could be
/// asked. Until it can, its keys are used as those of a firmware that does
/// not tell.
fn policies_of(
    reader: &str,
    serial: u32,
    found: &[(SlotId, AlgorithmId, KeyData)],
) -> (Vec<(Option<PinPolicy>, TouchPolicy)>, bool) {
    // No key, nothing to ask.
    if found.is_empty() {
        return (Vec::new(), true);
    }
    let slots: Vec<u8> = found.iter().map(|(slot, ..)| (*slot).into()).collect();
    match card::metadata_on_reader(reader, serial, &slots) {
        Ok(told) => (told.into_iter().map(policy_of).collect(), true),
        Err(e) => {
            log::warn!(
                "YubiKey #{serial}: the PIN and touch policy of its keys are not known yet: {e}"
            );
            (vec![policy_of(None); slots.len()], false)
        }
    }
}

/// What the slot says of the PIN and of the touch, out of the numbers the
/// applet gives. A number this program does not know is as none.
fn policy_of(told: Option<card::SlotMetadata>) -> (Option<PinPolicy>, TouchPolicy) {
    let told = told.unwrap_or_default();
    let pin = told
        .pin_policy
        .and_then(|pin| PinPolicy::try_from(pin).ok());
    let touch = told
        .touch_policy
        .and_then(|touch| PivTouchPolicy::try_from(touch).ok());
    (pin, touch_of(touch))
}

fn algorithm_of(key: &KeyData) -> Result<AlgorithmId, TokenError> {
    use AlgorithmId;
    use ssh_key::public::EcdsaPublicKey;
    match key {
        KeyData::Rsa(rsa) => match rsa_modulus_len(rsa)? {
            128 => Ok(AlgorithmId::Rsa1024),
            256 => Ok(AlgorithmId::Rsa2048),
            384 => Ok(AlgorithmId::Rsa3072),
            512 => Ok(AlgorithmId::Rsa4096),
            bytes => Err(TokenError::Unsupported(format!(
                "RSA {} bit keys",
                bytes * 8
            ))),
        },
        KeyData::Ecdsa(EcdsaPublicKey::NistP256(_)) => Ok(AlgorithmId::EccP256),
        KeyData::Ecdsa(EcdsaPublicKey::NistP384(_)) => Ok(AlgorithmId::EccP384),
        KeyData::Ed25519(_) => Ok(AlgorithmId::Ed25519),
        other => Err(TokenError::Unsupported(format!(
            "key type {}",
            other.algorithm()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot_key(serial: u32, slot: SlotId, key: u8) -> SlotKey {
        SlotKey {
            serial,
            slot,
            algorithm: AlgorithmId::EccP256,
            key: KeyData::Ed25519(ssh_key::public::Ed25519PublicKey([key; 32])),
            comment: String::new(),
            pin_policy: None,
            touch: TouchPolicy::Unknown,
        }
    }

    #[test]
    fn keys_of_every_device_are_offered_in_the_order_of_the_devices() {
        let offered = without_repeats(vec![
            slot_key(1111, SlotId::Authentication, 1),
            slot_key(1111, SlotId::Signature, 2),
            slot_key(2222, SlotId::Authentication, 3),
        ]);
        let seen: Vec<(u32, String)> = offered
            .iter()
            .map(|key| (key.serial, slot_name(key.slot)))
            .collect();
        assert_eq!(
            seen,
            [
                (1111, "9a".to_string()),
                (1111, "9c".to_string()),
                (2222, "9a".to_string())
            ]
        );
    }

    /// The same key on a main device and on its spare is one key to the
    /// client, and the signature is made on the device that comes first.
    #[test]
    fn key_that_two_devices_have_is_offered_once_from_the_first() {
        let offered = without_repeats(vec![
            slot_key(1111, SlotId::Authentication, 1),
            slot_key(2222, SlotId::Signature, 1),
            slot_key(2222, SlotId::Authentication, 2),
        ]);
        let seen: Vec<(u32, String)> = offered
            .iter()
            .map(|key| (key.serial, slot_name(key.slot)))
            .collect();
        assert_eq!(seen, [(1111, "9a".to_string()), (2222, "9a".to_string())]);
    }

    #[test]
    fn devices_named_one_by_one_and_as_a_list_are_all_used() {
        let token = |serial| PivToken::new(serial, None, PinCache::new(None)).unwrap();
        assert_eq!(token(None).allowed, None);
        assert_eq!(token(None).with_devices(&[]).allowed, None);
        assert_eq!(
            token(Some(1)).with_devices(&[]).allowed,
            Some(vec![Serial(1)])
        );
        assert_eq!(
            token(None).with_devices(&[2, 3]).allowed,
            Some(vec![Serial(2), Serial(3)])
        );
        assert_eq!(
            token(Some(1)).with_devices(&[2]).allowed,
            Some(vec![Serial(1), Serial(2)])
        );
    }

    #[test]
    fn slots_are_parsed_as_hex() {
        assert_eq!(parse_slot("9a").unwrap(), SlotId::Authentication);
        assert_eq!(parse_slot("0x9c").unwrap(), SlotId::Signature);
        assert_eq!(slot_name(parse_slot("82").unwrap()), "82");
        assert_eq!(slot_name(parse_slot("95").unwrap()), "95");
    }

    #[test]
    fn slots_without_user_keys_are_refused() {
        // Attestation, PIN and management key slots, and plain nonsense.
        for text in ["f9", "80", "9b", "zz", ""] {
            assert!(parse_slot(text).is_err(), "{text}");
        }
    }

    #[test]
    fn every_usable_slot_round_trips() {
        let slots = usable_slots();
        assert_eq!(slots.len(), 24);
        for slot in slots {
            assert_eq!(parse_slot(&slot_name(slot)).unwrap(), slot);
        }
    }

    #[test]
    fn touch_policy_of_a_slot_is_told_apart_from_one_that_is_not_reported() {
        assert_eq!(touch_of(Some(PivTouchPolicy::Always)), TouchPolicy::Always);
        assert_eq!(touch_of(Some(PivTouchPolicy::Never)), TouchPolicy::Never);
        assert_eq!(touch_of(Some(PivTouchPolicy::Cached)), TouchPolicy::Cached);
        assert_eq!(touch_of(None), TouchPolicy::Unknown);
    }

    #[test]
    fn only_never_and_cached_sign_without_a_touch() {
        assert!(TouchPolicy::Never.signs_untouched());
        assert!(TouchPolicy::Cached.signs_untouched());
        assert!(!TouchPolicy::Always.signs_untouched());
        // A device that does not say is not accused of it.
        assert!(!TouchPolicy::Unknown.signs_untouched());
    }

    /// A key in slot 9c of the device 1111, as the YubiKey has it, and the
    /// token that has seen the device.
    struct Seen {
        private: p256::ecdsa::SigningKey,
        slot_key: SlotKey,
        dir: tempfile::TempDir,
        token: PivToken,
    }

    fn seen(touch: TouchPolicy) -> Seen {
        let private = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let point = private.verifying_key().to_encoded_point(false);
        let slot_key = SlotKey {
            key: encoding::key_from_spki("1.2.840.10045.2.1", point.as_bytes()).unwrap(),
            touch,
            ..slot_key(1111, SlotId::Signature, 0)
        };
        let dir = tempfile::tempdir().unwrap();
        let token = token_at(dir.path(), &slot_key);
        Seen {
            private,
            slot_key,
            dir,
            token,
        }
    }

    /// A token that keeps its file in `dir` and has seen `slot_key`.
    fn token_at(dir: &std::path::Path, slot_key: &SlotKey) -> PivToken {
        let token = PivToken::new(None, None, PinCache::new(None))
            .unwrap()
            .with_aliases(Arc::new(Aliases::load(&dir.join("aliases.toml"))));
        *token.inventory() = Some(vec![Inventory {
            serial: Serial(slot_key.serial),
            keys: vec![slot_key.clone()],
        }]);
        token
    }

    impl Seen {
        /// What the key answers when it is handed `message` to sign.
        fn answer_to(&self, message: &[u8]) -> Vec<u8> {
            use p256::ecdsa::signature::hazmat::PrehashSigner as _;

            let digest = encoding::sign_input(&self.slot_key.key, message, consent::FLAGS).unwrap();
            let raw: p256::ecdsa::Signature = self.private.sign_prehash(&digest).unwrap();
            raw.to_der().as_bytes().to_vec()
        }

        /// What the key answers to the word of the user with the end `until`.
        fn word_until(&self, until: u64) -> Vec<u8> {
            self.answer_to(&consent::message(1111, "9c", &self.slot_key.key, until))
        }
    }

    #[test]
    fn word_the_key_signed_is_kept_and_the_key_is_not_asked_about() {
        let seen = seen(TouchPolicy::Never);
        let key = &seen.slot_key.key;
        assert!(seen.token.asks_before(key));

        let until = consent::until(consent::now(), 90);
        seen.token
            .keep_consent(&seen.slot_key, until, &seen.word_until(until))
            .unwrap();
        assert!(!seen.token.asks_before(key));
        // It is in the file: an agent started later does not ask either.
        assert!(!token_at(seen.dir.path(), &seen.slot_key).asks_before(key));
    }

    #[test]
    fn answer_of_the_key_that_is_not_over_the_word_is_not_kept() {
        let seen = seen(TouchPolicy::Cached);
        let until = consent::until(consent::now(), 90);

        // The key signed something else, or the word with another end.
        for raw in [
            seen.answer_to(b"something else"),
            seen.word_until(until + 1),
        ] {
            assert!(
                seen.token
                    .keep_consent(&seen.slot_key, until, &raw)
                    .is_err()
            );
        }
        assert!(seen.token.asks_before(&seen.slot_key.key));
        assert!(!seen.dir.path().join("aliases.toml").exists());
    }

    #[test]
    fn word_that_ran_out_is_asked_for_again() {
        let seen = seen(TouchPolicy::Never);
        let until = consent::now() - 1;
        let signature =
            encoding::ssh_signature(&seen.slot_key.key, consent::FLAGS, &seen.word_until(until))
                .unwrap();
        let record = consent::record(until, &signature).unwrap();
        seen.token.aliases.accept(1111, "9c", record).unwrap();

        assert!(seen.token.asks_before(&seen.slot_key.key));
    }

    #[test]
    fn record_in_the_file_that_the_key_did_not_sign_is_no_word() {
        let seen = seen(TouchPolicy::Never);
        let until = consent::until(consent::now(), 90);
        let signed = |raw: &[u8]| {
            let signature =
                encoding::ssh_signature(&seen.slot_key.key, consent::FLAGS, raw).unwrap();
            consent::record(until, &signature).unwrap()
        };

        // A record somebody wrote with a key of their own.
        let other = self::seen(TouchPolicy::Never);
        let forged =
            signed(&other.answer_to(&consent::message(1111, "9c", &seen.slot_key.key, until)));
        seen.token.aliases.accept(1111, "9c", forged).unwrap();
        assert!(seen.token.asks_before(&seen.slot_key.key));

        // A true record whose end was moved further in the file.
        let mut moved = signed(&seen.word_until(until));
        moved.until += 365 * 24 * 60 * 60;
        seen.token.aliases.accept(1111, "9c", moved).unwrap();
        assert!(seen.token.asks_before(&seen.slot_key.key));

        // The true record, to show that only the changes were in the way.
        let record = signed(&seen.word_until(until));
        seen.token.aliases.accept(1111, "9c", record).unwrap();
        assert!(!seen.token.asks_before(&seen.slot_key.key));
    }

    #[test]
    fn key_that_waits_for_a_touch_or_does_not_say_is_not_asked_about() {
        for touch in [TouchPolicy::Always, TouchPolicy::Unknown] {
            let seen = seen(touch);
            assert!(!seen.token.asks_before(&seen.slot_key.key), "{touch:?}");
        }
        // Nor a key the token has not seen.
        let (seen, other) = (seen(TouchPolicy::Never), seen(TouchPolicy::Never));
        assert!(!seen.token.asks_before(&other.slot_key.key));
    }

    #[test]
    fn word_with_the_pin_is_not_taken_for_a_key_that_waits_for_a_touch() {
        let seen = seen(TouchPolicy::Always);
        let pin = Pin::new("123456".to_string());
        // Refused before any device is looked for.
        assert!(matches!(
            seen.token.accept_with_pin(&seen.slot_key.key, &pin),
            Err(TokenError::Unsupported(_))
        ));
    }

    fn rsa_key(modulus_bytes: usize) -> KeyData {
        use ssh_key::Mpint;
        use ssh_key::public::RsaPublicKey;

        let mut n = vec![0x80u8];
        n.resize(modulus_bytes, 0x01);
        KeyData::Rsa(RsaPublicKey {
            e: Mpint::from_positive_bytes(&[0x01, 0x00, 0x01]).unwrap(),
            n: Mpint::from_positive_bytes(&n).unwrap(),
        })
    }

    #[test]
    fn keys_of_firmware_5_7_are_signed_with_under_their_own_numbers() {
        assert_eq!(algorithm_of(&rsa_key(384)).unwrap(), AlgorithmId::Rsa3072);
        assert_eq!(algorithm_of(&rsa_key(512)).unwrap(), AlgorithmId::Rsa4096);
        let ed25519 = KeyData::Ed25519(ssh_key::public::Ed25519PublicKey([7; 32]));
        assert_eq!(algorithm_of(&ed25519).unwrap(), AlgorithmId::Ed25519);
        // The older ones as before.
        assert_eq!(algorithm_of(&rsa_key(128)).unwrap(), AlgorithmId::Rsa1024);
        assert_eq!(algorithm_of(&rsa_key(256)).unwrap(), AlgorithmId::Rsa2048);
    }

    #[test]
    fn rsa_key_of_a_size_no_yubikey_has_is_refused() {
        for bytes in [192, 383, 385, 1024] {
            assert!(
                matches!(
                    algorithm_of(&rsa_key(bytes)),
                    Err(TokenError::Unsupported(_))
                ),
                "{bytes}"
            );
        }
    }

    fn told(pin: u8, touch: u8) -> Option<card::SlotMetadata> {
        Some(card::SlotMetadata {
            pin_policy: Some(pin),
            touch_policy: Some(touch),
        })
    }

    #[test]
    fn policies_are_named_as_the_tools_of_the_device_name_them() {
        assert_eq!(pin_word(Some(PinPolicy::Once)), "once");
        assert_eq!(pin_word(Some(PinPolicy::Always)), "always");
        assert_eq!(pin_word(Some(PinPolicy::Never)), "never");
        assert_eq!(pin_word(Some(PinPolicy::Default)), "default");
        assert_eq!(pin_word(None), "unknown");
        assert_eq!(TouchPolicy::Always.word(), "always");
        assert_eq!(TouchPolicy::Cached.word(), "cached");
        assert_eq!(TouchPolicy::Never.word(), "never");
        assert_eq!(TouchPolicy::Unknown.word(), "unknown");
    }

    #[test]
    fn policies_are_read_from_the_numbers_of_the_slot() {
        assert_eq!(
            policy_of(told(2, 1)),
            (Some(PinPolicy::Once), TouchPolicy::Never)
        );
        assert_eq!(
            policy_of(told(3, 2)),
            (Some(PinPolicy::Always), TouchPolicy::Always)
        );
        assert_eq!(
            policy_of(told(1, 3)),
            (Some(PinPolicy::Never), TouchPolicy::Cached)
        );
    }

    #[test]
    fn slot_that_does_not_say_is_not_guessed_about() {
        // Firmware without metadata, and a slot that says nothing of it.
        assert_eq!(policy_of(None), (None, TouchPolicy::Unknown));
        assert_eq!(
            policy_of(Some(card::SlotMetadata::default())),
            (None, TouchPolicy::Unknown)
        );
        // Numbers of a later firmware: PIN by fingerprint (4), touch 9.
        assert_eq!(policy_of(told(4, 9)), (None, TouchPolicy::Unknown));
        // One known and one not.
        assert_eq!(policy_of(told(9, 1)), (None, TouchPolicy::Never));
        assert_eq!(
            policy_of(told(1, 9)),
            (Some(PinPolicy::Never), TouchPolicy::Unknown)
        );
    }

    #[test]
    fn device_that_did_not_tell_its_policies_is_read_again() {
        let device = |serial| Inventory {
            serial: Serial(serial),
            keys: Vec::new(),
        };
        let known = [device(1111), device(2222)];
        // What is known of a device is used as it is.
        assert_eq!(remembered(&known, &[], Serial(2222)), Some(1));
        // Not of one that could not be asked about its keys.
        assert_eq!(remembered(&known, &[Serial(2222)], Serial(2222)), None);
        assert_eq!(remembered(&known, &[Serial(2222)], Serial(1111)), Some(0));
        // A device that was not there is read in any case.
        assert_eq!(remembered(&known, &[], Serial(3333)), None);
    }
}
