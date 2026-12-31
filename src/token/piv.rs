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
use yubikey::piv::{self, AlgorithmId, RetiredSlotId, SlotId};
use yubikey::reader::Context;
use yubikey::{PinPolicy, Serial, TouchPolicy as PivTouchPolicy, YubiKey};

use super::card::{self, CardError};
use super::encoding::{self, rsa_modulus_len};
use super::{Attendant, KeyInfo, PinAsk, Stage, Token, TokenError, TouchPolicy};
use crate::alias::{Aliases, Names};
use crate::locked;
use crate::pin::PinCache;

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
    /// Held for the whole duration of any device access.
    device: Mutex<()>,
    /// The devices seen when they were last looked at, `None` before that.
    inventory: Mutex<Option<Vec<Inventory>>>,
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
            device: Mutex::new(()),
            inventory: Mutex::new(None),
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

    fn open_all(&self) -> Result<Vec<YubiKey>, TokenError> {
        open_all(self.allowed.as_deref())
    }

    fn inventory(&self) -> MutexGuard<'_, Option<Vec<Inventory>>> {
        locked(&self.inventory)
    }

    /// Returns the keys of the connected devices, reading the slots only of
    /// a device that was not there at the last call.
    fn refresh(&self, yubikeys: &mut [YubiKey]) -> Vec<SlotKey> {
        let mut inventory = self.inventory();
        let mut known = inventory.take().unwrap_or_default();
        let mut present = Vec::new();
        for yubikey in yubikeys {
            let serial = yubikey.serial();
            let seen = known.iter().position(|device| device.serial == serial);
            present.push(match seen {
                Some(at) => known.swap_remove(at),
                None => Inventory {
                    serial,
                    keys: read_slots(yubikey, &self.slots),
                },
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
    fn sign_locked(
        &self,
        key: &KeyData,
        data: &[u8],
        flags: u32,
        attendant: &mut dyn Attendant,
    ) -> Result<Signature, TokenError> {
        // The slots are read through the device library; the PIN and the
        // signature go through `card`, which keeps them in one transaction.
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
        let device = slot_key.serial;
        let reader = readers
            .into_iter()
            .find_map(|(serial, reader)| (serial == device).then_some(reader))
            .ok_or(TokenError::UnknownKey)?;
        let slot = slot_name(slot_key.slot);
        let input = encoding::sign_input(key, data, flags)?;
        let needs_pin = slot_key.pin_policy != Some(PinPolicy::Never);
        let texts = self.lang.texts();
        let description = fill(
            texts.pin_request,
            &[("key", &self.aliases.label_with_device(device, &slot))],
        );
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
            let outcome = card::sign_on_reader(
                &reader,
                &card::Request {
                    serial: device,
                    pin: pin.as_ref().map(|(pin, _)| pin.as_bytes()),
                    algorithm: slot_key.algorithm.into(),
                    slot: slot_key.slot.into(),
                    input: &input,
                },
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
                    return Err(TokenError::Device("the PIN is blocked".into()));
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

/// Reads the certificate of every listed slot and derives the SSH public key.
pub fn read_slots(yubikey: &mut YubiKey, slots: &[SlotId]) -> Vec<SlotKey> {
    let serial = yubikey.serial();
    let mut keys = Vec::new();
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
        let (algorithm, key) = match converted {
            Ok(pair) => pair,
            Err(e) => {
                log::warn!("PIV slot {}: key skipped: {e}", slot_name(slot));
                continue;
            }
        };
        let policy = piv::metadata(yubikey, slot).ok().and_then(|m| m.policy);
        let touch = match policy.map(|(_, touch)| touch) {
            Some(PivTouchPolicy::Never) => TouchPolicy::Never,
            Some(PivTouchPolicy::Always) => TouchPolicy::Always,
            _ => TouchPolicy::Unknown,
        };
        log::info!(
            "PIV slot {}: {} {}, touch {touch:?}",
            slot_name(slot),
            key.algorithm(),
            key.fingerprint(HashAlg::Sha256),
        );
        if touch == TouchPolicy::Never {
            log::warn!(
                "PIV slot {}: the key needs no touch, so its signatures are made without \
                 a dialog and without anyone being asked. List the slots to offer in \
                 `slots` of the configuration to leave it out",
                slot_name(slot),
            );
        }
        keys.push(SlotKey {
            serial: serial.0,
            slot,
            algorithm,
            key,
            comment: format!("YubiKey #{serial} PIV {}", slot_name(slot)),
            pin_policy: policy.map(|(pin, _)| pin),
            touch,
        });
    }
    keys
}

fn algorithm_of(key: &KeyData) -> Result<AlgorithmId, TokenError> {
    use ssh_key::public::EcdsaPublicKey;
    match key {
        KeyData::Rsa(rsa) => match rsa_modulus_len(rsa)? {
            128 => Ok(AlgorithmId::Rsa1024),
            256 => Ok(AlgorithmId::Rsa2048),
            bytes => Err(TokenError::Unsupported(format!(
                "RSA {} bit keys",
                bytes * 8
            ))),
        },
        KeyData::Ecdsa(EcdsaPublicKey::NistP256(_)) => Ok(AlgorithmId::EccP256),
        KeyData::Ecdsa(EcdsaPublicKey::NistP384(_)) => Ok(AlgorithmId::EccP384),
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
}
