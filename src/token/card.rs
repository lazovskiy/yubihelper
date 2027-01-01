//! The PIN check and the signature as one PC/SC transaction.
//!
//! The connection to the card is shared with every other program of the user,
//! and so is what the card remembers: once the PIN is verified, a signing
//! command from any program is served, and the touch meant for this agent's
//! dialog approves it. The transaction keeps other programs out from before
//! the PIN is sent until the card has forgotten it again.
//!
//! What a slot says of its key, its PIN and touch policy, is read here too,
//! with the command of Yubico for it: the key types of firmware 5.7 are
//! known to this module by their number, and to no library it could ask.

use std::ffi::CString;
use std::fmt;

use zeroize::Zeroizing;

/// ISO 7816-4 commands of the PIV applet (NIST SP 800-73-4) and of YubiKey.
const INS_SELECT: u8 = 0xa4;
const INS_VERIFY: u8 = 0x20;
const INS_GENERAL_AUTHENTICATE: u8 = 0x87;
const INS_GET_RESPONSE: u8 = 0xc0;
const INS_YUBIKEY_METADATA: u8 = 0xf7;
const INS_YUBIKEY_SERIAL: u8 = 0xf8;

const PIV_APPLET: [u8; 5] = [0xa0, 0x00, 0x00, 0x03, 0x08];
/// Selecting any other applet deselects PIV, which drops its PIN verification.
const MANAGEMENT_APPLET: [u8; 8] = [0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17];

/// Key reference of the PIV application PIN.
const PIN_REFERENCE: u8 = 0x80;
const PIN_LEN: usize = 8;
/// Data bytes of a short command; longer data is sent as a chain.
const MAX_COMMAND_DATA: usize = 0xff;
const CLA_CHAINED: u8 = 0x10;
/// The applet gathers a chained command in a buffer of this size, as the
/// library of Yubico has it (`CB_BUF_MAX`).
const MAX_TEMPLATE: usize = 3072;
/// The longest input of a signature: what is left of [`MAX_TEMPLATE`] under
/// the headers of the template, at their longest.
pub const MAX_SIGN_INPUT: usize = MAX_TEMPLATE - 10;

const SW_OK: u16 = 0x9000;
/// The instruction is unknown: firmware older than 5.3 has no metadata.
const SW_NO_SUCH_INSTRUCTION: u16 = 0x6d00;
const SW_SECURITY_STATUS: u16 = 0x6982;
const SW_BLOCKED: u16 = 0x6983;

/// The kind of key in a slot, by the number the applet knows it under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgorithmId {
    Rsa1024,
    Rsa2048,
    /// Firmware 5.7 and later, as the two below.
    Rsa3072,
    Rsa4096,
    EccP256,
    EccP384,
    Ed25519,
}

impl AlgorithmId {
    /// The number of the key type in a command to the applet.
    pub const fn id(self) -> u8 {
        match self {
            Self::Rsa1024 => 0x06,
            Self::Rsa2048 => 0x07,
            Self::Rsa3072 => 0x05,
            Self::Rsa4096 => 0x16,
            Self::EccP256 => 0x11,
            Self::EccP384 => 0x14,
            Self::Ed25519 => 0xe0,
        }
    }
}

/// What a slot says of its key. Each is the number the applet gives, left
/// for the caller to read: a later firmware may know more of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotMetadata {
    /// 1: never, 2: once, 3: always. `None`: the slot does not say.
    pub pin_policy: Option<u8>,
    /// 1: never, 2: always, 3: for 15 seconds after a touch.
    pub touch_policy: Option<u8>,
}

/// Sends one command to the card and returns its answer, status word included.
pub trait Channel {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, CardError>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum CardError {
    /// PC/SC failed to deliver a command.
    Transport(String),
    /// The card refused a command.
    Status {
        command: &'static str,
        sw: u16,
    },
    /// Another device answers on this reader now.
    WrongDevice {
        found: u32,
    },
    WrongPin {
        tries: u8,
    },
    PinBlocked,
    /// The key waited for a touch and gave up.
    NotTouched,
    /// The caller withdrew the request before the key was asked to sign.
    Abandoned,
    /// The input of a signature is longer than the applet takes.
    TooLong,
    Malformed(&'static str),
}

impl fmt::Display for CardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "{e}"),
            Self::Status { command, sw } => write!(f, "{command} refused with status {sw:04x}"),
            Self::WrongDevice { found } => write!(f, "YubiKey #{found} answers instead"),
            Self::WrongPin { tries } => write!(f, "wrong PIN, {tries} tries left"),
            Self::PinBlocked => write!(f, "the PIN is blocked"),
            Self::NotTouched => write!(f, "the key was not touched in time"),
            Self::Abandoned => write!(f, "the request was withdrawn"),
            Self::TooLong => write!(
                f,
                "the key signs at most {MAX_SIGN_INPUT} bytes, and this is more"
            ),
            Self::Malformed(what) => write!(f, "malformed answer: {what}"),
        }
    }
}

/// One signature to make.
pub struct Request<'a> {
    /// The device the PIN belongs to; it is sent to no other.
    pub serial: u32,
    /// Absent for keys that need no PIN.
    pub pin: Option<&'a [u8]>,
    pub algorithm: u8,
    pub slot: u8,
    /// Padded message or digest, as the key type expects it.
    pub input: &'a [u8],
}

pub struct Outcome {
    /// The card accepted the PIN, whatever became of the signature.
    pub pin_accepted: bool,
    pub result: Result<Vec<u8>, CardError>,
}

/// What became of a second signature asked for in the same exchange.
/// `None`: none was asked for, or the first was not made.
pub type Second = Option<Result<Vec<u8>, CardError>>;

/// Runs the whole exchange. The caller holds the transaction around it.
///
/// `proceed` is asked right before the key starts waiting for a touch.
pub fn sign(
    card: &mut impl Channel,
    request: &Request<'_>,
    proceed: &mut dyn FnMut() -> bool,
) -> Outcome {
    sign_two(card, request, None, proceed).0
}

/// As [`sign`], and once that signature is made the same key signs
/// `second` as well, before the card forgets the PIN. A key that remembers
/// a touch still remembers the one it was just given.
///
/// Whatever becomes of the second signature, the first stands.
pub fn sign_two(
    card: &mut impl Channel,
    request: &Request<'_>,
    second: Option<&[u8]>,
    proceed: &mut dyn FnMut() -> bool,
) -> (Outcome, Second) {
    let mut pin_sent = false;
    let mut pin_accepted = false;
    let mut also = None;
    let result = (|| {
        // Before the PIN goes out: nothing is to be spent on a signature
        // that cannot be made.
        if request.input.len() > MAX_SIGN_INPUT {
            return Err(CardError::TooLong);
        }
        select(card, &PIV_APPLET)?;
        let found = serial(card)?;
        if found != request.serial {
            return Err(CardError::WrongDevice { found });
        }
        if let Some(pin) = request.pin {
            if pin.is_empty() || pin.len() > PIN_LEN {
                // Never sent: the card would count it as a wrong attempt.
                return Err(CardError::Malformed("a PIN is 1 to 8 characters long"));
            }
            pin_sent = true;
            verify(card, pin)?;
            pin_accepted = true;
        }
        if !proceed() {
            return Err(CardError::Abandoned);
        }
        let signature = general_authenticate(card, request.algorithm, request.slot, request.input)?;
        if let Some(input) = second {
            also = Some((|| {
                // A key that wants its PIN for every signature wants it
                // again. The card has just taken this one.
                if let Some(pin) = request.pin {
                    verify(card, pin)?;
                }
                general_authenticate(card, request.algorithm, request.slot, input)
            })());
        }
        Ok(signature)
    })();
    if pin_sent {
        // Best effort: the caller resets the card as well.
        if let Err(e) = select(card, &MANAGEMENT_APPLET) {
            log::debug!("deselecting the PIV applet: {e}");
        }
    }
    (
        Outcome {
            pin_accepted,
            result,
        },
        also,
    )
}

/// Splits the status word off an answer.
fn exchange(card: &mut impl Channel, command: &[u8]) -> Result<(Vec<u8>, u16), CardError> {
    let mut answer = card.transmit(command)?;
    if answer.len() < 2 {
        return Err(CardError::Malformed("answer without a status word"));
    }
    let sw = u16::from_be_bytes([answer[answer.len() - 2], answer[answer.len() - 1]]);
    answer.truncate(answer.len() - 2);
    Ok((answer, sw))
}

/// A short command: header, data length, data. Without data the last byte
/// reads as "any answer length".
fn command(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Zeroizing<Vec<u8>> {
    debug_assert!(data.len() <= MAX_COMMAND_DATA);
    let mut bytes = Zeroizing::new(Vec::with_capacity(5 + data.len()));
    bytes.extend_from_slice(&[cla, ins, p1, p2, data.len() as u8]);
    bytes.extend_from_slice(data);
    bytes
}

fn select(card: &mut impl Channel, applet: &[u8]) -> Result<(), CardError> {
    match exchange(card, &command(0x00, INS_SELECT, 0x04, 0x00, applet))? {
        (_, SW_OK) => Ok(()),
        (_, sw) => Err(CardError::Status {
            command: "selecting the applet",
            sw,
        }),
    }
}

fn serial(card: &mut impl Channel) -> Result<u32, CardError> {
    match exchange(card, &command(0x00, INS_YUBIKEY_SERIAL, 0x00, 0x00, &[]))? {
        (data, SW_OK) => {
            let bytes: [u8; 4] = data
                .as_slice()
                .try_into()
                .map_err(|_| CardError::Malformed("serial number is not 4 bytes"))?;
            Ok(u32::from_be_bytes(bytes))
        }
        (_, sw) => Err(CardError::Status {
            command: "reading the serial number",
            sw,
        }),
    }
}

fn verify(card: &mut impl Channel, pin: &[u8]) -> Result<(), CardError> {
    let mut padded = Zeroizing::new([0xff; PIN_LEN]);
    padded[..pin.len()].copy_from_slice(pin);
    let command = command(0x00, INS_VERIFY, 0x00, PIN_REFERENCE, padded.as_ref());
    match exchange(card, &command)? {
        (_, SW_OK) => Ok(()),
        (_, SW_BLOCKED) => Err(CardError::PinBlocked),
        (_, sw) if sw & 0xfff0 == 0x63c0 => match (sw & 0x000f) as u8 {
            0 => Err(CardError::PinBlocked),
            tries => Err(CardError::WrongPin { tries }),
        },
        (_, sw) => Err(CardError::Status {
            command: "PIN verification",
            sw,
        }),
    }
}

/// Asks how many tries of the PIN are left. That spends none: a VERIFY
/// command that carries no PIN only reports. `Some(0)` is a blocked PIN,
/// `None` a device that does not say.
pub fn pin_tries(card: &mut impl Channel, serial: u32) -> Result<Option<u8>, CardError> {
    select(card, &PIV_APPLET)?;
    let found = self::serial(card)?;
    if found != serial {
        return Err(CardError::WrongDevice { found });
    }
    Ok(
        match exchange(card, &command(0x00, INS_VERIFY, 0x00, PIN_REFERENCE, &[]))? {
            (_, SW_BLOCKED) => Some(0),
            (_, sw) if sw & 0xfff0 == 0x63c0 => Some((sw & 0x000f) as u8),
            (_, sw) => {
                log::debug!("the tries of the PIN are not told: status {sw:04x}");
                None
            }
        },
    )
}

fn general_authenticate(
    card: &mut impl Channel,
    algorithm: u8,
    slot: u8,
    input: &[u8],
) -> Result<Vec<u8>, CardError> {
    // An Ed25519 key signs the message itself, which is as long as the
    // client made it. The applet would refuse what does not fit, after the
    // PIN; nothing is sent of it instead.
    if input.len() > MAX_SIGN_INPUT {
        return Err(CardError::TooLong);
    }
    // Dynamic authentication template: an empty response asks for the
    // signature, the challenge carries what to sign.
    let mut challenge = vec![0x82, 0x00];
    challenge.extend_from_slice(&tlv(0x81, input));
    let template = tlv(0x7c, &challenge);

    let refused = |sw| match sw {
        SW_SECURITY_STATUS => CardError::NotTouched,
        sw => CardError::Status {
            command: "signing",
            sw,
        },
    };
    let mut chunks = template.chunks(MAX_COMMAND_DATA).peekable();
    let mut answer = Vec::new();
    let mut sw = SW_OK;
    while let Some(chunk) = chunks.next() {
        let cla = if chunks.peek().is_some() {
            CLA_CHAINED
        } else {
            0x00
        };
        let command = command(cla, INS_GENERAL_AUTHENTICATE, algorithm, slot, chunk);
        let (data, status) = exchange(card, &command)?;
        if status != SW_OK && status & 0xff00 != 0x6100 {
            return Err(refused(status));
        }
        answer.extend_from_slice(&data);
        sw = status;
    }
    // A long answer is handed out in pieces.
    while sw & 0xff00 == 0x6100 {
        let (data, status) = exchange(card, &command(0x00, INS_GET_RESPONSE, 0x00, 0x00, &[]))?;
        if status != SW_OK && status & 0xff00 != 0x6100 {
            return Err(refused(status));
        }
        answer.extend_from_slice(&data);
        sw = status;
    }

    let template = untlv(0x7c, &answer)?;
    Ok(untlv(0x82, template)?.to_vec())
}

/// What the slots say of their keys, one entry for each of `slots` in their
/// order. `None`: the slot does not say, as on firmware older than 5.3 and
/// for a slot without a key.
pub fn metadata(
    card: &mut impl Channel,
    serial: u32,
    slots: &[u8],
) -> Result<Vec<Option<SlotMetadata>>, CardError> {
    select(card, &PIV_APPLET)?;
    let found = self::serial(card)?;
    if found != serial {
        return Err(CardError::WrongDevice { found });
    }
    let mut known = Vec::with_capacity(slots.len());
    for &slot in slots {
        let (mut answer, mut sw) =
            exchange(card, &command(0x00, INS_YUBIKEY_METADATA, 0x00, slot, &[]))?;
        // The public key is part of the answer, so that of a long RSA key
        // comes in pieces.
        while sw & 0xff00 == 0x6100 {
            let (data, status) = exchange(card, &command(0x00, INS_GET_RESPONSE, 0x00, 0x00, &[]))?;
            answer.extend_from_slice(&data);
            sw = status;
        }
        known.push(match sw {
            SW_OK => Some(parse_metadata(&answer)?),
            SW_NO_SUCH_INSTRUCTION => {
                // No slot of this device will say more.
                known.resize(slots.len(), None);
                return Ok(known);
            }
            sw => {
                log::debug!("metadata of slot {slot:02x} refused with status {sw:04x}");
                None
            }
        });
    }
    Ok(known)
}

/// Reads the answer to the metadata command: a row of objects, each a tag,
/// a length and a value. Object 2 is the PIN policy and the touch policy,
/// a byte each. The others are of no use here.
fn parse_metadata(mut data: &[u8]) -> Result<SlotMetadata, CardError> {
    const SHORT: CardError = CardError::Malformed("truncated metadata");
    let mut metadata = SlotMetadata::default();
    while let Some((&tag, rest)) = data.split_first() {
        let (&first, rest) = rest.split_first().ok_or(SHORT)?;
        let (len, rest) = match first {
            len @ 0..=0x7f => (len as usize, rest),
            0x81 => {
                let (&len, rest) = rest.split_first().ok_or(SHORT)?;
                (len as usize, rest)
            }
            0x82 => {
                let (len, rest) = rest.split_at_checked(2).ok_or(SHORT)?;
                (u16::from_be_bytes([len[0], len[1]]) as usize, rest)
            }
            _ => return Err(CardError::Malformed("unsupported length in the metadata")),
        };
        let (value, rest) = rest.split_at_checked(len).ok_or(SHORT)?;
        if let (0x02, &[pin, touch]) = (tag, value) {
            metadata.pin_policy = Some(pin);
            metadata.touch_policy = Some(touch);
        }
        data = rest;
    }
    Ok(metadata)
}

/// Tag, BER length, value.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match value.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len @ 0x80..=0xff => out.extend_from_slice(&[0x81, len as u8]),
        len => {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(value);
    out
}

/// The value of the object with `tag` that `data` starts with.
fn untlv(tag: u8, data: &[u8]) -> Result<&[u8], CardError> {
    const SHORT: CardError = CardError::Malformed("truncated signature answer");
    let (&found, rest) = data.split_first().ok_or(SHORT)?;
    if found != tag {
        return Err(CardError::Malformed(
            "unexpected object in the signature answer",
        ));
    }
    let (&first, rest) = rest.split_first().ok_or(SHORT)?;
    let (len, rest) = match first {
        len @ 0..=0x7f => (len as usize, rest),
        0x81 => {
            let (&len, rest) = rest.split_first().ok_or(SHORT)?;
            (len as usize, rest)
        }
        0x82 => {
            let (len, rest) = rest.split_at_checked(2).ok_or(SHORT)?;
            (u16::from_be_bytes([len[0], len[1]]) as usize, rest)
        }
        _ => {
            return Err(CardError::Malformed(
                "unsupported length in the signature answer",
            ));
        }
    };
    rest.get(..len).ok_or(SHORT)
}

/// The card behind a held PC/SC transaction.
struct Held<'a>(&'a pcsc::Transaction<'a>);

impl Channel for Held<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, CardError> {
        let mut buffer = [0u8; pcsc::MAX_BUFFER_SIZE];
        self.0
            .transmit(command, &mut buffer)
            .map(<[u8]>::to_vec)
            .map_err(|e| CardError::Transport(format!("PC/SC error: {e}")))
    }
}

/// Asks the YubiKey `serial` in `reader` what `slots` say of their keys, see
/// [`metadata`]. No PIN is involved, so the card is left as it was.
pub fn metadata_on_reader(
    reader: &str,
    serial: u32,
    slots: &[u8],
) -> Result<Vec<Option<SlotMetadata>>, CardError> {
    on_reader(reader, |card| metadata(card, serial, slots))
}

/// [`pin_tries`] on the card in `reader`, in a transaction of its own.
pub fn pin_tries_on_reader(reader: &str, serial: u32) -> Result<Option<u8>, CardError> {
    on_reader(reader, |card| pin_tries(card, serial))
}

/// Runs `ask` on the card in `reader`, in a transaction of its own that
/// leaves the card as it is.
fn on_reader<T>(
    reader: &str,
    ask: impl FnOnce(&mut Held) -> Result<T, CardError>,
) -> Result<T, CardError> {
    let failed =
        |what: &str, e: pcsc::Error| CardError::Transport(format!("{what}: PC/SC error: {e}"));
    let reader = CString::new(reader).map_err(|_| CardError::Malformed("reader name"))?;
    let context = pcsc::Context::establish(pcsc::Scope::System)
        .map_err(|e| failed("connecting to the PC/SC service", e))?;
    let mut card = context
        .connect(&reader, pcsc::ShareMode::Shared, pcsc::Protocols::T1)
        .map_err(|e| failed("connecting to the YubiKey", e))?;
    let known = match card.transaction() {
        Ok(transaction) => {
            let known = ask(&mut Held(&transaction));
            if let Err((_, e)) = transaction.end(pcsc::Disposition::LeaveCard) {
                log::debug!("ending the PC/SC transaction: {e}");
            }
            known
        }
        Err(e) => Err(failed("starting a PC/SC transaction", e)),
    };
    if let Err((_, e)) = card.disconnect(pcsc::Disposition::LeaveCard) {
        log::debug!("disconnecting from the YubiKey: {e}");
    }
    known
}

/// Makes the signature on the YubiKey in `reader`, inside one transaction.
pub fn sign_on_reader(
    reader: &str,
    request: &Request<'_>,
    proceed: &mut dyn FnMut() -> bool,
) -> Outcome {
    sign_two_on_reader(reader, request, None, proceed).0
}

/// As [`sign_on_reader`], with a second signature as in [`sign_two`]: both
/// inside the one transaction.
pub fn sign_two_on_reader(
    reader: &str,
    request: &Request<'_>,
    second: Option<&[u8]>,
    proceed: &mut dyn FnMut() -> bool,
) -> (Outcome, Second) {
    let failed = |what: &str, e: pcsc::Error| {
        (
            Outcome {
                pin_accepted: false,
                result: Err(CardError::Transport(format!("{what}: PC/SC error: {e}"))),
            },
            None,
        )
    };
    let Ok(reader) = CString::new(reader) else {
        return (
            Outcome {
                pin_accepted: false,
                result: Err(CardError::Malformed("reader name")),
            },
            None,
        );
    };
    let context = match pcsc::Context::establish(pcsc::Scope::System) {
        Ok(context) => context,
        Err(e) => return failed("connecting to the PC/SC service", e),
    };
    let mut card = match context.connect(&reader, pcsc::ShareMode::Shared, pcsc::Protocols::T1) {
        Ok(card) => card,
        Err(e) => return failed("connecting to the YubiKey", e),
    };
    // After the PIN went out the card is reset, at the end of the transaction
    // and not after it: nothing gets in between. Without a PIN the card is
    // left alone, a reset also wipes what other applets keep for their clients.
    let disposition = match request.pin {
        Some(_) => pcsc::Disposition::ResetCard,
        None => pcsc::Disposition::LeaveCard,
    };
    let outcome = match card.transaction() {
        Ok(transaction) => {
            let outcome = sign_two(&mut Held(&transaction), request, second, proceed);
            if let Err((_, e)) = transaction.end(disposition) {
                log::debug!("ending the PC/SC transaction: {e}");
            }
            outcome
        }
        Err(e) => failed("starting a PC/SC transaction", e),
    };
    if let Err((_, e)) = card.disconnect(disposition) {
        log::debug!("disconnecting from the YubiKey: {e}");
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERIAL: u32 = 12_345_678;
    const SELECT_PIV: &[u8] = &[0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08];
    const SELECT_MANAGEMENT: &[u8] = &[
        0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17,
    ];
    const GET_SERIAL: &[u8] = &[0x00, 0xf8, 0x00, 0x00, 0x00];
    const SERIAL_ANSWER: &[u8] = &[0x00, 0xbc, 0x61, 0x4e, 0x90, 0x00];
    /// PIN "123456", padded with 0xff to eight bytes.
    const VERIFY_123456: &[u8] = &[
        0x00, 0x20, 0x00, 0x80, 0x08, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xff, 0xff,
    ];
    const GET_RESPONSE: &[u8] = &[0x00, 0xc0, 0x00, 0x00, 0x00];
    const OK: &[u8] = &[0x90, 0x00];

    /// A card that answers a fixed script and records what it was sent.
    struct Script {
        answers: std::collections::VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl Script {
        fn new(answers: &[&[u8]]) -> Self {
            Self {
                answers: answers.iter().map(|a| a.to_vec()).collect(),
                sent: Vec::new(),
            }
        }
    }

    impl Channel for Script {
        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, CardError> {
            self.sent.push(command.to_vec());
            self.answers
                .pop_front()
                .ok_or_else(|| CardError::Transport("the script has no more answers".into()))
        }
    }

    fn request<'a>(pin: Option<&'a [u8]>, algorithm: u8, input: &'a [u8]) -> Request<'a> {
        Request {
            serial: SERIAL,
            pin,
            algorithm,
            slot: 0x9a,
            input,
        }
    }

    fn concat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn p384_signature_is_one_exchange_between_pin_and_deselect() {
        let digest = [0xabu8; 48];
        let signature = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let answer = concat(&[&[0x7c, 0x0a, 0x82, 0x08], &signature, OK]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, OK, &answer, OK]);

        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), 0x14, &digest),
            &mut || true,
        );

        assert_eq!(outcome.result, Ok(signature.to_vec()));
        assert!(outcome.pin_accepted);
        let authenticate = concat(&[
            &[
                0x00, 0x87, 0x14, 0x9a, 0x36, 0x7c, 0x34, 0x82, 0x00, 0x81, 0x30,
            ],
            &digest,
        ]);
        assert_eq!(
            card.sent,
            [
                SELECT_PIV,
                GET_SERIAL,
                VERIFY_123456,
                &authenticate,
                SELECT_MANAGEMENT
            ]
        );
    }

    #[test]
    fn rsa_2048_input_is_chained_and_the_long_answer_collected() {
        let input: Vec<u8> = (0..=255u8).collect();
        let signature: Vec<u8> = (0..=255u8).rev().collect();
        // 7c 82 0104 | 82 82 0100 | signature: 264 bytes, handed out as 255 + 9.
        let whole = concat(&[
            &[0x7c, 0x82, 0x01, 0x04, 0x82, 0x82, 0x01, 0x00],
            &signature,
        ]);
        let first = concat(&[&whole[..255], &[0x61, 0x09]]);
        let second = concat(&[&whole[255..], OK]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, OK, OK, &first, &second, OK]);

        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), 0x07, &input),
            &mut || true,
        );

        assert_eq!(outcome.result, Ok(signature));
        // 7c 82 0106 | 82 00 | 81 82 0100 | input: 266 bytes, sent as 255 + 11.
        let template = concat(&[
            &[0x7c, 0x82, 0x01, 0x06, 0x82, 0x00, 0x81, 0x82, 0x01, 0x00],
            &input,
        ]);
        let head = concat(&[&[0x10, 0x87, 0x07, 0x9a, 0xff], &template[..255]]);
        let tail = concat(&[&[0x00, 0x87, 0x07, 0x9a, 0x0b], &template[255..]]);
        assert_eq!(
            card.sent,
            [
                SELECT_PIV,
                GET_SERIAL,
                VERIFY_123456,
                &head,
                &tail,
                GET_RESPONSE,
                SELECT_MANAGEMENT
            ]
        );
    }

    #[test]
    fn pin_is_not_sent_to_another_device() {
        let other: &[u8] = &[0x00, 0x00, 0x30, 0x39, 0x90, 0x00];
        let mut card = Script::new(&[OK, other]);

        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), 0x14, &[0; 48]),
            &mut || true,
        );

        assert_eq!(outcome.result, Err(CardError::WrongDevice { found: 12345 }));
        assert!(!outcome.pin_accepted);
        assert_eq!(card.sent, [SELECT_PIV, GET_SERIAL]);
    }

    #[test]
    fn wrong_pin_reports_the_tries_left_and_asks_for_no_signature() {
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &[0x63, 0xc2], OK]);

        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), 0x14, &[0; 48]),
            &mut || true,
        );

        assert_eq!(outcome.result, Err(CardError::WrongPin { tries: 2 }));
        assert!(!outcome.pin_accepted);
        assert_eq!(
            card.sent,
            [SELECT_PIV, GET_SERIAL, VERIFY_123456, SELECT_MANAGEMENT]
        );
    }

    #[test]
    fn blocked_pin_is_reported_as_blocked() {
        for status in [[0x69, 0x83], [0x63, 0xc0]] {
            let mut card = Script::new(&[OK, SERIAL_ANSWER, &status, OK]);
            let outcome = sign(
                &mut card,
                &request(Some(b"123456"), 0x14, &[0; 48]),
                &mut || true,
            );
            assert_eq!(outcome.result, Err(CardError::PinBlocked));
        }
    }

    #[test]
    fn untouched_key_keeps_the_pin_accepted_and_is_deselected() {
        let mut card = Script::new(&[OK, SERIAL_ANSWER, OK, &[0x69, 0x82], OK]);

        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), 0x14, &[0; 48]),
            &mut || true,
        );

        assert_eq!(outcome.result, Err(CardError::NotTouched));
        assert!(outcome.pin_accepted);
        assert_eq!(card.sent.last().map(Vec::as_slice), Some(SELECT_MANAGEMENT));
    }

    #[test]
    fn withdrawn_request_asks_for_no_signature() {
        let mut card = Script::new(&[OK, SERIAL_ANSWER, OK, OK]);

        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), 0x14, &[0; 48]),
            &mut || false,
        );

        assert_eq!(outcome.result, Err(CardError::Abandoned));
        assert_eq!(
            card.sent,
            [SELECT_PIV, GET_SERIAL, VERIFY_123456, SELECT_MANAGEMENT]
        );
    }

    #[test]
    fn key_without_pin_gets_no_pin_command_and_stays_selected() {
        let signature = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let answer = concat(&[&[0x7c, 0x0a, 0x82, 0x08], &signature, OK]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &answer]);

        let outcome = sign(&mut card, &request(None, 0x11, &[0x11; 32]), &mut || true);

        assert_eq!(outcome.result, Ok(signature.to_vec()));
        assert!(!outcome.pin_accepted);
        let authenticate = concat(&[
            &[
                0x00, 0x87, 0x11, 0x9a, 0x26, 0x7c, 0x24, 0x82, 0x00, 0x81, 0x20,
            ],
            &[0x11; 32],
        ]);
        assert_eq!(card.sent, [SELECT_PIV, GET_SERIAL, &authenticate]);
    }

    #[test]
    fn overlong_or_empty_pin_never_reaches_the_card() {
        for pin in [&b""[..], &b"123456789"[..]] {
            let mut card = Script::new(&[OK, SERIAL_ANSWER]);
            let outcome = sign(&mut card, &request(Some(pin), 0x14, &[0; 48]), &mut || true);
            assert!(matches!(outcome.result, Err(CardError::Malformed(_))));
            assert_eq!(card.sent, [SELECT_PIV, GET_SERIAL]);
        }
    }

    #[test]
    fn truncated_signature_answer_is_an_error() {
        let answer: &[u8] = &[0x7c, 0x0a, 0x82, 0x08, 0x30, 0x06, 0x90, 0x00];
        let mut card = Script::new(&[OK, SERIAL_ANSWER, answer]);
        let outcome = sign(&mut card, &request(None, 0x11, &[0x11; 32]), &mut || true);
        assert!(matches!(outcome.result, Err(CardError::Malformed(_))));
    }

    /// The commands of one signature over a 48-byte digest, with slot 9a.
    fn authenticate(digest: &[u8; 48]) -> Vec<u8> {
        concat(&[
            &[
                0x00, 0x87, 0x14, 0x9a, 0x36, 0x7c, 0x34, 0x82, 0x00, 0x81, 0x30,
            ],
            digest,
        ])
    }

    /// The answer of the card with a signature of eight bytes.
    fn signed(signature: &[u8; 8]) -> Vec<u8> {
        concat(&[&[0x7c, 0x0a, 0x82, 0x08], signature, OK])
    }

    const FIRST: [u8; 8] = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    const SECOND: [u8; 8] = [0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04];

    #[test]
    fn second_signature_is_made_after_the_first_before_the_pin_is_dropped() {
        let (digest, word) = ([0xabu8; 48], [0xcdu8; 48]);
        let mut card = Script::new(&[
            OK,
            SERIAL_ANSWER,
            OK,
            &signed(&FIRST),
            OK,
            &signed(&SECOND),
            OK,
        ]);

        let (outcome, second) = sign_two(
            &mut card,
            &request(Some(b"123456"), 0x14, &digest),
            Some(&word),
            &mut || true,
        );

        assert_eq!(outcome.result, Ok(FIRST.to_vec()));
        assert_eq!(second, Some(Ok(SECOND.to_vec())));
        // The PIN goes once more before the second signature: a key that
        // wants it for every signature would refuse otherwise. The applet
        // is deselected only after both.
        assert_eq!(
            card.sent,
            [
                SELECT_PIV,
                GET_SERIAL,
                VERIFY_123456,
                &authenticate(&digest),
                VERIFY_123456,
                &authenticate(&word),
                SELECT_MANAGEMENT
            ]
        );
    }

    #[test]
    fn second_signature_of_a_key_without_pin_sends_no_pin() {
        let (digest, word) = ([0xabu8; 48], [0xcdu8; 48]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &signed(&FIRST), &signed(&SECOND)]);

        let (outcome, second) = sign_two(
            &mut card,
            &request(None, 0x14, &digest),
            Some(&word),
            &mut || true,
        );

        assert_eq!(outcome.result, Ok(FIRST.to_vec()));
        assert_eq!(second, Some(Ok(SECOND.to_vec())));
        assert_eq!(
            card.sent,
            [
                SELECT_PIV,
                GET_SERIAL,
                &authenticate(&digest),
                &authenticate(&word)
            ]
        );
    }

    #[test]
    fn second_signature_that_fails_leaves_the_first_standing() {
        let (digest, word) = ([0xabu8; 48], [0xcdu8; 48]);
        // The key refuses the second with "security status not satisfied".
        let mut card = Script::new(&[
            OK,
            SERIAL_ANSWER,
            OK,
            &signed(&FIRST),
            OK,
            &[0x69, 0x82],
            OK,
        ]);

        let (outcome, second) = sign_two(
            &mut card,
            &request(Some(b"123456"), 0x14, &digest),
            Some(&word),
            &mut || true,
        );

        assert_eq!(outcome.result, Ok(FIRST.to_vec()));
        assert!(outcome.pin_accepted);
        assert!(matches!(second, Some(Err(_))), "{second:?}");
        assert_eq!(card.sent.last().unwrap(), SELECT_MANAGEMENT);
    }

    #[test]
    fn no_second_signature_when_the_first_is_not_made() {
        let (digest, word) = ([0xabu8; 48], [0xcdu8; 48]);
        // A wrong PIN, two tries left.
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &[0x63, 0xc2], OK]);
        let (outcome, second) = sign_two(
            &mut card,
            &request(Some(b"123456"), 0x14, &digest),
            Some(&word),
            &mut || true,
        );
        assert_eq!(outcome.result, Err(CardError::WrongPin { tries: 2 }));
        assert_eq!(second, None);
        assert_eq!(
            card.sent,
            [SELECT_PIV, GET_SERIAL, VERIFY_123456, SELECT_MANAGEMENT]
        );

        // The request was given up before the key was asked to sign.
        let mut card = Script::new(&[OK, SERIAL_ANSWER, OK, OK]);
        let (outcome, second) = sign_two(
            &mut card,
            &request(Some(b"123456"), 0x14, &digest),
            Some(&word),
            &mut || false,
        );
        assert_eq!(outcome.result, Err(CardError::Abandoned));
        assert_eq!(second, None);
        assert!(!card.sent.contains(&authenticate(&word)));
    }

    #[test]
    fn nothing_more_is_signed_when_no_second_signature_is_asked_for() {
        let digest = [0xabu8; 48];
        let mut card = Script::new(&[OK, SERIAL_ANSWER, OK, &signed(&FIRST), OK]);
        let (outcome, second) = sign_two(
            &mut card,
            &request(Some(b"123456"), 0x14, &digest),
            None,
            &mut || true,
        );
        assert_eq!(outcome.result, Ok(FIRST.to_vec()));
        assert_eq!(second, None);
        assert_eq!(
            card.sent,
            [
                SELECT_PIV,
                GET_SERIAL,
                VERIFY_123456,
                &authenticate(&digest),
                SELECT_MANAGEMENT
            ]
        );
    }

    #[test]
    fn key_types_go_by_the_numbers_of_the_applet() {
        // NIST SP 800-78 and, for the last three, Yubico's extensions.
        assert_eq!(AlgorithmId::Rsa1024.id(), 0x06);
        assert_eq!(AlgorithmId::Rsa2048.id(), 0x07);
        assert_eq!(AlgorithmId::EccP256.id(), 0x11);
        assert_eq!(AlgorithmId::EccP384.id(), 0x14);
        assert_eq!(AlgorithmId::Rsa3072.id(), 0x05);
        assert_eq!(AlgorithmId::Rsa4096.id(), 0x16);
        assert_eq!(AlgorithmId::Ed25519.id(), 0xe0);
    }

    #[test]
    fn ed25519_message_goes_to_the_key_whole_and_64_bytes_come_back() {
        // Longer than one command takes: 300 bytes.
        let message: Vec<u8> = (0..300u16).map(|i| (i % 251) as u8).collect();
        let signature = [0x5a; 64];
        // 7c 42 | 82 40 | signature
        let answer = concat(&[&[0x7c, 0x42, 0x82, 0x40], &signature, OK]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, OK, OK, &answer, OK]);

        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), AlgorithmId::Ed25519.id(), &message),
            &mut || true,
        );

        assert_eq!(outcome.result, Ok(signature.to_vec()));
        // 7c 82 0132 | 82 00 | 81 82 012c | message: 310 bytes, as 255 + 55.
        let template = concat(&[
            &[0x7c, 0x82, 0x01, 0x32, 0x82, 0x00, 0x81, 0x82, 0x01, 0x2c],
            &message,
        ]);
        let head = concat(&[&[0x10, 0x87, 0xe0, 0x9a, 0xff], &template[..255]]);
        let tail = concat(&[&[0x00, 0x87, 0xe0, 0x9a, 0x37], &template[255..]]);
        assert_eq!(
            card.sent,
            [
                SELECT_PIV,
                GET_SERIAL,
                VERIFY_123456,
                &head,
                &tail,
                SELECT_MANAGEMENT
            ]
        );
    }

    #[test]
    fn rsa_4096_input_is_chained_and_the_long_answer_collected() {
        let input: Vec<u8> = (0..512u16).map(|i| (i % 253) as u8).collect();
        let signature: Vec<u8> = (0..512u16).map(|i| (i % 249) as u8).collect();
        // 7c 82 0204 | 82 82 0200 | signature: 520 bytes, as 255 + 255 + 10.
        let whole = concat(&[
            &[0x7c, 0x82, 0x02, 0x04, 0x82, 0x82, 0x02, 0x00],
            &signature,
        ]);
        let first = concat(&[&whole[..255], &[0x61, 0x00]]);
        let second = concat(&[&whole[255..510], &[0x61, 0x0a]]);
        let third = concat(&[&whole[510..], OK]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, OK, OK, OK, &first, &second, &third, OK]);

        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), AlgorithmId::Rsa4096.id(), &input),
            &mut || true,
        );

        assert_eq!(outcome.result, Ok(signature));
        // 7c 82 0206 | 82 00 | 81 82 0200 | input: 522 bytes, as 255 + 255 + 12.
        let template = concat(&[
            &[0x7c, 0x82, 0x02, 0x06, 0x82, 0x00, 0x81, 0x82, 0x02, 0x00],
            &input,
        ]);
        let one = concat(&[&[0x10, 0x87, 0x16, 0x9a, 0xff], &template[..255]]);
        let two = concat(&[&[0x10, 0x87, 0x16, 0x9a, 0xff], &template[255..510]]);
        let three = concat(&[&[0x00, 0x87, 0x16, 0x9a, 0x0c], &template[510..]]);
        assert_eq!(
            card.sent,
            [
                SELECT_PIV,
                GET_SERIAL,
                VERIFY_123456,
                &one,
                &two,
                &three,
                GET_RESPONSE,
                GET_RESPONSE,
                SELECT_MANAGEMENT
            ]
        );
    }

    #[test]
    fn input_longer_than_the_applet_takes_is_refused_before_the_pin() {
        // The applet gathers a command in 3072 bytes; the headers around
        // the input take 10 of them.
        let input = vec![0x42; 3063];
        let mut card = Script::new(&[]);
        let outcome = sign(
            &mut card,
            &request(Some(b"123456"), AlgorithmId::Ed25519.id(), &input),
            &mut || true,
        );
        assert_eq!(outcome.result, Err(CardError::TooLong));
        assert!(!outcome.pin_accepted);
        assert!(
            card.sent.is_empty(),
            "nothing is sent, the PIN least of all"
        );
    }

    #[test]
    fn longest_input_the_applet_takes_is_sent() {
        let input = vec![0x42; 3062];
        // 3072 bytes of template: twelve full commands and one of 12 bytes.
        let mut answers: Vec<&[u8]> = vec![OK, SERIAL_ANSWER];
        answers.extend(std::iter::repeat_n(OK, 12));
        let signed = concat(&[&[0x7c, 0x42, 0x82, 0x40], &[0x5a; 64], OK]);
        answers.push(&signed);
        let mut card = Script::new(&answers);

        let outcome = sign(
            &mut card,
            &request(None, AlgorithmId::Ed25519.id(), &input),
            &mut || true,
        );

        assert_eq!(outcome.result, Ok(vec![0x5a; 64]));
        let sent: usize = card.sent[2..].iter().map(|command| command.len() - 5).sum();
        assert_eq!(sent, 3072);
        assert_eq!(card.sent.len(), 2 + 13);
    }

    /// `GET METADATA` of slot 9a and of slot 9c.
    const METADATA_9A: &[u8] = &[0x00, 0xf7, 0x00, 0x9a, 0x00];
    const METADATA_9C: &[u8] = &[0x00, 0xf7, 0x00, 0x9c, 0x00];

    fn policies(pin: u8, touch: u8) -> Option<SlotMetadata> {
        Some(SlotMetadata {
            pin_policy: Some(pin),
            touch_policy: Some(touch),
        })
    }

    #[test]
    fn slots_are_asked_for_their_policies_one_by_one() {
        // The examples of Yubico's description of the command: algorithm,
        // policy, origin, public key. Slot 9a: an ECC key, PIN once, touch
        // never. Slot 9c here: an Ed25519 key, PIN always, touch always.
        let point = [0x04; 65];
        let first = concat(&[
            &[0x01, 0x01, 0x11, 0x02, 0x02, 0x02, 0x01, 0x03, 0x01, 0x01],
            &[0x04, 0x43, 0x86, 0x41],
            &point,
            OK,
        ]);
        let second = concat(&[
            &[0x01, 0x01, 0xe0, 0x02, 0x02, 0x03, 0x02, 0x03, 0x01, 0x01],
            &[0x04, 0x22, 0x86, 0x20],
            &[0x19; 32],
            OK,
        ]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &first, &second]);

        let known = metadata(&mut card, SERIAL, &[0x9a, 0x9c]).unwrap();

        assert_eq!(known, [policies(2, 1), policies(3, 2)]);
        // No PIN is sent and the applet stays selected.
        assert_eq!(
            card.sent,
            [SELECT_PIV, GET_SERIAL, METADATA_9A, METADATA_9C]
        );
    }

    #[test]
    fn metadata_with_a_long_public_key_comes_in_pieces() {
        // An RSA 4096 key: the public key alone is longer than one answer.
        // The policy is put after it here, to see that it is found there.
        let public = vec![0xab; 521];
        let whole = concat(&[
            &[0x01, 0x01, 0x16],
            &[0x04, 0x82, 0x02, 0x09],
            &public,
            &[0x02, 0x02, 0x01, 0x03, 0x03, 0x01, 0x02],
        ]);
        let one = concat(&[&whole[..255], &[0x61, 0x00]]);
        let two = concat(&[&whole[255..510], &[0x61, 0x19]]);
        let three = concat(&[&whole[510..], OK]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &one, &two, &three]);

        let known = metadata(&mut card, SERIAL, &[0x9a]).unwrap();

        // PIN never, and the touch is remembered for a while.
        assert_eq!(known, [policies(1, 3)]);
        assert_eq!(
            card.sent,
            [
                SELECT_PIV,
                GET_SERIAL,
                METADATA_9A,
                GET_RESPONSE,
                GET_RESPONSE
            ]
        );
    }

    /// VERIFY that carries no PIN.
    const ASK_TRIES: &[u8] = &[0x00, 0x20, 0x00, 0x80, 0x00];

    #[test]
    fn tries_of_the_pin_are_asked_without_a_pin() {
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &[0x63, 0xc2]]);
        assert_eq!(pin_tries(&mut card, SERIAL).unwrap(), Some(2));
        assert_eq!(card.sent, [SELECT_PIV, GET_SERIAL, ASK_TRIES]);
    }

    #[test]
    fn blocked_pin_is_no_tries_left() {
        // "Authentication method blocked".
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &[0x69, 0x83]]);
        assert_eq!(pin_tries(&mut card, SERIAL).unwrap(), Some(0));
        // Some cards count down to zero instead.
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &[0x63, 0xc0]]);
        assert_eq!(pin_tries(&mut card, SERIAL).unwrap(), Some(0));
    }

    #[test]
    fn device_that_does_not_tell_its_tries_is_not_taken_for_blocked() {
        for status in [&[0x90, 0x00], &[0x6a, 0x80]] {
            let mut card = Script::new(&[OK, SERIAL_ANSWER, status]);
            assert_eq!(pin_tries(&mut card, SERIAL).unwrap(), None);
        }
    }

    #[test]
    fn tries_are_not_asked_of_another_device() {
        let other = concat(&[&(SERIAL + 1).to_be_bytes(), OK]);
        let mut card = Script::new(&[OK, &other]);
        assert_eq!(
            pin_tries(&mut card, SERIAL),
            Err(CardError::WrongDevice { found: SERIAL + 1 })
        );
        assert_eq!(card.sent, [SELECT_PIV, GET_SERIAL]);
    }

    #[test]
    fn firmware_without_metadata_is_asked_once() {
        // "Instruction not supported": firmware older than 5.3.
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &[0x6d, 0x00]]);
        let known = metadata(&mut card, SERIAL, &[0x9a, 0x9c]).unwrap();
        assert_eq!(known, [None, None]);
        assert_eq!(card.sent, [SELECT_PIV, GET_SERIAL, METADATA_9A]);
    }

    #[test]
    fn slot_that_does_not_answer_leaves_the_others_their_say() {
        // "Reference data not found": a certificate with no key under it.
        let told = concat(&[&[0x01, 0x01, 0x14, 0x02, 0x02, 0x02, 0x02], OK]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &[0x6a, 0x88], &told]);
        let known = metadata(&mut card, SERIAL, &[0x9a, 0x9c]).unwrap();
        assert_eq!(known, [None, policies(2, 2)]);
    }

    #[test]
    fn slot_of_no_policy_says_none() {
        // The answer of a slot that holds a PIN: no object 2 in it.
        let told = concat(&[
            &[0x01, 0x01, 0xff, 0x05, 0x01, 0x01, 0x06, 0x02, 0x03, 0x03],
            OK,
        ]);
        let mut card = Script::new(&[OK, SERIAL_ANSWER, &told]);
        assert_eq!(
            metadata(&mut card, SERIAL, &[0x9a]).unwrap(),
            [Some(SlotMetadata::default())]
        );
    }

    #[test]
    fn metadata_is_not_asked_of_another_device() {
        let other: &[u8] = &[0x00, 0x00, 0x30, 0x39, 0x90, 0x00];
        let mut card = Script::new(&[OK, other]);
        assert_eq!(
            metadata(&mut card, SERIAL, &[0x9a]),
            Err(CardError::WrongDevice { found: 12345 })
        );
        assert_eq!(card.sent, [SELECT_PIV, GET_SERIAL]);
    }

    #[test]
    fn metadata_cut_short_is_an_error_and_no_guess() {
        for cut in [
            // A tag and nothing after it, a length longer than what follows,
            // a length in a form this applet never uses.
            &[0x02][..],
            &[0x02, 0x02, 0x03],
            &[0x04, 0x82, 0x02],
            &[0x04, 0x83, 0x00, 0x00, 0x01, 0x00],
        ] {
            let told = concat(&[cut, OK]);
            let mut card = Script::new(&[OK, SERIAL_ANSWER, &told]);
            assert!(
                matches!(
                    metadata(&mut card, SERIAL, &[0x9a]),
                    Err(CardError::Malformed(_))
                ),
                "{cut:x?}"
            );
        }
    }
}
