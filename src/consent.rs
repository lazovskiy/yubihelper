//! The word of the user that a key may sign without a touch unasked.
//!
//! A key whose slot has the touch policy "never" or "cached" signs for any
//! program of the user, so the agent asks before each signature. The user
//! can say "do not ask me again". That word is kept in a file any program
//! of the user can write, so a line in the file is not enough: the record
//! is a signature made by the very key it is about. Whoever can only write
//! the file cannot make one, and the agent makes one for nobody but the
//! user who said so in its dialog, or who gave the PIN for it.
//!
//! What is signed says which key, in which slot of which YubiKey, and
//! until when. The time is part of what is signed: a record that was taken
//! away and put back by another program still ends when it was to end.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use signature::Verifier;
use ssh_agent_lib::ssh_encoding::Encode;
use ssh_agent_lib::ssh_encoding::base64::{Base64, Encoding};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, Signature};
use zeroize::Zeroizing;

use crate::pin::Pin;
use crate::tags;
use crate::token::encoding::SSH_AGENT_RSA_SHA2_512;
use crate::wire;

/// How every record starts. The agent signs no data of a client that
/// starts like this.
pub const PREFIX: &[u8] = b"yubihelper-consent-v1\n";

/// The extension request of `yubihelper accept`. It is made in two steps
/// over one connection:
///
/// - `byte` [`ASK`], `string fingerprint`, empty for the only key there
///   is to ask about: which key the word would be about;
/// - `byte` [`ACCEPT`], `string PIN`: the word, for the key just named.
///
/// The answer to each is `byte done`, `string line for the user`.
///
/// Two steps, because the agent takes the word only from this program,
/// which it tells by the file the asking process runs. A process that
/// holds a PIN keeps its memory closed, and such a process does not let
/// that be seen. So the program asks first, and closes up before the PIN
/// is typed.
pub const EXTENSION: &str = "accept-no-touch@yubihelper";

/// The first step of [`EXTENSION`].
pub const ASK: u8 = 0;
/// The second step of [`EXTENSION`].
pub const ACCEPT: u8 = 1;

/// The signature flags a record is signed with: they matter for RSA.
pub const FLAGS: u32 = SSH_AGENT_RSA_SHA2_512;

/// For how many days the word of the user holds unless the configuration
/// says otherwise.
pub const DEFAULT_DAYS: u32 = 14;

const DAY: u64 = 24 * 60 * 60;

/// A record as it is kept in the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// When it ends, in seconds since 1970.
    pub until: u64,
    /// The signature of the key over [`message`], as SSH encodes a
    /// signature, in Base64.
    pub signature: String,
}

/// The connection `yubihelper accept` talks to the agent over.
pub struct Talk {
    stream: UnixStream,
}

impl Talk {
    pub fn open(socket: &Path) -> io::Result<Self> {
        Ok(Self {
            stream: UnixStream::connect(socket)?,
        })
    }

    /// Asks which key the word would be about: the one with `fingerprint`,
    /// or the only one there is when that is empty. Returns whether there
    /// is such a key and the agent's line about it.
    pub fn name_key(&self, fingerprint: &str) -> io::Result<(bool, String)> {
        let mut body = vec![ASK];
        wire::put_string(&mut body, fingerprint.as_bytes());
        self.step(&body)
    }

    /// Gives the word for the key just named, with the PIN. Returns
    /// whether it was recorded and the agent's line about it.
    pub fn accept(self, pin: &Pin) -> io::Result<(bool, String)> {
        let mut body = Zeroizing::new(vec![ACCEPT]);
        wire::put_string(&mut body, pin.as_bytes());
        self.step(&body)
    }

    fn step(&self, body: &[u8]) -> io::Result<(bool, String)> {
        // The key may be slow to answer, and the agent busy with a dialog.
        let answer = tags::ask_for(
            &self.stream,
            EXTENSION,
            body,
            MAX_ANSWER_LEN,
            ANSWER_TIMEOUT,
        )?;
        let malformed = || io::Error::new(io::ErrorKind::InvalidData, "unexpected answer");
        let (&done, mut rest) = answer.split_first().ok_or_else(malformed)?;
        let line = wire::take_string(&mut rest).ok_or_else(malformed)?;
        Ok((done == 1, String::from_utf8_lossy(line).into_owned()))
    }
}

/// Both steps of `yubihelper accept` at once, for a caller that has the
/// PIN already.
pub fn tell_agent(socket: &Path, fingerprint: &str, pin: &Pin) -> io::Result<(bool, String)> {
    let talk = Talk::open(socket)?;
    match talk.name_key(fingerprint)? {
        (true, _) => talk.accept(pin),
        refused => Ok(refused),
    }
}

const MAX_ANSWER_LEN: usize = 4096;
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// Seconds since 1970 by the clock of the machine.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// When a word given at `now` for `days` days ends.
pub fn until(now: u64, days: u32) -> u64 {
    now.saturating_add(u64::from(days.max(1)) * DAY)
}

/// Whether `data` is, or starts like, what a record signs.
pub fn is_consent(data: &[u8]) -> bool {
    data.starts_with(PREFIX)
}

/// What the key signs: `key` in `slot` of the YubiKey `serial` may sign
/// without a touch unasked until `until`.
pub fn message(serial: u32, slot: &str, key: &KeyData, until: u64) -> Vec<u8> {
    let mut message = PREFIX.to_vec();
    message.extend_from_slice(
        format!(
            "no-touch\nyubikey {serial}\nslot {slot}\nkey {}\nuntil {until}\n",
            key.fingerprint(HashAlg::Sha256)
        )
        .as_bytes(),
    );
    message
}

/// The record of a signature the key made over [`message`] with `until`.
pub fn record(until: u64, signature: &Signature) -> Option<Record> {
    let mut encoded = Vec::new();
    signature.encode(&mut encoded).ok()?;
    Some(Record {
        until,
        signature: Base64::encode_string(&encoded),
    })
}

/// Whether `record` is the word of the user about `key` in `slot` of the
/// YubiKey `serial`, and still holds at `now`.
pub fn holds(record: &Record, serial: u32, slot: &str, key: &KeyData, now: u64) -> bool {
    if record.until <= now {
        return false;
    }
    let Ok(encoded) = Base64::decode_vec(record.signature.trim()) else {
        return false;
    };
    let Ok(signature) = Signature::try_from(encoded.as_slice()) else {
        return false;
    };
    key.verify(&message(serial, slot, key, record.until), &signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::hazmat::PrehashSigner as _;
    use p256::pkcs8::EncodePublicKey as _;

    use super::*;
    use crate::token::encoding::{key_from_spki, sign_input, ssh_signature};

    const SERIAL: u32 = 12345678;
    const NOW: u64 = 1_800_000_000;

    struct Key {
        private: p256::ecdsa::SigningKey,
        public: KeyData,
    }

    /// A key as the YubiKey has it: it signs what the applet is handed.
    fn key() -> Key {
        let private = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let der = private.verifying_key().to_public_key_der().unwrap();
        // The public key without the header of the certificate format.
        let point = private.verifying_key().to_encoded_point(false);
        assert!(der.as_bytes().ends_with(point.as_bytes()));
        let public = key_from_spki("1.2.840.10045.2.1", point.as_bytes()).unwrap();
        Key { private, public }
    }

    impl Key {
        fn sign(&self, data: &[u8]) -> Signature {
            let digest = sign_input(&self.public, data, FLAGS).unwrap();
            let raw: p256::ecdsa::Signature = self.private.sign_prehash(&digest).unwrap();
            ssh_signature(&self.public, FLAGS, raw.to_der().as_bytes()).unwrap()
        }

        /// The record the agent writes when the user says yes for good.
        fn accepts(&self, slot: &str, until: u64) -> Record {
            let signed = self.sign(&message(SERIAL, slot, &self.public, until));
            record(until, &signed).unwrap()
        }
    }

    #[test]
    fn record_signed_by_the_key_holds_until_its_time() {
        let key = key();
        let given = key.accepts("9c", until(NOW, 90));
        assert!(holds(&given, SERIAL, "9c", &key.public, NOW));
        assert!(holds(&given, SERIAL, "9c", &key.public, NOW + 89 * DAY));
        assert!(!holds(&given, SERIAL, "9c", &key.public, NOW + 90 * DAY));
        assert!(!holds(&given, SERIAL, "9c", &key.public, NOW + 91 * DAY));
    }

    #[test]
    fn record_is_of_one_key_in_one_slot_of_one_device() {
        let key = key();
        let given = key.accepts("9c", until(NOW, 90));
        assert!(!holds(&given, SERIAL, "9a", &key.public, NOW));
        assert!(!holds(&given, 87654321, "9c", &key.public, NOW));
        // Another key made in the same slot.
        assert!(!holds(&given, SERIAL, "9c", &self::key().public, NOW));
    }

    /// The time is signed: a record whose end was moved in the file holds
    /// no longer, not longer.
    #[test]
    fn end_of_a_record_cannot_be_moved() {
        let key = key();
        let given = key.accepts("9c", until(NOW, 1));
        let stretched = Record {
            until: until(NOW, 3650),
            ..given.clone()
        };
        assert!(holds(&given, SERIAL, "9c", &key.public, NOW));
        assert!(!holds(&stretched, SERIAL, "9c", &key.public, NOW));
    }

    #[test]
    fn record_nobody_signed_does_not_hold() {
        let key = key();
        for signature in ["", "AAAA", "not base64 at all", "SHA256:abc"] {
            let written = Record {
                until: until(NOW, 90),
                signature: signature.to_string(),
            };
            assert!(
                !holds(&written, SERIAL, "9c", &key.public, NOW),
                "{signature}"
            );
        }
        // A signature of the key, but over something else.
        let other = record(until(NOW, 90), &key.sign(b"a login somewhere")).unwrap();
        assert!(!holds(&other, SERIAL, "9c", &key.public, NOW));
        // A signature of another key over the right words.
        let foreign = self::key().sign(&message(SERIAL, "9c", &key.public, until(NOW, 90)));
        let foreign = record(until(NOW, 90), &foreign).unwrap();
        assert!(!holds(&foreign, SERIAL, "9c", &key.public, NOW));
    }

    #[test]
    fn what_is_signed_starts_with_the_words_no_client_gets_signed() {
        let key = key();
        let signed = message(SERIAL, "9c", &key.public, until(NOW, 90));
        assert!(is_consent(&signed));
        assert_eq!(
            String::from_utf8(signed).unwrap(),
            format!(
                "yubihelper-consent-v1\nno-touch\nyubikey 12345678\nslot 9c\nkey {}\nuntil {}\n",
                key.public.fingerprint(HashAlg::Sha256),
                NOW + 90 * DAY
            )
        );
        // What clients do ask to be signed.
        assert!(!is_consent(b"SSHSIG\0\0\0\x01"));
        assert!(!is_consent(b"\0\0\0\x20session id"));
        assert!(!is_consent(b""));
    }

    #[test]
    fn word_is_given_for_whole_days_and_for_one_at_least() {
        assert_eq!(until(NOW, 90), NOW + 90 * DAY);
        assert_eq!(until(NOW, 1), NOW + DAY);
        assert_eq!(until(NOW, 0), NOW + DAY);
        assert_eq!(until(u64::MAX - 5, 90), u64::MAX);
    }

    #[test]
    fn record_signed_by_an_ed25519_key_holds() {
        use signature::Signer as _;

        let private =
            ssh_key::PrivateKey::random(&mut rand::rngs::OsRng, ssh_key::Algorithm::Ed25519)
                .unwrap();
        let public = private.public_key().key_data().clone();
        let end = until(NOW, 90);
        // Such a key signs the words themselves, and answers with 64 bytes.
        let words = message(SERIAL, "9a", &public, end);
        let input = sign_input(&public, &words, FLAGS).unwrap();
        assert_eq!(input, words);
        let answer: Signature = private.try_sign(&input).unwrap();
        let signed = ssh_signature(&public, FLAGS, answer.as_bytes()).unwrap();
        let given = record(end, &signed).unwrap();

        assert!(holds(&given, SERIAL, "9a", &public, NOW));
        assert!(!holds(&given, SERIAL, "9c", &public, NOW));
        assert!(!holds(&given, SERIAL, "9a", &public, end));
    }
}
