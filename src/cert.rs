//! OpenSSH certificates: the fields this program reads, for hosts and users.
//!
//! Parsed here rather than with `ssh_key::Certificate`: that type refuses a
//! certificate that is valid forever, which is what `ssh-keygen` issues by
//! default.

use ssh_agent_lib::ssh_encoding::{Decode, Encode};
use ssh_key::public::KeyData;

const CERT_SUFFIX: &str = "-cert-v01@openssh.com";
pub const TYPE_USER: u32 = 1;
pub const TYPE_HOST: u32 = 2;

#[derive(Clone, Debug)]
pub struct Certificate {
    /// The key the certificate is issued for.
    pub public_key: KeyData,
    /// The name the authority gave the certificate.
    pub key_id: String,
    /// [`TYPE_USER`] or [`TYPE_HOST`].
    pub cert_type: u32,
    /// The user or host names the certificate is issued for.
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub has_critical_options: bool,
    /// The key that signed the certificate, as it goes over the wire.
    pub authority: Vec<u8>,
    /// How much of the certificate the authority signed: all that precedes
    /// the signature.
    pub signed_len: usize,
    pub signature: Vec<u8>,
}

/// Whether a key algorithm name denotes a certificate.
pub fn is_certificate_algorithm(algorithm: &str) -> bool {
    algorithm.ends_with(CERT_SUFFIX)
}

impl Certificate {
    /// Parses the wire encoding of a certificate; `None` if it is malformed
    /// or of a key type this code does not know.
    pub fn decode(blob: &[u8]) -> Option<Self> {
        let reader = &mut &blob[..];
        let algorithm = String::decode(reader).ok()?;
        let plain_algorithm = algorithm.strip_suffix(CERT_SUFFIX)?;
        let _nonce = Vec::<u8>::decode(reader).ok()?;

        // The public key follows as the bare fields of its type; every field
        // of the types below is a length-prefixed string on the wire.
        let key_fields = match plain_algorithm {
            "ssh-ed25519" => 1,
            "ssh-rsa" => 2,
            name if name.starts_with("ecdsa-sha2-") => 2,
            _ => return None,
        };
        let mut key_blob = Vec::new();
        plain_algorithm.encode(&mut key_blob).ok()?;
        for _ in 0..key_fields {
            Vec::<u8>::decode(reader).ok()?.encode(&mut key_blob).ok()?;
        }
        let public_key = decode_key(&key_blob)?;

        let _serial = u64::decode(reader).ok()?;
        let cert_type = u32::decode(reader).ok()?;
        let key_id = Vec::<u8>::decode(reader).ok()?;
        let principals = {
            let packed = Vec::<u8>::decode(reader).ok()?;
            let packed = &mut &packed[..];
            let mut names = Vec::new();
            while !packed.is_empty() {
                names.push(String::decode(packed).ok()?);
            }
            names
        };
        let valid_after = u64::decode(reader).ok()?;
        let valid_before = u64::decode(reader).ok()?;
        let critical_options = Vec::<u8>::decode(reader).ok()?;
        let _extensions = Vec::<u8>::decode(reader).ok()?;
        let _reserved = Vec::<u8>::decode(reader).ok()?;
        let authority = Vec::<u8>::decode(reader).ok()?;

        let signed_len = blob.len() - reader.len();
        let signature = Vec::<u8>::decode(reader).ok()?;
        if !reader.is_empty() {
            return None;
        }

        Some(Self {
            public_key,
            key_id: String::from_utf8_lossy(&key_id).into_owned(),
            cert_type,
            principals,
            valid_after,
            valid_before,
            has_critical_options: !critical_options.is_empty(),
            authority,
            signed_len,
            signature,
        })
    }
}

/// A public key from its wire encoding, with nothing after it.
pub fn decode_key(blob: &[u8]) -> Option<KeyData> {
    let reader = &mut &blob[..];
    let key = KeyData::decode(reader).ok()?;
    reader.is_empty().then_some(key)
}
