//! Conversions between what SSH asks for and what a PIV applet computes.
//!
//! The applet performs raw private key operations: for RSA it takes a full
//! padded block, for ECDSA a digest, and returns a raw or DER encoded result.
//! An Ed25519 key takes the message itself: the hash is part of how it signs.

use sha2::{Digest, Sha256, Sha384, Sha512};
use ssh_agent_lib::ssh_encoding::Encode;
use ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, RsaPublicKey};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, Mpint, Signature};

use super::TokenError;
use super::card::MAX_SIGN_INPUT;

/// SSH agent protocol signature flags.
pub const SSH_AGENT_RSA_SHA2_256: u32 = 2;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 4;

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
/// RFC 8410.
const OID_ED25519: &str = "1.3.101.112";

/// DER prefixes of `DigestInfo` for PKCS#1 v1.5 signatures (RFC 8017, section 9.2).
const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DIGEST_INFO_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn unsupported(what: impl Into<String>) -> TokenError {
    TokenError::Unsupported(what.into())
}

fn rsa_hash(flags: u32) -> Result<HashAlg, TokenError> {
    if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        Ok(HashAlg::Sha512)
    } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
        Ok(HashAlg::Sha256)
    } else {
        Err(unsupported("RSA signature with SHA-1 (ssh-rsa)"))
    }
}

/// Size of the RSA modulus in bytes.
pub fn rsa_modulus_len(key: &RsaPublicKey) -> Result<usize, TokenError> {
    key.n
        .as_positive_bytes()
        .map(<[u8]>::len)
        .ok_or_else(|| unsupported("malformed RSA modulus"))
}

/// Builds the block handed to the applet for signing `data`.
pub fn sign_input(key: &KeyData, data: &[u8], flags: u32) -> Result<Vec<u8>, TokenError> {
    match key {
        KeyData::Rsa(rsa) => {
            let (prefix, digest) = match rsa_hash(flags)? {
                HashAlg::Sha512 => (DIGEST_INFO_SHA512, Sha512::digest(data).to_vec()),
                _ => (DIGEST_INFO_SHA256, Sha256::digest(data).to_vec()),
            };
            let k = rsa_modulus_len(rsa)?;
            let t_len = prefix.len() + digest.len();
            // EM = 0x00 || 0x01 || PS || 0x00 || T, with at least 8 bytes of PS.
            if k < t_len + 11 {
                return Err(unsupported("RSA key too short for the digest"));
            }
            let mut em = Vec::with_capacity(k);
            em.extend_from_slice(&[0x00, 0x01]);
            em.resize(k - t_len - 1, 0xff);
            em.push(0x00);
            em.extend_from_slice(prefix);
            em.extend_from_slice(&digest);
            Ok(em)
        }
        KeyData::Ecdsa(EcdsaPublicKey::NistP256(_)) => Ok(Sha256::digest(data).to_vec()),
        KeyData::Ecdsa(EcdsaPublicKey::NistP384(_)) => Ok(Sha384::digest(data).to_vec()),
        // Said here, before the user is asked for a PIN or a touch: the
        // applet takes no more than this.
        KeyData::Ed25519(_) if data.len() > MAX_SIGN_INPUT => Err(unsupported(format!(
            "{} bytes to sign with an Ed25519 key, which takes {MAX_SIGN_INPUT} on a YubiKey",
            data.len()
        ))),
        KeyData::Ed25519(_) => Ok(data.to_vec()),
        other => Err(unsupported(format!("key type {}", other.algorithm()))),
    }
}

/// Wraps the applet's answer into an SSH signature.
pub fn ssh_signature(key: &KeyData, flags: u32, raw: &[u8]) -> Result<Signature, TokenError> {
    let (algorithm, blob) = match key {
        KeyData::Rsa(_) => (
            Algorithm::Rsa {
                hash: Some(rsa_hash(flags)?),
            },
            raw.to_vec(),
        ),
        KeyData::Ecdsa(ec) => {
            let curve = match ec {
                EcdsaPublicKey::NistP256(_) => EcdsaCurve::NistP256,
                EcdsaPublicKey::NistP384(_) => EcdsaCurve::NistP384,
                _ => return Err(unsupported("ECDSA curve")),
            };
            let (r, s) = der_two_integers(raw)
                .ok_or_else(|| TokenError::Device("malformed ECDSA signature".into()))?;
            let mut blob = Vec::new();
            for part in [r, s] {
                Mpint::from_positive_bytes(part)
                    .and_then(|m| m.encode(&mut blob).map_err(Into::into))
                    .map_err(|e| TokenError::Device(format!("ECDSA signature: {e}")))?;
            }
            (Algorithm::Ecdsa { curve }, blob)
        }
        KeyData::Ed25519(_) if raw.len() != 64 => {
            return Err(TokenError::Device("malformed Ed25519 signature".into()));
        }
        KeyData::Ed25519(_) => (Algorithm::Ed25519, raw.to_vec()),
        other => return Err(unsupported(format!("key type {}", other.algorithm()))),
    };
    Signature::new(algorithm, blob).map_err(|e| TokenError::Device(format!("signature: {e}")))
}

/// Converts the public key of an X.509 certificate into an SSH public key.
///
/// `oid` is the dotted algorithm identifier, `bits` the content of the
/// `subjectPublicKey` bit string.
pub fn key_from_spki(oid: &str, bits: &[u8]) -> Result<KeyData, TokenError> {
    match oid {
        OID_RSA_ENCRYPTION => {
            let (n, e) =
                der_two_integers(bits).ok_or_else(|| unsupported("malformed RSA public key"))?;
            let n = Mpint::from_positive_bytes(n);
            let e = Mpint::from_positive_bytes(e);
            match (n, e) {
                (Ok(n), Ok(e)) => Ok(KeyData::Rsa(RsaPublicKey { e, n })),
                _ => Err(unsupported("malformed RSA public key")),
            }
        }
        OID_EC_PUBLIC_KEY => match EcdsaPublicKey::from_sec1_bytes(bits) {
            Ok(key @ (EcdsaPublicKey::NistP256(_) | EcdsaPublicKey::NistP384(_))) => {
                Ok(KeyData::Ecdsa(key))
            }
            _ => Err(unsupported("EC public key on an unsupported curve")),
        },
        OID_ED25519 => <[u8; 32]>::try_from(bits)
            .map(|key| KeyData::Ed25519(Ed25519PublicKey(key)))
            .map_err(|_| unsupported("malformed Ed25519 public key")),
        other => Err(unsupported(format!("public key algorithm {other}"))),
    }
}

/// Parses `SEQUENCE { INTEGER, INTEGER }`, the shape of both an RSA public
/// key and an ECDSA signature. Returns the raw contents of the two integers.
fn der_two_integers(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (seq, rest) = der_tlv(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (a, seq) = der_tlv(seq, 0x02)?;
    let (b, seq) = der_tlv(seq, 0x02)?;
    seq.is_empty().then_some((a, b))
}

/// Reads one definite-length TLV with the expected tag; returns (value, rest).
fn der_tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&t, input) = input.split_first()?;
    if t != tag {
        return None;
    }
    let (&first, input) = input.split_first()?;
    let (len, input) = if first < 0x80 {
        (first as usize, input)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < n {
            return None;
        }
        let len = input[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, &input[n..])
    };
    (input.len() >= len).then(|| input.split_at(len))
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::pkcs8::EncodePublicKey;
    use rsa::traits::PublicKeyParts;
    use signature::Verifier;

    use super::*;

    /// Software stand-in for the applet's raw RSA operation.
    fn rsa_raw(key: &rsa::RsaPrivateKey, block: &[u8]) -> Vec<u8> {
        let c = rsa::BigUint::from_bytes_be(block);
        let m = rsa::hazmat::rsa_decrypt_and_check(key, None::<&mut rand::rngs::OsRng>, &c)
            .expect("raw RSA operation");
        let mut out = m.to_bytes_be();
        while out.len() < key.size() {
            out.insert(0, 0);
        }
        out
    }

    fn spki_parts(der: &[u8]) -> (String, Vec<u8>) {
        // SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }
        let (seq, _) = der_tlv(der, 0x30).unwrap();
        let (alg, rest) = der_tlv(seq, 0x30).unwrap();
        let (oid, _) = der_tlv(alg, 0x06).unwrap();
        let (bits, _) = der_tlv(rest, 0x03).unwrap();
        let oid = match oid {
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => OID_RSA_ENCRYPTION,
            [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => OID_EC_PUBLIC_KEY,
            other => panic!("unexpected OID {other:x?}"),
        };
        (oid.to_string(), bits[1..].to_vec())
    }

    #[test]
    fn rsa_signatures_verify() {
        let private = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let der = private.to_public_key().to_public_key_der().unwrap();
        let (oid, bits) = spki_parts(der.as_bytes());
        let key = key_from_spki(&oid, &bits).unwrap();

        for flags in [SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512] {
            let data = b"data to sign";
            let block = sign_input(&key, data, flags).unwrap();
            assert_eq!(block.len(), 256);
            let signature = ssh_signature(&key, flags, &rsa_raw(&private, &block)).unwrap();
            key.verify(data, &signature).expect("signature verifies");
            assert!(key.verify(b"other data", &signature).is_err());
        }
    }

    #[test]
    fn rsa_sha1_is_refused() {
        let private = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let der = private.to_public_key().to_public_key_der().unwrap();
        let (oid, bits) = spki_parts(der.as_bytes());
        let key = key_from_spki(&oid, &bits).unwrap();
        assert!(matches!(
            sign_input(&key, b"data", 0),
            Err(TokenError::Unsupported(_))
        ));
    }

    #[test]
    fn p256_signatures_verify() {
        let private = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let der = private.verifying_key().to_public_key_der().unwrap();
        let (oid, bits) = spki_parts(der.as_bytes());
        let key = key_from_spki(&oid, &bits).unwrap();
        assert_eq!(key.algorithm().as_str(), "ecdsa-sha2-nistp256");

        // Repeat: the DER length of r and s varies with their leading bits.
        for i in 0..32u8 {
            let data = [i; 40];
            let digest = sign_input(&key, &data, 0).unwrap();
            let raw: p256::ecdsa::Signature = private.sign_prehash(&digest).unwrap();
            let signature = ssh_signature(&key, 0, raw.to_der().as_bytes()).unwrap();
            key.verify(&data, &signature).expect("signature verifies");
        }
    }

    #[test]
    fn p384_signatures_verify() {
        use p384::ecdsa::signature::hazmat::PrehashSigner as _;
        use p384::pkcs8::EncodePublicKey as _;

        let private = p384::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let der = private.verifying_key().to_public_key_der().unwrap();
        let (oid, bits) = spki_parts(der.as_bytes());
        let key = key_from_spki(&oid, &bits).unwrap();
        assert_eq!(key.algorithm().as_str(), "ecdsa-sha2-nistp384");

        let data = b"data to sign";
        let digest = sign_input(&key, data, 0).unwrap();
        let raw: p384::ecdsa::Signature = private.sign_prehash(&digest).unwrap();
        let signature = ssh_signature(&key, 0, raw.to_der().as_bytes()).unwrap();
        key.verify(data, &signature).expect("signature verifies");
    }

    #[test]
    fn der_rejects_garbage() {
        assert!(der_two_integers(&[]).is_none());
        assert!(der_two_integers(&[0x30, 0x02, 0x02, 0x00]).is_none());
        assert!(
            der_two_integers(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0xff]).is_none()
        );
        assert_eq!(
            der_two_integers(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]),
            Some((&[1u8][..], &[2u8][..]))
        );
    }

    #[test]
    fn unknown_public_key_algorithm_is_refused() {
        // X25519: a key that agrees on secrets and signs nothing.
        assert!(matches!(
            key_from_spki("1.3.101.110", &[0; 32]),
            Err(TokenError::Unsupported(_))
        ));
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// The second test of RFC 8032, section 7.1: a message of one byte.
    const RFC_8032_PUBLIC: &str =
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const RFC_8032_MESSAGE: &[u8] = &[0x72];
    const RFC_8032_SIGNATURE: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    #[test]
    fn ed25519_key_of_a_certificate_is_the_ssh_key() {
        use ssh_agent_lib::ssh_encoding::base64::{Base64, Encoding};

        // The public key of RFC 8410, section 10.1, as a certificate has it.
        let der =
            Base64::decode_vec("MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=")
                .unwrap();
        let (seq, _) = der_tlv(&der, 0x30).unwrap();
        let (alg, rest) = der_tlv(seq, 0x30).unwrap();
        let (oid, _) = der_tlv(alg, 0x06).unwrap();
        // 1.3.101.112
        assert_eq!(oid, [0x2b, 0x65, 0x70]);
        let (bits, _) = der_tlv(rest, 0x03).unwrap();

        let key = key_from_spki("1.3.101.112", &bits[1..]).unwrap();
        assert_eq!(key.algorithm().as_str(), "ssh-ed25519");
        // An SSH key of this kind is its name and the 32 bytes (RFC 8709).
        let mut blob = Vec::new();
        key.encode(&mut blob).unwrap();
        let mut expected = vec![0, 0, 0, 11];
        expected.extend_from_slice(b"ssh-ed25519");
        expected.extend_from_slice(&[0, 0, 0, 32]);
        expected.extend_from_slice(&hex(
            "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
        ));
        assert_eq!(blob, expected);
    }

    #[test]
    fn ed25519_key_of_another_length_is_refused() {
        for len in [0, 31, 33, 64] {
            assert!(
                matches!(
                    key_from_spki("1.3.101.112", &vec![0; len]),
                    Err(TokenError::Unsupported(_))
                ),
                "{len}"
            );
        }
    }

    #[test]
    fn ed25519_key_signs_the_message_itself() {
        let key = key_from_spki("1.3.101.112", &hex(RFC_8032_PUBLIC)).unwrap();
        // No digest and no padding, whatever the flags: they are for RSA.
        for flags in [0, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512] {
            assert_eq!(
                sign_input(&key, RFC_8032_MESSAGE, flags).unwrap(),
                RFC_8032_MESSAGE
            );
            // What the key answers is the signature as SSH carries it.
            let signature = ssh_signature(&key, flags, &hex(RFC_8032_SIGNATURE)).unwrap();
            assert_eq!(signature.algorithm().as_str(), "ssh-ed25519");
            key.verify(RFC_8032_MESSAGE, &signature)
                .expect("signature verifies");
            assert!(key.verify(b"other data", &signature).is_err());
        }
    }

    #[test]
    fn ed25519_answer_that_is_no_signature_is_refused() {
        let key = key_from_spki("1.3.101.112", &hex(RFC_8032_PUBLIC)).unwrap();
        let signature = hex(RFC_8032_SIGNATURE);
        for raw in [&signature[..63], &[&signature[..], &[0]].concat(), &[]] {
            assert!(
                matches!(ssh_signature(&key, 0, raw), Err(TokenError::Device(_))),
                "{} bytes",
                raw.len()
            );
        }
    }

    #[test]
    fn ed25519_message_longer_than_the_card_takes_is_refused() {
        let key = key_from_spki("1.3.101.112", &hex(RFC_8032_PUBLIC)).unwrap();
        // The applet gathers a command in 3072 bytes, of which the headers
        // around the message take 10.
        assert_eq!(sign_input(&key, &[7; 3062], 0).unwrap(), [7; 3062]);
        assert!(matches!(
            sign_input(&key, &[7; 3063], 0),
            Err(TokenError::Unsupported(_))
        ));
        // A digest is signed for the other key types: they take any length.
        let p256 = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let point = p256.verifying_key().to_encoded_point(false);
        let p256 = key_from_spki(OID_EC_PUBLIC_KEY, point.as_bytes()).unwrap();
        assert_eq!(sign_input(&p256, &[7; 100_000], 0).unwrap().len(), 32);
    }

    /// A key made by `ssh-keygen`: a key this long takes this library, as
    /// the tests build it, a quarter of a minute.
    fn generated_rsa_key(bits: usize) -> rsa::RsaPrivateKey {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        let made = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "rsa", "-N", "", "-b", &bits.to_string(), "-f"])
            .arg(&file)
            .status()
            .expect("running ssh-keygen");
        assert!(made.success());
        let key = ssh_key::PrivateKey::read_openssh_file(&file).unwrap();
        let pair = key.key_data().rsa().unwrap();
        let number = |part: &Mpint| rsa::BigUint::from_bytes_be(part.as_positive_bytes().unwrap());
        rsa::RsaPrivateKey::from_components(
            number(&pair.public.n),
            number(&pair.public.e),
            number(&pair.private.d),
            vec![number(&pair.private.p), number(&pair.private.q)],
        )
        .unwrap()
    }

    #[test]
    fn rsa_3072_and_4096_signatures_verify() {
        for (bits, bytes) in [(3072, 384), (4096, 512)] {
            let private = generated_rsa_key(bits);
            let der = private.to_public_key().to_public_key_der().unwrap();
            let (oid, spki) = spki_parts(der.as_bytes());
            let key = key_from_spki(&oid, &spki).unwrap();
            assert_eq!(rsa_modulus_len(key.rsa().unwrap()).unwrap(), bytes);

            for flags in [SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512] {
                let data = b"data to sign";
                // The block is as long as the modulus.
                let block = sign_input(&key, data, flags).unwrap();
                assert_eq!(block.len(), bytes);
                let signature = ssh_signature(&key, flags, &rsa_raw(&private, &block)).unwrap();
                key.verify(data, &signature).expect("signature verifies");
                assert!(key.verify(b"other data", &signature).is_err());
            }
        }
    }
}
