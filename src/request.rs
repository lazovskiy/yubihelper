//! What a signature request is for, recovered from the bytes being signed.
//!
//! Unlike the client's command line, these bytes cannot be faked: the
//! signature only works for the user, session and host they name.

use signature::Verifier;
use ssh_agent_lib::ssh_encoding::Decode;
use ssh_key::Signature;
use ssh_key::public::KeyData;

use crate::hostcert::{self, HostCertificate};
use crate::wire;

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
const METHOD_PUBLICKEY: &str = "publickey";
const METHOD_HOSTBOUND: &str = "publickey-hostbound-v00@openssh.com";

/// A server host key as the server presented it: a plain key or a certificate.
#[derive(Clone, Debug)]
pub struct HostKey {
    /// The wire encoding; two host keys are the same when these are equal.
    pub blob: Vec<u8>,
    pub identity: HostIdentity,
}

#[derive(Clone, Debug)]
pub enum HostIdentity {
    Key(KeyData),
    Certificate(Box<HostCertificate>),
}

impl PartialEq for HostKey {
    fn eq(&self, other: &Self) -> bool {
        self.blob == other.blob
    }
}

impl HostKey {
    pub fn decode(blob: &[u8]) -> Option<Self> {
        let algorithm = String::decode(&mut &blob[..]).ok()?;
        let identity = if hostcert::is_certificate_algorithm(&algorithm) {
            HostIdentity::Certificate(Box::new(HostCertificate::decode(blob)?))
        } else {
            let reader = &mut &blob[..];
            let key = KeyData::decode(reader).ok()?;
            if !reader.is_empty() {
                return None;
            }
            HostIdentity::Key(key)
        };
        Some(Self {
            blob: blob.to_vec(),
            identity,
        })
    }

    /// The key the server proves possession of.
    pub fn public_key(&self) -> &KeyData {
        match &self.identity {
            HostIdentity::Key(key) => key,
            HostIdentity::Certificate(certificate) => &certificate.public_key,
        }
    }
}

/// A `session-bind@openssh.com` announcement: the client says which server
/// and session its connection belongs to, and the server's signature over the
/// session id proves that this server took part in that session.
#[derive(Clone, Debug)]
pub struct Bind {
    pub host: HostKey,
    pub session_id: Vec<u8>,
    pub is_forwarding: bool,
}

impl Bind {
    /// Parses the extension payload and checks the server's signature.
    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let malformed = |what: &str| format!("malformed {what}");
        let reader = &mut &payload[..];
        let blob = Vec::<u8>::decode(reader).map_err(|_| malformed("host key"))?;
        let session_id = Vec::<u8>::decode(reader).map_err(|_| malformed("session id"))?;
        let signature = Vec::<u8>::decode(reader).map_err(|_| malformed("signature"))?;
        let is_forwarding = u8::decode(reader).map_err(|_| malformed("forwarding flag"))? != 0;
        if !reader.is_empty() {
            return Err(malformed("trailer"));
        }
        let host = HostKey::decode(&blob).ok_or_else(|| malformed("host key"))?;
        let signature =
            Signature::try_from(signature.as_slice()).map_err(|_| malformed("signature"))?;
        host.public_key()
            .verify(&session_id, &signature)
            .map_err(|_| "the server signature does not match the session".to_string())?;
        Ok(Self {
            host,
            session_id,
            is_forwarding,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Purpose {
    /// Login to an SSH server.
    UserAuth {
        user: String,
        session_id: Vec<u8>,
        /// Server host key, present when the client used the host-bound method.
        host_key: Option<HostKey>,
    },
    /// Detached signature made by `ssh-keygen -Y sign`, for example a git commit.
    SshSig { namespace: String },
    /// Anything else.
    Unknown,
}

pub fn purpose(data: &[u8]) -> Purpose {
    if let Some(rest) = data.strip_prefix(SSHSIG_MAGIC) {
        let mut reader = rest;
        return match String::decode(&mut reader) {
            Ok(namespace) => Purpose::SshSig { namespace },
            Err(_) => Purpose::Unknown,
        };
    }
    user_auth(data).unwrap_or(Purpose::Unknown)
}

/// The public key a login presents to the server: a key or a certificate,
/// as it goes over the wire. `None` if the data is not a login.
pub fn login_key(data: &[u8]) -> Option<&[u8]> {
    let mut reader = data;
    let _session_id = wire::take_string(&mut reader)?;
    let (&SSH_MSG_USERAUTH_REQUEST, mut reader) = reader.split_first()? else {
        return None;
    };
    let _user = wire::take_string(&mut reader)?;
    let _service = wire::take_string(&mut reader)?;
    let method = wire::take_string(&mut reader)?;
    if method != METHOD_PUBLICKEY.as_bytes() && method != METHOD_HOSTBOUND.as_bytes() {
        return None;
    }
    let (_has_signature, mut reader) = reader.split_first()?;
    let _algorithm = wire::take_string(&mut reader)?;
    wire::take_string(&mut reader)
}

fn user_auth(data: &[u8]) -> Option<Purpose> {
    let reader = &mut &data[..];
    let session_id = Vec::<u8>::decode(reader).ok()?;
    if u8::decode(reader).ok()? != SSH_MSG_USERAUTH_REQUEST {
        return None;
    }
    let user = String::decode(reader).ok()?;
    let _service = String::decode(reader).ok()?;
    let method = String::decode(reader).ok()?;
    if method != METHOD_PUBLICKEY && method != METHOD_HOSTBOUND {
        return None;
    }
    let _has_signature = u8::decode(reader).ok()?;
    let _algorithm = String::decode(reader).ok()?;
    let _public_key = Vec::<u8>::decode(reader).ok()?;
    let host_key = if method == METHOD_HOSTBOUND {
        let blob = Vec::<u8>::decode(reader).ok()?;
        Some(HostKey::decode(&blob)?)
    } else {
        None
    };
    reader.is_empty().then_some(Purpose::UserAuth {
        user,
        session_id,
        host_key,
    })
}

#[cfg(test)]
mod tests {
    use ssh_agent_lib::ssh_encoding::Encode;

    use super::*;

    const HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

    fn host_key() -> HostKey {
        let key = ssh_key::PublicKey::from_openssh(HOST_KEY).unwrap();
        let mut blob = Vec::new();
        key.key_data().encode(&mut blob).unwrap();
        HostKey::decode(&blob).unwrap()
    }

    fn auth_request(method: &str, host_key: Option<&HostKey>) -> Vec<u8> {
        let mut out = Vec::new();
        b"session-id".as_slice().encode(&mut out).unwrap();
        out.push(SSH_MSG_USERAUTH_REQUEST);
        "root".encode(&mut out).unwrap();
        "ssh-connection".encode(&mut out).unwrap();
        method.encode(&mut out).unwrap();
        out.push(1);
        "ssh-ed25519".encode(&mut out).unwrap();
        b"client-key-blob".as_slice().encode(&mut out).unwrap();
        if let Some(key) = host_key {
            key.blob.as_slice().encode(&mut out).unwrap();
        }
        out
    }

    #[test]
    fn plain_publickey_request() {
        assert_eq!(
            purpose(&auth_request(METHOD_PUBLICKEY, None)),
            Purpose::UserAuth {
                user: "root".into(),
                session_id: b"session-id".to_vec(),
                host_key: None,
            }
        );
    }

    #[test]
    fn hostbound_request_carries_the_host_key() {
        let key = host_key();
        assert_eq!(
            purpose(&auth_request(METHOD_HOSTBOUND, Some(&key))),
            Purpose::UserAuth {
                user: "root".into(),
                session_id: b"session-id".to_vec(),
                host_key: Some(key),
            }
        );
    }

    #[test]
    fn host_key_with_trailing_bytes_is_refused() {
        let mut blob = host_key().blob;
        blob.push(0);
        assert!(HostKey::decode(&blob).is_none());
        assert!(HostKey::decode(b"junk").is_none());
    }

    #[test]
    fn sshsig_namespace() {
        let mut data = SSHSIG_MAGIC.to_vec();
        "git".encode(&mut data).unwrap();
        data.extend_from_slice(&[0; 40]);
        assert_eq!(
            purpose(&data),
            Purpose::SshSig {
                namespace: "git".into()
            }
        );
    }

    #[test]
    fn other_data_is_unknown() {
        assert_eq!(purpose(b"just some bytes"), Purpose::Unknown);
        assert_eq!(purpose(&[]), Purpose::Unknown);
        // Trailing bytes after a well-formed request are not a login request.
        let mut data = auth_request(METHOD_PUBLICKEY, None);
        data.push(0);
        assert_eq!(purpose(&data), Purpose::Unknown);
        // Another authentication method.
        assert_eq!(purpose(&auth_request("password", None)), Purpose::Unknown);
    }
    #[test]
    fn login_names_the_key_it_presents() {
        for method in [METHOD_PUBLICKEY, METHOD_HOSTBOUND] {
            let key = host_key();
            let host = (method == METHOD_HOSTBOUND).then_some(&key);
            let data = auth_request(method, host);
            assert_eq!(login_key(&data), Some(&b"client-key-blob"[..]), "{method}");
        }
    }

    #[test]
    fn data_that_is_not_a_login_presents_no_key() {
        assert_eq!(login_key(&auth_request("password", None)), None);
        assert_eq!(login_key(b"SSHSIG and what follows"), None);
        assert_eq!(login_key(b""), None);
    }
}
