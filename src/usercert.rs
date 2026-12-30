//! SSH user certificates for the keys of the token.
//!
//! A certificate is a file next to the user's keys, `~/.ssh/NAME-cert.pub`,
//! that an authority issued for a public key. `ssh-add` hands such a file to
//! the agent together with the private key. The keys of the token are never
//! added that way, so the agent looks for their certificates itself.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ssh_agent_lib::ssh_encoding::Encode;
use ssh_agent_lib::ssh_encoding::base64::{Base64, Encoding};
use ssh_key::public::KeyData;

use crate::cert::{self, Certificate};
use crate::prompt::Validity;
use crate::request;

/// What ends the name of a certificate file, as `ssh` and `ssh-add` expect.
const FILE_SUFFIX: &str = "-cert.pub";
/// A certificate is a few kilobytes; a larger file is something else.
const MAX_FILE_LEN: u64 = 64 * 1024;
/// How many files of a directory are read at most.
const MAX_FILES: usize = 64;

#[derive(Clone, Debug)]
pub struct UserCertificate {
    /// The certificate as agents exchange it.
    pub blob: Vec<u8>,
    /// The key the certificate is issued for.
    pub public_key: KeyData,
    /// The name the authority gave the certificate.
    pub key_id: String,
    /// The user names the certificate lets its holder log in as.
    pub principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
}

impl UserCertificate {
    /// Parses the wire encoding; `None` if it is not a user certificate.
    pub fn decode(blob: &[u8]) -> Option<Self> {
        let certificate = Certificate::decode(blob)?;
        (certificate.cert_type == cert::TYPE_USER).then(|| Self {
            blob: blob.to_vec(),
            public_key: certificate.public_key,
            key_id: certificate.key_id,
            principals: certificate.principals,
            valid_after: certificate.valid_after,
            valid_before: certificate.valid_before,
        })
    }

    /// Whether the certificate is within its validity period at `now`, in
    /// seconds of the Unix epoch.
    pub fn is_current_at(&self, now: u64) -> bool {
        self.valid_after <= now && now < self.valid_before
    }

    /// Where `now`, in seconds of the Unix epoch, stands in the period
    /// the certificate is good for. The latest moment there is stands for
    /// "no end", which is what `ssh-keygen` issues by default.
    pub fn validity_at(&self, now: u64) -> Validity {
        let span = |from: u64, to: u64| Duration::from_secs(to - from);
        if now < self.valid_after {
            Validity::NotYet(span(now, self.valid_after))
        } else if now >= self.valid_before {
            Validity::Expired(span(self.valid_before, now))
        } else if self.valid_before == u64::MAX {
            Validity::Unlimited
        } else {
            Validity::Left(span(now, self.valid_before))
        }
    }

    /// Where the clock of this machine stands in that period.
    pub fn validity(&self) -> Validity {
        self.validity_at(now())
    }

    /// Whether the certificate is within its validity period now. A server
    /// refuses one that is not, so offering it only wastes an attempt.
    pub fn is_current(&self) -> bool {
        self.is_current_at(now())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The user certificate that the login in `data` presents to the server,
/// when a signature of `signer` is what makes it count. `signer` is the key
/// the client asks the agent to sign with, as it goes over the wire: the
/// key the certificate is for, or the certificate itself.
///
/// `ssh` names the key even when it logs in with a certificate, so the
/// certificate is taken from the data that is signed.
pub fn presented(data: &[u8], signer: &[u8]) -> Option<UserCertificate> {
    let presented = request::login_key(data)?;
    let certificate = UserCertificate::decode(presented)?;
    let mut key = Vec::new();
    certificate.public_key.encode(&mut key).ok()?;
    (signer == key || signer == presented).then_some(certificate)
}

/// The user certificates in the files `*-cert.pub` of `directory`, each
/// with its file, in the order of the file names. A file that is not a
/// certificate is passed over.
pub fn in_directory(directory: &Path) -> Vec<(PathBuf, UserCertificate)> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(e) => {
            log::debug!("certificates in {}: {e}", directory.display());
            return Vec::new();
        }
    };
    let mut paths: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(FILE_SUFFIX))
        })
        .collect();
    paths.sort();
    paths.truncate(MAX_FILES);
    paths
        .iter()
        .filter_map(|path| {
            let certificate = read(path);
            if certificate.is_none() {
                log::debug!("{} is not a user certificate", path.display());
            }
            Some((path.clone(), certificate?))
        })
        .collect()
}

fn read(path: &Path) -> Option<UserCertificate> {
    // A file, not whatever the name leads to: reading a pipe would block.
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_FILE_LEN + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_FILE_LEN {
        return None;
    }
    from_text(&text)
}

/// A certificate from the text of its file: the algorithm, the certificate
/// in base64 and, optionally, a comment.
fn from_text(text: &str) -> Option<UserCertificate> {
    let mut fields = text.split_whitespace();
    let algorithm = fields.next()?;
    if !cert::is_certificate_algorithm(algorithm) {
        return None;
    }
    let blob = Base64::decode_vec(fields.next()?).ok()?;
    UserCertificate::decode(&blob)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn ssh_keygen(dir: &Path, args: &[&str]) {
        let status = Command::new("ssh-keygen")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("ssh-keygen runs");
        assert!(status.success(), "ssh-keygen {args:?}");
    }

    /// A directory with an authority, `ca`, and the keys `mine` and `other`.
    fn keys() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for name in ["ca", "mine", "other"] {
            ssh_keygen(dir.path(), &["-q", "-t", "ecdsa", "-N", "", "-f", name]);
        }
        dir
    }

    /// Has the authority issue a certificate for the key `name`.
    fn issue(dir: &Path, name: &str, extra: &[&str]) -> String {
        let mut args = vec!["-q", "-s", "ca", "-I", "issued by the test"];
        args.extend_from_slice(extra);
        let key = format!("{name}.pub");
        args.push(&key);
        ssh_keygen(dir, &args);
        std::fs::read_to_string(dir.join(format!("{name}-cert.pub"))).unwrap()
    }

    fn public_key(dir: &Path, name: &str) -> KeyData {
        ssh_key::PublicKey::read_openssh_file(&dir.join(format!("{name}.pub")))
            .unwrap()
            .key_data()
            .clone()
    }

    fn blob(key: &KeyData) -> Vec<u8> {
        let mut out = Vec::new();
        key.encode(&mut out).unwrap();
        out
    }

    /// What `ssh` has the agent sign for a login that presents `key`.
    fn login(key: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        b"session-id".as_slice().encode(&mut out).unwrap();
        out.push(50);
        "alice".encode(&mut out).unwrap();
        "ssh-connection".encode(&mut out).unwrap();
        "publickey".encode(&mut out).unwrap();
        out.push(1);
        "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            .encode(&mut out)
            .unwrap();
        key.encode(&mut out).unwrap();
        out
    }

    #[test]
    fn file_of_a_user_certificate_gives_its_key_name_and_principals() {
        let dir = keys();
        let text = issue(dir.path(), "mine", &["-n", "alice,root", "-V", "+1h"]);

        let certificate = from_text(&text).expect("a user certificate");

        assert_eq!(certificate.public_key, public_key(dir.path(), "mine"));
        assert_eq!(certificate.key_id, "issued by the test");
        assert_eq!(certificate.principals, ["alice", "root"]);
        assert!(certificate.is_current());
    }

    #[test]
    fn host_certificate_is_not_a_user_certificate() {
        let dir = keys();
        let text = issue(dir.path(), "mine", &["-h", "-n", "db.example.com"]);
        assert!(from_text(&text).is_none());
    }

    #[test]
    fn public_key_is_not_a_certificate() {
        let dir = keys();
        let text = std::fs::read_to_string(dir.path().join("mine.pub")).unwrap();
        assert!(from_text(&text).is_none());
        assert!(from_text("").is_none());
        assert!(from_text("ecdsa-sha2-nistp256-cert-v01@openssh.com not-base64!").is_none());
    }

    /// The period starts with its first second and ends before its last,
    /// as PROTOCOL.certkeys of OpenSSH defines it.
    #[test]
    fn period_includes_its_start_and_excludes_its_end() {
        let dir = keys();
        let text = issue(dir.path(), "mine", &["-n", "alice"]);
        let certificate = UserCertificate {
            valid_after: 1000,
            valid_before: 2000,
            ..from_text(&text).unwrap()
        };
        assert!(!certificate.is_current_at(999));
        assert!(certificate.is_current_at(1000));
        assert!(certificate.is_current_at(1999));
        assert!(!certificate.is_current_at(2000));
    }

    #[test]
    fn certificate_without_an_end_is_current() {
        let dir = keys();
        let text = issue(dir.path(), "mine", &["-n", "alice"]);
        assert!(from_text(&text).unwrap().is_current());
    }

    #[test]
    fn login_presents_the_certificate_of_the_key_that_signs() {
        let dir = keys();
        let certificate = from_text(&issue(dir.path(), "mine", &["-n", "alice"])).unwrap();
        let data = login(&certificate.blob);
        let mine = blob(&public_key(dir.path(), "mine"));

        let found = presented(&data, &mine).expect("the certificate of the key");
        assert_eq!(found.key_id, "issued by the test");
        assert_eq!(found.principals, ["alice"]);
        // A client may name the certificate where `ssh` names the key.
        assert!(presented(&data, &certificate.blob).is_some());
    }

    /// The dialog must not credit a key with a certificate that is not its
    /// own: the client chooses what the data says.
    #[test]
    fn certificate_of_another_key_is_not_presented_by_this_one() {
        let dir = keys();
        let certificate = from_text(&issue(dir.path(), "other", &["-n", "alice"])).unwrap();
        let data = login(&certificate.blob);
        let mine = blob(&public_key(dir.path(), "mine"));
        assert!(presented(&data, &mine).is_none());
    }

    #[test]
    fn login_with_a_plain_key_presents_no_certificate() {
        let dir = keys();
        let mine = blob(&public_key(dir.path(), "mine"));
        assert!(presented(&login(&mine), &mine).is_none());
        assert!(presented(b"SSHSIG and what follows", &mine).is_none());
    }

    fn valid(valid_after: u64, valid_before: u64) -> UserCertificate {
        UserCertificate {
            blob: Vec::new(),
            public_key: public_key(keys().path(), "mine"),
            key_id: String::new(),
            principals: Vec::new(),
            valid_after,
            valid_before,
        }
    }

    #[test]
    fn validity_says_how_long_is_left_or_how_long_ago_it_ended() {
        let certificate = valid(1000, 2000);
        let secs = Duration::from_secs;
        assert_eq!(certificate.validity_at(400), Validity::NotYet(secs(600)));
        assert_eq!(certificate.validity_at(1000), Validity::Left(secs(1000)));
        assert_eq!(certificate.validity_at(1999), Validity::Left(secs(1)));
        // The end itself is outside the period, as for a server.
        assert_eq!(certificate.validity_at(2000), Validity::Expired(secs(0)));
        assert_eq!(certificate.validity_at(5600), Validity::Expired(secs(3600)));
    }

    #[test]
    fn certificate_without_an_end_is_unlimited_once_it_has_started() {
        let certificate = valid(1000, u64::MAX);
        assert_eq!(certificate.validity_at(1000), Validity::Unlimited);
        assert_eq!(certificate.validity_at(u64::MAX - 1), Validity::Unlimited);
        assert_eq!(
            certificate.validity_at(940),
            Validity::NotYet(Duration::from_secs(60))
        );
    }

    #[test]
    fn validity_agrees_with_whether_a_server_would_take_the_certificate() {
        let certificate = valid(1000, 2000);
        for now in [0, 999, 1000, 1500, 1999, 2000, 9000] {
            assert_eq!(
                certificate.validity_at(now).is_out_of_date(),
                !certificate.is_current_at(now),
                "{now}"
            );
        }
    }

    #[test]
    fn certificates_of_a_directory_come_with_their_files() {
        let dir = keys();
        issue(dir.path(), "mine", &["-n", "alice"]);
        std::fs::write(dir.path().join("notes-cert.pub"), "not a certificate").unwrap();

        let found = in_directory(dir.path());

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, dir.path().join("mine-cert.pub"));
        assert_eq!(found[0].1.principals, ["alice"]);
    }
}
