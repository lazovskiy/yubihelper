//! The other agent: the one a client would talk to if this one had not
//! taken its place.
//!
//! `ssh` asks one agent. So that the keys that are not on the YubiKey stay
//! usable, this agent lists them after its own and passes on what is asked
//! about them. It never holds such a key: whatever keeps them, the agent of
//! the desktop or `ssh-agent`, goes on keeping them.

use std::ffi::OsString;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::task::spawn_blocking;

use crate::peer;
use crate::platform;
use crate::prompt::Dialog;
use crate::wire::MAX_MESSAGE_LEN;

/// Where a shell that took the start commands of this agent keeps the
/// agent it used before, for the programs it starts.
pub const FORMER_SOCKET_VARIABLE: &str = "FORMER_SSH_AUTH_SOCK";

/// How long the other agent is given to take a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Which agent the other keys come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The one the client would have used, see [`Upstream::candidates`].
    Auto,
    /// None: only the keys of the YubiKey are offered.
    Off,
    /// The one that listens here.
    Socket(PathBuf),
}

/// When the user is asked to allow the use of a key of the other agent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confirm {
    /// For every signature.
    #[default]
    Always,
    /// For a signature asked for through a forwarded agent connection.
    Forwarded,
    Never,
}

pub struct Upstream {
    pub source: Source,
    pub confirm: Confirm,
    /// Where this agent listens: it is not another agent to itself.
    pub own_socket: Option<PathBuf>,
    /// Where an agent is looked for when the client names none, see
    /// [`fallbacks`].
    pub fallbacks: Vec<PathBuf>,
    /// Shows the question and exits with 0 for a yes. `None`: there is no
    /// way to ask, and what needs asking is refused.
    pub dialog: Option<Dialog>,
}

impl Upstream {
    /// No other agent: the keys of the token and nothing else.
    pub fn off() -> Self {
        Self {
            source: Source::Off,
            confirm: Confirm::default(),
            own_socket: None,
            fallbacks: Vec::new(),
            dialog: None,
        }
    }

    pub fn is_off(&self) -> bool {
        self.source == Source::Off
    }

    /// Where the other agent of the client `pid` may listen, the most
    /// likely place first. Reads what other processes were started with:
    /// not for a thread of the async runtime.
    ///
    /// A client names its own agent, and only its own requests go there. It
    /// could have gone there by itself.
    fn candidates(&self, client: Option<u32>) -> Vec<PathBuf> {
        let mut candidates = match &self.source {
            Source::Off => return Vec::new(),
            Source::Socket(path) => vec![path.clone()],
            Source::Auto => {
                let mut found = client.map(peer::agent_sockets).unwrap_or_default();
                found.extend(self.fallbacks.iter().cloned());
                found
            }
        };
        let own = self.own_socket.as_deref().and_then(file_of);
        let mut seen = Vec::new();
        candidates.retain(|path| {
            let Some(file) = file_of(path) else {
                return false;
            };
            let wanted = path.is_absolute() && Some(file) != own && !seen.contains(&file);
            seen.push(file);
            wanted
        });
        candidates
    }

    /// Connects to the other agent of the client `pid`, if there is one.
    pub async fn connect(&self, client: Option<u32>) -> Option<Link> {
        if self.is_off() {
            return None;
        }
        let candidates = {
            let (source, own_socket, fallbacks) = (
                self.source.clone(),
                self.own_socket.clone(),
                self.fallbacks.clone(),
            );
            spawn_blocking(move || {
                Self {
                    source,
                    own_socket,
                    fallbacks,
                    ..Self::off()
                }
                .candidates(client)
            })
            .await
            .unwrap_or_default()
        };
        for path in candidates {
            match Link::open(&path).await {
                Ok(link) => {
                    log::debug!("other keys come from the agent at {}", path.display());
                    return Some(link);
                }
                Err(e) => log::debug!("no agent to use at {}: {e}", path.display()),
            }
        }
        None
    }
}

/// The agent a shell that takes the start commands stops using: the one
/// its `SSH_AUTH_SOCK` names, unless that is this agent, at `own_socket`.
pub fn replaced(named: Option<OsString>, own_socket: &Path) -> Option<PathBuf> {
    let named = PathBuf::from(named?);
    let own = named == own_socket
        || file_of(&named).is_some_and(|file| Some(file) == file_of(own_socket));
    (named.is_absolute() && !own).then_some(named)
}

/// Where an agent started with the variables `variable` gives looks for the
/// other one when a client names none: the agent it was started with, the
/// one a shell kept in [`FORMER_SOCKET_VARIABLE`], then where desktops put
/// theirs.
pub fn fallbacks(variable: impl Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = ["SSH_AUTH_SOCK", FORMER_SOCKET_VARIABLE]
        .into_iter()
        .filter_map(variable)
        .map(PathBuf::from)
        .collect();
    found.extend(platform::well_known_agent_sockets());
    found
}

/// The socket at `path`, as told from any other file: its device and inode.
fn file_of(path: &Path) -> Option<(u64, u64)> {
    let found = std::fs::metadata(path).ok()?;
    found
        .file_type()
        .is_socket()
        .then(|| (found.dev(), found.ino()))
}

/// A connection to the other agent, for one client.
///
/// The agent keeps what a client announced for the connection it came on,
/// so each client gets a connection of its own.
pub struct Link {
    stream: UnixStream,
    path: PathBuf,
}

impl Link {
    async fn open(path: &Path) -> io::Result<Self> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "it does not answer"))??;
        // The same question this agent asks about its own clients: who is
        // there, the kernel tells.
        let listener = stream.peer_cred()?;
        if listener.uid() != platform::user_id() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("it belongs to another user (uid {})", listener.uid()),
            ));
        }
        if listener.pid().and_then(|pid| u32::try_from(pid).ok()) == Some(std::process::id()) {
            return Err(io::Error::other("it is this agent"));
        }
        Ok(Self {
            stream,
            path: path.to_path_buf(),
        })
    }

    /// A link over a connection the test holds the other end of.
    #[cfg(test)]
    pub(crate) fn over(stream: UnixStream) -> Self {
        Self {
            stream,
            path: PathBuf::from("the other end of the test"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sends one message and returns the answer to it.
    ///
    /// The message is written from where it is: no copy of it is left in a
    /// buffer of this program. After an error, or when the returned future
    /// is dropped before it is done, the connection is of no further use.
    pub async fn call(&mut self, message: &[u8]) -> io::Result<Vec<u8>> {
        self.stream
            .write_all(&(message.len() as u32).to_be_bytes())
            .await?;
        self.stream.write_all(message).await?;
        let len = self.stream.read_u32().await? as usize;
        if len == 0 || len > MAX_MESSAGE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("an answer of {len} bytes"),
            ));
        }
        let mut answer = vec![0; len];
        self.stream.read_exact(&mut answer).await?;
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    fn auto(own: Option<&Path>, fallbacks: &[&Path]) -> Upstream {
        Upstream {
            source: Source::Auto,
            own_socket: own.map(Path::to_path_buf),
            fallbacks: fallbacks.iter().map(|path| path.to_path_buf()).collect(),
            ..Upstream::off()
        }
    }

    #[test]
    fn agent_a_shell_stops_using_is_the_one_its_variable_names() {
        let own = Path::new("/run/user/1000/yubihelper/agent.sock");
        let named = |path: &str| replaced(Some(OsString::from(path)), own);
        assert_eq!(
            named("/tmp/ssh-XXXXuWt5Qm/agent.4242"),
            Some(PathBuf::from("/tmp/ssh-XXXXuWt5Qm/agent.4242"))
        );
        // A shell that names no agent stops using none.
        assert_eq!(replaced(None, own), None);
        assert_eq!(named(""), None);
        // A relative path names an agent only where the shell stands now.
        assert_eq!(named("agent.sock"), None);
    }

    #[test]
    fn this_agent_does_not_replace_itself() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("agent.sock");
        // Not running yet, as at the first start after a crash.
        assert_eq!(replaced(Some(own.clone().into()), &own), None);
        // Running, and named by another path.
        let _listener = UnixListener::bind(&own).unwrap();
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&own, &link).unwrap();
        assert_eq!(replaced(Some(link.into()), &own), None);
        assert_eq!(replaced(Some(own.clone().into()), &own), None);
    }

    #[test]
    fn agent_looks_where_it_was_started_then_where_a_shell_kept_one() {
        let variable = |name: &str| match name {
            "SSH_AUTH_SOCK" => Some(OsString::from("/run/started-with.sock")),
            "FORMER_SSH_AUTH_SOCK" => Some(OsString::from("/run/kept.sock")),
            _ => None,
        };
        let mut expected = vec![
            PathBuf::from("/run/started-with.sock"),
            PathBuf::from("/run/kept.sock"),
        ];
        expected.extend(platform::well_known_agent_sockets());
        assert_eq!(fallbacks(variable), expected);
        assert_eq!(fallbacks(|_| None), platform::well_known_agent_sockets());
    }

    #[test]
    fn nothing_is_looked_for_when_the_other_agent_is_turned_off() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let upstream = Upstream {
            fallbacks: vec![socket],
            ..Upstream::off()
        };
        assert!(upstream.candidates(Some(std::process::id())).is_empty());
    }

    #[test]
    fn configured_socket_is_the_only_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let configured = dir.path().join("configured.sock");
        let fallback = dir.path().join("fallback.sock");
        let _listeners = [
            UnixListener::bind(&configured).unwrap(),
            UnixListener::bind(&fallback).unwrap(),
        ];
        let upstream = Upstream {
            source: Source::Socket(configured.clone()),
            fallbacks: vec![fallback],
            ..Upstream::off()
        };
        assert_eq!(upstream.candidates(Some(std::process::id())), [configured]);
    }

    #[test]
    fn fallbacks_are_tried_in_their_order_and_once_each() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.sock");
        let second = dir.path().join("second.sock");
        let _listeners = [
            UnixListener::bind(&first).unwrap(),
            UnixListener::bind(&second).unwrap(),
        ];
        // The same socket under another name is the same socket.
        let alias = dir.path().join("alias.sock");
        std::os::unix::fs::symlink(&first, &alias).unwrap();
        let upstream = auto(None, &[&first, &second, &alias, &first]);
        assert_eq!(upstream.candidates(None), [first, second]);
    }

    #[test]
    fn what_is_not_a_socket_is_not_a_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "not a socket").unwrap();
        let missing = dir.path().join("missing.sock");
        let upstream = auto(None, &[&file, &missing, Path::new("relative.sock")]);
        assert!(upstream.candidates(None).is_empty());
    }

    #[test]
    fn own_socket_is_not_a_candidate_under_any_name() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("own.sock");
        let other = dir.path().join("other.sock");
        let _listeners = [
            UnixListener::bind(&own).unwrap(),
            UnixListener::bind(&other).unwrap(),
        ];
        let alias = dir.path().join("alias.sock");
        std::os::unix::fs::symlink(&own, &alias).unwrap();
        let upstream = auto(Some(&own), &[&own, &alias, &other]);
        assert_eq!(upstream.candidates(None), [other]);
    }

    #[tokio::test]
    async fn socket_this_very_process_listens_on_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let _listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let error = Link::open(&socket).await.err().expect("refused");
        assert_eq!(error.to_string(), "it is this agent");
    }

    #[tokio::test]
    async fn answer_longer_than_a_message_may_be_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        // Connected by hand: `open` would refuse a socket of this process.
        let mut link = Link {
            stream: UnixStream::connect(&socket).await.unwrap(),
            path: socket.clone(),
        };
        let (mut served, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            let mut request = [0u8; 5];
            served.read_exact(&mut request).await.unwrap();
            let too_long = (MAX_MESSAGE_LEN as u32 + 1).to_be_bytes();
            served.write_all(&too_long).await.unwrap();
        });
        let error = link.call(&[11]).await.expect_err("too long");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
