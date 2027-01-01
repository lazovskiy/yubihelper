//! Marks that tie a dialog to the terminal a request came from.
//!
//! `ssh` cannot show anything the agent tells it. What it can do is run a
//! command while reading its configuration (`Match exec`). That command asks
//! the agent for a mark, three emoji, and prints them; the agent remembers
//! them for the `ssh` process that ran the command and shows them in the
//! dialogs of that process's requests. A dialog with other emoji, or with
//! none, is not for the `ssh` in front of the user.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::peer::ProcessId;
use crate::wire::{self, take_string};

/// Name of the agent protocol extension that issues a mark.
pub const EXTENSION: &str = "tag@yubihelper";
/// The agent extension that tells the process id of the agent: `uint32 pid`.
pub const PID_EXTENSION: &str = "pid@yubihelper";

/// Emoji that are one character each, look unlike each other also in one
/// colour, and that terminals have shown for years.
pub const ALPHABET: [char; 64] = [
    '🐢', '🐍', '🐙', '🐊', '🐠', '🐬', '🐳', '🐘', '🐪', '🐓', '🐇', '🐑', '🐌', '🐞', '🐝', '🐧',
    '🍌', '🍇', '🍓', '🍒', '🍍', '🍆', '🌽', '🍄', '🌵', '🌲', '🌻', '🍕', '🍩', '🍦', '☕', '🍎',
    '🌙', '⭐', '🔥', '⚡', '🌈', '⛄', '🎈', '🎁', '🔑', '🔔', '🎲', '📌', '📷', '💡', '📎', '🔒',
    '🔨', '🎩', '👑', '💎', '🎸', '🎺', '⏰', '🏠', '🚀', '🚲', '⚓', '🚗', '🚂', '🚁', '⛵', '⚽',
];

/// Emoji per mark: 18 bits, and whoever sends a request cannot choose them.
const MARK_LEN: usize = 3;

/// Marks kept at once; `ssh` processes of one user at a time are far fewer.
const MAX_MARKS: usize = 256;

/// The answers about marks are a few bytes.
const MAX_ANSWER_LEN: usize = 1024;

/// How long the helper waits for the agent before giving up quietly.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// What a dialog says about the mark of its request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mark {
    /// Marks were never asked for: the user has not set them up.
    Unused,
    /// Marks are in use, and the requesting process has none.
    Missing,
    Present(String),
}

#[derive(Default)]
pub struct Marks {
    issued: HashMap<u32, (u64, String)>,
    in_use: bool,
}

impl Marks {
    /// The mark of `owner`, made on the first call. The flag tells whether
    /// this call made it.
    ///
    /// `random` fills a buffer with random bytes; `alive` tells whether a
    /// process still exists, so that marks of finished ones can go.
    pub fn issue(
        &mut self,
        owner: ProcessId,
        random: impl FnOnce(&mut [u8]) -> io::Result<()>,
        alive: impl Fn(ProcessId) -> bool,
    ) -> io::Result<(String, bool)> {
        self.in_use = true;
        if let Some(mark) = self.find(owner) {
            return Ok((mark.to_owned(), false));
        }
        self.issued.retain(|&pid, (started, _)| {
            alive(ProcessId {
                pid,
                started: *started,
            })
        });
        if self.issued.len() >= MAX_MARKS {
            return Err(io::Error::other("too many marks are in use"));
        }
        let mut bytes = [0u8; MARK_LEN];
        random(&mut bytes)?;
        // 64 emoji: six bits of each byte, no value more likely than another.
        let mark = bytes
            .iter()
            .map(|byte| ALPHABET[usize::from(byte & 0x3f)].to_string())
            .collect::<Vec<_>>()
            .join(" ");
        self.issued.insert(owner.pid, (owner.started, mark.clone()));
        Ok((mark, true))
    }

    fn find(&self, process: ProcessId) -> Option<&str> {
        match self.issued.get(&process.pid) {
            Some((started, mark)) if *started == process.started => Some(mark),
            _ => None,
        }
    }

    /// What to say about the mark of a request from `process`.
    pub fn of(&self, process: Option<ProcessId>) -> Mark {
        match process.and_then(|process| self.find(process)) {
            Some(mark) => Mark::Present(mark.to_owned()),
            None if self.in_use => Mark::Missing,
            None => Mark::Unused,
        }
    }
}

/// Fills `buffer` from the system's random number generator.
pub fn system_random(buffer: &mut [u8]) -> io::Result<()> {
    std::fs::File::open("/dev/urandom")?.read_exact(buffer)
}

/// Body of the agent's answer: `string mark`, `boolean fresh`.
pub fn encode_reply(mark: &str, fresh: bool) -> Vec<u8> {
    let mut out = (mark.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(mark.as_bytes());
    out.push(u8::from(fresh));
    out
}

/// Asks the agent listening on `socket` for the mark of the calling program.
pub fn request(socket: &Path) -> io::Result<(String, bool)> {
    let answer = ask(UnixStream::connect(socket)?, EXTENSION, &[], MAX_ANSWER_LEN)?;
    let mut rest = answer.as_slice();
    let mark = take_string(&mut rest).ok_or_else(malformed)?;
    let mark = std::str::from_utf8(mark).map_err(|_| malformed())?;
    match rest {
        [fresh] => Ok((mark.to_owned(), *fresh != 0)),
        _ => Err(malformed()),
    }
}

/// Asks the agent listening on `socket` for its process id. An agent that
/// is not this program does not know the question, which is an error here.
pub fn agent_pid(socket: UnixStream) -> io::Result<u32> {
    match ask(socket, PID_EXTENSION, &[], MAX_ANSWER_LEN)?
        .as_slice()
        .try_into()
    {
        Ok(pid) => Ok(u32::from_be_bytes(pid)),
        Err(_) => Err(malformed()),
    }
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected answer")
}

/// Sends an extension request and returns the body of the answer, which
/// is to be no longer than `max_len` with its header.
pub(crate) fn ask(
    stream: UnixStream,
    extension: &str,
    body: &[u8],
    max_len: usize,
) -> io::Result<Vec<u8>> {
    ask_for(&stream, extension, body, max_len, REQUEST_TIMEOUT)
}

/// As [`ask`], for a request the agent may take `timeout` to answer, over
/// a connection that stays open for the next one.
pub(crate) fn ask_for(
    mut stream: &UnixStream,
    extension: &str,
    body: &[u8],
    max_len: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut message = Zeroizing::new(vec![wire::EXTENSION]);
    message.extend_from_slice(&(extension.len() as u32).to_be_bytes());
    message.extend_from_slice(extension.as_bytes());
    message.extend_from_slice(body);
    stream.write_all(&(message.len() as u32).to_be_bytes())?;
    stream.write_all(&message)?;

    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max_len {
        return Err(malformed());
    }
    let mut answer = vec![0u8; len];
    stream.read_exact(&mut answer)?;

    let mut rest = match answer.split_first() {
        Some((&wire::EXTENSION_RESPONSE, rest)) => rest,
        _ => return Err(malformed()),
    };
    if take_string(&mut rest) != Some(extension.as_bytes()) {
        return Err(malformed());
    }
    Ok(rest.to_vec())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn process(pid: u32) -> ProcessId {
        ProcessId { pid, started: 1000 }
    }

    fn bytes(values: [u8; 3]) -> impl FnOnce(&mut [u8]) -> io::Result<()> {
        move |buffer| {
            buffer.copy_from_slice(&values);
            Ok(())
        }
    }

    #[test]
    fn alphabet_has_64_different_single_character_emoji() {
        let unique: HashSet<char> = ALPHABET.iter().copied().collect();
        assert_eq!(unique.len(), 64);
    }

    #[test]
    fn mark_is_three_emoji_picked_by_the_random_bytes() {
        let mut marks = Marks::default();
        let (mark, fresh) = marks
            .issue(process(10), bytes([0, 1, 63]), |_| true)
            .unwrap();
        assert_eq!(mark, "🐢 🐍 ⚽");
        assert!(fresh);
        // The two high bits of a byte do not matter.
        let (mark, _) = marks
            .issue(process(11), bytes([64, 129, 255]), |_| true)
            .unwrap();
        assert_eq!(mark, "🐢 🐍 ⚽");
    }

    #[test]
    fn same_process_keeps_its_mark_and_is_told_it_is_not_new() {
        let mut marks = Marks::default();
        let first = marks
            .issue(process(10), bytes([1, 2, 3]), |_| true)
            .unwrap();
        let again = marks
            .issue(process(10), bytes([4, 5, 6]), |_| true)
            .unwrap();
        assert_eq!(again, (first.0, false));
    }

    #[test]
    fn mark_belongs_to_one_process_only() {
        let mut marks = Marks::default();
        assert_eq!(marks.of(Some(process(10))), Mark::Unused);
        let (mark, _) = marks
            .issue(process(10), bytes([1, 2, 3]), |_| true)
            .unwrap();

        assert_eq!(marks.of(Some(process(10))), Mark::Present(mark));
        assert_eq!(marks.of(Some(process(11))), Mark::Missing);
        assert_eq!(marks.of(None), Mark::Missing);
        // The pid was reused by a process started later.
        let reused = ProcessId {
            pid: 10,
            started: 2000,
        };
        assert_eq!(marks.of(Some(reused)), Mark::Missing);
    }

    #[test]
    fn marks_of_finished_processes_make_room_for_new_ones() {
        let mut marks = Marks::default();
        for pid in 0..MAX_MARKS as u32 {
            marks
                .issue(process(pid), bytes([1, 2, 3]), |_| true)
                .unwrap();
        }
        // Everyone is still running: no room.
        assert!(
            marks
                .issue(process(9000), bytes([1, 2, 3]), |_| true)
                .is_err()
        );
        // Everyone but process 7 has finished.
        marks
            .issue(process(9000), bytes([1, 2, 3]), |p| p.pid == 7)
            .unwrap();
        assert_eq!(marks.of(Some(process(8))), Mark::Missing);
        assert!(matches!(marks.of(Some(process(7))), Mark::Present(_)));
    }

    #[test]
    fn failing_random_source_issues_nothing() {
        let mut marks = Marks::default();
        let broken = |_: &mut [u8]| Err(io::Error::other("no entropy"));
        assert!(marks.issue(process(10), broken, |_| true).is_err());
        assert_eq!(marks.of(Some(process(10))), Mark::Missing);
    }
}
