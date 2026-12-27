//! What the other agent asks the user, asked by this program.
//!
//! `ssh-agent` asks before it uses a key added with `ssh-add -c`, by
//! running the program `SSH_ASKPASS` names. It tells that program the name
//! and the fingerprint of the key and nothing of who wants the signature.
//! This agent knows that: the request went through it. So the program,
//! `yubihelper-askpass`, asks this agent which of the requests it passed on
//! waits for that key, and shows the dialog of that request.
//!
//! A question with no request behind it is about a program that went to
//! the other agent directly, and the dialog says so.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::i18n::Lang;
use crate::prompt::{self, KeyQuestion, Text};
use crate::tags;
use crate::wire::{put_string, take_string};

/// The name the program is run under to be an askpass: `SSH_ASKPASS` takes
/// the path of a program and no arguments.
pub const PROGRAM: &str = "yubihelper-askpass";

/// The agent extension that hands out the dialog of a request that waits
/// for a key: `string fingerprint` in, `boolean found` and, when found,
/// `string title, body, mark, language` out.
pub const EXTENSION: &str = "askpass@yubihelper";

/// A dialog is a few lines; command lines in it are cut to a length.
const MAX_ANSWER_LEN: usize = 64 * 1024;

/// What the agent wants of the user, as `SSH_ASKPASS_PROMPT` tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A yes or a no.
    Confirm,
    /// Nothing: something to read while the agent waits for something else.
    Notice,
    /// A passphrase or a PIN, to be printed.
    Secret,
}

impl Kind {
    /// From the value of `SSH_ASKPASS_PROMPT`, as OpenSSH sets it.
    pub fn from_hint(hint: Option<&str>) -> Self {
        match hint {
            Some("confirm") => Self::Confirm,
            Some("none") => Self::Notice,
            _ => Self::Secret,
        }
    }
}

/// Takes apart the question of `ssh-agent` about a key:
/// `Allow use of key <comment>?\nKey fingerprint <fingerprint>.` and, on
/// further lines, what the key is wanted for.
///
/// The comment is whatever the key was added with, a line of its own that
/// looks like the second one included: the fingerprint is taken from the
/// last line that has one.
pub fn key_question(prompt: &str) -> Option<KeyQuestion<'_>> {
    const START: &str = "Allow use of key ";
    const MIDDLE: &str = "?\nKey fingerprint ";
    let rest = prompt.strip_prefix(START)?;
    let at = rest.rfind(MIDDLE)?;
    let (fingerprint, more) = rest[at + MIDDLE.len()..].split_once('.')?;
    if fingerprint.is_empty() || fingerprint.contains(char::is_whitespace) {
        return None;
    }
    Some(KeyQuestion {
        key: &rest[..at],
        fingerprint,
        more: more.trim(),
    })
}

/// The requests passed on to the other agent that have no answer yet.
#[derive(Default)]
pub struct Waiting {
    requests: Vec<Request>,
    issued: u64,
}

struct Request {
    id: u64,
    fingerprint: String,
    dialog: Text,
    /// The askpass program took the dialog: the user was asked.
    taken: bool,
}

impl Waiting {
    /// Notes a request that is about to go to the other agent.
    pub fn add(&mut self, fingerprint: &str, dialog: Text) -> u64 {
        self.issued += 1;
        self.requests.push(Request {
            id: self.issued,
            fingerprint: fingerprint.to_string(),
            dialog,
            taken: false,
        });
        self.issued
    }

    /// The dialog of the request that has waited longest for this key and
    /// whose dialog was not taken yet. A dialog is taken once: a second
    /// question about the key is about another request.
    pub fn take(&mut self, fingerprint: &str) -> Option<Text> {
        let request = self
            .requests
            .iter_mut()
            .find(|request| !request.taken && request.fingerprint == fingerprint)?;
        request.taken = true;
        Some(request.dialog.clone())
    }

    /// The request has its answer. Tells whether its dialog was taken.
    pub fn done(&mut self, id: u64) -> bool {
        let at = self.requests.iter().position(|request| request.id == id);
        at.is_some_and(|at| self.requests.remove(at).taken)
    }
}

/// The agent's answer to the extension.
pub fn encode_reply(dialog: Option<&Text>) -> Vec<u8> {
    let Some(dialog) = dialog else {
        return vec![0];
    };
    let mut out = vec![1];
    put_string(&mut out, dialog.title.as_bytes());
    put_string(&mut out, dialog.body.as_bytes());
    put_string(
        &mut out,
        dialog.mark.as_deref().unwrap_or_default().as_bytes(),
    );
    put_string(&mut out, dialog.lang.code().as_bytes());
    out
}

fn decode_reply(reply: &[u8]) -> Option<Option<Text>> {
    let mut rest = match reply.split_first()? {
        (0, []) => return Some(None),
        (1, rest) => rest,
        _ => return None,
    };
    let mut text = || {
        let bytes = take_string(&mut rest)?;
        String::from_utf8(bytes.to_vec()).ok()
    };
    let dialog = Text {
        title: text()?,
        body: text()?,
        mark: Some(text()?).filter(|mark| !mark.is_empty()),
        lang: Lang::from_locale(&text()?)?,
    };
    rest.is_empty().then_some(Some(dialog))
}

/// The fingerprint as the request of the extension carries it.
pub fn decode_request(mut body: &[u8]) -> Option<&str> {
    let fingerprint = take_string(&mut body)?;
    body.is_empty()
        .then(|| std::str::from_utf8(fingerprint).ok())?
}

/// Asks the agent at `socket` for the dialog of the request that waits for
/// the key. `Ok(None)`: no request it passed on does.
fn dialog_of_request(socket: &Path, fingerprint: &str) -> io::Result<Option<Text>> {
    let mut body = Vec::new();
    put_string(&mut body, fingerprint.as_bytes());
    let reply = tags::ask(
        UnixStream::connect(socket)?,
        EXTENSION,
        &body,
        MAX_ANSWER_LEN,
    )?;
    decode_reply(&reply)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unexpected answer"))
}

/// What to show for a question of the other agent.
///
/// `socket` is where this program's agent listens, `lang` the language for
/// what that agent has no text for.
pub fn dialog(prompt: &str, kind: Kind, socket: &Path, lang: Lang) -> Text {
    let Some(question) = (kind == Kind::Confirm)
        .then(|| key_question(prompt))
        .flatten()
    else {
        return prompt::render_asked(lang, prompt);
    };
    match dialog_of_request(socket, question.fingerprint) {
        Ok(Some(dialog)) => dialog,
        Ok(None) => prompt::render_direct(lang, &question),
        // No agent of ours to tell either way: the question as it was asked.
        Err(e) => {
            log::debug!("no answer from the agent at {}: {e}", socket.display());
            prompt::render_asked(lang, prompt)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dialog(body: &str) -> Text {
        Text {
            title: "SSH key: allow its use".to_string(),
            body: body.to_string(),
            mark: Some("🐢 🍌 🔑".to_string()),
            lang: Lang::Fi,
        }
    }

    #[test]
    fn kind_of_a_question_is_what_openssh_says_it_is() {
        assert_eq!(Kind::from_hint(Some("confirm")), Kind::Confirm);
        assert_eq!(Kind::from_hint(Some("none")), Kind::Notice);
        // No hint is how a passphrase is asked for.
        assert_eq!(Kind::from_hint(None), Kind::Secret);
        assert_eq!(Kind::from_hint(Some("")), Kind::Secret);
    }

    /// The text is the one `ssh-agent` makes in `confirm_key()`.
    #[test]
    fn question_of_ssh_agent_gives_the_key_and_its_fingerprint() {
        let question = key_question(
            "Allow use of key work laptop?\n\
             Key fingerprint SHA256:7KP/BEWh10KrNXAjv5ftcTdG+/T2dfodikpVqYQS3xg.",
        )
        .unwrap();
        assert_eq!(
            question,
            KeyQuestion {
                key: "work laptop",
                fingerprint: "SHA256:7KP/BEWh10KrNXAjv5ftcTdG+/T2dfodikpVqYQS3xg",
                more: "",
            }
        );
    }

    #[test]
    fn question_of_ssh_agent_may_say_what_the_key_is_wanted_for() {
        let question = key_question(
            "Allow use of key me@host?\nKey fingerprint SHA256:abc.\n\
             public key authentication request for user \"root\" to listed host",
        )
        .unwrap();
        assert_eq!(question.key, "me@host");
        assert_eq!(question.fingerprint, "SHA256:abc");
        assert_eq!(
            question.more,
            "public key authentication request for user \"root\" to listed host"
        );
    }

    /// The comment of a key is whatever it was added with.
    #[test]
    fn name_of_a_key_cannot_pass_for_the_fingerprint_of_another() {
        let question = key_question(
            "Allow use of key mine?\nKey fingerprint SHA256:another.?\n\
             Key fingerprint SHA256:real.",
        )
        .unwrap();
        assert_eq!(question.fingerprint, "SHA256:real");
        assert_eq!(question.key, "mine?\nKey fingerprint SHA256:another.");
    }

    #[test]
    fn question_that_is_not_about_a_key_is_not_taken_for_one() {
        for prompt in [
            "",
            "Enter PIN for ECDSA-SK key:",
            "Allow use of key work laptop?",
            "Allow use of key work laptop?\nKey fingerprint .",
            "Allow use of key work laptop?\nKey fingerprint SHA256:abc",
            "Please allow use of key x?\nKey fingerprint SHA256:abc.",
        ] {
            assert_eq!(key_question(prompt), None, "{prompt:?}");
        }
    }

    #[test]
    fn dialog_is_taken_once_and_by_the_request_that_waits_longest() {
        let mut waiting = Waiting::default();
        let first = waiting.add("SHA256:key", dialog("first"));
        let second = waiting.add("SHA256:key", dialog("second"));
        let other = waiting.add("SHA256:other", dialog("of another key"));

        assert_eq!(waiting.take("SHA256:key"), Some(dialog("first")));
        assert_eq!(waiting.take("SHA256:key"), Some(dialog("second")));
        assert_eq!(waiting.take("SHA256:key"), None);
        assert_eq!(waiting.take("SHA256:nobody's"), None);

        assert!(waiting.done(first));
        assert!(waiting.done(second));
        // Nobody asked about this one.
        assert!(!waiting.done(other));
    }

    #[test]
    fn request_that_has_its_answer_waits_for_nothing() {
        let mut waiting = Waiting::default();
        let request = waiting.add("SHA256:key", dialog("text"));
        assert!(!waiting.done(request));
        assert_eq!(waiting.take("SHA256:key"), None);
        // Done once.
        assert!(!waiting.done(request));
    }

    #[test]
    fn answer_of_the_agent_carries_the_dialog_as_it_is() {
        let whole = dialog("Allow use of key x?\n\nWho:   ssh db (pid 20)");
        assert_eq!(decode_reply(&encode_reply(Some(&whole))), Some(Some(whole)));

        let unmarked = Text {
            mark: None,
            ..dialog("text")
        };
        assert_eq!(
            decode_reply(&encode_reply(Some(&unmarked))),
            Some(Some(unmarked))
        );
        assert_eq!(decode_reply(&encode_reply(None)), Some(None));
    }

    #[test]
    fn answer_that_is_cut_short_or_goes_on_is_not_a_dialog() {
        let whole = encode_reply(Some(&dialog("text")));
        assert_eq!(decode_reply(&whole[..whole.len() - 1]), None);
        let mut longer = whole.clone();
        longer.push(0);
        assert_eq!(decode_reply(&longer), None);
        assert_eq!(decode_reply(&[]), None);
        assert_eq!(decode_reply(&[0, 0]), None);
        assert_eq!(decode_reply(&[2]), None);
    }

    #[test]
    fn request_carries_one_fingerprint_and_nothing_else() {
        let mut body = Vec::new();
        put_string(&mut body, b"SHA256:key");
        assert_eq!(decode_request(&body), Some("SHA256:key"));
        body.push(0);
        assert_eq!(decode_request(&body), None);
        assert_eq!(decode_request(&[]), None);
    }

    #[test]
    fn question_is_shown_in_the_words_of_its_agent_when_this_agent_is_not_there() {
        let dir = tempfile::tempdir().unwrap();
        let prompt = "Allow use of key work laptop?\nKey fingerprint SHA256:abc.";
        let shown = super::dialog(
            prompt,
            Kind::Confirm,
            &dir.path().join("nobody.sock"),
            Lang::Ru,
        );
        assert_eq!(shown.title, "SSH-агент: вопрос");
        assert_eq!(
            shown.body,
            "Allow use of key work laptop?\nKey fingerprint SHA256:abc."
        );
        assert_eq!(shown.mark, None);
    }

    /// A secret is not asked about on behalf of a request: the agent of
    /// this program is not even looked for.
    #[test]
    fn question_that_is_no_yes_or_no_is_shown_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        for kind in [Kind::Secret, Kind::Notice] {
            let shown = super::dialog(
                "Allow use of key work laptop?\nKey fingerprint SHA256:abc.",
                kind,
                &dir.path().join("nobody.sock"),
                Lang::En,
            );
            assert_eq!(shown.title, "SSH agent: a question");
        }
        let shown = super::dialog(
            "Enter PIN for ECDSA-SK key:",
            Kind::Secret,
            &dir.path().join("nobody.sock"),
            Lang::En,
        );
        assert_eq!(shown.body, "Enter PIN for ECDSA-SK key:");
    }
}
