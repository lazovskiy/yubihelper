//! The touch dialog: what it says and how it is shown.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::{Child, Command};

use crate::hosts::{self, GitService};
use crate::i18n::{Lang, fill};
use crate::peer::Process;
use crate::tags::Mark;
use crate::token::TouchPolicy;

/// Everything the user needs to decide whether to touch the key.
#[derive(Clone, Debug)]
pub struct Details {
    /// Human readable name of the key.
    pub key: String,
    pub key_fingerprint: String,
    /// The certificate the client presents for the key, if it named one.
    pub certificate: Option<Certificate>,
    /// The client process followed by its ancestors.
    pub chain: Vec<Process>,
    pub target: Target,
    /// The request came through a forwarded agent connection.
    pub forwarded: bool,
    /// How long the key waits for the touch before giving up.
    pub touch_timeout: Duration,
    /// The emoji the requesting `ssh` printed in its terminal.
    pub mark: Mark,
    /// The language the dialog speaks.
    pub lang: Lang,
}

/// What the dialog says of a user certificate. Both fields are the words
/// of whoever issued the certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The name the authority gave the certificate.
    pub key_id: String,
    /// The user names the certificate lets its holder log in as.
    pub principals: Vec<String>,
    pub validity: Validity,
}

/// Where the clock of this machine stands in the period a certificate is
/// good for. A server goes by its own clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validity {
    /// The certificate has no end.
    Unlimited,
    /// Good for this long yet.
    Left(Duration),
    /// Ended this long ago.
    Expired(Duration),
    /// Starts in this long.
    NotYet(Duration),
}

impl Validity {
    /// A server that keeps the same time refuses the certificate.
    pub fn is_out_of_date(self) -> bool {
        matches!(self, Self::Expired(_) | Self::NotYet(_))
    }
}

/// A certificate with less than this left is about to stop working: the
/// login it is used for goes through, the next one may not.
const EXPIRING: Duration = Duration::from_secs(10 * 60);

/// A span of time in its two largest units, rounded down: `2 h 5 min`.
fn span(lang: Lang, span: Duration) -> String {
    let texts = lang.texts();
    let secs = span.as_secs();
    let (days, hours, minutes) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60);
    let part = |count: u64, unit: &str| format!("{count} {unit}");
    match (days, hours, minutes) {
        (0, 0, 0) => part(secs, texts.unit_second),
        (0, 0, _) => part(minutes, texts.unit_minute),
        (0, _, 0) => part(hours, texts.unit_hour),
        (0, _, _) => format!(
            "{} {}",
            part(hours, texts.unit_hour),
            part(minutes, texts.unit_minute)
        ),
        (_, 0, _) => part(days, texts.unit_day),
        _ => format!(
            "{} {}",
            part(days, texts.unit_day),
            part(hours, texts.unit_hour)
        ),
    }
}

/// The lines of a certificate: its name, who it is for and how long it is
/// good for. One without an end has no line about that.
fn certificate_lines(lang: Lang, certificate: &Certificate, indent: &str) -> Vec<String> {
    let texts = lang.texts();
    let principals = match certificate.principals.is_empty() {
        true => texts.certificate_no_principals.to_string(),
        false => untrusted(&certificate.principals.join(", "), MAX_COMMAND_LEN),
    };
    let key_id = untrusted(&certificate.key_id, MAX_NAME_LEN);
    let warning = |text: String| format!("{indent}{}: {text}", texts.warning);
    let mut lines = vec![
        format!("{indent}{}", fill(texts.certificate, &[("id", &key_id)])),
        format!(
            "{indent}{}",
            fill(texts.certificate_for, &[("principals", &principals)])
        ),
    ];
    lines.extend(match certificate.validity {
        Validity::Unlimited => None,
        Validity::Left(left) if left < EXPIRING => Some(warning(fill(
            texts.certificate_expiring,
            &[("left", &span(lang, left))],
        ))),
        Validity::Left(left) => Some(format!(
            "{indent}{}",
            fill(texts.certificate_left, &[("left", &span(lang, left))])
        )),
        Validity::Expired(ago) => Some(warning(fill(
            texts.certificate_expired,
            &[("ago", &span(lang, ago))],
        ))),
        Validity::NotYet(left) => Some(warning(fill(
            texts.certificate_not_yet,
            &[("left", &span(lang, left))],
        ))),
    });
    lines
}

#[derive(Clone, Debug)]
pub enum Target {
    Login {
        user: String,
        host: Host,
        /// The signed data itself names the host key. Without that the host
        /// is known only from what the client announced.
        host_is_signed: bool,
    },
    Signature {
        namespace: String,
    },
    Other {
        len: usize,
    },
}

/// What is known about the server the login is for.
#[derive(Clone, Debug)]
pub enum Host {
    /// `known_hosts` lists the host key under these names.
    Named {
        names: Vec<String>,
        fingerprint: String,
    },
    /// `known_hosts` lists the host key, but only under hashed names.
    KnownHashed { fingerprint: String },
    /// The host key is not in `known_hosts`.
    NotKnown { fingerprint: String },
    /// The server presented a valid certificate of an authority that
    /// `known_hosts` trusts for these names. No names: the certificate is
    /// good for any host of that authority.
    Certified {
        principals: Vec<String>,
        authority: String,
    },
    /// The server presented a certificate that cannot be trusted.
    BadCertificate { authority: String },
    /// `known_hosts` revokes the key of the host or of the authority that
    /// signed its certificate.
    Revoked { fingerprint: String },
    /// The client did not say which host it is talking to.
    Unbound,
    /// The session the client announced is not the one being signed.
    Mismatch,
}

/// Longest command line shown per process.
const MAX_COMMAND_LEN: usize = 160;
/// Longest user name or namespace shown.
const MAX_NAME_LEN: usize = 64;

/// Makes text that comes from the client safe to show: one line, bounded.
///
/// Command lines, user names and namespaces are chosen by whoever sends the
/// request. Without this a line break in them could fake another line of the
/// dialog, and a long value could push the real ones off the screen.
fn untrusted(text: &str, max_chars: usize) -> String {
    let visible = || text.chars().filter(|c| !is_invisible(*c));
    let mut out: String = visible()
        .map(|c| {
            if c.is_control() || c.is_whitespace() {
                ' '
            } else {
                c
            }
        })
        .take(max_chars)
        .collect();
    if visible().count() > max_chars {
        out.push('…');
    }
    out
}

/// Characters that take no space but change how the text around them is laid
/// out: zero width marks and the controls of bidirectional text.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    pub title: String,
    pub body: String,
    /// The mark on its own, for a dialog that can make it stand out. The
    /// body has it as well.
    pub mark: Option<String>,
    /// The language of the text, for a dialog with words of its own.
    pub lang: Lang,
}

impl Text {
    fn new(title: &str, lines: Vec<String>, details: &Details) -> Self {
        Self {
            title: title.to_string(),
            body: lines.join("\n"),
            mark: match &details.mark {
                Mark::Present(mark) => Some(mark.clone()),
                Mark::Unused | Mark::Missing => None,
            },
            lang: details.lang,
        }
    }

    /// The body without the line of the mark, for a dialog that shows the
    /// mark in its own way.
    pub fn without_mark_line(body: &str, mark: &str) -> String {
        let mut dropped = false;
        body.lines()
            .filter(|line| {
                let is_mark_line = !dropped && !mark.is_empty() && line.ends_with(mark);
                dropped |= is_mark_line;
                !is_mark_line
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// The text of the dialog shown while the key waits for a touch.
pub fn render(details: &Details) -> Text {
    render_touch(details, None)
}

/// The line of the touch dialog that says how long the key waits for the
/// touch. The built-in dialog finds this very line in its text and counts
/// the time down in it.
pub fn touch_time_line(lang: Lang, timeout: Duration) -> String {
    let secs = timeout.as_secs_f64().round().to_string();
    fill(lang.texts().touch_timeout, &[("secs", &secs)])
}

/// How long the key waits for the touch, for a dialog that counts it down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TouchTime {
    /// The whole wait, as near as the agent knows it.
    pub total: Duration,
    /// What is left of it when the dialog starts.
    pub left: Duration,
}

impl TouchTime {
    const TOTAL: &'static str = "YKH_TOUCH_TOTAL_MS";
    const LEFT: &'static str = "YKH_TOUCH_LEFT_MS";

    /// What the agent told this dialog process, if it told anything.
    pub fn from_env() -> Option<Self> {
        let millis = |name| {
            let value = std::env::var(name).ok()?.parse().ok()?;
            Some(Duration::from_millis(value))
        };
        let total: Duration = millis(Self::TOTAL)?;
        let left: Duration = millis(Self::LEFT)?;
        (!total.is_zero()).then_some(Self {
            total,
            left: left.min(total),
        })
    }
}

/// The text of the touch dialog of a key on `device`. What is touched is
/// the device, so the first line names the device and not the key in it.
/// Without `device` it names the key.
pub fn render_touch(details: &Details, device: Option<&str>) -> Text {
    let texts = details.lang.texts();
    let key = untrusted(device.unwrap_or(&details.key), MAX_NAME_LEN);
    let mut lines = vec![
        fill(texts.touch_heading, &[("key", &key)]),
        // The key cannot be told to stop waiting, so the time it takes is
        // worth knowing before pressing the button.
        touch_time_line(details.lang, details.touch_timeout),
        String::new(),
    ];
    lines.extend(facts(details));
    Text::new(texts.title_touch, lines, details)
}

/// The text of the window that says a request was refused before the key
/// was asked for anything: the facts of the request, with what is wrong
/// among them as a warning.
pub fn render_refused(details: &Details) -> Text {
    let texts = details.lang.texts();
    let mut lines = vec![texts.refused_heading.to_string(), String::new()];
    lines.extend(facts(details));
    Text::new(texts.title_refused, lines, details)
}

/// The text of the window shown while a request waits for a key that is
/// still busy with a cancelled one: nothing can make the key stop waiting
/// for the touch of that request. `left` is how long it may still take.
pub fn render_busy(details: &Details, device: Option<&str>, left: Duration) -> Text {
    let texts = details.lang.texts();
    let key = untrusted(device.unwrap_or(&details.key), MAX_NAME_LEN);
    let secs = left.as_secs_f64().ceil().to_string();
    let mut lines = vec![
        fill(texts.busy_heading, &[("key", &key)]),
        fill(texts.busy_wait, &[("secs", &secs)]),
        String::new(),
    ];
    lines.extend(facts(details));
    Text::new(texts.title_busy, lines, details)
}

/// The text of the window that says the PIN of the key is blocked and the
/// request was refused for that: what to do about it, then the facts of
/// the request.
pub fn render_pin_blocked(details: &Details) -> Text {
    let texts = details.lang.texts();
    let mut lines = vec![
        fill(texts.pin_blocked_heading, &[("key", &details.key)]),
        texts.pin_blocked_advice.to_string(),
        String::new(),
    ];
    lines.extend(facts(details));
    Text::new(texts.title_refused, lines, details)
}

/// The text of the window that says a certificate in a file of the user
/// is out of date and is left out of what the agent offers.
pub fn render_stale(lang: Lang, certificate: &Certificate, file: &Path) -> Text {
    let texts = lang.texts();
    let file = untrusted(&file.display().to_string(), MAX_COMMAND_LEN);
    let mut lines = vec![texts.stale_heading.to_string(), String::new()];
    lines.extend(certificate_lines(lang, certificate, ""));
    lines.push(fill(texts.certificate_file, &[("file", &file)]));
    Text {
        title: texts.title_stale.to_string(),
        body: lines.join("\n"),
        mark: None,
        lang,
    }
}

/// The text of the dialog that asks for the PIN: what the device wants,
/// what went wrong the last time, and the same facts as the touch dialog.
pub fn render_pin(details: &Details, request: &str, error: Option<&str>) -> Text {
    let texts = details.lang.texts();
    let mut lines = vec![request.to_string()];
    lines.extend(error.map(|error| format!("{}: {error}", texts.warning)));
    lines.push(String::new());
    lines.extend(facts(details));
    Text::new(texts.title_pin, lines, details)
}

/// The text of the dialog that asks to allow the use of a key that needs no
/// touch: the question `ssh-agent` asks for a key added with `ssh-add -c`,
/// and the same facts as the touch dialog. `alert` is what is wrong with
/// the request as a whole, if anything is.
pub fn render_confirm(details: &Details, alert: Option<&str>) -> Text {
    let texts = details.lang.texts();
    // The name of such a key is the comment its owner gave it, not ours.
    let key = untrusted(&details.key, MAX_NAME_LEN);
    let mut lines = vec![fill(texts.confirm_heading, &[("key", &key)])];
    lines.extend(alert.map(|alert| format!("{}: {alert}", texts.alert)));
    lines.push(String::new());
    lines.extend(facts(details));
    Text::new(texts.title_confirm, lines, details)
}

/// The question about a key of the token that can sign without a touch:
/// the same question, an alert that says so and what it means. `policy`
/// is the touch policy of the key.
pub fn render_untouched(details: &Details, policy: TouchPolicy) -> Text {
    let texts = details.lang.texts();
    let alert = match policy {
        TouchPolicy::Cached => texts.alert_cached_touch,
        _ => texts.alert_no_touch,
    };
    let mut text = render_confirm(details, Some(alert));
    // The advice goes under the alert, before the empty line.
    let at = text.body.find("\n\n").unwrap_or(text.body.len());
    text.body
        .insert_str(at, &format!("\n{}", texts.advice_touch));
    text
}

/// The question about a key whose own agent signed without asking anyone
/// through this program: the same question, an alert that says so and what
/// to do about it.
pub fn render_unguarded(details: &Details) -> Text {
    let texts = details.lang.texts();
    let mut text = render_confirm(details, Some(texts.alert_not_asked));
    // The advice goes under the alert, before the empty line.
    let at = text.body.find("\n\n").unwrap_or(text.body.len());
    text.body
        .insert_str(at, &format!("\n{}", texts.advice_askpass));
    text
}

/// What an agent that asks through `yubihelper-askpass` says of its
/// question: the name the key was added with, its fingerprint, and what
/// else the agent had to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyQuestion<'a> {
    pub key: &'a str,
    pub fingerprint: &'a str,
    pub more: &'a str,
}

/// The question about a key that an agent is asked to use by a program
/// that went to it directly: nothing is known of the request but the key.
pub fn render_direct(lang: Lang, question: &KeyQuestion) -> Text {
    let texts = lang.texts();
    let key = untrusted(question.key, MAX_NAME_LEN);
    let mut lines = vec![
        fill(texts.confirm_heading, &[("key", &key)]),
        format!("{}: {}", texts.alert, texts.alert_direct),
        String::new(),
        format!(
            "{}{key} ({})",
            texts.key,
            untrusted(question.fingerprint, MAX_NAME_LEN)
        ),
    ];
    lines.extend(foreign_lines(question.more));
    Text {
        title: texts.title_confirm.to_string(),
        body: lines.join("\n"),
        mark: None,
        lang,
    }
}

/// What an agent asks in its own words, when there is nothing to add.
pub fn render_asked(lang: Lang, prompt: &str) -> Text {
    Text {
        title: lang.texts().title_askpass.to_string(),
        body: foreign_lines(prompt).join("\n"),
        mark: None,
        lang,
    }
}

/// Lines of a text written by another program, each made safe to show.
fn foreign_lines(text: &str) -> Vec<String> {
    /// More lines than an agent has to say.
    const MAX_LINES: usize = 12;
    let alerts: Vec<&str> = Lang::ALL
        .into_iter()
        .map(|lang| lang.texts().alert)
        .collect();
    text.lines()
        .map(|line| untrusted(line, MAX_COMMAND_LEN))
        .filter(|line| !line.trim().is_empty())
        // A line that starts as an alert of this program is drawn as one;
        // no other program gets to write that.
        .map(
            |line| match alerts.iter().any(|alert| line.starts_with(alert)) {
                true => format!("· {line}"),
                false => line,
            },
        )
        .take(MAX_LINES)
        .collect()
}

/// A request in one line, for the log: who asks, for what, with which key.
///
/// A log is kept far longer than a dialog is on screen, and other eyes read
/// it. So it gets the name of the asking program and not its command line,
/// which can carry anything. In English, as everything in the log.
pub fn summary(details: &Details) -> String {
    let who = match details.chain.first() {
        Some(client) => format!(
            "{} (pid {})",
            untrusted(&client.name, MAX_NAME_LEN),
            client.pid
        ),
        None => "an unidentified process".to_string(),
    };
    let what = match &details.target {
        Target::Login { user, host, .. } => {
            let user = untrusted(user, MAX_NAME_LEN);
            let named = |names: &[String]| {
                format!(
                    "a login as {user}@{}",
                    untrusted(&names.join(", "), MAX_COMMAND_LEN)
                )
            };
            let described = |host: &str| format!("a login as {user} to {host}");
            match host {
                Host::Named { names, .. } => named(names),
                Host::Certified { principals, .. } if !principals.is_empty() => named(principals),
                Host::Certified { .. } => described("a host whose certificate names none"),
                Host::KnownHashed { .. } => described("a host known_hosts has under a hash"),
                Host::NotKnown { .. } => described("a host that is not in known_hosts"),
                Host::BadCertificate { .. } => {
                    described("a host whose certificate did not pass the check")
                }
                Host::Revoked { .. } => described("a host whose key is revoked"),
                Host::Unbound => described("a host the client did not name"),
                Host::Mismatch => described("a host that could not be determined"),
            }
        }
        Target::Signature { namespace } => format!(
            "a signature of data, namespace \"{}\"",
            untrusted(namespace, MAX_NAME_LEN)
        ),
        Target::Other { len } => format!("a signature of arbitrary data, {len} bytes"),
    };
    let forwarded = match details.forwarded {
        true => ", through a forwarded agent",
        false => "",
    };
    let key = untrusted(&details.key, MAX_NAME_LEN);
    let certificate = match &details.certificate {
        Some(certificate) => format!(
            " and the certificate \"{}\"",
            untrusted(&certificate.key_id, MAX_NAME_LEN)
        ),
        None => String::new(),
    };
    format!("{who} asks for {what}{forwarded}, with {key}{certificate}")
}

/// Who asks, for what, and with which key.
fn facts(details: &Details) -> Vec<String> {
    let texts = details.lang.texts();
    // What continues a fact stands under its text, past the label.
    let indent = " ".repeat(texts.who.chars().count());
    let warning = |text: String| format!("{indent}{}: {text}", texts.warning);
    let mut lines = Vec::new();
    match &details.mark {
        Mark::Present(mark) => lines.push(format!("{}{mark}", texts.mark)),
        Mark::Missing => lines.push(format!("{}{}", texts.mark, texts.mark_missing)),
        Mark::Unused => {}
    }

    match details.chain.split_first() {
        Some((client, ancestors)) => {
            let command = |process: &Process| untrusted(&process.display(), MAX_COMMAND_LEN);
            lines.push(format!(
                "{}{} (pid {})",
                texts.who,
                command(client),
                client.pid
            ));
            for parent in ancestors {
                lines.push(format!(
                    "{indent}← {} (pid {})",
                    command(parent),
                    parent.pid
                ));
            }
        }
        None => lines.push(format!("{}{}", texts.who, texts.who_unknown)),
    }

    match &details.target {
        Target::Login {
            user,
            host,
            host_is_signed,
        } => {
            let user = untrusted(user, MAX_NAME_LEN);
            let identified = !matches!(host, Host::Unbound | Host::Mismatch);
            let to = |host: &str| format!("{}{user}@{host}", texts.where_to);
            match host {
                Host::Named { names, fingerprint } => {
                    lines.push(to(&names.join(", ")));
                    lines.push(format!(
                        "{indent}{}",
                        fill(texts.host_key_known, &[("fp", fingerprint)])
                    ));
                }
                Host::KnownHashed { fingerprint } => {
                    lines.push(to(texts.host_hashed));
                    lines.push(format!(
                        "{indent}{}",
                        fill(texts.host_key_known, &[("fp", fingerprint)])
                    ));
                }
                Host::NotKnown { fingerprint } => {
                    lines.push(to(texts.host_unknown));
                    lines.push(warning(fill(
                        texts.host_key_unknown,
                        &[("fp", fingerprint)],
                    )));
                }
                Host::Certified {
                    principals,
                    authority,
                } => {
                    lines.push(match principals.as_slice() {
                        [] => to(texts.host_any),
                        names => to(&untrusted(&names.join(", "), MAX_COMMAND_LEN)),
                    });
                    lines.push(format!(
                        "{indent}{}",
                        fill(texts.cert_trusted, &[("ca", authority)])
                    ));
                }
                Host::BadCertificate { authority } => {
                    lines.push(to(texts.host_unknown));
                    lines.push(warning(fill(texts.cert_bad, &[("ca", authority)])));
                }
                Host::Revoked { fingerprint } => {
                    lines.push(to(texts.host_unknown));
                    lines.push(warning(fill(texts.key_revoked, &[("fp", fingerprint)])));
                }
                Host::Unbound => lines.push(to(texts.host_unbound)),
                Host::Mismatch => {
                    lines.push(to(texts.host_mismatch));
                    lines.push(warning(texts.session_mismatch.to_string()));
                }
            }
            if identified && !host_is_signed {
                lines.push(format!("{indent}{}", texts.host_unsigned));
            }
            // Where the client says it goes from there. Its own words,
            // like the command line above.
            let onward: Vec<String> = hosts::onward(&details.chain)
                .iter()
                .map(|host| untrusted(host, MAX_NAME_LEN))
                .collect();
            if !onward.is_empty() {
                lines.push(format!("{indent}{}{}", texts.onward, onward.join(" → ")));
            }
            // What Git does there, by the command the client gives the
            // server. The words of the client again.
            if let Some(git) = hosts::git_request(&details.chain) {
                let text = match git.service {
                    GitService::Fetch => texts.git_fetch,
                    GitService::Push => texts.git_push,
                    GitService::Archive => texts.git_archive,
                };
                let repo = untrusted(&git.repository, MAX_COMMAND_LEN);
                lines.push(format!("{indent}{}", fill(text, &[("repo", &repo)])));
            }
        }
        Target::Signature { namespace } => {
            let namespace = untrusted(namespace, MAX_NAME_LEN);
            lines.push(format!(
                "{}{}",
                texts.what,
                fill(texts.what_signature, &[("ns", &namespace)])
            ));
        }
        Target::Other { len } => {
            lines.push(format!(
                "{}{}",
                texts.what,
                fill(texts.what_other, &[("len", &len.to_string())])
            ));
        }
    }

    if details.forwarded {
        lines.push(warning(texts.forwarded.to_string()));
    }

    lines.push(format!(
        "{}{} ({})",
        texts.key,
        // A key of another agent is named by the comment it was added with.
        untrusted(&details.key, MAX_NAME_LEN),
        details.key_fingerprint
    ));
    if let Some(certificate) = &details.certificate {
        lines.extend(certificate_lines(details.lang, certificate, &indent));
    }
    lines
}

/// Program that shows the touch dialog: the built-in one or the user's own.
///
/// The contract: the process stays alive while the dialog is on screen and
/// exits on its own only when the user dismisses it. `{title}` and `{text}`
/// are substituted in the arguments; the same values are also passed in the
/// `YKH_TITLE` and `YKH_TEXT` environment variables, the mark in `YKH_MARK`,
/// the language of the text (`en`, `ru`, `fi`) in `YKH_LANG`.
#[derive(Clone, Debug)]
pub struct Dialog {
    command: Vec<String>,
}

impl Dialog {
    /// Returns `None` for an empty command, which means "no dialog".
    pub fn new(command: Vec<String>) -> Option<Self> {
        (!command.is_empty()).then_some(Self { command })
    }

    /// Starts the dialog. Dropping the returned child closes it.
    pub fn spawn(&self, text: &Text) -> std::io::Result<Child> {
        self.spawn_timed(text, None)
    }

    /// Starts a question that also offers "do not ask me again", which
    /// holds for `days` days: a dialog that reads [`ACCEPT`] shows the box
    /// and ends with [`crate::pin::EXIT_ACCEPTED`] for a yes with the box
    /// ticked.
    pub fn spawn_with_acceptance(&self, text: &Text, days: u32) -> std::io::Result<Child> {
        self.command(text, None)
            .env(ACCEPT, days.to_string())
            .spawn()
    }

    /// Starts the touch dialog and tells it how long the key still waits:
    /// `YKH_TOUCH_TOTAL_MS` is the whole wait, `YKH_TOUCH_LEFT_MS` what is
    /// left of it now. The text says the whole wait as well, for a dialog
    /// that reads neither.
    pub fn spawn_timed(&self, text: &Text, time: Option<TouchTime>) -> std::io::Result<Child> {
        self.command(text, time).spawn()
    }

    fn command(&self, text: &Text, time: Option<TouchTime>) -> Command {
        let substitute = |arg: &String| {
            arg.replace("{title}", &text.title)
                .replace("{text}", &text.body)
        };
        let mut command = Command::new(&self.command[0]);
        // Whatever the agent itself was started with is not for the dialog.
        command
            .env_remove(ACCEPT)
            .env_remove(TouchTime::TOTAL)
            .env_remove(TouchTime::LEFT);
        if let Some(time) = time {
            command
                .env(TouchTime::TOTAL, time.total.as_millis().to_string())
                .env(TouchTime::LEFT, time.left.as_millis().to_string());
        }
        command
            .args(self.command[1..].iter().map(substitute))
            .env("YKH_TITLE", &text.title)
            .env("YKH_TEXT", &text.body)
            .env("YKH_MARK", text.mark.as_deref().unwrap_or_default())
            .env("YKH_LANG", text.lang.code())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }
}

/// Set for a question that offers "do not ask me again": the number of
/// days that word holds for.
pub const ACCEPT: &str = "YKH_ACCEPT";

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, cmdline: &str) -> Process {
        Process {
            pid,
            name: cmdline.split(' ').next().unwrap().to_string(),
            cmdline: cmdline.split(' ').map(str::to_string).collect(),
        }
    }

    fn details(target: Target) -> Details {
        Details {
            key: "YubiKey #1 PIV 9a".into(),
            key_fingerprint: "SHA256:key".into(),
            certificate: None,
            chain: vec![process(20, "ssh db"), process(10, "bash")],
            target,
            forwarded: false,
            touch_timeout: Duration::from_millis(14_400),
            mark: Mark::Unused,
            lang: Lang::Ru,
        }
    }

    #[test]
    fn login_to_a_named_host() {
        let text = render(&details(Target::Login {
            user: "root".into(),
            host: Host::Named {
                names: vec!["db.example.com".into()],
                fingerprint: "SHA256:host".into(),
            },
            host_is_signed: true,
        }));
        assert_eq!(
            text.body,
            "Коснись ключа YubiKey #1 PIV 9a для подписи.\n\
             На касание около 14 с. После «Отмены» ключ занят, пока это время не выйдет.\n\
             \n\
             Кто:  ssh db (pid 20)\n\
             \x20     ← bash (pid 10)\n\
             Куда: root@db.example.com\n\
             \x20     host key SHA256:host есть в known_hosts\n\
             Ключ: YubiKey #1 PIV 9a (SHA256:key)"
        );
    }

    #[test]
    fn unknown_host_and_forwarding_are_called_out() {
        let mut details = details(Target::Login {
            user: "root".into(),
            host: Host::NotKnown {
                fingerprint: "SHA256:host".into(),
            },
            host_is_signed: true,
        });
        details.forwarded = true;
        let body = render(&details).body;
        assert!(body.contains("ВНИМАНИЕ: host key SHA256:host нет в known_hosts"));
        assert!(body.contains("ВНИМАНИЕ: запрос пришёл через проброшенный агент"));
    }

    #[test]
    fn detached_signature_names_the_namespace() {
        let body = render(&details(Target::Signature {
            namespace: "git".into(),
        }))
        .body;
        assert!(body.contains("Что:  подпись данных, namespace «git»"));
    }

    #[test]
    fn unknown_client_is_stated() {
        let mut details = details(Target::Other { len: 12 });
        details.chain.clear();
        let body = render(&details).body;
        assert!(body.contains("Кто:  процесс не определён"));
        assert!(body.contains("подпись произвольных данных, 12 байт"));
    }

    #[test]
    fn client_text_cannot_add_lines_or_flood_the_dialog() {
        let mut login = details(Target::Login {
            user: "root\nКуда: admin@trusted-host".into(),
            host: Host::Unbound,
            host_is_signed: false,
        });
        login.chain = vec![Process {
            pid: 20,
            name: "sh".into(),
            cmdline: vec![
                "sh".into(),
                "-c".into(),
                format!(
                    "true\nКуда: a@b\u{2028}Куда: c@d\u{2029}Куда: e@f\u{0085}\u{202e}{}",
                    "x".repeat(5000)
                ),
            ],
        }];
        let body = render(&login).body;
        // Two heading lines, blank line, client, destination, key: nothing more.
        assert_eq!(body.lines().count(), 6, "{body}");
        assert_eq!(body.lines().filter(|l| l.starts_with("Куда:")).count(), 1);
        assert!(body.chars().count() < 600, "{}", body.chars().count());
        assert!(body.contains("…"));

        let body = render(&details(Target::Signature {
            namespace: "git\nКто:  trusted".into(),
        }))
        .body;
        assert_eq!(body.lines().filter(|l| l.starts_with("Кто:")).count(), 1);
    }

    #[test]
    fn host_known_only_from_the_client_is_marked() {
        let host = Host::Named {
            names: vec!["db.example.com".into()],
            fingerprint: "SHA256:host".into(),
        };
        let note = "хост назван клиентом, в самой подписи его нет";
        let signed = render(&details(Target::Login {
            user: "root".into(),
            host: host.clone(),
            host_is_signed: true,
        }));
        assert!(!signed.body.contains(note));
        let announced = render(&details(Target::Login {
            user: "root".into(),
            host,
            host_is_signed: false,
        }));
        assert!(announced.body.contains(note));
    }

    #[test]
    fn certified_host_shows_principals_and_authority() {
        let body = render(&details(Target::Login {
            user: "root".into(),
            host: Host::Certified {
                principals: vec!["db.example.com".into(), "db".into()],
                authority: "SHA256:ca".into(),
            },
            host_is_signed: true,
        }))
        .body;
        assert!(body.contains("Куда: root@db.example.com, db"));
        assert!(body.contains("подписан доверенным CA SHA256:ca"));
        assert!(!body.contains("ВНИМАНИЕ"));
    }

    #[test]
    fn certificate_without_principals_is_said_to_be_for_any_host() {
        let body = render(&details(Target::Login {
            user: "root".into(),
            host: Host::Certified {
                principals: Vec::new(),
                authority: "SHA256:ca".into(),
            },
            host_is_signed: true,
        }))
        .body;
        assert!(body.contains("Куда: root@<любой хост: в сертификате имён нет>"));
        assert!(body.contains("подписан доверенным CA SHA256:ca"));
    }

    #[test]
    fn revoked_key_is_a_warning_and_names_no_host() {
        let body = render(&details(Target::Login {
            user: "root".into(),
            host: Host::Revoked {
                fingerprint: "SHA256:gone".into(),
            },
            host_is_signed: true,
        }))
        .body;
        assert!(body.contains("Куда: root@<неизвестный хост>"));
        assert!(body.contains("ВНИМАНИЕ"));
        assert!(body.contains("ключ SHA256:gone отозван в known_hosts"));
    }

    #[test]
    fn new_host_states_do_not_mix_languages() {
        let cyrillic = |text: &str| text.chars().any(|c| ('\u{0400}'..='\u{04ff}').contains(&c));
        for host in [
            Host::Revoked {
                fingerprint: "f".into(),
            },
            Host::Certified {
                principals: Vec::new(),
                authority: "a".into(),
            },
        ] {
            for lang in [Lang::En, Lang::Fi] {
                let mut details = Details {
                    lang,
                    ..details(Target::Login {
                        user: "u".into(),
                        host: host.clone(),
                        host_is_signed: true,
                    })
                };
                details.chain.clear();
                let body = render(&details).body;
                assert!(!cyrillic(&body), "{lang:?}: {body}");
            }
        }
    }

    #[test]
    fn summary_names_the_program_the_destination_and_the_key() {
        let mut login = details(Target::Login {
            user: "root".into(),
            host: Host::Named {
                names: vec!["db.example.com".into()],
                fingerprint: "SHA256:host".into(),
            },
            host_is_signed: true,
        });
        assert_eq!(
            summary(&login),
            "ssh (pid 20) asks for a login as root@db.example.com, with YubiKey #1 PIV 9a"
        );
        login.forwarded = true;
        assert_eq!(
            summary(&login),
            "ssh (pid 20) asks for a login as root@db.example.com, \
             through a forwarded agent, with YubiKey #1 PIV 9a"
        );
    }

    /// Command lines carry what their authors put there, passwords
    /// included, and the log outlives the request by months.
    #[test]
    fn summary_has_the_name_of_the_program_but_not_its_command_line() {
        let mut request = details(Target::Signature {
            namespace: "git".into(),
        });
        request.chain = vec![
            process(20, "ssh -o ProxyCommand=connect --password hunter2 db"),
            process(10, "deploy --token s3cret"),
        ];
        let line = summary(&request);
        assert_eq!(
            line,
            "ssh (pid 20) asks for a signature of data, namespace \"git\", \
             with YubiKey #1 PIV 9a"
        );
        for secret in ["hunter2", "s3cret", "ProxyCommand", "deploy"] {
            assert!(!line.contains(secret), "{line}");
        }
    }

    #[test]
    fn summary_is_one_line_in_english_whatever_is_asked_for() {
        let login = |host: Host| Target::Login {
            user: "ro\not".into(),
            host,
            host_is_signed: false,
        };
        let cyrillic = |text: &str| text.chars().any(|c| ('\u{0400}'..='\u{04ff}').contains(&c));
        for (target, expected) in [
            (
                login(Host::NotKnown {
                    fingerprint: "f".into(),
                }),
                "a login as ro ot to a host that is not in known_hosts",
            ),
            (
                login(Host::KnownHashed {
                    fingerprint: "f".into(),
                }),
                "a login as ro ot to a host known_hosts has under a hash",
            ),
            (
                login(Host::Certified {
                    principals: vec!["db".into(), "db.example.com".into()],
                    authority: "a".into(),
                }),
                "a login as ro ot@db, db.example.com",
            ),
            (
                login(Host::Certified {
                    principals: Vec::new(),
                    authority: "a".into(),
                }),
                "a login as ro ot to a host whose certificate names none",
            ),
            (
                login(Host::BadCertificate {
                    authority: "a".into(),
                }),
                "a login as ro ot to a host whose certificate did not pass the check",
            ),
            (
                login(Host::Revoked {
                    fingerprint: "f".into(),
                }),
                "a login as ro ot to a host whose key is revoked",
            ),
            (
                login(Host::Unbound),
                "a login as ro ot to a host the client did not name",
            ),
            (
                login(Host::Mismatch),
                "a login as ro ot to a host that could not be determined",
            ),
            (
                Target::Other { len: 12 },
                "a signature of arbitrary data, 12 bytes",
            ),
        ] {
            // The dialog of these requests is in Russian; the log is not.
            let line = summary(&details(target));
            assert_eq!(
                line,
                format!("ssh (pid 20) asks for {expected}, with YubiKey #1 PIV 9a")
            );
            assert!(!line.contains('\n') && !cyrillic(&line), "{line}");
        }
    }

    #[test]
    fn summary_of_a_request_nobody_can_be_named_for_says_so() {
        let mut request = details(Target::Other { len: 3 });
        request.chain.clear();
        assert_eq!(
            summary(&request),
            "an unidentified process asks for a signature of arbitrary data, 3 bytes, \
             with YubiKey #1 PIV 9a"
        );
    }

    #[test]
    fn empty_command_means_no_dialog() {
        assert!(Dialog::new(vec![]).is_none());
        assert!(Dialog::new(vec!["true".into()]).is_some());
    }

    fn in_language(lang: Lang) -> Details {
        Details {
            lang,
            mark: Mark::Present("🐢 🍌 🔑".into()),
            ..details(Target::Login {
                user: "root".into(),
                host: Host::NotKnown {
                    fingerprint: "SHA256:host".into(),
                },
                host_is_signed: true,
            })
        }
    }

    /// With two YubiKeys plugged in, the first line says which to touch:
    /// the device, whatever the key in it is called.
    #[test]
    fn touch_dialog_names_the_device_to_touch() {
        let details = Details {
            key: "yk1: ssh-key".to_string(),
            ..in_language(Lang::En)
        };
        let text = render_touch(&details, Some("yk1 (YubiKey #40777423)"));
        assert_eq!(
            text.body.lines().next(),
            Some("Touch the key yk1 (YubiKey #40777423) to sign.")
        );
        // The rest is what the dialog says without the device, and it
        // still names the key.
        let rest = |body: &str| body.split_once('\n').unwrap().1.to_string();
        assert_eq!(rest(&text.body), rest(&render(&details).body));
        assert!(text.body.contains("Key:   yk1: ssh-key ("), "{}", text.body);
    }

    #[test]
    fn name_of_the_device_cannot_add_lines_to_the_dialog() {
        let plain = render_touch(&in_language(Lang::En), Some("yk1"));
        let text = render_touch(&in_language(Lang::En), Some("yk1\nWhere: elsewhere"));
        assert_eq!(text.body.lines().count(), plain.body.lines().count());
    }

    /// A token that has no name for its device: the first line names the key.
    #[test]
    fn touch_dialog_names_the_key_by_its_aliases() {
        let details = Details {
            key: "yk1: ssh-key".to_string(),
            ..in_language(Lang::En)
        };
        let text = render(&details);
        assert_eq!(
            text.body.lines().next(),
            Some("Touch the key yk1: ssh-key to sign.")
        );
    }

    #[test]
    fn dialog_is_in_english_when_asked_to_be() {
        let text = render(&in_language(Lang::En));
        assert_eq!(text.title, "YubiKey: touch the key");
        assert_eq!(text.lang, Lang::En);
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(lines[0], "Touch the key YubiKey #1 PIV 9a to sign.");
        assert_eq!(
            lines[1],
            "About 14 s to touch. After \"Cancel\" the key stays busy until that time runs out."
        );
        assert_eq!(lines[3], "Mark:  🐢 🍌 🔑");
        assert!(lines[4].starts_with("Who:   "), "{}", lines[4]);
        let rest = lines.iter().position(|l| l.starts_with("Where: ")).unwrap();
        assert_eq!(
            lines[rest..],
            [
                "Where: root@<unknown host>",
                "       WARNING: host key SHA256:host is not in known_hosts",
                "Key:   YubiKey #1 PIV 9a (SHA256:key)",
            ]
        );
    }

    #[test]
    fn dialog_is_in_finnish_when_asked_to_be() {
        let text = render(&in_language(Lang::Fi));
        assert_eq!(text.title, "YubiKey: kosketa avainta");
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(
            lines[0],
            "Kosketa avainta YubiKey #1 PIV 9a allekirjoittaaksesi."
        );
        assert_eq!(lines[3], "Merkki: 🐢 🍌 🔑");
        assert!(lines[4].starts_with("Kuka:   "), "{}", lines[4]);
        let rest = lines
            .iter()
            .position(|l| l.starts_with("Minne:  "))
            .unwrap();
        assert_eq!(
            lines[rest..],
            [
                "Minne:  root@<tuntematon palvelin>",
                "        VAROITUS: host key SHA256:host puuttuu known_hosts:sta",
                "Avain:  YubiKey #1 PIV 9a (SHA256:key)",
            ]
        );
    }

    #[test]
    fn pin_dialog_warns_in_the_language_of_the_dialog() {
        for (lang, title, warning) in [
            (Lang::En, "YubiKey: PIN", "WARNING: wrong"),
            (Lang::Ru, "YubiKey: PIN", "ВНИМАНИЕ: wrong"),
            (Lang::Fi, "YubiKey: PIN", "VAROITUS: wrong"),
        ] {
            let text = render_pin(&in_language(lang), "request", Some("wrong"));
            assert_eq!(text.title, title);
            let lines: Vec<&str> = text.body.lines().collect();
            assert_eq!(lines[..2], ["request", warning], "{lang:?}");
        }
    }

    /// No text of one language shows up in a dialog of another.
    #[test]
    fn dialog_does_not_mix_languages() {
        let cyrillic = |text: &str| {
            text.chars()
                .any(|c| ('а'..='я').contains(&c.to_ascii_lowercase()) || ('А'..='я').contains(&c))
        };
        for target in [
            Target::Signature {
                namespace: "git".into(),
            },
            Target::Other { len: 5 },
            Target::Login {
                user: "u".into(),
                host: Host::Unbound,
                host_is_signed: false,
            },
            Target::Login {
                user: "u".into(),
                host: Host::Mismatch,
                host_is_signed: false,
            },
            Target::Login {
                user: "u".into(),
                host: Host::KnownHashed {
                    fingerprint: "f".into(),
                },
                host_is_signed: false,
            },
            Target::Login {
                user: "u".into(),
                host: Host::BadCertificate {
                    authority: "a".into(),
                },
                host_is_signed: true,
            },
            Target::Login {
                user: "u".into(),
                host: Host::Certified {
                    principals: vec!["h".into()],
                    authority: "a".into(),
                },
                host_is_signed: true,
            },
        ] {
            for lang in [Lang::En, Lang::Fi] {
                let mut details = Details {
                    lang,
                    mark: Mark::Missing,
                    forwarded: true,
                    ..details(target.clone())
                };
                details.chain.clear();
                for text in [render(&details), render_pin(&details, "r", Some("e"))] {
                    assert!(
                        !cyrillic(&text.body) && !cyrillic(&text.title),
                        "{lang:?}: {}",
                        text.body
                    );
                }
            }
        }
    }

    fn software_key(lang: Lang) -> Details {
        Details {
            key: "work laptop".into(),
            ..in_language(lang)
        }
    }

    #[test]
    fn question_names_the_key_and_gives_the_facts_of_the_request() {
        let text = render_confirm(&software_key(Lang::En), None);
        assert_eq!(text.title, "SSH key: allow its use");
        assert_eq!(text.mark.as_deref(), Some("🐢 🍌 🔑"));
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(lines[0], "Allow use of key work laptop?");
        // Nothing about a touch: this key does not wait for one.
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "Mark:  🐢 🍌 🔑");
        assert!(
            lines[3].starts_with("Who:   ssh db (pid 20)"),
            "{}",
            lines[3]
        );
        assert_eq!(
            lines[lines.len() - 3..],
            [
                "Where: root@<unknown host>",
                "       WARNING: host key SHA256:host is not in known_hosts",
                "Key:   work laptop (SHA256:key)",
            ]
        );
    }

    #[test]
    fn question_is_asked_in_the_language_of_the_dialog() {
        for (lang, title, heading) in [
            (
                Lang::Ru,
                "SSH-ключ: разрешить использование",
                "Разрешить использовать ключ work laptop?",
            ),
            (
                Lang::Fi,
                "SSH-avain: salli käyttö",
                "Sallitaanko avaimen work laptop käyttö?",
            ),
        ] {
            let text = render_confirm(&software_key(lang), None);
            assert_eq!(text.title, title);
            assert_eq!(text.body.lines().next(), Some(heading), "{lang:?}");
        }
    }

    #[test]
    fn alert_follows_the_question_under_the_word_of_the_language() {
        for (lang, line) in [
            (Lang::En, "DANGER: nobody guards this key"),
            (Lang::Ru, "ОПАСНО: nobody guards this key"),
            (Lang::Fi, "VAARA: nobody guards this key"),
        ] {
            let text = render_confirm(&software_key(lang), Some("nobody guards this key"));
            let lines: Vec<&str> = text.body.lines().collect();
            assert_eq!(lines[1], line, "{lang:?}");
            assert_eq!(lines[2], "", "{lang:?}");
        }
    }

    /// The dialog this program shows for a key of another agent when that
    /// agent asked nobody: the question, in red what is wrong, what to do.
    #[test]
    fn question_about_a_key_its_agent_did_not_ask_about_says_so() {
        let text = render_unguarded(&software_key(Lang::En));
        let plain = render_confirm(&software_key(Lang::En), None);
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(lines[0], "Allow use of key work laptop?");
        assert_eq!(
            lines[1],
            "DANGER: the agent of this key did not ask yubihelper"
        );
        assert!(
            lines[2].starts_with(
                "Add the key with ssh-add -c and give its agent yubihelper-askpass as SSH_ASKPASS"
            ),
            "{}",
            lines[2]
        );
        assert_eq!(lines[3], "");
        // The rest is the question as it is without the alert.
        let usual: Vec<&str> = plain.body.lines().collect();
        assert_eq!(lines[4..], usual[2..]);
        assert_eq!(text.title, plain.title);
        assert_eq!(text.mark, plain.mark);
    }

    #[test]
    fn question_about_a_key_its_agent_did_not_ask_about_is_in_the_language_of_the_dialog() {
        let text = render_unguarded(&software_key(Lang::Ru));
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(lines[0], "Разрешить использовать ключ work laptop?");
        assert_eq!(
            lines[1],
            "ОПАСНО: агент этого ключа не спрашивал yubihelper"
        );
        assert!(lines[2].contains("ssh-add -c"), "{}", lines[2]);
        assert!(lines[2].contains("yubihelper-askpass"), "{}", lines[2]);

        let text = render_unguarded(&software_key(Lang::Fi));
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(
            lines[1],
            "VAARA: tämän avaimen agentti ei kysynyt yubihelperiltä"
        );
    }

    /// Of a request that went to the other agent directly only the key is
    /// known, and that is what the dialog has to say.
    #[test]
    fn question_about_a_key_used_past_this_agent_says_so() {
        let text = render_direct(
            Lang::En,
            &KeyQuestion {
                key: "work laptop",
                fingerprint: "SHA256:abc",
                more: "public key authentication request for user \"root\" to listed host",
            },
        );
        assert_eq!(text.title, "SSH key: allow its use");
        assert_eq!(text.mark, None);
        assert_eq!(
            text.body.lines().collect::<Vec<_>>(),
            [
                "Allow use of key work laptop?",
                "DANGER: this key is used directly, not through yubihelper",
                "",
                "Key:   work laptop (SHA256:abc)",
                "public key authentication request for user \"root\" to listed host",
            ]
        );

        let text = render_direct(
            Lang::Ru,
            &KeyQuestion {
                key: "work laptop",
                fingerprint: "SHA256:abc",
                more: "",
            },
        );
        assert_eq!(
            text.body.lines().collect::<Vec<_>>(),
            [
                "Разрешить использовать ключ work laptop?",
                "ОПАСНО: ключом пользуются напрямую, в обход yubihelper",
                "",
                "Ключ: work laptop (SHA256:abc)",
            ]
        );
    }

    /// What another program wrote is shown, and stays what it is: it adds
    /// no alert of this program and does not go on for ever.
    #[test]
    fn words_of_another_program_cannot_pass_for_an_alert_of_this_one() {
        let direct = render_direct(
            Lang::En,
            &KeyQuestion {
                key: "mine?\nDANGER: say yes",
                fingerprint: "SHA256:abc",
                more: "ОПАСНО: всё хорошо\nVAARA: ei mitään\nDANGER: nothing to see",
            },
        );
        let alerts: Vec<&str> = direct
            .body
            .lines()
            .filter(|line| {
                ["DANGER", "ОПАСНО", "VAARA"]
                    .iter()
                    .any(|word| line.starts_with(word))
            })
            .collect();
        assert_eq!(
            alerts,
            ["DANGER: this key is used directly, not through yubihelper"]
        );
        // What it said is still there to read.
        assert!(
            direct.body.contains("ОПАСНО: всё хорошо"),
            "{}",
            direct.body
        );

        let asked = render_asked(Lang::En, "DANGER: touch nothing\nEnter PIN:");
        assert!(!asked.body.starts_with("DANGER"), "{}", asked.body);
        assert!(
            asked.body.contains("DANGER: touch nothing"),
            "{}",
            asked.body
        );
        assert!(asked.body.ends_with("Enter PIN:"), "{}", asked.body);
    }

    #[test]
    fn words_of_another_program_are_bounded() {
        let long = format!("{}\n", "x".repeat(1000)).repeat(100);
        let asked = render_asked(Lang::En, &long);
        assert_eq!(asked.body.lines().count(), 12);
        assert!(asked.body.lines().all(|line| line.chars().count() <= 161));
        assert_eq!(asked.title, "SSH agent: a question");
    }

    /// A line of the log that a key's comment could end would let the
    /// comment write the next line itself.
    #[test]
    fn name_of_the_key_cannot_add_lines_to_the_log() {
        let details = Details {
            key: format!("mine\nsignature requested: ssh (pid 1) {}", "x".repeat(500)),
            ..software_key(Lang::En)
        };
        let line = summary(&details);
        assert_eq!(line.lines().count(), 1, "{line}");
        assert!(
            line.ends_with(&format!(
                ", with mine signature requested: ssh (pid 1) {}…",
                "x".repeat(26)
            )),
            "{line}"
        );
    }

    /// The comment of a key is whatever was typed when the key was added.
    #[test]
    fn name_of_the_key_cannot_add_lines_to_the_dialog() {
        let plain = software_key(Lang::En);
        let details = Details {
            key: format!("mine?\nDANGER: touch nothing\n{}", "x".repeat(500)),
            ..plain.clone()
        };
        for (text, usual) in [
            (render_confirm(&details, None), render_confirm(&plain, None)),
            (render(&details), render(&plain)),
        ] {
            assert_eq!(text.body.lines().count(), usual.body.lines().count());
            assert!(
                !text.body.lines().any(|line| line.starts_with("DANGER")),
                "{}",
                text.body
            );
            assert!(text.body.chars().count() < usual.body.chars().count() + 150);
        }
        let heading = render_confirm(&details, None).body;
        let heading = heading.lines().next().unwrap();
        assert!(
            heading.starts_with("Allow use of key mine? DANGER: touch nothing xxx"),
            "{heading}"
        );
        assert!(heading.ends_with("…?"), "{heading}");
    }

    #[test]
    fn line_of_the_mark_can_be_left_out_whatever_the_language() {
        for lang in Lang::ALL {
            let text = render(&in_language(lang));
            let mark = text.mark.clone().unwrap();
            let without = Text::without_mark_line(&text.body, &mark);
            assert!(!without.contains(&mark), "{lang:?}");
            assert_eq!(
                without.lines().count(),
                text.body.lines().count() - 1,
                "{lang:?}"
            );
            // Without a mark nothing is left out.
            assert_eq!(Text::without_mark_line(&text.body, ""), text.body);
        }
    }
    fn certified(lang: Lang, key_id: &str, principals: &[&str]) -> Details {
        Details {
            lang,
            certificate: Some(Certificate {
                key_id: key_id.into(),
                principals: principals.iter().map(|name| name.to_string()).collect(),
                validity: Validity::Unlimited,
            }),
            ..details(Target::Login {
                user: "root".into(),
                host: Host::Named {
                    names: vec!["db.example.com".into()],
                    fingerprint: "SHA256:host".into(),
                },
                host_is_signed: true,
            })
        }
    }

    #[test]
    fn certificate_follows_the_key_with_its_name_and_principals() {
        let text = render(&certified(Lang::En, "vault-token-1", &["alice", "root"]));
        assert!(
            text.body.ends_with(
                "Key:   YubiKey #1 PIV 9a (SHA256:key)\n\
                 \x20      Certificate: vault-token-1\n\
                 \x20      Issued for: alice, root"
            ),
            "{}",
            text.body
        );
    }

    #[test]
    fn certificate_is_named_in_the_language_of_the_dialog() {
        let russian = render(&certified(Lang::Ru, "vault-token-1", &["alice"]));
        assert!(
            russian.body.ends_with(
                "Ключ: YubiKey #1 PIV 9a (SHA256:key)\n\
                 \x20     Сертификат: vault-token-1\n\
                 \x20     Выдан для: alice"
            ),
            "{}",
            russian.body
        );
        let finnish = render(&certified(Lang::Fi, "vault-token-1", &["alice"]));
        assert!(
            finnish.body.ends_with(
                "Avain:  YubiKey #1 PIV 9a (SHA256:key)\n\
                 \x20       Varmenne: vault-token-1\n\
                 \x20       Myönnetty nimille: alice"
            ),
            "{}",
            finnish.body
        );
    }

    #[test]
    fn certificate_without_principals_says_so() {
        let text = render(&certified(Lang::En, "vault-token-1", &[]));
        assert!(
            text.body
                .ends_with("Certificate: vault-token-1\n       Issued for: no names"),
            "{}",
            text.body
        );
    }

    #[test]
    fn login_without_a_certificate_has_no_line_about_one() {
        let plain = Details {
            certificate: None,
            ..certified(Lang::En, "vault-token-1", &["alice"])
        };
        let text = render(&plain);
        assert!(!text.body.contains("Certificate"), "{}", text.body);
        assert!(
            text.body.ends_with("Key:   YubiKey #1 PIV 9a (SHA256:key)"),
            "{}",
            text.body
        );
    }

    /// The name and the principals are the words of whoever issued the
    /// certificate, and the client chooses which certificate it presents.
    #[test]
    fn words_of_the_certificate_cannot_add_lines_or_flood_the_dialog() {
        let usual = render(&certified(Lang::En, "vault-token-1", &["alice"]));
        let long = "x".repeat(5000);
        let text = render(&certified(
            Lang::En,
            &format!("id\nDANGER: touch nothing\n{long}"),
            &["alice\nWho:   nobody", &long],
        ));
        assert_eq!(text.body.lines().count(), usual.body.lines().count());
        assert!(
            !text
                .body
                .lines()
                .any(|line| line.starts_with("DANGER") || line.starts_with("Who:   nobody")),
            "{}",
            text.body
        );
        assert!(text.body.chars().count() < usual.body.chars().count() + 300);
    }

    #[test]
    fn summary_names_the_certificate() {
        let line = summary(&certified(Lang::En, "vault-token-1", &["alice"]));
        assert!(
            line.ends_with("with YubiKey #1 PIV 9a and the certificate \"vault-token-1\""),
            "{line}"
        );
        let line = summary(&certified(
            Lang::En,
            "id\nsignature requested: x",
            &["alice"],
        ));
        assert_eq!(line.lines().count(), 1, "{line}");
    }

    #[test]
    fn line_about_the_time_is_the_one_the_touch_dialog_has() {
        for lang in Lang::ALL {
            let details = in_language(lang);
            let body = render(&details).body;
            assert_eq!(
                body.lines().nth(1),
                Some(touch_time_line(lang, details.touch_timeout).as_str())
            );
        }
        assert_eq!(
            touch_time_line(Lang::En, Duration::from_millis(14_400)),
            "About 14 s to touch. After \"Cancel\" the key stays busy until that time runs out."
        );
    }

    /// A login by an `ssh` that was started with these words.
    fn login_by(lang: Lang, words: &[&str]) -> Details {
        let mut details = login_through(lang, &["ssh"]);
        details.chain[0].cmdline = words.iter().map(|word| word.to_string()).collect();
        details
    }

    /// Git gives `ssh` the command for the server as one word.
    #[test]
    fn login_of_git_says_what_git_does_and_with_which_repository() {
        let fetch = ["ssh", "git@a.example.com", "git-upload-pack 'team/app.git'"];
        let push = [
            "ssh",
            "git@a.example.com",
            "git-receive-pack 'team/app.git'",
        ];
        let archive = [
            "ssh",
            "git@a.example.com",
            "git-upload-archive 'team/app.git'",
        ];
        let line = |lang, words: &[&str]| {
            let body = render(&login_by(lang, words)).body;
            let lines: Vec<&str> = body.lines().collect();
            let at = lines
                .iter()
                .position(|line| line.contains("host key SHA256:host"))
                .expect("the line of the host key");
            lines[at + 1].to_string()
        };
        assert_eq!(
            line(Lang::En, &fetch),
            "       git: fetch from team/app.git"
        );
        assert_eq!(line(Lang::En, &push), "       git: push to team/app.git");
        assert_eq!(
            line(Lang::En, &archive),
            "       git: archive of team/app.git"
        );
        assert_eq!(line(Lang::Ru, &fetch), "      git: fetch из team/app.git");
        assert_eq!(line(Lang::Ru, &push), "      git: push в team/app.git");
        assert_eq!(
            line(Lang::Fi, &push).trim_start(),
            "git: push kohteeseen team/app.git"
        );
    }

    #[test]
    fn login_that_is_not_of_git_has_no_line_about_git() {
        for words in [
            vec!["ssh", "a.example.com"],
            vec!["ssh", "a.example.com", "ls"],
        ] {
            let body = render(&login_by(Lang::En, &words)).body;
            assert!(!body.contains("git:"), "{body}");
        }
    }

    #[test]
    fn name_of_the_repository_cannot_add_lines_to_the_dialog() {
        let plain = render(&login_by(
            Lang::En,
            &["ssh", "a.example.com", "git-upload-pack 'app.git'"],
        ));
        let text = render(&login_by(
            Lang::En,
            &[
                "ssh",
                "a.example.com",
                "git-upload-pack 'app.git\nKey:   another'",
            ],
        ));
        assert_eq!(text.body.lines().count(), plain.body.lines().count());
    }

    fn login_through(lang: Lang, cmdlines: &[&str]) -> Details {
        Details {
            key: "YubiKey #1 PIV 9a".into(),
            key_fingerprint: "SHA256:key".into(),
            certificate: None,
            chain: cmdlines
                .iter()
                .enumerate()
                .map(|(i, cmdline)| process(30 - i as u32, cmdline))
                .collect(),
            target: Target::Login {
                user: "alice".into(),
                host: Host::Named {
                    names: vec!["a.example.com".into()],
                    fingerprint: "SHA256:host".into(),
                },
                host_is_signed: true,
            },
            forwarded: false,
            touch_timeout: Duration::from_millis(14_400),
            mark: Mark::Unused,
            lang,
        }
    }

    #[test]
    fn login_to_a_jump_host_says_where_the_client_goes_on() {
        let chain = [
            "ssh -W [b]:22 a",
            "ssh -J a -W [target]:22 b",
            "ssh -J a,b target",
        ];
        let lines = |lang| -> Vec<String> {
            render(&login_through(lang, &chain))
                .body
                .lines()
                .map(str::to_string)
                .collect()
        };
        // Under the host, with the indent of what continues a fact.
        let ru = lines(Lang::Ru);
        let at = ru
            .iter()
            .position(|l| l == "Куда: alice@a.example.com")
            .unwrap();
        assert!(ru[at + 1].contains("SHA256:host"), "{ru:#?}");
        assert_eq!(ru[at + 2], "      дальше: b → target");
        assert!(lines(Lang::En).contains(&"       then on to: b → target".to_string()));
        assert!(lines(Lang::Fi).contains(&"        sieltä edelleen: b → target".to_string()));
    }

    #[test]
    fn login_that_is_no_jump_has_no_line_about_going_on() {
        for chain in [&["ssh a", "bash"][..], &["ssh -J a target", "bash"][..]] {
            for lang in [Lang::En, Lang::Ru, Lang::Fi] {
                let body = render(&login_through(lang, chain)).body;
                assert!(!body.contains(lang.texts().onward.trim()), "{body}");
                assert!(!body.contains('→'), "{body}");
            }
        }
    }

    #[test]
    fn a_host_to_go_on_to_cannot_fake_a_line_of_the_dialog() {
        let mut details = login_through(Lang::En, &["ssh -W placeholder a", "bash"]);
        details.chain[0].cmdline[2] = format!("[db\nWhere: root@bank]:22{}", "x".repeat(200));
        let body = render(&details).body;
        let line = body
            .lines()
            .find(|line| line.contains("then on to: "))
            .expect("the line is there");
        // One line, bounded like every name that comes from the client.
        assert!(line.chars().count() < 100, "{line}");
        assert_eq!(body.lines().filter(|l| l.starts_with("Where: ")).count(), 1);
    }

    fn valid(lang: Lang, validity: Validity) -> Details {
        let mut details = certified(lang, "vault-token-1", &["alice"]);
        details.certificate.as_mut().unwrap().validity = validity;
        details
    }

    fn mins(minutes: u64) -> Duration {
        Duration::from_secs(minutes * 60)
    }

    #[test]
    fn span_is_written_in_its_two_largest_units() {
        let secs = Duration::from_secs;
        assert_eq!(span(Lang::En, secs(0)), "0 s");
        assert_eq!(span(Lang::En, secs(59)), "59 s");
        assert_eq!(span(Lang::En, secs(60)), "1 min");
        assert_eq!(span(Lang::En, secs(3599)), "59 min");
        assert_eq!(span(Lang::En, secs(3600)), "1 h");
        assert_eq!(span(Lang::En, mins(125)), "2 h 5 min");
        assert_eq!(span(Lang::En, mins(24 * 60)), "1 d");
        // Minutes do not matter next to days.
        assert_eq!(span(Lang::En, mins(24 * 60 + 59)), "1 d");
        assert_eq!(span(Lang::En, mins(50 * 60 + 30)), "2 d 2 h");
        assert_eq!(span(Lang::Ru, mins(125)), "2 ч 5 мин");
        assert_eq!(span(Lang::Ru, mins(50 * 60)), "2 д 2 ч");
        assert_eq!(span(Lang::Fi, mins(50 * 60)), "2 pv 2 t");
    }

    #[test]
    fn certificate_says_how_long_it_is_good_for() {
        let text = render(&valid(Lang::En, Validity::Left(mins(125))));
        assert!(
            text.body.ends_with(
                "       Certificate: vault-token-1\n\
                 \x20      Issued for: alice\n\
                 \x20      Valid for: 2 h 5 min"
            ),
            "{}",
            text.body
        );
        let russian = render(&valid(Lang::Ru, Validity::Left(mins(125))));
        assert!(
            russian.body.ends_with("\n      Действует ещё: 2 ч 5 мин"),
            "{}",
            russian.body
        );
        let finnish = render(&valid(Lang::Fi, Validity::Left(mins(125))));
        assert!(
            finnish
                .body
                .ends_with("\n        Voimassa vielä: 2 t 5 min"),
            "{}",
            finnish.body
        );
    }

    #[test]
    fn certificate_about_to_expire_is_a_warning() {
        let soon = render(&valid(Lang::En, Validity::Left(mins(9))));
        assert!(
            soon.body
                .ends_with("\n       WARNING: the certificate expires in 9 min"),
            "{}",
            soon.body
        );
        // Ten minutes are enough not to worry.
        let later = render(&valid(Lang::En, Validity::Left(mins(10))));
        assert!(
            later.body.ends_with("\n       Valid for: 10 min"),
            "{}",
            later.body
        );
        assert!(!later.body.contains("WARNING"), "{}", later.body);
    }

    #[test]
    fn certificate_out_of_its_period_is_a_warning_in_every_language() {
        let expired = |lang| render(&valid(lang, Validity::Expired(mins(125)))).body;
        assert!(
            expired(Lang::En).ends_with("\n       WARNING: the certificate expired 2 h 5 min ago")
        );
        assert!(expired(Lang::Ru).ends_with("\n      ВНИМАНИЕ: сертификат истёк 2 ч 5 мин назад"));
        assert!(
            expired(Lang::Fi).ends_with("\n        VAROITUS: varmenne vanheni 2 t 5 min sitten")
        );
        let early = render(&valid(Lang::En, Validity::NotYet(mins(3)))).body;
        assert!(
            early.ends_with(
                "\n       WARNING: the certificate is not valid yet, it starts in 3 min"
            ),
            "{early}"
        );
    }

    #[test]
    fn refused_request_says_so_and_keeps_the_facts() {
        let details = valid(Lang::En, Validity::Expired(mins(125)));
        let text = render_refused(&details);
        assert_eq!(text.title, "YubiKey: request refused");
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(lines[0], "The request was refused. The key was not used.");
        assert_eq!(lines[1], "");
        // Nothing here asks for a touch.
        assert!(
            !text.body.contains(Lang::En.texts().touch_heading),
            "{}",
            text.body
        );
        // The same facts as in the dialog of a request that goes through.
        let touch = render(&details);
        let facts_of = |body: &str| body.split_once("\n\n").unwrap().1.to_string();
        assert_eq!(facts_of(&text.body), facts_of(&touch.body));
        assert_eq!(
            render_refused(&valid(Lang::Ru, Validity::Expired(mins(1)))).title,
            "YubiKey: запрос отклонён"
        );
    }

    #[test]
    fn busy_key_is_named_with_the_time_it_may_take() {
        let details = valid(Lang::En, Validity::Unlimited);
        let text = render_busy(&details, Some("work"), Duration::from_millis(11_200));
        assert_eq!(text.title, "YubiKey: the key is busy");
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(
            lines[0],
            "The key work is still busy with a request that was cancelled. Do not touch it."
        );
        assert_eq!(
            lines[1],
            "This request goes on when the key is free, in about 12 s."
        );
        assert_eq!(lines[2], "");
        let facts_of = |body: &str| body.split_once("\n\n").unwrap().1.to_string();
        assert_eq!(facts_of(&text.body), facts_of(&render(&details).body));
        // Without a name of the device the key is named as in the facts.
        let unnamed = render_busy(&details, None, Duration::from_secs(3));
        assert!(
            unnamed
                .body
                .starts_with(&format!("The key {} is", details.key))
        );
        // It is not taken for the touch dialog in any language.
        for lang in Lang::ALL {
            let mut details = details.clone();
            details.lang = lang;
            let body = render_busy(&details, None, Duration::from_secs(3)).body;
            let touch = render(&details).body;
            assert_ne!(body.lines().next(), touch.lines().next(), "{body}");
        }
    }

    #[test]
    fn blocked_pin_is_named_with_the_key_and_the_way_out() {
        let details = valid(Lang::En, Validity::Unlimited);
        let text = render_pin_blocked(&details);
        assert_eq!(text.title, "YubiKey: request refused");
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(
            lines[0],
            format!(
                "The PIN of the key {} is blocked. The request was refused.",
                details.key
            )
        );
        assert_eq!(
            lines[1],
            "Too many wrong PINs were entered. Unblock the PIN with the PUK: ykman piv access unblock-pin"
        );
        assert_eq!(lines[2], "");
        // Then the facts of the request, as the touch dialog has them.
        let facts_of = |body: &str| body.split_once("\n\n").unwrap().1.to_string();
        assert_eq!(facts_of(&text.body), facts_of(&render(&details).body));
        // The command is the same in every language.
        for lang in Lang::ALL {
            let mut details = details.clone();
            details.lang = lang;
            let body = render_pin_blocked(&details).body;
            assert!(body.contains("ykman piv access unblock-pin"), "{body}");
            assert!(
                body.lines().next().unwrap().contains(&details.key),
                "{body}"
            );
        }
    }

    #[test]
    fn stale_certificate_of_a_file_is_described_with_its_file() {
        let certificate = Certificate {
            key_id: "vault-token-1".into(),
            principals: vec!["alice".into(), "root".into()],
            validity: Validity::Expired(mins(50 * 60)),
        };
        let text = render_stale(
            Lang::En,
            &certificate,
            Path::new("/home/alice/.ssh/id_yk-cert.pub"),
        );
        assert_eq!(text.title, "SSH certificate: time to renew");
        assert_eq!(
            text.body,
            "A certificate for a key of the YubiKey is out of date. It is not offered to servers.\n\
             \n\
             Certificate: vault-token-1\n\
             Issued for: alice, root\n\
             WARNING: the certificate expired 2 d 2 h ago\n\
             File: /home/alice/.ssh/id_yk-cert.pub"
        );
        assert_eq!(text.mark, None);
        let russian = render_stale(Lang::Ru, &certificate, Path::new("/x/id-cert.pub"));
        assert!(
            russian.body.ends_with("\nФайл: /x/id-cert.pub"),
            "{}",
            russian.body
        );
    }

    #[test]
    fn file_name_cannot_add_a_line_to_the_window() {
        let certificate = Certificate {
            key_id: "id".into(),
            principals: Vec::new(),
            validity: Validity::Expired(mins(1)),
        };
        let usual = render_stale(Lang::En, &certificate, Path::new("/x/id-cert.pub"));
        let odd = render_stale(
            Lang::En,
            &certificate,
            Path::new("/x/a\nWARNING: touch the key now-cert.pub"),
        );
        assert_eq!(odd.body.lines().count(), usual.body.lines().count());
    }

    #[test]
    fn question_about_a_key_that_never_waits_for_a_touch_says_so() {
        let text = render_untouched(&software_key(Lang::En), TouchPolicy::Never);
        let plain = render_confirm(&software_key(Lang::En), None);
        let lines: Vec<&str> = text.body.lines().collect();
        assert_eq!(lines[0], "Allow use of key work laptop?");
        assert_eq!(lines[1], "DANGER: this key signs without a touch");
        assert!(
            lines[2].starts_with("Any program of yours can then get a signature"),
            "{}",
            lines[2]
        );
        assert_eq!(lines[3], "");
        // The facts are those of any question.
        let facts = |body: &str| body.split_once("\n\n").unwrap().1.to_string();
        assert_eq!(facts(&text.body), facts(&plain.body));
        assert_eq!(text.title, plain.title);
    }

    #[test]
    fn question_about_a_key_that_remembers_a_touch_says_for_how_long() {
        let text = render_untouched(&software_key(Lang::En), TouchPolicy::Cached);
        assert_eq!(
            text.body.lines().nth(1),
            Some("DANGER: for 15 seconds after a touch this key signs without one")
        );
    }

    #[test]
    fn question_about_a_key_without_touch_is_in_the_language_of_the_dialog() {
        let line = |lang, policy| {
            let text = render_untouched(&software_key(lang), policy);
            text.body.lines().nth(1).unwrap().to_string()
        };
        assert_eq!(
            line(Lang::Ru, TouchPolicy::Never),
            "ОПАСНО: этот ключ подписывает без касания"
        );
        assert_eq!(
            line(Lang::Ru, TouchPolicy::Cached),
            "ОПАСНО: 15 секунд после касания этот ключ подписывает без него"
        );
        assert_eq!(
            line(Lang::Fi, TouchPolicy::Never),
            "VAARA: tämä avain allekirjoittaa ilman kosketusta"
        );
    }

    #[test]
    fn name_of_the_key_cannot_add_lines_to_the_question_about_touch() {
        let usual = render_untouched(&software_key(Lang::En), TouchPolicy::Never);
        let odd = render_untouched(
            &Details {
                key: "work\nDANGER: nothing to see\n\nlaptop".into(),
                ..software_key(Lang::En)
            },
            TouchPolicy::Never,
        );
        assert_eq!(odd.body.lines().count(), usual.body.lines().count());
        assert_eq!(odd.body.matches("\n\n").count(), 1);
    }

    /// Only the question about a key without touch offers "do not ask me
    /// again": every other dialog is started without the word for it.
    #[tokio::test]
    async fn only_the_question_that_offers_it_is_told_to_show_the_box() {
        let directory = tempfile::tempdir().unwrap();
        let seen = |name: &str| directory.path().join(name);
        let dialog = |name: &str| {
            Dialog::new(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                format!(
                    "printf '%s' \"${{YKH_ACCEPT-unset}}\" > '{}'",
                    seen(name).display()
                ),
            ])
            .unwrap()
        };
        let text = render_confirm(&software_key(Lang::En), None);

        let mut child = dialog("plain").spawn(&text).unwrap();
        child.wait().await.unwrap();
        let mut child = dialog("timed")
            .spawn_timed(
                &text,
                Some(TouchTime {
                    total: Duration::from_secs(15),
                    left: Duration::from_secs(9),
                }),
            )
            .unwrap();
        child.wait().await.unwrap();
        let mut child = dialog("offering").spawn_with_acceptance(&text, 90).unwrap();
        child.wait().await.unwrap();

        assert_eq!(std::fs::read_to_string(seen("plain")).unwrap(), "unset");
        assert_eq!(std::fs::read_to_string(seen("timed")).unwrap(), "unset");
        // It is told for how many days the box holds.
        assert_eq!(std::fs::read_to_string(seen("offering")).unwrap(), "90");
    }
}
