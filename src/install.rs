//! `yubihelper install`: sets the agent up for a desktop session.
//!
//! The command first says what system it found and what it is going to do,
//! step by step. It changes nothing until it is run with `--apply`.
//!
//! The setup makes yubihelper the SSH agent of the whole session, in front
//! of the agent the desktop runs. It is made of files of this program's own
//! (two user units, a drop-in for each other agent, a link) and of one
//! block of lines at the end of `~/.ssh/config`.

use std::fmt::Write as _;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::daemon;
use crate::platform;

/// The unit that runs the agent.
const AGENT_UNIT: &str = "yubihelper.service";
/// The unit that points the session at the agent.
const SOCKET_UNIT: &str = "yubihelper-auth-sock.service";
/// The agents of a desktop session that this setup knows how to stand in
/// front of, by the user unit that runs them.
const GCR_UNIT: &str = "gcr-ssh-agent.service";
const SSH_AGENT_UNIT: &str = "ssh-agent.service";
/// The name of the drop-in this setup gives to a unit of another agent.
const DROP_IN: &str = "yubihelper.conf";
/// The name the program is an askpass under.
const ASKPASS: &str = crate::askpass::PROGRAM;

const AGENT_UNIT_TEXT: &str = include_str!("../dist/yubihelper.service");
const SOCKET_UNIT_TEXT: &str = include_str!("../dist/yubihelper-auth-sock.service");
const SSH_AGENT_DROP_IN_TEXT: &str = include_str!("../dist/ssh-agent.service.d/yubihelper.conf");
const GCR_DROP_IN_TEXT: &str = include_str!("../dist/gcr-ssh-agent.service.d/yubihelper.conf");

/// The entry a desktop looks the icon of the dialogs up by. It is not shown
/// among the applications, and starting it would only print the version.
const DESKTOP_ENTRY_TEXT: &str = "[Desktop Entry]\n\
    Type=Application\n\
    Name=yubihelper\n\
    Comment=SSH agent for YubiKey with a touch prompt\n\
    Exec=\"@program@\" --version\n\
    Icon=@icon@\n\
    StartupWMClass=@app@\n\
    NoDisplay=true\n";

/// The lines around what this setup adds to a file the user keeps.
const BLOCK_BEGIN: &str = "# >>> yubihelper >>>";
const BLOCK_END: &str = "# <<< yubihelper <<<";

/// The distributions this setup was tried on, by `ID` and `VERSION_ID`.
const TRIED: [(&str, &str); 1] = [("ubuntu", "26.04")];

/// What `/etc/os-release` says about a Linux distribution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Release {
    /// The name to show: `PRETTY_NAME`, or what can be made of the rest.
    pub name: String,
    pub id: String,
    /// The distributions this one is built on, `ID_LIKE`.
    pub like: Vec<String>,
    pub version: String,
}

impl Release {
    /// Reads the text of an `os-release` file.
    pub fn parse(text: &str) -> Self {
        let value = |wanted: &str| {
            text.lines()
                .filter_map(|line| line.trim().split_once('='))
                .find(|(name, _)| *name == wanted)
                .map(|(_, value)| value.trim().trim_matches(['"', '\'']).to_owned())
                .filter(|value| !value.is_empty())
        };
        let id = value("ID").unwrap_or_default();
        let version = value("VERSION_ID").unwrap_or_default();
        let name = value("PRETTY_NAME")
            .or_else(|| {
                value("NAME").map(|name| match version.is_empty() {
                    true => name,
                    false => format!("{name} {version}"),
                })
            })
            .unwrap_or_else(|| "Linux".to_owned());
        Self {
            name,
            like: value("ID_LIKE")
                .map(|like| like.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default(),
            id,
            version,
        }
    }

    fn is(&self, family: &str) -> bool {
        self.id == family || self.like.iter().any(|like| like == family)
    }

    fn tried(&self) -> bool {
        TRIED
            .iter()
            .any(|(id, version)| self.id == *id && self.version == *version)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Os {
    Linux(Release),
    MacOs { version: Option<String> },
    Other,
}

/// The user session of systemd and the other agents it runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Session {
    /// `gcr-ssh-agent.service`, the agent of GNOME.
    pub gcr: bool,
    /// `ssh-agent.service`, the agent of OpenSSH.
    pub ssh_agent: bool,
}

impl Session {
    /// Reads what `systemctl list-unit-files --no-legend` prints: a unit
    /// file a line, its name first.
    pub fn of_unit_files(listing: &str) -> Self {
        let listed = |unit: &str| {
            listing
                .lines()
                .any(|line| line.split_whitespace().next() == Some(unit))
        };
        Self {
            gcr: listed(GCR_UNIT),
            ssh_agent: listed(SSH_AGENT_UNIT),
        }
    }

    fn agents(self) -> Vec<&'static str> {
        [(self.gcr, GCR_UNIT), (self.ssh_agent, SSH_AGENT_UNIT)]
            .into_iter()
            .filter_map(|(found, unit)| found.then_some(unit))
            .collect()
    }
}

/// What the setup depends on, as found on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct System {
    pub os: Os,
    /// The desktop, such as "GNOME".
    pub desktop: Option<String>,
    /// `true` for Wayland, `false` for X11, `None` when neither was seen.
    pub wayland: Option<bool>,
    /// `None`: there is no user session of systemd to set up.
    pub session: Option<Session>,
    /// Whether the PC/SC daemon is there. `None` where the system has smart
    /// card support of its own.
    pub pcsc: Option<bool>,
}

/// The desktop and its display, from the variables a session sets.
fn desktop_of(variable: impl Fn(&str) -> Option<String>) -> (Option<String>, Option<bool>) {
    let set = |name: &str| variable(name).filter(|value| !value.is_empty());
    // `ubuntu:GNOME`: the desktop itself is named last.
    let desktop = set("XDG_CURRENT_DESKTOP")
        .and_then(|names| names.rsplit(':').next().map(str::to_owned))
        .filter(|name| !name.is_empty());
    let wayland = match set("XDG_SESSION_TYPE").as_deref() {
        Some("wayland") => Some(true),
        Some("x11") => Some(false),
        _ if set("WAYLAND_DISPLAY").is_some() => Some(true),
        _ if set("DISPLAY").is_some() => Some(false),
        _ => None,
    };
    (desktop, wayland)
}

/// One variable among the lines `systemctl show-environment` prints.
fn variable_in(environment: &str, wanted: &str) -> Option<String> {
    environment
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(name, _)| *name == wanted)
        .map(|(_, value)| value.to_owned())
}

impl System {
    /// Looks at the machine the program runs on.
    pub fn detect(manager: &dyn Manager) -> Self {
        let environment = manager.environment();
        // The program may be run from a shell outside the desktop, an ssh
        // login for one. The session manager knows the desktop then.
        let (desktop, wayland) = desktop_of(|name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .or_else(|| variable_in(environment.as_deref()?, name))
        });
        let os = if cfg!(target_os = "macos") {
            let version = std::process::Command::new("sw_vers")
                .arg("-productVersion")
                .stderr(std::process::Stdio::null())
                .output()
                .ok()
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
                .filter(|version| !version.is_empty());
            Os::MacOs { version }
        } else if cfg!(target_os = "linux") {
            Os::Linux(
                std::fs::read_to_string("/etc/os-release")
                    .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
                    .map(|text| Release::parse(&text))
                    .unwrap_or_else(|_| Release::parse("")),
            )
        } else {
            Os::Other
        };
        let linux = matches!(os, Os::Linux(_));
        Self {
            os,
            desktop,
            wayland,
            session: (linux && environment.is_some())
                .then(|| Session::of_unit_files(&manager.unit_files(&[GCR_UNIT, SSH_AGENT_UNIT]))),
            pcsc: linux.then(|| Path::new("/run/pcscd/pcscd.comm").exists()),
        }
    }

    /// Why there is no setup for this system, if there is none.
    fn unsupported(&self) -> Option<&'static str> {
        match (&self.os, self.session) {
            (Os::Linux(_), Some(_)) => None,
            (Os::Linux(_), None) => Some("no user session of systemd was found"),
            (Os::MacOs { .. }, _) => Some("it sets up Linux with systemd only, not macOS"),
            (Os::Other, _) => Some("it sets up Linux with systemd only"),
        }
    }
}

/// Where the setup puts its files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Places {
    pub home: PathBuf,
    /// The units of the user: `$XDG_CONFIG_HOME/systemd/user`.
    pub units: PathBuf,
    /// The programs of the user: `~/.local/bin`.
    pub bin: PathBuf,
    pub ssh_config: PathBuf,
    /// `$XDG_DATA_HOME`.
    pub data: PathBuf,
    /// The file of this program.
    pub program: PathBuf,
    /// The socket of the agent, when the configuration puts it somewhere
    /// else than where it is by default.
    pub socket: Option<PathBuf>,
}

impl Places {
    /// The places of the user the program runs as.
    pub fn of_user(program: PathBuf, socket: PathBuf) -> Self {
        let home = platform::home_dir();
        Self {
            socket: Some(socket).filter(|socket| *socket != platform::default_socket_path()),
            units: platform::config_home().join("systemd/user"),
            bin: home.join(".local/bin"),
            ssh_config: home.join(".ssh/config"),
            data: platform::data_home(),
            home,
            program,
        }
    }

    fn askpass(&self) -> PathBuf {
        self.bin.join(ASKPASS)
    }

    fn drop_in(&self, unit: &str) -> PathBuf {
        self.units.join(format!("{unit}.d")).join(DROP_IN)
    }

    /// A path as the user writes it: under the home directory with `~`.
    fn show(&self, path: &Path) -> String {
        match path.strip_prefix(&self.home) {
            Ok(rest) if !self.home.as_os_str().is_empty() => format!("~/{}", rest.display()),
            _ => path.display().to_string(),
        }
    }
}

/// The two files a desktop needs to show the icon of the dialogs: the
/// picture and the entry that points to it. Each with the path, the text,
/// and the text with a mark in place of what differs between machines.
pub fn icon_files(data: &Path, program: &Path) -> [(PathBuf, String, String); 2] {
    let icon = data
        .join("icons/hicolor/scalable/apps")
        .join(format!("{}.svg", crate::ui::APP_ID));
    let entry = data
        .join("applications")
        .join(format!("{}.desktop", crate::ui::APP_ID));
    let template = DESKTOP_ENTRY_TEXT.replace("@app@", crate::ui::APP_ID);
    let text = template
        .replace("@program@", &program.display().to_string())
        .replace("@icon@", &icon.display().to_string());
    let picture = crate::icon::svg();
    [(icon, picture.clone(), picture), (entry, text, template)]
}

/// The session manager, as far as the setup needs it.
pub trait Manager {
    /// What `show-environment` prints. `None`: there is no manager to ask.
    fn environment(&self) -> Option<String>;
    /// What `list-unit-files` prints for these units.
    fn unit_files(&self, units: &[&str]) -> String;
    fn enabled(&self, unit: &str) -> bool;
    /// Runs `systemctl --user` with these arguments.
    fn run(&self, arguments: &[&str]) -> io::Result<()>;
}

/// `systemctl --user`.
pub struct Systemctl;

impl Systemctl {
    fn output(arguments: &[&str]) -> io::Result<std::process::Output> {
        std::process::Command::new("systemctl")
            .arg("--user")
            .args(arguments)
            .stdin(std::process::Stdio::null())
            .output()
    }
}

impl Manager for Systemctl {
    fn environment(&self) -> Option<String> {
        Self::output(&["show-environment"])
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn unit_files(&self, units: &[&str]) -> String {
        let mut arguments = vec!["list-unit-files", "--no-legend", "--no-pager"];
        arguments.extend(units);
        // The status says whether any unit was found, which the text says
        // as well.
        Self::output(&arguments)
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default()
    }

    fn enabled(&self, unit: &str) -> bool {
        Self::output(&["is-enabled", unit])
            .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).trim() == "enabled")
    }

    fn run(&self, arguments: &[&str]) -> io::Result<()> {
        let output = Self::output(arguments)?;
        match output.status.success() {
            true => Ok(()),
            false => Err(io::Error::other(format!(
                "systemctl --user {}: {}",
                arguments.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ))),
        }
    }
}

/// One change to the machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// A file of this setup with this text.
    Write {
        path: PathBuf,
        text: String,
    },
    /// A link to a file.
    Link {
        path: PathBuf,
        target: PathBuf,
    },
    /// Lines between the marks of this setup, at the end of a file the user
    /// keeps.
    Block {
        path: PathBuf,
        lines: String,
    },
    Enable {
        unit: &'static str,
    },
    /// Has the session manager read the unit files again. Due when a file
    /// among the units was changed.
    Reload,
    Disable {
        unit: &'static str,
    },
    /// Removes a file of this setup. `template` is its text with a mark,
    /// `@name@`, in place of what differs between machines: a file with
    /// another text was changed by hand and stays.
    Delete {
        path: PathBuf,
        template: String,
    },
    /// Removes a link, if it leads to this file or to one of the same name:
    /// the program may have moved since.
    Unlink {
        path: PathBuf,
        target: PathBuf,
    },
    /// Removes the lines between the marks of this setup.
    Unblock {
        path: PathBuf,
    },
}

/// How an action compares with what is on the machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// To do, with the word for it and the word for it when done.
    Due(&'static str, &'static str),
    /// Nothing to do, and why.
    Settled(&'static str),
    /// Cannot be done, and why. Nothing is changed while an action is so.
    Blocked(String),
}

/// Whether `text` is `template` with something on one line in place of
/// each `@name@` mark.
fn fits(template: &str, text: &str) -> bool {
    let mut parts = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('@') {
        let Some(length) = rest[start + 1..].find('@') else {
            break;
        };
        let name = &rest[start + 1..start + 1 + length];
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_lowercase()) {
            break;
        }
        parts.push(&rest[..start]);
        rest = &rest[start + length + 2..];
    }
    let Some(mut text) = text.strip_prefix(parts.first().copied().unwrap_or(rest)) else {
        return false;
    };
    if parts.is_empty() {
        return text.is_empty();
    }
    for part in parts.iter().skip(1).chain([&rest]) {
        // What stands for a mark ends where its line does, at the latest.
        let line = text.find('\n').unwrap_or(text.len());
        let found = match part.is_empty() {
            true => Some(line),
            false => text
                .match_indices(part)
                .map(|(at, _)| at)
                .find(|at| *at <= line),
        };
        let Some(at) = found else {
            return false;
        };
        text = &text[at + part.len()..];
    }
    text.is_empty()
}

/// The block of this setup as it stands in a file.
fn block(lines: &str) -> String {
    format!("{BLOCK_BEGIN}\n{lines}{BLOCK_END}\n")
}

/// Where the block of this setup is in `text`: from the start of its first
/// line to the end of its last.
fn block_in(text: &str) -> Option<std::ops::Range<usize>> {
    let begin = text
        .match_indices(BLOCK_BEGIN)
        .map(|(at, _)| at)
        .find(|at| *at == 0 || text[..*at].ends_with('\n'))?;
    let end = begin + text[begin..].find(BLOCK_END)? + BLOCK_END.len();
    let end = end + usize::from(text[end..].starts_with('\n'));
    Some(begin..end)
}

/// `text` with the block of this setup holding `lines`: in place of the
/// block that is there, or at the end, a blank line apart from the rest.
fn with_block(text: &str, lines: &str) -> String {
    let block = block(lines);
    match block_in(text) {
        Some(at) => format!("{}{block}{}", &text[..at.start], &text[at.end..]),
        None if text.is_empty() => block,
        None => {
            let line_end = if text.ends_with('\n') { "" } else { "\n" };
            format!("{text}{line_end}\n{block}")
        }
    }
}

/// `text` without the block of this setup and the blank line before it.
/// `None`: there is no block.
fn without_block(text: &str) -> Option<String> {
    let at = block_in(text)?;
    let before = &text[..at.start];
    let before = before.strip_suffix("\n\n").map_or(before, |kept| {
        // The line before the blank one keeps its end.
        &before[..kept.len() + 1]
    });
    Some(format!("{before}{}", &text[at.end..]))
}

impl Action {
    /// What the action would do to the machine as it is.
    pub fn state(&self, manager: &dyn Manager, changed: bool) -> State {
        let read = |path: &Path| match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(State::Blocked(format!("it cannot be read: {e}"))),
        };
        match self {
            Self::Write { path, text } => match read(path) {
                Ok(None) => State::Due("create", "created"),
                Ok(Some(found)) if found == *text => State::Settled("up to date"),
                Ok(Some(_)) => State::Due("replace", "replaced"),
                Err(blocked) => blocked,
            },
            Self::Link { path, target } => match std::fs::symlink_metadata(path) {
                Err(_) => State::Due("link", "linked"),
                Ok(found) if !found.file_type().is_symlink() => {
                    State::Blocked("a file that is not a link is in the way".to_owned())
                }
                Ok(_) if std::fs::read_link(path).is_ok_and(|found| found == *target) => {
                    State::Settled("up to date")
                }
                Ok(_) => State::Due("replace", "replaced"),
            },
            Self::Block { path, lines } => match read(path) {
                Ok(None) => State::Due("create", "created"),
                Ok(Some(found)) => match block_in(&found) {
                    None => State::Due("add to", "added to"),
                    Some(at) if found[at.clone()] == block(lines) => State::Settled("up to date"),
                    Some(_) => State::Due("update", "updated"),
                },
                Err(blocked) => blocked,
            },
            Self::Enable { unit } => match manager.enabled(unit) {
                true => State::Settled("enabled already"),
                false => State::Due("run", "ran"),
            },
            Self::Disable { unit } => match manager.enabled(unit) {
                true => State::Due("run", "ran"),
                false => State::Settled("not enabled"),
            },
            Self::Reload => match changed {
                true => State::Due("run", "ran"),
                false => State::Settled("not needed"),
            },
            Self::Delete { path, template } => match read(path) {
                Ok(None) => State::Settled("not there"),
                Ok(Some(found)) if fits(template, &found) => State::Due("remove", "removed"),
                Ok(Some(_)) => State::Settled("changed by hand, kept"),
                Err(blocked) => blocked,
            },
            Self::Unlink { path, target } => match std::fs::read_link(path) {
                Ok(found) if found == *target || found.file_name() == target.file_name() => {
                    State::Due("remove", "removed")
                }
                Ok(_) => State::Settled("leads elsewhere, kept"),
                Err(_) if path.exists() => State::Settled("not a link, kept"),
                Err(_) => State::Settled("not there"),
            },
            Self::Unblock { path } => match read(path) {
                Ok(Some(found)) if block_in(&found).is_some() => State::Due("remove", "removed"),
                Ok(_) => State::Settled("no block there"),
                Err(blocked) => blocked,
            },
        }
    }

    /// Whether the action changes a file the session manager has to read
    /// again.
    fn among_units(&self, places: &Places) -> bool {
        match self {
            Self::Write { path, .. } | Self::Delete { path, .. } => path.starts_with(&places.units),
            _ => false,
        }
    }

    /// What the action is about, for one line of the report.
    fn subject(&self, places: &Places) -> String {
        match self {
            Self::Write { path, .. } | Self::Block { path, .. } | Self::Delete { path, .. } => {
                places.show(path)
            }
            Self::Unblock { path } => format!("the yubihelper block in {}", places.show(path)),
            Self::Link { path, target } => {
                format!("{} -> {}", places.show(path), places.show(target))
            }
            Self::Unlink { path, .. } => places.show(path),
            Self::Enable { unit } => format!("systemctl --user enable {unit}"),
            Self::Disable { unit } => format!("systemctl --user disable {unit}"),
            Self::Reload => "systemctl --user daemon-reload".to_owned(),
        }
    }

    /// The text the action puts into a file, if it puts any.
    fn text(&self) -> Option<String> {
        match self {
            Self::Write { text, .. } => Some(text.clone()),
            Self::Block { lines, .. } => Some(block(lines)),
            _ => None,
        }
    }

    /// Does it. Only called for an action that is due.
    fn perform(&self, manager: &dyn Manager) -> io::Result<()> {
        let make_parent = |path: &Path, mode: u32| match path.parent() {
            Some(parent) if !parent.exists() => std::fs::DirBuilder::new()
                .recursive(true)
                .mode(mode)
                .create(parent),
            _ => Ok(()),
        };
        match self {
            Self::Write { path, text } => {
                make_parent(path, 0o755)?;
                std::fs::write(path, text)
            }
            Self::Link { path, target } => {
                make_parent(path, 0o755)?;
                // Only a link can be here: anything else blocks the action.
                match std::fs::remove_file(path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                std::os::unix::fs::symlink(target, path)
            }
            Self::Block { path, lines } => {
                // What `ssh` asks of its directory and its configuration.
                make_parent(path, 0o700)?;
                match std::fs::read_to_string(path) {
                    // Written in place: the file may be a link into the
                    // user's own collection of settings.
                    Ok(found) => std::fs::write(path, with_block(&found, lines)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        std::fs::write(path, with_block("", lines))?;
                        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    }
                    Err(e) => Err(e),
                }
            }
            Self::Enable { unit } => manager.run(&["enable", unit]),
            Self::Disable { unit } => manager.run(&["disable", unit]),
            Self::Reload => manager.run(&["daemon-reload"]),
            Self::Delete { path, .. } => {
                std::fs::remove_file(path)?;
                // The directory of a drop-in is of this setup as well, when
                // nothing else is in it.
                if let Some(parent) = path.parent()
                    && parent.extension().is_some_and(|extension| extension == "d")
                {
                    let _ = std::fs::remove_dir(parent);
                }
                Ok(())
            }
            Self::Unlink { path, .. } => std::fs::remove_file(path),
            Self::Unblock { path } => {
                let found = std::fs::read_to_string(path)?;
                match without_block(&found) {
                    // Nothing but the block: the file was made for it.
                    Some(rest) if rest.is_empty() => std::fs::remove_file(path),
                    Some(rest) => std::fs::write(path, rest),
                    None => Ok(()),
                }
            }
        }
    }
}

/// One thing the setup does, with what it takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub title: String,
    /// Why, and what it means for the user. Wrapped lines.
    pub why: String,
    pub actions: Vec<Action>,
    /// What the user should know about this step on this machine.
    pub notes: Vec<String>,
}

impl Step {
    fn new(title: &str, why: &str) -> Self {
        Self {
            title: title.to_owned(),
            why: why.to_owned(),
            actions: Vec::new(),
            notes: Vec::new(),
        }
    }
}

/// A word of a unit file that systemd reads as `text`. `command`: the word
/// is part of a command line, where a dollar sign starts a variable.
fn unit_word(text: &str, command: bool) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+:@,=".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        return text.to_owned();
    }
    let mut word = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => word.extend(['\\', c]),
            '%' => word.push_str("%%"),
            '$' if command => word.push_str("$$"),
            _ => word.push(c),
        }
    }
    word.push('"');
    word
}

/// The line of `ssh_config` that has `ssh` show its mark, if the path of
/// the program can be written there.
fn mark_line(program: &Path) -> Option<String> {
    let program = program.to_str()?;
    // `ssh_config` has no way to write these inside a quoted argument.
    if program.contains(['"', '\\']) || program.chars().any(char::is_control) {
        return None;
    }
    // A percent sign starts a token of `ssh_config`.
    let program = daemon::quote(program).replace('%', "%%");
    Some(format!("Match exec \"{program} tag %h\""))
}

/// Other drop-ins of `unit` that set what the drop-in of this setup sets.
fn rival_drop_ins(places: &Places, unit: &str) -> Vec<PathBuf> {
    let own = places.drop_in(unit);
    let Some(entries) = own.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return Vec::new();
    };
    let mut rivals: Vec<PathBuf> = entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| *path != own && path.extension().is_some_and(|e| e == "conf"))
        .filter(|path| {
            std::fs::read_to_string(path)
                .is_ok_and(|text| text.contains("SSH_ASKPASS") || text.contains("HOME="))
        })
        .collect();
    rivals.sort();
    rivals
}

/// The text of the drop-in for the unit of another agent.
fn drop_in_text(places: &Places, unit: &str) -> String {
    let template = match unit {
        GCR_UNIT => GCR_DROP_IN_TEXT,
        _ => SSH_AGENT_DROP_IN_TEXT,
    };
    let askpass = format!("SSH_ASKPASS={}", places.askpass().display());
    template.replace(
        "Environment=SSH_ASKPASS=@askpass@",
        &format!("Environment={}", unit_word(&askpass, false)),
    )
}

/// The steps that set the agent up on a system with a user session of
/// systemd.
pub fn plan(system: &System, session: Session, places: &Places) -> Vec<Step> {
    let mut steps = Vec::new();

    let mut step = Step::new(
        "Run the agent as a service of the graphical session.",
        "systemd starts yubihelper when you log in to the desktop and stops it\n\
         when you log out.",
    );
    step.actions.push(Action::Write {
        path: places.units.join(AGENT_UNIT),
        text: AGENT_UNIT_TEXT.replace(
            "@program@",
            &unit_word(&places.program.to_string_lossy(), true),
        ),
    });
    step.actions.push(Action::Enable { unit: AGENT_UNIT });
    steps.push(step);

    let mut step = Step::new(
        "Make yubihelper the SSH agent of the whole session.",
        "A small unit sets SSH_AUTH_SOCK for the session. It runs after the other\n\
         agents have set the variable and before any program starts. Terminals\n\
         and graphical programs then talk to yubihelper, and yubihelper passes on\n\
         to the other agent what is not about the YubiKey.",
    );
    step.actions.push(Action::Write {
        path: places.units.join(SOCKET_UNIT),
        text: SOCKET_UNIT_TEXT.replace(
            "@socket@",
            &match &places.socket {
                Some(socket) => unit_word(&format!("SSH_AUTH_SOCK={}", socket.display()), true),
                // A service of the session has a runtime directory whether
                // or not this shell has one: the default is written the way
                // the unit reads it.
                None => "SSH_AUTH_SOCK=%t/yubihelper/agent.sock".to_owned(),
            },
        ),
    });
    step.actions.push(Action::Enable { unit: SOCKET_UNIT });
    steps.push(step);

    let agents = session.agents();
    let mut step = Step::new(
        "Let the other agent ask through yubihelper.",
        "For a key added with `ssh-add -c`, the other agent asks before each use,\n\
         whoever wants the signature. With yubihelper as its askpass you get one\n\
         dialog that says who asks and where the login goes.",
    );
    if agents.is_empty() {
        step.notes.push(format!(
            "No agent with a user unit was found ({GCR_UNIT}, {SSH_AGENT_UNIT}). \
             Nothing to do here."
        ));
    } else {
        step.actions.push(Action::Link {
            path: places.askpass(),
            target: places.program.clone(),
        });
    }
    for unit in &agents {
        step.actions.push(Action::Write {
            path: places.drop_in(unit),
            text: drop_in_text(places, unit),
        });
        for rival in rival_drop_ins(places, unit) {
            step.notes.push(format!(
                "{} sets the same variables for {unit}. Of two drop-ins, the one whose \
                 name sorts last wins.",
                places.show(&rival)
            ));
        }
    }
    steps.push(step);

    if session.gcr {
        let mut step = Step::new(
            "Stop gcr-ssh-agent from loading the keys in ~/.ssh by itself.",
            "gcr-ssh-agent lists the keys in ~/.ssh as if they were in the agent, and\n\
             adds them at first use without `-c`. Nothing ever asks about such a key.\n\
             It has no setting for this. The drop-in of the step before gives it a\n\
             HOME that does not exist, so it finds no keys. This relies on how\n\
             gcr 4.4 looks for the directory.",
        );
        step.notes.push(
            "After this you add your keys yourself: `ssh-add -c ~/.ssh/id_ed25519`, \
             keychain, or `AddKeysToAgent confirm` in ~/.ssh/config."
                .to_owned(),
        );
        steps.push(step);
    }

    let mut step = Step::new(
        "Show a mark that tells your ssh from another one.",
        "`ssh` prints three emoji in the terminal, and the dialog for that `ssh`\n\
         shows the same three. The line that does it starts a block in\n\
         ~/.ssh/config, so it goes to the end of the file.",
    );
    let elsewhere = std::fs::read_to_string(&places.ssh_config)
        .ok()
        .map(|text| without_block(&text).unwrap_or(text))
        .is_some_and(|text| text.contains("yubihelper tag"));
    match mark_line(&places.program) {
        _ if elsewhere => step.notes.push(format!(
            "{} has a `yubihelper tag` line of your own. Nothing to add.",
            places.show(&places.ssh_config)
        )),
        Some(line) => step.actions.push(Action::Block {
            path: places.ssh_config.clone(),
            lines: format!(
                "# Added by `yubihelper install`. Keep this block at the end of the file.\n\
                 {line}\n"
            ),
        }),
        None => step.notes.push(
            "The path of this binary has characters that ~/.ssh/config cannot quote. \
             Step skipped."
                .to_owned(),
        ),
    }
    steps.push(step);

    if system.wayland == Some(true) {
        let mut step = Step::new(
            "Give the dialogs their icon.",
            "A Wayland desktop looks the icon of a window up by its application. It\n\
             needs a desktop entry for that. The entry is hidden from the list of\n\
             applications.",
        );
        for (path, text, _) in icon_files(&places.data, &places.program) {
            step.actions.push(Action::Write { path, text });
        }
        steps.push(step);
    }

    let mut step = Step::new(
        "Have systemd read the new files.",
        "No service is restarted: restarting the other agent would remove the keys\n\
         it holds.",
    );
    step.actions.push(Action::Reload);
    steps.push(step);
    steps
}

/// The steps that take the setup away again.
pub fn removal(places: &Places) -> Vec<Step> {
    let mut steps = Vec::new();

    let mut step = Step::new(
        "Turn the units off.",
        "The session gets its SSH agent from the desktop again.",
    );
    for unit in [SOCKET_UNIT, AGENT_UNIT] {
        step.actions.push(Action::Disable { unit });
    }
    steps.push(step);

    let mut step = Step::new(
        "Remove the files of this setup.",
        "A file that was changed by hand since stays, and so does a link that\n\
         leads to another program.",
    );
    step.actions.push(Action::Delete {
        path: places.units.join(AGENT_UNIT),
        template: AGENT_UNIT_TEXT.to_owned(),
    });
    step.actions.push(Action::Delete {
        path: places.units.join(SOCKET_UNIT),
        template: SOCKET_UNIT_TEXT.to_owned(),
    });
    for unit in [GCR_UNIT, SSH_AGENT_UNIT] {
        step.actions.push(Action::Delete {
            path: places.drop_in(unit),
            template: drop_in_text(places, unit),
        });
    }
    step.actions.push(Action::Unlink {
        path: places.askpass(),
        target: places.program.clone(),
    });
    for (path, _, template) in icon_files(&places.data, &places.program) {
        step.actions.push(Action::Delete { path, template });
    }
    steps.push(step);

    let mut step = Step::new(
        "Remove the block from ~/.ssh/config.",
        "Only the lines between the two marks of this setup are removed.",
    );
    step.actions.push(Action::Unblock {
        path: places.ssh_config.clone(),
    });
    steps.push(step);

    let mut step = Step::new("Have systemd read the unit files again.", "");
    step.actions.push(Action::Reload);
    steps.push(step);
    steps
}

/// What the user asked `install` for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Print every file, link and command in full.
    pub show_actions: bool,
    /// Make the changes. Without it nothing is changed.
    pub apply: bool,
    /// Take the setup away instead.
    pub remove: bool,
}

/// The lines that say what system this is.
fn describe(system: &System, places: &Places) -> String {
    let mut text = String::from("System\n");
    let mut line = |name: &str, value: &str| {
        let _ = writeln!(text, "  {:<17}{value}", format!("{name}:"));
    };
    line(
        "OS",
        &match &system.os {
            Os::Linux(release) => release.name.clone(),
            Os::MacOs { version: Some(v) } => format!("macOS {v}"),
            Os::MacOs { version: None } => "macOS".to_owned(),
            Os::Other => "not Linux, not macOS".to_owned(),
        },
    );
    let display = match system.wayland {
        Some(true) => Some("Wayland"),
        Some(false) => Some("X11"),
        None => None,
    };
    if !matches!(system.os, Os::MacOs { .. }) {
        line(
            "Desktop",
            &match (&system.desktop, display) {
                (Some(desktop), Some(display)) => format!("{desktop} on {display}"),
                (Some(desktop), None) => desktop.clone(),
                (None, Some(display)) => display.to_owned(),
                (None, None) => "not found".to_owned(),
            },
        );
        line(
            "Service manager",
            match system.session {
                Some(_) => "systemd, user session",
                None => "no user session of systemd found",
            },
        );
    }
    if let Some(session) = system.session {
        let agents = session.agents();
        line(
            "Other agents",
            &match agents.is_empty() {
                true => "none found".to_owned(),
                false => agents.join(", "),
            },
        );
    }
    if let Some(found) = system.pcsc {
        let debian = matches!(&system.os, Os::Linux(release) if release.is("debian"));
        line(
            "PC/SC daemon",
            match (found, debian) {
                (true, _) => "found",
                (false, true) => "not found. Install it: sudo apt install pcscd",
                (false, false) => {
                    "not found. Install the PC/SC daemon (pcscd) with your package manager"
                }
            },
        );
    }
    line("This binary", &places.program.display().to_string());
    text
}

/// What to do by hand where there is no setup.
fn by_hand(system: &System, why: &str) -> String {
    let (profile, socket) = match system.os {
        Os::MacOs { .. } => ("~/.zshrc", "~/.yubihelper/agent.sock"),
        _ => ("~/.bashrc", "${XDG_RUNTIME_DIR}/yubihelper/agent.sock"),
    };
    format!(
        "`yubihelper install` has no setup for this system: {why}.\n\
         Set it up by hand:\n\
         \n\
         1. Start the agent from your shell profile, {profile}:\n\
         \n\
         \x20      eval $(yubihelper agent)\n\
         \n\
         2. Tell ssh to use it, in ~/.ssh/config:\n\
         \n\
         \x20      Host *\n\
         \x20          IdentityAgent {socket}\n\
         \n\
         3. Optional, at the very end of ~/.ssh/config, for the emoji mark:\n\
         \n\
         \x20      Match exec \"yubihelper tag %h\"\n\
         \n\
         See \"Set up\" in README.md.\n"
    )
}

/// Indents every line of `text`.
fn indented(text: &str, indent: &str) -> String {
    text.lines()
        .map(|line| match line.is_empty() {
            true => format!("{}\n", indent.trim_end()),
            false => format!("{indent}{line}\n"),
        })
        .collect()
}

/// Breaks `text` into lines of at most `width` characters. The first
/// starts with `first`, the others are indented as far.
fn wrapped(first: &str, text: &str, width: usize) -> String {
    let indent = " ".repeat(first.chars().count());
    let mut lines = String::new();
    let mut line = first.to_owned();
    let mut empty = true;
    for word in text.split_whitespace() {
        if !empty && line.chars().count() + 1 + word.chars().count() > width {
            lines.push_str(&line);
            lines.push('\n');
            line = indent.clone();
            empty = true;
        }
        if !empty {
            line.push(' ');
        }
        line.push_str(word);
        empty = false;
    }
    lines.push_str(&line);
    lines.push('\n');
    lines
}

/// Runs `install`: reports to `out`, and makes the changes when asked to.
pub fn run(
    options: Options,
    system: &System,
    places: &Places,
    manager: &dyn Manager,
    out: &mut dyn io::Write,
) -> io::Result<()> {
    write!(out, "{}", describe(system, places))?;
    if system.unsupported().is_none() && !options.remove {
        writeln!(
            out,
            "\nThe units will run this binary from where it is now. Run `yubihelper install`\n\
             again after you move it."
        )?;
    }
    if let Os::Linux(release) = &system.os
        && !release.tried()
    {
        writeln!(
            out,
            "\nThis setup was tried on Ubuntu 26.04. It was not tried on this system."
        )?;
    }
    writeln!(out)?;

    let session = match (system.unsupported(), system.session) {
        (None, Some(session)) => session,
        (why, _) => {
            let why = why.unwrap_or("no user session of systemd was found");
            match options.remove {
                true => writeln!(
                    out,
                    "`yubihelper install` has no setup for this system: {why}.\n\
                     There is nothing of it to take away."
                )?,
                false => write!(out, "{}", by_hand(system, why))?,
            }
            return match options.apply {
                true => Err(io::Error::other(
                    "there is nothing to apply on this system; nothing was changed",
                )),
                false => Ok(()),
            };
        }
    };

    let steps = match options.remove {
        true => removal(places),
        false => plan(system, session, places),
    };
    writeln!(
        out,
        "{}\n",
        match options.remove {
            true => "The setup of `yubihelper install` will be taken away.",
            false =>
                "yubihelper will become the SSH agent of the whole session, in front of\n\
                 the other agents.",
        }
    )?;

    // Nothing is changed when something is in the way of any of it.
    if options.apply {
        let blocked: Vec<String> = steps
            .iter()
            .flat_map(|step| &step.actions)
            .filter_map(|action| match action.state(manager, false) {
                State::Blocked(why) => Some(format!("{}: {why}", action.subject(places))),
                _ => None,
            })
            .collect();
        if !blocked.is_empty() {
            return Err(io::Error::other(format!(
                "nothing was changed: {}",
                blocked.join("; ")
            )));
        }
    }

    let mut changed_units = false;
    let mut due = 0;
    let mut blocked = false;
    for (number, step) in steps.iter().enumerate() {
        writeln!(out, "{}. {}", number + 1, step.title)?;
        if !options.apply && !step.why.is_empty() {
            write!(out, "{}", indented(&step.why, "   "))?;
        }
        for action in &step.actions {
            let subject = action.subject(places);
            match action.state(manager, changed_units) {
                State::Due(to_do, done) => {
                    due += 1;
                    changed_units |= action.among_units(places);
                    let word = match options.apply {
                        true => {
                            action.perform(manager)?;
                            done
                        }
                        false => to_do,
                    };
                    writeln!(out, "     {word:<8} {subject}")?;
                }
                State::Settled(why) => writeln!(out, "     {:<8} {subject}: {why}", "skip")?,
                State::Blocked(why) => {
                    blocked = true;
                    writeln!(out, "     {:<8} {subject}: {why}", "blocked")?;
                }
            }
            if options.show_actions
                && let Some(text) = action.text()
            {
                write!(out, "{}", indented(&text, "       | "))?;
            }
        }
        for note in &step.notes {
            write!(out, "{}", wrapped("     Note: ", note, 78))?;
        }
        writeln!(out)?;
    }

    let closing = match (options.apply, due, options.remove) {
        (false, _, _) if blocked => {
            "Nothing was changed. `--apply` will refuse to start while a line above says\n\
             `blocked`."
        }
        (_, 0, false) => "Everything is in place already. Nothing was changed.",
        (_, 0, true) => "Nothing of this setup is here. Nothing was changed.",
        (false, _, _) => {
            "Nothing was changed.\n\
             \x20 --show-actions  print every file in full\n\
             \x20 --apply         make the changes"
        }
        (true, _, false) => {
            "Done. Restart the computer: the session takes the new agent when it starts.\n\
             Logging out is not enough while you are logged in another way as well, over\n\
             ssh for one."
        }
        (true, _, true) => {
            "Done. Restart the computer: the session goes back to the agent of the\n\
             desktop when it starts."
        }
    };
    writeln!(out, "{closing}")?;
    if options.apply && due > 0 && !options.remove && !session.agents().is_empty() {
        writeln!(
            out,
            "After that, add your keys with `-c`, and the other agent asks before each\n\
             use: ssh-add -c ~/.ssh/id_ed25519"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// A session manager that keeps what it is told and changes nothing.
    #[derive(Default)]
    struct Fake {
        enabled: RefCell<Vec<String>>,
        ran: RefCell<Vec<String>>,
    }

    impl Manager for Fake {
        fn environment(&self) -> Option<String> {
            Some(String::new())
        }

        fn unit_files(&self, _: &[&str]) -> String {
            String::new()
        }

        fn enabled(&self, unit: &str) -> bool {
            self.enabled.borrow().iter().any(|enabled| enabled == unit)
        }

        fn run(&self, arguments: &[&str]) -> io::Result<()> {
            self.ran.borrow_mut().push(arguments.join(" "));
            match arguments {
                ["enable", unit] => self.enabled.borrow_mut().push(unit.to_string()),
                ["disable", unit] => self.enabled.borrow_mut().retain(|enabled| enabled != unit),
                _ => {}
            }
            Ok(())
        }
    }

    fn places(home: &Path) -> Places {
        Places {
            home: home.to_path_buf(),
            units: home.join(".config/systemd/user"),
            bin: home.join(".local/bin"),
            ssh_config: home.join(".ssh/config"),
            data: home.join(".local/share"),
            program: PathBuf::from("/opt/tools/yubihelper"),
            socket: None,
        }
    }

    fn ubuntu() -> System {
        System {
            os: Os::Linux(Release::parse(
                "PRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\nID=ubuntu\nID_LIKE=debian\n\
                 VERSION_ID=\"26.04\"\n",
            )),
            desktop: Some("GNOME".to_owned()),
            wayland: Some(true),
            session: Some(Session {
                gcr: true,
                ssh_agent: true,
            }),
            pcsc: Some(true),
        }
    }

    fn report(options: Options, system: &System, places: &Places, manager: &Fake) -> String {
        let mut out = Vec::new();
        run(options, system, places, manager, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    const APPLY: Options = Options {
        show_actions: false,
        apply: true,
        remove: false,
    };

    #[test]
    fn release_of_ubuntu_is_read_from_its_file() {
        let release = Release::parse(
            "PRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\n\
             VERSION=\"26.04.1 LTS (Resolute Raccoon)\"\nID=ubuntu\nID_LIKE=debian\n",
        );
        assert_eq!(
            release,
            Release {
                name: "Ubuntu 26.04.1 LTS".to_owned(),
                id: "ubuntu".to_owned(),
                like: vec!["debian".to_owned()],
                version: "26.04".to_owned(),
            }
        );
        assert!(release.is("debian") && release.is("ubuntu") && !release.is("fedora"));
        assert!(release.tried());
    }

    #[test]
    fn release_of_fedora_is_read_from_its_file() {
        let release = Release::parse(
            "NAME=\"Fedora Linux\"\nVERSION=\"43 (Workstation Edition)\"\nID=fedora\n\
             VERSION_ID=43\nPRETTY_NAME=\"Fedora Linux 43 (Workstation Edition)\"\n",
        );
        assert_eq!(release.name, "Fedora Linux 43 (Workstation Edition)");
        assert_eq!(
            (release.id.as_str(), release.version.as_str()),
            ("fedora", "43")
        );
        assert!(release.like.is_empty());
        assert!(!release.is("debian") && !release.tried());
    }

    #[test]
    fn release_without_a_pretty_name_is_named_by_what_it_has() {
        assert_eq!(
            Release::parse("NAME=Arch\nID=arch\nID_LIKE=\"\"\n").name,
            "Arch"
        );
        assert_eq!(
            Release::parse("NAME='Some Linux'\nVERSION_ID=7\n").name,
            "Some Linux 7"
        );
        assert_eq!(Release::parse("").name, "Linux");
    }

    #[test]
    fn other_agents_are_the_units_the_session_manager_lists() {
        let both = "gcr-ssh-agent.service enabled enabled\nssh-agent.service     static  -\n";
        assert_eq!(
            Session::of_unit_files(both),
            Session {
                gcr: true,
                ssh_agent: true
            }
        );
        assert_eq!(
            Session::of_unit_files("ssh-agent.service static -\n"),
            Session {
                gcr: false,
                ssh_agent: true
            }
        );
        // A socket of the same agent is not its service.
        assert_eq!(
            Session::of_unit_files("gcr-ssh-agent.socket enabled enabled\n"),
            Session::default()
        );
        assert_eq!(Session::of_unit_files(""), Session::default());
    }

    #[test]
    fn desktop_is_the_last_name_and_its_display() {
        let of = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            desktop_of(move |wanted| {
                pairs
                    .iter()
                    .find(|(name, _)| name == wanted)
                    .map(|(_, value)| value.clone())
            })
        };
        assert_eq!(
            of(&[
                ("XDG_CURRENT_DESKTOP", "ubuntu:GNOME"),
                ("XDG_SESSION_TYPE", "wayland")
            ]),
            (Some("GNOME".to_owned()), Some(true))
        );
        assert_eq!(
            of(&[("XDG_CURRENT_DESKTOP", "KDE"), ("XDG_SESSION_TYPE", "x11")]),
            (Some("KDE".to_owned()), Some(false))
        );
        // No session type: the display variables tell, Wayland first.
        assert_eq!(
            of(&[("WAYLAND_DISPLAY", "wayland-0"), ("DISPLAY", ":0")]),
            (None, Some(true))
        );
        assert_eq!(of(&[("DISPLAY", ":0")]), (None, Some(false)));
        assert_eq!(of(&[("XDG_SESSION_TYPE", "tty")]), (None, None));
    }

    #[test]
    fn file_fits_its_template_whatever_stands_for_a_mark() {
        let template = "one\nrun=@program@ now\nicon=@icon@\nend\n";
        assert!(fits(template, "one\nrun=/a/b now\nicon=/c d/e.svg\nend\n"));
        assert!(fits(template, "one\nrun= now\nicon=\nend\n"));
        // What stands for a mark stays on its line.
        assert!(!fits(template, "one\nrun=/a\nb now\nicon=x\nend\n"));
        assert!(!fits(template, "one\nrun=/a/b now\nicon=x\nend\nmore\n"));
        assert!(!fits(template, "two\nrun=/a/b now\nicon=x\nend\n"));
        assert!(!fits(template, "one\nrun=/a/b later\nicon=x\nend\n"));
    }

    #[test]
    fn file_without_marks_fits_only_its_own_text() {
        assert!(fits("plain\ntext\n", "plain\ntext\n"));
        assert!(!fits("plain\ntext\n", "plain\ntext\nmore\n"));
        assert!(!fits("plain\ntext\n", "plain\n"));
        // An address is not a mark.
        assert!(fits("mail a@b.c and d@e.f\n", "mail a@b.c and d@e.f\n"));
    }

    #[test]
    fn word_of_a_unit_file_is_quoted_when_it_has_to_be() {
        assert_eq!(
            unit_word("/home/a/.local/bin/yubihelper", true),
            "/home/a/.local/bin/yubihelper"
        );
        assert_eq!(unit_word("/home/a b/bin/y", true), "\"/home/a b/bin/y\"");
        assert_eq!(unit_word("/a/100%/y", true), "\"/a/100%%/y\"");
        assert_eq!(unit_word("/a/$x/y", true), "\"/a/$$x/y\"");
        // An assignment is no command line: a dollar sign is itself there.
        assert_eq!(unit_word("NAME=/a/$x/y", false), "\"NAME=/a/$x/y\"");
        assert_eq!(unit_word("/a/\"q\"\\y", true), "\"/a/\\\"q\\\"\\\\y\"");
    }

    #[test]
    fn mark_line_names_the_program_as_ssh_config_reads_it() {
        assert_eq!(
            mark_line(Path::new("/opt/tools/yubihelper")).as_deref(),
            Some("Match exec \"/opt/tools/yubihelper tag %h\"")
        );
        assert_eq!(
            mark_line(Path::new("/opt/my tools/yubihelper")).as_deref(),
            Some("Match exec \"'/opt/my tools/yubihelper' tag %h\"")
        );
        assert_eq!(
            mark_line(Path::new("/opt/100%/yubihelper")).as_deref(),
            Some("Match exec \"/opt/100%%/yubihelper tag %h\"")
        );
        assert_eq!(mark_line(Path::new("/opt/\"x\"/yubihelper")), None);
    }

    #[test]
    fn block_goes_to_the_end_of_a_file_a_blank_line_apart() {
        let lines = "Match exec \"y tag %h\"\n";
        let block = format!("{BLOCK_BEGIN}\n{lines}{BLOCK_END}\n");
        assert_eq!(with_block("", lines), block);
        assert_eq!(
            with_block("Host a\n    User b\n", lines),
            format!("Host a\n    User b\n\n{block}")
        );
        // A last line without its end gets one.
        assert_eq!(with_block("Host a", lines), format!("Host a\n\n{block}"));
    }

    #[test]
    fn block_that_is_there_is_replaced_where_it_stands() {
        let old = with_block("Host a\n", "old\n");
        let text = format!("{old}Host b\n");
        assert_eq!(
            with_block(&text, "new\n"),
            format!("Host a\n\n{BLOCK_BEGIN}\nnew\n{BLOCK_END}\nHost b\n")
        );
        // The same lines again change nothing.
        assert_eq!(with_block(&old, "old\n"), old);
    }

    #[test]
    fn block_is_removed_and_the_rest_is_as_it_was() {
        for text in ["Host a\n    User b\n", "Host a\n\nHost b\n", ""] {
            assert_eq!(
                without_block(&with_block(text, "line\n")).as_deref(),
                Some(text),
                "{text:?}"
            );
        }
        // Lines the user put after the block stay.
        let text = format!("{}Host later\n", with_block("Host a\n", "line\n"));
        assert_eq!(
            without_block(&text).as_deref(),
            Some("Host a\nHost later\n")
        );
        assert_eq!(without_block("Host a\n"), None);
        // The marks count at the start of a line only.
        assert_eq!(without_block(&format!("Host a # {BLOCK_BEGIN}\n")), None);
    }

    #[test]
    fn setup_of_ubuntu_is_the_one_that_was_tried_there() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let steps = plan(&ubuntu(), ubuntu().session.unwrap(), &places);
        let actions: Vec<&Action> = steps.iter().flat_map(|step| &step.actions).collect();
        let units = home.path().join(".config/systemd/user");
        let written: Vec<&Path> = actions
            .iter()
            .filter_map(|action| match action {
                Action::Write { path, .. } => Some(path.as_path()),
                _ => None,
            })
            .collect();
        assert_eq!(
            written,
            [
                units.join("yubihelper.service"),
                units.join("yubihelper-auth-sock.service"),
                units.join("gcr-ssh-agent.service.d/yubihelper.conf"),
                units.join("ssh-agent.service.d/yubihelper.conf"),
                home.path()
                    .join(".local/share/icons/hicolor/scalable/apps/yubihelper.svg"),
                home.path()
                    .join(".local/share/applications/yubihelper.desktop"),
            ]
        );
        assert!(actions.contains(&&Action::Link {
            path: home.path().join(".local/bin/yubihelper-askpass"),
            target: PathBuf::from("/opt/tools/yubihelper"),
        }));
        assert!(actions.contains(&&Action::Enable {
            unit: "yubihelper.service"
        }));
        assert!(actions.contains(&&Action::Enable {
            unit: "yubihelper-auth-sock.service"
        }));
        assert!(
            actions.contains(&&Action::Block {
                path: home.path().join(".ssh/config"),
                lines: "# Added by `yubihelper install`. Keep this block at the end of the file.\n\
                    Match exec \"/opt/tools/yubihelper tag %h\"\n"
                    .to_owned(),
            })
        );
        assert_eq!(actions.last(), Some(&&Action::Reload));
    }

    /// The text of the file an action writes at `path`.
    fn text_at(steps: &[Step], path: &Path) -> String {
        steps
            .iter()
            .flat_map(|step| &step.actions)
            .find_map(|action| match action {
                Action::Write { path: found, text } if found == path => Some(text.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("nothing is written at {}", path.display()))
    }

    #[test]
    fn units_say_what_the_setup_on_ubuntu_needs() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let steps = plan(&ubuntu(), ubuntu().session.unwrap(), &places);
        let lines = |name: &str| -> Vec<String> {
            text_at(&steps, &places.units.join(name))
                .lines()
                .filter(|line| !line.starts_with('#') && !line.is_empty())
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(
            lines("yubihelper.service"),
            [
                "[Unit]",
                "Description=SSH agent for YubiKey PIV keys with a touch prompt",
                "PartOf=graphical-session.target",
                "After=graphical-session.target",
                "[Service]",
                "ExecStart=/opt/tools/yubihelper agent -D",
                "Restart=on-failure",
                "NoNewPrivileges=yes",
                "UMask=0077",
                "LimitCORE=0",
                "[Install]",
                "WantedBy=graphical-session.target",
            ]
        );
        assert_eq!(
            lines("yubihelper-auth-sock.service"),
            [
                "[Unit]",
                "Description=Make yubihelper the SSH agent of the session",
                "After=ssh-agent.socket gcr-ssh-agent.socket gpg-agent-ssh.socket",
                "DefaultDependencies=no",
                "Before=basic.target",
                "[Service]",
                "Type=oneshot",
                "ExecStart=/usr/bin/systemctl --user set-environment \
                 SSH_AUTH_SOCK=%t/yubihelper/agent.sock",
                "[Install]",
                "WantedBy=basic.target",
            ]
        );
        let askpass = format!(
            "Environment=SSH_ASKPASS={}",
            home.path().join(".local/bin/yubihelper-askpass").display()
        );
        assert_eq!(
            lines("ssh-agent.service.d/yubihelper.conf"),
            [
                "[Service]",
                askpass.as_str(),
                "Environment=SSH_ASKPASS_REQUIRE=force"
            ]
        );
        assert_eq!(
            lines("gcr-ssh-agent.service.d/yubihelper.conf"),
            [
                "[Service]",
                askpass.as_str(),
                "Environment=SSH_ASKPASS_REQUIRE=force",
                "Environment=HOME=/nonexistent",
            ]
        );
    }

    #[test]
    fn agent_that_is_not_there_gets_no_drop_in() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let only_openssh = Session {
            gcr: false,
            ssh_agent: true,
        };
        let steps = plan(&ubuntu(), only_openssh, &places);
        let paths: Vec<String> = steps
            .iter()
            .flat_map(|step| &step.actions)
            .filter_map(|action| match action {
                Action::Write { path, .. } => Some(places.show(path)),
                _ => None,
            })
            .collect();
        assert!(
            paths
                .contains(&"~/.config/systemd/user/ssh-agent.service.d/yubihelper.conf".to_owned())
        );
        assert!(!paths.iter().any(|path| path.contains("gcr")), "{paths:?}");
        // Nothing is said about the keys of an agent that is not there.
        assert!(
            !steps
                .iter()
                .any(|step| step.title.contains("gcr-ssh-agent"))
        );

        let steps = plan(&ubuntu(), Session::default(), &places);
        let actions: Vec<&Action> = steps.iter().flat_map(|step| &step.actions).collect();
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, Action::Link { .. })),
            "{actions:?}"
        );
        assert!(
            !actions.iter().any(
                |action| matches!(action, Action::Write { path, .. } if path.ends_with(DROP_IN))
            ),
            "{actions:?}"
        );
    }

    #[test]
    fn icon_is_for_a_wayland_desktop() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let x11 = System {
            wayland: Some(false),
            ..ubuntu()
        };
        let steps = plan(&x11, x11.session.unwrap(), &places);
        assert!(!steps.iter().flat_map(|step| &step.actions).any(
            |action| matches!(action, Action::Write { path, .. } if path.starts_with(&places.data))
        ));
    }

    #[test]
    fn mark_the_user_has_set_up_is_not_added_again() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
        std::fs::write(&places.ssh_config, "Match exec \"yubihelper tag %h\"\n").unwrap();
        let steps = plan(&ubuntu(), ubuntu().session.unwrap(), &places);
        assert!(
            !steps
                .iter()
                .flat_map(|step| &step.actions)
                .any(|action| matches!(action, Action::Block { .. }))
        );
    }

    #[test]
    fn nothing_is_changed_until_it_is_applied() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let manager = Fake::default();
        for show_actions in [false, true] {
            let options = Options {
                show_actions,
                ..Options::default()
            };
            let text = report(options, &ubuntu(), &places, &manager);
            assert!(text.contains("Nothing was changed."), "{text}");
        }
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
        assert!(manager.ran.borrow().is_empty());
    }

    #[test]
    fn every_file_is_shown_in_full_when_asked_for() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let manager = Fake::default();
        let brief = report(Options::default(), &ubuntu(), &places, &manager);
        assert!(!brief.contains("ExecStart="), "{brief}");
        let options = Options {
            show_actions: true,
            ..Options::default()
        };
        let full = report(options, &ubuntu(), &places, &manager);
        for step in plan(&ubuntu(), ubuntu().session.unwrap(), &places) {
            for text in step.actions.iter().filter_map(Action::text) {
                for line in text.lines().filter(|line| !line.is_empty()) {
                    assert!(
                        full.contains(&format!("       | {line}\n")),
                        "no «{line}» in\n{full}"
                    );
                }
            }
        }
    }

    #[test]
    fn applied_setup_is_on_disk_and_a_second_run_changes_nothing() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let manager = Fake::default();
        let text = report(APPLY, &ubuntu(), &places, &manager);
        assert!(text.contains("Done. Restart the computer"), "{text}");

        let steps = plan(&ubuntu(), ubuntu().session.unwrap(), &places);
        for action in steps.iter().flat_map(|step| &step.actions) {
            assert!(
                matches!(action.state(&manager, false), State::Settled(_)),
                "{action:?}"
            );
        }
        assert_eq!(
            *manager.ran.borrow(),
            [
                "enable yubihelper.service",
                "enable yubihelper-auth-sock.service",
                "daemon-reload"
            ]
        );
        assert_eq!(
            std::fs::read_link(home.path().join(".local/bin/yubihelper-askpass")).unwrap(),
            PathBuf::from("/opt/tools/yubihelper")
        );
        let config = std::fs::metadata(&places.ssh_config).unwrap();
        assert_eq!(config.permissions().mode() & 0o777, 0o600);
        let directory = std::fs::metadata(home.path().join(".ssh")).unwrap();
        assert_eq!(directory.permissions().mode() & 0o777, 0o700);

        let again = report(APPLY, &ubuntu(), &places, &manager);
        assert!(again.contains("Everything is in place already."), "{again}");
        assert_eq!(manager.ran.borrow().len(), 3, "{:?}", manager.ran.borrow());
    }

    /// Every file under `root` with its text, and every link with where it
    /// leads.
    fn tree(root: &Path) -> Vec<(PathBuf, String)> {
        let mut found = Vec::new();
        let mut directories = vec![root.to_path_buf()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
                let name = path.strip_prefix(root).unwrap().to_path_buf();
                if kind.is_symlink() {
                    let target = std::fs::read_link(&path).unwrap();
                    found.push((name, format!("-> {}", target.display())));
                } else if kind.is_dir() {
                    found.push((name, "directory".to_owned()));
                    directories.push(path);
                } else {
                    found.push((name, std::fs::read_to_string(&path).unwrap()));
                }
            }
        }
        found.sort();
        found
    }

    #[test]
    fn removal_takes_away_what_the_setup_put_there() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
        std::fs::write(&places.ssh_config, "Host a\n    User b\n").unwrap();
        let manager = Fake::default();
        report(APPLY, &ubuntu(), &places, &manager);

        let remove = Options {
            remove: true,
            ..Options::default()
        };
        let preview = report(remove, &ubuntu(), &places, &manager);
        assert!(preview.contains("Nothing was changed."), "{preview}");
        assert!(manager.enabled("yubihelper.service"));

        let text = report(
            Options {
                apply: true,
                ..remove
            },
            &ubuntu(),
            &places,
            &manager,
        );
        assert!(text.contains("Done. Restart the computer"), "{text}");
        assert!(!manager.enabled("yubihelper.service"));
        assert!(!manager.enabled("yubihelper-auth-sock.service"));
        assert_eq!(
            std::fs::read_to_string(&places.ssh_config).unwrap(),
            "Host a\n    User b\n"
        );
        // What is left are the directories the setup made on its way.
        let left: Vec<(PathBuf, String)> = tree(home.path())
            .into_iter()
            .filter(|(_, what)| what != "directory")
            .collect();
        assert_eq!(
            left,
            [(
                PathBuf::from(".ssh/config"),
                "Host a\n    User b\n".to_owned()
            )]
        );
    }

    #[test]
    fn removal_keeps_what_was_changed_by_hand() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let manager = Fake::default();
        report(APPLY, &ubuntu(), &places, &manager);

        let unit = places.units.join("yubihelper.service");
        let changed = format!("{}# mine\n", std::fs::read_to_string(&unit).unwrap());
        std::fs::write(&unit, &changed).unwrap();
        let askpass = places.askpass();
        std::fs::remove_file(&askpass).unwrap();
        std::os::unix::fs::symlink("/usr/bin/ssh-askpass", &askpass).unwrap();

        let text = report(
            Options {
                apply: true,
                remove: true,
                ..Options::default()
            },
            &ubuntu(),
            &places,
            &manager,
        );
        assert!(text.contains("changed by hand, kept"), "{text}");
        assert!(text.contains("leads elsewhere, kept"), "{text}");
        assert_eq!(std::fs::read_to_string(&unit).unwrap(), changed);
        assert_eq!(
            std::fs::read_link(&askpass).unwrap(),
            PathBuf::from("/usr/bin/ssh-askpass")
        );
        // The rest is gone all the same.
        assert!(!places.units.join("yubihelper-auth-sock.service").exists());
    }

    #[test]
    fn removal_finds_the_files_of_a_binary_that_has_moved() {
        let home = tempfile::tempdir().unwrap();
        let before = places(home.path());
        let manager = Fake::default();
        report(APPLY, &ubuntu(), &before, &manager);

        let after = Places {
            program: PathBuf::from("/usr/local/bin/yubihelper"),
            ..before.clone()
        };
        report(
            Options {
                apply: true,
                remove: true,
                ..Options::default()
            },
            &ubuntu(),
            &after,
            &manager,
        );
        assert!(!before.units.join("yubihelper.service").exists());
        assert!(!before.askpass().exists());
        assert!(!before.data.join("applications/yubihelper.desktop").exists());
    }

    #[test]
    fn file_in_the_way_of_the_link_stops_everything() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        std::fs::create_dir_all(&places.bin).unwrap();
        std::fs::write(places.askpass(), "#!/bin/sh\n").unwrap();
        let manager = Fake::default();
        let mut out = Vec::new();
        let error = run(APPLY, &ubuntu(), &places, &manager, &mut out).unwrap_err();
        assert!(error.to_string().contains("nothing was changed"), "{error}");
        assert!(!places.units.exists());
        assert!(manager.ran.borrow().is_empty());
    }

    #[test]
    fn system_without_a_setup_is_told_what_to_do_by_hand() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let manager = Fake::default();
        let mac = System {
            os: Os::MacOs {
                version: Some("15.2".to_owned()),
            },
            desktop: None,
            wayland: None,
            session: None,
            pcsc: None,
        };
        let no_session = System {
            session: None,
            ..ubuntu()
        };
        for (system, os, why, socket) in [
            (&mac, "macOS 15.2", "not macOS", "~/.yubihelper/agent.sock"),
            (
                &no_session,
                "Ubuntu 26.04.1 LTS",
                "no user session of systemd was found",
                "${XDG_RUNTIME_DIR}/yubihelper/agent.sock",
            ),
        ] {
            let text = report(Options::default(), system, &places, &manager);
            assert!(text.contains(os), "{text}");
            assert!(text.contains(why), "{text}");
            assert!(text.contains("eval $(yubihelper agent)"), "{text}");
            assert!(text.contains(&format!("IdentityAgent {socket}")), "{text}");

            let mut out = Vec::new();
            let error = run(APPLY, system, &places, &manager, &mut out).unwrap_err();
            assert!(error.to_string().contains("nothing was changed"), "{error}");
        }
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
        assert!(manager.ran.borrow().is_empty());
    }

    #[test]
    fn system_is_described_as_it_was_found() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let text = describe(&ubuntu(), &places);
        assert_eq!(
            text,
            "System\n\
             \x20 OS:              Ubuntu 26.04.1 LTS\n\
             \x20 Desktop:         GNOME on Wayland\n\
             \x20 Service manager: systemd, user session\n\
             \x20 Other agents:    gcr-ssh-agent.service, ssh-agent.service\n\
             \x20 PC/SC daemon:    found\n\
             \x20 This binary:     /opt/tools/yubihelper\n"
        );
        let bare = System {
            desktop: None,
            wayland: None,
            session: Some(Session::default()),
            pcsc: Some(false),
            ..ubuntu()
        };
        let text = describe(&bare, &places);
        assert!(text.contains("Desktop:         not found\n"), "{text}");
        assert!(text.contains("Other agents:    none found\n"), "{text}");
        assert!(
            text.contains("PC/SC daemon:    not found. Install it: sudo apt install pcscd\n"),
            "{text}"
        );
    }

    #[test]
    fn note_is_broken_into_lines_under_its_first_word() {
        assert_eq!(
            wrapped("  Note: ", "one two three four five", 18),
            "  Note: one two\n        three four\n        five\n"
        );
        // A word longer than a line stays whole.
        assert_eq!(
            wrapped("  Note: ", "~/a/very/long/path/to/a/file is here", 18),
            "  Note: ~/a/very/long/path/to/a/file\n        is here\n"
        );
        assert_eq!(wrapped("  Note: ", "short", 18), "  Note: short\n");
    }

    #[test]
    fn drop_in_of_the_user_for_the_same_agent_is_pointed_out() {
        let home = tempfile::tempdir().unwrap();
        let places = places(home.path());
        let directory = places.units.join("gcr-ssh-agent.service.d");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("askpass.conf"),
            "[Service]\nEnvironment=SSH_ASKPASS=/usr/bin/ssh-askpass\n",
        )
        .unwrap();
        std::fs::write(directory.join("other.conf"), "[Service]\nNice=5\n").unwrap();
        let steps = plan(&ubuntu(), ubuntu().session.unwrap(), &places);
        let notes: Vec<&String> = steps.iter().flat_map(|step| &step.notes).collect();
        assert!(
            notes.iter().any(|note| note
                .starts_with("~/.config/systemd/user/gcr-ssh-agent.service.d/askpass.conf sets")),
            "{notes:?}"
        );
        assert!(
            !notes.iter().any(|note| note.contains("other.conf")),
            "{notes:?}"
        );
    }
}
