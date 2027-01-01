//! Configuration file.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use serde::Deserialize;

use crate::agent::Refuse;
use crate::consent;
use crate::pin::PinLife;
use crate::platform;
use crate::upstream::{Confirm, Source};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Agent socket path.
    pub socket: Option<PathBuf>,
    /// Use the YubiKey with this serial number; required when several are connected.
    pub serial: Option<u32>,
    /// Use the YubiKeys with these serial numbers. With neither `serial` nor
    /// `serials`: every YubiKey that is connected.
    pub serials: Vec<u32>,
    /// PIV slots to offer, as hex numbers such as "9a". Default: every slot with a certificate.
    pub slots: Option<Vec<String>>,
    /// How long the PIN stays in memory: seconds, a span such as "8h", or
    /// "forever" for until the agent exits or `ssh-add -D`. Absent: eight
    /// hours. Zero: ask every time.
    pub pin_cache_ttl: Option<PinLife>,
    pub dialog: DialogConfig,
    pub hosts: HostsConfig,
    pub policy: PolicyConfig,
    pub upstream: UpstreamConfig,
}

/// The agent that has the keys that are not on the YubiKey.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Its socket. "auto": the agent the client would have used, found by
    /// what the client was started with. "none": no such agent, only the
    /// keys of the YubiKey are offered.
    pub socket: String,
    /// When the use of its keys is to be allowed in a dialog: "always",
    /// "forwarded" (for requests that came through a forwarded agent), or
    /// "never".
    pub confirm: Confirm,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            socket: "auto".to_owned(),
            confirm: Confirm::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// Requests that are refused rather than signed with a warning in the
    /// dialog: "no-dialog", "unknown-data", "host-mismatch".
    pub refuse: Vec<Refuse>,
    /// For how many days "do not ask me again" holds for a key that signs
    /// without a touch. The time is fixed when the user says so: changing
    /// this does not stretch what was said before.
    pub no_touch_accept_days: u32,
}

impl Default for PolicyConfig {
    /// The dialog is what this agent is for: by default a signature that
    /// would be made without it is not made.
    fn default() -> Self {
        Self {
            refuse: vec![Refuse::NoDialog],
            no_touch_accept_days: consent::DEFAULT_DAYS,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PinDialog {
    /// The dialog that is part of this program.
    Builtin,
    /// The system pinentry program.
    Pinentry,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DialogConfig {
    /// Program shown while the key waits for a touch; it gets the text in
    /// `YKH_TITLE`, `YKH_TEXT` and `YKH_MARK` and is killed when the wait is
    /// over. Default: the built-in dialog. An empty list disables the dialog.
    pub command: Vec<String>,
    /// How the PIN is asked for.
    pub pin: PinDialog,
    /// For keys that may or may not need a touch: how long a signature may
    /// take before the dialog is shown.
    pub touch_delay_ms: u64,
}

impl Default for DialogConfig {
    fn default() -> Self {
        Self {
            command: platform::builtin_dialog("touch"),
            pin: PinDialog::Builtin,
            touch_delay_ms: 250,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostsConfig {
    /// Files consulted to name a server by its host key.
    pub known_hosts: Vec<PathBuf>,
    /// Run `ssh -G` to resolve aliases from `ssh_config` into host names.
    pub resolve_with_ssh: bool,
    /// Files whose hosts are tried against the hashed names of
    /// `known_hosts` and whose aliases are shown next to an address.
    pub ssh_config: Vec<PathBuf>,
}

impl Default for HostsConfig {
    fn default() -> Self {
        Self {
            known_hosts: vec![PathBuf::from("~/.ssh/known_hosts")],
            resolve_with_ssh: true,
            ssh_config: vec![
                PathBuf::from("~/.ssh/config"),
                PathBuf::from("/etc/ssh/ssh_config"),
            ],
        }
    }
}

impl Config {
    /// Loads `path`, or the default location if it exists, or built-in defaults.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let default_path = platform::home_dir().join(".config/yubihelper/config.toml");
        let path = match path {
            Some(path) => path,
            None if default_path.exists() => &default_path,
            None => return Ok(Self::default()),
        };
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn socket_path(&self) -> PathBuf {
        self.socket
            .as_deref()
            .map_or_else(platform::default_socket_path, expand_home)
    }

    /// As [`crate::pin::PinCache::new`] takes it: `None` is "forever".
    pub fn pin_cache_ttl(&self) -> Option<Duration> {
        self.pin_cache_ttl.unwrap_or(PinLife::DEFAULT).ttl()
    }

    /// Where the keys that are not on the YubiKey come from.
    pub fn upstream_source(&self) -> Source {
        match self.upstream.socket.as_str() {
            "auto" => Source::Auto,
            "none" => Source::Off,
            path => Source::Socket(expand_home(Path::new(path))),
        }
    }

    pub fn known_hosts(&self) -> Vec<PathBuf> {
        self.hosts
            .known_hosts
            .iter()
            .map(|p| expand_home(p))
            .collect()
    }

    /// The file the aliases of the keys are kept in. The agent writes it,
    /// unlike the configuration file, which it only reads.
    pub fn aliases_file() -> PathBuf {
        platform::home_dir().join(".config/yubihelper/aliases.toml")
    }

    pub fn ssh_config(&self) -> Vec<PathBuf> {
        self.hosts
            .ssh_config
            .iter()
            .map(|p| expand_home(p))
            .collect()
    }
}

fn expand_home(path: &Path) -> PathBuf {
    match path.strip_prefix("~") {
        Ok(rest) => platform::home_dir().join(rest),
        Err(_) => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn several_yubikeys_are_listed_by_their_serial_numbers() {
        let config: Config = toml::from_str("serials = [12345678, 87654321]").unwrap();
        assert_eq!(config.serials, [12345678, 87654321]);
        assert_eq!(config.serial, None);
        // Without the key every connected YubiKey is used.
        let config: Config = toml::from_str("").unwrap();
        assert!(config.serials.is_empty());
    }

    #[test]
    fn aliases_are_kept_next_to_the_configuration_in_a_file_of_their_own() {
        let file = Config::aliases_file();
        assert!(
            file.ends_with(".config/yubihelper/aliases.toml"),
            "{file:?}"
        );
    }

    #[test]
    fn empty_file_gives_defaults() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.dialog.touch_delay_ms, 250);
        assert!(!config.dialog.command.is_empty());
        assert!(config.hosts.resolve_with_ssh);
        assert_eq!(config.pin_cache_ttl(), Some(Duration::from_secs(8 * 3600)));
    }

    #[test]
    fn dialogs_are_built_in_unless_configured() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.dialog.pin, PinDialog::Builtin);
        assert_eq!(config.dialog.command[1..], ["dialog", "touch"]);

        let config: Config = toml::from_str("[dialog]\npin = \"pinentry\"\n").unwrap();
        assert_eq!(config.dialog.pin, PinDialog::Pinentry);
        assert!(toml::from_str::<Config>("[dialog]\npin = \"zenity\"\n").is_err());
    }

    #[test]
    fn full_file_parses() {
        let config: Config = toml::from_str(
            r#"
            socket = "~/agent.sock"
            serial = 12345678
            slots = ["9a", "82"]
            pin_cache_ttl = 0

            [dialog]
            command = ["my-dialog", "{text}"]
            touch_delay_ms = 100


            [hosts]
            known_hosts = ["~/.ssh/known_hosts", "/etc/ssh/ssh_known_hosts"]
            resolve_with_ssh = false
            "#,
        )
        .unwrap();
        assert_eq!(
            config.socket_path(),
            platform::home_dir().join("agent.sock")
        );
        assert_eq!(config.serial, Some(12345678));
        assert_eq!(config.pin_cache_ttl(), Some(Duration::ZERO));
        assert_eq!(
            config.known_hosts()[0],
            platform::home_dir().join(".ssh/known_hosts")
        );
        assert_eq!(
            config.known_hosts()[1],
            PathBuf::from("/etc/ssh/ssh_known_hosts")
        );
    }

    #[test]
    fn life_of_the_pin_is_seconds_a_span_or_forever() {
        let ttl = |text: &str| toml::from_str::<Config>(text).map(|config| config.pin_cache_ttl());
        assert_eq!(
            ttl("pin_cache_ttl = 3600").unwrap(),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(
            ttl("pin_cache_ttl = \"1h30m\"").unwrap(),
            Some(Duration::from_secs(5400))
        );
        assert_eq!(ttl("pin_cache_ttl = \"forever\"").unwrap(), None);
        assert_eq!(ttl("pin_cache_ttl = 0").unwrap(), Some(Duration::ZERO));
        assert!(ttl("pin_cache_ttl = \"soon\"").is_err());
        assert!(ttl("pin_cache_ttl = -1").is_err());
    }

    #[test]
    fn dialog_is_required_unless_the_policy_says_otherwise() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.policy.refuse, [Refuse::NoDialog]);

        let config: Config = toml::from_str("[policy]\nrefuse = []\n").unwrap();
        assert!(config.policy.refuse.is_empty());

        let config: Config = toml::from_str(
            "[policy]\nrefuse = [\"no-dialog\", \"unknown-data\", \"host-mismatch\"]\n",
        )
        .unwrap();
        assert_eq!(
            config.policy.refuse,
            [Refuse::NoDialog, Refuse::UnknownData, Refuse::HostMismatch]
        );

        assert!(toml::from_str::<Config>("[policy]\nrefuse = [\"everything\"]\n").is_err());
        assert!(toml::from_str::<Config>("[policy]\nallow = []\n").is_err());
    }

    #[test]
    fn other_agent_is_found_by_itself_and_asked_about_always_unless_configured() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.upstream_source(), Source::Auto);
        assert_eq!(config.upstream.confirm, Confirm::Always);

        let config: Config =
            toml::from_str("[upstream]\nsocket = \"none\"\nconfirm = \"never\"\n").unwrap();
        assert_eq!(config.upstream_source(), Source::Off);
        assert_eq!(config.upstream.confirm, Confirm::Never);

        let config: Config =
            toml::from_str("[upstream]\nsocket = \"~/.ssh/agent.sock\"\nconfirm = \"forwarded\"\n")
                .unwrap();
        assert_eq!(
            config.upstream_source(),
            Source::Socket(platform::home_dir().join(".ssh/agent.sock"))
        );
        assert_eq!(config.upstream.confirm, Confirm::Forwarded);

        assert!(toml::from_str::<Config>("[upstream]\nconfirm = \"sometimes\"\n").is_err());
        assert!(toml::from_str::<Config>("[upstream]\nsockets = []\n").is_err());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(toml::from_str::<Config>("sokcet = \"/tmp/x\"").is_err());
    }

    #[test]
    fn ssh_config_files_are_the_users_then_the_systems_unless_told_otherwise() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(
            config.ssh_config(),
            [
                platform::home_dir().join(".ssh/config"),
                PathBuf::from("/etc/ssh/ssh_config")
            ]
        );
        let none: Config = toml::from_str("[hosts]\nssh_config = []\n").unwrap();
        assert!(none.ssh_config().is_empty());
        let own: Config =
            toml::from_str("[hosts]\nssh_config = [\"~/work/ssh_config\"]\n").unwrap();
        assert_eq!(
            own.ssh_config(),
            [platform::home_dir().join("work/ssh_config")]
        );
    }

    #[test]
    fn keys_that_sign_without_a_touch_can_be_refused() {
        let config: Config = toml::from_str("[policy]\nrefuse = [\"no-touch\"]\n").unwrap();
        assert_eq!(config.policy.refuse, [Refuse::NoTouch]);
        // Not refused unless asked for.
        let config: Config = toml::from_str("").unwrap();
        assert!(!config.policy.refuse.contains(&Refuse::NoTouch));
    }

    #[test]
    fn word_about_a_key_without_touch_holds_for_fourteen_days_unless_told() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.policy.no_touch_accept_days, 14);
        let config: Config = toml::from_str("[policy]\nno_touch_accept_days = 7\n").unwrap();
        assert_eq!(config.policy.no_touch_accept_days, 7);
        // The policy of dialogs is as it was.
        assert_eq!(config.policy.refuse, [Refuse::NoDialog]);
        assert!(toml::from_str::<Config>("[policy]\nno_touch_accept_days = -1\n").is_err());
    }
}
