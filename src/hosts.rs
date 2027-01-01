//! Naming a server by its host key using `known_hosts`.
//!
//! With `HashKnownHosts yes` the file stores salted hashes of host names, so a
//! key cannot be turned back into a name. A hashed entry can only confirm a
//! candidate name taken from elsewhere, here from the client's command line.

use std::path::PathBuf;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha1::Sha1;
use ssh_key::known_hosts::{HostPatterns, KnownHosts, Marker};
use ssh_key::public::KeyData;

use crate::peer::Process;

/// How many command line words are tried as host names.
const MAX_CANDIDATES: usize = 4;
const SSH_CONFIG_TIMEOUT: Duration = Duration::from_secs(2);

/// What `known_hosts` says about a host key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostMatch {
    /// The key belongs to these names.
    Named(Vec<String>),
    /// The key is recorded, but only under hashed names that match no candidate.
    KnownHashed,
    /// The key is not recorded at all.
    Unknown,
}

struct Entry {
    patterns: HostPatterns,
    key: KeyData,
}

pub struct HostKeys {
    entries: Vec<Entry>,
    /// `@cert-authority` lines: the key and the hosts it may certify.
    authorities: Vec<Entry>,
    /// Keys of `@revoked` lines.
    revoked: Vec<KeyData>,
}

impl HostKeys {
    /// Reads the given files; missing and unreadable files are skipped.
    pub fn load(paths: &[PathBuf]) -> Self {
        let mut content = String::new();
        for path in paths {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    content.push_str(&text);
                    content.push('\n');
                }
                Err(e) => log::debug!("known_hosts {}: {e}", path.display()),
            }
        }
        Self::parse(&content)
    }

    pub fn parse(content: &str) -> Self {
        let mut entries = Vec::new();
        let mut authorities = Vec::new();
        let mut revoked = Vec::new();
        for entry in KnownHosts::new(content).filter_map(Result::ok) {
            let key = entry.public_key().key_data().clone();
            let patterns = entry.host_patterns().clone();
            match entry.marker() {
                None => entries.push(Entry { patterns, key }),
                Some(Marker::CertAuthority) => authorities.push(Entry { patterns, key }),
                // A revoked key identifies no host, whatever names its line has.
                Some(Marker::Revoked) => revoked.push(key),
            }
        }
        Self {
            entries,
            authorities,
            revoked,
        }
    }

    /// Whether `known_hosts` trusts this key to sign host certificates.
    pub fn is_authority(&self, key: &KeyData) -> bool {
        self.authorities
            .iter()
            .any(|authority| &authority.key == key)
    }

    /// Whether a `@revoked` line withdraws this key. `ssh` refuses such a
    /// key as a host key and as an authority, wherever else it is listed.
    pub fn is_revoked(&self, key: &KeyData) -> bool {
        self.revoked.contains(key)
    }

    /// The names a certificate signed by `authority` stands for.
    ///
    /// A `@cert-authority` line trusts its key for the hosts the line
    /// names, so only the principals those names cover count. `None` means
    /// the certificate names no host: the key is not an authority here, or
    /// none of the principals is within what it may certify. A certificate
    /// without principals is good for every host of its authority and
    /// gives an empty list.
    pub fn certified(&self, authority: &KeyData, principals: &[String]) -> Option<Vec<String>> {
        if !self.is_authority(authority) {
            return None;
        }
        let covered = |name: &String| {
            self.authorities
                .iter()
                .any(|line| &line.key == authority && covers(&line.patterns, name))
        };
        let names: Vec<String> = principals
            .iter()
            .filter(|name| covered(name))
            .cloned()
            .collect();
        (principals.is_empty() || !names.is_empty()).then_some(names)
    }

    pub fn lookup(&self, key: &KeyData, candidates: &[String]) -> HostMatch {
        let mut names = Vec::new();
        let mut known = false;
        for entry in self.entries.iter().filter(|e| &e.key == key) {
            known = true;
            match &entry.patterns {
                HostPatterns::Patterns(patterns) => {
                    names.extend(patterns.iter().filter(|p| !p.starts_with('!')).cloned());
                }
                HostPatterns::HashedName { salt, hash } => {
                    names.extend(
                        candidates
                            .iter()
                            .filter(|name| hashed_name_matches(salt, hash, name))
                            .cloned(),
                    );
                }
            }
        }
        names.sort();
        names.dedup();
        match (known, names.is_empty()) {
            (false, _) => HostMatch::Unknown,
            (true, true) => HostMatch::KnownHashed,
            (true, false) => HostMatch::Named(names),
        }
    }
}

/// Whether the host names of a `known_hosts` line include `name`, read the
/// way `ssh` reads them: `*` and `?` are wildcards, and a pattern that
/// starts with `!` excludes what it matches from the whole line.
fn covers(patterns: &HostPatterns, name: &str) -> bool {
    match patterns {
        HostPatterns::Patterns(patterns) => {
            let name = name.to_lowercase();
            let matches = |pattern: &str| wildcard_matches(&pattern.to_lowercase(), &name);
            let (excluding, including): (Vec<&str>, Vec<&str>) = patterns
                .iter()
                .map(|pattern| pattern.as_str())
                .partition(|pattern| pattern.starts_with('!'));
            !excluding.iter().any(|pattern| matches(&pattern[1..]))
                && including.iter().any(|pattern| matches(pattern))
        }
        HostPatterns::HashedName { salt, hash } => hashed_name_matches(salt, hash, name),
    }
}

pub(crate) fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    // Where to resume when the text stops fitting: after the last `*`,
    // with one more character of the text given to it.
    let mut resume: Option<(usize, usize)> = None;
    let (mut p, mut t) = (0, 0);
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                resume = Some((p + 1, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match resume {
                Some((after_star, taken)) => {
                    resume = Some((after_star, taken + 1));
                    p = after_star;
                    t = taken + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

fn hashed_name_matches(salt: &[u8], hash: &[u8; 20], name: &str) -> bool {
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(salt) else {
        return false;
    };
    mac.update(name.as_bytes());
    mac.verify_slice(hash).is_ok()
}

/// What an `ssh` command line says about where it connects.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientTarget {
    /// Destination, jump hosts and `-W` target, without user and port.
    pub hosts: Vec<String>,
    pub ports: Vec<String>,
    /// Value of `-F`.
    pub config: Option<String>,
    /// The destination as it is typed, without user and port.
    pub destination: Option<String>,
    /// The host of `-W`: where the server is asked to connect on to.
    pub forward: Option<String>,
    /// The words of the command to run on the server.
    pub command: Vec<String>,
}

/// Options of ssh(1) that take an argument.
const SSH_OPTIONS_WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";

impl ClientTarget {
    /// Reads an `ssh` command line the way ssh does: options, the
    /// destination, then options once more, as in `ssh host -p 2222`. The
    /// first word after the destination that is not an option starts the
    /// remote command, and nothing in that is an option of `ssh`.
    pub fn from_cmdline(cmdline: &[String]) -> Self {
        let mut target = Self::default();
        let mut args = cmdline.iter().skip(1);
        while let Some(arg) = args.next() {
            let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
                if target.destination.is_some() {
                    target.command.push(arg.clone());
                    target.command.extend(args.cloned());
                    break;
                }
                target.set_destination(arg);
                continue;
            };
            if flags == "-" {
                if target.destination.is_none()
                    && let Some(destination) = args.next()
                {
                    target.set_destination(destination);
                }
                target.command.extend(args.cloned());
                break;
            }
            // A word may bundle flags; the first one that takes a value ends it.
            for (i, flag) in flags.char_indices() {
                if !SSH_OPTIONS_WITH_VALUE.contains(flag) {
                    continue;
                }
                let attached = &flags[i + flag.len_utf8()..];
                let value = if attached.is_empty() {
                    args.next().map(String::as_str)
                } else {
                    Some(attached)
                };
                if let Some(value) = value {
                    target.option(flag, value);
                }
                break;
            }
        }
        target.hosts.truncate(MAX_CANDIDATES);
        target
    }

    fn option(&mut self, flag: char, value: &str) {
        match flag {
            'p' if is_port(value) => self.ports.push(value.to_string()),
            'F' => self.config = Some(value.to_string()),
            'J' => value.split(',').for_each(|hop| self.add_host(hop)),
            'W' => {
                let (host, _) = split_host_port(value);
                self.forward = Some(host).filter(|host| !host.is_empty());
                self.add_host(value);
            }
            'o' => {
                let (key, value) = value
                    .split_once(['=', ' '])
                    .map_or((value, ""), |(k, v)| (k.trim(), v.trim()));
                match key.to_ascii_lowercase().as_str() {
                    "hostname" | "hostkeyalias" => self.add_host(value),
                    "port" if is_port(value) => self.ports.push(value.to_string()),
                    "proxyjump" => value.split(',').for_each(|hop| self.add_host(hop)),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn set_destination(&mut self, word: &str) {
        let (host, _) = split_host_port(word);
        self.destination = Some(host).filter(|host| !host.is_empty());
        self.add_host(word);
    }

    fn add_host(&mut self, word: &str) {
        let (host, port) = split_host_port(word);
        if let Some(port) = port {
            self.ports.push(port);
        }
        if !host.is_empty() && !self.hosts.contains(&host) {
            self.hosts.push(host);
        }
    }

    /// The hosts in the spellings `known_hosts` uses: `host` and `[host]:port`.
    pub fn candidates(&self) -> Vec<String> {
        with_ports(&self.hosts, &self.ports)
    }

    /// Asks `ssh -G` what host name and port each host resolves to, so that
    /// aliases from `ssh_config` can be matched against `known_hosts`.
    pub async fn resolved_candidates(&self) -> Vec<String> {
        let mut out = Vec::new();
        for name in &self.hosts {
            let mut command = tokio::process::Command::new("ssh");
            command.arg("-G");
            if let Some(config) = &self.config {
                command.args(["-F", config]);
            }
            // Several ports belong to several hosts, and which one is whose
            // is not known here.
            if let [port] = self.ports.as_slice() {
                command.args(["-p", port]);
            }
            let run = command
                .args(["--", name])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .output();
            let Ok(Ok(output)) = tokio::time::timeout(SSH_CONFIG_TIMEOUT, run).await else {
                continue;
            };
            if !output.status.success() {
                continue;
            }
            let text = String::from_utf8_lossy(&output.stdout);
            let option = |key: &str| {
                text.lines()
                    .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
                    .map(str::to_string)
            };
            let hosts: Vec<String> = [option("hostkeyalias"), option("hostname")]
                .into_iter()
                .flatten()
                .collect();
            let ports: Vec<String> = option("port").into_iter().collect();
            out.extend(with_ports(&hosts, &ports));
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Where the client goes on to from the server it logs in to: the hosts
/// behind a jump host, the nearest first.
///
/// `ssh -J a,b target` runs an `ssh -W` of its own for every hop, each
/// started by the one that needs its connection. The request for `a` comes
/// from `ssh -W [b]:22 a`, whose parent is `ssh -J a -W [target]:22 b`,
/// whose parent is what the user typed. The path is read off these command
/// lines: nothing signed confirms it, it is as good as the name of the
/// process that asks.
///
/// A host is given the name its own `ssh` was started with when `-W` has
/// another, as it does for an alias of `ssh_config`: `db (10.0.0.5)`.
pub fn onward(chain: &[Process]) -> Vec<String> {
    let mut path: Vec<String> = Vec::new();
    let clients = chain
        .iter()
        .take_while(|process| process.name == "ssh")
        .map(|process| ClientTarget::from_cmdline(&process.cmdline));
    for client in clients {
        // The host this client logs in to is the one its child forwards
        // to, and the client has it by the name it was given.
        if let (Some(last), Some(typed)) = (path.last_mut(), client.destination)
            && !typed.eq_ignore_ascii_case(last)
        {
            *last = format!("{typed} ({last})");
        }
        match client.forward {
            Some(next) => path.push(next),
            None => break,
        }
    }
    path
}

/// What Git asks of the server it talks to over `ssh`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitService {
    /// `git-upload-pack`: the server sends. `git fetch`, `pull`, `clone`
    /// and `ls-remote` all come to this.
    Fetch,
    /// `git-receive-pack`: the server takes what `git push` sends.
    Push,
    /// `git-upload-archive`: the server sends an archive, for
    /// `git archive --remote`.
    Archive,
}

/// A Git operation the client runs over its connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitRequest {
    pub service: GitService,
    /// The repository as the server is told of it.
    pub repository: String,
}

/// The Git operation that the client at the head of `chain` logs in for.
///
/// Git starts `ssh` with the command for the server as its last word:
/// `ssh git@host "git-upload-pack 'team/app.git'"`. That command is read
/// here, and only where `ssh` itself takes a remote command from: after
/// the destination. Nothing signed confirms it, it is as good as the name
/// of the process that asks.
pub fn git_request(chain: &[Process]) -> Option<GitRequest> {
    const SERVICES: [(&str, GitService); 6] = [
        ("git-upload-pack", GitService::Fetch),
        ("git upload-pack", GitService::Fetch),
        ("git-receive-pack", GitService::Push),
        ("git receive-pack", GitService::Push),
        ("git-upload-archive", GitService::Archive),
        ("git upload-archive", GitService::Archive),
    ];
    let client = chain.first().filter(|process| process.name == "ssh")?;
    // The server gets the words joined with spaces and gives them to a
    // shell, so this is the command as that shell reads it.
    let command = ClientTarget::from_cmdline(&client.cmdline)
        .command
        .join(" ");
    let command = command.trim_start();
    let (service, rest) = SERVICES.iter().find_map(|(name, service)| {
        let rest = command.strip_prefix(name)?;
        // A whole word: `git-upload-packer` is something else.
        rest.starts_with(char::is_whitespace)
            .then_some((*service, rest))
    })?;
    let repository = first_shell_word(rest.trim_start())?;
    (!repository.is_empty()).then_some(GitRequest {
        service,
        repository,
    })
}

/// The first word of `text` as a POSIX shell reads it, without its quotes.
/// `None`: a quote is left open.
fn first_shell_word(text: &str) -> Option<String> {
    let mut word = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => loop {
                match chars.next()? {
                    '\'' => break,
                    c => word.push(c),
                }
            },
            '"' => loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => word.push(chars.next()?),
                    c => word.push(c),
                }
            },
            '\\' => word.push(chars.next()?),
            c if c.is_whitespace() => break,
            c => word.push(c),
        }
    }
    Some(word)
}

pub(crate) fn with_ports(hosts: &[String], ports: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for host in hosts {
        out.push(host.clone());
        for port in ports.iter().filter(|p| p.as_str() != "22") {
            out.push(format!("[{host}]:{port}"));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Splits `user@host`, `host:port`, `[host]:port` and `ssh://user@host:port`.
fn split_host_port(arg: &str) -> (String, Option<String>) {
    let arg = arg.strip_prefix("ssh://").unwrap_or(arg);
    let arg = arg.rsplit_once('@').map_or(arg, |(_, host)| host);
    let arg = arg.trim_end_matches('/');
    if let Some((host, tail)) = arg.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        let port = tail.strip_prefix(':').filter(|p| is_port(p));
        return (host.to_string(), port.map(str::to_string));
    }
    match arg.rsplit_once(':') {
        // A single colon separates a port; more colons mean an IPv6 address.
        Some((host, port)) if is_port(port) && !host.contains(':') => {
            (host.to_string(), Some(port.to_string()))
        }
        _ => (arg.to_string(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
    const KEY_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB9dG4kjRhQTtWTVzd2t27+t0DEHBPW7iOD23TUiYLio";

    fn key(text: &str) -> KeyData {
        ssh_key::PublicKey::from_openssh(text)
            .unwrap()
            .key_data()
            .clone()
    }

    fn hashed(name: &str, salt: &[u8]) -> String {
        use ssh_key::known_hosts::HostPatterns;
        let mut mac = Hmac::<Sha1>::new_from_slice(salt).unwrap();
        mac.update(name.as_bytes());
        let hash: [u8; 20] = mac.finalize().into_bytes().into();
        HostPatterns::HashedName {
            salt: salt.to_vec(),
            hash,
        }
        .to_string()
    }

    fn host_keys(content: &str) -> HostKeys {
        HostKeys::parse(content)
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn plain_entries_name_the_host() {
        let hosts = host_keys(&format!("db.example.com,10.0.0.5 {KEY_A}\n"));
        assert_eq!(
            hosts.lookup(&key(KEY_A), &[]),
            HostMatch::Named(names(&["10.0.0.5", "db.example.com"]))
        );
        assert_eq!(hosts.lookup(&key(KEY_B), &[]), HostMatch::Unknown);
    }

    #[test]
    fn hashed_entries_confirm_only_candidates() {
        let line = format!(
            "{} {KEY_A}\n",
            hashed("db.example.com", b"salt-salt-salt-salt!")
        );
        let hosts = host_keys(&line);
        assert_eq!(hosts.lookup(&key(KEY_A), &[]), HostMatch::KnownHashed);
        assert_eq!(
            hosts.lookup(&key(KEY_A), &names(&["other.example.com"])),
            HostMatch::KnownHashed
        );
        assert_eq!(
            hosts.lookup(
                &key(KEY_A),
                &names(&["other.example.com", "db.example.com"])
            ),
            HostMatch::Named(names(&["db.example.com"]))
        );
    }

    #[test]
    fn revoked_and_ca_entries_name_no_host() {
        let hosts = host_keys(&format!(
            "@revoked bad.example.com {KEY_A}\n@cert-authority *.example.com {KEY_B}\n"
        ));
        assert_eq!(hosts.lookup(&key(KEY_A), &[]), HostMatch::Unknown);
        assert_eq!(hosts.lookup(&key(KEY_B), &[]), HostMatch::Unknown);
        assert!(hosts.is_authority(&key(KEY_B)));
        assert!(!hosts.is_authority(&key(KEY_A)));
    }

    #[test]
    fn revoked_key_is_revoked_wherever_else_it_is_listed() {
        let hosts = host_keys(&format!(
            "db.example.com {KEY_A}\n@revoked * {KEY_A}\n@cert-authority * {KEY_B}\n"
        ));
        assert!(hosts.is_revoked(&key(KEY_A)));
        assert!(!hosts.is_revoked(&key(KEY_B)));

        let revoked_authority =
            host_keys(&format!("@cert-authority * {KEY_B}\n@revoked * {KEY_B}\n"));
        assert!(revoked_authority.is_revoked(&key(KEY_B)));
    }

    #[test]
    fn authority_certifies_only_the_hosts_its_line_names() {
        let hosts = host_keys(&format!(
            "@cert-authority *.dev.example.com,!build.dev.example.com {KEY_B}\n"
        ));
        let certified = |principals: &[&str]| hosts.certified(&key(KEY_B), &names(principals));
        assert_eq!(
            certified(&["db.dev.example.com"]),
            Some(names(&["db.dev.example.com"]))
        );
        // A name is matched without regard to case, as host names are.
        assert_eq!(
            certified(&["DB.Dev.Example.COM"]),
            Some(names(&["DB.Dev.Example.COM"]))
        );
        // Of several principals those outside the line are left out.
        assert_eq!(
            certified(&["db.prod.example.com", "db.dev.example.com"]),
            Some(names(&["db.dev.example.com"]))
        );
        assert_eq!(certified(&["db.prod.example.com"]), None);
        assert_eq!(certified(&["build.dev.example.com"]), None);
        // No principals: any host of this authority, none of them by name.
        assert_eq!(certified(&[]), Some(Vec::new()));
        // A key that is no authority certifies nothing.
        assert_eq!(
            hosts.certified(&key(KEY_A), &names(&["db.dev.example.com"])),
            None
        );
        assert_eq!(hosts.certified(&key(KEY_A), &[]), None);
    }

    #[test]
    fn authority_may_be_given_hosts_on_several_lines_and_under_a_hash() {
        let hosts = host_keys(&format!(
            "@cert-authority a.example.com {KEY_B}\n@cert-authority {} {KEY_B}\n",
            hashed("b.example.com", b"salt-salt-salt-salt!")
        ));
        assert_eq!(
            hosts.certified(
                &key(KEY_B),
                &names(&["a.example.com", "b.example.com", "c.example.com"])
            ),
            Some(names(&["a.example.com", "b.example.com"]))
        );
    }

    #[test]
    fn wildcards_are_those_of_ssh() {
        for (pattern, text, matches) in [
            ("*", "db.example.com", true),
            ("*", "", true),
            ("*.example.com", "db.example.com", true),
            ("*.example.com", "example.com", false),
            ("*.example.com", "db.example.org", false),
            ("db?.example.com", "db1.example.com", true),
            ("db?.example.com", "db.example.com", false),
            ("db*.example.*", "db-1.example.co.uk", true),
            ("a*b*c", "aXbXbXc", true),
            ("a*b*c", "aXbXbX", false),
            ("db.example.com", "db.example.com", true),
            ("db.example.com", "db.example.com.evil.org", false),
            ("", "", true),
            ("", "a", false),
        ] {
            assert_eq!(
                wildcard_matches(pattern, text),
                matches,
                "{pattern:?} {text:?}"
            );
        }
    }

    fn target(cmdline: &str) -> ClientTarget {
        let words: Vec<String> = cmdline.split(' ').map(str::to_string).collect();
        ClientTarget::from_cmdline(&words)
    }

    #[test]
    fn destination_is_found_in_common_command_lines() {
        assert_eq!(target("ssh myhost").candidates(), names(&["myhost"]));
        assert_eq!(
            target("ssh -p 2222 root@db.example.com").candidates(),
            names(&["[db.example.com]:2222", "db.example.com"])
        );
        assert_eq!(
            target("ssh -p2200 ssh://git@code.example.com/").candidates(),
            names(&["[code.example.com]:2200", "code.example.com"])
        );
        assert_eq!(target("ssh fe80::1").candidates(), names(&["fe80::1"]));
        assert_eq!(
            target("ssh -- myhost uptime").candidates(),
            names(&["myhost"])
        );
    }

    #[test]
    fn option_values_and_the_remote_command_are_not_hosts() {
        // The way ansible calls ssh.
        let ansible = target(
            "ssh -C -o ControlMaster=auto -o ControlPersist=60s -o ConnectTimeout=10 \
             -o ControlPath=/tmp/cp -tt db.example.com /bin/sh -c echo",
        );
        assert_eq!(ansible.candidates(), names(&["db.example.com"]));

        let options =
            target("ssh -i key -l root -F cfg -oIdentitiesOnly=yes -vvp 2222 db uptime -p 1");
        assert_eq!(options.hosts, names(&["db"]));
        assert_eq!(options.ports, names(&["2222"]));
        assert_eq!(options.config.as_deref(), Some("cfg"));
    }

    #[test]
    fn jump_hosts_and_forward_targets_are_hosts_too() {
        assert_eq!(
            target("ssh -W [target]:2022 jump").candidates(),
            names(&["[jump]:2022", "[target]:2022", "jump", "target"])
        );
        assert_eq!(
            target("ssh -J admin@jump1:2201,jump2 -o HostKeyAlias=db-alias db").hosts,
            names(&["jump1", "jump2", "db-alias", "db"])
        );
    }

    #[test]
    fn options_may_follow_the_destination() {
        let after = target("ssh db.example.com -p 2222");
        assert_eq!(
            after.candidates(),
            names(&["[db.example.com]:2222", "db.example.com"])
        );
        assert_eq!(after.destination.as_deref(), Some("db.example.com"));

        let forward = target("ssh -l admin bastion -W 10.0.0.5:22");
        assert_eq!(forward.hosts, names(&["bastion", "10.0.0.5"]));
        assert_eq!(forward.forward.as_deref(), Some("10.0.0.5"));
        assert_eq!(forward.destination.as_deref(), Some("bastion"));
    }

    #[test]
    fn the_remote_command_has_no_options_of_ssh() {
        // The first word that is no option ends the options for good.
        let command = target("ssh db -v tar -W elsewhere:22 -p 2222");
        assert_eq!(command.hosts, names(&["db"]));
        assert!(command.ports.is_empty());
        assert_eq!(command.forward, None);

        let dashes = target("ssh db -- -W elsewhere:22");
        assert_eq!(dashes.hosts, names(&["db"]));
        assert_eq!(dashes.forward, None);
    }

    /// The chain of one `ssh` that was started with these words.
    fn started_with(words: &[&str]) -> Vec<Process> {
        vec![Process {
            pid: 100,
            name: words[0].to_string(),
            cmdline: words.iter().map(|word| word.to_string()).collect(),
        }]
    }

    fn git(service: GitService, repository: &str) -> Option<GitRequest> {
        Some(GitRequest {
            service,
            repository: repository.to_string(),
        })
    }

    #[test]
    fn words_after_the_destination_are_the_remote_command() {
        let client = target("ssh host -p 2222 uname -a");
        assert_eq!(client.command, ["uname", "-a"]);
        assert_eq!(client.ports, ["2222"]);
        assert!(target("ssh host").command.is_empty());
        assert_eq!(target("ssh -- host ls -l").command, ["ls", "-l"]);
    }

    /// The command lines Git itself starts `ssh` with.
    #[test]
    fn git_operation_is_read_from_the_command_for_the_server() {
        assert_eq!(
            git_request(&started_with(&[
                "ssh",
                "-o",
                "SendEnv=GIT_PROTOCOL",
                "git@github.com",
                "git-upload-pack 'team/app.git'",
            ])),
            git(GitService::Fetch, "team/app.git")
        );
        assert_eq!(
            git_request(&started_with(&[
                "ssh",
                "-p",
                "2222",
                "git@code.example.com",
                "git-receive-pack '/srv/git/app.git'",
            ])),
            git(GitService::Push, "/srv/git/app.git")
        );
        assert_eq!(
            git_request(&started_with(&[
                "ssh",
                "git@code.example.com",
                "git-upload-archive 'team/app.git'",
            ])),
            git(GitService::Archive, "team/app.git")
        );
    }

    #[test]
    fn git_operation_typed_by_hand_is_read_as_the_shell_reads_it() {
        // Words of their own, no quotes.
        assert_eq!(
            git_request(&started_with(&[
                "ssh",
                "host",
                "git-upload-pack",
                "team/app.git"
            ])),
            git(GitService::Fetch, "team/app.git")
        );
        assert_eq!(
            git_request(&started_with(&[
                "ssh",
                "host",
                "git",
                "receive-pack",
                "team/app.git"
            ])),
            git(GitService::Push, "team/app.git")
        );
        // A quote inside a name, as Git writes it.
        assert_eq!(
            git_request(&started_with(&[
                "ssh",
                "host",
                r"git-upload-pack 'it'\''s here.git'",
            ])),
            git(GitService::Fetch, "it's here.git")
        );
        assert_eq!(
            git_request(&started_with(&[
                "ssh",
                "host",
                r#"git-upload-pack "my app.git""#
            ])),
            git(GitService::Fetch, "my app.git")
        );
    }

    #[test]
    fn what_only_looks_like_git_is_not_taken_for_it() {
        for words in [
            vec!["ssh", "host"],
            vec!["ssh", "host", "ls"],
            // A host of that name.
            vec!["ssh", "git-upload-pack"],
            // The value of an option, not the command for the server.
            vec!["ssh", "-o", "ProxyCommand=git-upload-pack 'x.git'", "host"],
            vec!["ssh", "host", "echo git-upload-pack 'x.git'"],
            vec!["ssh", "host", "git-upload-packer 'x.git'"],
            // No repository, or a quote left open.
            vec!["ssh", "host", "git-upload-pack"],
            vec!["ssh", "host", "git-upload-pack ''"],
            vec!["ssh", "host", "git-upload-pack 'x.git"],
            // Not `ssh` at all.
            vec!["git", "host", "git-upload-pack 'x.git'"],
        ] {
            assert_eq!(git_request(&started_with(&words)), None, "{words:?}");
        }
        assert_eq!(git_request(&[]), None);
    }

    fn chain(cmdlines: &[&str]) -> Vec<Process> {
        cmdlines
            .iter()
            .enumerate()
            .map(|(i, cmdline)| Process {
                pid: 100 - i as u32,
                name: cmdline.split(' ').next().unwrap().to_string(),
                cmdline: cmdline.split(' ').map(str::to_string).collect(),
            })
            .collect()
    }

    #[test]
    fn nothing_follows_a_login_that_is_no_jump() {
        assert!(onward(&[]).is_empty());
        assert!(onward(&chain(&["ssh db", "bash"])).is_empty());
        assert!(onward(&chain(&["ssh -J jump db", "bash"])).is_empty());
    }

    #[test]
    fn the_host_behind_a_jump_host_is_named() {
        // What `ssh -J jump db` starts for the jump host.
        assert_eq!(
            onward(&chain(&["ssh -W [db]:22 jump", "ssh -J jump db", "bash"])),
            names(&["db"])
        );
        // `ProxyCommand ssh -W %h:%p bastion` of ssh_config.
        assert_eq!(
            onward(&chain(&[
                "ssh -W db.example.com:2222 bastion",
                "ssh db.example.com",
                "bash"
            ])),
            names(&["db.example.com"])
        );
    }

    #[test]
    fn every_hop_of_a_longer_path_is_named_in_order() {
        // `ssh -J a,b target`, as ssh starts it.
        let typed = "ssh -J a,b target";
        let for_b = "ssh -J a -W [target]:22 b";
        let for_a = "ssh -W [b]:22 a";
        assert_eq!(
            onward(&chain(&[for_a, for_b, typed, "bash"])),
            names(&["b", "target"])
        );
        assert_eq!(onward(&chain(&[for_b, typed, "bash"])), names(&["target"]));
        assert!(onward(&chain(&[typed, "bash"])).is_empty());
    }

    #[test]
    fn the_last_host_has_the_name_the_user_typed() {
        // ssh puts the `HostName` of the alias into `-W`.
        assert_eq!(
            onward(&chain(&[
                "ssh -W [10.0.0.5]:22 jump",
                "ssh -J jump prod-app",
                "bash"
            ])),
            names(&["prod-app (10.0.0.5)"])
        );
        assert_eq!(
            onward(&chain(&[
                "ssh -W [DB.example.com]:22 jump",
                "ssh -J jump root@db.example.com"
            ])),
            names(&["DB.example.com"])
        );
    }

    #[test]
    fn a_host_in_the_middle_has_the_name_its_ssh_was_started_with() {
        // `ssh -J a,b target` with aliases of ssh_config: `-W` carries the
        // address of each next host, its own ssh carries the alias.
        let typed = "ssh -J a,b target";
        let for_b = "ssh -J a -W [10.0.0.3]:22 b";
        let for_a = "ssh -W [10.0.0.2]:22 a";
        assert_eq!(
            onward(&chain(&[for_a, for_b, typed, "bash"])),
            names(&["b (10.0.0.2)", "target (10.0.0.3)"])
        );
        assert_eq!(
            onward(&chain(&[for_b, typed, "bash"])),
            names(&["target (10.0.0.3)"])
        );
    }

    #[test]
    fn only_ssh_and_its_direct_parents_tell_the_path() {
        // Not ssh: its `-W` means something else.
        assert!(onward(&chain(&["tar -W [db]:22 jump", "bash"])).is_empty());
        // The `ssh` further up did not start this one.
        assert_eq!(
            onward(&chain(&[
                "ssh -W [10.0.0.5]:22 jump",
                "bash",
                "ssh elsewhere",
                "bash"
            ])),
            names(&["10.0.0.5"])
        );
    }

    #[test]
    fn hashed_name_is_found_among_the_hosts_of_ssh_config() {
        use crate::sshconfig::SshConfig;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        std::fs::write(
            &file,
            "Host prod-app\n  HostName 10.12.0.109\n  Port 2222\n",
        )
        .unwrap();
        let config = SshConfig::load(&[file]);
        let known = host_keys(&format!(
            "{} {KEY_A}\n{} {KEY_B}\n",
            hashed("[10.12.0.109]:2222", b"salt-salt-salt-salt!"),
            hashed("unlisted.example.com", b"salt-salt-salt-salt!"),
        ));

        // A client that names no host on its command line.
        assert_eq!(known.lookup(&key(KEY_A), &[]), HostMatch::KnownHashed);
        let found = known.lookup(&key(KEY_A), config.candidates());
        assert_eq!(found, HostMatch::Named(names(&["[10.12.0.109]:2222"])));
        assert_eq!(
            config.with_aliases(&names(&["[10.12.0.109]:2222"])),
            names(&["prod-app ([10.12.0.109]:2222)"])
        );
        // A host the configuration does not have stays hidden.
        assert_eq!(
            known.lookup(&key(KEY_B), config.candidates()),
            HostMatch::KnownHashed
        );
    }

    #[test]
    fn hashed_name_is_found_among_thousands_of_hosts_in_a_moment() {
        use crate::sshconfig::SshConfig;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        let mut text = String::from("Host *.corp\n  Port 2222\n");
        for i in 0..6000 {
            text.push_str(&format!(
                "Host node-{i} node-{i}.corp\n  HostName 10.0.{}.{}\n",
                i / 256,
                i % 256
            ));
        }
        std::fs::write(&file, text).unwrap();
        let known = host_keys(&format!(
            "{} {KEY_A}\n",
            hashed("[10.0.23.111]:2222", b"salt-salt-salt-salt!")
        ));

        let started = std::time::Instant::now();
        let config = SshConfig::load(&[file]);
        let found = known.lookup(&key(KEY_A), config.candidates());
        let took = started.elapsed();
        assert_eq!(found, HostMatch::Named(names(&["[10.0.23.111]:2222"])));
        eprintln!("reading and looking up: {took:?}");
        assert!(took < Duration::from_secs(3), "{took:?}");
    }
}
