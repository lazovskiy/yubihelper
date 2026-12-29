//! The hosts the user's `ssh_config` knows by name.
//!
//! A hashed line of `known_hosts` cannot be turned back into a name: it can
//! only confirm a name taken from elsewhere. The command line of the client
//! is one place to take it from, and a program that is not `ssh` has no
//! host there. The other place is `ssh_config`: every host the user has
//! given a name to is a name to try.
//!
//! This is not the reader of `ssh`, and it need not be. A name it gets
//! wrong is a name that matches no hash and is never shown. What it is
//! trusted with is the alias shown next to an address, and that it takes
//! from the same lines `ssh` connects by.
//!
//! What it reads: `Host`, `HostName`, `HostKeyAlias`, `Port` and `Include`.
//! As in `ssh`, the first value found for a host stands, and a `Host` line
//! with patterns gives its values to every name it covers. A `Match` block
//! is left out, its conditions cannot be judged here. An `Include` is read
//! whichever block it stands in, though `ssh` reads it for the hosts of
//! that block only. Of the tokens only `%h` and `%%` are expanded.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::hosts::{wildcard_matches, with_ports};

/// How deep `Include` may nest.
const MAX_DEPTH: usize = 4;
/// How many files are read in all, whatever the patterns of `Include` match.
const MAX_FILES: usize = 64;

#[derive(Debug, Default)]
pub struct SshConfig {
    candidates: Vec<String>,
    /// The name `known_hosts` has, in lower case, and the aliases that
    /// stand for it.
    aliases: HashMap<String, Vec<String>>,
}

/// The lines under one `Host` line, or those before the first one.
#[derive(Debug, Default)]
struct Block {
    /// `None`: the block applies to no host that can be named here.
    hosts: Option<HostLine>,
    host_name: Option<String>,
    host_key_alias: Option<String>,
    port: Option<String>,
}

/// The patterns of a `Host` line.
#[derive(Clone, Debug, Default)]
struct HostLine {
    including: Vec<String>,
    /// Those written with `!`, without it.
    excluding: Vec<String>,
}

impl HostLine {
    fn of(patterns: &[String]) -> Self {
        let mut line = Self::default();
        for pattern in patterns {
            match pattern.strip_prefix('!') {
                Some(excluded) => line.excluding.push(excluded.to_string()),
                None => line.including.push(pattern.clone()),
            }
        }
        line
    }

    /// The line for the lines of a file before its first `Host`.
    fn every_host() -> Self {
        Self::of(&["*".to_string()])
    }

    /// The line is a list of names: it covers these and nothing else.
    fn is_a_list_of_names(&self) -> bool {
        self.excluding.is_empty() && !self.including.iter().any(|p| is_pattern(p))
    }

    /// Whether the line covers `name`: one of its patterns matches and
    /// none of those written with `!` does.
    fn covers(&self, name: &str) -> bool {
        let matches = |pattern: &String| glob(pattern.as_bytes(), name.as_bytes());
        !self.excluding.iter().any(matches) && self.including.iter().any(matches)
    }
}

fn is_pattern(word: &str) -> bool {
    word.contains(['*', '?'])
}

/// Whether `text` fits `pattern`, where `*` stands for any run of bytes
/// and `?` for one. Nothing is allocated: a large configuration asks this
/// for every host and every line with patterns.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    // Where to resume when the text stops fitting: after the last `*`,
    // with one more byte of the text given to it.
    let mut resume: Option<(usize, usize)> = None;
    let (mut p, mut t) = (0, 0);
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                resume = Some((p + 1, t));
                p += 1;
            }
            Some(&c) if c == b'?' || c == text[t] => {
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
    pattern[p..].iter().all(|&c| c == b'*')
}

impl Block {
    fn of(hosts: Option<HostLine>) -> Self {
        Self {
            hosts,
            ..Self::default()
        }
    }
}

impl SshConfig {
    /// Reads the files in the order `ssh` does: the user's, then the
    /// system's. Missing and unreadable files are skipped.
    pub fn load(files: &[PathBuf]) -> Self {
        let mut blocks = Vec::new();
        let mut seen = HashSet::new();
        for file in files {
            // Lines before the first `Host` are for every host.
            blocks.push(Block::of(Some(HostLine::every_host())));
            let directory = file.parent().unwrap_or(Path::new("/"));
            read(file, directory, 0, &mut seen, &mut blocks);
        }
        Self::of(&blocks)
    }

    fn of(blocks: &[Block]) -> Self {
        let mut config = Self::default();
        // Most blocks are a list of names, and a host is looked up in
        // those by its name. Only the blocks with patterns are asked about
        // every host: asking all of them is the square of a configuration
        // with thousands of hosts.
        let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut with_patterns: Vec<usize> = Vec::new();
        for (at, block) in blocks.iter().enumerate() {
            match &block.hosts {
                Some(line) if line.is_a_list_of_names() => {
                    for name in &line.including {
                        let blocks_of_name = by_name.entry(name).or_default();
                        if blocks_of_name.last() != Some(&at) {
                            blocks_of_name.push(at);
                        }
                    }
                }
                Some(_) => with_patterns.push(at),
                None => {}
            }
        }
        let mut names: Vec<&String> = blocks
            .iter()
            .filter_map(|block| block.hosts.as_ref())
            .flat_map(|line| &line.including)
            .filter(|name| !is_pattern(name))
            .collect();
        names.sort();
        names.dedup();
        for name in names {
            // The blocks of the host, in the order of the files.
            let mut of_host: Vec<usize> = with_patterns
                .iter()
                .copied()
                .filter(|&at| blocks[at].hosts.as_ref().is_some_and(|l| l.covers(name)))
                .chain(by_name.get(name.as_str()).into_iter().flatten().copied())
                .collect();
            of_host.sort_unstable();
            let of_host = || of_host.iter().map(|&at| &blocks[at]);
            // An unknown token leaves the name unknown: `ssh` would use
            // this very value, not one further down.
            let host_name = match of_host().find_map(|block| block.host_name.as_ref()) {
                Some(value) => expand(value, name),
                None => Some(name.clone()),
            };
            let host_key_alias = of_host().find_map(|block| block.host_key_alias.clone());
            let ports: Vec<String> = of_host()
                .find_map(|block| block.port.clone())
                .into_iter()
                .collect();

            let hosts: Vec<String> = [
                Some(name.clone()),
                host_name.clone(),
                host_key_alias.clone(),
            ]
            .into_iter()
            .flatten()
            .collect();
            config.candidates.extend(with_ports(&hosts, &ports));

            // What `known_hosts` records the host under: the alias of its
            // key if it has one, else the name with the port when the port
            // is not the usual one.
            let recorded = match (host_key_alias, host_name) {
                (Some(alias), _) => Some(alias),
                (None, Some(host)) => Some(match ports.first().filter(|port| *port != "22") {
                    Some(port) => format!("[{host}]:{port}"),
                    None => host,
                }),
                (None, None) => None,
            };
            if let Some(recorded) = recorded.filter(|recorded| !recorded.eq_ignore_ascii_case(name))
            {
                config
                    .aliases
                    .entry(recorded.to_lowercase())
                    .or_default()
                    .push(name.clone());
            }
        }
        config.candidates.sort();
        config.candidates.dedup();
        config
    }

    /// Every name a host of the configuration may have in `known_hosts`.
    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }

    /// The names of `known_hosts`, each with the alias the user gave it:
    /// `db (10.0.0.5)`.
    ///
    /// A name with more than two aliases is left as it is, the line would
    /// say little. So is a name whose alias is already among the names.
    pub fn with_aliases(&self, names: &[String]) -> Vec<String> {
        names
            .iter()
            .map(|name| match self.aliases.get(&name.to_lowercase()) {
                Some(aliases)
                    if aliases.len() <= 2
                        && !aliases
                            .iter()
                            .any(|alias| names.iter().any(|n| n.eq_ignore_ascii_case(alias))) =>
                {
                    format!("{} ({name})", aliases.join(", "))
                }
                _ => name.clone(),
            })
            .collect()
    }
}

/// Adds the blocks of `file` and of what it includes to `blocks`.
///
/// `directory` is where a relative `Include` is looked for: the directory
/// of the file `ssh` was given, `~/.ssh` for the user's file, whichever
/// file the line is in.
fn read(
    file: &Path,
    directory: &Path,
    depth: usize,
    seen: &mut HashSet<PathBuf>,
    blocks: &mut Vec<Block>,
) {
    if depth > MAX_DEPTH || seen.len() >= MAX_FILES || !seen.insert(file.to_path_buf()) {
        return;
    }
    let Ok(content) = std::fs::read_to_string(file) else {
        return;
    };
    for line in content.lines() {
        let Some((keyword, arguments)) = keyword_and_arguments(line) else {
            continue;
        };
        let first = || arguments.first().cloned();
        let keyword = keyword.to_ascii_lowercase();
        if keyword == "include" {
            // What follows the line belongs to the same hosts as what
            // precedes it, whatever the included files open.
            let hosts = blocks.last().and_then(|block| block.hosts.clone());
            for pattern in &arguments {
                for included in included_files(directory, pattern) {
                    read(&included, directory, depth + 1, seen, blocks);
                }
            }
            blocks.push(Block::of(hosts));
            continue;
        }
        let Some(block) = blocks.last_mut() else {
            return;
        };
        match keyword.as_str() {
            "host" => blocks.push(Block::of(Some(HostLine::of(&arguments)))),
            "match" => blocks.push(Block::of(None)),
            "hostname" if block.host_name.is_none() => block.host_name = first(),
            "hostkeyalias" if block.host_key_alias.is_none() => block.host_key_alias = first(),
            "port" if block.port.is_none() => {
                block.port = first().filter(|port| port.bytes().all(|b| b.is_ascii_digit()));
            }
            _ => {}
        }
    }
}

/// Splits a line into its keyword and arguments. Keyword and arguments are
/// separated by blanks or one `=`; an argument in double quotes may have
/// blanks; `#` starts a comment.
fn keyword_and_arguments(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let (keyword, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest);

    let mut arguments = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in rest.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '#' if !quoted && !started => break,
            c if c.is_whitespace() && !quoted => {
                if started {
                    arguments.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        arguments.push(word);
    }
    (!arguments.is_empty()).then(|| (keyword.to_string(), arguments))
}

/// `HostName` with `%h` replaced by the name the user types and `%%` by a
/// percent sign. `None`: the value has a token that is not known here.
fn expand(value: &str, name: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            'h' => out.push_str(name),
            '%' => out.push('%'),
            _ => return None,
        }
    }
    Some(out)
}

/// The files an `Include` argument names, in the order of their names.
/// `*` and `?` are read in the file name only.
fn included_files(directory: &Path, pattern: &str) -> Vec<PathBuf> {
    let path = match pattern.strip_prefix("~/") {
        Some(rest) => crate::platform::home_dir().join(rest),
        None => directory.join(pattern),
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Vec::new();
    };
    if !name.contains(['*', '?']) {
        return vec![path];
    }
    let Some(entries) = path
        .parent()
        .and_then(|parent| std::fs::read_dir(parent).ok())
    else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|file| {
            file.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| wildcard_matches(name, n))
                && file.is_file()
        })
        .collect();
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// The configuration in a file of its own directory.
    fn config(text: &str) -> SshConfig {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        std::fs::write(&file, text).unwrap();
        SshConfig::load(&[file])
    }

    #[test]
    fn a_host_is_a_candidate_under_its_alias_and_its_name() {
        let config = config("Host db\n  HostName db.example.com\n");
        assert_eq!(config.candidates(), names(&["db", "db.example.com"]));
    }

    #[test]
    fn a_host_without_host_name_is_its_own_name() {
        let config = config("Host db.example.com\n  User root\n");
        assert_eq!(config.candidates(), names(&["db.example.com"]));
        assert_eq!(
            config.with_aliases(&names(&["db.example.com"])),
            names(&["db.example.com"])
        );
    }

    #[test]
    fn the_port_gives_the_spelling_known_hosts_has_for_it() {
        let config = config("Host db\n  HostName 10.0.0.5\n  Port 2222\n");
        assert_eq!(
            config.candidates(),
            names(&["10.0.0.5", "[10.0.0.5]:2222", "[db]:2222", "db"])
        );
        // Port 22 is written without brackets.
        let usual = self::config("Host db\n  HostName 10.0.0.5\n  Port 22\n");
        assert_eq!(usual.candidates(), names(&["10.0.0.5", "db"]));
    }

    #[test]
    fn every_name_of_a_host_line_is_a_host() {
        let config = config("Host web1 web2\n  HostName %h.example.com\n");
        assert_eq!(
            config.candidates(),
            names(&["web1", "web1.example.com", "web2", "web2.example.com"])
        );
    }

    #[test]
    fn a_token_that_is_not_known_leaves_the_name_out() {
        // `%n` is the name as typed, `%p` the port: not expanded here.
        let config = config("Host db\n  HostName %n.example.com\n");
        assert_eq!(config.candidates(), names(&["db"]));
        assert_eq!(
            expand("100%%.example.com", "db").as_deref(),
            Some("100%.example.com")
        );
        assert_eq!(expand("host%", "db"), None);
    }

    #[test]
    fn patterns_name_no_host_but_give_their_values_to_those_they_cover() {
        let config = config(
            "Host db.corp\n  User root\n\
             Host *.corp !web.corp\n  Port 2222\n\
             Host web.corp\n  HostName 10.0.0.7\n",
        );
        assert_eq!(
            config.candidates(),
            names(&["10.0.0.7", "[db.corp]:2222", "db.corp", "web.corp"])
        );
    }

    #[test]
    fn the_first_value_stands() {
        let config = config(
            "Host db\n  HostName first.example.com\n\
             Host db\n  HostName second.example.com\n\
             Host *\n  HostName third.example.com\n",
        );
        assert_eq!(config.candidates(), names(&["db", "first.example.com"]));
    }

    #[test]
    fn lines_before_the_first_host_are_for_every_host() {
        let config = config("Port 2200\nHost db\n  HostName db.example.com\n");
        assert_eq!(
            config.candidates(),
            names(&["[db.example.com]:2200", "[db]:2200", "db", "db.example.com"])
        );
    }

    #[test]
    fn a_match_block_gives_nothing_and_ends_the_host_block() {
        let config = config(
            "Host db\n  HostName db.example.com\n\
             Match host db\n  Port 2222\n  HostKeyAlias other\n",
        );
        assert_eq!(config.candidates(), names(&["db", "db.example.com"]));
    }

    #[test]
    fn lines_are_read_the_way_ssh_writes_them() {
        let config = config(
            "# a comment\n\
             host=db # trailing\n\
             \tHOSTNAME = \"db.example.com\"\n\
             Host \"quoted name\" other\n\
             \tHostKeyAlias=alias.example.com\n",
        );
        assert_eq!(
            config.candidates(),
            names(&[
                "alias.example.com",
                "db",
                "db.example.com",
                "other",
                "quoted name"
            ])
        );
    }

    #[test]
    fn a_port_that_is_not_a_number_is_no_port() {
        let config = config("Host db\n  Port ssh\n");
        assert_eq!(config.candidates(), names(&["db"]));
    }

    #[test]
    fn included_files_are_read_where_the_line_stands() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("config.d")).unwrap();
        std::fs::write(
            dir.path().join("config"),
            "Host db\n  Include config.d/*.conf missing\n  HostName late.example.com\n",
        )
        .unwrap();
        // The included file is read before the line that follows `Include`.
        std::fs::write(
            dir.path().join("config.d/10-work.conf"),
            "Host db\n  HostName early.example.com\nHost web\n  HostName 10.0.0.7\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("config.d/notes.txt"), "Host notes\n").unwrap();

        let config = SshConfig::load(&[dir.path().join("config")]);
        // `late` is not given to `web`: after the included files the lines
        // belong to `db` again.
        assert_eq!(
            config.candidates(),
            names(&["10.0.0.7", "db", "early.example.com", "web"])
        );
    }

    #[test]
    fn a_file_that_includes_itself_is_read_once() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config"),
            "Include config\nHost db\n  HostName db.example.com\n",
        )
        .unwrap();
        let config = SshConfig::load(&[dir.path().join("config")]);
        assert_eq!(config.candidates(), names(&["db", "db.example.com"]));
    }

    #[test]
    fn the_users_file_is_read_before_the_systems() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config");
        let system = dir.path().join("ssh_config");
        std::fs::write(&user, "Host db\n  HostName mine.example.com\n").unwrap();
        std::fs::write(
            &system,
            "Host db\n  HostName theirs.example.com\n  Port 2222\n",
        )
        .unwrap();
        let config = SshConfig::load(&[user, system, dir.path().join("missing")]);
        assert_eq!(
            config.candidates(),
            names(&[
                "[db]:2222",
                "[mine.example.com]:2222",
                "db",
                "mine.example.com"
            ])
        );
    }

    #[test]
    fn an_address_is_shown_with_the_alias_the_user_gave_it() {
        let config = config(
            "Host prod-app\n  HostName 10.12.0.109\n  Port 2222\n\
             Host db\n  HostName DB.example.com\n\
             Host keyed\n  HostName 10.0.0.9\n  HostKeyAlias keyed.example.com\n",
        );
        assert_eq!(
            config.with_aliases(&names(&["[10.12.0.109]:2222"])),
            names(&["prod-app ([10.12.0.109]:2222)"])
        );
        // Another port of the same address is another server.
        assert_eq!(
            config.with_aliases(&names(&["10.12.0.109"])),
            names(&["10.12.0.109"])
        );
        // Host names are compared without regard to case.
        assert_eq!(
            config.with_aliases(&names(&["db.example.com"])),
            names(&["db (db.example.com)"])
        );
        // With `HostKeyAlias` the key is recorded under that name.
        assert_eq!(
            config.with_aliases(&names(&["keyed.example.com", "10.0.0.9"])),
            names(&["keyed (keyed.example.com)", "10.0.0.9"])
        );
        assert_eq!(
            config.with_aliases(&names(&["elsewhere.example.com"])),
            names(&["elsewhere.example.com"])
        );
    }

    #[test]
    fn an_alias_is_not_repeated_and_a_crowd_of_them_is_not_shown() {
        let two = config("Host a b\n  HostName 10.0.0.5\n");
        assert_eq!(
            two.with_aliases(&names(&["10.0.0.5"])),
            names(&["a, b (10.0.0.5)"])
        );
        // `known_hosts` already has the alias on the line.
        assert_eq!(
            two.with_aliases(&names(&["10.0.0.5", "a"])),
            names(&["10.0.0.5", "a"])
        );
        let three = config("Host a b c\n  HostName 10.0.0.5\n");
        assert_eq!(
            three.with_aliases(&names(&["10.0.0.5"])),
            names(&["10.0.0.5"])
        );
    }

    /// What `ssh -G` makes of `alias` with the configuration `file`: the
    /// name `known_hosts` records the host under.
    fn recorded_by_ssh(file: &Path, alias: &str) -> Option<String> {
        let output = std::process::Command::new("ssh")
            .arg("-F")
            .arg(file)
            .args(["-G", "--", alias])
            .output()
            .ok()
            .filter(|output| output.status.success())?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let option = |key: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
                .map(str::to_string)
        };
        let (host, port) = (option("hostname")?, option("port")?);
        Some(match port.as_str() {
            "22" => host,
            port => format!("[{host}]:{port}"),
        })
    }

    #[test]
    fn hosts_are_read_as_ssh_reads_them() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("conf.d")).unwrap();
        let file = dir.path().join("config");
        std::fs::write(
            &file,
            format!(
                "Port 2200\n\
                 Include {dir}/conf.d/*\n\
                 Host db\n  HostName db.example.com\n  Port 22\n\
                 Host web1 web2\n  HostName %h.example.com\n\
                 Host *.corp !open.corp\n  Port 2222\n\
                 Host app.corp\n  hostname=10.0.0.7\n\
                 Host open.corp\n  HostName \"10.0.0.8\" # quoted\n\
                 Host db\n  HostName ignored.example.com\n",
                dir = dir.path().display()
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("conf.d/early"),
            "Host cache\n  HostName 10.0.0.9\n  Port 6400\n",
        )
        .unwrap();
        if recorded_by_ssh(&file, "db").is_none() {
            eprintln!("SKIPPED: ssh is not installed");
            return;
        }

        let config = SshConfig::load(std::slice::from_ref(&file));
        for alias in ["db", "web1", "web2", "app.corp", "open.corp", "cache"] {
            let recorded = recorded_by_ssh(&file, alias).unwrap();
            assert!(
                config.candidates().contains(&recorded),
                "{alias} is {recorded} for ssh, the candidates are {:?}",
                config.candidates()
            );
            assert_eq!(
                config.with_aliases(std::slice::from_ref(&recorded)),
                [format!("{alias} ({recorded})")],
                "{alias}"
            );
        }
    }

    /// A configuration the size of a company's inventory: thousands of
    /// hosts, a few lines each, and a handful of lines with patterns.
    fn large_configuration(hosts: usize) -> String {
        let mut text =
            String::from("Host *.corp !open.corp\n  Port 2222\nHost 10.*\n  User root\n");
        for i in 0..hosts {
            text.push_str(&format!(
                "Host node-{i} node-{i}.corp\n  HostName 10.{}.{}.{}\n  User admin\n  ProxyJump bastion\n",
                i / 65536,
                i / 256 % 256,
                i % 256
            ));
        }
        text
    }

    #[test]
    fn a_large_configuration_is_read_in_a_moment() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        std::fs::write(&file, large_configuration(6000)).unwrap();
        let started = std::time::Instant::now();
        let config = SshConfig::load(&[file]);
        let took = started.elapsed();
        assert_eq!(
            config.with_aliases(&names(&["[10.0.23.111]:2222"])),
            names(&["node-5999.corp ([10.0.23.111]:2222)"]),
        );
        eprintln!("large configuration: {took:?}");
        // Far above what it takes, far below what reading every host
        // against every block takes.
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    }
}
