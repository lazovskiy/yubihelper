use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use ssh_key::PublicKey;
use tokio::signal::unix::{SignalKind, signal};

use yubihelper::agent::{self, Agent, Files, Settings};
use yubihelper::alias::{Aliases, Names};
use yubihelper::askpass;
use yubihelper::config::{Config, PinDialog};
use yubihelper::consent;
use yubihelper::daemon::{self, Fork, Shell};
use yubihelper::i18n::Lang;
use yubihelper::install;
use yubihelper::pin::{self, PinCache, PinEntry, PinLife};
use yubihelper::platform;
use yubihelper::probe;
use yubihelper::prompt::{self, Dialog};
#[cfg(target_os = "linux")]
use yubihelper::session;
use yubihelper::tags;
use yubihelper::token::piv::{PivToken, pin_word, slot_name};
use yubihelper::token::{Token, watch};
use yubihelper::ui;
use yubihelper::upstream::{self, FORMER_SOCKET_VARIABLE, Upstream};

/// SSH agent for YubiKey PIV keys with a touch prompt that shows who is asking.
#[derive(Debug, Parser)]
#[command(version)]
struct Cli {
    /// Configuration file. Default: ~/.config/yubihelper/config.toml, if present.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the agent. Takes the options of `ssh-agent`:
    /// `eval $(yubihelper agent)` starts it in the background.
    Agent(AgentOptions),
    /// Print the public keys found on the YubiKey in authorized_keys format.
    Keys,
    /// Print the mark of the calling ssh; for `Match exec` in ssh_config.
    Tag {
        /// Shown after the mark, for example the host name (`%h`).
        label: Option<String>,
        /// Agent socket; overrides the configuration file.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Print the mark even when the output is not a terminal.
        #[arg(long)]
        always: bool,
    },
    /// Show one of the program's own dialogs; the agent runs this.
    #[command(hide = true)]
    Dialog { kind: DialogKind },
    /// Install the icon of the dialogs for desktops that look it up by
    /// the application, as GNOME on Wayland does: a desktop entry and an
    /// SVG file in the data directory of the user.
    DesktopEntry {
        /// Remove the two files instead.
        #[arg(long)]
        remove: bool,
    },
    /// Set the agent up for the desktop session: say what system this is
    /// and what would be done, step by step. Nothing is changed without
    /// `--apply`.
    Install {
        /// Print every file, link and command in full.
        #[arg(long)]
        show_actions: bool,
        /// Make the changes.
        #[arg(long)]
        apply: bool,
        /// Take the setup away instead.
        #[arg(long)]
        remove: bool,
    },
    /// Say that a key which signs without a touch may do so unasked, as
    /// the box in the dialog does: for a machine without a display. The
    /// PIN is asked for in the terminal.
    Accept {
        /// The fingerprint of the key, as `ssh-add -l` prints it. Not
        /// needed when one key only signs without a touch.
        key: Option<String>,
        /// Agent socket; overrides the configuration file.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Hardware experiments.
    Probe {
        #[command(subcommand)]
        command: probe::Command,
    },
}

#[derive(Debug, clap::Args)]
struct AgentOptions {
    /// Socket path; overrides the configuration file.
    #[arg(short = 'a', long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Print Bourne shell commands. Default, unless $SHELL looks like a csh.
    #[arg(short = 's', conflicts_with = "csh")]
    sh: bool,
    /// Print C shell commands.
    #[arg(short = 'c')]
    csh: bool,
    /// Stay in the foreground.
    #[arg(short = 'D')]
    foreground: bool,
    /// Stay in the foreground and log in detail.
    #[arg(short = 'd')]
    debug: bool,
    /// Stop the agent named by $SSH_AGENT_PID.
    #[arg(short = 'k', conflicts_with_all = ["foreground", "debug", "command"])]
    kill: bool,
    /// How long the PIN stays in memory: seconds, a span such as 8h or
    /// 1h30m, or `forever`. Overrides `pin_cache_ttl` of the configuration
    /// file.
    #[arg(short = 't', value_name = "LIFE", value_parser = PinLife::parse)]
    life: Option<PinLife>,
    /// Accepted for compatibility with `ssh-agent`; has no effect.
    #[arg(short = 'E', value_name = "HASH", hide = true)]
    fingerprint_hash: Option<String>,
    /// Run this command with the agent in its environment; the agent stops
    /// when the command ends.
    #[arg(trailing_var_arg = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum DialogKind {
    Touch,
    Pin,
    /// Asks to allow the use of a key: OK or Cancel.
    Confirm,
}

fn main() -> anyhow::Result<()> {
    // `SSH_ASKPASS` names a program and gives it no options: the name the
    // program is run under is what tells it to be one.
    let mut arguments = std::env::args_os();
    let name = arguments.next().map(PathBuf::from);
    if name.as_deref().and_then(Path::file_name) == Some(askpass::PROGRAM.as_ref()) {
        std::process::exit(ask_for_an_agent(arguments.next()));
    }
    let cli = Cli::parse();
    let debug = matches!(&cli.command, Command::Agent(options) if options.debug);
    env_logger::Builder::new()
        .filter_level(if debug {
            log::LevelFilter::Debug
        } else {
            log::LevelFilter::Info
        })
        // The device library reports every connection it makes; what goes
        // wrong there is reported by this program in its own words.
        .filter_module("yubikey", log::LevelFilter::Off)
        .parse_default_env()
        .init();
    // The limits set here pass on to a command the agent is asked to run,
    // and that command is not ours to restrict: there the agent protects
    // itself once it is a process of its own.
    let runs_command = matches!(&cli.command, Command::Agent(o) if !o.command.is_empty());
    // `accept` first shows the agent which program it is, which a
    // protected process does not let be seen, and protects itself before
    // it asks for the PIN.
    let asks_the_agent_first = matches!(&cli.command, Command::Accept { .. });
    if !runs_command && !asks_the_agent_first {
        platform::protect_memory().context("protecting the process memory")?;
    }
    let config = Config::load(cli.config.as_deref())?;
    match cli.command {
        Command::Agent(options) => run_agent(&config, options),
        Command::Keys => print_keys(&config),
        Command::Dialog { kind } => std::process::exit(show_dialog(kind)),
        Command::Tag {
            label,
            socket,
            always,
        } => {
            print_mark(
                &socket.unwrap_or_else(|| config.socket_path()),
                label.as_deref(),
                always,
            );
            Ok(())
        }
        Command::Accept { key, socket } => accept(
            &socket.unwrap_or_else(|| config.socket_path()),
            key.as_deref().unwrap_or_default(),
        ),
        Command::DesktopEntry { remove } => desktop_entry(remove),
        Command::Install {
            show_actions,
            apply,
            remove,
        } => install(
            &config,
            install::Options {
                show_actions,
                apply,
                remove,
            },
        ),
        Command::Probe { command } => probe::run(command, config.serial),
    }
}

/// Writes, or removes, what a desktop needs to show the icon for the
/// dialogs: an entry named after their application id and the picture.
fn desktop_entry(remove: bool) -> anyhow::Result<()> {
    let program = std::env::current_exe().context("finding the path of this program")?;
    let [icon, entry] = install::icon_files(&platform::data_home(), &program);
    if remove {
        for (path, ..) in [&entry, &icon] {
            match std::fs::remove_file(path) {
                Ok(()) => println!("removed {}", path.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
            }
        }
        return Ok(());
    }
    for (path, content, _) in [icon, entry] {
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory)
                .with_context(|| format!("creating {}", directory.display()))?;
        }
        std::fs::write(&path, content).with_context(|| format!("writing {}", path.display()))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

/// Sets the agent up for the desktop session, or says how it would.
fn install(config: &Config, options: install::Options) -> anyhow::Result<()> {
    let program = std::env::current_exe().context("finding the path of this program")?;
    let manager = install::Systemctl;
    let system = install::System::detect(&manager);
    let places = install::Places::of_user(program, config.socket_path());
    let mut out = std::io::stdout().lock();
    Ok(install::run(options, &system, &places, &manager, &mut out)?)
}

fn token(config: &Config, life: Option<PinLife>) -> anyhow::Result<PivToken> {
    let ttl = match life {
        Some(life) => life.ttl(),
        None => config.pin_cache_ttl(),
    };
    let aliases = Aliases::load(&Config::aliases_file());
    Ok(
        PivToken::new(config.serial, config.slots.as_deref(), PinCache::new(ttl))?
            .with_devices(&config.serials)
            .with_aliases(Arc::new(aliases))
            .with_acceptance_days(config.policy.no_touch_accept_days),
    )
}

/// `yubihelper accept`: tells the agent at `socket`, with the PIN typed in
/// the terminal, that the key may sign without a touch unasked.
fn accept(socket: &Path, key: &str) -> anyhow::Result<()> {
    let asking = || format!("asking the agent at {}", socket.display());
    let talk = consent::Talk::open(socket).with_context(asking)?;
    let (found, line) = talk.name_key(key).with_context(asking)?;
    anyhow::ensure!(found, "the agent says: {line}");
    eprintln!(
        "{line}.\n\
         A key that signs without a touch signs for any program of yours, and the key\n\
         does not blink. The agent asks you before each such signature. With the PIN you\n\
         accept that risk: the agent stops asking about this key for that time."
    );
    // From here on the process holds the PIN.
    platform::protect_memory().context("protecting the process memory")?;
    let pin = pin::read_from_terminal("PIN of the YubiKey: ").context("reading the PIN")?;
    anyhow::ensure!(!pin.is_empty(), "no PIN, nothing is accepted");
    let (recorded, line) = talk.accept(&pin).with_context(asking)?;
    anyhow::ensure!(recorded, "not accepted: {line}");
    println!("{line}");
    Ok(())
}

fn print_keys(config: &Config) -> anyhow::Result<()> {
    let keys = token(config, None)?.slot_keys()?;
    if keys.is_empty() {
        eprintln!("no PIV slot with a certificate and a supported key was found");
    }
    for key in keys {
        println!(
            "# slot {}: touch {}, PIN {}",
            slot_name(key.slot),
            key.touch.word(),
            pin_word(key.pin_policy)
        );
        println!("{}", PublicKey::new(key.key, key.comment).to_openssh()?);
    }
    Ok(())
}

/// Shows the dialog described by the environment and returns the exit status
/// that tells the agent how it ended.
fn show_dialog(kind: DialogKind) -> i32 {
    let text = |name: &str| std::env::var(name).unwrap_or_default();
    let dialog = prompt::Text {
        title: text("YKH_TITLE"),
        body: text("YKH_TEXT"),
        mark: Some(text("YKH_MARK")).filter(|mark| !mark.is_empty()),
        // The language of the text when the agent names it; a dialog started
        // by hand goes by its own environment.
        lang: Lang::from_locale(&text("YKH_LANG")).unwrap_or_else(Lang::from_env),
    };
    // The agent offers aliases only with the PIN of a key of a YubiKey.
    let state = match (kind, text("YKH_ALIASES").as_str()) {
        (DialogKind::Pin, "1") => ui::State::with_names(
            Names {
                device: text("YKH_ALIAS_DEVICE"),
                key: text("YKH_ALIAS_KEY"),
            },
            text("YKH_ALIAS_OPEN") == "1",
        )
        .with_defaults(Names {
            device: text("YKH_ALIAS_DEVICE_DEFAULT"),
            key: text("YKH_ALIAS_KEY_DEFAULT"),
        }),
        (DialogKind::Confirm, _) => match text(prompt::ACCEPT).parse() {
            Ok(days) => ui::State::with_acceptance(days),
            Err(_) => ui::State::default(),
        },
        (DialogKind::Touch, _) => match prompt::TouchTime::from_env() {
            Some(time) => ui::State::counting(time.total, time.left),
            None => ui::State::default(),
        },
        _ => ui::State::default(),
    };
    run_dialog(kind, dialog, state)
}

/// Asks the user what another agent asks through its askpass, which this
/// program is when it is run as `yubihelper-askpass`. The exit status is
/// the answer as OpenSSH reads it: zero is a yes, or a secret printed.
fn ask_for_an_agent(prompt: Option<OsString>) -> i32 {
    // The agent that asks runs this program with its own environment, and
    // an agent of the session is started before the desktop: it has no
    // display to name. The session manager is asked for it then.
    let named = ["WAYLAND_DISPLAY", "WAYLAND_SOCKET", "DISPLAY"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    if !named {
        for (name, value) in platform::session_display() {
            if std::env::var_os(&name).is_none() {
                // SAFETY: the process has one thread: nothing before this
                // starts another, and the dialog is not open yet.
                unsafe { std::env::set_var(name, value) };
            }
        }
    }
    // An agent may be run with a home directory that is not there, so that
    // it finds no keys to load by itself, as `install` does for the agent
    // of GNOME. The configuration of this program is in the real one.
    if !platform::home_dir().is_dir()
        && let Some(home) = platform::account_home()
    {
        // SAFETY: as above, the process has one thread.
        unsafe { std::env::set_var("HOME", home) };
    }
    let prompt = prompt.unwrap_or_default();
    let hint = std::env::var("SSH_ASKPASS_PROMPT").ok();
    let kind = askpass::Kind::from_hint(hint.as_deref());
    // Only where a secret is typed: the agent of this program tells who
    // asks it for the dialog of a request by the program that process runs,
    // and a protected process does not let its own user see that. A
    // process that cannot be protected still has a question to ask.
    if kind == askpass::Kind::Secret {
        let _ = platform::protect_memory();
    }
    // The agent of this program is where its configuration puts it. A
    // configuration that cannot be read leaves the place it has by default.
    let socket = Config::load(None)
        .map(|config| config.socket_path())
        .unwrap_or_else(|_| platform::default_socket_path());
    let dialog = askpass::dialog(&prompt.to_string_lossy(), kind, &socket, Lang::from_env());
    let (kind, state) = match kind {
        askpass::Kind::Confirm => (DialogKind::Confirm, ui::State::default()),
        // Something to read: leaving it is all there is to do.
        askpass::Kind::Notice => (DialogKind::Touch, ui::State::default()),
        askpass::Kind::Secret => (DialogKind::Pin, ui::State::secret()),
    };
    run_dialog(kind, dialog, state)
}

/// Shows a dialog and returns the exit status that tells how it ended.
fn run_dialog(kind: DialogKind, dialog: prompt::Text, state: ui::State) -> i32 {
    const FAILED: i32 = 3;
    let view = ui::View {
        title: dialog.title.clone(),
        kind: match kind {
            DialogKind::Touch => ui::Kind::Touch,
            DialogKind::Pin => ui::Kind::Pin,
            DialogKind::Confirm => ui::Kind::Confirm,
        },
        // The mark is drawn large on its own; its line in the text is for
        // dialogs that cannot do that.
        body: prompt::Text::without_mark_line(
            &dialog.body,
            dialog.mark.as_deref().unwrap_or_default(),
        ),
        mark: dialog.mark,
        lang: dialog.lang,
    };
    match ui::run(&dialog.title, view, state) {
        // The only way to this status: a dialog that failed, was killed or
        // was closed does not end with it.
        Ok(ui::Outcome::Allowed) => 0,
        Ok(ui::Outcome::AllowedForGood) => pin::EXIT_ACCEPTED,
        Ok(outcome @ (ui::Outcome::Pin(_) | ui::Outcome::PinAndNames(..))) => {
            let (pin, names) = match outcome {
                ui::Outcome::PinAndNames(pin, names) => (pin, Some(names)),
                ui::Outcome::Pin(pin) => (pin, None),
                _ => unreachable!("matched above"),
            };
            // Straight to the pipe: nothing keeps a copy in a buffer. The
            // aliases, when there are any, follow the PIN on two lines.
            let written = std::io::stdout()
                .as_fd()
                .try_clone_to_owned()
                .map(std::fs::File::from)
                .and_then(|mut out| {
                    out.write_all(pin.as_bytes())?;
                    match names {
                        Some(names) => {
                            out.write_all(format!("\n{}\n{}", names.device, names.key).as_bytes())
                        }
                        None => Ok(()),
                    }
                });
            if written.is_ok() { 0 } else { FAILED }
        }
        // For the touch dialog leaving is all there is to say.
        Ok(ui::Outcome::Cancelled) => match kind {
            DialogKind::Touch => 0,
            DialogKind::Pin | DialogKind::Confirm => pin::EXIT_CANCELLED,
        },
        Err(e) => {
            eprintln!("yubihelper: the dialog could not be shown: {e}");
            FAILED
        }
    }
}

/// Never fails: `ssh` goes on whether or not there is a mark to show.
fn print_mark(socket: &Path, label: Option<&str>, always: bool) {
    // Without a terminal nobody would see the mark; asking for it would
    // only make the dialog show emoji there is nothing to compare with.
    if !always && !std::io::stderr().is_terminal() {
        return;
    }
    match tags::request(socket) {
        // The configuration may be read more than once: print the mark once.
        Ok((mark, true)) => match label {
            Some(label) => eprintln!("yubihelper: {mark}  {label}"),
            None => eprintln!("yubihelper: {mark}"),
        },
        Ok((_, false)) => {}
        Err(e) => log::debug!("no mark from the agent at {}: {e}", socket.display()),
    }
}

fn run_agent(config: &Config, options: AgentOptions) -> anyhow::Result<()> {
    let shell = if options.csh {
        Shell::Csh
    } else if options.sh {
        Shell::Sh
    } else {
        Shell::detect(std::env::var_os("SHELL").as_deref())
    };
    if options.kill {
        return kill_agent(shell);
    }
    // In the background the agent leaves the directory it was started in:
    // the path it announces and removes in the end must not depend on that.
    let path = std::path::absolute(options.socket.unwrap_or_else(|| config.socket_path()))
        .context("resolving the socket path")?;
    // The language of the terminal the agent is started from.
    let lang = Lang::from_env();
    let settings = Settings {
        refuse: config.policy.refuse.clone(),
        dialog: Dialog::new(config.dialog.command.clone()),
        pin: match config.dialog.pin {
            PinDialog::Builtin => PinEntry::builtin(),
            PinDialog::Pinentry => PinEntry::Pinentry,
        },
        touch_delay: Duration::from_millis(config.dialog.touch_delay_ms),
        known_hosts: config.known_hosts(),
        resolve_with_ssh: config.hosts.resolve_with_ssh,
        lang,
    };
    // The agent the caller uses now, which the start commands replace with
    // this one: they keep it in a variable of its own.
    let replaced = upstream::replaced(std::env::var_os("SSH_AUTH_SOCK"), &path);
    let start_commands = |pid: u32| {
        let mut commands = shell.start_commands(&path, pid);
        if let Some(other) = &replaced {
            commands.push_str(&shell.former_socket_commands(other));
        }
        commands
    };
    let upstream = Upstream {
        source: config.upstream_source(),
        confirm: config.upstream.confirm,
        own_socket: Some(path.clone()),
        fallbacks: upstream::fallbacks(|name| std::env::var_os(name)),
        dialog: Dialog::new(platform::builtin_dialog("confirm")),
    };
    let token = Arc::new(token(config, options.life)?.with_language(lang));
    let agent = Agent::with_files(
        token.clone(),
        settings,
        upstream,
        Files {
            // Where `ssh` and `ssh-add` look for the certificate of a key.
            certificates: Some(platform::home_dir().join(".ssh")),
            ssh_config: config.ssh_config(),
        },
    );
    // Starting twice gives the same agent: a shell profile can start it
    // without asking whether another shell already has. A foreground agent
    // is what its supervisor watches, so there a second one is an error.
    if !options.foreground
        && !options.debug
        && let Some(Ok(pid)) = agent::running(&path)
    {
        if options.command.is_empty() {
            print!("{}", start_commands(pid));
            return Ok(());
        }
        let error = std::process::Command::new(&options.command[0])
            .args(&options.command[1..])
            .env("SSH_AUTH_SOCK", &path)
            .env("SSH_AGENT_PID", pid.to_string())
            .envs(replaced.iter().map(|other| (FORMER_SOCKET_VARIABLE, other)))
            .exec();
        return Err(error).with_context(|| format!("running {}", options.command[0].display()));
    }
    // Everything that can fail for a reason the user should read about
    // happens before the agent leaves the terminal.
    let listener = agent::bind_std(&path).with_context(|| format!("binding {}", path.display()))?;
    let socket_file =
        agent::SocketFile::at(&path).with_context(|| format!("looking at {}", path.display()))?;

    let mut watched_parent = None;
    if !options.command.is_empty() {
        // As ssh-agent does: this process becomes the command, the agent is
        // its child and stops when the command is gone.
        let parent = std::process::id();
        match daemon::fork().context("starting the agent process")? {
            Fork::Parent { child } => {
                drop(listener);
                let error = std::process::Command::new(&options.command[0])
                    .args(&options.command[1..])
                    .env("SSH_AUTH_SOCK", &path)
                    .env("SSH_AGENT_PID", child.to_string())
                    .envs(replaced.iter().map(|other| (FORMER_SOCKET_VARIABLE, other)))
                    .exec();
                let _ = daemon::terminate(child);
                return Err(error)
                    .with_context(|| format!("running {}", options.command[0].display()));
            }
            Fork::Child => {
                platform::protect_memory().context("protecting the process memory")?;
                daemon::detach().context("detaching from the terminal")?;
                watched_parent = Some(parent);
            }
        }
    } else if options.foreground || options.debug {
        print!("{}", start_commands(std::process::id()));
        std::io::stdout().flush()?;
    } else {
        match daemon::fork().context("going to the background")? {
            Fork::Parent { child } => {
                print!("{}", start_commands(child));
                std::io::stdout().flush()?;
                // The socket and its file are the child's now.
                std::process::exit(0);
            }
            Fork::Child => daemon::detach().context("detaching from the terminal")?,
        }
    }

    // Started here and not earlier: a thread does not follow the agent into
    // the background.
    let pulled_out = token.clone();
    if let Err(e) = watch::forget_when_a_card_leaves(move || pulled_out.forget()) {
        log::warn!("the PIN will outlive a YubiKey that is pulled out: {e}");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(async {
        let listener = agent::listen(listener)?;
        log::info!("listening on {}", path.display());
        #[cfg(target_os = "linux")]
        {
            let agent = agent.clone();
            tokio::spawn(session::tell_when_locked(move || agent.session_locked()));
        }
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut hangup = signal(SignalKind::hangup())?;
        let orphaned = async {
            match watched_parent {
                Some(parent) => {
                    while daemon::parent() == parent {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
                None => std::future::pending().await,
            }
        };
        let result = tokio::select! {
            result = agent.serve(listener) => result.context("serving"),
            _ = terminate.recv() => Ok(()),
            _ = interrupt.recv() => Ok(()),
            _ = hangup.recv() => Ok(()),
            () = orphaned => Ok(()),
        };
        socket_file.remove(&path);
        result
    });
    // A signature may still be waiting for a touch on a blocking thread.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

/// `ssh-agent -k`: stops the agent the environment names.
fn kill_agent(shell: Shell) -> anyhow::Result<()> {
    let pid = std::env::var("SSH_AGENT_PID")
        .ok()
        .context("SSH_AGENT_PID not set, cannot kill agent")?;
    let pid: u32 = pid
        .parse()
        .ok()
        .filter(|&pid| pid > 1)
        .with_context(|| format!("SSH_AGENT_PID=\"{pid}\", which is not a good PID"))?;
    daemon::terminate(pid).with_context(|| format!("stopping the process {pid}"))?;
    print!("{}", shell.kill_commands(pid));
    Ok(())
}
