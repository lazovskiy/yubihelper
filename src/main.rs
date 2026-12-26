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

use yubihelper::agent::{self, Agent, Settings};
use yubihelper::config::{Config, PinDialog};
use yubihelper::daemon::{self, Fork, Shell};
use yubihelper::i18n::Lang;
use yubihelper::pin::{self, PinCache, PinEntry, PinLife};
use yubihelper::platform;
use yubihelper::probe;
use yubihelper::prompt::{self, Dialog};
use yubihelper::tags;
use yubihelper::token::piv::{PivToken, slot_name};
use yubihelper::ui;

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
}

fn main() -> anyhow::Result<()> {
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
    if !runs_command {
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
        Command::DesktopEntry { remove } => desktop_entry(remove),
        Command::Probe { command } => probe::run(command, config.serial),
    }
}

/// `$XDG_DATA_HOME`, where a user's desktop entries and icons live.
fn data_home() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| platform::home_dir().join(".local/share"))
}

/// Writes, or removes, what a desktop needs to show the icon for the
/// dialogs: an entry named after their application id and the picture.
fn desktop_entry(remove: bool) -> anyhow::Result<()> {
    let data = data_home();
    let icon = data
        .join("icons/hicolor/scalable/apps")
        .join(format!("{}.svg", ui::APP_ID));
    let entry = data
        .join("applications")
        .join(format!("{}.desktop", ui::APP_ID));
    if remove {
        for path in [&entry, &icon] {
            match std::fs::remove_file(path) {
                Ok(()) => println!("removed {}", path.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
            }
        }
        return Ok(());
    }
    let program = std::env::current_exe().context("finding the path of this program")?;
    // The entry is there for its icon: it is not shown among the
    // applications, and starting it would only print the version.
    let text = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=yubihelper\n\
         Comment=SSH agent for YubiKey with a touch prompt\n\
         Exec=\"{}\" --version\n\
         Icon={}\n\
         StartupWMClass={}\n\
         NoDisplay=true\n",
        program.display(),
        icon.display(),
        ui::APP_ID,
    );
    for (path, content) in [(&icon, yubihelper::icon::svg()), (&entry, text)] {
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory)
                .with_context(|| format!("creating {}", directory.display()))?;
        }
        std::fs::write(path, content).with_context(|| format!("writing {}", path.display()))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

fn token(config: &Config, life: Option<PinLife>) -> anyhow::Result<PivToken> {
    let ttl = match life {
        Some(life) => life.ttl(),
        None => config.pin_cache_ttl(),
    };
    Ok(PivToken::new(
        config.serial,
        config.slots.as_deref(),
        PinCache::new(ttl),
    )?)
}

fn print_keys(config: &Config) -> anyhow::Result<()> {
    let keys = token(config, None)?.slot_keys()?;
    if keys.is_empty() {
        eprintln!("no PIV slot with a certificate and a supported key was found");
    }
    for key in keys {
        println!(
            "# slot {}: touch {:?}, PIN {:?}",
            slot_name(key.slot),
            key.touch,
            key.pin_policy
        );
        println!("{}", PublicKey::new(key.key, key.comment).to_openssh()?);
    }
    Ok(())
}

/// Shows the dialog described by the environment and returns the exit status
/// that tells the agent how it ended.
fn show_dialog(kind: DialogKind) -> i32 {
    const FAILED: i32 = 3;
    let text = |name: &str| std::env::var(name).unwrap_or_default();
    let mark = Some(text("YKH_MARK")).filter(|mark| !mark.is_empty());
    let view = ui::View {
        title: text("YKH_TITLE"),
        kind: match kind {
            DialogKind::Touch => ui::Kind::Touch,
            DialogKind::Pin => ui::Kind::Pin,
        },
        // The mark is drawn large on its own; its line in the text is for
        // dialogs that cannot do that.
        body: prompt::Text::without_mark_line(
            &text("YKH_TEXT"),
            mark.as_deref().unwrap_or_default(),
        ),
        mark,
        // The language of the text when the agent names it; a dialog started
        // by hand goes by its own environment.
        lang: Lang::from_locale(&text("YKH_LANG")).unwrap_or_else(Lang::from_env),
    };
    match ui::run(&text("YKH_TITLE"), view) {
        Ok(ui::Outcome::Pin(pin)) => {
            // Straight to the pipe: nothing keeps a copy in a buffer.
            let written = std::io::stdout()
                .as_fd()
                .try_clone_to_owned()
                .map(std::fs::File::from)
                .and_then(|mut out| out.write_all(pin.as_bytes()));
            if written.is_ok() { 0 } else { FAILED }
        }
        // For the touch dialog leaving is all there is to say.
        Ok(ui::Outcome::Cancelled) => match kind {
            DialogKind::Touch => 0,
            DialogKind::Pin => pin::EXIT_CANCELLED,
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
    let agent = Agent::new(
        Arc::new(token(config, options.life)?.with_language(lang)),
        settings,
    );
    // Starting twice gives the same agent: a shell profile can start it
    // without asking whether another shell already has. A foreground agent
    // is what its supervisor watches, so there a second one is an error.
    if !options.foreground
        && !options.debug
        && let Some(Ok(pid)) = agent::running(&path)
    {
        if options.command.is_empty() {
            print!("{}", shell.start_commands(&path, pid));
            return Ok(());
        }
        let error = std::process::Command::new(&options.command[0])
            .args(&options.command[1..])
            .env("SSH_AUTH_SOCK", &path)
            .env("SSH_AGENT_PID", pid.to_string())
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
        print!("{}", shell.start_commands(&path, std::process::id()));
        std::io::stdout().flush()?;
    } else {
        match daemon::fork().context("going to the background")? {
            Fork::Parent { child } => {
                print!("{}", shell.start_commands(&path, child));
                std::io::stdout().flush()?;
                // The socket and its file are the child's now.
                std::process::exit(0);
            }
            Fork::Child => daemon::detach().context("detaching from the terminal")?,
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(async {
        let listener = agent::listen(listener)?;
        log::info!("listening on {}", path.display());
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
