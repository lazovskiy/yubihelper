//! Hardware experiment: can a pending touch wait be interrupted?
//!
//! Each run starts a signature, lets the key blink for a few seconds, applies
//! one strategy and reports what the pending operation did. The output is
//! meant to be pasted into a report as is.

use std::ffi::CString;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command as Process, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use yubikey::piv::{self, AlgorithmId, SlotId};
use yubikey::{PinPolicy, Serial};

use crate::i18n::Lang;
use crate::pin::{Pin, PinEntry};
use crate::prompt::Text;
use crate::token::encoding::{self, SSH_AGENT_RSA_SHA2_256};
use crate::token::piv::{SlotKey, open, parse_slot, read_slots, release, slot_name};

/// Longer than the key's own touch timeout.
const SIGN_TIMEOUT: Duration = Duration::from_secs(30);
const REOPEN_TIMEOUT: Duration = Duration::from_secs(20);
const TOUCH_WAIT_MARK: &str = "TOUCH-WAIT";
#[cfg(target_os = "linux")]
const YUBICO_VENDOR_ID: u16 = 0x1050;

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Start a signature, wait, apply a strategy and report what happened.
    Cancel {
        #[arg(long, value_enum)]
        strategy: Strategy,
        /// PIV slot with a key that requires a touch.
        #[arg(long, default_value = "9a")]
        slot: String,
        /// Seconds to let the key blink before the strategy is applied.
        #[arg(long, default_value_t = 3)]
        delay: u64,
    },
    /// Signs once and exits; started by the `kill` strategy.
    #[command(hide = true)]
    SignChild {
        #[arg(long)]
        slot: String,
        #[arg(long)]
        serial: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Strategy {
    /// Do nothing: measures the key's own timeout.
    None,
    /// Reset the card through a second PC/SC connection.
    PcscReset,
    /// Sign in a child process and kill it.
    Kill,
    /// Send CTAPHID packets to the FIDO interface of the same key.
    HidPoke,
}

pub fn run(command: Command, serial: Option<u32>) -> anyhow::Result<()> {
    match command {
        Command::Cancel {
            strategy,
            slot,
            delay,
        } => cancel_probe(strategy, &slot, Duration::from_secs(delay), serial),
        Command::SignChild { slot, serial } => sign_child(&slot, serial),
    }
}

/// The key type as the `yubikey` library names it: the probe signs through
/// that library, which knows no key type of firmware 5.7.
fn probed(key: &SlotKey) -> anyhow::Result<AlgorithmId> {
    AlgorithmId::try_from(key.algorithm.id())
        .ok()
        .with_context(|| format!("the probe cannot sign with a {} key", key.key.algorithm()))
}

/// What the probe signs with.
struct Subject {
    serial: Serial,
    slot: SlotId,
    algorithm: AlgorithmId,
    input: Vec<u8>,
    pin: Option<Pin>,
}

enum Event {
    TouchWait,
    Done(Result<usize, String>),
}

fn cancel_probe(
    strategy: Strategy,
    slot: &str,
    delay: Duration,
    serial: Option<u32>,
) -> anyhow::Result<()> {
    let slot = parse_slot(slot)?;
    let mut yubikey = open(serial.map(Serial))?;
    let reader = yubikey.name().to_string();
    let serial = yubikey.serial();
    let firmware = yubikey.version();
    let key = read_slots(&mut yubikey, &[slot])
        .into_iter()
        .next()
        .with_context(|| {
            format!(
                "no usable key with a certificate in slot {}",
                slot_name(slot)
            )
        })?;
    release(yubikey, false);

    println!("== yubihelper probe cancel ==");
    println!("strategy:  {strategy:?}");
    println!("device:    YubiKey #{serial}, firmware {firmware}, reader {reader:?}");
    println!(
        "key:       slot {}, {}, touch {:?}, PIN {:?}",
        slot_name(slot),
        key.key.algorithm(),
        key.touch,
        key.pin_policy
    );
    println!(
        "os:        {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let pin = match key.pin_policy {
        Some(PinPolicy::Never) => None,
        _ => Some(PinEntry::builtin().ask(
            &Text {
                title: "YubiKey: PIN".to_string(),
                body: "PIN for the touch interruption experiment.".to_string(),
                mark: None,
                lang: Lang::En,
            },
            &|| false,
        )?),
    };
    let subject = Subject {
        serial,
        slot,
        algorithm: probed(&key)?,
        input: encoding::sign_input(&key.key, b"yubihelper probe", SSH_AGENT_RSA_SHA2_256)?,
        pin,
    };

    let started = Instant::now();
    let stamp = move || format!("[{:6.2}s]", started.elapsed().as_secs_f64());

    let mut child = None;
    let events = if strategy == Strategy::Kill {
        let (process, events) = sign_in_child(&subject)?;
        child = Some(KillOnDrop(process));
        events
    } else {
        sign_in_thread(&subject)
    };

    match events.recv_timeout(SIGN_TIMEOUT) {
        Ok(Event::TouchWait) => {}
        Ok(Event::Done(outcome)) => bail!("signing ended before the touch wait: {outcome:?}"),
        Err(_) => bail!("signing did not reach the touch wait"),
    }
    println!(
        "{} signing started; the key should be blinking. DO NOT TOUCH IT.",
        stamp()
    );
    println!(
        "         Watch the key: in {}s the strategy is applied. Does the blinking stop right then?",
        delay.as_secs()
    );
    thread::sleep(delay);

    println!("{} applying strategy {strategy:?}", stamp());
    let applied = Instant::now();
    let applied_result = match strategy {
        Strategy::None => Ok("nothing done".to_string()),
        Strategy::PcscReset => pcsc_reset(&reader, started),
        Strategy::Kill => child
            .as_mut()
            .ok_or_else(|| anyhow!("no child process"))
            .and_then(|c| Ok(c.0.kill()?))
            .map(|()| "child killed".to_string()),
        Strategy::HidPoke => hid_poke(),
    };
    let applied_text = match &applied_result {
        Ok(text) => format!("ok: {text}"),
        Err(e) => format!("FAILED: {e:#}"),
    };
    println!("{} strategy result: {applied_text}", stamp());

    let sign_outcome = match events.recv_timeout(SIGN_TIMEOUT) {
        Ok(Event::Done(outcome)) => format!(
            "returned {:.2}s after the strategy: {}",
            applied.elapsed().as_secs_f64(),
            match outcome {
                Ok(len) => format!("SIGNATURE of {len} bytes (was the key touched?)"),
                Err(e) => format!("error {e}"),
            }
        ),
        Ok(Event::TouchWait) => "unexpected second touch wait".to_string(),
        Err(_) if strategy == Strategy::Kill => "child is gone".to_string(),
        Err(_) => format!(
            "STILL BLOCKED {}s after the strategy",
            SIGN_TIMEOUT.as_secs()
        ),
    };
    println!("{} pending signature: {sign_outcome}", stamp());

    let blinking = ask(
        "Did the key stop blinking within about a second after the strategy was applied? [y/n/?] ",
    );

    // Opening the device can block behind the abandoned operation, so it runs
    // on its own thread and the probe gives up waiting, not the thread.
    let (reopen_tx, reopen_rx) = mpsc::channel();
    let pin = subject.pin.clone();
    thread::spawn(move || {
        let started = Instant::now();
        let report = loop {
            match open(Some(serial)) {
                Ok(mut yubikey) => {
                    let opened_after = started.elapsed().as_secs_f64();
                    let pin_text = match &pin {
                        Some(pin) => match yubikey.verify_pin(pin.as_bytes()) {
                            Ok(()) => "PIN accepted".to_string(),
                            Err(e) => format!("PIN verification failed: {e}"),
                        },
                        None => "PIN not needed".to_string(),
                    };
                    release(yubikey, true);
                    break format!("opened after {opened_after:.2}s, {pin_text}");
                }
                Err(e) if started.elapsed() > REOPEN_TIMEOUT => {
                    break format!("NOT usable within {}s: {e}", REOPEN_TIMEOUT.as_secs());
                }
                Err(_) => thread::sleep(Duration::from_millis(250)),
            }
        };
        let _ = reopen_tx.send(report);
    });
    let reopen_text = reopen_rx
        .recv_timeout(REOPEN_TIMEOUT + SIGN_TIMEOUT)
        .unwrap_or_else(|_| "opening the device is STILL BLOCKED".to_string());
    println!("{} device afterwards: {reopen_text}", stamp());

    println!();
    println!("== summary ==");
    println!("strategy:           {strategy:?}");
    println!("strategy result:    {applied_text}");
    println!("pending signature:  {sign_outcome}");
    println!("blinking stopped:   {blinking}");
    println!("device afterwards:  {reopen_text}");
    Ok(())
}

/// The signing child must not outlive the probe, whichever way the probe ends:
/// left alone it would sit in a touch wait nobody is watching.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sign(subject: &Subject, mut touch_wait: impl FnMut()) -> Result<usize, String> {
    let mut yubikey = open(Some(subject.serial)).map_err(|e| e.to_string())?;
    if let Some(pin) = &subject.pin {
        yubikey
            .verify_pin(pin.as_bytes())
            .map_err(|e| format!("PIN verification: {e}"))?;
    }
    touch_wait();
    let result = piv::sign_data(
        &mut yubikey,
        &subject.input,
        subject.algorithm,
        subject.slot,
    )
    .map(|signature| signature.len())
    .map_err(|e| format!("{e} ({e:?})"));
    release(yubikey, true);
    result
}

fn sign_in_thread(subject: &Subject) -> Receiver<Event> {
    let (tx, rx) = mpsc::channel();
    let subject = Subject {
        serial: subject.serial,
        slot: subject.slot,
        algorithm: subject.algorithm,
        input: subject.input.clone(),
        pin: subject.pin.clone(),
    };
    thread::spawn(move || {
        let outcome = sign(&subject, || {
            let _ = tx.send(Event::TouchWait);
        });
        let _ = tx.send(Event::Done(outcome));
    });
    rx
}

/// Starts this program again to do the signing, so that it can be killed.
fn sign_in_child(subject: &Subject) -> anyhow::Result<(std::process::Child, Receiver<Event>)> {
    let mut child = Process::new(std::env::current_exe()?)
        .args(["probe", "sign-child", "--slot", &slot_name(subject.slot)])
        .args(["--serial", &subject.serial.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("starting the signing child")?;
    let mut stdin = child.stdin.take().context("child stdin")?;
    let pin = subject.pin.as_ref().map_or("", |pin| pin.as_str());
    writeln!(stdin, "{pin}")?;
    drop(stdin);

    let stdout = child.stdout.take().context("child stdout")?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let event = if line == TOUCH_WAIT_MARK {
                Event::TouchWait
            } else if let Some(len) = line.strip_prefix("OK ") {
                Event::Done(Ok(len.parse().unwrap_or(0)))
            } else {
                Event::Done(Err(line))
            };
            if tx.send(event).is_err() {
                break;
            }
        }
    });
    Ok((child, rx))
}

fn sign_child(slot: &str, serial: u32) -> anyhow::Result<()> {
    let slot = parse_slot(slot)?;
    let mut pin = String::new();
    std::io::stdin().lock().read_line(&mut pin)?;
    let pin = pin.trim_end_matches(['\r', '\n']);

    let mut yubikey = open(Some(Serial(serial)))?;
    let key = read_slots(&mut yubikey, &[slot])
        .into_iter()
        .next()
        .context("no key in the slot")?;
    release(yubikey, false);
    let subject = Subject {
        serial: Serial(serial),
        slot,
        algorithm: probed(&key)?,
        input: encoding::sign_input(&key.key, b"yubihelper probe", SSH_AGENT_RSA_SHA2_256)?,
        pin: (!pin.is_empty()).then(|| Pin::new(pin.to_owned())),
    };
    let outcome = sign(&subject, || {
        println!("{TOUCH_WAIT_MARK}");
        let _ = std::io::stdout().flush();
    });
    match outcome {
        Ok(len) => println!("OK {len}"),
        Err(e) => println!("{e}"),
    }
    Ok(())
}

/// Tries to reset the card through a second connection. The calls may block
/// behind the pending command, so they run on their own thread and report as
/// they return.
fn pcsc_reset(reader: &str, started: Instant) -> anyhow::Result<String> {
    let reader = CString::new(reader)?;
    thread::spawn(move || {
        let step = |name: &str, result: String| {
            println!(
                "[{:6.2}s]   pcsc-reset: {name}: {result}",
                started.elapsed().as_secs_f64()
            );
        };
        let context = match pcsc::Context::establish(pcsc::Scope::User) {
            Ok(context) => context,
            Err(e) => return step("establish context", e.to_string()),
        };
        match context.connect(&reader, pcsc::ShareMode::Shared, pcsc::Protocols::ANY) {
            Ok(mut card) => {
                step("connect (shared)", "ok".into());
                let result = card.reconnect(
                    pcsc::ShareMode::Shared,
                    pcsc::Protocols::ANY,
                    pcsc::Disposition::ResetCard,
                );
                step("reconnect with reset", format!("{result:?}"));
                let result = card
                    .disconnect(pcsc::Disposition::ResetCard)
                    .map_err(|(_, e)| e);
                step("disconnect with reset", format!("{result:?}"));
            }
            Err(e) => step("connect (shared)", e.to_string()),
        }
        step("SCardCancel", format!("{:?}", context.cancel()));
    });
    Ok("steps run in the background, see the pcsc-reset lines".to_string())
}

/// Talks to the FIDO interface of the key while the PIV applet is waiting.
#[cfg(target_os = "linux")]
fn hid_poke() -> anyhow::Result<String> {
    use std::fs::OpenOptions;
    use std::io::Read;

    const CTAPHID_INIT: u8 = 0x86;
    const CTAPHID_WINK: u8 = 0x88;
    const CTAPHID_CANCEL: u8 = 0x91;
    const REPLY_TIMEOUT: Duration = Duration::from_millis(700);

    let path = find_fido_hidraw()?;
    let mut device = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;

    let mut reader = device.try_clone()?;
    let (tx, replies) = mpsc::channel();
    thread::spawn(move || {
        let mut packet = [0u8; 64];
        while let Ok(n) = reader.read(&mut packet) {
            if n == 0 || tx.send(packet).is_err() {
                break;
            }
        }
    });

    let mut exchange =
        |channel: [u8; 4], command: u8, payload: &[u8]| -> anyhow::Result<Option<[u8; 64]>> {
            // Byte 0 is the report number, the CTAPHID packet follows.
            let mut packet = [0u8; 65];
            packet[1..5].copy_from_slice(&channel);
            packet[5] = command;
            packet[7] = payload.len() as u8;
            packet[8..8 + payload.len()].copy_from_slice(payload);
            device.write_all(&packet)?;
            Ok(replies.recv_timeout(REPLY_TIMEOUT).ok())
        };
    let show = |reply: Option<[u8; 64]>| match reply {
        Some(reply) => format!("{:02x?}", &reply[..24]),
        None => "no reply".to_string(),
    };

    let nonce = [0x59, 0x4b, 0x48, 0x50, 0x52, 0x4f, 0x42, 0x45];
    let init = exchange([0xff; 4], CTAPHID_INIT, &nonce)?;
    let mut report = vec![format!("{}: INIT -> {}", path.display(), show(init))];
    // The INIT reply is a 7 byte header, the nonce, then the allocated channel.
    if let Some(reply) = init {
        let channel = [reply[15], reply[16], reply[17], reply[18]];
        report.push(format!(
            "CANCEL -> {}",
            show(exchange(channel, CTAPHID_CANCEL, &[])?)
        ));
        report.push(format!(
            "WINK -> {}",
            show(exchange(channel, CTAPHID_WINK, &[])?)
        ));
    }
    Ok(report.join("; "))
}

#[cfg(not(target_os = "linux"))]
fn hid_poke() -> anyhow::Result<String> {
    bail!("the hid-poke strategy is implemented for Linux only")
}

/// Finds the hidraw node of a Yubico device whose report descriptor declares
/// the FIDO usage page.
#[cfg(target_os = "linux")]
fn find_fido_hidraw() -> anyhow::Result<std::path::PathBuf> {
    const FIDO_USAGE_PAGE: [u8; 3] = [0x06, 0xd0, 0xf1];
    let vendor = format!(":0000{YUBICO_VENDOR_ID:04X}:");
    for entry in std::fs::read_dir("/sys/class/hidraw").context("listing hidraw devices")? {
        let entry = entry?;
        let device = entry.path().join("device");
        let uevent = std::fs::read_to_string(device.join("uevent")).unwrap_or_default();
        let is_yubico = uevent
            .lines()
            .any(|line| line.starts_with("HID_ID=") && line.to_uppercase().contains(&vendor));
        let descriptor = std::fs::read(device.join("report_descriptor")).unwrap_or_default();
        if is_yubico && descriptor.starts_with(&FIDO_USAGE_PAGE) {
            return Ok(std::path::Path::new("/dev").join(entry.file_name()));
        }
    }
    bail!("no FIDO hidraw device of a YubiKey found (is the FIDO interface enabled?)")
}

fn ask(question: &str) -> String {
    print!("{question}");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    let _ = std::io::stdin().lock().read_line(&mut answer);
    match answer.trim().to_lowercase().as_str() {
        "y" | "yes" | "д" | "да" => "yes".to_string(),
        "n" | "no" | "н" | "нет" => "no".to_string(),
        other => format!("unclear ({other:?})"),
    }
}
