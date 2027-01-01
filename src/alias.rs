//! Short names the user gives to a YubiKey and to the keys in its slots.
//!
//! A key is otherwise called `YubiKey #12345678 PIV 9a`, which nobody
//! remembers, least of all with two devices plugged in. The names are typed
//! in the PIN dialog and kept in a file of their own, which this program
//! writes; the configuration file is only ever read.
//!
//! ```toml
//! [yubikey.12345678]
//! name = "work"
//!
//! [yubikey.12345678.keys]
//! 9a = "prod"
//! ```
//!
//! The same file keeps what else the user said about a key in a dialog:
//! that a key which signs without a touch may do so unasked.
//!
//! ```toml
//! [yubikey.12345678.no_touch_accepted.9c]
//! until = 1806537600
//! signature = "AAAAE2VjZHNh..."
//! ```

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::consent::Record;
use crate::locked;

/// The longest alias, in characters. It has to fit a line of a dialog next
/// to the fingerprint of the key.
pub const ALIAS_MAX: usize = 24;

/// An alias as it is kept and shown: one line of printable characters, no
/// longer than [`ALIAS_MAX`]. What is left of nonsense is an empty string,
/// which means "no alias".
pub fn clean(text: &str) -> String {
    let printable: String = text.chars().filter(|c| !c.is_control()).collect();
    printable
        .trim()
        .chars()
        .take(ALIAS_MAX)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

/// The aliases of one key: of the device it is on and of the key itself.
/// An empty string is no alias.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    pub device: String,
    pub key: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    /// By the serial number of the device, written in decimal.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    yubikey: BTreeMap<String, Device>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Device {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// By the slot, written as in the configuration: "9a".
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    keys: BTreeMap<String, String>,
    /// The keys that sign without a touch and that the user is no longer
    /// asked about: by the slot, what the key itself signed about it, see
    /// `consent`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    no_touch_accepted: BTreeMap<String, Record>,
}

pub struct Aliases {
    /// `None`: kept in memory only.
    file: Option<PathBuf>,
    known: Mutex<Known>,
}

impl Aliases {
    /// Aliases that live as long as the agent does.
    pub fn in_memory() -> Self {
        Self {
            file: None,
            known: Mutex::default(),
        }
    }

    /// Reads the aliases kept in `file`. A file that is not there means
    /// there are none yet; one that cannot be read is reported and taken
    /// for empty.
    pub fn load(file: &Path) -> Self {
        let known = match std::fs::read_to_string(file) {
            Ok(text) => toml::from_str(&text).unwrap_or_else(|e| {
                log::warn!("aliases in {} are not read: {e}", file.display());
                Known::default()
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Known::default(),
            Err(e) => {
                log::warn!("aliases in {} are not read: {e}", file.display());
                Known::default()
            }
        };
        Self {
            file: Some(file.to_owned()),
            known: Mutex::new(known),
        }
    }

    /// The aliases of the key in `slot` of the device `serial`.
    pub fn of(&self, serial: u32, slot: &str) -> Names {
        let known = locked(&self.known);
        let device = known.yubikey.get(&serial.to_string());
        // The file may be written by hand: what it holds is cleaned as
        // what is typed in the dialog is.
        Names {
            device: device
                .and_then(|device| device.name.as_deref())
                .map(clean)
                .unwrap_or_default(),
            key: device
                .and_then(|device| device.keys.get(slot))
                .map(|key| clean(key))
                .unwrap_or_default(),
        }
    }

    /// How the device is called where it is spoken of alone.
    /// The name of the key in `slot` for a dialog that has to say which
    /// YubiKey it is on: an alias of the device is followed by what the
    /// device is called without it. The serial number is said once.
    pub fn label_with_device(&self, serial: u32, slot: &str) -> String {
        let label = self.label(serial, slot);
        match self.of(serial, slot).device.is_empty() {
            true => label,
            false => format!("{label} ({})", Self::defaults(serial, slot).device),
        }
    }

    /// The name of a device for a dialog that has to say which YubiKey it
    /// is: its alias followed by what it is called without one, or that
    /// alone.
    pub fn device_label_with_serial(&self, serial: u32) -> String {
        let plain = Self::defaults(serial, "").device;
        match self.of(serial, "").device {
            alias if alias.is_empty() => plain,
            alias => format!("{alias} ({plain})"),
        }
    }

    /// How a device and a key in `slot` are named when they have no alias.
    pub fn defaults(serial: u32, slot: &str) -> Names {
        Names {
            device: format!("YubiKey #{serial}"),
            key: format!("PIV {slot}"),
        }
    }

    pub fn device_label(&self, serial: u32) -> String {
        match self.of(serial, "").device {
            name if name.is_empty() => Self::defaults(serial, "").device,
            name => name,
        }
    }

    /// How the key is called: in the dialogs and as the comment of the key.
    pub fn label(&self, serial: u32, slot: &str) -> String {
        let names = self.of(serial, slot);
        let defaults = Self::defaults(serial, slot);
        match (names.device.is_empty(), names.key.is_empty()) {
            (false, false) => format!("{}: {}", names.device, names.key),
            (false, true) => format!("{} {}", names.device, defaults.key),
            (true, false) => format!("{}: {}", defaults.device, names.key),
            (true, true) => format!("{} {}", defaults.device, defaults.key),
        }
    }

    /// Gives the key and its device these aliases, an empty one taking the
    /// alias away, and writes the file. The aliases hold from now on even
    /// when the file could not be written.
    pub fn set(&self, serial: u32, slot: &str, names: &Names) -> io::Result<()> {
        let mut known = locked(&self.known);
        let serial = serial.to_string();
        let mut device = known.yubikey.remove(&serial).unwrap_or_default();
        device.name = Some(clean(&names.device)).filter(|name| !name.is_empty());
        match clean(&names.key) {
            key if key.is_empty() => device.keys.remove(slot),
            key => device.keys.insert(slot.to_owned(), key),
        };
        if device != Device::default() {
            known.yubikey.insert(serial, device);
        }
        match &self.file {
            Some(file) => write(file, &known),
            None => Ok(()),
        }
    }
}

impl Aliases {
    /// What is recorded of the user's word that the key in `slot` of the
    /// device `serial` may sign without a touch unasked. Whether it holds
    /// is for `consent` to say: the file may be written by anyone.
    pub fn accepted(&self, serial: u32, slot: &str) -> Option<Record> {
        locked(&self.known)
            .yubikey
            .get(&serial.to_string())
            .and_then(|device| device.no_touch_accepted.get(slot))
            .cloned()
    }

    /// Keeps that record and writes the file. It is kept from now on even
    /// when the file could not be written.
    pub fn accept(&self, serial: u32, slot: &str, record: Record) -> io::Result<()> {
        let mut known = locked(&self.known);
        known
            .yubikey
            .entry(serial.to_string())
            .or_default()
            .no_touch_accepted
            .insert(slot.to_owned(), record);
        match &self.file {
            Some(file) => write(file, &known),
            None => Ok(()),
        }
    }
}

/// Writes the whole file anew, next to the old one first: a reader never
/// sees half of it.
fn write(file: &Path, known: &Known) -> io::Result<()> {
    let text = toml::to_string(known).map_err(io::Error::other)?;
    let directory = file.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(directory)?;
    let mut name = file.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}.tmp", std::process::id()));
    let draft = directory.join(name);
    let written = std::fs::File::create(&draft)
        .and_then(|mut out| out.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&draft, file));
    if written.is_err() {
        let _ = std::fs::remove_file(&draft);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: u32 = 12345678;

    #[test]
    fn dialog_names_the_device_after_its_alias_and_never_twice() {
        let aliases = Aliases::in_memory();
        assert_eq!(
            aliases.label_with_device(DEVICE, "9a"),
            "YubiKey #12345678 PIV 9a"
        );
        aliases.set(DEVICE, "9a", &names("", "prod")).unwrap();
        assert_eq!(
            aliases.label_with_device(DEVICE, "9a"),
            "YubiKey #12345678: prod"
        );
        aliases.set(DEVICE, "9a", &names("work", "prod")).unwrap();
        assert_eq!(
            aliases.label_with_device(DEVICE, "9a"),
            "work: prod (YubiKey #12345678)"
        );
        aliases.set(DEVICE, "9a", &names("work", "")).unwrap();
        assert_eq!(
            aliases.label_with_device(DEVICE, "9a"),
            "work PIV 9a (YubiKey #12345678)"
        );
    }

    #[test]
    fn device_is_named_by_its_alias_and_its_serial_number() {
        let aliases = Aliases::in_memory();
        assert_eq!(
            aliases.device_label_with_serial(DEVICE),
            "YubiKey #12345678"
        );
        // An alias of a key is not a name of the device.
        aliases.set(DEVICE, "9a", &names("", "prod")).unwrap();
        assert_eq!(
            aliases.device_label_with_serial(DEVICE),
            "YubiKey #12345678"
        );
        aliases.set(DEVICE, "9a", &names("work", "prod")).unwrap();
        assert_eq!(
            aliases.device_label_with_serial(DEVICE),
            "work (YubiKey #12345678)"
        );
    }

    fn names(device: &str, key: &str) -> Names {
        Names {
            device: device.to_owned(),
            key: key.to_owned(),
        }
    }

    #[test]
    fn key_without_aliases_is_called_by_its_serial_number_and_slot() {
        let aliases = Aliases::in_memory();
        assert_eq!(aliases.label(DEVICE, "9a"), "YubiKey #12345678 PIV 9a");
        assert_eq!(aliases.device_label(DEVICE), "YubiKey #12345678");
        assert_eq!(aliases.of(DEVICE, "9a"), Names::default());
    }

    #[test]
    fn aliases_stand_in_place_of_the_serial_number_and_the_slot() {
        let aliases = Aliases::in_memory();
        aliases.set(DEVICE, "9a", &names("work", "prod")).unwrap();
        assert_eq!(aliases.label(DEVICE, "9a"), "work: prod");
        assert_eq!(aliases.device_label(DEVICE), "work");
        // The alias of the device is for all of its keys.
        assert_eq!(aliases.label(DEVICE, "9c"), "work PIV 9c");
        // Another device has none.
        assert_eq!(aliases.label(87654321, "9a"), "YubiKey #87654321 PIV 9a");
    }

    #[test]
    fn part_that_has_no_alias_is_shown_as_before() {
        let aliases = Aliases::in_memory();
        aliases.set(DEVICE, "9a", &names("", "prod")).unwrap();
        assert_eq!(aliases.label(DEVICE, "9a"), "YubiKey #12345678: prod");
        assert_eq!(aliases.device_label(DEVICE), "YubiKey #12345678");
    }

    #[test]
    fn empty_alias_takes_the_alias_away() {
        let aliases = Aliases::in_memory();
        aliases.set(DEVICE, "9a", &names("work", "prod")).unwrap();
        aliases.set(DEVICE, "9a", &names("work", "  ")).unwrap();
        assert_eq!(aliases.label(DEVICE, "9a"), "work PIV 9a");
        aliases.set(DEVICE, "9a", &names("", "")).unwrap();
        assert_eq!(aliases.label(DEVICE, "9a"), "YubiKey #12345678 PIV 9a");
    }

    #[test]
    fn alias_of_one_slot_leaves_the_other_slots_alone() {
        let aliases = Aliases::in_memory();
        aliases.set(DEVICE, "9a", &names("work", "prod")).unwrap();
        aliases
            .set(DEVICE, "9c", &names("work", "personal"))
            .unwrap();
        assert_eq!(aliases.label(DEVICE, "9a"), "work: prod");
        assert_eq!(aliases.label(DEVICE, "9c"), "work: personal");
    }

    #[test]
    fn alias_is_one_short_line_of_printable_characters() {
        assert_eq!(clean("  work \n"), "work");
        assert_eq!(clean("wo\nrk\u{1b}[31m"), "work[31m");
        assert_eq!(clean("\t\r\n"), "");
        let long = "я".repeat(40);
        assert_eq!(clean(&long).chars().count(), ALIAS_MAX);
        // Cut at a space: no space is left at the end.
        assert_eq!(clean(&format!("{} tail", "a".repeat(23))), "a".repeat(23));
    }

    #[test]
    fn aliases_are_kept_in_the_file_and_read_back() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("state/aliases.toml");
        let aliases = Aliases::load(&file);
        assert_eq!(aliases.label(DEVICE, "9a"), "YubiKey #12345678 PIV 9a");
        aliases.set(DEVICE, "9a", &names("work", "prod")).unwrap();
        aliases.set(87654321, "82", &names("backup", "")).unwrap();

        let text = std::fs::read_to_string(&file).unwrap();
        let read: toml::Table = toml::from_str(&text).unwrap();
        assert_eq!(read["yubikey"]["12345678"]["name"].as_str(), Some("work"));
        assert_eq!(
            read["yubikey"]["12345678"]["keys"]["9a"].as_str(),
            Some("prod")
        );
        assert_eq!(read["yubikey"]["87654321"]["name"].as_str(), Some("backup"));

        let again = Aliases::load(&file);
        assert_eq!(again.label(DEVICE, "9a"), "work: prod");
        assert_eq!(again.label(87654321, "82"), "backup PIV 82");
        // Nothing is left behind next to the file.
        let left: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["aliases.toml"]);
    }

    #[test]
    fn file_written_by_hand_is_read() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("aliases.toml");
        std::fs::write(
            &file,
            "# mine\n[yubikey.12345678]\nname = \"work\"\nkeys = { 9a = \"prod\\nline\" }\n",
        )
        .unwrap();
        let aliases = Aliases::load(&file);
        // A line break in the file does not get into a dialog.
        assert_eq!(aliases.label(DEVICE, "9a"), "work: prodline");
    }

    #[test]
    fn file_that_makes_no_sense_means_no_aliases() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("aliases.toml");
        std::fs::write(&file, "yubikey = 5\n").unwrap();
        let aliases = Aliases::load(&file);
        assert_eq!(aliases.label(DEVICE, "9a"), "YubiKey #12345678 PIV 9a");
    }

    #[test]
    fn alias_holds_when_the_file_cannot_be_written() {
        let directory = tempfile::tempdir().unwrap();
        // A file where the directory should be.
        let blocker = directory.path().join("blocker");
        std::fs::write(&blocker, "").unwrap();
        let aliases = Aliases::load(&blocker.join("aliases.toml"));
        assert!(aliases.set(DEVICE, "9a", &names("work", "prod")).is_err());
        assert_eq!(aliases.label(DEVICE, "9a"), "work: prod");
    }

    fn word(until: u64) -> Record {
        Record {
            until,
            signature: "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=".to_string(),
        }
    }

    #[test]
    fn nothing_is_recorded_of_a_key_until_it_is_accepted() {
        let aliases = Aliases::in_memory();
        assert_eq!(aliases.accepted(DEVICE, "9c"), None);
        aliases.accept(DEVICE, "9c", word(1_806_537_600)).unwrap();
        assert_eq!(aliases.accepted(DEVICE, "9c"), Some(word(1_806_537_600)));
        // Of that slot of that device, and of no other.
        assert_eq!(aliases.accepted(DEVICE, "9a"), None);
        assert_eq!(aliases.accepted(87654321, "9c"), None);
    }

    #[test]
    fn later_record_takes_the_place_of_the_earlier_one() {
        let aliases = Aliases::in_memory();
        aliases.accept(DEVICE, "9c", word(1)).unwrap();
        aliases.accept(DEVICE, "9c", word(2)).unwrap();
        assert_eq!(aliases.accepted(DEVICE, "9c"), Some(word(2)));
    }

    #[test]
    fn acceptance_is_kept_in_the_file_and_read_back() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("aliases.toml");
        Aliases::load(&file)
            .accept(DEVICE, "9c", word(1_806_537_600))
            .unwrap();

        let text = std::fs::read_to_string(&file).unwrap();
        let read: toml::Table = toml::from_str(&text).unwrap();
        let kept = &read["yubikey"]["12345678"]["no_touch_accepted"]["9c"];
        assert_eq!(kept["until"].as_integer(), Some(1_806_537_600));
        assert_eq!(
            kept["signature"].as_str(),
            Some("AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=")
        );
        assert_eq!(
            Aliases::load(&file).accepted(DEVICE, "9c"),
            Some(word(1_806_537_600))
        );
    }

    #[test]
    fn aliases_and_acceptance_do_not_wipe_each_other() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("aliases.toml");
        let aliases = Aliases::load(&file);
        aliases.set(DEVICE, "9c", &names("work", "prod")).unwrap();
        aliases.accept(DEVICE, "9c", word(7)).unwrap();
        aliases.set(DEVICE, "9c", &names("office", "")).unwrap();

        let again = Aliases::load(&file);
        assert_eq!(again.accepted(DEVICE, "9c"), Some(word(7)));
        assert_eq!(again.label(DEVICE, "9c"), "office PIV 9c");
        // Taking every alias away leaves the acceptance where it is.
        again.set(DEVICE, "9c", &names("", "")).unwrap();
        assert_eq!(Aliases::load(&file).accepted(DEVICE, "9c"), Some(word(7)));
    }

    /// A line somebody wrote where a record should be: the aliases next to
    /// it are still read.
    #[test]
    fn file_with_a_bare_word_in_place_of_a_record_is_not_read() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("aliases.toml");
        std::fs::write(
            &file,
            "[yubikey.12345678.no_touch_accepted]\n9c = \"SHA256:abc\"\n",
        )
        .unwrap();
        assert_eq!(Aliases::load(&file).accepted(DEVICE, "9c"), None);
    }
}
