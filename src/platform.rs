//! Defaults that differ between operating systems.

use std::path::PathBuf;

/// Where the agent socket lives unless configured otherwise.
pub fn default_socket_path() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("yubihelper/agent.sock");
    }
    home_dir().join(".yubihelper/agent.sock")
}

/// Where the agents that desktops start for a session listen, the most
/// likely place first. Not every path here exists.
pub fn well_known_agent_sockets() -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        // gcr and gnome-keyring of GNOME, the user unit of OpenSSH.
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|runtime| runtime.is_absolute())
            .map(|runtime| {
                ["gcr/ssh", "keyring/ssh", "openssh_agent"]
                    .iter()
                    .map(|name| runtime.join(name))
                    .collect()
            })
            .unwrap_or_default()
    }
    #[cfg(target_os = "macos")]
    {
        // The agent of the login session listens on a path that is made up
        // at every login; `launchd` knows it.
        std::process::Command::new("launchctl")
            .args(["getenv", "SSH_AUTH_SOCK"])
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
            .filter(|path| !path.is_empty())
            .map(|path| vec![PathBuf::from(path)])
            .unwrap_or_default()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// The display of the user's graphical session, as the variables that name
/// it and their values; empty when there is nobody to ask.
///
/// A program started by a service of the session manager has the
/// environment of that service, and a service started before the desktop
/// has no display in it. The desktop tells the manager its display once it
/// is up, so the manager knows what such a program does not.
pub fn session_display() -> Vec<(String, String)> {
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("systemctl")
            .args(["--user", "show-environment"])
            // The manager of this user is the one in the runtime directory;
            // an address of a bus in the environment could name another.
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| display_in(&String::from_utf8_lossy(&output.stdout)))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// The variables of a display among the lines of `systemctl
/// show-environment`, one `NAME=value` each.
#[cfg(target_os = "linux")]
fn display_in(environment: &str) -> Vec<(String, String)> {
    const VARIABLES: [&str; 3] = ["WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY"];
    environment
        .lines()
        .filter_map(|line| line.split_once('='))
        // A value with anything but plain characters is printed quoted for
        // a shell, as $'...'. The name of a display has none, and a path to
        // an X authority that does is left out: X then goes by its default.
        .filter(|(name, value)| {
            VARIABLES.contains(name) && !value.is_empty() && !value.starts_with("$'")
        })
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from)
}

/// A directory of the user that a variable may put elsewhere.
fn user_dir(variable: &str, default: &str) -> PathBuf {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home_dir().join(default))
}

/// `$XDG_CONFIG_HOME`, where the session manager looks for a user's units.
pub fn config_home() -> PathBuf {
    user_dir("XDG_CONFIG_HOME", ".config")
}

/// `$XDG_DATA_HOME`, where a user's desktop entries and icons live.
pub fn data_home() -> PathBuf {
    user_dir("XDG_DATA_HOME", ".local/share")
}

/// The home directory the system has on record for the user, whatever
/// `HOME` says.
pub fn account_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    let mut buffer = vec![0u8; 4096];
    loop {
        // SAFETY: an all-zero `passwd` is a valid value of the type: its
        // fields are integers and null pointers.
        let mut record: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found = std::ptr::null_mut();
        // SAFETY: the pointers are to a record, a buffer of the length
        // given and a result pointer, all alive through the call.
        let status = unsafe {
            libc::getpwuid_r(
                user_id(),
                &mut record,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < (1 << 20) {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || found.is_null() || record.pw_dir.is_null() {
            return None;
        }
        // SAFETY: on success `pw_dir` points to a string in `buffer` that
        // ends with a zero byte.
        let home = unsafe { std::ffi::CStr::from_ptr(record.pw_dir) };
        let home = PathBuf::from(std::ffi::OsStr::from_bytes(home.to_bytes()));
        return home.is_absolute().then_some(home);
    }
}

/// The user this process acts as.
pub fn user_id() -> u32 {
    // SAFETY: takes no arguments, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
}

/// Command line that runs a dialog of this program, see `ui`.
///
/// The program is started by the path it runs from, not looked up by name:
/// what is first in `PATH` is not for anyone else to decide.
pub fn builtin_dialog(kind: &str) -> Vec<String> {
    let program = std::env::current_exe()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "yubihelper".to_string());
    vec![program, "dialog".to_string(), kind.to_string()]
}

/// Keeps the memory of this process, which may hold the PIN, away from core
/// files and from other processes of the same user.
pub fn protect_memory() -> std::io::Result<()> {
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the pointer is to a valid `rlimit` that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // A process that is not dumpable cannot be attached to with ptrace and
    // its /proc/<pid>/mem is closed to its own user.
    #[cfg(target_os = "linux")]
    // SAFETY: PR_SET_DUMPABLE takes an integer and touches no memory.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Time on a clock that keeps running while the machine sleeps, counted
/// from a moment that does not change while the system is up.
///
/// `std::time::Instant` stands still during a suspend: a laptop with its
/// lid closed overnight would be a few minutes older in the morning.
pub fn time_through_sleep() -> std::time::Duration {
    #[cfg(target_os = "linux")]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    // On macOS this clock goes on while the system is asleep.
    #[cfg(not(target_os = "linux"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the pointer is to a valid `timespec` that outlives the call.
    if unsafe { libc::clock_gettime(CLOCK, &mut now) } != 0 {
        // No such clock: the one that stops during sleep is still a clock.
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        return START.get_or_init(std::time::Instant::now).elapsed();
    }
    std::time::Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

/// Where the system keeps its colour emoji font, most likely place first.
pub fn color_emoji_fonts() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &["/System/Library/Fonts/Apple Color Emoji.ttc"]
    }
    #[cfg(not(target_os = "macos"))]
    {
        &[
            "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf",
            "/usr/share/fonts/noto/NotoColorEmoji.ttf",
            "/usr/share/fonts/google-noto-color-emoji-fonts/NotoColorEmoji.ttf",
        ]
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn display_of_the_session_is_what_its_manager_has_for_it() {
        let environment = "HOME=/home/user\n\
                           LANG=en_US.UTF-8\n\
                           DISPLAY=:0\n\
                           SSH_AUTH_SOCK=/run/user/1000/gcr/ssh\n\
                           WAYLAND_DISPLAY=wayland-0\n\
                           XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth.IJB103\n";
        assert_eq!(
            display_in(environment),
            [
                pair("DISPLAY", ":0"),
                pair("WAYLAND_DISPLAY", "wayland-0"),
                pair("XAUTHORITY", "/run/user/1000/.mutter-Xwaylandauth.IJB103"),
            ]
        );
    }

    #[test]
    fn manager_of_a_session_without_a_desktop_has_no_display() {
        assert_eq!(display_in("HOME=/home/user\nLANG=C\n"), []);
        assert_eq!(display_in(""), []);
    }

    #[test]
    fn variable_is_a_display_by_its_whole_name() {
        let environment = "MY_DISPLAY=:7\nDISPLAY_NAME=:8\nWAYLAND_DISPLAY\nDISPLAY=\n";
        assert_eq!(display_in(environment), []);
    }

    #[test]
    fn value_quoted_for_a_shell_is_not_taken_as_it_is_printed() {
        let environment = "XAUTHORITY=$'/home/a user/.Xauthority'\nDISPLAY=:1\n";
        assert_eq!(display_in(environment), [pair("DISPLAY", ":1")]);
    }
}
