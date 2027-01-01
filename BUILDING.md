# Building and testing yubihelper

## From source

You need Rust, `pkg-config` and the PC/SC development files:

```sh
sudo apt install pkg-config libpcsclite-dev
cargo install --path .
```

`cargo install` puts the binary in `~/.cargo/bin`.

To run it you need `pcscd`. The dialogs need what any graphical program
needs: Wayland or X11, and OpenGL.

## In Docker: one binary for any x86-64 Linux

```sh
docker build --output type=local,dest=out .
```

The result is `out/yubihelper`. It is built to run on as many machines as
possible:

- **glibc 2.17 or newer.** That is the oldest glibc that the Rust standard
  library supports. The build uses zig as the C compiler and the linker
  (`cargo zigbuild`), because zig can build against any glibc version from a
  current image. `--build-arg GLIBC=...` picks another version. The build
  fails if the binary asks for a newer symbol.
- **Baseline x86-64.** The build assumes nothing newer than SSE2
  (`-C target-cpu=x86-64`, `-mcpu=x86_64`). Code that asks the processor at
  run time and then picks a faster path still does that.
- **libpcsclite is inside the binary.** The client library of pcsc-lite is
  built from source as a static library and linked in. So you need no
  `libpcsclite.so.1`. The library and `pcscd` must have matching versions:
  they refuse each other when their protocol versions differ. The Dockerfile
  pins 2.4.1, the version in Ubuntu 26.04. To build another version, use
  `--build-arg PCSC_TAG=... --build-arg PCSC_COMMIT=...`.
- **No D-Bus library.** The program speaks D-Bus to logind by itself (the
  `zbus` crate, Linux only), so there is no `libdbus` to link or to install.
- **Only glibc stays dynamic:** `libc`, `libm`, `libdl`, `libpthread`.
- **Why the binary is not fully static.** The dialogs load Wayland or X11,
  xkbcommon and the OpenGL driver at run time. A static binary cannot load
  libraries, and a graphics driver cannot be linked in.

The versions of Rust, zig, `cargo-zigbuild` and meson are build arguments.
The pcsc-lite sources are pinned by commit.

## macOS

On a Mac, `cargo build --release` is all you need. PC/SC is a system
framework, so nothing has to be linked in.

GitHub Actions builds it this way for both architectures and joins the two
into `yubihelper-universal-macos` (macOS 11 or newer). The Docker build
above cannot do that: zig compiles the program for macOS, but cannot link it
without the macOS SDK.

## Tests

```sh
cargo test
```

Nothing in the test suite touches a YubiKey. The PC/SC connection and
`probe` are only tried by hand.

`tests/session.rs` needs the program `dbus-daemon` (package `dbus-daemon` on
Ubuntu). It starts a bus of its own and does not touch the buses of the
machine.

| File | What it does |
|---|---|
| `tests/agent.rs` | Runs the agent with a software token, and a script in place of the dialog. It uses the real `ssh`, `ssh-add`, `ssh-keygen` and a throwaway `sshd`. It also covers the marks through `Match exec`. |
| `tests/ui.rs` | Drives the built-in dialogs without a window. With `YKH_SNAPSHOT_DIR=<dir>` it also draws them to PNG files. |
| `tests/process.rs` | Starts the real binary and checks what the kernel lets its parent do to it. |
| `tests/cli.rs` | Starts the real binary the way `ssh-agent` is started: in the background, through `eval` in a shell, with `-k`, and around a command. It also runs `yubihelper accept` with a terminal of the test's own, against the real agent and against a stand-in for it. |
| `tests/upstream.rs` | Puts the agent in front of a real `ssh-agent` that holds software keys. |
| `tests/askpass.rs` | Has that `ssh-agent` ask about a key added with `ssh-add -c`, through a script that hands the question to the test. It also starts the real binary as `yubihelper-askpass`: with no display, and with a stand-in for the session manager that names one. |
| `tests/certificates.rs` | Has `ssh-keygen` issue certificates for the key of a software token. It checks which of them the agent offers, and logs in to a throwaway `sshd` that trusts the authority and no key. It also sends the agent a login with a certificate that is out of date, the way a client does that asks no server first, and checks what the user is told. |
| `tests/session.rs` | Starts a `dbus-daemon` of its own and takes the name of logind on it. It checks which signals of logind make the agent forget the PIN. Linux only. |
| `tests/install.rs` | Starts the real binary as `yubihelper install` in a home directory of its own, with a stand-in for `systemctl` that keeps which units are turned on. |
| `src/alias.rs` | Aliases of a YubiKey and its keys: how a key is shown, and the file they are kept in, written to a temporary directory. |
| `src/consent.rs` | The record of "do not ask me again" for a key that signs without a touch. A software key signs it the way the YubiKey does, and the test checks which records hold: another key, slot, device or end does not. |
| `src/sshconfig.rs` | Reads `ssh_config` files written for the test. One test asks the real `ssh -G` about the same file and checks that both give a host the same name. |
| `src/token/watch.rs` | Checks, for a series of looks at the card readers, which of them mean that a card may have left. The PC/SC service itself is not part of the test. |
| `src/token/card.rs` | Checks the commands sent to the card, byte by byte, against a scripted card: the signature for each key type, what a slot says of its PIN and touch policy, and how many tries of the PIN are left. |
| `src/ui.rs` | A panic while the window is opened becomes an error that carries what the panic said. |
| `src/token/encoding.rs` | Signs in software what would go to the card and checks the result as an SSH signature. Ed25519 goes by the test vectors of RFC 8032 and RFC 8410. The RSA 3072 and 4096 keys are made by `ssh-keygen`. |
| `src/pin.rs` | The PIN cache, and the PIN typed in a terminal: the test opens a terminal of its own and checks that what is typed is read and not shown. |

To look at the dialogs as images:

```sh
YKH_SNAPSHOT_DIR=/tmp/dialogs cargo test --test ui draw_for_inspection
```

GitHub Actions runs the same suite, with `cargo fmt --check` and
`cargo clippy`, on every push and pull request
(`.github/workflows/ci.yml`).

It runs the suite on macOS too, in a job of its own. A release does not wait
for that job: GitHub does not always have a runner to give it.
