# Building and testing yubihelper

## From source

Needs Rust, `pkg-config` and the PC/SC development files:

```sh
sudo apt install pkg-config libpcsclite-dev
cargo install --path .
```

At run time: `pcscd`, and for the dialogs what any graphical program needs:
Wayland or X11 and OpenGL.

## In Docker: a binary for any x86-64 Linux

```sh
docker build --output type=local,dest=out .
```

leaves `out/yubihelper`, built to run on as many machines as possible:

- **glibc 2.17 or newer.** That is the oldest glibc the Rust standard
  library supports. The C compiler and the linker of the build are zig
  (`cargo zigbuild`), which can build against any glibc version from a current
  image; `--build-arg GLIBC=...` picks another. The build fails if the binary
  asks for a newer symbol.
- **Baseline x86-64.** Nothing newer than SSE2 is assumed (`-C
  target-cpu=x86-64`, `-mcpu=x86_64`). Code that chooses a faster path after
  asking the processor at run time keeps doing so.
- **libpcsclite inside.** The client library of pcsc-lite is built from
  source as a static library and linked in, so no `libpcsclite.so.1` is
  needed. The library and `pcscd` must be of matching versions: they refuse
  each other when their protocol versions differ. The Dockerfile pins 2.4.1,
  the version in Ubuntu 26.04; `--build-arg PCSC_TAG=... --build-arg
  PCSC_COMMIT=...` builds another.
- What stays dynamic: glibc only (`libc`, `libm`, `libdl`, `libpthread`).
- The dialogs load Wayland or X11, xkbcommon and the OpenGL driver at run
  time. That is why the binary cannot be fully static: a static binary cannot
  load libraries, and a graphics driver cannot be linked in.

The versions of Rust, zig, `cargo-zigbuild` and meson are build arguments;
the pcsc-lite sources are pinned by commit.

## macOS

On a Mac the plain `cargo build --release` is all there is to it: PC/SC is a
system framework, nothing has to be linked in. GitHub Actions builds it that
way for both architectures and joins them into `yubihelper-universal-macos`
(macOS 11 or newer). The Docker build above cannot do it: zig compiles the
program for macOS but cannot link it without the macOS SDK.

## Tests

```sh
cargo test
```

`tests/agent.rs` runs the agent with a software token and a script in place of
the dialog against the real `ssh`, `ssh-add`, `ssh-keygen` and a throwaway
`sshd`, including the marks through `Match exec`. `tests/ui.rs` drives the
built-in dialogs without a window; with `YKH_SNAPSHOT_DIR=<dir>` it also
draws them to PNG files. `tests/process.rs` starts the real binary and checks
what the kernel lets its parent do to it. `tests/cli.rs` starts it the way `ssh-agent` is
started: in the background, through `eval` in a shell, with `-k`, and around a
command. `tests/upstream.rs` puts the agent in front of a real `ssh-agent`
that holds software keys. `tests/askpass.rs` has that `ssh-agent` ask about a
key added with `ssh-add -c`, through a script that hands the question to the
test, and starts the real binary as `yubihelper-askpass` where no dialog can
be shown. The commands sent to the card are checked byte by byte against a
scripted card in `src/token/card.rs`. Nothing in the test suite touches a
YubiKey: the PC/SC connection and `probe` are only exercised by hand.

The same suite, with `cargo fmt --check` and `cargo clippy`, runs in GitHub
Actions on every push and pull request (`.github/workflows/ci.yml`).
