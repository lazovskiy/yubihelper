# yubihelper

An SSH agent for keys in the PIV applet of a YubiKey. When a signature needs a
touch, it shows a dialog that says who is asking and where the login goes:

```
Touch the key to allow the signature.
About 14 s to touch. After "Cancel" the key stays busy until that time runs out.

Who:   ssh db (pid 41202)
       ← bash (pid 40977)
Where: root@db.example.com
       host key SHA256:… is in known_hosts
Key:   YubiKey #12345678 PIV 9a (SHA256:…)
```

Touching the key approves the request and the dialog disappears by itself. The
only button is "Cancel". There is nothing to click to approve: a click can be
made by malware, a touch cannot.

The dialogs, this one and the one that asks for the PIN, are drawn by the
program itself: nothing else has to be installed to show them. They speak
English, Russian and Finnish, see [Languages](#languages).

It replaces `ssh-add -c -s libykcs11.so`, where every signature takes a click
in askpass and then a touch, twice for a login through a jump host.

## How it works

- The agent talks to the PIV applet directly over PC/SC. `ssh-agent` and
  `libykcs11` are not involved.
- "Who" is the process on the other end of the agent socket and its parents.
- "Where" comes from the data being signed and from the `session-bind@openssh.com`
  message, not from the command line: the signature is only valid for that
  user and that server. The server is named by looking its host key up in
  `known_hosts`; with `HashKnownHosts yes` the names from the command line and
  from `ssh -G` are checked against the hashes. A server with a host
  certificate is named by the certificate's principals, if the certificate is
  valid and its authority is a `@cert-authority` in `known_hosts`; only the
  principals that the hosts of that line cover are shown. A certificate that
  does not pass is set aside and the key in it is looked up like any other
  host key, which is what `ssh` does. A key that a `@revoked` line withdraws,
  of a host or of an authority, names nothing and is called out.
- Through a forwarded agent the host in the middle relays the requests. The
  dialog says so, and names the destination only when the signed data itself
  carries the host key; what the relaying host merely claims is not shown.
- The device is opened for each operation. The PIN check and the signature are
  one PC/SC transaction that ends with a card reset: no other program can use
  the key between the two, and the verified PIN does not stay behind. The PIN
  is only sent to the device whose serial number it was entered for.
- The PIN stays in the agent's memory for `pin_cache_ttl`, eight hours
  unless set otherwise, and is wiped when that time is over, whether or not
  anything asks for it. The time is counted from when the PIN was typed and
  goes on while the machine sleeps: after a night with the lid closed the PIN
  is gone. The process allows no core files and, on Linux, cannot be traced
  or have its memory read by other processes of the same user. Its memory is
  not locked against swapping.
- A request ends in one of three ways: the key is touched, the dialog is
  dismissed, or the client goes away (Ctrl-C in `ssh`). In the last two cases
  the client is refused at once.

Read the dialog before touching. If the key blinks and there is no dialog, do
not touch it: something is using the key behind the agent's back.

## Security model

What the agent sees to, whatever asks it:

- The private key stays on the YubiKey. The PIN goes only to the device
  whose serial number it was typed for, in one PC/SC transaction with the
  signature, and the card is reset after it.
- Only processes of the agent's own user, and root, can talk to it. The
  kernel is asked who connected; the mode of the socket file is not relied on.
- A signature for a request that was given up, with "Cancel" or by the
  client going away, is thrown away even if the key is touched afterwards.
- A signature for which the touch dialog was due and could not be shown is
  not handed out, unless the [policy](#configuration) is changed.
- What the client sends, command lines and user names included, cannot add
  lines to the dialog or push its text off the screen.

What it does not see to:

- **Whether a signature needs a touch is the key's own policy, not the
  agent's.** A key generated with touch policy `never` signs for any process
  of yours without a touch and without a dialog, as it would with any agent;
  the agent says so in its log when it finds such a key. With `cached` the
  key signs without a touch for 15 seconds after one. To offer only the keys
  you mean to, list their slots in `slots`.
- **The dialog informs, it does not authorise.** Another program of yours can
  draw a window over it or one that looks like it. "Who" is what the
  operating system says about the asking process, and a process chooses its
  own command line. "Where" is as good as your `known_hosts`.
- **The PIN is in the agent's memory** while it is remembered, and that
  memory can be swapped out. Other processes of yours cannot read it on
  Linux; root can.
- Malware that already runs as you can ask for signatures at the moment you
  expect a dialog. [Marks](#marks-which-ssh-is-the-dialog-for) make that
  harder, not impossible.

## Download

Every push to `main` is built by GitHub Actions; a tag `v*` publishes the
binary on the [releases page](https://github.com/lazovskiy/yubihelper/releases)
as `yubihelper-x86_64-linux` and `yubihelper-universal-macos` with their
sha256. The Linux one is the Docker build described below: glibc 2.17 or
newer, `libpcsclite` inside. Between releases the same
file is the artifact of the latest run of the `CI` workflow.

```sh
install -Dm755 yubihelper-x86_64-linux ~/.local/bin/yubihelper
```

## Build

Needs Rust, `pkg-config` and the PC/SC development files:

```sh
sudo apt install pkg-config libpcsclite-dev
cargo install --path .
```

At run time: `pcscd`, and for the dialogs what any graphical program needs:
Wayland or X11 and OpenGL.

### In Docker: a binary for any x86-64 Linux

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

### macOS

On a Mac the plain `cargo build --release` is all there is to it: PC/SC is a
system framework, nothing has to be linked in. GitHub Actions builds it that
way for both architectures and joins them into `yubihelper-universal-macos`
(macOS 11 or newer). The Docker build above cannot do it: zig compiles the
program for macOS but cannot link it without the macOS SDK.

## Run

```sh
yubihelper keys             # public keys found on the YubiKey, for authorized_keys
eval $(yubihelper agent)    # listens on $XDG_RUNTIME_DIR/yubihelper/agent.sock
```

`yubihelper agent` is started the way `ssh-agent` is: it goes to the
background and prints the shell commands that set `SSH_AUTH_SOCK` and
`SSH_AGENT_PID`.

| Option | Meaning |
|---|---|
| `-a PATH` (`--socket`) | Socket path. Unlike `ssh-agent`, the default is the fixed path above, not a new one for every start. |
| `-s`, `-c` | Print Bourne shell or C shell commands. Default: by `$SHELL`. |
| `-D` | Stay in the foreground. |
| `-d` | Stay in the foreground and log in detail. |
| `-k` | Stop the agent named by `$SSH_AGENT_PID` and print the commands that unset the variables: `eval $(yubihelper agent -k)`. |
| `-t LIFE` | How long the PIN stays in memory: seconds, `8h`, `1h30m`, or `forever`. Default: eight hours. The keys themselves never leave the agent's list, so this is what a lifetime means here. |
| `COMMAND [ARG...]` | Run the command with the agent in its environment; the agent stops when the command ends. |

Starting it again while it runs starts nothing: the command prints the
variables of the running agent, so a shell profile can have the `eval` line
as it is. Likewise a command is run with the agent that is already there,
which then stays when the command ends. With `-D` or `-d` a second agent is
an error, as is a socket some other program listens on. The only thing the
agent replaces at the socket path is a socket of yours that nobody listens on
any more; a file or a link there is an error and stays. In the background the
log goes nowhere; run with `-D` or `-d` to read it. A request takes one line
there: the program that asks, by name, where the login goes, and the key.
The whole text of the dialog, command lines included, is logged only with
`-d`.

As a service of the graphical session (the unit runs `agent -D` and expects
the binary in `~/.cargo/bin`, where `cargo install` puts it; change
`ExecStart` if it is elsewhere):

```sh
install -Dm644 dist/yubihelper.service ~/.config/systemd/user/yubihelper.service
systemctl --user enable --now yubihelper.service
```

Point `ssh` at the agent in `~/.ssh/config`. This works no matter which agent
the desktop puts into `SSH_AUTH_SOCK`:

```
Host *
    IdentityAgent ${XDG_RUNTIME_DIR}/yubihelper/agent.sock
```

`ssh-add` and `ssh-keygen -Y sign` only look at `SSH_AUTH_SOCK`; set it to the
same path to use them with this agent. `ssh-add -D` makes the agent forget the
PIN and read the slots again; do that after changing keys or the PIN with
another tool. A remembered PIN that is no longer right costs one PIN retry.
A PIN typed for a signature that is still waiting for the touch at that
moment is not remembered either.

## Marks: which `ssh` is the dialog for

A dialog appears a moment after `ssh` is started, and so would the dialog of
a request that something else slipped in at that moment. To tell them apart,
let `ssh` show a mark. At the end of `~/.ssh/config`:

```
Match exec "yubihelper tag %h"
```

`ssh` then prints three emoji before it connects, and the dialogs for the
requests of that very `ssh` process show the same three:

```
$ ssh db
yubihelper: 🐢 🍌 🔑  db.example.com
```

- The agent picks the emoji at random and remembers them for the process that
  ran the command. A request from a process that did not ask for a mark
  shows, once marks are in use, a line saying that there is no mark.
- Through a jump host there are two `ssh` processes, two marks and two
  dialogs; the host name after the mark tells which is which.
- Nothing is printed when the output is not a terminal (`git`, `scp` in a
  script), and such requests have no mark.
- The `Match` line starts a block: put it last, so that no option ends up
  inside it. More than one `Match exec` in a file is fine. Add criteria in
  front to limit it, e.g. `Match host *.example.com exec "…"`.
- It raises the bar, it is not a proof: a program that reads the terminal and
  draws a window over the real dialog gets around it.

## Languages

The dialogs speak English, Russian and Finnish. The language is that of the
environment the agent is started in, read the way gettext reads it: `LC_ALL`,
then `LC_MESSAGES`, then `LANG`, and `LANGUAGE` as a list of preferences on
top (it is ignored in the `C` locale). Any other language, or none, is
English.

```sh
LANG=fi_FI.UTF-8 yubihelper agent -D
```

An agent started with `eval $(yubihelper agent)` takes the language of
that terminal and keeps it; a running agent does not follow the terminals of
the `ssh` commands that use it. Log messages and errors on the command line
are always in English. A dialog program of your own gets the language of the
text in `YKH_LANG` (`en`, `ru`, `fi`). The Finnish text has not been read by
a native speaker.

## Configuration

`~/.config/yubihelper/config.toml`, every key is optional:

```toml
socket = "~/.yubihelper/agent.sock"
serial = 12345678        # which YubiKey, when several are connected
slots = ["9a"]           # the keys to offer; default: every slot that has a certificate
pin_cache_ttl = "8h"     # since the PIN was typed: seconds, a span, or "forever" (until exit or `ssh-add -D`); default "8h"; 0: ask every time

[dialog]
# The touch dialog. Default: the built-in one. Another program can be named
# instead, see below. An empty list shows no dialog at all.
command = ["my-touch-dialog", "--title={title}", "--text={text}"]
pin = "builtin"          # or "pinentry": the system pinentry program
touch_delay_ms = 250     # for keys with the "cached" touch policy

[hosts]
known_hosts = ["~/.ssh/known_hosts"]
resolve_with_ssh = true  # run `ssh -G` to resolve aliases from ssh_config

[policy]
# Requests that are refused, not signed with a warning in the dialog.
refuse = ["no-dialog"]   # default; also: "unknown-data", "host-mismatch"
```

What `refuse` can list:

| Value | The request is refused when |
|---|---|
| `no-dialog` | the touch dialog was due and could not be shown. The key may have started to blink by then; do not touch it. On by default. |
| `unknown-data` | the data to sign is neither an SSH login nor a signature of `ssh-keygen -Y sign`. |
| `host-mismatch` | the server of a login cannot be determined: the client announced one session and signs another, or a forwarded agent relays a login that does not name the server in the signed data (an old `ssh` on the host in the middle does that). |

`refuse = []` lets everything through to the key, with the warning in the
dialog as the only notice.

A program named in `dialog.command` is started when the key begins to wait
for a touch and is killed when the wait is over. It must stay alive while it
shows the dialog and exit by itself only when the user dismisses it: that is
taken as "cancel". `{title}` and `{text}` in its arguments are replaced; the
same values are in the environment as `YKH_TITLE` and `YKH_TEXT`, with the
mark in `YKH_MARK` and the language of the text in `YKH_LANG`. If the program
cannot be started, or fails as it starts twice in a row, the request is
refused and the log says why; without `no-dialog` in `refuse` the signature
goes on without a dialog instead. An empty `command` is not a dialog that
failed: no dialog is wanted, and none is required.

## Cancelling a touch wait

A key that waits for a touch cannot be interrupted from the host. Cancelling
is therefore soft: the client is refused at once, the key keeps blinking until
its own timeout, and a signature produced by a late touch is discarded. The
next request waits for that timeout.

The dialog states the timeout. The key does not report it, so the agent starts
with the 15 seconds Yubico documents and replaces them with what it measures
the first time a request is left untouched.

This was measured with `yubihelper probe cancel --strategy <name>` on a
YubiKey 5 with firmware 5.8.0 (Ubuntu 26.04, pcsc-lite). Each run starts a
signature, lets the key blink for three seconds and applies one strategy:

| Strategy | Result |
|---|---|
| `none` | the key gives up by itself after 14.4 s |
| `pcsc-reset`: reset the card through a second PC/SC connection | every call queues behind the pending command and returns only after the timeout |
| `kill`: sign in a child process and kill it | the key keeps blinking |
| `hid-poke`: CTAPHID packets to the FIDO interface | the interface answers, the PIV applet does not care |
| USB device reset | the pending command fails after 1.2 s, the key keeps blinking, and `pcscd` loses the card until the key is replugged |

The USB reset was removed from the code after that run. The other strategies
are harmless and stay in `probe` for checking another key or firmware.

## Limitations

- RSA 1024/2048 and ECDSA P-256/P-384 keys. RSA 3072/4096 and Ed25519 are not
  supported by the `yubikey` crate this is built on.
- RSA signatures are `rsa-sha2-256` and `rsa-sha2-512` only, no SHA-1.
- SSH user certificates are not offered.
- YubiKey 5 or newer: the serial number is read with a command older
  firmware does not have.
- The built-in dialogs are ordinary windows. Unlike `pinentry-gnome3`, whose
  prompt belongs to the desktop shell, another program can imitate or cover
  them. Set `pin = "pinentry"` to have the PIN asked that way.
- The dialogs were tried in a real window on X11 and on GNOME with Wayland,
  nowhere else. The window is created with the size its text needs, and the buttons stay at its bottom edge whatever
  size the window system gives it. They have no frame of the window system: the
  title bar is drawn by the dialog and has only a close button.
- Emoji are in colour when the system has the Noto Color Emoji font, otherwise
  in one colour from the font that comes with the program.
- Linux is what it is used on. On macOS the program is built and the test
  suite passes in GitHub Actions, except `tests/cli.rs` and
  `tests/process.rs`, which are for Linux only. Nobody has run it there with
  a YubiKey or seen its dialogs on a screen. The socket is `~/.yubihelper/agent.sock`,
  and the process is not protected from being traced by the same user.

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
command. The commands sent to the card are checked byte by byte against a
scripted card in `src/token/card.rs`. Nothing in the test suite touches a
YubiKey: the PC/SC connection and `probe` are only exercised by hand.

The same suite, with `cargo fmt --check` and `cargo clippy`, runs in GitHub
Actions on every push and pull request (`.github/workflows/ci.yml`).
