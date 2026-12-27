# Using yubihelper

Options of the agent, keys of another agent, the configuration file, marks,
languages and limitations. For installing see the [README](README.md).

## Running the agent

```sh
yubihelper keys             # public keys found on the YubiKey, for authorized_keys
eval $(yubihelper agent)    # listens on $XDG_RUNTIME_DIR/yubihelper/agent.sock
```

`yubihelper agent` is started the way `ssh-agent` is: it goes to the
background and prints the shell commands that set `SSH_AUTH_SOCK` and
`SSH_AGENT_PID`. Where `SSH_AUTH_SOCK` named another agent until then, one
more command keeps that agent in `YKH_OTHER_AGENT`: this is how its keys are
found, see [Which agent it is](#which-agent-it-is). `-k` leaves that
variable as it is.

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

## Keys of another agent

`ssh` talks to one agent. The keys you have in another one, `ssh-agent` or
the agent of the desktop, are not lost behind yubihelper: what is not about
the YubiKey is passed on to that agent.

| A client asks for | What happens |
|---|---|
| the list of keys (`ssh-add -l`, every `ssh`) | The keys of the YubiKey, then those of the other agent. A key both have is listed once and is the YubiKey's. With no YubiKey connected, the keys of the other agent alone. |
| a signature with a key of the YubiKey | The touch dialog, as without another agent. |
| a signature with a key of the other agent | The other agent signs, yubihelper asks you, and the client gets the signature after "OK". |
| `ssh-add KEY`, `ssh-add -d`, `ssh-add -x` and the like | Passed on as they are: the key is added to the other agent. yubihelper keeps no private keys. With no other agent these are refused. |
| `ssh-add -D` | yubihelper forgets the PIN, the other agent removes its keys. |

A key limited to certain hosts with `ssh-add -h` works through yubihelper:
what `ssh` announces about its session is passed on as well.

### Which agent it is

Unless the configuration names a socket, the agent is looked for anew for
each client, in this order:

1. The asking program, then its parent, and so on up. For each of them:
   `SSH_AUTH_SOCK` as it was started with it, then `YKH_OTHER_AGENT` as it
   was started with it.
2. `SSH_AUTH_SOCK`, then `YKH_OTHER_AGENT`, as yubihelper itself was started
   with them.
3. On Linux `$XDG_RUNTIME_DIR/gcr/ssh`, `$XDG_RUNTIME_DIR/keyring/ssh` and
   `$XDG_RUNTIME_DIR/openssh_agent`; on macOS what
   `launchctl getenv SSH_AUTH_SOCK` prints.

The first one that accepts a connection is used. The socket of yubihelper
itself and an agent of another user are skipped. So it does not matter
whether yubihelper is started before or after the other agent, from a shell
or as a service. With `-d` the log names the agent each client got.

What a process was started with stays on record whatever it sets for itself
later. A shell that has run `eval $(yubihelper agent)` was itself started
with the agent of the session; that is the one found for the programs it
starts. `YKH_OTHER_AGENT` is for an agent the shell took up after it was
started: the start commands set it to what `SSH_AUTH_SOCK` names when they
are printed, unless that is yubihelper already, and whatever the shell
starts next is started with it. A command run as `yubihelper agent COMMAND`
gets it the same way.

A program started where `SSH_AUTH_SOCK` names yubihelper and nothing has set
`YKH_OTHER_AGENT`, as in a desktop session that exports the socket of
yubihelper to every program, is found an agent by steps 2 and 3 only. Name
the socket in `[upstream]` when they find the wrong one.

### An agent started from the shell profile

A profile may start an agent of its own, with `eval $(ssh-agent)` or with a
tool such as keychain. The shell was not started with that agent, so the
order of the two lines decides how its keys are reached.

yubihelper last, the order to prefer:

```sh
eval $(keychain --eval -q)    # or: eval $(ssh-agent)
eval $(yubihelper agent)
```

`SSH_AUTH_SOCK` names yubihelper, and its start commands have kept the agent
of the line before in `YKH_OTHER_AGENT`. Everything started from the shell
talks to yubihelper and gets the keys of both.

yubihelper first:

```sh
eval $(yubihelper agent)
eval $(keychain --eval -q)
```

`SSH_AUTH_SOCK` names the agent of the profile. `ssh` comes to yubihelper
only where `IdentityAgent` sends it, and gets the keys of both there;
without `IdentityAgent` the YubiKey is not used from such a shell. `ssh-add`
and `ssh-keygen -Y sign` talk to the agent of the profile: the keys of the
YubiKey are not listed, and yubihelper asks no question.

### The question

A key of another agent needs no touch, so its use is asked about: who asks,
where the login goes, the name and the fingerprint of the key, "OK" and
"Cancel". Enter is "OK", Esc is "Cancel". "OK" takes no answer in the first
half second, so that a key pressed for the terminal a moment earlier does
not answer the dialog. A question that could not be put on screen is
answered with a refusal. `unknown-data` and `host-mismatch` of `[policy]`
hold for these keys too, before the other agent is asked for anything.

Under the question a large red line says that the agent of the key did not
ask yubihelper, and what to do about it: the next section. It is there
because of what this question is not, see below.

`confirm` in `[upstream]` says when to ask:

| Value | The question is asked |
|---|---|
| `always` | for every signature. Default. |
| `forwarded` | when the request came through a forwarded agent, that is, from another host. |
| `never` | never. The request is still logged. |

What the question is not:

- It is answered with a click. A touch cannot be made by a program, a click
  can.
- It is asked about what comes through yubihelper. A program of yours that
  connects to the other agent itself gets its signature without it. What
  stops that program is a question of the agent that has the key.
- `forwarded` relies on `ssh` announcing that it forwards the agent, which
  OpenSSH does since 8.9. A host reached with an older client is not told
  from a program on this machine.
- The other agent sees yubihelper as its client, not `ssh`.

### A key its own agent asks about

`ssh-agent` asks before each use of a key added with `ssh-add -c`, whoever
wants the signature, by running the program `SSH_ASKPASS` names. With
yubihelper as that program the question is the one above, asked once, and
nothing gets a signature past it.

**1. Give the program its second name.** `SSH_ASKPASS` takes a path and no
arguments; yubihelper is an askpass when it is run as `yubihelper-askpass`:

```sh
ln -s "$(command -v yubihelper)" ~/.local/bin/yubihelper-askpass
```

**2. Name it to the other agent**, which reads `SSH_ASKPASS` from its own
environment when it starts. For the user service of OpenSSH, with
`systemctl --user edit ssh-agent.service`:

```
[Service]
Environment=SSH_ASKPASS=%h/.local/bin/yubihelper-askpass
Environment=SSH_ASKPASS_REQUIRE=force
```

and `systemctl --user restart ssh-agent.service`, which empties that agent.
For an agent started by hand, the same two variables in front of
`ssh-agent`. The dialog appears on the display the agent's environment
names (`WAYLAND_DISPLAY` or `DISPLAY`); an agent started outside the
graphical session has none, and its question is answered with a refusal.

**3. Add the keys with `ssh-add -c`.** `AddKeysToAgent confirm` in
`ssh_config` does that for a key at its first use.

What is shown then:

| The signature is asked for | Dialog |
|---|---|
| through yubihelper, with a key added with `-c` | One, when the other agent asks: the question with who asks and where the login goes. yubihelper does not ask again. |
| of the other agent directly, with a key added with `-c` | One, with a red line: the key is used directly, not through yubihelper. Only the key is known; "Cancel" unless you know what asks. |
| through yubihelper, with a key added without `-c` | The question of yubihelper, with the red line that the agent of the key did not ask. |

Whatever else that agent asks through its askpass, the PIN of a security
key or a notice to touch one, is shown in the agent's own words.

Good to know:

- `yubihelper-askpass` looks for yubihelper at the socket the configuration
  file names, or the default one. An agent started with `-a` or `--config`
  is not found: the question is then shown in the words of the other agent
  and asked a second time by yubihelper.
- yubihelper tells its askpass by the file it runs. After the binary is
  replaced, restart the agent, or it takes the new file for another program.
- `ssh-agent` tells its askpass the key and nothing about who wants the
  signature. yubihelper shows the oldest request it has passed on for that
  key. A program that asks the other agent directly at the very moment your
  `ssh` does can come first: its question is then shown with the facts of
  your request, and the question about yours follows with the red line. Two
  dialogs for one `ssh` mean that something else asked as well.
- While `ssh-agent` waits for the answer it serves nobody else. Its keys are
  missing from the list of a client that asks meanwhile.
- An agent that asks in a way of its own, not through `SSH_ASKPASS`, is not
  seen asking: yubihelper asks as well, with the red line. `confirm =
  "forwarded"` or `"never"` leaves the one question of that agent.

## Icon

The dialogs carry the program's icon, a key with its touch pad lit. On X11
and macOS the window brings it along. A Wayland desktop, GNOME for one,
looks the icon up by the application and needs a desktop entry for that:

```sh
yubihelper desktop-entry            # writes the entry and the icon
yubihelper desktop-entry --remove   # takes them away
```

The two files go under `~/.local/share` (`$XDG_DATA_HOME`):
`applications/yubihelper.desktop` and
`icons/hicolor/scalable/apps/yubihelper.svg`. The entry is hidden from the
list of applications; it names the path of the binary, so run the command
again after moving it.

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

[upstream]
# The agent that has the keys that are not on the YubiKey.
socket = "auto"          # default: look for it; a path; or "none": no other agent
confirm = "always"       # default; also: "forwarded", "never"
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

## Limitations

- RSA 1024/2048 and ECDSA P-256/P-384 keys. RSA 3072/4096 and Ed25519 are not
  supported by the `yubikey` crate this is built on.
- RSA signatures are `rsa-sha2-256` and `rsa-sha2-512` only, no SHA-1.
- SSH user certificates for the keys of the YubiKey are not offered.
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
- Linux is what it is used on daily. On macOS it was tried by hand with a
  YubiKey and works, and the test suite passes in GitHub Actions, except
  `tests/cli.rs` and `tests/process.rs`, which are for Linux only. The socket
  there is `~/.yubihelper/agent.sock`, and the process is not protected from
  being traced by the same user.
