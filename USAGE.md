# Using yubihelper

Agent options, keys that are not on the YubiKey, the configuration file,
marks, languages and limitations. To install it, see the
[README](README.md).

## Start the agent

```sh
yubihelper keys             # print the public keys on the YubiKey, for authorized_keys
eval $(yubihelper agent)    # start the agent
```

`yubihelper agent` starts the way `ssh-agent` does. It goes to the background
and prints shell commands. `eval` runs them, and they set `SSH_AUTH_SOCK` and
`SSH_AGENT_PID` in your shell:

```
$ yubihelper agent
SSH_AUTH_SOCK=/run/user/1000/yubihelper/agent.sock; export SSH_AUTH_SOCK;
SSH_AGENT_PID=5120; export SSH_AGENT_PID;
echo Agent pid 5120;
```

If `SSH_AUTH_SOCK` named another agent before, one more command is printed.
It saves the path of that agent in `FORMER_SSH_AUTH_SOCK`, so that
yubihelper can find its keys. See [What `FORMER_SSH_AUTH_SOCK`
is](#what-former_ssh_auth_sock-is).

### Options

| Option | Meaning |
|---|---|
| `-a PATH` (`--socket`) | Socket path. `ssh-agent` makes a new path at every start. yubihelper uses one fixed path: `$XDG_RUNTIME_DIR/yubihelper/agent.sock` on Linux, `~/.yubihelper/agent.sock` on macOS. |
| `-s`, `-c` | Print Bourne shell or C shell commands. Default: chosen by `$SHELL`. |
| `-D` | Stay in the foreground. |
| `-d` | Stay in the foreground and log in detail. |
| `-k` | Stop the agent that `$SSH_AGENT_PID` names, and print the commands that unset the variables. Use it as `eval $(yubihelper agent -k)`. It leaves `FORMER_SSH_AUTH_SOCK` as it is. |
| `-t LIFE` | How long the PIN stays in memory: seconds, `8h`, `1h30m`, or `forever`. Default: eight hours. The keys never leave the agent's list, so this is the only lifetime there is. |
| `COMMAND [ARG...]` | Run the command with the agent in its environment. The agent stops when the command ends. |

### Starting it more than once

- **`eval $(yubihelper agent)` while an agent runs** starts nothing. It
  prints the variables of the running agent. So the line can stay in your
  shell profile as it is.
- **`yubihelper agent COMMAND` while an agent runs** uses the running agent.
  That agent stays when the command ends.
- **`-D` or `-d` while an agent runs** is an error.
- **Another program listens on the socket path:** an error.
- **A leftover socket of yours that nobody listens on:** the agent replaces
  it. This is the only thing it replaces. A file or a link at that path is an
  error, and it stays.

### The log

In the background the log goes nowhere. Run the agent with `-D` or `-d` to
read it. Each request is one line: the name of the program that asks, where
the login goes, and the key.

```
[2026-01-15T09:12:03Z INFO  yubihelper::agent] signature requested: ssh (pid 41202) asks for a login as root@db.example.com, with YubiKey #12345678 PIV 9a
```

The full text of the dialog, with command lines, is logged only with `-d`.

### Run it as a service

On Linux with systemd the agent can run as a service of the graphical
session. `yubihelper install` writes the unit and turns it on. See [Set up
the whole session](#set-up-the-whole-session-yubihelper-install).

### Tell `ssh` to use it

Add this to `~/.ssh/config`. It works whatever agent your desktop puts into
`SSH_AUTH_SOCK`:

```
Host *
    IdentityAgent ${XDG_RUNTIME_DIR}/yubihelper/agent.sock
```

### `ssh-add` and `ssh-keygen -Y sign`

These two programs do not read `IdentityAgent`. They only look at
`SSH_AUTH_SOCK`. To use them with yubihelper, set the variable to the same
path:

```sh
SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/yubihelper/agent.sock ssh-add -l
```

`ssh-add -D` makes yubihelper forget the PIN and read the slots again. Run it
after you change keys or the PIN with another tool. Two things to know:

- A remembered PIN that is no longer right costs one PIN retry.
- If a signature is still waiting for a touch when you run `ssh-add -D`, the
  PIN typed for that signature is not remembered either.

### When the PIN is forgotten

yubihelper remembers the PIN so that you type it once. It forgets the PIN:

| When | Why |
|---|---|
| `pin_cache_ttl` is over (eight hours unless you change it) | The time is counted from when you typed the PIN, and it runs while the computer sleeps. |
| You pull a YubiKey out | A key that was away must prove again that you are the one who holds it. With several YubiKeys plugged in, pulling one out forgets the PIN of all of them. |
| The YubiKey refuses the PIN | Only the PIN of that YubiKey is forgotten. |
| The agent loses the PC/SC service (`pcscd` stopped or was restarted) | While the service is away, the agent cannot see whether the key was pulled out. |
| You lock the screen (Linux) | Whoever comes to a locked computer is not known to be you. |
| The computer goes to sleep (Linux) | The same. |
| You run `ssh-add -D` | You asked for it. |
| The agent stops | The PIN is only kept in memory. |

Example: you log in, type the PIN and touch the key. You pull the key out to
go for lunch and plug it in when you are back. The next `ssh` asks for the
PIN again.

A wrong PIN is not the same as a forgotten one. The dialog comes back and
says how many tries are left: `WARNING: wrong PIN, tries left: 2`.

### When the PIN is blocked

After three wrong PINs in a row the YubiKey takes no PIN at all. yubihelper
then refuses the request and does not ask for the PIN: you would type it
for nothing. A window says why:

```
The PIN of the key YubiKey #12345678 PIV 9a is blocked. The request was refused.
Too many wrong PINs were entered. Unblock the PIN with the PUK: ykman piv access unblock-pin

Who:   ssh db (pid 41202)
       ← bash (pid 40977)
Where: alice@db.example.com
Key:   YubiKey #12345678 PIV 9a (SHA256:Zk3vQ0...)
```

The command is from the package `yubikey-manager`. It asks for the PUK and
for a new PIN. The window only tells you something, like the windows about
an expired certificate: there is nothing to approve in it.

### Other things that make the agent forget the PIN

The agent watches every card reader, not only the YubiKey. If you take a
smart card out of another reader, the PIN is forgotten too.

The agent learns about the lock and the sleep from `systemd-logind`, over
the system bus. It needs no extra program or library for that. What it hears:

- GNOME and KDE tell logind when the screen is locked. Other desktops may
  not: check with `loginctl show-session -p LockedHint` while the screen is
  locked. If it says `no`, the lock does not reach the agent.
- `loginctl lock-session` makes the agent forget the PIN on any desktop.
- Sessions of other users change nothing.

To see what the agent heard, run it with `RUST_LOG=info`:

```
watching logind for a locked session and for sleep
the session is locked: the PIN is forgotten, waiting requests are refused
```

### Requests that wait when you lock the screen

The lock and the sleep also end every request that is waiting at that
moment. The agent refuses the client at once and closes the dialog. This
holds for a request that:

- waits for the PIN;
- waits for a touch;
- waits in the queue behind another request;
- asks you about a key of the other agent.

Example: you run `git fetch`, the key starts to blink, and you lock the
screen and walk away. `git` fails with `agent refused operation`. The key
keeps blinking until its own timeout, because nothing can stop it. If
somebody touches it meanwhile, the signature is thrown away. After you
unlock, run the command again: it asks for the PIN, as the PIN was
forgotten.

The agent's log says why such a request ended:

```
signature refused: cancelled: the screen was locked or the computer goes to sleep
```

On macOS the agent does not notice the lock or the sleep. There the PIN is
forgotten by time, when the key is pulled out, and by `ssh-add -D`, and a
request that waits is not refused.

## Set up the whole session: `yubihelper install`

`yubihelper install` sets the agent up on a Linux desktop with systemd.
After it, yubihelper is the SSH agent of the whole session. Terminals and
graphical programs talk to it without `eval` in a profile and without
`IdentityAgent` in `~/.ssh/config`. The agent of the desktop keeps your
other keys, and yubihelper passes requests on to it.

The command changes nothing until you ask it to:

| Command | What it does |
|---|---|
| `yubihelper install` | Says what system it found and what it would do, step by step. |
| `yubihelper install --show-actions` | The same, and prints every file in full. |
| `yubihelper install --apply` | Makes the changes. |
| `yubihelper install --remove` | Says what it would take away. Add `--apply` to do it. |

This is what it prints on Ubuntu 26.04 with GNOME:

```
$ yubihelper install
System
  OS:              Ubuntu 26.04.1 LTS
  Desktop:         GNOME on Wayland
  Service manager: systemd, user session
  Other agents:    gcr-ssh-agent.service, ssh-agent.service
  PC/SC daemon:    found
  This binary:     /home/alice/.local/bin/yubihelper

The units will run this binary from where it is now. Run `yubihelper install`
again after you move it.

yubihelper will become the SSH agent of the whole session, in front of
the other agents.

1. Run the agent as a service of the graphical session.
   systemd starts yubihelper when you log in to the desktop and stops it
   when you log out.
     create   ~/.config/systemd/user/yubihelper.service
     run      systemctl --user enable yubihelper.service

2. Make yubihelper the SSH agent of the whole session.
   ...
     create   ~/.config/systemd/user/yubihelper-auth-sock.service
     run      systemctl --user enable yubihelper-auth-sock.service

...

Nothing was changed.
  --show-actions  print every file in full
  --apply         make the changes
```

Each line under a step is one action. The first word says what happens to
the file or what command is run:

| Word | Meaning |
|---|---|
| `create`, `link` | The file or link is not there yet. |
| `replace`, `update` | It is there with other content. |
| `add to` | A block of lines goes to the end of a file of yours. |
| `remove` | With `--remove`: the file, the link or the block is taken away. |
| `run` | A command is run. |
| `skip` | Nothing to do. The reason follows, such as `up to date`. |
| `blocked` | Something is in the way. `--apply` refuses to start until you deal with it. |

Run `yubihelper install --apply` as often as you like. A second run finds
everything in place and changes nothing.

### What it sets up

| Step | What is written | Why |
|---|---|---|
| The agent as a service | `yubihelper.service` in `~/.config/systemd/user`, turned on | systemd starts the agent with the desktop. |
| The agent of the session | `yubihelper-auth-sock.service`, turned on | It sets `SSH_AUTH_SOCK` for the session to the socket of yubihelper, after the other agents have set it and before any program starts. |
| The askpass of the other agent | The link `~/.local/bin/yubihelper-askpass`, and a file `yubihelper.conf` in `gcr-ssh-agent.service.d` and `ssh-agent.service.d` | The other agent asks about keys added with `ssh-add -c` through yubihelper. See [Make the other agent ask too](#make-the-other-agent-ask-too). |
| No keys loaded behind your back | One more line in `gcr-ssh-agent.service.d/yubihelper.conf` | See below. |
| The mark | A block at the end of `~/.ssh/config` | See [Marks](#marks-which-ssh-is-this-dialog-for). |
| The icon | Two files under `~/.local/share`, on Wayland only | See [Icon](#icon). |

Only the agents that the session has get a file. The units directory is
`$XDG_CONFIG_HOME/systemd/user` if that variable is set.

**The agent of GNOME and the keys in `~/.ssh`.** `gcr-ssh-agent` lists every
key in `~/.ssh` that has a `.pub` file, and loads the key at its first use.
It loads it without `-c`, so the agent never asks about it. It has no
setting to turn this off. `install` starts `gcr-ssh-agent` with a `HOME`
that does not exist, and the agent finds no keys. This was tried with gcr
4.4. After it you add your keys yourself, and you decide which ones ask:

```sh
ssh-add -c ~/.ssh/id_ed25519
```

`AddKeysToAgent confirm` in `~/.ssh/config` and keychain with `--confirm`
do the same.

**The block in `~/.ssh/config`.** This is the only file of yours that
`install` edits. It adds these lines at the end and touches nothing else:

```
# >>> yubihelper >>>
# Added by `yubihelper install`. Keep this block at the end of the file.
Match exec "/home/alice/.local/bin/yubihelper tag %h"
# <<< yubihelper <<<
```

If the file already has a `yubihelper tag` line of yours, nothing is added.

### After `--apply`

**Restart the computer.** No service is restarted by `install`, because a
restart of the other agent removes the keys it holds. The session takes the
new agent when its service manager starts. Logging out is not enough while
you are also logged in another way, over `ssh` for example.

After the restart, check it in a new terminal:

```
$ echo $SSH_AUTH_SOCK
/run/user/1000/yubihelper/agent.sock
```

**After you move the binary, run `yubihelper install --apply` again.** The
units, the link and the block name the binary by its full path.

### Take it away

```
$ yubihelper install --remove            # says what it would remove
$ yubihelper install --remove --apply    # removes it
```

It turns the two units off, removes the files and the link, and removes the
block from `~/.ssh/config`. Then restart the computer. Two things stay:

- a file that you changed by hand after `install` wrote it;
- a link `yubihelper-askpass` that leads to another program.

The report names each of them with the word `skip`.

### On other systems

On macOS, and on Linux without a systemd user session, `install` says what
it found and prints the steps to do by hand. `--apply` changes nothing there
and ends with an error. The steps are the ones in [Set up](README.md#set-up).

On a Linux distribution other than Ubuntu 26.04, `install` says that the
setup was not tried there. It still works from what it finds: the steps
depend on the units of the session, not on the name of the distribution.

## Keys that are not on the YubiKey

`ssh` talks to one agent only. You may have more keys in another agent:
`ssh-agent`, the agent of your desktop, or an agent that keychain started.
This document calls it **the other agent**.

You do not lose those keys when `ssh` talks to yubihelper. yubihelper stands
in front of the other agent and passes on everything that is not about the
YubiKey.

```
$ ssh-add -l
256 SHA256:Zk3vQ0...  YubiKey #12345678 PIV 9a (ECDSA)      <- on the YubiKey
256 SHA256:Ul1Bom...  work laptop (ED25519)                 <- in the other agent
```

### What yubihelper does with each request

| The client asks for | What happens |
|---|---|
| The list of keys (`ssh-add -l`, every `ssh`) | The YubiKey keys come first, then the keys of the other agent. A key that both have is listed once, as a YubiKey key. With no YubiKey connected, you get only the keys of the other agent. |
| A signature with a YubiKey key | The touch dialog, the same as without another agent. |
| A signature with a key of the other agent | The other agent signs. yubihelper asks you. The client gets the signature after you press "OK". |
| `ssh-add KEY`, `ssh-add -d`, `ssh-add -x` and similar | Passed on unchanged: the key is added to the other agent. yubihelper never keeps a private key. With no other agent, these commands are refused. |
| `ssh-add -D` | yubihelper forgets the PIN. The other agent removes its keys. |

A key that you limited to certain hosts with `ssh-add -h` works through
yubihelper. What `ssh` tells the agent about its session is passed on too.

### How yubihelper finds the other agent

yubihelper needs the socket path of the other agent. Usually you set
nothing: yubihelper looks for it each time a client connects.

| Your setup | How the other agent is found |
|---|---|
| Your desktop runs the agent (GNOME and others). | yubihelper knows the usual socket paths and tries them. |
| Your shell profile starts the agent and then runs `eval $(yubihelper agent)`. | The `eval` line saves the path of that agent in `FORMER_SSH_AUTH_SOCK`. |
| `ssh` reaches yubihelper through `IdentityAgent`, and `SSH_AUTH_SOCK` names the other agent. | yubihelper reads `SSH_AUTH_SOCK` of that `ssh`. |
| You want one particular agent, or none at all. | Set `socket` in `[upstream]` in the [configuration file](#configuration). |

#### What `FORMER_SSH_AUTH_SOCK` is

`SSH_AUTH_SOCK` holds the socket path of one agent. When you run
`eval $(yubihelper agent)`, yubihelper puts its own path there, and the path
that was there before would be lost. So the same `eval` saves the old path
in a second variable, `FORMER_SSH_AUTH_SOCK`. Think of it as a note:
"before yubihelper, this shell used that agent".

```
$ echo $SSH_AUTH_SOCK
/tmp/ssh-XXXXXXqPb3xY/agent.4021        <- for example, the agent keychain started

$ eval $(yubihelper agent)
Agent pid 5120

$ echo $SSH_AUTH_SOCK
/run/user/1000/yubihelper/agent.sock    <- yubihelper is the agent now

$ echo $FORMER_SSH_AUTH_SOCK
/tmp/ssh-XXXXXXqPb3xY/agent.4021        <- the agent from before is remembered
```

Every program that you start from this shell inherits both variables. When
such a program, `ssh` for example, connects to yubihelper, yubihelper reads
`FORMER_SSH_AUTH_SOCK` of that program and connects to the agent it names.

You never set this variable yourself. A few details:

- The variable is set only when `SSH_AUTH_SOCK` held the path of another
  agent. If it was empty, or already named yubihelper, nothing is saved. So
  a second `eval` in the same shell keeps the value from the first one.
- `yubihelper agent -k` does not unset it.
- A command run as `yubihelper agent COMMAND` gets the variable the same
  way.

#### The full search order

This is the exact rule, for when the short table is not enough. It applies
when `socket` in `[upstream]` is `"auto"`, which is the default.

For each client that connects, yubihelper tries these paths in order and
uses the first one where an agent answers:

1. **The client.** The program that connected, for example `ssh`. First its
   `SSH_AUTH_SOCK`, then its `FORMER_SSH_AUTH_SOCK`.
2. **yubihelper itself.** `SSH_AUTH_SOCK`, then `FORMER_SSH_AUTH_SOCK`, with
   the values yubihelper was started with.
3. **Usual paths.** On Linux: `$XDG_RUNTIME_DIR/gcr/ssh`,
   `$XDG_RUNTIME_DIR/keyring/ssh` and `$XDG_RUNTIME_DIR/openssh_agent`. On
   macOS: the path that `launchctl getenv SSH_AUTH_SOCK` prints.

yubihelper skips its own socket and any agent that belongs to another user.

Two examples of step 1:

- **`ssh` from a shell that ran `eval $(yubihelper agent)`.** This `ssh` has
  `SSH_AUTH_SOCK=/run/user/1000/yubihelper/agent.sock`, which is skipped,
  and `FORMER_SSH_AUTH_SOCK=/tmp/ssh-XXXXXXqPb3xY/agent.4021`. The second
  one is the other agent for this `ssh`.
- **`ssh` sent to yubihelper by `IdentityAgent`.** This `ssh` has
  `SSH_AUTH_SOCK=/run/user/1000/gcr/ssh`. That is the other agent for this
  `ssh`.

yubihelper reads the values that the client was started with. It does not
look at the parents of the client.

The search runs for each client. So yubihelper can start before or after
the other agent, from a shell or as a service. A new shell also gets the
right agent when the other agent has a new address since yubihelper
started: its `eval` line saves the address that is current in that shell.

To see which agent a client got, run the agent with `-d`:

```
[2026-01-15T09:12:03Z DEBUG yubihelper::upstream] other keys come from the agent at /run/user/1000/gcr/ssh
```

Step 1 finds nothing when the client has the socket of yubihelper in
`SSH_AUTH_SOCK` and no `FORMER_SSH_AUTH_SOCK`. That happens in two cases:

- a desktop session that gives the socket of yubihelper to every program;
- a shell where you set `SSH_AUTH_SOCK` to yubihelper by hand, not with the
  `eval` line.

Then only steps 2 and 3 apply. If they find the wrong agent, name the right
socket in `[upstream]`.

### Your profile starts an agent too

Your shell profile may start its own agent, with `eval $(ssh-agent)` or with
a tool such as keychain. Your profile then has two `eval` lines, and their
order matters.

**yubihelper last. Use this order.**

```sh
eval $(keychain --eval -q)    # or: eval $(ssh-agent)
eval $(yubihelper agent)
```

`SSH_AUTH_SOCK` names yubihelper, and `FORMER_SSH_AUTH_SOCK` names the agent
from the first line. Every program started from this shell talks to
yubihelper and gets the keys of both.

**yubihelper first. This order works only together with `IdentityAgent`.**

```sh
eval $(yubihelper agent)
eval $(keychain --eval -q)
```

`SSH_AUTH_SOCK` names the agent of the profile, not yubihelper. As a result:

- `ssh` reaches yubihelper only for hosts where `IdentityAgent` points to
  it. There it gets the keys of both agents.
- Without `IdentityAgent`, `ssh` from this shell does not use the YubiKey.
- `ssh-add` and `ssh-keygen -Y sign` talk to the agent of the profile. They
  do not list the YubiKey keys, and yubihelper shows no dialog.

### The confirmation dialog

A key of the other agent needs no touch. So yubihelper asks you about each
use of it, with a dialog that has two buttons, "OK" and "Cancel":

```
Allow use of key work laptop?
DANGER: the agent of this key did not ask yubihelper
Add the key with ssh-add -c and give its agent yubihelper-askpass as
SSH_ASKPASS: then no program gets a signature without this question.

Mark:  🐢 🍌 🔑
Who:   ssh db (pid 41202)
       ← bash (pid 40977)
Where: root@db.example.com
Key:   work laptop (SHA256:Ul1Bom...)
```

- The dialog opens with "Cancel" as the button in focus, so Enter alone is
  "Cancel". To say "OK" from the keyboard, press Tab and then Enter. Tab
  moves between the two buttons, and the one in focus has an outline.
  Space presses nothing.
- Esc is "Cancel".
- "OK" and Enter do not react in the first half second. A key that you
  pressed for the terminal a moment earlier cannot answer the dialog by
  accident.
- If the dialog cannot be shown, the request is refused.
- `unknown-data` and `host-mismatch` in `[policy]` apply to these keys too.
  They are checked before the other agent is asked for anything.

The large red "DANGER" line says that the other agent signed without asking
anyone. It also says how to fix that: see [Make the other agent ask
too](#make-the-other-agent-ask-too).

`confirm` in `[upstream]` says when yubihelper asks:

| Value | yubihelper asks |
|---|---|
| `always` | for every signature. This is the default. |
| `forwarded` | only when the request came through a forwarded agent, that is, from another host. |
| `never` | never. The request is still written to the log. |

**The limits of this dialog.** Know them before you rely on it:

- You answer with a click. A program cannot touch a key, but it can click.
- yubihelper asks only about requests that pass through it. A program on
  your machine can connect to the other agent directly and get a signature
  with no dialog. Only the other agent itself can stop that program.
- `forwarded` needs `ssh` to announce that it forwards the agent. OpenSSH
  does that since version 8.9. A request from a host with an older client
  looks like a request from a program on this machine.
- The other agent sees yubihelper as its client, not `ssh`.

### Make the other agent ask too

`ssh-agent` can ask before each use of a key. It does that for keys added
with `ssh-add -c`, whoever wants the signature. To ask, it runs the program
that `SSH_ASKPASS` names.

Make yubihelper that program. Then you get one dialog, with the same "who"
and "where", and no program can get a signature without it.

On Linux with systemd, [`yubihelper install`](#set-up-the-whole-session-yubihelper-install)
does steps 1 and 2 for you.

**1. Give yubihelper its second name.** `SSH_ASKPASS` takes a path with no
arguments. yubihelper works as an askpass when it is started under the name
`yubihelper-askpass`:

```sh
ln -s "$(command -v yubihelper)" ~/.local/bin/yubihelper-askpass
```

**2. Tell the other agent about it.** The agent reads `SSH_ASKPASS` from its
own environment when it starts. For the OpenSSH user service, run
`systemctl --user edit ssh-agent.service` and add:

```
[Service]
Environment=SSH_ASKPASS=%h/.local/bin/yubihelper-askpass
Environment=SSH_ASKPASS_REQUIRE=force
```

Then restart it. The restart removes all keys from that agent.

```sh
systemctl --user restart ssh-agent.service
```

For an agent that you start by hand, put the same two variables in front of
the command:

```sh
SSH_ASKPASS=~/.local/bin/yubihelper-askpass SSH_ASKPASS_REQUIRE=force ssh-agent
```

**3. Add your keys with `ssh-add -c`.**

```sh
ssh-add -c ~/.ssh/id_ed25519
```

`AddKeysToAgent confirm` in `ssh_config` does the same for a key at its
first use.

**Which display the dialog uses.** The dialog appears on the display that
the environment of the other agent names (`WAYLAND_DISPLAY` or `DISPLAY`).
An agent that the session manager starts before the desktop has no display
in its environment. In that case `yubihelper-askpass` takes the display from
`systemctl --user show-environment`, where the desktop puts it when it is
up. If there is no display there either, the request is refused.

**What you see after this setup:**

| How the signature is requested | Dialog |
|---|---|
| Through yubihelper, with a key added with `-c` | One dialog, shown when the other agent asks. It says who asks and where the login goes. yubihelper does not ask a second time. |
| From the other agent directly, with a key added with `-c` | One dialog with a red line: the key is used directly, not through yubihelper. Only the key is known. Press "Cancel" unless you know which program asks. |
| Through yubihelper, with a key added without `-c` | The confirmation dialog of yubihelper, with the red line that the other agent did not ask. |

The other agent may ask other things through its askpass, such as the PIN
of a security key or a notice to touch one. Those are shown in the words of
that agent.

**Good to know:**

- **Where the askpass looks for yubihelper.** At the socket from the
  configuration file, or at the default one. It does not find an agent
  started with `-a` or `--config`. Then you see the question in the words of
  the other agent, and yubihelper asks a second time.
- **After you replace the binary, restart the agent.** yubihelper recognises
  its askpass by the file that it runs. A running agent takes a new file for
  a different program.
- **Two dialogs for one `ssh` mean that something else asked as well.**
  `ssh-agent` tells its askpass the key, but not who wants the signature.
  yubihelper shows the oldest request that it passed on for that key. A
  program that asks the other agent directly, at the same moment as your
  `ssh`, can come first. Its dialog then shows the details of your request,
  and the dialog for your request follows with the red line.
- **While `ssh-agent` waits for your answer, it serves nobody else.** A
  client that asks for the list of keys in that time does not get the keys
  of that agent.
- **An agent that asks in its own way**, not through `SSH_ASKPASS`, is not
  seen asking. yubihelper asks as well, with the red line. Set `confirm` to
  `"forwarded"` or `"never"` to keep only the question of that agent.

## Several YubiKeys

yubihelper works with every YubiKey that is plugged in. `ssh-add -l` lists
the keys of all of them:

```console
$ ssh-add -l
384 SHA256:g2x0o/z6I1yb... YubiKey #12345678 PIV 9a (ECDSA)
256 SHA256:Ul1BomkQ9pYc... YubiKey #12345678 PIV 9c (ECDSA)
384 SHA256:9fPq0xUeXw3r... YubiKey #87654321 PIV 9a (ECDSA)
```

- A signature is made on the YubiKey that has the key. When the key needs a
  touch, that YubiKey is the one that blinks.
- Each YubiKey has a PIN of its own. yubihelper asks for it when a key of
  that YubiKey is used for the first time, and says in the dialog which
  YubiKey it is.
- The same key on two YubiKeys, a main one and a spare, is listed once. The
  signature is made on the YubiKey with the smaller serial number.

To use only some of the YubiKeys, name them in the configuration:

```toml
serials = [12345678, 87654321]
```

`serial = 12345678` still works and means the same as a list of one.

## Aliases: short names for a YubiKey and its keys

`YubiKey #12345678 PIV 9a` is hard to remember, and with two YubiKeys it is
hard to tell which one a dialog is about. You can give a short name to a
YubiKey and to each key on it. A key is in a slot, so the second name is the
alias of the slot.

With the YubiKey called `work` and the key in slot `9a` called `prod`:

```console
$ ssh-add -l
384 SHA256:g2x0o/z6I1yb... work: prod (ECDSA)
256 SHA256:Ul1BomkQ9pYc... work PIV 9c (ECDSA)
```

```text
Key:   work: prod (SHA256:g2x0o/z6I1yb...)
```

| What has an alias | How the key is shown |
|---|---|
| The YubiKey and the slot | `work: prod` |
| The YubiKey only | `work PIV 9a` |
| The slot only | `YubiKey #12345678: prod` |
| Nothing | `YubiKey #12345678 PIV 9a` |

### Set or change an alias

You do it in the PIN dialog:

1. Click "Set alias →" at the bottom left. Two fields appear side by side,
   "Device alias" and "Slot alias". A field shows the alias the key has now.
   A field without an alias shows, in a dimmer colour, the name that is used
   instead, for example `YubiKey #12345678` and `PIV 9a`. That name goes
   away when you start to type: it is not an alias and is not saved.
   The link now reads "Set alias ←"; a click on it hides the fields, and the
   aliases stay as they were.
2. Type the aliases. Tab goes from one field to the other.
3. Click the PIN field to go back to the PIN, type the PIN and press Enter.
   You can also type the PIN first and the aliases after it.

The aliases are saved when the YubiKey accepts the PIN. With a wrong PIN
nothing is saved; the dialog comes again with what you typed. An empty field
takes the alias away.

- An alias is one line of at most 24 characters.
- The PIN dialog appears only when yubihelper does not remember the PIN. To
  get it now, run `ssh-add -D` and use the key.
- The PIN dialog shows the serial number after an alias of the device:
  `Enter the PIN of the key work: prod (YubiKey #12345678).`
- The touch dialog names the device to touch and not the slot:
  `Touch the key work (YubiKey #12345678) to sign.`
- A dialog of your own (`pin = "pinentry"`) has no fields for aliases. Edit
  the file instead.

### The file

The aliases are kept in `~/.config/yubihelper/aliases.toml`. yubihelper
writes this file; it never writes to `config.toml`.

```toml
[yubikey.12345678]
name = "work"

[yubikey.12345678.keys]
9a = "prod"
9c = "personal"
```

You can edit the file by hand. The agent reads it when it starts, so restart
the agent after that. Comments in the file are lost the next time an alias
is saved from the dialog.

The same file keeps your answers about keys that sign without a touch. Those
records are signed by the key, so they cannot be written by hand. See
[Where your answer is kept](#where-your-answer-is-kept).

## Keys that sign without a touch

The touch is a property of the key. It is set when the key is made and
cannot be changed later:

| Touch policy of the slot | What the key does |
|---|---|
| `always` | Waits for a touch for every signature. |
| `cached` | Waits for a touch, then signs without one for 15 seconds. |
| `never` | Never waits for a touch. |

A key with `never` signs while nothing blinks and nothing is on screen.
While yubihelper remembers the PIN, any program of yours can get a
signature from it. A key with `cached` does the same in its 15 seconds.

So yubihelper asks you before such a key signs, with a dialog that has two
buttons, "OK" and "Cancel":

```
Allow use of key YubiKey #12345678 PIV 9c?
DANGER: this key signs without a touch
Any program of yours can then get a signature, and the key does not blink.
This question is what stands in its way. Safer: a key made with the touch
policy "always".

Who:   ssh db (pid 41202)
Where: root@db.example.com
Key:   YubiKey #12345678 PIV 9c (SHA256:g2x0o/z6I1yb...)

[ ] I accept the risk, don't ask me again for 14 days  [Cancel] [OK]
```

What happens with each kind of key:

| Touch policy | Until you accept the risk | After you accept it |
|---|---|---|
| `always` | The touch dialog, no question. | — |
| `cached` | The question. After "OK", the touch dialog if the key waits for a touch. | The touch dialog if the key waits for a touch. |
| `never` | The question. After "OK", the signature. | The signature, with no dialog. |
| not reported (firmware older than 5.3) | The touch dialog if the signature takes long, no question. | — |

- The question comes before the PIN. "Cancel" costs you no PIN.
- The keyboard works as in [the confirmation dialog](#the-confirmation-dialog):
  Enter alone is "Cancel". Tab goes from "Cancel" to the box, then to "OK".
  Space ticks the box.
- If the question cannot be shown, for example on a machine without a
  display, the request is refused. This does not depend on
  [`refuse`](#refuse-which-requests-are-refused). On such a machine, answer
  in a terminal: see [Without a display](#without-a-display-yubihelper-accept).

### "I accept the risk, don't ask me again for 14 days"

Tick the box and click "OK". yubihelper signs and does not ask about this
key for 14 days. Then it asks again.

It is one key that you accept: the key with this fingerprint, in this slot,
on this YubiKey. A new key made in the same slot is asked about again.

Example: your YubiKey has a key with `never` in slot `9c`, and a script
uses it every five minutes. You tick the box once. The script then runs
without a dialog for 14 days, and the key in slot `9a` with `always` works
as before.

To change the 14 days:

```toml
[policy]
no_touch_accept_days = 30
```

The new number is for the answers you give from then on. An answer you gave
before ends when it was to end.

### Where your answer is kept

Your answer is a record in the file where yubihelper keeps the aliases,
`~/.config/yubihelper/aliases.toml`:

```toml
[yubikey.12345678.no_touch_accepted.9c]
until = 1806537600
signature = "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAABp..."
```

Any program of yours can write this file. So a line in it is not enough:
the record is a signature made by the key it is about. When you tick the
box, the key signs two things: what the client asked for, and the words
"this key, in this slot of this YubiKey, may sign unasked until this time".
yubihelper checks that signature each time the key is used.

- `until` is the end of the 14 days, in seconds since 1970. It is part of
  the signed words. A record with another `until` is not valid.
- A record copied from another key, another slot or another YubiKey is not
  valid.
- No client can get such words signed: yubihelper refuses a request to sign
  data that begins like a record.
- If the key cannot make the second signature, the client still gets its
  signature. The log says that your answer was not recorded, and yubihelper
  asks again next time.
- **To be asked again before the 14 days end**, delete the record and
  restart the agent. A program that copied the record before can put it
  back, and it is valid until its `until`. To be sure, use
  [`no-touch`](#leave-such-keys-out) or make a new key in the slot.

What the record does not stop:

- A program that can click in the dialog for you. On X11 any program of
  yours can do that.
- A program that knows the PIN. It can use the key without yubihelper.
- A key with the PIN policy `never` and the touch policy `never`. Any
  program of yours can use such a key without yubihelper and without a PIN.

### Without a display: `yubihelper accept`

On a machine without a display there is no dialog and no box to tick. Run
`yubihelper accept` in a terminal there. It asks the running agent which
key it is about, and then asks you for the PIN:

```
$ yubihelper accept
YubiKey #12345678 PIV 9c (SHA256:g2x0o/z6I1yb...) would sign unasked for 14 days.
A key that signs without a touch signs for any program of yours, and the key
does not blink. The agent asks you before each such signature. With the PIN you
accept that risk: the agent stops asking about this key for that time.
PIN of the YubiKey:
YubiKey #12345678 PIV 9c signs unasked for 14 days from now
```

- The PIN is not shown while you type it. It is read from the terminal, not
  from the standard input.
- The YubiKey checks the PIN, also for a key that needs no PIN to sign. **A
  wrong PIN uses up one of the tries of the YubiKey.**
- A key with `cached` may blink and wait for a touch.
- The record is the same as the one the box makes, and ends the same way.
- If several keys sign without a touch, the command lists them and asks
  for no PIN. Run it again with the fingerprint of one:

  ```
  $ yubihelper accept
  Error: the agent says: say which key by its fingerprint: SHA256:g2x0o/z6I1yb... (YubiKey #12345678 PIV 9c), SHA256:Zk3vQ0hT9wLm... (YubiKey #12345678 PIV 9d)
  $ yubihelper accept SHA256:g2x0o/z6I1ybGitG7EJi8eT7L7L0rWcFjwntzobCsMY
  ```

- The agent takes this only from the `yubihelper` program that it runs
  itself, and not over a forwarded agent. A server you log in to with `-A`
  cannot use up the tries of your PIN.

### Leave such keys out

To have no key that signs without a touch, add `no-touch` to `refuse`:

```toml
[policy]
refuse = ["no-dialog", "no-touch"]
```

A key with `never` or `cached` is then not in the list of `ssh-add -l`, and
a request to sign with it is refused. Nothing is asked. This holds for a key
that you accepted before, too. `yubihelper accept` is refused as well.

## Certificates

An SSH user certificate is a file that an authority issues for your public
key, for example HashiCorp Vault. A server that trusts the authority lets you
in with it, and nobody has to put your key in `authorized_keys`.

yubihelper offers the certificates of your YubiKey keys by itself. Put the
file in `~/.ssh`, with a name that ends in `-cert.pub`:

```console
$ ssh-add -L | grep 'PIV 9a' > ~/.ssh/id_ecdsa_yk1.pub
$ vault write -field=signed_key ssh-client-signer/sign/my-role \
      public_key=@$HOME/.ssh/id_ecdsa_yk1.pub > ~/.ssh/id_ecdsa_yk1-cert.pub
$ ssh-add -l
256 SHA256:Zk3vQ0...  YubiKey #12345678 PIV 9a (ECDSA)
256 SHA256:Zk3vQ0...  YubiKey #12345678 PIV 9a (ECDSA-CERT)
$ ssh db.example.com
```

Nothing is needed in `~/.ssh/config`. The names of the Vault mount and the
role above are examples.

| Question | Answer |
|---|---|
| Which files are read? | Every `~/.ssh/*-cert.pub`. The rest of the name does not matter. |
| Which certificates are offered? | User certificates that are issued for a key on the YubiKey and are valid now. An expired one is left out, and yubihelper tells you so, see below. |
| When is a new file noticed? | At once. yubihelper reads the directory each time a client asks for the keys, so you do not restart anything after Vault issues a new certificate. |
| Who signs? | The YubiKey, with the PIN and the touch, as for a login without a certificate. |
| Does it work on a host I forward the agent to? | Yes. The certificate comes from the agent, so that host needs no file. |

The dialog names the certificate of a login under the key:

```
Key:   YubiKey #12345678 PIV 9a (SHA256:Zk3vQ0...)
       Certificate: vault-alice-1f3a
       Issued for: alice, root
       Valid for: 2 h 5 min
```

The lines are there also when `ssh` takes the certificate from a file that you
named with `CertificateFile`.

### How long the certificate is good for

The third line counts down by the clock of your machine. The server goes by
its own clock.

| The certificate | The dialog says |
|---|---|
| has more than ten minutes left | `Valid for: 2 h 5 min` |
| has less than ten minutes left | `WARNING: the certificate expires in 9 min`. This login still goes through. Renew the certificate before the next one. |
| has no end | Nothing: there is no third line. |

### When the certificate has expired

A server refuses an expired certificate, and `ssh` only says
`Permission denied (publickey)`. yubihelper tells you the reason.

**The file in `~/.ssh` has expired.** yubihelper stops offering the
certificate. The next time a client asks for the keys, a window appears:

```
A certificate for a key of the YubiKey is out of date. It is not offered to servers.

Certificate: vault-alice-1f3a
Issued for: alice, root
WARNING: the certificate expired 2 h 5 min ago
File: /home/alice/.ssh/id_ecdsa_yk1-cert.pub
```

It appears once for each certificate. Close it and get a new certificate.
The new file is another certificate: if that one expires too, you are told
again. The same line goes to [the log](#the-log).

**A client asks for a signature with an expired certificate.** This is
rare: `sshd` refuses such a certificate before the client gets to ask. If it
happens, yubihelper refuses the request. The key does not blink and the PIN
is not asked for. A window says what was refused and why:

```
The request was refused. The key was not used.

Who:   ssh db (pid 41202)
       ← bash (pid 40977)
Where: alice@db.example.com
Key:   YubiKey #12345678 PIV 9a (SHA256:Zk3vQ0...)
       Certificate: vault-alice-1f3a
       Issued for: alice, root
       WARNING: the certificate expired 2 h 5 min ago
```

A certificate that is not valid yet is treated the same way. The window says
`the certificate is not valid yet, it starts in 3 min`.

Both windows only tell you something. There is nothing to approve in them,
and nothing happens when you close them. They use the touch dialog, so the
button reads "Cancel". Only one such window is open at a time.

If you see these windows for a certificate that should be good, check the
clock of your machine.

If a server refuses the certificate, look at what is in it:

```console
$ ssh-keygen -L -f ~/.ssh/id_ecdsa_yk1-cert.pub
```

`Valid:` must include the present time, and `Principals:` must have the user
name you log in with.

## Icon

The dialogs carry the icon of the program: a key with its touch pad lit. On
X11 and macOS the window brings the icon with it. A Wayland desktop, such as
GNOME, looks the icon up by the application, and needs a desktop entry for
that:

```sh
yubihelper desktop-entry            # write the entry and the icon
yubihelper desktop-entry --remove   # remove them
```

Two files are written under `~/.local/share` (or `$XDG_DATA_HOME`):

- `applications/yubihelper.desktop`
- `icons/hicolor/scalable/apps/yubihelper.svg`

The entry is hidden from the list of applications. It contains the path of
the binary, so run the command again after you move the binary.

[`yubihelper install`](#set-up-the-whole-session-yubihelper-install) writes
the same two files on a Wayland desktop.

## Marks: which `ssh` is this dialog for

A dialog appears a moment after you start `ssh`. A dialog for a request
that another program made at the same moment would look the same. A mark
lets you tell them apart. Add this at the end of `~/.ssh/config`:

```
Match exec "yubihelper tag %h"
```

`ssh` then prints three emoji before it connects. The dialogs for the
requests of that same `ssh` process show the same three:

```
$ ssh db
yubihelper: 🐢 🍌 🔑  db.example.com
```

- **Where the emoji come from.** The agent picks them at random and
  remembers them for the process that ran the command.
- **A request with no mark.** Once marks are in use, the dialog of a request
  from a process that did not ask for a mark has a line that says there is
  no mark.
- **Jump hosts.** Through a jump host there are two `ssh` processes, two
  marks and two dialogs. The host name after the mark tells you which is
  which.
- **No terminal, no mark.** Nothing is printed when the output is not a
  terminal (`git`, `scp` in a script). Such requests have no mark.
- **Put the `Match` line last.** It starts a block, and any option after it
  would end up inside that block. A file can have more than one
  `Match exec`. To limit the mark to some hosts, put a condition in front:
  `Match host *.example.com exec "yubihelper tag %h"`.
- **A mark is not a proof.** It makes an attack harder. A program that reads
  your terminal and draws a window over the real dialog gets around it.

## Languages

The dialogs are in English, Russian and Finnish. yubihelper takes the
language from the environment that the agent is started in. It reads the
variables the way gettext does: `LC_ALL`, then `LC_MESSAGES`, then `LANG`.
`LANGUAGE` is a list of preferences on top of those, and is ignored in the
`C` locale. Any other language, or none, gives English.

```sh
LANG=fi_FI.UTF-8 yubihelper agent -D
```

- An agent started with `eval $(yubihelper agent)` takes the language of
  that terminal and keeps it. A running agent does not follow the terminals
  of the `ssh` commands that use it.
- Log messages and errors on the command line are always in English.
- Your own dialog program gets the language of the text in `YKH_LANG`
  (`en`, `ru` or `fi`).
- The Finnish text has not been read by a native speaker.

## Configuration

The file is `~/.config/yubihelper/config.toml`. Every key is optional.

```toml
socket = "~/.yubihelper/agent.sock"
serial = 12345678        # use this YubiKey only; default: every YubiKey that is plugged in
serials = [12345678, 87654321]  # the same for several YubiKeys
slots = ["9a"]           # the keys to offer; default: every slot that has a certificate
pin_cache_ttl = "8h"     # counted from when the PIN was typed: seconds, a span, or "forever" (until exit, `ssh-add -D`, or the YubiKey is pulled out); default "8h"; 0: ask every time

[dialog]
# The touch dialog. Default: the built-in one. You can name another program
# instead, see below. An empty list shows no dialog at all.
command = ["my-touch-dialog", "--title={title}", "--text={text}"]
pin = "builtin"          # or "pinentry": the system pinentry program
touch_delay_ms = 250     # for keys with the "cached" touch policy

[hosts]
known_hosts = ["~/.ssh/known_hosts"]
ssh_config = ["~/.ssh/config", "/etc/ssh/ssh_config"]  # default; []: do not read them
resolve_with_ssh = true  # run `ssh -G` to resolve aliases from ssh_config

[policy]
# Requests in this list are refused. Otherwise they are signed with a
# warning in the dialog.
refuse = ["no-dialog"]   # default; also: "unknown-data", "host-mismatch", "no-touch"
no_touch_accept_days = 14  # default; how long "don't ask me again" holds for a key without touch

[upstream]
# The other agent: the one with the keys that are not on the YubiKey.
socket = "auto"          # default: look for it; or a path; or "none": no other agent
confirm = "always"       # default; also: "forwarded", "never"
```

### `hosts`: how the server gets its name

The dialog names the server by its host key, looked up in the files of
`known_hosts`. The other two keys help when that is not enough.

`ssh_config` lists the files where you give your hosts names. yubihelper
reads the `Host`, `HostName`, `HostKeyAlias`, `Port` and `Include` lines
there, for two things:

- **To name a host whose line in `known_hosts` is hashed.** This is the
  default on Debian and Ubuntu. The hosts of these files are tried against
  the hash. It helps most with programs that are not `ssh` and have no host
  name on their command line.
- **To show your alias next to an address.** With `Host prod-app` and
  `HostName 10.12.0.109` in the file, the dialog says
  `prod-app (10.12.0.109)` and not only the address.

A client started with `ssh -F /path/to/file` has that file read too, when
the path is absolute. `Match` blocks are not read.

`resolve_with_ssh` lets yubihelper run `ssh -G host` for the hosts on the
command line of the client, when the two sources above did not give the
name. `ssh` reads its configuration in full, `Match` blocks included.

[How the server gets its name](HOW_IT_WORKS.md#how-the-server-gets-its-name)
has the whole order and what each line of the dialog can be trusted for.

### `refuse`: which requests are refused

| Value | The request is refused when |
|---|---|
| `no-dialog` | the touch dialog should be shown and cannot be. The key may already blink by then. Do not touch it. On by default. |
| `unknown-data` | the data to sign is neither an SSH login nor a signature made by `ssh-keygen -Y sign`. |
| `host-mismatch` | the server of a login cannot be determined. Either the client announced one session and signs another, or a forwarded agent relays a login whose signed data does not name the server. An old `ssh` on the host in the middle does that. |
| `no-touch` | the key can sign without a touch: its slot has the touch policy `never` or `cached`. Such a key is not listed either. See [Leave such keys out](#leave-such-keys-out). |

`refuse = []` lets every request through to the key. The warning in the
dialog is then the only notice you get.

### `dialog.command`: your own touch dialog

- The program is started when the key begins to wait for a touch. It is
  killed when the wait is over.
- It must stay alive while it shows the dialog. It must exit by itself only
  when the user dismisses it. That exit means "cancel".
- `{title}` and `{text}` in its arguments are replaced. The same values are
  in its environment as `YKH_TITLE` and `YKH_TEXT`. The mark is in
  `YKH_MARK`, and the language of the text is in `YKH_LANG`.
- To count the time down as the built-in dialog does, read two more
  variables, both in milliseconds. `YKH_TOUCH_TOTAL_MS` is how long the key
  waits for the touch in all, for example `15000`. `YKH_TOUCH_LEFT_MS` is
  how much of that is left when your program starts, for example `14900`.
  The text says the whole time too ("About 15 s to touch").
- If the program cannot be started, or fails at start twice in a row, the
  request is refused and the log says why. Without `no-dialog` in `refuse`,
  the signature goes on with no dialog instead.
- An empty `command` is not a failed dialog. It means that you want no
  dialog, and none is required.

## Limitations

- **Key types:** RSA 1024/2048 and ECDSA P-256/P-384. Ed25519 and RSA
  3072/4096 need a YubiKey with firmware 5.7 or newer: older firmware cannot
  hold such keys.
- **An Ed25519 key signs at most 3062 bytes.** The YubiKey signs the message
  itself with such a key, not a digest of it, and takes no more. A login
  and `ssh-keygen -Y sign` are far below that. A longer request is refused
  before the PIN is asked for.
- **RSA signatures:** `rsa-sha2-256` and `rsa-sha2-512` only. No SHA-1.
- **Certificates:** only the files `~/.ssh/*-cert.pub` are looked at, see
  [Certificates](#certificates). `ssh-add` cannot hand a certificate for a
  YubiKey key to yubihelper.
- **YubiKey 5 or newer.** The serial number is read with a command that
  older firmware does not have.
- **The built-in dialogs are ordinary windows.** Another program can imitate
  them or cover them. The prompt of `pinentry-gnome3` is different: it
  belongs to the desktop shell. Set `pin = "pinentry"` to have the PIN asked
  that way.
- **A login over `ssh` to the machine with the YubiKey may not reach the
  key.** On Ubuntu `pcscd` lets in only the user of the local graphical
  session, by a rule of polkit. yubihelper then says `Access was denied
  because of a security violation`. Run yubihelper in the graphical session.
- **Where the dialogs were tried:** in a real window on X11 and on GNOME
  with Wayland, and nowhere else. The window is created with the size that
  its text needs. The buttons stay at its bottom edge, whatever size the
  window system gives it. The window has no frame from the window system:
  the dialog draws its own title bar, with only a close button.
- **Emoji** are in colour when the system has the Noto Color Emoji font.
  Otherwise they are in one colour, from the font that comes with the
  program.
- **macOS.** Linux is where yubihelper is used daily. On macOS it was tried
  by hand with a YubiKey and works. The test suite passes in GitHub Actions,
  except `tests/cli.rs` and `tests/process.rs`, which are for Linux only.
  The socket on macOS is `~/.yubihelper/agent.sock`. On macOS the process is
  not protected from being traced by the same user.
