# yubihelper

**An SSH agent for YubiKey that asks for a touch, not a click, and tells you
what you are approving.**

![The touch dialog: a mark of three emoji, who asks, where the login goes, which key](assets/dialog.png)

Touch the key and you are in; the dialog closes by itself. The only button is
"Cancel". There is nothing to click to approve: a click can be made by
malware, a touch cannot.

## Why

- **One touch per login.** `ssh-add -c -s libykcs11.so` takes a click in
  askpass and then a touch, twice through a jump host. Here the touch is the
  confirmation.
- **You see who asks and where it goes.** The process and its parents, the
  user and the server. The server is taken from the data being signed and
  your `known_hosts`, not from a command line anyone can make up.
- **You can tell your `ssh` from someone else's.** `ssh` prints three emoji
  in the terminal, and the dialog of that very `ssh` shows the same three.
- **Works with a forwarded agent, without trusting the host in the middle.**
  The dialog says the request was relayed and names the destination only when
  the signature itself carries it.
- **Your other keys keep working.** `ssh` talks to one agent. The keys in the
  agent of your desktop are offered after those of the YubiKey, `ssh-add`
  goes on to that agent, and each use of such a key is asked about with the
  same "who" and "where".
- **One file, nothing to install around it.** The dialogs are built in: no
  askpass, no pinentry, no PKCS#11 module. English, Russian and Finnish.
- **Starts like `ssh-agent`.** `eval $(yubihelper agent)`, the options you
  know (`-a`, `-D`, `-k`, `-t`), and starting it twice is harmless.
- **Careful with the PIN.** It goes only to the key it was typed for, is
  wiped from memory after eight hours, and the agent refuses to sign when it
  could not show you the dialog.

Your keys stay where they are: the same PIV slots, the same public keys on
the servers.

## Install

You need a YubiKey 5 with an SSH key in a PIV slot. The binaries are on the
[releases page](https://github.com/lazovskiy/yubihelper/releases), each with
its sha256 next to it.

### Linux (x86-64)

```sh
curl -LO https://github.com/lazovskiy/yubihelper/releases/latest/download/yubihelper-x86_64-linux
install -Dm755 yubihelper-x86_64-linux ~/.local/bin/yubihelper
```

The binary runs on any distribution with glibc 2.17 or newer. It needs
`pcscd` running (`sudo apt install pcscd`) and a graphical session, Wayland or
X11. If `pcscd` of your distribution refuses it, [build from
source](BUILDING.md).

### macOS (Apple silicon and Intel, macOS 11+)

```sh
curl -LO https://github.com/lazovskiy/yubihelper/releases/latest/download/yubihelper-universal-macos
sudo mkdir -p /usr/local/bin
sudo install -m755 yubihelper-universal-macos /usr/local/bin/yubihelper
```

Nothing else is needed: smart card support is part of macOS. The binary is
not signed by Apple, so a copy downloaded with a browser is blocked; `curl`
avoids that, and for a blocked copy this helps:

```sh
xattr -d com.apple.quarantine yubihelper-universal-macos
```

## Set up

**1. Check that the key is seen.** This prints the public keys, in the form
`authorized_keys` takes:

```sh
yubihelper keys
```

**2. Start the agent.** Put this line into `~/.bashrc` or `~/.zshrc`; it
starts the agent once and finds the running one afterwards:

```sh
eval $(yubihelper agent)
```

If the profile starts another agent as well, `ssh-agent` or keychain, put
this line after that one, see
[USAGE.md](USAGE.md#an-agent-started-from-the-shell-profile).

On Linux it can run as a service of the graphical session instead, see
[USAGE.md](USAGE.md#running-the-agent). On GNOME and other Wayland desktops,
`yubihelper desktop-entry` gives the dialogs their icon in the dock.

**3. Point `ssh` at it** in `~/.ssh/config`, whatever other agent the desktop
runs. The keys of that agent stay in use, see
[USAGE.md](USAGE.md#keys-of-another-agent):

```
Host *
    # Linux
    IdentityAgent ${XDG_RUNTIME_DIR}/yubihelper/agent.sock
    # macOS
    # IdentityAgent ~/.yubihelper/agent.sock

# Optional, at the very end of the file: the emoji mark.
Match exec "yubihelper tag %h"
```

**4. Log in.**

```
$ ssh db
yubihelper: 🐢 🍌 🔑  db.example.com
```

The dialog with the same three emoji appears; read it and touch the key.

## Good to know

- **The touch is enforced by the key, not by the agent.** Generate the key
  with touch policy `always`; a key with policy `never` signs without a touch
  under any agent.
- **A touch wait cannot be interrupted.** After "Cancel" the client is refused
  at once, but the key stays busy for about 15 seconds.
- **Keys on the YubiKey:** RSA 1024/2048 and ECDSA P-256/P-384. No Ed25519, no
  RSA 3072/4096, no SSH user certificates.
- **A key of another agent is asked about with a click**, "OK" or "Cancel":
  there is nothing to touch. The question covers what comes through
  yubihelper; a program of yours can go to that agent directly, unless the
  agent itself asks about the key and yubihelper is [its
  askpass](USAGE.md#a-key-its-own-agent-asks-about).
- **The dialog informs, it does not authorise.** If the key blinks and there
  is no dialog, do not touch it.

## More

- [USAGE.md](USAGE.md): options of the agent, keys of another agent, the
  configuration file, marks, languages, limitations.
- [HOW_IT_WORKS.md](HOW_IT_WORKS.md): what happens to a request, the security
  model, why a touch wait cannot be cancelled.
- [BUILDING.md](BUILDING.md): building from source, the portable Docker
  build, macOS, tests.

MIT licence.
