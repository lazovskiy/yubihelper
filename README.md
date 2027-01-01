# yubihelper

**An SSH agent for YubiKey. You approve a login by touching the key, and a
dialog tells you what you are approving.**

![The touch dialog: a mark of three emoji, who asks, where the login goes, which key](assets/dialog.png)

Touch the key and you are logged in. The dialog closes by itself. Its only
button is "Cancel": there is nothing to click to approve. Malware can click a
button. It cannot touch your key.

## Why use it

- **One touch per login.** With `ssh-add -c -s libykcs11.so` you click in
  askpass and then touch the key. Through a jump host you do both twice. Here
  the touch is the approval.
- **You see who asks and where the login goes.** The dialog shows the program
  that asks, its parent programs, the user name and the server. The server
  name comes from the data that is signed and from your `known_hosts`. It
  does not come from a command line, which any program can fake. For a jump
  host, the dialog also says where the client goes on to. For Git, it says
  whether it is a fetch or a push and names the repository.
- **You see how much time is left to touch.** The dialog counts the seconds
  down.
- **You can tell your `ssh` from another one.** `ssh` prints three emoji in
  your terminal. The dialog for that same `ssh` shows the same three.
- **Agent forwarding works, and you do not have to trust the host in the
  middle.** The dialog says that the request was relayed. It names the
  destination only when the signed data contains it.
- **Your other keys keep working.** `ssh` talks to one agent only. yubihelper
  also offers the keys from the agent of your desktop, sends `ssh-add` on to
  that agent, and asks you before each use of such a key.
- **One file, nothing else to install.** The dialogs are built in. You need
  no askpass, no pinentry and no PKCS#11 module. The dialogs are in English,
  Russian and Finnish.
- **It starts like `ssh-agent`.** `eval $(yubihelper agent)`, with the
  options you know: `-a`, `-D`, `-k`, `-t`. Starting it twice does no harm.
- **Several YubiKeys, with names you choose.** Every YubiKey that is plugged
  in is used, each with a PIN of its own. In the PIN dialog you can give a
  YubiKey and each of its keys a short alias, and see `work: prod` instead
  of `YubiKey #12345678 PIV 9a`.
- **It is careful with the PIN.** The PIN goes only to the key you typed it
  for. It is wiped from memory after eight hours, and as soon as you pull the
  YubiKey out. On Linux it is also wiped when you lock the screen or the
  computer goes to sleep, and a request that waits for a PIN or a touch at
  that moment is refused. If the dialog cannot be shown, the agent refuses
  to sign.

Your keys stay where they are: the same PIV slots on the YubiKey, the same
public keys on the servers.

## Install

You need a YubiKey 5 with an SSH key in a PIV slot. The binaries are on the
[releases page](https://github.com/lazovskiy/yubihelper/releases). Each one
has its sha256 next to it.

### Linux (x86-64)

```sh
curl -LO https://github.com/lazovskiy/yubihelper/releases/latest/download/yubihelper-x86_64-linux
install -Dm755 yubihelper-x86_64-linux ~/.local/bin/yubihelper
```

The binary runs on any distribution with glibc 2.17 or newer. It needs:

- `pcscd` running (`sudo apt install pcscd`);
- a graphical session, Wayland or X11. On X11 the dialogs also need the
  library `libxkbcommon-x11` (`sudo apt install libxkbcommon-x11-0`).

If the `pcscd` of your distribution refuses the binary, [build from
source](BUILDING.md).

### macOS (Apple silicon and Intel, macOS 11 or newer)

```sh
curl -LO https://github.com/lazovskiy/yubihelper/releases/latest/download/yubihelper-universal-macos
sudo mkdir -p /usr/local/bin
sudo install -m755 yubihelper-universal-macos /usr/local/bin/yubihelper
```

You need nothing else: smart card support is part of macOS. The binary is
not signed by Apple, so macOS blocks a copy that you download with a browser.
`curl` does not have this problem. To unblock a copy from a browser:

```sh
xattr -d com.apple.quarantine yubihelper-universal-macos
```

## Set up

**1. Check that yubihelper sees the key.** This command prints the public
keys in the format of `authorized_keys`:

```
$ yubihelper keys
# slot 9a: touch always, PIN once
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAA... YubiKey #12345678 PIV 9a
```

**2. Start the agent.** There are two ways.

*On a Linux desktop with systemd*, let yubihelper set itself up. It becomes
the SSH agent of the whole session, for terminals and for graphical
programs:

```
$ yubihelper install            # says what it found and what it would do
$ yubihelper install --apply    # does it
```

The first command changes nothing. Read what it prints, then run the second
one and restart the computer. You can skip step 3. See [Set up the whole
session](USAGE.md#set-up-the-whole-session-yubihelper-install).

*Anywhere else*, add this line to `~/.bashrc` or `~/.zshrc`. The first shell
starts the agent. Every later shell finds the running one.

```sh
eval $(yubihelper agent)
```

Does your profile also start another agent, such as `ssh-agent` or keychain?
Then put this line after that one. See [Your profile starts an agent
too](USAGE.md#your-profile-starts-an-agent-too).

**3. Tell `ssh` to use it.** Add this to `~/.ssh/config`. It works whatever
other agent your desktop runs, and the keys in that agent stay usable. See
[Keys that are not on the
YubiKey](USAGE.md#keys-that-are-not-on-the-yubikey).

```
Host *
    # Linux
    IdentityAgent ${XDG_RUNTIME_DIR}/yubihelper/agent.sock
    # macOS
    # IdentityAgent ~/.yubihelper/agent.sock

# Optional. Put it at the very end of the file: it turns on the emoji mark.
Match exec "yubihelper tag %h"
```

**4. Log in.**

```
$ ssh db
yubihelper: 🐢 🍌 🔑  db.example.com
```

A dialog with the same three emoji appears. Read it, then touch the key.

## Good to know

- **The key enforces the touch, not the agent.** Generate the key with touch
  policy `always`. A key with policy `never` or `cached` can sign without a
  touch, with any agent. yubihelper asks you before such a key signs, until
  you tick "I accept the risk, don't ask me again for 14 days". See
  [Keys that sign without a touch](USAGE.md#keys-that-sign-without-a-touch).
- **You cannot interrupt a key that waits for a touch.** After "Cancel" the
  client is refused at once, but the key stays busy for about 15 seconds.
  A request that comes meanwhile waits, and a window says so.
- **Supported keys on the YubiKey:** RSA 1024/2048 and ECDSA P-256/P-384.
  With firmware 5.7 or newer also Ed25519 and RSA 3072/4096.
- **SSH user certificates work.** Put the certificate of a YubiKey key in
  `~/.ssh` as `NAME-cert.pub`, and yubihelper offers it. The dialog says how
  long the certificate is still good for, and a window tells you when it has
  expired. See [Certificates](USAGE.md#certificates).
- **A key from another agent is approved with a click**, "OK" or "Cancel",
  because there is nothing to touch. yubihelper asks only about requests that
  pass through it. A program on your machine can still connect to the other
  agent directly. To close that gap, make the other agent ask as well, with
  yubihelper as its askpass. See [Make the other agent ask
  too](USAGE.md#make-the-other-agent-ask-too).
- **The dialog informs you. It does not authorise anything.** If the key
  blinks and you see no dialog, do not touch it.

## More

- [USAGE.md](USAGE.md): agent options, `yubihelper install`, keys that are
  not on the YubiKey, the configuration file, marks, languages, limitations.
- [HOW_IT_WORKS.md](HOW_IT_WORKS.md): what happens to a request, the security
  model, why a touch wait cannot be cancelled.
- [BUILDING.md](BUILDING.md): building from source, the portable Docker
  build, macOS, tests.

MIT licence.
