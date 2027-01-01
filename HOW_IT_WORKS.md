# How yubihelper works

What the agent does with a request, what it protects you from, and what it
does not. To install and use it, see the [README](README.md).

## A login, step by step

This is what happens when you run `ssh db` and your key is on the YubiKey.

1. **`ssh` connects to the agent socket.** It tells the agent about its
   session with the `session-bind@openssh.com` message, and asks for the
   list of keys.
2. **`ssh` asks for a signature** with one of the keys.
3. **yubihelper works out "who".** It asks the operating system which
   process is on the other end of the socket, and walks up to its parents.
4. **yubihelper works out "where".** It takes the user and the server from
   the data to sign and from the session message, never from the command
   line. The signature is valid only for that user and that server.
5. **If the PIN is not in memory, yubihelper asks for it.**
6. **The key starts to wait for a touch, and the touch dialog appears.**
7. **You touch the key.** The signature goes to `ssh`, and the dialog
   closes.

The dialog for that login:

```
Touch the key YubiKey #12345678 to sign.
About 15 s to touch. After "Cancel" the key stays busy until that time runs out.

Mark:  🐢 🍌 🔑
Who:   ssh db (pid 41202)
       ← bash (pid 40977)
Where: root@db.example.com
Key:   YubiKey #12345678 PIV 9a (SHA256:Zk3vQ0...)
```

The built-in dialog counts the time down. The second line becomes
"9 s left to touch. ...", and a bar under the title gets shorter. The
15 seconds are what yubihelper knows about the key, not a promise: when a key
gives up earlier or later, yubihelper notes the real time for the next
request.

A request ends in one of three ways: you touch the key, you dismiss the
dialog, or the client goes away (Ctrl-C in `ssh`). In the last two cases the
client is refused at once.

Read the dialog before you touch the key. If the key blinks and there is no
dialog, do not touch it: some program is using the key behind the agent's
back.

## The details

### How the server gets its name

yubihelper has the host key of the server from the session. It looks that
key up in `known_hosts` to find the name.

- **`HashKnownHosts yes`.** The names in the file are hashed, and a hash
  cannot be turned back into a name. yubihelper can only try names and see
  which one gives the hash. It tries, in this order:

  1. the hosts on the command line of the client, `ssh host -p 2222`
     included;
  2. every host your `ssh_config` has a `Host` line for, with its
     `HostName`, `HostKeyAlias` and `Port`;
  3. what `ssh -G` says about the hosts on the command line.

  A name that fits no hash is never shown, so a wrong guess does no harm.
  If nothing fits, the dialog says `<name hidden by a hash>`.
- **The alias from your `ssh_config`.** `known_hosts` has the address the
  connection goes to, not the name you type. When your `ssh_config` gives
  that address a name, the dialog shows both:

  ```
  # ~/.ssh/config
  Host prod-app
      HostName 10.12.0.109
      Port 2222
  ```

  ```
  Where: root@prod-app ([10.12.0.109]:2222)
  ```

  The address is what the host key confirms. The alias is what your own
  file calls it.
- **Behind a jump host.** `ssh -J bastion db` logs in twice: first to
  `bastion`, then through it to `db`. The dialog for `bastion` says where
  the client goes from there:

  ```
  Who:   ssh -W [db]:22 bastion (pid 41210)
         ← ssh -J bastion db (pid 41202)
         ← bash (pid 40977)
  Where: alice@bastion.example.com
         host key SHA256:Zk3vQ0... is in known_hosts
         then on to: db
  ```

  With two jump hosts, `ssh -J a,b db`, the dialog for `a` says
  `then on to: b → db`, and the dialog for `b` says `then on to: db`. The
  dialog for `db` itself has no such line.

  A host that you name by an alias of `ssh_config` is shown with its
  address: `then on to: b (10.0.0.2) → db (10.0.0.3)`.

  This line is read from the command lines of the `ssh` processes, the same
  ones the dialog shows under "Who". No signature confirms it. Trust it as
  much as you trust the "Who" lines.
- **A login of Git.** `git fetch`, `git pull`, `git clone` and `git push`
  log in with `ssh` and give the server a command. The dialog says what Git
  does there and with which repository:

  ```
  Who:   ssh git@github.com git-receive-pack 'team/app.git' (pid 41210)
         ← git push origin main (pid 41202)
         ← bash (pid 40977)
  Where: git@github.com
         host key SHA256:Zk3vQ0... is in known_hosts
         git: push to team/app.git
  ```

  | Command for the server | Line in the dialog | Which `git` commands |
  |---|---|---|
  | `git-upload-pack` | `git: fetch from team/app.git` | `fetch`, `pull`, `clone`, `ls-remote` |
  | `git-receive-pack` | `git: push to team/app.git` | `push` |
  | `git-upload-archive` | `git: archive of team/app.git` | `archive --remote` |

  This line is read from the command line of `ssh`, like "then on to". No
  signature confirms it.
- **A server with a host certificate.** The name comes from the principals
  of the certificate. The certificate must be valid, and its authority must
  be a `@cert-authority` line in `known_hosts`. Only the principals that the
  hosts of that line cover are shown.
- **A certificate that fails the check** is set aside. The key inside it is
  looked up like any other host key. `ssh` does the same.
- **A key withdrawn by a `@revoked` line**, of a host or of an authority,
  names nothing. The dialog says that it is revoked.

### A forwarded agent

With agent forwarding, the host in the middle relays the requests. The
dialog says so. It names the destination only when the signed data itself
contains the host key. What the relaying host only claims is not shown.

### The YubiKey and the PIN

- **No middle layers.** yubihelper talks to the PIV applet of the YubiKey
  directly over PC/SC. `ssh-agent` and `libykcs11` take no part in a
  signature made by the YubiKey.
- **One transaction.** The device is opened for each operation. The PIN
  check and the signature are one PC/SC transaction, and it ends with a card
  reset. No other program can use the key between the two, and the verified
  PIN does not stay on the card.
- **The right device only.** The PIN is sent only to the device whose serial
  number it was typed for. With several YubiKeys each has a PIN of its own.
- **The PIN in memory.** The PIN stays in the agent's memory for
  `pin_cache_ttl`, eight hours by default. Then it is wiped, whether or not
  anything asks for it. The time counts from when you typed the PIN, and it
  keeps counting while the machine sleeps. After a night with the lid
  closed, the PIN is gone.
- **Protection of that memory.** The process allows no core files. On Linux
  other processes of the same user cannot trace it or read its memory. The
  memory is not locked against swapping.

### Keys of another agent

What is not about the YubiKey goes to [the other
agent](USAGE.md#keys-that-are-not-on-the-yubikey).

- **Messages are passed on unread.** yubihelper tells the kind of a message
  by its first byte. A message that is not for yubihelper is not decoded. It
  is written to the other agent from the buffer it arrived in, and then the
  buffer is wiped. A private key on its way from `ssh-add` is such a
  message.
- **One connection per client.** Each client gets its own connection to the
  other agent. It is opened when the client first needs it. This way the
  other agent keeps what the client announced, such as the session of an
  `ssh`, together with that connection.
- **Two seconds for quick answers.** The list of keys and a session
  announcement get two seconds. If the other agent does not answer in that
  time, it is left out for that client, and the client gets the YubiKey keys
  alone.
- **No time limit for a signature.** The other agent is asked first, and
  yubihelper waits as long as it takes: that agent may be asking its user.
  Then yubihelper asks you. You press "OK" and the client gets the
  signature. Otherwise the signature is thrown away. If the client goes
  away, its connection to the other agent is closed.

### When the other agent asks through `yubihelper-askpass`

See [Make the other agent ask too](USAGE.md#make-the-other-agent-ask-too)
for the setup. The steps for one signature:

1. A client asks yubihelper for a signature with a key of the other agent.
2. yubihelper prepares the dialog for this request and keeps it, filed
   under the fingerprint of the key. It passes the request on.
3. The other agent (`ssh-agent`) wants your approval. It runs
   `yubihelper-askpass` and tells it the key.
4. `yubihelper-askpass` asks yubihelper for the dialog kept for that key,
   with the `askpass@yubihelper` message, and shows it.
5. You press "OK". The other agent signs.
6. yubihelper sees that the dialog of this request was taken. The other
   agent signed, so your answer was yes. It does not ask a second time.

Two more rules:

- **A question about a key that no request waits for** is about a program
  that went to the other agent directly. The dialog says so.
- **Who may take a dialog.** yubihelper hands the dialog only to a process
  that runs the same file as yubihelper itself. It does not hand it over a
  connection where `ssh` has announced a session. So a host that uses your
  forwarded agent cannot take the dialog of its own request and leave you
  unasked.

## Security model

### What yubihelper guarantees, whoever asks

- **The private key stays on the YubiKey.** The PIN goes only to the device
  whose serial number it was typed for, in one PC/SC transaction with the
  signature. The card is reset after that.
- **Only your user, and root, can talk to the agent.** yubihelper asks the
  kernel who connected. It does not rely on the permissions of the socket
  file.
- **A signature for an abandoned request is thrown away.** That is a request
  you cancelled, one whose client went away, or one that was waiting when
  the screen was locked or the computer went to sleep (Linux). This holds
  even if the key is touched afterwards.
- **No dialog, no signature.** If the touch dialog should be shown and
  cannot be, the signature is not handed out, unless you change the
  [policy](USAGE.md#configuration).
- **The client cannot change the dialog.** What the client sends, command
  lines and user names included, cannot add lines to the dialog or push its
  text off the screen. The name that a key of the other agent was added with
  cannot do that either.
- **yubihelper keeps no private key.** The keys of the other agent stay with
  that agent.

### What it does not guarantee

- **The key decides whether a signature needs a touch, not the agent.** A
  key generated with touch policy `never` signs for any process of yours,
  with no touch, under any agent. With policy `cached`, the key signs
  without a touch for 15 seconds after one. yubihelper asks you before such
  a key signs, until you say in that dialog that you accept the risk. See
  [Keys that sign without a touch](USAGE.md#keys-that-sign-without-a-touch).
  Your answer is kept as a signature made by that key, with an end date
  in it, so a program that can only write your files cannot give it for
  you. The question itself is a window: a program that can click in it
  gets past it. So does a program that knows the PIN, and it needs no
  agent for that. To offer only the keys you mean to offer, list their
  slots in `slots`, or put `no-touch` into `refuse`.
- **The dialog informs you. It does not authorise anything.** Another
  program of yours can draw a window over it, or a window that looks like
  it. "Who" is what the operating system says about the asking process, and
  a process chooses its own command line. "Where" is as good as your
  `known_hosts`, and the alias next to an address is as good as your
  `ssh_config`. The lines "then on to" and "git:" are the client's own
  word.
- **The PIN is in the agent's memory** while it is remembered, and that
  memory can be swapped out. On Linux other processes of yours cannot read
  it. Root can.
- **Malware that already runs as you** can ask for a signature at the moment
  you expect a dialog.
  [Marks](USAGE.md#marks-which-ssh-is-this-dialog-for) make that harder, not
  impossible.
- **A key of the other agent is guarded by that agent.** It needs no touch.
  You approve its use with a click. And yubihelper asks only about requests
  that pass through it: a program of yours can connect to the other agent
  directly. Only a limit that the other agent enforces, such as
  `ssh-add -c`, holds for every client.
- **The other agent asks about a key, not about a request.** yubihelper
  shows the details of the request that it passed on for that key. It cannot
  prove that this is the request the other agent asks about. A program that
  asks the other agent directly, just before your `ssh`, gets its question
  shown with the details of your request. The question about your request
  follows, marked as one for a key that is used directly.
- **A program of yours can run `yubihelper-askpass` itself.** This way it
  can take the dialog of its own request for a key added without `-c`. That
  is the same program that can go to the other agent directly.

## Cancelling a touch wait

The host cannot interrupt a key that waits for a touch. So cancelling is
soft:

- the client is refused at once;
- the key keeps blinking until its own timeout;
- a signature made by a late touch is thrown away;
- the next request waits for that timeout. While it waits, a window says
  that the key is still busy and for about how long, and tells you not to
  touch the key. When the key is free, the window goes and the request goes
  on. If you close the window, the request that waits is given up.

```
The key YubiKey #12345678 is still busy with a request that was cancelled. Do not touch it.
This request goes on when the key is free, in about 12 s.

Who:   ssh db (pid 41202)
       ← bash (pid 40977)
Where: alice@db.example.com
```

The dialog shows the timeout. The key does not report it. So the agent
starts with the 15 seconds that Yubico documents, and replaces them with
what it measures the first time a request is left untouched.

This was measured with `yubihelper probe cancel --strategy <name>` on a
YubiKey 5 with firmware 5.8.0 (Ubuntu 26.04, pcsc-lite). Each run starts a
signature, lets the key blink for three seconds, and applies one strategy:

| Strategy | Result |
|---|---|
| `none` | The key gives up by itself after 14.4 s. |
| `pcsc-reset`: reset the card through a second PC/SC connection | Every call queues behind the pending command and returns only after the timeout. |
| `kill`: sign in a child process and kill it | The key keeps blinking. |
| `hid-poke`: CTAPHID packets to the FIDO interface | The interface answers. The PIV applet does not react. |
| USB device reset | The pending command fails after 1.2 s, the key keeps blinking, and `pcscd` loses the card until the key is plugged in again. |

The USB reset was removed from the code after that run. The other
strategies are harmless. They stay in `probe`, for checking another key or
firmware.
