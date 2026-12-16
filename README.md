# GhostLink

Serverless, end-to-end encrypted peer-to-peer messenger for your own devices,
written in Go. No accounts, no relay servers: devices pair once by comparing a
few words, then talk directly over QUIC. Chat, send files and folders, and
share the clipboard between your Linux, macOS and Windows machines.

> **Status: early development.** Everything below works on a local network,
> and CI tests it on Linux, macOS and Windows. Connecting over the internet
> (STUN and NAT hole punching) is new and has not been tried across real
> networks yet; two devices that are both behind strict NATs may not reach
> each other (see [the roadmap](docs/ROADMAP.md)). The cryptography has not
> been independently audited. Do not rely on it for anything sensitive yet.

**Contents:**
[What it does](#what-it-does) ·
[Install: Linux](#linux) · [macOS](#macos) · [Windows](#windows) ·
[Getting started](#getting-started) ·
[Using the terminal UI](#using-the-terminal-ui) ·
[Commands](#commands) · [Configuration](#configuration) ·
[Security](#security) · [Development](#development) · [License](#license)

## What it does

- **Pairing**: one device shows an invite (text and QR code); the other
  connects to it, and both screens show the same four words. Nothing but the
  handshake is exchanged until both people confirm the words match.
- **Chat**: messages are saved immediately and delivered when the other
  device is reachable, even after it was offline or restarted, with
  pending → sent → delivered status.
- **Files and folders**: offers wait until the receiver accepts (or are
  accepted automatically if you configure it). Interrupted transfers resume,
  every file is checked against a hash before it is saved, nothing is ever
  overwritten, and received data cannot land outside the downloads folder.
- **Clipboard sync** (off until you turn it on): text and PNG images copied
  on one device appear on the others. Items a password manager marks as
  secret are never sent, and clipboard contents are never logged.
- **Finding each other**: paired devices rediscover each other on the local
  network (mDNS) and over the internet (STUN), and reconnect on their own.

GhostLink is one program, `ghostlink`, used in two ways:

- **`ghostlink daemon`** is the background service. It holds the keys and
  keeps connections open. Leave it running.
- **Everything else** (`ghostlink tui`, `ghostlink msg`, `ghostlink send`, …)
  is a client that talks to the running daemon over a local socket only your
  user can reach.

---

## Install

On Linux and Windows an install script does everything below for you. It
downloads the latest release and checks it against the release's SHA-256
checksums; until the first release is published it builds from source,
which needs **Go 1.27.5 or newer** and Git. Release binaries need no Go and
no other runtime.

The scripts never touch your identity, chats or received files, also not
when uninstalling.

### Linux

**Quick install:**

```sh
curl -fsSL https://raw.githubusercontent.com/Hamonn/ghostlink/main/scripts/install.sh | sh
```

This puts `ghostlink` in `~/.local/bin`. Options go after `sh -s --`, for
example `… | sh -s -- --service` to also start the daemon at login:

| Option | Effect |
|---|---|
| `--service` | Start the daemon at login (systemd user service) |
| `--prefix DIR` | Install into `DIR` instead of `~/.local/bin` |
| `--version vX.Y.Z` | Install that release instead of the latest |
| `--source` | Build from source even if a release exists |
| `--uninstall` | Remove the program and the service |

From a checkout, run `sh scripts/install.sh [options]` instead. Re-running
the script upgrades GhostLink.

**Or build and install by hand:**

```sh
git clone https://github.com/Hamonn/ghostlink.git
cd ghostlink
go build -o ~/.local/bin/ghostlink ./cmd/ghostlink
ghostlink --help                 # check that ~/.local/bin is on your PATH
```

If your shell cannot find `ghostlink`, add `~/.local/bin` to `PATH` (fish:
`fish_add_path ~/.local/bin`; bash/zsh: `export PATH="$HOME/.local/bin:$PATH"`
in your shell's rc file).

**Run the daemon** in a terminal you leave open:

```sh
ghostlink init                   # once: create the identity, choose a passphrase
ghostlink daemon --unlock        # run the node; asks for the passphrase
```

**Start it at login (systemd):** the daemon then starts locked, and you
unlock it once per login.

```sh
install -Dm644 contrib/systemd/ghostlink.service ~/.config/systemd/user/ghostlink.service
systemctl --user enable --now ghostlink
ghostlink unlock
journalctl --user -u ghostlink -f   # logs
```

**Clipboard:**
- Wayland (GNOME, KDE Plasma, Sway, Hyprland, …): install `wl-clipboard`
  (`sudo pacman -S wl-clipboard`, `sudo apt install wl-clipboard`,
  `sudo dnf install wl-clipboard`).
- X11: works out of the box (it uses `libX11`, present on any X11 desktop).
- Without a graphical session (a server over SSH) clipboard sync is simply
  unavailable; everything else works.

**Firewall:** GhostLink uses UDP on a random port. If you run a firewall
(ufw, firewalld), pick a fixed port with `listen_addr: "0.0.0.0:47000"` in
the config and allow it, plus mDNS for discovery:

```sh
sudo ufw allow 47000/udp
sudo ufw allow 5353/udp
```

**Files:** config in `~/.config/ghostlink/`, keys and database in
`~/.local/share/ghostlink/`, the socket in `$XDG_RUNTIME_DIR/ghostlink/`,
received files in `~/Downloads/GhostLink/`.

### macOS

**Build and install** (with Go from [go.dev/dl](https://go.dev/dl/) or
`brew install go`):

```sh
git clone https://github.com/Hamonn/ghostlink.git
cd ghostlink
go build -o ghostlink ./cmd/ghostlink
sudo mkdir -p /usr/local/bin
sudo mv ghostlink /usr/local/bin/
ghostlink --help
```

A binary downloaded from a release (rather than built yourself) is blocked
by Gatekeeper because it is not signed. Allow it once with
`xattr -d com.apple.quarantine /usr/local/bin/ghostlink`.

**Run the daemon** in a Terminal window you leave open:

```sh
ghostlink init                   # once: create the identity, choose a passphrase
ghostlink daemon --unlock
```

**Network permissions:** the first time, macOS may ask whether your terminal
app (Terminal, iTerm2, …) may *find devices on the local network* and whether
`ghostlink` may *accept incoming network connections*. Allow both, or devices
will not find each other on the LAN. You can change this later in
System Settings → Privacy & Security → Local Network, and in
System Settings → Network → Firewall.

**Start it at login (launchd):** edit the two paths marked in
`contrib/launchd/com.github.hamonn.ghostlink.plist` (the binary, and your
user name in the log path), then:

```sh
cp contrib/launchd/com.github.hamonn.ghostlink.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.github.hamonn.ghostlink.plist
ghostlink unlock                 # the daemon starts locked
```

**Clipboard:** works out of the box (text and images).

**Files:** config, keys, database and socket in
`~/Library/Application Support/ghostlink/`, received files in
`~/Downloads/GhostLink/`.

### Windows

Windows 10 (version 1803 or later) or Windows 11. Use **Windows Terminal**
(preinstalled on Windows 11) for the terminal UI: the old console host
draws its borders and arrows poorly.

**Quick install** in PowerShell (no administrator rights needed):

```powershell
irm https://raw.githubusercontent.com/Hamonn/ghostlink/main/scripts/install.ps1 | iex
```

This puts `ghostlink.exe` in `%LOCALAPPDATA%\Programs\ghostlink` and adds that
folder to your `PATH` (open a new terminal afterwards). To pass options, use
this form instead, for example to also start the daemon at logon:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Hamonn/ghostlink/main/scripts/install.ps1))) -Startup
```

| Option | Effect |
|---|---|
| `-Startup` | Start the daemon at logon (hidden Scheduled Task, not elevated) |
| `-InstallDir DIR` | Install into `DIR` instead |
| `-Version vX.Y.Z` | Install that release instead of the latest |
| `-Source` | Build from source even if a release exists |
| `-Uninstall` | Remove the program, the logon task and the `PATH` entry |

From a checkout, run
`powershell -ExecutionPolicy Bypass -File scripts\install.ps1 [options]`.
Re-running the script upgrades GhostLink, also while the daemon is running
(the new version is used after a restart).

**Or build and install by hand** in PowerShell (with Go from
[go.dev/dl](https://go.dev/dl/) or `winget install GoLang.Go`, and Git from
`winget install Git.Git`):

```powershell
git clone https://github.com/Hamonn/ghostlink.git
cd ghostlink
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\Programs\ghostlink" | Out-Null
go build -o "$env:LOCALAPPDATA\Programs\ghostlink\ghostlink.exe" ./cmd/ghostlink
```

Put that folder on your `PATH` once, then open a new terminal:

```powershell
[Environment]::SetEnvironmentVariable("Path",
  [Environment]::GetEnvironmentVariable("Path", "User") + ";$env:LOCALAPPDATA\Programs\ghostlink", "User")
```

**Run the daemon** in a terminal tab you leave open:

```powershell
ghostlink init                   # once: create the identity, choose a passphrase
ghostlink daemon --unlock
```

**Firewall:** the first time the daemon starts, Windows Defender Firewall
asks whether `ghostlink.exe` may communicate. Allow it on **private**
networks (home, work). Without that, other devices cannot connect to this
one. To change it later: Windows Security → Firewall & network protection →
Allow an app through firewall.

**Start it at login:** a script registers a Scheduled Task that runs the
daemon hidden, with your normal (not administrator) rights:

```powershell
powershell -ExecutionPolicy Bypass -File contrib\windows\install-startup.ps1
ghostlink unlock                 # the daemon starts locked
```

Remove it with `Unregister-ScheduledTask -TaskName GhostLink -Confirm:$false`.

**Clipboard:** works out of the box (text and images).

**Files:** config, keys, database and socket in
`%APPDATA%\ghostlink\` (`C:\Users\<you>\AppData\Roaming\ghostlink`), received
files in `%USERPROFILE%\Downloads\GhostLink\`. Windows does not use Unix file
permissions, so these files are protected by your user profile's access
rights (see the [threat model](docs/THREAT_MODEL.md)).

---

## Getting started

The commands are the same on every system. Each device runs its own daemon
(see [Install](#install)); open a **second** terminal for the commands below.

**1. Pair two devices.** On device **B**, show an invite:

```sh
ghostlink invite                 # prints the invite text and a QR code
ghostlink invite --copy          # …and also puts it on the clipboard
```

Get the invite text to device **A** (paste it into a chat, a note, an email
to yourself: it contains no secrets), then on **A**:

```sh
ghostlink pair 'ghostlink://v1/…' --alias bob
```

**A** shows four words and six digits and asks `Do they match exactly?
[y/N]`. On **B**, run:

```sh
ghostlink accept --alias alice
```

**B** shows its words and asks the same question. Compare the two screens
and answer `y` on both only if the words and digits are identical. If they
differ, answer `n`: someone is in between. You pair each pair of devices only once; after that they
reconnect by themselves.

**Pairing over the internet** (the devices are on different networks, for
example one on a phone hotspot): home routers and mobile networks usually
let a connection in only after the device behind them has sent something
out. So *both* devices have to reach out at the same moment:

1. Run `ghostlink invite` on **both** devices and send each invite to the
   other device.
2. Run `ghostlink pair '<the other device's invite>'` on both devices,
   within about five seconds of each other.
3. Both show the same words; answer `y` on both if they match.

Once paired, devices reconnect over the internet by themselves. This works
with most home routers and mobile networks; it cannot work when both sides
are behind a "symmetric" NAT, which gives every destination a different
port (some corporate and carrier networks).

**2. Talk.**

```sh
ghostlink msg bob "hello"        # send a message
ghostlink history bob            # recent messages with their status
ghostlink send bob ~/photos      # send a file or a whole folder
ghostlink transfers              # what is waiting, running or failed
ghostlink accept-file <id>       # accept an incoming transfer (on the receiver)
ghostlink clipboard on           # start syncing the clipboard
ghostlink events                 # watch messages and transfers live
```

Or do all of this in the terminal UI: `ghostlink tui`.

**Trying it on one machine:** give each node its own folder with `--home`
and connect to it with `--addr`, using the port shown by `status`:

```sh
ghostlink --home /tmp/gl-a init && ghostlink --home /tmp/gl-a daemon --unlock
ghostlink --home /tmp/gl-b init && ghostlink --home /tmp/gl-b daemon --unlock
ghostlink --home /tmp/gl-a status                       # note "Listening: …:PORT"
ghostlink --home /tmp/gl-a invite --qr=false
ghostlink --home /tmp/gl-b pair '<invite>' --addr 127.0.0.1:PORT --alias a
```

(Each daemon needs its own terminal. On Windows use folders such as
`$env:TEMP\gl-a`.)

---

## Using the terminal UI

```sh
ghostlink tui
```

The daemon must be running and unlocked. The TUI is only a window onto it:
closing the TUI does not disconnect anything, and you can open it in several
terminals at once.

```
GhostLink  5ezP7y7E6EcD · 1/2 online · clipboard off
 1 Peers   2 Chat   3 Transfers   4 Invite

> ● online   bob              9xKq2mWbT1aZ
  ○ offline  laptop           3FfR8cQe0LpN
  ◌ pending  7hTz4kPa2NqX     from 192.168.1.23:51820; Enter to compare words

↑/↓ select · Enter chat or pair · 1-4/Tab switch · C clipboard · q quit
```

The bottom line always lists the keys that work right now.

### Tabs

| Tab | What it shows |
|---|---|
| **1 Peers** | Paired devices (● online, ○ offline) and devices waiting for you to compare words (◌ pending) |
| **2 Chat** | The conversation with the peer you opened, with delivery status (pending, sent, delivered) |
| **3 Transfers** | Incoming and outgoing files and folders, with progress |
| **4 Invite** | This device's invite as a QR code and text, for pairing a new device |

### Keys

Everywhere (except while typing):

| Key | Action |
|---|---|
| `1` `2` `3` `4` or `Tab` | Switch tabs |
| `C` (Shift+C) | Turn clipboard sync on or off |
| `q` or `Ctrl+C` | Quit the TUI (the daemon keeps running) |

**Peers tab:**

| Key | Action |
|---|---|
| `↑` `↓` (or `k` `j`) | Select a device |
| `Enter` | Open the chat with a paired device, or answer a pairing request |

**Chat tab:**

| Key | Action |
|---|---|
| `Enter` (or `i`) | Start typing; `Enter` again sends the message |
| `Esc` | Stop typing (so the keys above work again) |
| `f` | Send a file or folder: type its path (`~` means your home folder), `Enter` sends, `Esc` cancels |

**Transfers tab:**

| Key | Action |
|---|---|
| `↑` `↓` (or `k` `j`) | Select a transfer |
| `a` | Accept the selected incoming offer |
| `c` (or `x`) | Decline, cancel, or dismiss a failed transfer |

### Pairing in the TUI

When another device pairs with this one, a dialog opens with the four words
and six digits. Compare them with the other screen, then press:

- `y`: they match. The device is trusted from now on.
- `n`: they don't. The pairing is refused.
- `Esc`: decide later. The device stays in the Peers tab as *pending*;
  select it and press `Enter` to reopen the dialog.

A dialog that pops up while you are typing ignores keys until you have
paused for a moment, so a stray `y` cannot confirm a pairing you never read.

To pair a **new** device, open tab **4 Invite** and scan the QR code or copy
the text to the other device, which then runs `ghostlink pair '<invite>'`.
If the QR code does not fit, enlarge the window or copy the text below it.

### Sending a file from the TUI

1. In **Peers**, select the device and press `Enter` to open its chat.
2. Press `f`, type the path (for example `~/Documents/report.pdf` or a
   folder such as `~/photos`), and press `Enter`.
3. Watch progress in tab **3 Transfers**. The receiver accepts it there
   with `a` (or with `ghostlink accept-file <id>`).

Received files go to the downloads folder (see the
[file locations](#configuration)); a name that already exists gets a
` (1)` suffix instead of replacing anything.

---

## Commands

| Command | What it does |
|---|---|
| `init` | Create this device's identity |
| `daemon [--unlock]` | Run the node in the foreground |
| `unlock` | Unlock a running daemon's identity |
| `status` | Node ID, listen address, public address, peer counts |
| `tui` | Open the terminal UI |
| `invite [--copy] [--qr=false]` | Print an invite for another device |
| `pair <invite> [--addr host:port] [--alias name]` | Pair with the device behind an invite |
| `accept [peer] [--alias name]` / `reject <peer>` | Answer a device that is pairing with this one |
| `peers` | List paired and pending devices |
| `revoke <peer>` | Stop trusting a device |
| `msg <peer> <text>` | Send a chat message |
| `history <peer> [-n N]` | Show recent messages |
| `send <peer> <path>` | Send a file or folder |
| `transfers` | List pending, running and failed transfers |
| `accept-file <id>` / `cancel <id>` | Accept, decline or cancel a transfer |
| `clipboard [on\|off]` | Show or switch clipboard sync |
| `events` | Stream live events |

A peer can be named by its alias, its full node ID or a unique prefix of it.
Every command accepts `--home <dir>` (or the `GHOSTLINK_HOME` environment
variable) to keep all of GhostLink's files in one folder.

## Configuration

GhostLink works without a config file. To change something, create
`config.yaml` in the config folder:

| System | Config folder | Keys and database | Received files |
|---|---|---|---|
| Linux | `~/.config/ghostlink/` | `~/.local/share/ghostlink/` | `~/Downloads/GhostLink/` |
| macOS | `~/Library/Application Support/ghostlink/` | same | `~/Downloads/GhostLink/` |
| Windows | `%APPDATA%\ghostlink\` | same | `%USERPROFILE%\Downloads\GhostLink\` |

With `--home <dir>` or `GHOSTLINK_HOME`, everything lives in that one folder
instead.

```yaml
listen_addr: "0.0.0.0:0"     # UDP address for QUIC (port 0 = random)
downloads_dir: /home/you/Downloads/GhostLink   # must be an absolute path
ephemeral_chat: false        # keep chat history in memory only
auto_accept_files: false     # accept files from paired devices without asking
clipboard: false             # sync the clipboard with paired devices
mdns: true                   # find paired devices on the local network
log_level: info              # debug, info, warn, error
stun_servers:                # learn the public address; [] turns it off
  - stun.l.google.com:19302
  - stun.cloudflare.com:3478
```

On Windows write paths like `downloads_dir: 'D:\Files\GhostLink'` (single
quotes, so the backslashes are kept).

**STUN** is on by default: every five minutes the daemon asks a public STUN
server (Google's, then Cloudflare's) for its public address, so devices can
reach it over the internet. The servers see your IP address and nothing
else. Set `stun_servers: []` to turn it off and stay LAN-only.

**Unlocking without typing:** a daemon started at login needs the passphrase.
To skip `ghostlink unlock`, put the passphrase in a file only you can read
and point `GHOSTLINK_PASSPHRASE_FILE` at it (on Linux and macOS the file
must have mode `0600`). Anyone who can read that file can use your device
identity, so this trades security for convenience.

## Security

- Traffic runs over QUIC (TLS 1.3). Devices authenticate with a Noise
  `XX_25519_ChaChaPoly_BLAKE2s` handshake that is bound to that exact TLS
  connection, so it cannot be relayed.
- Trust is established once, by comparing four words and six digits, and
  then pinned. An invite's address is never proof of identity: whoever
  answers must hold the invite's key.
- Nothing but the handshake is accepted until both sides confirmed.
- Keys are stored encrypted with your passphrase (Argon2id +
  XChaCha20-Poly1305). Logs never contain keys, passphrases, message text or
  clipboard contents.

The [threat model](docs/THREAT_MODEL.md) covers what is protected, against
whom, what leaks by design and the known gaps. Please report vulnerabilities
through a private security advisory on GitHub, not a public issue.

## Development

```sh
go test -race ./...                       # all tests
go test -run '^$' -fuzz '^FuzzExtract$' -fuzztime 1m ./internal/transfer
```

CI (`.github/workflows/ci.yml`) runs the tests with the race detector on
Linux, macOS and Windows, plus staticcheck, gosec, govulncheck, a coverage
gate of 80% and the fuzz tests. Pushing a `v*` tag builds release binaries
with goreleaser. The stage-by-stage plan is in
[`docs/ROADMAP.md`](docs/ROADMAP.md).

| Path | Contents |
|---|---|
| `cmd/ghostlink` | CLI entry point |
| `internal/crypto` | Identity, encrypted keystore, Noise handshake, SAS |
| `internal/protocol` | Frame format, CBOR messages, compression |
| `internal/transport` | QUIC transport, sessions, reconnects, endpoint exchange |
| `internal/nat` | STUN client and hole punching |
| `internal/discovery` | mDNS announce and browse |
| `internal/storage` | bbolt storage for peers, chat and transfer state |
| `internal/chat` | Chat delivery with offline queue and receipts |
| `internal/transfer` | File and folder transfer with resume |
| `internal/clipboard` | Clipboard backends and sync |
| `internal/ui` | Terminal UI (Bubble Tea) |
| `internal/ipc` | Local daemon/client protocol |
| `internal/daemon` | The long-running node |
| `internal/config` | Paths and configuration |
| `pkg/invite` | `ghostlink://v1/` invite encoding |
| `contrib/` | Startup files for systemd, launchd and Windows |
| `scripts/` | Install scripts for Linux (`install.sh`) and Windows (`install.ps1`) |

## License

GhostLink is released under the [MIT License](LICENSE): you may use, change
and share it freely, as long as the copyright notice and license text are
kept.
