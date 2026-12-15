# GhostLink

Serverless, end-to-end encrypted peer-to-peer messenger for your own devices,
written in Go. No accounts, no relay servers: devices pair once by comparing a
few words, then talk directly over QUIC.

> **Status: early development.** Pairing, chat, file transfer, clipboard
> sync and a terminal UI work on a local network. Over the internet, devices
> find their public address with STUN and punch through NATs; this is new
> and untested across real networks, and two devices both behind strict NATs
> may still fail to connect (see [the roadmap](docs/ROADMAP.md)). STUN is on
> by default (Google's and Cloudflare's public servers, which see only your
> IP address); set `stun_servers: []` in the config to turn it off. The
> cryptography has not
> been independently audited. Do not rely on it for anything sensitive yet.

## What works today

- **Device identity**: each device has an X25519/Ed25519 key pair, stored
  encrypted with your passphrase (Argon2id + XChaCha20-Poly1305).
- **Pairing**: one device prints an invite (text and QR code); the other
  connects to it, and both show the same four words to compare. Nothing but
  the handshake is exchanged until both people confirm the words match.
- **Chat**: messages are saved immediately and delivered when the other
  device is reachable, including after it was offline or restarted, with
  pending → sent → delivered status.
- **File and folder transfer**: offers wait for the receiver to accept
  (or are accepted automatically if configured), interrupted transfers
  resume, every file is checked against a hash before it is saved, nothing is
  ever overwritten, and received data cannot land outside the downloads
  folder.
- **Clipboard sync** (opt-in): text and PNG images copied on one device appear
  on the others. Off until you turn it on; items a password manager marks as
  secret are never sent, and clipboard contents are never logged.
- **LAN discovery**: paired devices find each other again via mDNS and
  reconnect on their own.
- **Background daemon**: `ghostlink daemon` keeps connections open; the CLI
  talks to it over a local socket only your user can reach.

## Security model (summary)

- Transport is QUIC (TLS 1.3 with throwaway certificates). Peers are
  authenticated by a Noise `XX_25519_ChaChaPoly_BLAKE2s` handshake whose
  prologue carries the TLS exporter value, so the Noise session is bound to
  that exact TLS connection.
- Trust is established once, by the users comparing a short authentication
  string (four BIP-39 words and six digits), then pinned (trust on first use).
  An invite's address is never treated as proof of identity: the device that
  answers must hold the invite's key.
- Application streams are refused until both sides have confirmed the pairing.
- Frames are limited to 4 MiB. Logs never contain keys, passphrases or
  message text.

The full [threat model](docs/THREAT_MODEL.md) covers what is protected,
against whom, what leaks by design and the known gaps.

## Build

Requires Go 1.27 or newer.

```sh
git clone https://github.com/Hamonn/ghostlink.git
cd ghostlink
go build -o ghostlink ./cmd/ghostlink
go test -race ./...
```

## Quick start

On each device:

```sh
./ghostlink init                 # create the identity; choose a passphrase
./ghostlink daemon --unlock      # run the node (leave it running)
```

Then, in another terminal:

```sh
# Device B: print an invite (text and QR code)
./ghostlink invite

# Device A: pair using B's invite and compare the words shown
./ghostlink pair 'ghostlink://v1/...' --alias bob

# Device B: confirm the same words
./ghostlink accept --alias alice

# Chat
./ghostlink msg bob hello        # on A
./ghostlink history alice        # on B
./ghostlink events               # live messages, delivery and peer status
```

To try two nodes on one machine, give each its own directory with
`GHOSTLINK_HOME=/tmp/gl-a` (or `--home`) and dial with
`pair ... --addr 127.0.0.1:<port>`, using the port from `ghostlink status`.

## Commands

| Command | What it does |
|---|---|
| `init` | Create this device's identity |
| `daemon [--unlock]` | Run the node in the foreground |
| `unlock` | Unlock a running daemon's identity |
| `status` | Node ID, listen address, peer counts |
| `invite [--copy] [--qr=false]` | Print an invite for another device (`--copy` also puts it on the clipboard) |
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
| `tui` | Open the interactive terminal UI (peers, chat, transfers, invite) |
| `events` | Stream live events |

A peer can be named by its alias, its full node ID or a unique node-ID prefix.

## Configuration

Files live under the XDG directories on Linux (`~/.config/ghostlink`,
`~/.local/share/ghostlink`, `$XDG_RUNTIME_DIR/ghostlink`) and the platform
equivalents elsewhere, or all under `$GHOSTLINK_HOME`. The optional
`config.yaml` accepts:

```yaml
listen_addr: "0.0.0.0:0"     # UDP address for QUIC
downloads_dir: /home/you/Downloads/GhostLink
ephemeral_chat: false        # keep chat history in memory only
auto_accept_files: false     # accept files from paired devices without asking
clipboard: false             # sync the clipboard with paired devices
mdns: true                   # LAN discovery
log_level: info              # debug, info, warn, error
stun_servers:                # learn the public address; [] turns it off
  - stun.l.google.com:19302
  - stun.cloudflare.com:3478
```

To unlock a daemon started at login without a terminal, point
`GHOSTLINK_PASSPHRASE_FILE` at a file only you can read (mode 0600). Startup
files for systemd, launchd and Windows (a logon Scheduled Task) are in
[`contrib/`](contrib/).

## Layout

| Path | Contents |
|---|---|
| `cmd/ghostlink` | CLI entry point |
| `internal/crypto` | Identity, encrypted keystore, Noise handshake, SAS |
| `internal/protocol` | Frame format, CBOR messages, compression |
| `internal/transport` | QUIC transport, sessions, reconnects |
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
