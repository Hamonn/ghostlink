# GhostLink roadmap

Status as of 2026-12-15. All nine stages are done and on `main`.

## Decisions

1. **LAN MVP first.** Pairing, chat, files and clipboard work over the local
   network before NAT traversal (STUN, hole punching, PEX), which comes last.
2. **Background service.** `ghostlink daemon` owns the transport, storage and
   (later) the clipboard watcher. The CLI and TUI are thin clients over a local
   IPC socket. Chosen over a single foreground program so clipboard sync and
   incoming files keep working with no window open.

Rules for every stage:
- TDD (tests first); `go test -race ./...` passes; goleak in packages that
  start goroutines; coverage of at least 80% per new package.
- Network, filesystem and clipboard sit behind interfaces.
- `log/slog` only; never log keys, passphrases, clipboard contents or message text.
- Run a Go review (security, concurrency, correctness) before committing and
  fix its CRITICAL/HIGH/MEDIUM findings.
- Each stage gets its own branch, then a fast-forward merge into `main`.

## Status

| Stage | What | Status |
|---|---|---|
| 1 | Crypto core, wire protocol, invite format | Done (`b53ff9c`) |
| 2 | Storage, QUIC transport, mDNS discovery | Done (`a37b928`) |
| 3 | Config, daemon, local IPC, CLI, pairing | Done (`deb8d4b`, review fixes `91d3dfb`) |
| 4 | Chat with offline queue and delivery receipts | Done (`c83ded7`) |
| 5 | File and directory transfer with resume | Done |
| 6 | Clipboard sync | Done |
| 7 | Terminal UI | Done |
| 8 | NAT traversal (internet) | Done (open items below) |
| 9 | Release hardening | Done |

---

## Stage 3: App skeleton, daemon, IPC, pairing — done

Delivered:
- `internal/config`: XDG paths, or everything under `$GHOSTLINK_HOME` (also
  the `--home` flag); optional YAML config (`listen_addr`, `downloads_dir`,
  `ephemeral_chat`, `mdns`, `log_level`); unknown keys rejected.
- `internal/ipc`: 4-byte length-prefixed CBOR over a Unix socket (0700 dir,
  0600 socket), 4 MiB message cap, request/response plus a `subscribe` event
  stream. A lock file held for the daemon's lifetime stops a second daemon and
  makes stale-socket removal safe. Internal errors are logged, never sent to
  clients. Write deadlines and a 64-connection cap.
- `internal/daemon`: starts locked; `unlock` loads the keystore (Argon2id runs
  without blocking other calls) and starts storage, transport and mDNS.
  Pairing refuses a node that does not hold the invite's key and tries the
  invite's other addresses. Confirming must carry the SAS the user compared.
- `cmd/ghostlink`: `init`, `daemon [--unlock]`, `unlock`, `status`, `invite`
  (with QR), `pair <invite> [--addr] [--alias]`, `accept [peer]`, `reject`,
  `peers`, `revoke`, `events`. Passphrase from the terminal, stdin or
  `$GHOSTLINK_PASSPHRASE_FILE` (must be a regular 0600 file).
- `contrib/`: systemd user unit, launchd agent.

Departures from the original plan:
- IPC uses its own length-prefixed framing instead of `protocol.FrameReadWriter`,
  which rejects message types the peer protocol does not know.
- No Windows named pipe (`go-winio`): Windows 10+ supports Unix sockets. Still
  untested on Windows (Stage 9 CI).
- Added `pair --addr host:port`: invites never contain loopback addresses, and
  it is useful over a VPN.

Open low-priority review items:
- Invite address choice follows interface order, so Docker/VPN addresses can
  crowd out the real LAN address; prefer or sort.
- If the transport event buffer overflows, a pending pairing can be missing
  from `peers`; rebuild the pending list from session state.

## Stage 4: Chat — done

Delivered:
- `internal/chat`: `Send` stores a message as Pending and wakes live links.
  Each authenticated session gets an outgoing chat link that sends every
  undelivered message once (marked Sent before the write) and records acks
  as Delivered. `Serve` stores inbound messages, dedupes by ID (duplicates are
  re-acked), validates text (non-blank UTF-8, at most 64 KiB) and clamps
  future timestamps. At most 1000 undelivered messages per peer.
- `internal/storage`: `chat_outbox` index plus `ChatStore.Undelivered`;
  `UpdateStatus` only moves outgoing messages forward and reports whether it
  changed anything.
- `internal/transport`: `Config.OnAuthenticated` hook. It is never dropped,
  unlike the event channel, so per-session handlers start from it.
- `internal/daemon`: per-session stream dispatcher (routes by `StreamKind`,
  closes kinds not implemented yet) and chat link with 2 s..60 s backoff;
  `send`/`history` IPC methods; `chat_message`/`chat_status` events.
- `cmd/ghostlink`: `msg <peer> <text>`, `history <peer> [-n N]`; `events`
  shows chat. Peer-supplied text and aliases are stripped of terminal control
  sequences before printing.

Open low-priority review items:
- Messages sent in the same millisecond may sort by ID rather than send order;
  `before` pagination can skip same-timestamp messages at a page boundary.
- No per-peer rate limit or cap on stored incoming messages.

---

## Stage 5: File and directory transfer — done

Delivered:
- **Protocol** (one stream per transfer): `FileOffer` → `FileAccept{Offset}` or
  `FileCancel` → `FileChunk`… (512 KiB, strictly sequential) → `FileComplete` →
  the receiver answers `FileComplete` (verified and saved) or `FileCancel`.
  New message `MsgFileCancel` (0x0B), usable by either side.
- **`internal/transfer`:** outgoing transfers are stored and re-offered on every
  authenticated session; the receiver resumes from the offset it fsynced
  before saving. Data is re-hashed (BLAKE2b-256) and only then moved to a
  freshly reserved name (` (n)` suffix, never overwriting). Directories are
  packed to `tar.zst` in a staging dir and extracted through `os.Root`.
- **Safety:** peer names reduced to a base name and checked (control/bidi
  characters, length, Windows rules on Windows); every write through
  `os.Root`; archives refuse links, devices, `..`, absolute paths, paths
  deeper than 64 levels or longer than 4096 bytes, and count implicit
  directories as entries (max 100k); extraction capped at 200× the archive
  (min 1 GiB) and by free space. Offers that do not fit the free space are
  declined; at most 16 pending offers and 8 running transfers per peer;
  silent streams dropped after 30 s.
- **Outcome records:** completed transfers leave a receipt, so a re-offer after
  a lost reply is acknowledged instead of saved twice; declines and failures
  are remembered; records are pruned after 30 days or beyond 200 per peer.
- **Daemon/IPC:** `send_file`, `transfers`, `accept_file`, `cancel_transfer`;
  `transfer_*` events; config `auto_accept_files` (global, not per peer).
- **CLI:** `send <peer> <path>`, `transfers`, `accept-file <id>`, `cancel <id>`;
  transfers show in `events`.

Open low-priority review items:
- A crash mid-extraction can leave a half-extracted directory (cleaned only on
  the next attempt); extracting into a temp dir and renaming would be atomic.
- Between an offer's acceptance and the transfer starting, a duplicate offer
  can be shown to the user a second time.
- Windows name rules are unit-tested but not yet exercised on Windows (Stage 9 CI).

## Stage 6: Clipboard sync — done

Delivered:
- **`internal/clipboard`:** `Backend { Name; Watch(ctx) <-chan Item; Write(ctx, Item) }`.
  On Wayland, a `wl-paste --watch` / `wl-copy` wrapper (behind a `Runner`
  interface); if `wl-paste --watch` cannot run on the compositor (no
  data-control, e.g. GNOME), it falls back once to `golang.design/x/clipboard`
  (v0.11), which is also the backend on X11, macOS and Windows. No build tags:
  without cgo the library reports the clipboard unavailable.
- **Privacy:** off by default (`clipboard: true` in config, or `ghostlink
  clipboard on|off` at runtime). While off, the clipboard is not watched and
  peers' items are ignored. Items marked sensitive by password managers are
  never sent (on Wayland not even read), with a re-check after reading so a
  secret copied mid-read is dropped. Contents never appear in logs or events.
- **What syncs:** `text/plain` (UTF-8, ≤ 1 MiB) and `image/png` (must decode;
  ≤ 3 MiB, ≤ 16k px per side, ≤ 64 MP). Only changes made while linked are
  sent (no stale push on reconnect); a failed send is retried once.
- **Anti-loop:** the hash of the last item sent or applied drops the
  clipboard's own echo; applied items are never forwarded. Applies are
  serialised and spaced ≥ 300 ms apart, so a flooding peer is slowed by
  backpressure; identical items are not rewritten.
- **Robustness:** every `wl-paste`/`wl-copy` call has a 5 s timeout; a failing
  watcher retries with backoff up to 5 min and warns once.
- **Daemon/IPC/CLI:** `clipboard` method (status, on/off), `clipboard` events
  (type and size only), `ghostlink clipboard [on|off]`; the backend is an
  injectable `Options.Clipboard` factory so tests never touch the real one.

Departures from the plan:
- One global switch, not per peer.
- The runtime switch is not saved; the config sets the state at start.

Open items:
- Not yet exercised against a real desktop clipboard (Wayland round trip,
  X11/macOS/Windows via the library); tests use fake backends on purpose.
- The single "last item" hash also drops a deliberate re-copy of the same
  content after a non-synced item in between.
- Two devices copying at the same moment can end up with different
  clipboards (each applies the other's item).

## Stage 7: Terminal UI — done

Delivered:
- **`internal/ui`:** Bubble Tea v1 + lipgloss client of the daemon through an
  `API` interface (IPC in production, a fake in tests) and the event stream.
  Tabs: Peers (online state; Enter opens a chat, or the pairing check for a
  pending device), Chat (history with delivery state, line editor), Transfers
  (progress; `a` accept, `c` cancel), Invite (text + QR). Status bar with
  node, peers online and clipboard state; `C` toggles clipboard sync.
- **Pairing safety:** a pairing dialog that pops up on its own ignores keys
  until the user has paused typing for 1.5 s, so keystrokes meant for chat
  cannot confirm a pairing whose words were never compared; further requests
  are queued and shown next; confirmation carries the displayed SAS.
- **Robustness:** selections follow the peer/transfer ID (lists are sorted
  stably), so a refresh cannot redirect an accept/cancel; out-of-order
  results are dropped; a failed send restores the draft; a lost daemon shows
  a banner and disables actions.
- **Untrusted text:** names, reasons and addresses pass through `ui.Inline`
  (controls, bidi marks and line breaks removed); chat keeps its line breaks
  but indents continuation lines so they cannot impersonate UI lines; pasted
  control characters never enter the input. The CLI uses the same filter.
- **CLI:** `ghostlink tui`.

Open items:
- No chat scrolling beyond the latest page, no cursor movement in the line
  editor.
- Not yet tried in a range of real terminals (tests drive the model and run
  the command non-interactively).

## Stage 8: NAT traversal (internet) — done

- `internal/nat`: STUN client (`pion/stun/v3`) on the transport's own socket
  (`quic.Transport.ReadNonQUICPacket`/`WriteTo`), so the reported mapping is
  the one QUIC uses. Answers are accepted only from the queried server, by
  transaction ID. `Routable` excludes private, loopback, link-local and
  reserved ranges (100.64/10, 192.0.0/24, 198.18/15, 240/4, x.x.x.255).
- Config `stun_servers` (default `stun.l.google.com:19302`,
  `stun.cloudflare.com:3478`; `[]` turns it off). The servers learn only the
  IP and port. The daemon re-checks every 5 min and drops a public address
  after 2 failed checks in a row.
- Hole punching: two STUN Binding indications precede every dial to an
  internet address; reconnecting peers dial each other, so both NATs open.
- `MsgEndpoints` (0x0C): the daemon advertises LAN + public addresses to
  authenticated peers (again whenever they change). Received lists are honoured
  only from authenticated peers (a list arriving during pairing is held until
  then), capped at 16 entries of ≤ 64 bytes, and filtered: no zoned IPv6, no
  ports < 1024, no reserved ranges, LAN addresses only from a peer that is on
  our LAN. They are stored and used as reconnect candidates.
- Invites carry the public address when it is internet-routable;
  `ghostlink status` shows it.

Open items (not done in this stage):
- First contact behind NATs: done by both sides running `pair` with each
  other's invite at once (2026-12-16). `pair` dials all invite addresses in
  parallel, accepts the other side's connection if its own dials fail, and
  the higher node ID waits for the lower one's connection (which the
  transport keeps), so both sides show the same words. Still open:
  `MsgPunchRequest`, a mutual trusted peer telling both sides to dial at
  once, so the users do not have to time it.
- Symmetric-NAT detection (compare two STUN servers' answers) and not
  advertising a mapping that only works for one destination.
- Pruning stored peer endpoints that keep failing; dialling reconnect
  candidates in parallel (pairing already dials in parallel).
- Sending LAN addresses only to peers on the same network (today every
  trusted peer learns them).
- In-process NAT simulator test, and a real two-network test (e.g. a laptop
  on a phone hotspot).

## Stage 9: Release hardening — done

What landed:
- CI (`.github/workflows/ci.yml`): race tests on Linux, macOS and Windows,
  plus a cgo-free test run (how releases are built); gofmt, `go mod tidy`,
  staticcheck and gosec for Linux, Windows and macOS code, govulncheck (tool
  versions pinned); a coverage gate of 80% (83.9% at the time); 60 s of
  fuzzing per target. Not yet run on GitHub: expect first-run fixes on the
  macOS and Windows legs.
- Fuzz targets: `FuzzParse` (invites), `FuzzReadFrame`, `FuzzUnmarshalMessages`,
  `FuzzReadMessage` (IPC), `FuzzExtract` (tar.zst, seeded with traversal,
  absolute, symlink, hardlink, device, duplicate and oversize entries; checks
  that nothing lands outside the destination and only regular files and
  directories within the limits come out).
- gosec findings triaged: each false positive carries a `#nosec` reason; a
  downloads directory GhostLink creates is now 0700, not 0755.
- Releases: pushing a `v*` tag runs `.github/workflows/release.yml`, which
  builds static binaries with goreleaser (Linux, macOS, Windows; amd64 and
  arm64) and publishes them with SHA-256 checksums.
- `contrib/windows/install-startup.ps1` (logon Scheduled Task).
- [`docs/THREAT_MODEL.md`](THREAT_MODEL.md), linked from the README.

Original plan:

- CI on Linux, macOS and Windows: `go test -race`, `go vet`, staticcheck,
  gosec, coverage of at least 80%.
- Fuzz tests: invite parsing, frame and CBOR decoding, IPC decoding, tar extraction.
- goreleaser builds; startup units for systemd, launchd and Windows.
- README (link this roadmap from it) and a threat-model document.

## Dependencies by stage

| Dependency | Stage |
|---|---|
| `spf13/cobra`, `go.yaml.in/yaml/v3`, `golang.org/x/term`, `mdp/qrterminal/v3`, `golang.org/x/sys` | 3 (added) |
| `golang.design/x/clipboard` | 6 |
| `charmbracelet/bubbletea`, `charmbracelet/lipgloss` | 7 |
| `pion/stun/v3` | 8 (added) |

## Trying it by hand

Two nodes on one machine. Build once with `go build -o ghostlink ./cmd/ghostlink`,
then use two terminal pairs, one per node:

```sh
# Node A (use /tmp/gl-b for node B)
export GHOSTLINK_HOME=/tmp/gl-a
./ghostlink init
./ghostlink daemon --unlock          # leave running; open a second terminal

# Second terminal, same GHOSTLINK_HOME
./ghostlink status                   # note the port in "Listening: 0.0.0.0:PORT"

# On B: print an invite
./ghostlink invite

# On A: pair, dialling B over loopback with B's port
./ghostlink pair 'ghostlink://v1/...' --addr 127.0.0.1:<B's PORT> --alias bob

# On B, after comparing the words shown on both sides
./ghostlink accept --alias alice

# Chat
./ghostlink msg bob hello            # on A
./ghostlink history alice            # on B

# Clipboard (uses the real clipboard; both nodes share it on one machine,
# so this is best tried across two machines)
./ghostlink clipboard on             # on both
./ghostlink events                   # copy something and watch it go out
```
