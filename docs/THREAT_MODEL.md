# GhostLink threat model

GhostLink links a person's own devices directly: chat, files and clipboard,
with no accounts and no relay server. This document says what it protects,
against whom, how, and where the protection ends. The cryptography and code
have **not** been independently audited.

## What is protected

| Asset | Where it lives |
|---|---|
| Device identity (Noise X25519 key, Ed25519 signing key) | Keystore file (0600), encrypted with a passphrase (Argon2id + XChaCha20-Poly1305); `ghostlink init` refuses short passphrases |
| Message text, file contents, clipboard contents | In transit between paired devices; chat history in the local bbolt database (or memory only with `ephemeral_chat`) |
| The set of paired devices (trust list) | Local database |
| Received files | The downloads directory |

## Who we defend against

1. **Network attackers**, passive or active, on the LAN or the internet:
   eavesdropping, tampering, impersonating a device, replaying traffic.
2. **A stranger who reaches the listening port**, including over mDNS on a
   shared network, and who sends arbitrary packets and frames.
3. **A paired device that turns hostile** (stolen, compromised): it should
   not be able to write outside the downloads directory, exhaust memory or
   disk without limit, or use us to attack other hosts.
4. **Other local users** on the same computer: they must not be able to
   drive the daemon or read its keys.

Out of scope: malware running as the same user (it can read the unlocked
daemon's memory, the clipboard and the files), a compromised operating
system, and physical attacks on an unlocked device.

## Mitigations

**Authentication and encryption.** Traffic runs over QUIC (TLS 1.3 with
throwaway certificates). Peers authenticate with a
`Noise_XX_25519_ChaChaPoly_BLAKE2s` handshake whose prologue contains 32 bytes
of TLS exporter output (`ghostlink-noise-binding`), so the Noise session is
bound to that exact TLS connection and cannot be relayed into another one. A
node's ID is the BLAKE2b-256 hash of its Noise public key. TLS itself does
not verify certificates (`InsecureSkipVerify`): that is deliberate, since the
peer is authenticated by Noise, bound to the TLS session as above.

**Pairing (TOFU + SAS).** The first connection is confirmed by both users
comparing a short authentication string (four BIP-39 words and six digits)
derived from the handshake; a man in the middle would produce different
strings. After that the peer's key is pinned. An invite's addresses are only
hints: the device that answers must prove it holds the invite's key. No
application stream is accepted until both sides have confirmed.

**Untrusted input.**
- Frames are capped at 4 MiB, also after zstd decompression.
- CBOR decoding is strict: no duplicate keys, no indefinite lengths, bounded
  nesting and array sizes, and required fields are checked.
- Unverified connections are limited while they handshake.
- The decoders for frames, messages, invites, IPC messages and archives are
  fuzzed in CI.

**Files.** Incoming names are reduced to a base name, and every write goes
through `os.Root` opened at the downloads directory, so nothing is written
outside it. Existing files are never replaced. Folders arrive as `tar.zst`;
extraction accepts only regular files and directories with relative,
non-escaping names, and caps total bytes, entry count and zstd window/memory
(decompression-bomb guard). Contents are verified with BLAKE2b-256 before the
final rename. Files are offered and must be accepted unless the user enabled
`auto_accept_files`.

**Clipboard.** Off by default. Only text and PNG, with size caps; an echo
guard stops ping-pong between devices. Clipboard contents are never logged.

**NAT traversal (`MsgEndpoints`).** Only authenticated peers may tell us
where to reach them. Lists are bounded (16 entries of at most 64 bytes) and
filtered: no zoned IPv6, no ports below 1024, no reserved or broadcast
ranges (documentation ranges stay allowed), and LAN addresses only from a
peer that is itself on our network.
This keeps a hostile paired device from turning us into a UDP reflector
or a port scanner. STUN answers are accepted only from the queried server
with the right transaction ID.

**Local control channel.** The CLI and TUI talk to the daemon over a Unix
socket in an owner-only (0700) directory, with a lock file so only one daemon
runs. The daemon starts locked: the passphrase arrives over that socket
(or from `GHOSTLINK_PASSPHRASE_FILE`, an opt-in trade of security for
convenience).

**Logging.** `log/slog` only. Logs never contain keys, passphrases,
message text or clipboard contents. They do contain node IDs and addresses.

## What leaks, by design

- **STUN servers** (default: Google and Cloudflare; `stun_servers: []`
  turns it off) see the device's public IP address and port every five
  minutes. The local DNS resolver sees that they are being looked up.
- **mDNS** (`mdns: false` turns it off) announces on the LAN that a GhostLink
  node is present: a 16-character prefix of its node ID, its LAN address and
  its port. Announcements are unauthenticated hints: only private and
  link-local addresses are taken from them, and whoever answers must still
  prove the pinned key.
- **Paired devices** learn all of each other's LAN and public addresses.
- **Network observers** see that two addresses exchange QUIC traffic, and
  roughly how much: timing and size are not hidden.
- **Invites** contain the node's public key and addresses; anyone who sees
  one can try to connect, but pairing still needs the SAS confirmation.

## Known gaps

- No independent audit.
- Stored data is not encrypted by GhostLink: chat history and received files
  sit in the user's data and downloads directories (use disk encryption).
- No key rotation, and revocation is local only: revoking a device on one
  machine does not tell the others.
- On Windows, Unix file modes are not enforced: the socket directory, the
  keystore and the database rely on the per-user profile's ACLs; no explicit
  ACL is set.
- Two devices that have never connected and are both behind restrictive NATs
  may not reach each other (no relay, by design; a mutual peer could
  coordinate a simultaneous dial, which is not built yet).
- Symmetric NATs are not detected, so a device behind one may advertise a
  public address that does not work.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather than
a public issue.
