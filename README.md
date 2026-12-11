# syncku

**Folder sync that talks directly to your other machines first, and only
falls back to a Rabta relay when no direct connection works.**

[![Release](https://img.shields.io/github/v/release/besoeasy/syncku)](https://github.com/besoeasy/syncku/releases/latest)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![License](https://img.shields.io/github/license/besoeasy/syncku)](LICENSE)

Point it at a folder and every machine sharing that folder's `syncku.json`
keeps a mirror of the folder. No accounts, no discovery servers, no central
storage of your files. On a LAN your machines exchange data peer-to-peer over
authenticated, encrypted TCP connections; across the internet or through NAT,
the same data travels as encrypted events on the relay instead. Either way
the relay only ever sees opaque, signed blobs — paths, sizes and file
contents are encrypted end to end.

## Install

### Prebuilt binaries

Prebuilt binaries for Linux (static musl), macOS and Windows are attached to
each [release](https://github.com/besoeasy/syncku/releases). They are built by
`.github/workflows/release.yml` (cargo-dist — see `dist-workspace.toml`) when a
`vX.Y.Z` tag matching the `Cargo.toml` version is pushed.

Shell installer (Linux and macOS):

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/besoeasy/syncku/releases/latest/download/syncku-installer.sh | sh
```

PowerShell installer (Windows):

```powershell
irm https://github.com/besoeasy/syncku/releases/latest/download/syncku-installer.ps1 | iex
```

If you installed with either installer, a `syncku-update` helper is installed
next to the binary; run it to fetch and install the latest release. Otherwise,
download the new release or re-run the installer.

Or download an archive directly. The target triples are
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
`x86_64-apple-darwin`, `aarch64-apple-darwin`,
`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`. For example, 64-bit
Linux (current release: **0.0.1** — a static musl binary, no runtime
dependencies):

```bash
cd /tmp
curl -fsSLO https://github.com/besoeasy/syncku/releases/latest/download/syncku-x86_64-unknown-linux-musl.tar.xz
curl -fsSLO https://github.com/besoeasy/syncku/releases/latest/download/syncku-x86_64-unknown-linux-musl.tar.xz.sha256
sha256sum -c syncku-x86_64-unknown-linux-musl.tar.xz.sha256
tar -xJf syncku-x86_64-unknown-linux-musl.tar.xz
sudo install syncku-x86_64-unknown-linux-musl/syncku /usr/local/bin/
syncku --version   # syncku 0.0.1
```

### Build from source (any platform, Rust 1.75+)

```bash
cargo build --release
# binary at target/release/syncku
```

## Quick start

On the first machine:

```bash
mkdir ~/notes
syncku ~/notes init            # creates ~/notes/syncku.json
syncku ~/notes                 # sync (direct first, relay fallback)
```

Copy `~/notes/syncku.json` to the same folder on every other machine — that
file *is* the shared identity — then run `syncku ~/notes` there too. Each
machine keeps its own random tag in `.syncku/machine.json`; never copy that.
Any time, `syncku ~/notes status` shows tracked files, tombstones and
pending downloads for that folder.

To run forever (e.g. under systemd), set `"idle_timeout_secs": 0` in
`syncku.json`. The default is to exit after 1 hour without any change.

## CLI

```
syncku [FOLDER] [COMMAND] [OPTIONS]
syncku <COMMAND> [FOLDER] [OPTIONS]

Commands
  sync       sync a folder (default when no command is given)
  init       create syncku.json and a machine tag, then exit
  status     show config, identity and tracked state, then exit
  verify     compare the folder against the last synced state
  new-tag    generate a new machine tag for this folder, then exit
  restore    list trashed files, or restore one with --path <path>

Options
  --no-direct       relay only; do not listen for direct connections
  --force-deletes   allow a scan that lost most files to delete them remotely
  -v, --verbose     debug logs (-vv for trace)
  -q, --quiet       only warnings and errors
```

## Configuration

`syncku.json` lives in the synced folder and is **never synced**:

```json
{
  "version": 1,
  "privatekey": "<64 hex chars>",
  "publickey": "<64 hex chars>",
  "relay": "https://rabta.space",
  "listen": "0.0.0.0:22000",
  "peers": [],
  "stun_servers": ["stun.l.google.com:19302", "stun1.l.google.com:19302"],
  "port_mapping": true,
  "direct_tcp": true,
  "idle_timeout_secs": 3600,
  "log_level": "info",
  "trash_ttl": "48h"
}
```

| Field | Meaning |
| --- | --- |
| `privatekey` / `publickey` | Ed25519 folder keypair. The public key is the Rabta `owner`. Anyone with this file can read and write the folder — keep it private. |
| `relay` | Rabta relay base URL, used as fallback transport and rendezvous. |
| `listen` | Direct-connection listener (default port 22000, TCP+UDP). `0.0.0.0:0` = any free port; `off` = relay only. |
| `peers` | Manual direct endpoints (`ip:port` / `host:port`) tried for every peer, e.g. a VPS or VPN address. |
| `stun_servers` | STUN servers used to learn our public address. Set `[]` to disable. |
| `port_mapping` | Try NAT-PMP then UPnP mapping of the listen port on the router. |
| `direct_tcp` | Set `false` for UDP-only direct transport (hole-punched). |
| `idle_timeout_secs` | Exit after this many seconds without activity; `0` runs forever. |
| `log_level` | `error`, `warn`, `info`, `debug`, `trace`. `-v`/`-q` override it. |
| `trash_ttl` | How long trashed files are kept: `30m`, `48h` (default), `7d`, … |

## How it works

```
 machine A                    relay                     machine B
┌──────────┐    hello/manifest    ┌────────┐  hello/manifest  ┌──────────┐
│  folder  │ ───────────────────> │ events │ <─────────────── │  folder  │
│ + key    │ <════════════════════╪═══════╪═════════════════> │ + key    │
└──────────┘   direct (preferred) └────────┘    direct piece  └──────────┘
```

1. **Discovery.** Each machine listens on a direct TCP port (default 22000)
   and gathers *candidates*: all interface addresses (LAN/VPN), manual
   `peers`, a NAT-PMP/UPnP router mapping for its port, and its public
   server-reflexive address learned via STUN from the same UDP socket used
   for punching. Candidates are exchanged inside encrypted relay `hello`
   events — the relay is the signaling channel, so no separate discovery
   server exists — and by authenticated UDP broadcast/multicast on the LAN
   (IPv4 + IPv6). A dual-stack listen (`[::]:22000`) advertises both
   families.
2. **Persistent direct sessions.** Conversations run over long-lived,
   multiplexed TCP sessions (whoever can dial establishes one; requests then
   flow both ways over it, so a public peer can pull from a machine behind
   NAT that dialed out). When no TCP path works, the peers coordinate a
   **UDP hole punch** through relay `offer` events: both sides send
   handshake packets from their punch sockets inside a shared time window
   until the NATs let the traffic through, then pieces move over the
   encrypted UDP session (fragmented, with retransmission).
3. **Manifests.** Each machine publishes a signed, paged manifest of every
   file version it holds (path, hash, size, mtime, writer tag) plus its
   tombstones, with a root hash so only complete snapshots are trusted.
   Manifests ride the relay (TTL 15 min, heartbeat 10 min) *or* are fetched
   straight from a peer over the direct connection when one is known.
4. **On-demand pieces.** A machine that needs a file asks for exactly the
   missing 64 KiB pieces. It asks a peer that holds the file **directly**
   first (persistent TCP session, then hole-punched UDP); only when no
   direct path to a holder works does it publish a piece request on the
   relay, and any holder answers with encrypted piece events (TTL 5 min,
   re-requested with exponential backoff if they expire).
   Every piece is hash-verified, the assembled file is verified against the
   manifest hash, and only then renamed into place.
5. **Direct connection security.** Both sides prove possession of the folder
   key with HMAC challenges over fresh nonces, then all frames are
   AES-256-GCM under per-session keys. A stranger on the LAN can discover
   that a listener exists, but cannot authenticate, read a manifest, or get
   a single byte of file data.

### Conflicts, deletes, trash

- **Last writer wins** per path, ordered by `(mtime, machine tag)`.
  Deletions are tombstones with the same ordering, kept for 30 days, so a
  deleted file cannot be resurrected by a stale peer. Empty directories
  sync too (create/remove when empty).
- A pull never silently destroys an unsynced local edit: if your on-disk
  version differs from the incoming one, it is kept next to the file as
  `name.sync-conflict-<machine>-<time>.ext` (an ordinary file; it syncs).
- Files deleted by a peer, and old versions replaced by a pull, go to
  `.syncku/trash/` instead of being destroyed, pruned after `trash_ttl`:

  ```bash
  syncku ~/notes restore                    # list entries
  syncku ~/notes restore --path docs/a.md   # restore the newest copy
  ```

- A scan that suddenly loses most tracked files (unmounted drive, wrong
  folder) refuses to tombstone them unless you pass `--force-deletes`.

### Not synced

- `syncku.json` and everything under `.syncku/` (tag, state, partial
  downloads, trash, lock)
- symlinks
- paths matched by `.synckuignore` (gitignore-style; the file itself syncs
  like any other)
- subdirectories that contain their own `syncku.json` (nested sync roots)

## Security notes

- File contents, paths, sizes, mtimes and machine tags inside events are
  encrypted with an AES-256-GCM key derived (HKDF-SHA256) from the folder
  private key; events are Ed25519-signed and verified before use.
- Direct connections are mutually authenticated with the same key (see
  above) and encrypted with fresh per-session keys.
- The relay still sees: owner public key, labels (machine tags, file/piece
  content hashes, piece indexes), timestamps and event sizes. Use a private
  relay if even that is too much. There is no forward secrecy.
- Keep machine clocks roughly in sync: versions are ordered by mtime.

## Limitations

- Direct connections need a routable path (same LAN, VPN, port forward,
  NAT-PMP/UPnP mapping, or a successful UDP hole punch). Symmetric NATs can
  defeat punching; syncku then uses the relay — by design.
- A peer must be online at transfer time; the relay is lossy transport, not
  storage. Metadata events eventually expire, but manifests re-announce
  state, so a returning machine reconciles as soon as any holder is online.
- Tombstones expire after 30 days; a machine offline longer than that could
  bring back a deleted file.

## Running as a service

Set `"idle_timeout_secs": 0` in `syncku.json`, then e.g. with systemd:

```ini
# /etc/systemd/system/syncku-notes.service
[Unit]
Description=syncku sync for ~/notes
After=network-online.target

[Service]
ExecStart=/usr/local/bin/syncku /home/me/notes
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now syncku-notes.service
```

Only one syncku instance may sync a given folder at a time (a lock under
`.syncku/` enforces this). Several folders on one machine each want the
default direct port 22000; if it is taken syncku falls back to a free
ephemeral port — set a distinct `"listen"` port (or `"0.0.0.0:0"`) per
folder if you want predictable port mappings.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Files never arrive | At least one machine holding the file must be online at transfer time, and clocks should be roughly in sync (versions order by mtime). `syncku <folder> status` shows pending downloads. |
| No direct connection, always relay | Symmetric NATs can defeat UDP hole punching; relay fallback is by design. Check `listen`/`port_mapping`, or pin a reachable VPS/VPN endpoint in `peers`. |
| `verify` exits non-zero | It lists `changed:`/`missing:`/`new:` files and exits 1 when the folder differs from the last synced state — re-run it once sync has settled. |
| `direct listener ... failed ... ephemeral port` warning | The configured listen port is taken (another folder or program). Give each folder its own `listen` port. |

## Development

```bash
cargo test            # unit tests + two-peer integration tests (fake relay)
cargo build --release
```

The integration tests in `tests/two_peers.rs` run two real `SyncCtx`
instances against an in-memory relay and cover direct-preferred transfer,
relay fallback, delete propagation, conflict preservation, ignore rules and
the single-instance lock.

## License

MIT
