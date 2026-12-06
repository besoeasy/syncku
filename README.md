# syncku

**An uncensorable, low-RAM alternative to Syncthing.**

Point it at a folder and every machine that shares that folder's `syncku.json`
keeps a mirror of the folder, using the [Rabta](https://rabta.space) relay
network as transport. No ports, no discovery servers, no accounts, and no
central storage of your files.

[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![License](https://img.shields.io/github/license/besoeasy/syncku)](LICENSE)
[![Release](https://img.shields.io/github/v/release/besoeasy/syncku?include_prereleases)](https://github.com/besoeasy/syncku/releases)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-informational)]()

<img width="1200" height="620" alt="demo" src="https://github.com/user-attachments/assets/655d886e-e730-4bd8-b2ab-5e7f636ae620" />


## Why syncku?

- **Built for censored networks** – plain outgoing HTTP(S) to any Rabta relay.
  No inbound port, no discovery server to block, no DHT to poison, no account
  to shut down. If you can reach the relay, you can sync.
- **Nothing that identifies your machines** – no public device ID. Each machine
  is a random tag, and event metadata is encrypted end to end, so the relay
  sees opaque hashes instead of paths, sizes or machine identities.
- **One binary, one command** – a single Rust binary with a CLI and a JSON
  file. No GUI, no database, no daemon stack.
- **Low RAM** – streaming chunks and small event pages, one file at a time;
  memory follows one chunk, not the size of the folder.
- **Self-healing** – missing chunks are detected, re-requested, and re-published
  by any online peer.
- **Multi-machine** – all machines share one keypair per folder;
  `syncku new-tag` rotates a machine's identity.

At a glance:

| Property | Value |
| --- | --- |
| Sync unit | one folder |
| Identity | one Ed25519 keypair per folder (`syncku.json`) |
| Transport | HTTP(S) to any Rabta relay |
| Discovery | none needed |
| Open ports | none |
| Encryption | AES-256-GCM, chunks sized to the relay blob limit |
| Accounts | none |
| Interface | CLI only, no GUI |
| Binary | one Rust executable |

## Where Syncthing leaves gaps

Syncthing is excellent software and we borrow its ideas. What we change is the
default posture: it puts you in touch with infrastructure you did not choose,
hands out a persistent device ID, and carries a GUI and a database that small
machines pay for.

| | Syncthing (defaults) | syncku |
| --- | --- | --- |
| Central services | Global discovery **on** (device ID and ports announced every 30 min); public relays **on** | None - only the relay URL from `syncku.json` |
| Identity | Persistent device ID shared with discovery and relays; a device ID can be resolved to an IP | Random 128-bit machine tags; no directory maps them to anything |
| Metadata | Discovery and relays learn device IDs, addresses and traffic volume | Paths, sizes, mtimes and tags are end-to-end encrypted |
| Interface | Web GUI daemon listening on a local port | One CLI binary, no listening port |
| Footprint | Go daemon plus a database; commonly hundreds of MB on large folders | Rust binary, no database or GUI; a few MB idle, one chunk at a time |
| Setup | Install, open the GUI, exchange device IDs, add folders | Copy one small JSON file, run `syncku <folder>` |
| Restrictive networks | Needs a direct connection or a relay; discovery can be blocked | Anything that can reach the relay over HTTP works |

Turn Syncthing's discovery and relaying off and wire it by hand and you get
closer - that is roughly the configuration syncku ships as its only mode.

## Install

Prebuilt binaries for Linux (static musl), macOS and Windows are attached to
each [release](https://github.com/besoeasy/syncku/releases).

Shell installer (Linux and macOS):

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/besoeasy/syncku/releases/latest/download/syncku-installer.sh | sh
```

PowerShell installer (Windows):

```powershell
irm https://github.com/besoeasy/syncku/releases/latest/download/syncku-installer.ps1 | iex
```

Or download an archive directly. The target triples are
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
`x86_64-apple-darwin`, `aarch64-apple-darwin`,
`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`:

```bash
# 64-bit Linux, for example
curl -fsSL https://github.com/besoeasy/syncku/releases/latest/download/syncku-x86_64-unknown-linux-musl.tar.xz -o syncku.tar.xz
tar -xJf syncku.tar.xz
sudo install syncku-x86_64-unknown-linux-musl/syncku /usr/local/bin/
```

Or build from source (Rust 1.75+):

```bash
cargo build --release
# binary at target/release/syncku
```

If you installed with the shell or PowerShell installer, a `syncku-update`
helper is installed next to the binary; run it to fetch and install the latest
release. Otherwise, download the new release or re-run the installer.

The binary is self-contained.

## Quick start

On the first machine:

```bash
mkdir ~/notes
syncku init ~/notes           # creates ~/notes/syncku.json
syncku ~/notes                # sync until 1 hour of inactivity
```

Copy `~/notes/syncku.json` to the same folder on every other machine (it is the
shared identity), then run:

```bash
syncku ~/notes
```

Each machine creates its own `.syncku/machine.json` tag on first run. The tag is
never copied between machines.

To keep a machine online permanently, set `"idle_timeout_secs": 0` in
`syncku.json`, then run:

```bash
syncku ~/notes
```

Run as many instances as you like, one per folder. A lock file prevents two
instances from syncing the same folder at once.

## CLI

```
syncku [FOLDER] [COMMAND] [OPTIONS]

Commands
  init       create syncku.json and a machine tag, then exit
  status     show config, identity and state, then exit
  verify     check files against the last synced state using hashes
  new-tag    generate a new machine tag, then exit
  restore    list trashed files, or restore one with --path

Options
  FOLDER            folder to work on (default: current directory)
  --force-deletes   allow a scan to delete most tracked files
  -v, --verbose     debug logs (-vv for trace)
  -q, --quiet       only warnings and errors
```

With no command, `syncku [FOLDER]` syncs the folder. Everything else is
configured in `syncku.json`.

If `syncku.json` is missing, `syncku <folder>` creates a new identity
automatically and prints a reminder to copy it to the other machines.

## Configuration

`syncku.json` lives in the synced folder and is **never synced**:

```json
{
  "version": 1,
  "privatekey": "<64 hex chars>",
  "publickey": "<64 hex chars>",
  "relay": "https://rabta.space",
  "idle_timeout_secs": 3600,
  "log_level": "info",
  "trash_ttl": "48h"
}
```

| Field | Meaning |
| --- | --- |
| `privatekey` | Ed25519 seed. Also the source of the chunk-encryption key. |
| `publickey` | Ed25519 public key; the Rabta `owner` is `ed25519:<publickey>`. |
| `relay` | Rabta base URL. |
| `idle_timeout_secs` | Inactivity before exit; `0` runs forever. |
| `log_level` | `error`, `warn`, `info` (default), `debug` or `trace`; `-v`/`-q` override it. |
| `trash_ttl` | How long trashed files are kept: minutes, hours or days, e.g. `30m`, `48h` (default) or `2d`. |

Keep `syncku.json` private. Anyone with it can read and write the folder.

## How it works

```
 machine A                Rabta relay                machine B
┌──────────┐   publish   ┌────────────┐   pull    ┌──────────┐
│  folder  │ ──────────> │   events   │ ────────> │  folder  │
│  + key   │ <────────── │ (encrypted │ <──────── │  + key   │
└──────────┘   repair    │  chunks)   │  repair   └──────────┘
                         └────────────┘
```

### Identity and machines

One keypair per folder. The public key is the Rabta `owner`, so all machines
with the same `syncku.json` read the same event stream. Each machine stores a
random 128-bit tag in `.syncku/machine.json`; every event carries
`machine:<tag>` and a machine ignores its own events. This separates machines
without needing a second keypair.

### Files and chunks

Files are split into chunks sized to **80% of the relay's per-blob limit**
(`blobs.max_single_bytes` from `/api/v1/node`, about 18 MB on rabta.space),
clamped to 64 KB - 64 MB. The limit is read from the relay at startup and again
whenever the relay refuses a blob as too large, because the relay clamps its
`STORAGE` to free disk at boot and the value can change.

Every file version carries the chunk size it was hashed with (file events,
repair requests and manifest entries), and each machine stores it per file.
Files chunked under an older limit keep syncing, and a scan re-chunks a file
only when its chunks no longer fit in one blob.

Each chunk is encrypted with AES-256-GCM:

- key = HKDF-SHA256(shared private key, random 16-byte salt, `syncku/chunk/v1`)
- nonce = random 12 bytes
- AAD = hex SHA-256 of the plaintext chunk

The encrypted chunk is uploaded as a Rabta **blob**, wrapped in the `RABTA1`
container shape the relay requires. A small event then announces it: the blob
hash in the envelope's `blobs` array (so the relay keeps the blob as long as the
event lives), plus path, file hash, size, mtime, chunk index/count and chunk
hash in `data`. Events never carry file bytes, so they stay around 1 KB.

Blob downloads resume from the last received byte using HTTP `Range`, so a
dropped connection does not restart a multi-megabyte chunk. Abandoned partial
downloads are pruned from `.syncku/partial/` after an hour.

A separate file event announces the finished file and its chunk count. File
events, delete events, directory events, and repair requests all carry the
`meta` label, so pulling metadata does not download chunk payloads.

A file is announced only after it has been unchanged for 100 seconds, so a
download or editor save in progress is not synced halfway through.

### On-demand transfer

Only metadata leaves a machine until another machine asks for the content:

1. A machine that sees a changed file publishes the **file event** (path, file
   hash, size, mtime, chunk count) and nothing else.
2. A machine that pulls the file event but cannot find the chunks publishes a
   **repair request** naming the missing chunk indices. While the download is
   pending it re-announces the request every 10 minutes.
3. Any machine that has the file and sees the request checks that its copy
   still matches the requested file hash, then publishes **only the requested
   chunks**.
4. The requester pages the chunk announcements for that file hash, downloads
   each blob, decrypts and verifies every chunk, fills the partial file,
   verifies the whole-file hash, and renames it into place.

No machine-to-machine connection is needed: announcements, requests and
chunks all travel as signed events through the relay. `syncku verify` hashes
the folder against the last synced state to report changed, missing or new
files.

### State manifests and reconciliation

Events are ephemeral, so a machine that was offline longer than the TTL would
otherwise never learn what it missed. Every machine therefore publishes a
**state manifest**: a signed, paged list of every file version it has
(path, hash, size, mtime, machine tag) plus its tombstones. Each page is a
normal Rabta event, and the whole list has a root hash, so a peer only trusts
a complete snapshot.

Manifests are republished after changes (rate limited) and as a heartbeat at
least every 20 minutes while a machine runs - more often when the relay TTL is
short. A returning machine pulls them, merges every peer's claims per path by
`(mtime, machine tag)`, and queues the paths where the winner differs from its
own state. Transfers run one file at a time in random order, and a repair
request can be addressed to the machine whose manifest claims the file, so
peers do not all re-publish the same chunks.

Directories still travel as directory events; the manifest covers files and
tombstones.

### Conflict resolution

Last writer wins, ordered by `(mtime, machine tag)`. Deletions leave tombstones
with the deletion time and tag, so an old copy that reappears on a peer cannot
resurrect a deleted file. If a file is deleted and re-created by the same
machine, the re-creation wins. Tombstones are kept for 30 days; a machine
offline longer than that could bring back a deleted file.

A pull never throws away an unsynced local edit: if the file on disk changed
since the last sync and its content differs from the incoming version, the
local copy is kept next to it as
`name.sync-conflict-<machine>-<time>.ext` before the pulled version is
installed. Conflict copies are ordinary files, so they sync to the other
machines too; `syncku status` counts them.

### Trash

Files removed by a remote delete event, and old versions replaced by a pull,
are moved to `.syncku/trash/` instead of being destroyed. The trash is pruned
automatically after **48 hours** by default; set `trash_ttl` in `syncku.json`
to change it (`30m`, `12h`, `7d`, ...). It lives inside the sync folder, so it
takes disk space and is never synced.

```bash
syncku restore ~/notes                    # list entries: age, size, path
syncku restore ~/notes --path docs/a.md   # restore the newest copy
```

Restoring never overwrites an existing file; move it away first.

### Empty directories

Directories are mirrored too. A directory create event is published for each
new directory; a directory delete event removes it only when it is empty. If a
directory still has files, removal is retried later, after the file deletes
arrive.

### Auto-repair

A pull that cannot find every chunk on the relay:

1. keeps the partial file in `.syncku/partial/`,
2. records a pending download with the chunks it already has,
3. publishes a repair request naming the missing chunks,
4. retries on later cycles, re-announcing the repair every 10 minutes,
5. drops the pending entry if a tombstone or a newer local edit makes it
   obsolete.

Any online peer that has the file re-publishes the requested chunks. This also
covers relay eviction and event expiry. Downloaded files are verified against
the file hash before they are moved into place.

### TTL and idle exit

Metadata events (files, deletes, directories, manifests) live for **1 hour**.
Chunk announcements and repair requests live for **100 seconds**: the relay is
treated as lossy transport, and anything that expires is simply asked for
again. That keeps megabytes of file data from lingering on a relay shared by
many people, while a peer that was offline can still catch up from manifests.

The relay prices writes (1 battery unit per event, 100 per blob), not TTL
hours, so a low battery does not shorten the TTL; the relay's battery mode is
only logged.

The process exits after 1 hour without a scan change, pull, or successful
repair. Set `"idle_timeout_secs": 0` to run continuously.

### What is not synced

- `syncku.json`
- `.syncku/` (machine tag, state, partial downloads, lock)
- `.syncku-tmp-*` temporary files
- any subdirectory that itself contains `syncku.json` (a nested sync root)
- symlinks
- paths matched by `.synckuignore` (see below)

## Ignoring files

Place a `.synckuignore` file in the sync root to exclude files from sync.
It uses gitignore-style patterns (one per line, `#` comments, `!` negation,
trailing `/` for directories):

```gitignore
# build output
target/
node_modules/
*.log
!important.log
```

Rules are reloaded on each scan/pull cycle. Ignored paths are not published and
remote events for ignored paths are skipped locally. The `.synckuignore` file
itself is a normal file and can be synced like any other file.

## Relay notes

- Events are ephemeral. A machine that was offline longer than the TTL catches
  up from the periodic state manifests as long as at least one machine is
  online; missing chunks are then re-requested and re-published by a peer.
- Keep clocks roughly in sync; Rabta rejects `created_at` timestamps in its
  future.
- Any Rabta relay works. Point `relay` at your own node if you prefer.

## Running as a service

`/etc/systemd/system/syncku@.service`:

```ini
[Unit]
Description=syncku for %i
After=network-online.target

[Service]
ExecStart=/usr/local/bin/syncku %i
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Set `"idle_timeout_secs": 0` in that folder's `syncku.json` so the service
keeps running between changes.

```bash
sudo systemctl enable --now syncku@/home/me/notes.service
```

## Security

- Chunks and event metadata are encrypted with keys derived from the folder
  private key; the relay cannot read file contents, paths, sizes, mtimes or
  machine tags.
- Events are signed with Ed25519 and verified before use. Events from other
  owners are ignored.
- What the relay still sees: the owner public key, labels (random machine tags
  and content hashes), timestamps, event sizes and blob hashes. Use a private
  relay if even that is too much.
- There is no forward secrecy: the same private key decrypts old events.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `another syncku instance is already running` | Stop the other process or remove a stale `.syncku/lock`. |
| `relay rejected blob: HTTP 413` | The relay shrank below this file's chunk size. syncku re-reads the limit and re-chunks the file on the next scan; older versions of the file expire on their own. |
| Files never arrive | Ensure at least one peer with the data is online and clocks are close. |
| `relay battery mode is ...` | The relay is under pressure; writes may be refused until its battery recovers. |
| New machine joins much later | Keep an existing machine running so it can answer repair requests. |

## Development

Build and test with Cargo:

```bash
cargo test
cargo build --release
```

The binary is at `target/release/syncku`.

Release notes live in `CHANGELOG.md` and the release checklist in
`RELEASING.md`. Release bodies on GitHub are generated from the changelog by
cargo-dist.

## Contributing

Issues and pull requests are welcome at
[github.com/besoeasy/syncku](https://github.com/besoeasy/syncku).

## License

MIT
