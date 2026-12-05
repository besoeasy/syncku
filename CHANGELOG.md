# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The release workflow reads this file: a version's section becomes the GitHub
Release body. See `RELEASING.md` for the checklist.

## [Unreleased]

### Added

- Folder sync over any Rabta relay with one shared Ed25519 identity
  (`syncku.json`) and a per-machine tag.
- End-to-end encrypted, content-addressed 64 KB chunk transfer with per-chunk
  and whole-file hash verification.
- State manifests: every machine periodically publishes a signed, paged
  snapshot of its file versions and tombstones, so peers that missed events
  reconcile instead of silently diverging.
- Targeted repair requests, random one-file-at-a-time transfers, file
  settling, `.synckuignore` rules and nested sync roots.
- Conflict copies: a pull never overwrites an unsynced local edit; the local
  version is kept as `name.sync-conflict-<machine>-<time>.ext`.
- A trash for remote deletes and replaced versions, kept 48 hours by default
  (`trash_ttl` accepts minutes, hours or days) with `syncku restore`.
- Delete guards: incomplete scans skip delete detection, and a scan that would
  delete most tracked paths is refused unless `--force-deletes` is passed.
- CLI: `init`, `status`, `verify`, `new-tag`, `restore`, and the sync run.
- Shell and PowerShell installers with the `syncku-update` helper.

### Changed

- Pending transfers run one file at a time in random order.
- Tombstones are pruned after 30 days.

### Fixed

- Unreadable files and unreadable subtrees no longer turn into remote deletes.
- A failed local delete is recorded and retried instead of being lost.
- A corrupt partial download no longer retries forever.
