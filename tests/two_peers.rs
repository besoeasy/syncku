use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use syncku::config::{ensure_config, Config, Machine};
use syncku::relay::Relay;
use syncku::sync::SyncCtx;
use syncku::util;

/// In-memory Rabta stand-in: stores envelopes, filters by label/since,
/// paginates with a numeric offset cursor.
#[derive(Clone, Default)]
struct FakeRelay {
    events: Arc<Mutex<Vec<Value>>>,
}

impl FakeRelay {
    fn label_count(&self, label: &str) -> usize {
        let events = self.events.lock().unwrap();
        events
            .iter()
            .filter(|e| {
                e.get("labels")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().any(|l| l.as_str() == Some(label)))
                    .unwrap_or(false)
            })
            .count()
    }
}

impl Relay for FakeRelay {
    fn publish(&self, envelope: &Value) -> anyhow::Result<()> {
        self.events.lock().unwrap().push(envelope.clone());
        Ok(())
    }

    fn list_page(
        &self,
        since: i64,
        limit: u32,
        label: Option<&str>,
        cursor: Option<&str>,
    ) -> anyhow::Result<(Vec<Value>, Option<String>)> {
        let now = util::now_secs();
        let mut matched: Vec<Value> = self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| {
                e.get("collection").and_then(Value::as_str) == Some(syncku::event::COLLECTION)
                    && e.get("created_at").and_then(Value::as_i64).unwrap_or(0) >= since
                    && e.get("expires_at")
                        .and_then(Value::as_i64)
                        .unwrap_or(now + 1)
                        > now
                    && label
                        .map(|l| {
                            e.get("labels")
                                .and_then(Value::as_array)
                                .map(|a| a.iter().any(|x| x.as_str() == Some(l)))
                                .unwrap_or(false)
                        })
                        .unwrap_or(true)
            })
            .cloned()
            .collect();
        matched.sort_by(|a, b| {
            let ka = (
                a.get("created_at").and_then(Value::as_i64).unwrap_or(0),
                a.get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            let kb = (
                b.get("created_at").and_then(Value::as_i64).unwrap_or(0),
                b.get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            ka.cmp(&kb)
        });
        let offset: usize = cursor.and_then(|c| c.parse().ok()).unwrap_or(0);
        let end = (offset + limit as usize).min(matched.len());
        let page = matched[offset..end].to_vec();
        let next = if end < matched.len() {
            Some(end.to_string())
        } else {
            None
        };
        Ok((page, next))
    }
}

struct Peer {
    ctx: SyncCtx,
    dir: PathBuf,
    cfg: Config,
    machine: Machine,
}

fn init_log() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = env_logger::Builder::from_env(env_logger::Env::default())
            .format_timestamp_millis()
            .try_init();
    });
}

fn make_peer(
    root: &Path,
    name: &str,
    relay: &Arc<dyn Relay>,
    tag_seed: u32,
    shared: Option<Config>,
    listen: &str,
) -> Peer {
    make_peer_ex(root, name, relay, tag_seed, shared, listen, true)
}

#[allow(clippy::too_many_arguments)]
fn make_peer_ex(
    root: &Path,
    name: &str,
    relay: &Arc<dyn Relay>,
    tag_seed: u32,
    shared: Option<Config>,
    listen: &str,
    direct_tcp: bool,
) -> Peer {
    init_log();
    let dir = root.join(name);
    fs::create_dir_all(&dir).unwrap();
    let mut cfg = match shared {
        Some(c) => {
            c.save(&dir).unwrap();
            c
        }
        None => ensure_config(&dir).unwrap().0,
    };
    cfg.listen = listen.to_string();
    cfg.direct_tcp = direct_tcp;
    cfg.port_mapping = false;
    cfg.stun_servers = Vec::new();
    let machine = Machine {
        tag: format!("{tag_seed:032x}"),
    };
    machine.save(&dir).unwrap();
    let ctx = SyncCtx::with_transport(
        dir.clone(),
        cfg.clone(),
        machine.clone(),
        relay.clone(),
        false,
    )
    .unwrap();
    Peer {
        ctx,
        dir,
        cfg,
        machine,
    }
}

fn write_file(dir: &Path, rel: &str, content: &[u8], mtime: i64) {
    let path = dir.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, content).unwrap();
    util::set_mtime(&path, mtime).unwrap();
}

fn run_until<F: Fn() -> bool>(a: &mut Peer, b: &mut Peer, pred: F, what: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
    while std::time::Instant::now() < deadline {
        a.ctx.tick().unwrap();
        b.ctx.tick().unwrap();
        if pred() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("timed out waiting for: {what}");
}

fn read(dir: &Path, rel: &str) -> Option<Vec<u8>> {
    fs::read(dir.join(rel)).ok()
}

fn find_conflict(dir: &Path, content: &[u8]) -> bool {
    fn walk(dir: &Path, content: &[u8]) -> bool {
        let Ok(rd) = fs::read_dir(dir) else {
            return false;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().map(|n| n == ".syncku").unwrap_or(false) {
                    continue;
                }
                if walk(&path, content) {
                    return true;
                }
            } else if entry
                .file_name()
                .to_string_lossy()
                .contains(".sync-conflict-")
                && fs::read(&path).map(|c| c == content).unwrap_or(false)
            {
                return true;
            }
        }
        false
    }
    walk(dir, content)
}

const BASE: i64 = 1_700_000_000;

#[test]
fn direct_preferred_transfers_data_without_relay_pieces() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeRelay::default();
    let relay: Arc<dyn Relay> = Arc::new(fake.clone());
    let mut a = make_peer(tmp.path(), "a", &relay, 1, None, "127.0.0.1:0");
    let mut b = make_peer(
        tmp.path(),
        "b",
        &relay,
        2,
        Some(a.cfg.clone()),
        "127.0.0.1:0",
    );

    let bdir = b.dir.clone();
    write_file(&a.dir, "notes/a.txt", b"hello direct world", BASE + 100);
    write_file(&a.dir, "empty.bin", b"", BASE + 101);
    fs::create_dir_all(a.dir.join("emptydir")).unwrap();

    run_until(
        &mut a,
        &mut b,
        || {
            read(&bdir, "notes/a.txt").as_deref() == Some(b"hello direct world".as_slice())
                && bdir.join("empty.bin").exists()
                && bdir.join("emptydir").is_dir()
        },
        "direct sync of file, empty file, empty dir",
    );

    assert_eq!(
        fake.label_count("kind:piece"),
        0,
        "pieces should have gone direct, not through the relay"
    );
    assert_eq!(
        fake.label_count("kind:piece_req"),
        0,
        "no relay piece requests should have been needed"
    );
}

#[test]
fn relay_fallback_when_direct_disabled() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeRelay::default();
    let relay: Arc<dyn Relay> = Arc::new(fake.clone());
    let mut a = make_peer(tmp.path(), "a", &relay, 3, None, "off");
    let mut b = make_peer(tmp.path(), "b", &relay, 4, Some(a.cfg.clone()), "off");

    let bdir = b.dir.clone();
    write_file(&a.dir, "data.txt", b"via relay", BASE + 200);
    run_until(
        &mut a,
        &mut b,
        || read(&bdir, "data.txt").as_deref() == Some(b"via relay".as_slice()),
        "relay sync",
    );

    assert!(
        fake.label_count("kind:piece") > 0,
        "expected relay piece events"
    );
    assert!(fake.label_count("kind:piece_req") > 0);
}

#[test]
fn empty_file_syncs_via_relay() {
    // Regression: a zero-byte file has zero pieces, so the relay download
    // path must still create the (empty) partial file its finalize step
    // hashes. The old relay-only code returned early before creating it and
    // then failed every tick with ENOENT. Direct transfer covers empty
    // files already (see direct_preferred_...); this covers the relay path
    // in both directions, plus truncating a synced file down to empty.
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeRelay::default();
    let relay: Arc<dyn Relay> = Arc::new(fake.clone());
    let mut a = make_peer(tmp.path(), "a", &relay, 23, None, "off");
    let mut b = make_peer(tmp.path(), "b", &relay, 24, Some(a.cfg.clone()), "off");

    let (adir, bdir) = (a.dir.clone(), b.dir.clone());

    write_file(&a.dir, "empty.txt", b"", BASE + 900);
    run_until(
        &mut a,
        &mut b,
        || read(&bdir, "empty.txt") == Some(Vec::new()),
        "empty file A->B via relay",
    );

    write_file(&b.dir, "from-b-empty.txt", b"", BASE + 1000);
    run_until(
        &mut a,
        &mut b,
        || read(&adir, "from-b-empty.txt") == Some(Vec::new()),
        "empty file B->A via relay",
    );

    write_file(&a.dir, "doc.txt", b"some content", BASE + 1100);
    run_until(
        &mut a,
        &mut b,
        || read(&bdir, "doc.txt").as_deref() == Some(b"some content".as_slice()),
        "non-empty file syncs before truncation",
    );

    write_file(&a.dir, "doc.txt", b"", BASE + 1200);
    run_until(
        &mut a,
        &mut b,
        || read(&bdir, "doc.txt") == Some(Vec::new()),
        "truncation to empty propagates via relay",
    );
}

#[test]
fn delete_propagates_and_trash_keeps_a_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeRelay::default();
    let relay: Arc<dyn Relay> = Arc::new(fake.clone());
    let mut a = make_peer(tmp.path(), "a", &relay, 5, None, "127.0.0.1:0");
    let mut b = make_peer(
        tmp.path(),
        "b",
        &relay,
        6,
        Some(a.cfg.clone()),
        "127.0.0.1:0",
    );

    let bdir = b.dir.clone();
    write_file(&a.dir, "gone.txt", b"precious", BASE + 300);
    run_until(
        &mut a,
        &mut b,
        || read(&bdir, "gone.txt").is_some(),
        "initial sync",
    );

    fs::remove_file(a.dir.join("gone.txt")).unwrap();
    run_until(
        &mut a,
        &mut b,
        || !bdir.join("gone.txt").exists(),
        "delete propagation",
    );

    let trashed = syncku::trash::list_trash(&b.dir);
    assert!(
        trashed.iter().any(|e| e.rel == "gone.txt"),
        "expected gone.txt in B trash, got {trashed:?}"
    );
}

#[test]
fn concurrent_edits_newer_wins_and_loser_is_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeRelay::default();
    let relay: Arc<dyn Relay> = Arc::new(fake.clone());
    let mut a = make_peer(tmp.path(), "a", &relay, 7, None, "127.0.0.1:0");
    let mut b = make_peer(
        tmp.path(),
        "b",
        &relay,
        8,
        Some(a.cfg.clone()),
        "127.0.0.1:0",
    );

    let (adir, bdir) = (a.dir.clone(), b.dir.clone());
    write_file(&a.dir, "shared.txt", b"version-1", BASE + 400);
    run_until(
        &mut a,
        &mut b,
        || read(&bdir, "shared.txt").is_some(),
        "initial sync",
    );

    write_file(&a.dir, "shared.txt", b"version-A", BASE + 500);
    write_file(&b.dir, "shared.txt", b"version-B-newer", BASE + 600);

    run_until(
        &mut a,
        &mut b,
        || {
            read(&adir, "shared.txt").as_deref() == Some(b"version-B-newer".as_slice())
                && read(&bdir, "shared.txt").as_deref() == Some(b"version-B-newer".as_slice())
                && find_conflict(&bdir, b"version-A")
        },
        "newer wins, loser preserved as conflict copy on both",
    );
}

#[test]
fn ignored_files_are_not_synced() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeRelay::default();
    let relay: Arc<dyn Relay> = Arc::new(fake.clone());
    let mut a = make_peer(tmp.path(), "a", &relay, 9, None, "127.0.0.1:0");
    let mut b = make_peer(
        tmp.path(),
        "b",
        &relay,
        10,
        Some(a.cfg.clone()),
        "127.0.0.1:0",
    );

    let bdir = b.dir.clone();
    write_file(&a.dir, ".synckuignore", b"*.log\n", BASE + 700);
    write_file(&a.dir, "secret.log", b"nope", BASE + 701);
    write_file(&a.dir, "keep.txt", b"keep me", BASE + 702);

    run_until(
        &mut a,
        &mut b,
        || {
            read(&bdir, "keep.txt").as_deref() == Some(b"keep me".as_slice())
                && bdir.join(".synckuignore").exists()
        },
        "keep.txt syncs",
    );
    // Give it a few more rounds to (not) send the secret.
    for _ in 0..6 {
        a.ctx.tick().unwrap();
        b.ctx.tick().unwrap();
    }
    assert!(
        !b.dir.join("secret.log").exists(),
        "ignored file leaked to peer"
    );
}

#[test]
fn udp_hole_punched_transfer_when_tcp_disabled() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeRelay::default();
    let relay: Arc<dyn Relay> = Arc::new(fake.clone());
    let mut a = make_peer_ex(tmp.path(), "a", &relay, 21, None, "127.0.0.1:0", false);
    let mut b = make_peer_ex(
        tmp.path(),
        "b",
        &relay,
        22,
        Some(a.cfg.clone()),
        "127.0.0.1:0",
        false,
    );

    let content: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
    write_file(&a.dir, "big.bin", &content, BASE + 800);

    let expected = content.clone();
    let bdir = b.dir.clone();
    run_until(
        &mut a,
        &mut b,
        || {
            read(&bdir, "big.bin")
                .map(|c| c == expected)
                .unwrap_or(false)
        },
        "UDP hole-punched sync of 200KB file",
    );

    assert_eq!(
        fake.label_count("kind:piece"),
        0,
        "pieces should have gone over punched UDP, not the relay"
    );
    assert_eq!(fake.label_count("kind:piece_req"), 0);
    assert!(
        fake.label_count("kind:offer") >= 1,
        "expected at least one relay-coordinated hole-punch offer"
    );
}

#[test]
fn second_instance_on_same_folder_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeRelay::default();
    let relay: Arc<dyn Relay> = Arc::new(fake.clone());
    let a = make_peer(tmp.path(), "a", &relay, 11, None, "127.0.0.1:0");
    let second = SyncCtx::with_transport(
        a.dir.clone(),
        a.cfg.clone(),
        a.machine.clone(),
        relay.clone(),
        false,
    );
    assert!(second.is_err(), "expected lock refusal");
}
