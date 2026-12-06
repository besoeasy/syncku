use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

use crate::state::State;

/// A claim about a path: the machine has this file version, or knows the
/// path was deleted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Tombstone,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
    pub hash: String,
    pub size: u64,
    pub mtime: i64,
    pub tag: String,
    /// Chunk size the file hash was computed with.
    pub chunk_size: u64,
    /// Manifest blob hash for v3 piece transfer.
    pub manifest_blob: String,
    /// Manifest plaintext length.
    pub manifest_len: u32,
}

/// One page of a machine's state manifest.
#[derive(Clone)]
pub struct Page {
    pub gen: i64,
    pub index: u32,
    pub pages: u32,
    pub count: u32,
    pub root: String,
    pub entries: Vec<Entry>,
}

/// A complete manifest that passed the page-count and root checks.
pub struct Complete {
    pub gen: i64,
    pub root: String,
    pub entries: Vec<Entry>,
}

/// Assembles paged manifests from peers, keyed by machine and root hash.
#[derive(Default)]
pub struct Assembler {
    partials: HashMap<(String, String), Partial>,
}

struct Partial {
    gen: i64,
    pages: u32,
    count: u32,
    received: BTreeMap<u32, Vec<Entry>>,
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one page. Returns a complete, root-checked manifest when the last
    /// page arrives.
    pub fn insert(&mut self, tag: &str, page: Page, now: i64, ttl: i64) -> Option<Complete> {
        let cutoff = now - ttl;
        self.partials.retain(|_, partial| partial.gen >= cutoff);
        let key = (tag.to_string(), page.root.clone());
        let complete = {
            let partial = self
                .partials
                .entry(key.clone())
                .or_insert_with(|| Partial {
                    gen: page.gen,
                    pages: page.pages,
                    count: page.count,
                    received: BTreeMap::new(),
                });
            if partial.gen != page.gen
                || partial.pages != page.pages
                || partial.count != page.count
            {
                *partial = Partial {
                    gen: page.gen,
                    pages: page.pages,
                    count: page.count,
                    received: BTreeMap::new(),
                };
            }
            partial.received.insert(page.index, page.entries);
            partial.received.len() as u32 == partial.pages
        };
        if !complete {
            return None;
        }
        let partial = self.partials.remove(&key)?;
        let mut entries = Vec::with_capacity(partial.count as usize);
        for index in 0..partial.pages {
            let batch = partial.received.get(&index)?;
            entries.extend(batch.iter().cloned());
        }
        if entries.len() as u32 != partial.count || root(&entries) != page.root {
            return None;
        }
        self.partials.retain(|(peer, _), _| peer != tag);
        Some(Complete {
            gen: partial.gen,
            root: page.root,
            entries,
        })
    }
}

fn kind_rank(kind: Kind) -> u8 {
    match kind {
        Kind::File => 0,
        Kind::Tombstone => 1,
    }
}

/// Everything this machine currently claims: live files and tombstones.
pub fn local_entries(state: &State, machine: &str) -> Vec<Entry> {
    let mut entries = Vec::with_capacity(state.files.len() + state.tombstones.len());
    for (path, file) in &state.files {
        entries.push(Entry {
            path: path.clone(),
            kind: Kind::File,
            hash: file.hash.clone(),
            size: file.size,
            mtime: file.mtime,
            tag: if file.tag.is_empty() {
                machine.to_string()
            } else {
                file.tag.clone()
            },
            chunk_size: if file.chunk_size == 0 {
                crate::util::DEFAULT_CHUNK_SIZE as u64
            } else {
                file.chunk_size
            },
            manifest_blob: file.manifest_blob.clone(),
            manifest_len: file.manifest_len,
        });
    }
    for (path, tomb) in &state.tombstones {
        entries.push(Entry {
            path: path.clone(),
            kind: Kind::Tombstone,
            hash: String::new(),
            size: 0,
            mtime: tomb.mtime,
            tag: tomb.tag.clone(),
            chunk_size: 0,
            manifest_blob: String::new(),
            manifest_len: 0,
        });
    }
    entries.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| kind_rank(a.kind).cmp(&kind_rank(b.kind)))
    });
    entries
}

/// Checksum of a whole manifest. Order matters: entries must be sorted by
/// path (and kind) before this is called.
pub fn root(entries: &[Entry]) -> String {
    let mut hasher = Sha256::new();
    for entry in entries {
        hasher.update(entry.path.as_bytes());
        hasher.update([0]);
        hasher.update([kind_rank(entry.kind)]);
        hasher.update(entry.hash.as_bytes());
        hasher.update([0]);
        hasher.update(entry.size.to_le_bytes());
        hasher.update(entry.mtime.to_le_bytes());
        hasher.update(entry.tag.as_bytes());
        hasher.update([0]);
        hasher.update(entry.chunk_size.to_le_bytes());
        hasher.update(entry.manifest_blob.as_bytes());
        hasher.update([0]);
        hasher.update(entry.manifest_len.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

fn entry_value(entry: &Entry) -> Value {
    json!([
        entry.path,
        match entry.kind {
            Kind::File => "f",
            Kind::Tombstone => "x",
        },
        entry.hash,
        entry.size,
        entry.mtime,
        entry.tag,
        entry.chunk_size,
        entry.manifest_blob,
        entry.manifest_len,
    ])
}

/// Serialized size of one entry, used to pack pages under the relay limit.
pub fn entry_len(entry: &Entry) -> usize {
    serde_json::to_vec(&entry_value(entry))
        .map(|raw| raw.len())
        .unwrap_or(0)
}

/// Split entries into pages that stay under `budget` serialized bytes.
pub fn pack(entries: &[Entry], budget: usize) -> Vec<Vec<Entry>> {
    let mut pages = Vec::new();
    let mut current = Vec::new();
    let mut used = 1_000; // page fields and envelope
    for entry in entries {
        let len = entry_len(entry) + 1;
        if !current.is_empty() && used + len > budget {
            pages.push(std::mem::take(&mut current));
            used = 1_000;
        }
        used += len;
        current.push(entry.clone());
    }
    pages.push(current);
    pages
}

#[allow(clippy::too_many_arguments)]
pub fn page_data(
    tag: &str,
    gen: i64,
    index: u32,
    pages: u32,
    count: u32,
    root: &str,
    entries: &[Entry],
) -> Value {
    json!({
        "v": 1,
        "k": "s",
        "t": tag,
        "g": gen,
        "i": index,
        "n": pages,
        "c": count,
        "r": root,
        "e": entries.iter().map(entry_value).collect::<Vec<_>>(),
    })
}

pub fn page_labels(tag: &str) -> Vec<String> {
    vec![
        format!("machine:{}", tag),
        "meta".to_string(),
        "kind:state".to_string(),
        format!("state:{}", tag),
    ]
}

pub fn parse_page(data: &Value) -> Result<Option<Page>> {
    if data.get("k").and_then(Value::as_str) != Some("s") {
        return Ok(None);
    }
    let gen = data
        .get("g")
        .and_then(Value::as_i64)
        .context("manifest missing generation")?;
    let index = data
        .get("i")
        .and_then(Value::as_u64)
        .context("manifest missing page index")? as u32;
    let pages = data
        .get("n")
        .and_then(Value::as_u64)
        .context("manifest missing page count")? as u32;
    let count = data
        .get("c")
        .and_then(Value::as_u64)
        .context("manifest missing entry count")? as u32;
    let root = data
        .get("r")
        .and_then(Value::as_str)
        .context("manifest missing root")?
        .to_string();
    if pages == 0 || index >= pages {
        bail!("manifest has invalid page numbers");
    }
    let items = data
        .get("e")
        .and_then(Value::as_array)
        .context("manifest missing entries")?;
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let parts = item.as_array().context("manifest entry is not an array")?;
        // Old manifests have six/seven fields; v3 adds manifest blob hash/len.
        if parts.len() < 6 || parts.len() > 9 {
            bail!("manifest entry has the wrong shape");
        }
        let path = parts[0].as_str().context("manifest path")?.to_string();
        if !crate::util::is_safe_rel(&path) {
            bail!("unsafe path in manifest: {}", path);
        }
        let kind = match parts[1].as_str() {
            Some("f") => Kind::File,
            Some("x") => Kind::Tombstone,
            _ => bail!("unknown manifest entry kind"),
        };
        entries.push(Entry {
            path,
            kind,
            hash: parts[2].as_str().unwrap_or_default().to_string(),
            size: parts[3].as_u64().unwrap_or(0),
            mtime: parts[4].as_i64().unwrap_or(0),
            tag: parts[5].as_str().unwrap_or_default().to_string(),
            chunk_size: parts
                .get(6)
                .and_then(Value::as_u64)
                .unwrap_or(crate::util::DEFAULT_CHUNK_SIZE as u64),
            manifest_blob: parts.get(7).and_then(Value::as_str).unwrap_or_default().to_string(),
            manifest_len: parts.get(8).and_then(Value::as_u64).unwrap_or(0) as u32,
        });
    }
    Ok(Some(Page {
        gen,
        index,
        pages,
        count,
        root,
        entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{FileState, Tombstone};
    use std::collections::HashMap;

    fn entry(path: &str, kind: Kind, hash: &str, mtime: i64, tag: &str) -> Entry {
        Entry {
            path: path.to_string(),
            kind,
            hash: hash.to_string(),
            size: 10,
            mtime,
            tag: tag.to_string(),
            chunk_size: crate::util::DEFAULT_CHUNK_SIZE as u64,
            manifest_blob: String::new(),
            manifest_len: 0,
        }
    }

    #[test]
    fn local_entries_include_files_and_tombstones_sorted() {
        let state = State {
            files: HashMap::from([(
                "b.txt".to_string(),
                FileState {
                    size: 1,
                    mtime: 5,
                    mtime_ns: 0,
                    hash: "bb".to_string(),
                    tag: "t1".to_string(),
                    chunk_size: 0,
                    manifest_blob: String::new(),
                    manifest_len: 0,
                },
            )]),
            tombstones: HashMap::from([(
                "a.txt".to_string(),
                Tombstone {
                    mtime: 3,
                    tag: "t2".to_string(),
                },
            )]),
            ..Default::default()
        };
        let entries = local_entries(&state, "me");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, "a.txt");
        assert_eq!(entries[0].kind, Kind::Tombstone);
        assert_eq!(entries[1].path, "b.txt");
        assert_eq!(entries[1].kind, Kind::File);
    }

    #[test]
    fn root_changes_with_content() {
        let a = vec![entry("a.txt", Kind::File, "aa", 1, "t")];
        let b = vec![entry("a.txt", Kind::File, "bb", 1, "t")];
        assert_ne!(root(&a), root(&b));
        assert_eq!(root(&a), root(&a.clone()));
    }

    #[test]
    fn packed_pages_fit_the_relay_limit() {
        let entries: Vec<Entry> = (0..2_000)
            .map(|i| Entry {
                path: format!("some/deep/directory/file-{}.bin", i),
                kind: Kind::File,
                hash: "a".repeat(64),
                size: 12_345,
                mtime: 1_700_000_000,
                tag: "0123456789abcdef0123456789abcdef".to_string(),
                chunk_size: 64 * 1024,
                manifest_blob: String::new(),
                manifest_len: 0,
            })
            .collect();
        let budget = crate::event::MAX_EVENT_BYTES - 30_000;
        let pages = pack(&entries, budget);
        assert!(pages.len() > 1);
        let root = root(&entries);
        let signing = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        for (index, page) in pages.iter().enumerate() {
            let data = page_data(
                "tag",
                1,
                index as u32,
                pages.len() as u32,
                entries.len() as u32,
                &root,
                page,
            );
            let raw = serde_json::to_vec(&data).unwrap();
            assert!(
                raw.len() < crate::event::MAX_EVENT_BYTES,
                "page {} was {} bytes",
                index,
                raw.len()
            );
            // The encrypted envelope must still fit the relay's event cap.
            crate::event::make_envelope(
                &signing,
                "ed25519:aa",
                data,
                page_labels("tag"),
                vec![],
                3600,
            )
            .unwrap();
        }
        let total: usize = pages.iter().map(|page| page.len()).sum();
        assert_eq!(total, entries.len());
    }

    #[test]
    fn assembler_needs_every_page_and_checks_the_root() {
        let entries: Vec<Entry> = (0..5)
            .map(|i| entry(&format!("f{}.txt", i), Kind::File, "aa", i as i64, "t"))
            .collect();
        let root = root(&entries);
        let page = |index: u32, entries: Vec<Entry>| Page {
            gen: 10,
            index,
            pages: 2,
            count: 5,
            root: root.clone(),
            entries,
        };
        let first = page(0, entries[..3].to_vec());
        let second = page(1, entries[3..].to_vec());

        let mut assembler = Assembler::new();
        assert!(assembler.insert("peer", first.clone(), 100, 3600).is_none());
        let done = assembler.insert("peer", second.clone(), 100, 3600).unwrap();
        assert_eq!(done.root, root);
        assert_eq!(done.entries.len(), 5);

        let mut assembler = Assembler::new();
        assert!(assembler.insert("peer", first.clone(), 100, 3600).is_none());
        let mut tampered = second.clone();
        tampered.entries[0].hash = "bb".to_string();
        assert!(assembler.insert("peer", tampered, 100, 3600).is_none());
    }

    #[test]
    fn assembler_drops_expired_fragments() {
        let entries = vec![entry("a.txt", Kind::File, "aa", 1, "t")];
        let root = root(&entries);
        let page = |index: u32, entries: Vec<Entry>| Page {
            gen: 10,
            index,
            pages: 2,
            count: 1,
            root: root.clone(),
            entries,
        };
        let mut assembler = Assembler::new();
        assert!(assembler.insert("peer", page(0, entries.clone()), 100, 3600).is_none());
        assert!(assembler.insert("peer", page(1, vec![]), 100 + 3600, 3600).is_none());
    }

    #[test]
    fn page_roundtrip() {
        let entries = vec![
            entry("a.txt", Kind::File, "aa", 1, "t1"),
            entry("b/c.txt", Kind::Tombstone, "", 2, "t2"),
        ];
        let root = root(&entries);
        let data = page_data("tag", 7, 0, 1, entries.len() as u32, &root, &entries);
        let page = parse_page(&data).unwrap().unwrap();
        assert_eq!(page.gen, 7);
        assert_eq!(page.root, root);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[1].path, "b/c.txt");
        assert_eq!(page.entries[1].kind, Kind::Tombstone);
        assert_eq!(
            page.entries[0].chunk_size,
            crate::util::DEFAULT_CHUNK_SIZE as u64
        );
    }

    #[test]
    fn old_six_field_entries_still_parse() {
        let data = serde_json::json!({
            "v": 1, "k": "s", "t": "tag", "g": 1, "i": 0, "n": 1, "c": 1, "r": "root",
            "e": [["a.txt", "f", "aa", 10, 5, "t1"]],
        });
        let page = parse_page(&data).unwrap().unwrap();
        assert_eq!(page.entries[0].path, "a.txt");
        assert_eq!(
            page.entries[0].chunk_size,
            crate::util::DEFAULT_CHUNK_SIZE as u64
        );
    }
}
