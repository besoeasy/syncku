use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

use crate::crypto;
use crate::state::FileMeta;

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FileEntry {
    #[serde(rename = "p")]
    pub path: String,
    #[serde(rename = "fh")]
    pub hash: String,
    #[serde(rename = "fs")]
    pub size: u64,
    #[serde(rename = "m")]
    pub mtime: i64,
    #[serde(rename = "n")]
    pub total: u32,
    #[serde(rename = "cs")]
    pub chunk_size: u32,
    /// Machine tag that wrote this version.
    #[serde(rename = "w")]
    pub writer: String,
    #[serde(rename = "d", default, skip_serializing_if = "is_false")]
    pub is_dir: bool,
}

impl FileEntry {
    pub fn from_meta(path: &str, m: &FileMeta) -> Self {
        FileEntry {
            path: path.to_string(),
            hash: m.hash.clone(),
            size: m.size,
            mtime: m.mtime,
            total: m.total,
            chunk_size: m.chunk_size,
            writer: m.writer.clone(),
            is_dir: false,
        }
    }
    pub fn to_meta(&self) -> FileMeta {
        FileMeta {
            size: self.size,
            mtime: self.mtime,
            hash: self.hash.clone(),
            total: self.total,
            chunk_size: self.chunk_size,
            writer: self.writer.clone(),
        }
    }
    /// Last-writer-wins key.
    pub fn version_key(&self) -> (i64, String) {
        (self.mtime, self.writer.clone())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Tomb {
    #[serde(rename = "p")]
    pub path: String,
    #[serde(rename = "t")]
    pub deleted_at: i64,
    #[serde(rename = "w")]
    pub writer: String,
    #[serde(rename = "d", default, skip_serializing_if = "is_false")]
    pub is_dir: bool,
}

impl Tomb {
    pub fn version_key(&self) -> (i64, String) {
        (self.deleted_at, self.writer.clone())
    }
}

/// A complete, root-verified snapshot of one machine's folder: every file
/// version it holds plus every tombstone it knows.
#[derive(Clone, Debug, Default)]
pub struct Manifest {
    pub root: String,
    pub entries: BTreeMap<String, FileEntry>,
    pub tombs: BTreeMap<String, Tomb>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ManifestPage {
    #[serde(rename = "v", default = "one")]
    pub version: u32,
    #[serde(rename = "k")]
    pub kind: String,
    #[serde(rename = "root")]
    pub root: String,
    #[serde(rename = "i")]
    pub index: usize,
    #[serde(rename = "n")]
    pub total_pages: usize,
    #[serde(rename = "e", default)]
    pub entries: Vec<FileEntry>,
    #[serde(rename = "t", default)]
    pub tombs: Vec<Tomb>,
}

fn one() -> u32 {
    1
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Hello {
    #[serde(rename = "v", default = "one")]
    pub version: u32,
    #[serde(rename = "k")]
    pub kind: String,
    #[serde(rename = "t")]
    pub tag: String,
    #[serde(rename = "root")]
    pub root: String,
    #[serde(rename = "files")]
    pub files: usize,
    /// Direct TCP candidates of the sender (`ip:port` list: LAN, VPN,
    /// public-mapped, …). Inside encrypted data, so the relay cannot read it.
    #[serde(rename = "addrs", default)]
    pub addrs: Vec<String>,
    /// UDP punch/transport candidates of the sender.
    #[serde(rename = "udp", default)]
    pub udp_addrs: Vec<String>,
}

pub fn compute_root<'a>(
    entries: impl Iterator<Item = &'a FileEntry>,
    tombs: impl Iterator<Item = &'a Tomb>,
) -> Result<String> {
    let e: Vec<Value> = entries.map(|x| serde_json::to_value(x).unwrap()).collect();
    let t: Vec<Value> = tombs.map(|x| serde_json::to_value(x).unwrap()).collect();
    let digest = crypto::digest(&json!({"e": e, "t": t}))?;
    Ok(hex::encode(digest))
}

/// Plaintext budget per page. Pages are encrypted then base64'd (~+33%), so
/// 44 KB of JSON stays comfortably under the 100 KB event limit.
const PAGE_BUDGET: usize = 44_000;

fn est_len<T: Serialize>(v: &T) -> usize {
    serde_json::to_vec(v).map(|b| b.len()).unwrap_or(200) + 16
}

/// Split a manifest into pages small enough for single relay events.
pub fn pack_pages(manifest: &Manifest) -> Vec<ManifestPage> {
    let mut pages: Vec<ManifestPage> = Vec::new();
    let mut sizes: Vec<usize> = Vec::new();
    let push = |e: Option<FileEntry>,
                t: Option<Tomb>,
                len: usize,
                pages: &mut Vec<ManifestPage>,
                sizes: &mut Vec<usize>| {
        if pages.is_empty() || sizes.last().unwrap() + len > PAGE_BUDGET {
            pages.push(ManifestPage {
                version: 1,
                kind: "manifest".to_string(),
                root: manifest.root.clone(),
                index: 0,
                total_pages: 0,
                entries: Vec::new(),
                tombs: Vec::new(),
            });
            sizes.push(128);
        }
        let last = pages.len() - 1;
        if let Some(e) = e {
            pages[last].entries.push(e);
        }
        if let Some(t) = t {
            pages[last].tombs.push(t);
        }
        *sizes.last_mut().unwrap() += len;
    };
    for e in manifest.entries.values() {
        let len = est_len(e);
        push(Some(e.clone()), None, len, &mut pages, &mut sizes);
    }
    for t in manifest.tombs.values() {
        let len = est_len(t);
        push(None, Some(t.clone()), len, &mut pages, &mut sizes);
    }
    if pages.is_empty() {
        pages.push(ManifestPage {
            version: 1,
            kind: "manifest".to_string(),
            root: manifest.root.clone(),
            index: 0,
            total_pages: 0,
            entries: Vec::new(),
            tombs: Vec::new(),
        });
    }
    let n = pages.len();
    for (i, p) in pages.iter_mut().enumerate() {
        p.index = i;
        p.total_pages = n;
    }
    pages
}

/// Reassemble pages fetched over the relay (or a direct connection) and
/// verify the result hashes to `expected_root`. A peer that cannot produce a
/// complete, matching snapshot is not trusted.
pub fn assemble(pages: Vec<ManifestPage>, expected_root: &str) -> Result<Manifest> {
    if pages.is_empty() {
        bail!("no manifest pages");
    }
    let total = pages[0].total_pages;
    if total == 0 {
        bail!("manifest page with zero total");
    }
    let mut by_index: BTreeMap<usize, &ManifestPage> = BTreeMap::new();
    for p in &pages {
        if p.root != expected_root || p.total_pages != total {
            bail!("manifest page root/total mismatch");
        }
        by_index.insert(p.index, p);
    }
    if by_index.len() != total || (0..total).any(|i| !by_index.contains_key(&i)) {
        bail!("incomplete manifest: {} of {total} pages", by_index.len());
    }
    let mut manifest = Manifest {
        root: expected_root.to_string(),
        entries: BTreeMap::new(),
        tombs: BTreeMap::new(),
    };
    for p in by_index.values() {
        for e in &p.entries {
            manifest.entries.insert(e.path.clone(), (*e).clone());
        }
        for t in &p.tombs {
            manifest.tombs.insert(t.path.clone(), (*t).clone());
        }
    }
    let root = compute_root(manifest.entries.values(), manifest.tombs.values())?;
    if root != expected_root {
        bail!("manifest root mismatch after assembly");
    }
    Ok(manifest)
}

/// One path's winning claim across all peer manifests.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub entry: Option<FileEntry>,
    pub tomb: Option<Tomb>,
}

impl Candidate {
    pub fn is_dir(&self) -> bool {
        match (&self.entry, &self.tomb) {
            (Some(e), _) => e.is_dir,
            (_, Some(t)) => t.is_dir,
            _ => false,
        }
    }
    pub fn version_key(&self) -> (i64, String) {
        match (&self.entry, &self.tomb) {
            (Some(e), _) => e.version_key(),
            (_, Some(t)) => t.version_key(),
            _ => (0, String::new()),
        }
    }
}

/// Merge every peer's claims per path by `(version_time, writer_tag)`.
pub fn merge_winners<'a>(
    manifests: impl Iterator<Item = &'a Manifest>,
) -> BTreeMap<String, Candidate> {
    let mut out: BTreeMap<String, Candidate> = BTreeMap::new();
    let consider =
        |path: &str, cand: Candidate, out: &mut BTreeMap<String, Candidate>| match out.get(path) {
            Some(cur) if cur.version_key() >= cand.version_key() => {}
            _ => {
                out.insert(path.to_string(), cand);
            }
        };
    for m in manifests {
        for e in m.entries.values() {
            consider(
                &e.path,
                Candidate {
                    entry: Some(e.clone()),
                    tomb: None,
                },
                &mut out,
            );
        }
        for t in m.tombs.values() {
            consider(
                &t.path,
                Candidate {
                    entry: None,
                    tomb: Some(t.clone()),
                },
                &mut out,
            );
        }
    }
    out
}

pub fn manifest_from_parts(
    entries: BTreeMap<String, FileEntry>,
    tombs: BTreeMap<String, Tomb>,
) -> Result<Manifest> {
    let root = compute_root(entries.values(), tombs.values())?;
    Ok(Manifest {
        root,
        entries,
        tombs,
    })
}

pub fn empty_root() -> Result<String> {
    compute_root(
        std::iter::empty::<&FileEntry>(),
        std::iter::empty::<&Tomb>(),
    )
    .context("empty manifest root")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, mtime: i64, writer: &str) -> FileEntry {
        FileEntry {
            path: path.into(),
            hash: "ab".repeat(32),
            size: 10,
            mtime,
            total: 1,
            chunk_size: 65536,
            writer: writer.into(),
            is_dir: false,
        }
    }

    #[test]
    fn pack_and_assemble_roundtrip() {
        let mut entries = BTreeMap::new();
        for i in 0..500 {
            let p = format!("dir/file{i:04}.txt");
            entries.insert(p.clone(), entry(&p, 100 + i, "tag1"));
        }
        let mut tombs = BTreeMap::new();
        tombs.insert(
            "gone.txt".into(),
            Tomb {
                path: "gone.txt".into(),
                deleted_at: 42,
                writer: "tag1".into(),
                is_dir: false,
            },
        );
        let m = manifest_from_parts(entries, tombs).unwrap();
        let pages = pack_pages(&m);
        assert!(pages.len() > 1);
        let back = assemble(pages, &m.root).unwrap();
        assert_eq!(back.entries.len(), 500);
        assert_eq!(back.tombs.len(), 1);
    }

    #[test]
    fn assemble_rejects_incomplete() {
        let mut entries = BTreeMap::new();
        entries.insert("a".into(), entry("a", 1, "t"));
        let m = manifest_from_parts(entries, BTreeMap::new()).unwrap();
        let mut pages = pack_pages(&m);
        pages[0].total_pages = 99;
        assert!(assemble(pages, &m.root).is_err());
    }

    #[test]
    fn winners_by_time_then_tag() {
        let m1 = Manifest {
            root: "r1".into(),
            entries: [("a".into(), entry("a", 10, "tag-a"))].into(),
            tombs: BTreeMap::new(),
        };
        let m2 = Manifest {
            root: "r2".into(),
            entries: BTreeMap::new(),
            tombs: BTreeMap::from([(
                "a".to_string(),
                Tomb {
                    path: "a".into(),
                    deleted_at: 10,
                    writer: "tag-b".to_string(),
                    is_dir: false,
                },
            )]),
        };
        let w = merge_winners([&m1, &m2].into_iter());
        // Same time: tag-b wins the tiebreak, so the tombstone wins.
        assert!(w["a"].tomb.is_some());
    }
}
