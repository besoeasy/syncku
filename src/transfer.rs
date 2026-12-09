use anyhow::{bail, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use crate::crypto;
use crate::event;
use crate::relay::Relay;
use crate::state::{Pending, State};
use crate::util;

/// Read a file in `chunk_size` blocks, hashing each block. Returns
/// (file_hash, bytes_read, chunk_count) where file_hash is
/// SHA256(concat(SHA256(chunk))) — zero chunks for an empty file gives
/// SHA256("").
pub fn hash_file(path: &Path, chunk_size: usize) -> Result<([u8; 32], u64, u32)> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; chunk_size.max(1)];
    let mut hasher = Sha256::new();
    let (mut size, mut chunks) = (0u64, 0u32);
    loop {
        let n = read_chunk(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(crypto::sha256(&buf[..n]));
        size += n as u64;
        chunks += 1;
    }
    Ok((hasher.finalize().into(), size, chunks))
}

pub fn read_chunk(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Piece payload: BE32 index ‖ BE32 total ‖ BE32 plain_len ‖ SHA256(chunk) ‖ chunk
pub fn encode_piece_payload(
    index: u32,
    total: u32,
    plain_len: u32,
    chunk_hash: &[u8; 32],
    chunk: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(44 + chunk.len());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&plain_len.to_be_bytes());
    out.extend_from_slice(chunk_hash);
    out.extend_from_slice(chunk);
    out
}

pub fn decode_piece_payload(bytes: &[u8]) -> Result<(u32, u32, u32, [u8; 32], &[u8])> {
    if bytes.len() < 44 {
        bail!("piece payload too short");
    }
    let index = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let total = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    let plain_len = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    let mut ch = [0u8; 32];
    ch.copy_from_slice(&bytes[12..44]);
    Ok((index, total, plain_len, ch, &bytes[44..]))
}

/// Validate one decrypted piece against the pending download and write it into
/// the partial file. Returns true if it was new and usable.
pub fn write_piece(partial: &mut File, p: &Pending, got: &mut HashSet<u32>, bytes: &[u8]) -> bool {
    let Ok((index, total, plain_len, chunk_hash, chunk)) = decode_piece_payload(bytes) else {
        return false;
    };
    if index >= p.total || total != p.total || got.contains(&index) {
        return false;
    }
    if chunk.len() != plain_len as usize || crypto::sha256(chunk) != chunk_hash {
        return false;
    }
    if partial
        .seek(SeekFrom::Start(index as u64 * p.chunk_size as u64))
        .is_err()
        || partial.write_all(chunk).is_err()
    {
        return false;
    }
    got.insert(index);
    true
}

pub fn partial_path(folder: &Path, hash: &str) -> std::path::PathBuf {
    State::partial_dir(folder).join(format!("{hash}.part"))
}

/// Publish a batch of piece events for one file. Runs on a worker thread.
#[allow(clippy::too_many_arguments)]
pub fn publish_piece_batch(
    relay: &Arc<dyn Relay>,
    signing: &SigningKey,
    owner: &str,
    tag: &str,
    path: &Path,
    fh: &str,
    total: u32,
    chunk_size: usize,
    indexes: &[u32],
) -> Result<u32> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; chunk_size];
    let mut sent = 0u32;
    for &index in indexes {
        file.seek(SeekFrom::Start(index as u64 * chunk_size as u64))?;
        let n = read_chunk(&mut file, &mut buf)?;
        let ch = crypto::sha256(&buf[..n]);
        let payload = encode_piece_payload(index, total, n as u32, &ch, &buf[..n]);
        let sealed = crypto::encrypt_bytes(&signing.to_bytes(), &payload)?;
        let labels = vec![
            format!("machine:{tag}"),
            "kind:piece".into(),
            format!("piece:{fh}"),
            format!("i:{index}"),
            format!("n:{total}"),
        ];
        let env = event::make_envelope_raw(signing, owner, sealed, labels, event::TTL_PIECE)?;
        relay.publish(&env)?;
        sent += 1;
    }
    Ok(sent)
}

/// Relay fallback fetch: page `piece:<fh>` events, write verified chunks into
/// the partial file. Returns (indexes now present, newest event timestamp).
/// This is only used when no direct connection to a holder succeeded.
pub fn fetch_pieces_relay(
    folder: &Path,
    relay: &Arc<dyn Relay>,
    signing: &SigningKey,
    verifying: &VerifyingKey,
    p: &Pending,
) -> Result<(Vec<u32>, i64)> {
    let partial = partial_path(folder, &p.hash);
    util::ensure_parent(&partial)?;
    // Always (re)create/resize the partial first — including zero-byte files,
    // whose finalize step hashes this file.
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false) // keep already-fetched pieces; set_len sizes it below
        .read(true)
        .write(true)
        .open(&partial)?;
    f.set_len(p.size)?;
    let mut got: HashSet<u32> = p.have.iter().copied().filter(|i| *i < p.total).collect();
    if got.len() as u32 == p.total {
        // Complete on paper, but only trust it if the partial really has the
        // right size; otherwise the indexes were bogus and we start over.
        let ok = f.metadata().map(|m| m.len() == p.size).unwrap_or(false);
        if ok {
            return Ok((got.into_iter().collect(), p.last_piece_at));
        }
        got.clear();
    }
    // Fast path: only scan events newer than the last fetch. Once stalled,
    // rescan from 0 — cursor pages can shift under concurrent publishing,
    // and the relay TTL bounds how much history a rescan can see anyway.
    let since = if p.repair_attempts > 0 || p.last_piece_at == 0 {
        0
    } else {
        p.last_piece_at.saturating_sub(1)
    };
    let mut newest = p.last_piece_at;
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    loop {
        let (events, next) = relay.list_page(
            since,
            100,
            Some(&format!("piece:{}", p.hash)),
            cursor.as_deref(),
        )?;
        for env in &events {
            if !event::labels(env).iter().any(|l| l == "kind:piece") {
                continue;
            }
            let created = event::created_at(env);
            if created > newest {
                newest = created;
            }
            if event::verify(env, verifying).is_err() {
                continue;
            }
            let Ok(bytes) = event::bytes(env, signing) else {
                continue;
            };
            write_piece(&mut f, p, &mut got, &bytes);
        }
        if got.len() as u32 == p.total {
            break;
        }
        match next {
            Some(n) if seen_cursors.insert(n.clone()) => cursor = Some(n),
            _ => break,
        }
    }
    f.flush()?;
    let mut v: Vec<u32> = got.into_iter().collect();
    v.sort_unstable();
    Ok((v, newest))
}
