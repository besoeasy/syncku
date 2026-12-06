use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};

use crate::crypto;
use crate::util::now_secs;

/// Rabta rejects events larger than 100 KB (100 * 1000 bytes).
pub const MAX_EVENT_BYTES: usize = 100_000;
/// Every event lives for one hour. The relay allows 60 seconds to 400 days,
/// and its battery price is per write, not per hour of TTL.
pub const DEFAULT_TTL: i64 = 3600;

pub fn make_envelope(
    signing: &SigningKey,
    owner: &str,
    data: Value,
    labels: Vec<String>,
    blobs: Vec<String>,
    ttl: i64,
) -> Result<Value> {
    let created_at = now_secs();
    let expires_at = created_at + ttl;
    // Everything in `data` (paths, sizes, mtimes, tags) is sealed with the
    // folder key; the relay only sees the envelope around it.
    let data = crypto::encrypt_meta(&signing.to_bytes(), &data)?;
    let mut fields = Map::new();
    fields.insert("blobs".into(), json!(blobs));
    fields.insert("collection".into(), json!("syncku/v1"));
    fields.insert("created_at".into(), json!(created_at));
    fields.insert("data".into(), data);
    fields.insert("expires_at".into(), json!(expires_at));
    fields.insert("labels".into(), json!(labels));
    fields.insert("owner".into(), json!(owner));
    let digest = crypto::digest(&Value::Object(fields.clone()))?;
    fields.insert("id".into(), json!(hex::encode(digest)));
    let sig = signing.sign(&digest);
    fields.insert("sig".into(), json!(hex::encode(sig.to_bytes())));
    let envelope = Value::Object(fields);
    let size = serde_json::to_vec(&envelope)?.len();
    if size > MAX_EVENT_BYTES {
        bail!(
            "event is {} bytes, over the {} byte relay limit",
            size,
            MAX_EVENT_BYTES
        );
    }
    Ok(envelope)
}

pub fn verify_envelope(envelope: &Value, public: &VerifyingKey) -> Result<()> {
    let fields = select_fields(envelope)?;
    let digest = crypto::digest(&fields)?;
    let id = envelope
        .get("id")
        .and_then(|v| v.as_str())
        .context("event missing id")?;
    if hex::decode(id)? != digest {
        bail!("event id does not match digest");
    }
    let sig_hex = envelope
        .get("sig")
        .and_then(|v| v.as_str())
        .context("event missing sig")?;
    let sig_bytes = hex::decode(sig_hex)?;
    if sig_bytes.len() != 64 {
        bail!("event signature has wrong length");
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&arr);
    public
        .verify_strict(&digest, &sig)
        .map_err(|_| anyhow::anyhow!("event signature is invalid"))?;
    Ok(())
}

fn select_fields(envelope: &Value) -> Result<Value> {
    let obj = envelope.as_object().context("event is not an object")?;
    let mut fields = Map::new();
    for key in [
        "blobs",
        "collection",
        "created_at",
        "data",
        "expires_at",
        "labels",
        "owner",
    ] {
        let value = obj
            .get(key)
            .with_context(|| format!("event missing {}", key))?;
        fields.insert(key.to_string(), value.clone());
    }
    Ok(Value::Object(fields))
}

/// The event's `data`, decrypted with the folder key.
pub fn event_data(envelope: &Value, signing: &SigningKey) -> Result<Value> {
    let data = envelope.get("data").context("event missing data")?;
    crypto::decrypt_meta(&signing.to_bytes(), data)
}

pub fn event_created_at(envelope: &Value) -> i64 {
    envelope
        .get("created_at")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
}

pub fn piece_labels(tag: &str, file_hash: &str, index: u32, blob_hash: &str) -> Vec<String> {
    vec![
        format!("machine:{}", tag),
        "kind:piece".to_string(),
        format!("file:{}", file_hash),
        format!("i:{}", index),
        format!("bh:{}", blob_hash),
    ]
}

pub fn file_labels(tag: &str, file_hash: &str) -> Vec<String> {
    vec![
        format!("machine:{}", tag),
        "meta".to_string(),
        "kind:file".to_string(),
        format!("file:{}", file_hash),
    ]
}

pub fn delete_labels(tag: &str) -> Vec<String> {
    vec![
        format!("machine:{}", tag),
        "meta".to_string(),
        "kind:delete".to_string(),
    ]
}

pub fn repair_labels(tag: &str, file_hash: &str) -> Vec<String> {
    vec![
        format!("machine:{}", tag),
        "meta".to_string(),
        "kind:repair".to_string(),
        format!("file:{}", file_hash),
    ]
}

pub fn dir_labels(tag: &str, kind: &str) -> Vec<String> {
    vec![
        format!("machine:{}", tag),
        "meta".to_string(),
        format!("kind:{}", kind),
    ]
}

/// Announce one piece that was uploaded as a blob. Labels carry the piece
/// index and blob hash for fast lookup; data stays encrypted.
#[allow(clippy::too_many_arguments)]
pub fn piece_data(
    tag: &str,
    path: &str,
    file_hash: &str,
    file_size: u64,
    mtime: i64,
    index: u32,
    total: u32,
    chunk_hash: &str,
    blob_hash: &str,
    chunk_size: u32,
    plaintext_len: u32,
) -> Value {
    json!({
        "v": 3,
        "k": "p",
        "t": tag,
        "p": path,
        "fh": file_hash,
        "fs": file_size,
        "m": mtime,
        "i": index,
        "n": total,
        "h": chunk_hash,
        "bh": blob_hash,
        "cs": chunk_size,
        "z": plaintext_len,
    })
}

pub fn file_data(
    tag: &str,
    path: &str,
    file_hash: &str,
    file_size: u64,
    mtime: i64,
    total: u32,
    chunk_size: u32,
    manifest_blob_hash: &str,
    manifest_len: u32,
) -> Value {
    json!({
        "v": 3,
        "k": "f",
        "t": tag,
        "p": path,
        "fh": file_hash,
        "fs": file_size,
        "m": mtime,
        "n": total,
        "cs": chunk_size,
        "mb": manifest_blob_hash,
        "ml": manifest_len,
    })
}

pub fn delete_data(tag: &str, path: &str, mtime: i64) -> Value {
    json!({
        "v": 1,
        "k": "d",
        "t": tag,
        "p": path,
        "m": mtime,
    })
}

pub fn repair_data(
    tag: &str,
    path: &str,
    file_hash: &str,
    missing: &[u32],
    target: Option<&str>,
    chunk_size: u32,
) -> Value {
    let mut data = json!({
        "v": 3,
        "k": "r",
        "t": tag,
        "p": path,
        "fh": file_hash,
        "miss": missing,
        "cs": chunk_size,
    });
    if let Some(target) = target {
        data["to"] = json!(target);
    }
    data
}

pub fn dir_data(tag: &str, path: &str, mtime: i64) -> Value {
    json!({
        "v": 1,
        "k": "m",
        "t": tag,
        "p": path,
        "m": mtime,
    })
}

pub fn dir_delete_data(tag: &str, path: &str, mtime: i64) -> Value {
    json!({
        "v": 1,
        "k": "x",
        "t": tag,
        "p": path,
        "m": mtime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn envelope_roundtrip() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let verifying = signing.verifying_key();
        let data = json!({"k": "f", "p": "a.txt", "n": 0});
        let envelope = make_envelope(
            &signing,
            "ed25519:aa",
            data.clone(),
            vec!["machine:bb".to_string()],
            vec![],
            3600,
        )
        .unwrap();
        verify_envelope(&envelope, &verifying).unwrap();
        // The payload is sealed: the path is not visible in the envelope.
        assert!(envelope["data"].get("p").is_none());
        assert_eq!(event_data(&envelope, &signing).unwrap(), data);
    }

    #[test]
    fn piece_event_is_small() {
        let signing = SigningKey::from_bytes(&[5u8; 32]);
        let data = piece_data(
            "tag",
            "some/deep/path/file.bin",
            &"f".repeat(64),
            4_000_000,
            1_700_000_000,
            3,
            62,
            &"a".repeat(64),
            &"b".repeat(64),
            64 * 1024,
            64 * 1024,
        );
        assert!(data.get("d").is_none());
        let blob_hash = "b".repeat(64);
        let envelope = make_envelope(
            &signing,
            "ed25519:aa",
            data,
            piece_labels("tag", &"f".repeat(64), 3, &blob_hash),
            vec![blob_hash.clone()],
            3600,
        )
        .unwrap();
        assert_eq!(envelope["blobs"][0], serde_json::json!(blob_hash));
        let size = serde_json::to_vec(&envelope).unwrap().len();
        assert!(size < MAX_EVENT_BYTES / 5, "event was {} bytes", size);
    }
}
