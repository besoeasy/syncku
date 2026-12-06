use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};

use crate::crypto;
use crate::util::now_secs;

/// Rabta rejects events larger than 100 KB (100 * 1000 bytes).
pub const MAX_EVENT_BYTES: usize = 100_000;
/// Short TTL: pieces are re-announced on demand.
pub const DEFAULT_TTL: i64 = 300;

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
        bail!("event is {} bytes, over the {} byte relay limit", size, MAX_EVENT_BYTES);
    }
    Ok(envelope)
}

/// Like make_envelope but `data` is already a sealed payload Value.
pub fn make_envelope_raw_data(
    signing: &SigningKey,
    owner: &str,
    data: Value,
    labels: Vec<String>,
    ttl: i64,
) -> Result<Value> {
    let created_at = now_secs();
    let expires_at = created_at + ttl;
    let mut fields = Map::new();
    fields.insert("blobs".into(), json!([]));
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
        bail!("event is {} bytes, over the {} byte relay limit", size, MAX_EVENT_BYTES);
    }
    Ok(envelope)
}

pub fn verify_envelope(envelope: &Value, public: &VerifyingKey) -> Result<()> {
    let fields = select_fields(envelope)?;
    let digest = crypto::digest(&fields)?;
    let id = envelope.get("id").and_then(|v| v.as_str()).context("event missing id")?;
    if hex::decode(id)? != digest { bail!("event id does not match digest"); }
    let sig_hex = envelope.get("sig").and_then(|v| v.as_str()).context("event missing sig")?;
    let sig_bytes = hex::decode(sig_hex)?;
    if sig_bytes.len() != 64 { bail!("event signature has wrong length"); }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&arr);
    public.verify_strict(&digest, &sig).map_err(|_| anyhow::anyhow!("event signature is invalid"))?;
    Ok(())
}

fn select_fields(envelope: &Value) -> Result<Value> {
    let obj = envelope.as_object().context("event is not an object")?;
    let mut fields = Map::new();
    for key in ["blobs","collection","created_at","data","expires_at","labels","owner"] {
        let value = obj.get(key).with_context(|| format!("event missing {}", key))?;
        fields.insert(key.to_string(), value.clone());
    }
    Ok(Value::Object(fields))
}

pub fn event_data(envelope: &Value, signing: &SigningKey) -> Result<Value> {
    let data = envelope.get("data").context("event missing data")?;
    crypto::decrypt_meta(&signing.to_bytes(), data)
}

pub fn event_bytes(envelope: &Value, signing: &SigningKey) -> Result<Vec<u8>> {
    let data = envelope.get("data").context("event missing data")?;
    crypto::decrypt_bytes(&signing.to_bytes(), data)
}

pub fn event_created_at(envelope: &Value) -> i64 {
    envelope.get("created_at").and_then(|v| v.as_i64()).unwrap_or(0)
}

pub fn piece_labels(tag: &str, file_hash: &str, index: u32, total: u32) -> Vec<String> {
    vec![
        format!("machine:{}", tag),
        "kind:piece".to_string(),
        format!("file:{}", file_hash),
        format!("i:{}", index),
        format!("n:{}", total),
    ]
}

pub fn file_labels(tag: &str, file_hash: &str) -> Vec<String> {
    vec![format!("machine:{}", tag), "meta".to_string(), "kind:file".to_string(), format!("file:{}", file_hash)]
}

pub fn delete_labels(tag: &str) -> Vec<String> {
    vec![format!("machine:{}", tag), "meta".to_string(), "kind:delete".to_string()]
}

pub fn repair_labels(tag: &str, file_hash: &str) -> Vec<String> {
    vec![format!("machine:{}", tag), "meta".to_string(), "kind:repair".to_string(), format!("file:{}", file_hash)]
}

pub fn dir_labels(tag: &str, kind: &str) -> Vec<String> {
    vec![format!("machine:{}", tag), "meta".to_string(), format!("kind:{}", kind)]
}

pub fn file_data(tag: &str, path: &str, file_hash: &str, file_size: u64, mtime: i64, total: u32, chunk_size: u32) -> Value {
    json!({"v":4,"k":"f","t":tag,"p":path,"fh":file_hash,"fs":file_size,"m":mtime,"n":total,"cs":chunk_size})
}

pub fn delete_data(tag: &str, path: &str, mtime: i64) -> Value {
    json!({"v":1,"k":"d","t":tag,"p":path,"m":mtime})
}

pub fn repair_data(tag: &str, path: &str, file_hash: &str, missing: &[u32], target: Option<&str>, chunk_size: u32) -> Value {
    let mut data = json!({"v":4,"k":"r","t":tag,"p":path,"fh":file_hash,"miss":missing,"cs":chunk_size});
    if let Some(target) = target { data["to"] = json!(target); }
    data
}

pub fn dir_data(tag: &str, path: &str, mtime: i64) -> Value { json!({"v":1,"k":"m","t":tag,"p":path,"m":mtime}) }
pub fn dir_delete_data(tag: &str, path: &str, mtime: i64) -> Value { json!({"v":1,"k":"x","t":tag,"p":path,"m":mtime}) }

/// Compact piece payload: [u32 index][u32 total][u32 plain_len][32 chunk_hash][chunk bytes]
pub fn encode_piece_payload(index: u32, total: u32, plain_len: u32, chunk_hash: &[u8; 32], chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 4 + 4 + 32 + chunk.len());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&plain_len.to_be_bytes());
    out.extend_from_slice(chunk_hash);
    out.extend_from_slice(chunk);
    out
}

pub fn decode_piece_payload(bytes: &[u8]) -> Result<(u32, u32, u32, [u8; 32], Vec<u8>)> {
    if bytes.len() < 4 + 4 + 4 + 32 { bail!("piece payload too short"); }
    let index = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let total = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    let plain_len = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    let mut ch = [0u8; 32];
    ch.copy_from_slice(&bytes[12..44]);
    let chunk = bytes[44..].to_vec();
    Ok((index, total, plain_len, ch, chunk))
}
