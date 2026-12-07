use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};
use crate::crypto;
use crate::util::now_secs;

pub const MAX_EVENT_BYTES: usize = 100_000;
pub const TTL: i64 = 300; // 5 minutes

pub fn make_envelope(signing: &SigningKey, owner: &str, data: Value, labels: Vec<String>) -> Result<Value> {
    let created_at = now_secs();
    let expires_at = created_at + TTL;
    let data = crypto::encrypt_meta(&signing.to_bytes(), &data)?;
    build(signing, owner, data, labels, created_at, expires_at)
}

pub fn make_envelope_raw(signing: &SigningKey, owner: &str, data: Value, labels: Vec<String>) -> Result<Value> {
    let created_at = now_secs();
    let expires_at = created_at + TTL;
    build(signing, owner, data, labels, created_at, expires_at)
}

fn build(signing: &SigningKey, owner: &str, data: Value, labels: Vec<String>, created_at: i64, expires_at: i64) -> Result<Value> {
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
    let env = Value::Object(fields);
    let size = serde_json::to_vec(&env)?.len();
    if size > MAX_EVENT_BYTES { bail!("event too large: {} bytes", size); }
    Ok(env)
}

pub fn verify(envelope: &Value, public: &VerifyingKey) -> Result<()> {
    let obj = envelope.as_object().context("event not object")?;
    let mut fields = Map::new();
    for k in ["blobs","collection","created_at","data","expires_at","labels","owner"] {
        fields.insert(k.into(), obj.get(k).context("missing field")?.clone());
    }
    let digest = crypto::digest(&Value::Object(fields))?;
    let id = envelope.get("id").and_then(|v| v.as_str()).context("missing id")?;
    if hex::decode(id)? != digest { bail!("id mismatch"); }
    let sig = envelope.get("sig").and_then(|v| v.as_str()).context("missing sig")?;
    let sig_bytes = hex::decode(sig)?; if sig_bytes.len()!=64 { bail!("bad sig len"); }
    let mut arr=[0u8;64]; arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&arr);
    public.verify_strict(&digest, &sig).map_err(|_| anyhow::anyhow!("bad signature"))?;
    Ok(())
}

pub fn data(envelope: &Value, signing: &SigningKey) -> Result<Value> {
    crypto::decrypt_meta(&signing.to_bytes(), envelope.get("data").context("missing data")?)
}
pub fn bytes(envelope: &Value, signing: &SigningKey) -> Result<Vec<u8>> {
    crypto::decrypt_bytes(&signing.to_bytes(), envelope.get("data").context("missing data")?)
}
pub fn created_at(envelope: &Value) -> i64 { envelope.get("created_at").and_then(|v| v.as_i64()).unwrap_or(0) }
pub fn labels(envelope: &Value) -> Vec<String> {
    envelope.get("labels").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn max_piece_event_fits_the_relay_limit() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let chunk = vec![9u8; crate::util::DEFAULT_CHUNK_SIZE];
        let hash = crate::crypto::sha256(&chunk);
        let mut payload = Vec::new();
        payload.extend_from_slice(&40031u32.to_be_bytes());
        payload.extend_from_slice(&40032u32.to_be_bytes());
        payload.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        payload.extend_from_slice(&hash);
        payload.extend_from_slice(&chunk);
        let sealed = crate::crypto::encrypt_bytes(&signing.to_bytes(), &payload).unwrap();
        let labels = vec![
            "machine:0123456789abcdef0123456789abcdef".to_string(),
            "kind:piece".to_string(),
            format!("file:{}", "f".repeat(64)),
            "i:40031".to_string(),
            "n:40032".to_string(),
        ];
        let owner = format!("ed25519:{}", "a".repeat(64));
        let env = make_envelope_raw(&signing, &owner, sealed, labels).unwrap();
        let size = serde_json::to_vec(&env).unwrap().len();
        println!("piece envelope = {size} bytes (limit {MAX_EVENT_BYTES})");
        assert!(size <= MAX_EVENT_BYTES - 1500, "too close to the limit: {size}");
    }
}
