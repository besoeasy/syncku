use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const META_INFO: &[u8] = b"syncku/meta/v1";

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new(); h.update(data); h.finalize().into()
}
pub fn sha256_hex(data: &[u8]) -> String { hex::encode(sha256(data)) }

pub fn file_hash(chunk_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for c in chunk_hashes { h.update(c); }
    h.finalize().into()
}

pub fn canonical_json(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}
fn write_canonical(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() { out.push_str(&i.to_string()); }
            else if let Some(u) = n.as_u64() { out.push_str(&u.to_string()); }
            else { bail!("floats not allowed"); }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s)?),
        Value::Array(items) => { out.push('['); for (i,item) in items.iter().enumerate(){ if i>0{out.push(',');} write_canonical(item,out)?; } out.push(']'); }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect(); keys.sort();
            out.push('{'); for (i,key) in keys.iter().enumerate(){ if i>0{out.push(',');} out.push_str(&serde_json::to_string(key)?); out.push(':'); write_canonical(&map[*key], out)?; } out.push('}');
        }
    }
    Ok(())
}
pub fn digest(value: &Value) -> Result<[u8; 32]> { Ok(sha256(canonical_json(value)?.as_bytes())) }

fn meta_key(seed: &[u8; 32]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut okm = [0u8; 32];
    hk.expand(META_INFO, &mut okm).map_err(|_| anyhow::anyhow!("hkdf expand failed"))?;
    Ok(okm)
}

pub fn encrypt_meta(seed: &[u8; 32], value: &Value) -> Result<Value> {
    let plaintext = serde_json::to_vec(value)?;
    let key = meta_key(seed)?; let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let mut nonce = [0u8; 12]; OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), plaintext.as_slice()).map_err(|_| anyhow::anyhow!("encrypt failed"))?;
    Ok(json!({"e":1,"n":BASE64.encode(nonce),"d":BASE64.encode(ciphertext)}))
}
pub fn decrypt_meta(seed: &[u8; 32], value: &Value) -> Result<Value> {
    match value.get("e").and_then(Value::as_u64) { Some(1)=>{}, Some(v)=>bail!("unsupported version {v}"), None=>return Ok(value.clone()) }
    let nonce = BASE64.decode(value.get("n").and_then(Value::as_str).context("nonce")?)?;
    let ciphertext = BASE64.decode(value.get("d").and_then(Value::as_str).context("data")?)?;
    let key = meta_key(seed)?; let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let plaintext = cipher.decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice()).map_err(|_| anyhow::anyhow!("decrypt failed"))?;
    Ok(serde_json::from_slice(&plaintext)?)
}

pub fn encrypt_bytes(seed: &[u8; 32], plaintext: &[u8]) -> Result<Value> {
    let key = meta_key(seed)?; let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let mut nonce = [0u8; 12]; OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), plaintext).map_err(|_| anyhow::anyhow!("encrypt failed"))?;
    Ok(json!({"e":2,"n":BASE64.encode(nonce),"d":BASE64.encode(ciphertext)}))
}
pub fn decrypt_bytes(seed: &[u8; 32], value: &Value) -> Result<Vec<u8>> {
    match value.get("e").and_then(Value::as_u64) { Some(2)=>{}, Some(v)=>bail!("unsupported version {v}"), None=>bail!("missing version") }
    let nonce = BASE64.decode(value.get("n").and_then(Value::as_str).context("nonce")?)?;
    let ciphertext = BASE64.decode(value.get("d").and_then(Value::as_str).context("data")?)?;
    let key = meta_key(seed)?; let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let plaintext = cipher.decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice()).map_err(|_| anyhow::anyhow!("decrypt failed"))?;
    Ok(plaintext)
}
