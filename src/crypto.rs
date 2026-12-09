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
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// Canonical JSON: sorted object keys, integers only. Used for event ids /
/// signatures and manifest roots, so it must be byte-stable across machines.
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
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                bail!("floats not allowed in canonical json");
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s)?),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key)?);
                out.push(':');
                write_canonical(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn digest(value: &Value) -> Result<[u8; 32]> {
    Ok(sha256(canonical_json(value)?.as_bytes()))
}

/// HKDF-SHA256 with optional salt. The folder private key is the IKM for most
/// derivations; direct-connection session keys derive from it too.
pub fn hkdf32(seed: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(salt, seed);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| anyhow::anyhow!("hkdf expand failed"))?;
    Ok(okm)
}

pub fn meta_key(seed: &[u8; 32]) -> Result<[u8; 32]> {
    hkdf32(seed, None, META_INFO)
}

/// HMAC-SHA256 built on sha2 (avoids a dedicated crate).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = block[i] ^ 0x36;
        opad[i] = block[i] ^ 0x5c;
    }
    let mut h = Sha256::new();
    h.update(ipad);
    h.update(msg);
    let inner: [u8; 32] = h.finalize().into();
    let mut h = Sha256::new();
    h.update(opad);
    h.update(inner);
    h.finalize().into()
}

pub fn aes_encrypt(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).context("aes key")?;
    cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| anyhow::anyhow!("encrypt failed"))
}

pub fn aes_decrypt(key: &[u8; 32], nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).context("aes key")?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| anyhow::anyhow!("decrypt failed"))
}

pub fn encrypt_meta(seed: &[u8; 32], value: &Value) -> Result<Value> {
    let plaintext = serde_json::to_vec(value)?;
    let key = meta_key(seed)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = aes_encrypt(&key, &nonce, &plaintext)?;
    Ok(json!({"e":1,"n":BASE64.encode(nonce),"d":BASE64.encode(ciphertext)}))
}

pub fn decrypt_meta(seed: &[u8; 32], value: &Value) -> Result<Value> {
    match value.get("e").and_then(Value::as_u64) {
        Some(1) => {}
        Some(v) => bail!("unsupported meta version {v}"),
        None => return Ok(value.clone()), // legacy plaintext tolerance
    }
    let nonce = BASE64.decode(value.get("n").and_then(Value::as_str).context("nonce")?)?;
    let ciphertext = BASE64.decode(value.get("d").and_then(Value::as_str).context("data")?)?;
    if nonce.len() != 12 {
        bail!("bad nonce len");
    }
    let mut n = [0u8; 12];
    n.copy_from_slice(&nonce);
    let key = meta_key(seed)?;
    let plaintext = aes_decrypt(&key, &n, &ciphertext)?;
    Ok(serde_json::from_slice(&plaintext)?)
}

pub fn encrypt_bytes(seed: &[u8; 32], plaintext: &[u8]) -> Result<Value> {
    let key = meta_key(seed)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = aes_encrypt(&key, &nonce, plaintext)?;
    Ok(json!({"e":2,"n":BASE64.encode(nonce),"d":BASE64.encode(ciphertext)}))
}

pub fn decrypt_bytes(seed: &[u8; 32], value: &Value) -> Result<Vec<u8>> {
    match value.get("e").and_then(Value::as_u64) {
        Some(2) => {}
        Some(v) => bail!("unsupported bytes version {v}"),
        None => bail!("missing bytes version"),
    }
    let nonce = BASE64.decode(value.get("n").and_then(Value::as_str).context("nonce")?)?;
    let ciphertext = BASE64.decode(value.get("d").and_then(Value::as_str).context("data")?)?;
    if nonce.len() != 12 {
        bail!("bad nonce len");
    }
    let mut n = [0u8; 12];
    n.copy_from_slice(&nonce);
    let key = meta_key(seed)?;
    aes_decrypt(&key, &n, &ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_rfc4231_case1() {
        let out = hmac_sha256(&[0x0bu8; 20], b"Hi There");
        assert_eq!(
            hex::encode(out),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn canonical_sorts_and_rejects_floats() {
        let v = serde_json::json!({"b":1,"a":[true,null]});
        assert_eq!(canonical_json(&v).unwrap(), "{\"a\":[true,null],\"b\":1}");
        assert!(canonical_json(&serde_json::json!({"x":1.5})).is_err());
    }

    #[test]
    fn meta_roundtrip() {
        let seed = [7u8; 32];
        let v = serde_json::json!({"hello":"world","n":42});
        let sealed = encrypt_meta(&seed, &v).unwrap();
        assert_eq!(decrypt_meta(&seed, &sealed).unwrap(), v);
        assert!(decrypt_meta(&[8u8; 32], &sealed).is_err());
    }
}
