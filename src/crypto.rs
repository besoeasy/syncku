use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const CHUNK_INFO: &[u8] = b"syncku/chunk/v1";

pub struct EncryptedChunk {
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// SHA-256 over the concatenated raw chunk digests, in file order.
pub fn file_hash(chunk_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for c in chunk_hashes {
        h.update(c);
    }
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
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                bail!("floating point numbers are not allowed in signed data");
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
    let canonical = canonical_json(value)?;
    Ok(sha256(canonical.as_bytes()))
}

fn derive_key(seed: &[u8; 32], salt: &[u8; 16]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), seed);
    let mut okm = [0u8; 32];
    hk.expand(CHUNK_INFO, &mut okm)
        .map_err(|_| anyhow::anyhow!("hkdf expand failed"))?;
    Ok(okm)
}

pub fn encrypt_chunk(
    seed: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedChunk> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let key = derive_key(seed, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("chunk encryption failed"))?;
    Ok(EncryptedChunk {
        salt,
        nonce,
        ciphertext,
    })
}

pub fn decrypt_chunk(
    seed: &[u8; 32],
    salt: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let key = derive_key(seed, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("chunk decryption failed"))?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_sorts_recursively() {
        let value = json!({"b": 2, "a": {"d": [3, 1], "c": "x"}});
        assert_eq!(
            canonical_json(&value).unwrap(),
            r#"{"a":{"c":"x","d":[3,1]},"b":2}"#
        );
    }

    #[test]
    fn canonical_rejects_floats() {
        let value = json!({"a": 1.5});
        assert!(canonical_json(&value).is_err());
    }

    #[test]
    fn chunk_roundtrip() {
        let seed = [7u8; 32];
        let plaintext = b"hello syncku";
        let aad = b"aad";
        let encrypted = encrypt_chunk(&seed, plaintext, aad).unwrap();
        let decrypted = decrypt_chunk(
            &seed,
            &encrypted.salt,
            &encrypted.nonce,
            aad,
            &encrypted.ciphertext,
        )
        .unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn file_hash_empty_is_sha256_empty() {
        assert_eq!(
            hex::encode(file_hash(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
