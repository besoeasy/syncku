use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const CHUNK_INFO: &[u8] = b"syncku/chunk/v1";
/// Key material for encrypting event metadata (paths, sizes, mtimes, tags).
pub const META_INFO: &[u8] = b"syncku/meta/v1";

/// The relay only stores blobs that look like its own encrypted container:
/// magic, version, a 16-byte salt, ciphertext and a 16-byte tag, at least
/// 64 bytes. It validates the shape, not the contents, so our AES-GCM chunk
/// is carried inside it unchanged.
const CONTAINER_MAGIC: &[u8; 6] = b"RABTA1";
const CONTAINER_VERSION: u8 = 1;
const CONTAINER_MIN: usize = 64;
/// magic(6) + version(1) + salt(16) + nonce(12)
const CONTAINER_HEADER: usize = 7 + 16 + 12;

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

/// Encrypt one chunk. Salt and nonce are derived from the AAD (the chunk hash)
/// instead of being random: the same chunk always produces the same blob, so a
/// peer re-serving it yields the same blob hash and an interrupted download can
/// resume. The chunk hash is unique per plaintext, so a nonce never repeats for
/// different data. The trade-off is that equal chunks look equal on the relay.
pub fn encrypt_chunk(
    seed: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedChunk> {
    let digest = sha256(aad);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest[..16]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[16..28]);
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

fn derive_meta_key(seed: &[u8; 32]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut okm = [0u8; 32];
    hk.expand(META_INFO, &mut okm)
        .map_err(|_| anyhow::anyhow!("hkdf expand failed"))?;
    Ok(okm)
}

/// Encrypt an event's `data` payload so only holders of the folder key can
/// read it. The relay still sees labels, timestamps and blob hashes.
pub fn encrypt_meta(seed: &[u8; 32], value: &Value) -> Result<Value> {
    let plaintext = serde_json::to_vec(value)?;
    let key = derive_meta_key(seed)?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
        .map_err(|_| anyhow::anyhow!("metadata encryption failed"))?;
    Ok(json!({
        "e": 1,
        "n": BASE64.encode(nonce),
        "d": BASE64.encode(ciphertext),
    }))
}

/// Decrypt `data`; plaintext payloads from older versions pass through.
pub fn decrypt_meta(seed: &[u8; 32], value: &Value) -> Result<Value> {
    match value.get("e").and_then(Value::as_u64) {
        None => return Ok(value.clone()),
        Some(1) => {}
        Some(version) => bail!("unsupported metadata version {}", version),
    }
    let nonce_b64 = value
        .get("n")
        .and_then(Value::as_str)
        .context("metadata missing nonce")?;
    let data_b64 = value
        .get("d")
        .and_then(Value::as_str)
        .context("metadata missing payload")?;
    let nonce = BASE64.decode(nonce_b64)?;
    if nonce.len() != 12 {
        bail!("metadata nonce has the wrong length");
    }
    let ciphertext = BASE64.decode(data_b64)?;
    let key = derive_meta_key(seed)?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
        .map_err(|_| anyhow::anyhow!("metadata decryption failed"))?;
    Ok(serde_json::from_slice(&plaintext)?)
}

/// Encrypt raw bytes for event-carried piece payloads (single base64, no JSON nesting).
pub fn encrypt_bytes(seed: &[u8; 32], plaintext: &[u8]) -> Result<Value> {
    let key = derive_meta_key(seed)?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| anyhow::anyhow!("payload encryption failed"))?;
    Ok(json!({
        "e": 2,
        "n": BASE64.encode(nonce),
        "d": BASE64.encode(ciphertext),
    }))
}

pub fn decrypt_bytes(seed: &[u8; 32], value: &Value) -> Result<Vec<u8>> {
    match value.get("e").and_then(Value::as_u64) {
        Some(2) => {}
        Some(version) => bail!("unsupported payload version {}", version),
        None => bail!("missing payload version"),
    }
    let nonce_b64 = value.get("n").and_then(Value::as_str).context("payload missing nonce")?;
    let data_b64 = value.get("d").and_then(Value::as_str).context("payload missing data")?;
    let nonce = BASE64.decode(nonce_b64)?;
    if nonce.len() != 12 { bail!("payload nonce has the wrong length"); }
    let ciphertext = BASE64.decode(data_b64)?;
    let key = derive_meta_key(seed)?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("aes key")?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
        .map_err(|_| anyhow::anyhow!("payload decryption failed"))?;
    Ok(plaintext)
}

/// Wrap an encrypted chunk in the RABTA1 shape the relay expects. Padding to
/// the 64-byte minimum is ignored on the way back.
pub fn wrap_container(salt: &[u8; 16], nonce: &[u8; 12], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONTAINER_HEADER + ciphertext.len() + 16);
    out.extend_from_slice(CONTAINER_MAGIC);
    out.push(CONTAINER_VERSION);
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext);
    if out.len() < CONTAINER_MIN {
        out.resize(CONTAINER_MIN, 0);
    }
    out
}

/// Take a container apart. `plaintext_len` is the chunk's plaintext size, so
/// the ciphertext length (with its 16-byte tag) is known and any padding is
/// ignored.
pub fn unwrap_container(
    body: &[u8],
    plaintext_len: usize,
) -> Result<([u8; 16], [u8; 12], Vec<u8>)> {
    if body.len() < CONTAINER_HEADER + 16 {
        bail!("blob is only {} bytes", body.len());
    }
    if &body[..6] != CONTAINER_MAGIC {
        bail!("blob does not start with RABTA1");
    }
    if body[6] != CONTAINER_VERSION {
        bail!("unsupported blob container version {}", body[6]);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&body[7..23]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&body[23..35]);
    let ciphertext_len = plaintext_len + 16;
    if body.len() < CONTAINER_HEADER + ciphertext_len {
        bail!("blob is shorter than its chunk");
    }
    Ok((
        salt,
        nonce,
        body[CONTAINER_HEADER..CONTAINER_HEADER + ciphertext_len].to_vec(),
    ))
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
    fn chunk_encryption_is_deterministic() {
        let seed = [7u8; 32];
        let a = encrypt_chunk(&seed, b"same", b"aad-1").unwrap();
        let b = encrypt_chunk(&seed, b"same", b"aad-1").unwrap();
        assert_eq!(a.salt, b.salt);
        assert_eq!(a.nonce, b.nonce);
        assert_eq!(a.ciphertext, b.ciphertext);
        let c = encrypt_chunk(&seed, b"same", b"aad-2").unwrap();
        assert_ne!(a.nonce, c.nonce);
        assert_ne!(a.ciphertext, c.ciphertext);
    }

    #[test]
    fn metadata_roundtrip_and_legacy() {
        let seed = [9u8; 32];
        let plain = json!({"k": "f", "p": "secret name.txt", "m": 5});
        let sealed = encrypt_meta(&seed, &plain).unwrap();
        assert!(sealed.get("p").is_none());
        assert_eq!(decrypt_meta(&seed, &sealed).unwrap(), plain);
        // A different key cannot read it.
        assert!(decrypt_meta(&[8u8; 32], &sealed).is_err());
        // Payloads written by older versions are plaintext.
        assert_eq!(decrypt_meta(&seed, &plain).unwrap(), plain);
    }

    #[test]
    fn container_roundtrip_handles_padding() {
        let salt = [3u8; 16];
        let nonce = [4u8; 12];
        // A one-byte chunk is smaller than the relay minimum and gets padded.
        let body = wrap_container(&salt, &nonce, &[7u8; 17]);
        assert_eq!(body.len(), CONTAINER_MIN);
        assert_eq!(&body[..6], b"RABTA1");
        let (got_salt, got_nonce, ciphertext) = unwrap_container(&body, 1).unwrap();
        assert_eq!(got_salt, salt);
        assert_eq!(got_nonce, nonce);
        assert_eq!(ciphertext, vec![7u8; 17]);

        // Larger payloads are not padded.
        let body = wrap_container(&salt, &nonce, &[9u8; 1000]);
        assert_eq!(body.len(), CONTAINER_HEADER + 1000);
        let (_, _, ciphertext) = unwrap_container(&body, 984).unwrap();
        assert_eq!(ciphertext.len(), 1000);
    }

    #[test]
    fn container_rejects_foreign_bodies() {
        assert!(unwrap_container(b"not a container at all, definitely not", 1).is_err());
        let mut body = wrap_container(&[0u8; 16], &[0u8; 12], &[1u8; 32]);
        body[6] = 9;
        assert!(unwrap_container(&body, 16).is_err());
        // Claims a larger chunk than the body holds.
        assert!(unwrap_container(&body, 10_000).is_err());
    }

    #[test]
    fn file_hash_empty_is_sha256_empty() {
        assert_eq!(
            hex::encode(file_hash(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
