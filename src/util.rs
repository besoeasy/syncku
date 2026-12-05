use anyhow::{Context, Result};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use rand::Rng;
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Chunk size used when the relay's blob limit cannot be read.
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
pub const IGNORE_NAME: &str = ".synckuignore";

#[derive(Clone)]
pub struct IgnoreRules {
    matcher: Option<Gitignore>,
}

impl IgnoreRules {
    pub fn empty() -> Self {
        Self { matcher: None }
    }

    pub fn load(folder: &Path) -> Result<Self> {
        let path = folder.join(IGNORE_NAME);
        if !path.exists() {
            return Ok(Self::empty());
        }
        let mut builder = GitignoreBuilder::new(folder);
        if let Some(err) = builder.add(&path) {
            return Err(anyhow::anyhow!("parse {}: {}", path.display(), err));
        }
        let matcher = builder
            .build()
            .map_err(|e| anyhow::anyhow!("build ignore rules: {}", e))?;
        Ok(Self {
            matcher: Some(matcher),
        })
    }

    pub fn is_ignored(&self, rel: &Path, is_dir: bool) -> bool {
        let Some(matcher) = &self.matcher else {
            return false;
        };
        matcher
            .matched_path_or_any_parents(rel, is_dir)
            .is_ignore()
    }
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn encode_rel_path(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            parts.push(encode_component(os));
        }
    }
    parts.join("/")
}

fn encode_component(os: &OsStr) -> String {
    let mut out = String::new();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        for byte in os.as_bytes() {
            push_byte(&mut out, *byte);
        }
    }
    #[cfg(not(unix))]
    {
        for byte in os.to_string_lossy().as_bytes() {
            push_byte(&mut out, *byte);
        }
    }
    out
}

fn push_byte(out: &mut String, byte: u8) {
    match byte {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
            out.push(byte as char)
        }
        _ => out.push_str(&format!("%{:02X}", byte)),
    }
}

pub fn decode_rel_path(s: &str) -> PathBuf {
    let mut path = PathBuf::new();
    for part in s.split('/') {
        let bytes = decode_component(part);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            path.push(std::ffi::OsString::from_vec(bytes));
        }
        #[cfg(not(unix))]
        {
            path.push(String::from_utf8_lossy(&bytes).to_string());
        }
    }
    path
}

/// Reject event paths that could escape the sync folder or address an
/// internal file. Only the owner can sign events, but a leaked key must not
/// turn into arbitrary file writes.
pub fn is_safe_rel(s: &str) -> bool {
    if s.is_empty() || s.starts_with('/') {
        return false;
    }
    for part in s.split('/') {
        if part.is_empty() {
            return false;
        }
        let bytes = decode_component(part);
        if bytes.is_empty() || bytes == b"." || bytes == b".." {
            return false;
        }
        if bytes.contains(&b'/') || bytes.contains(&0) {
            return false;
        }
    }
    true
}

fn decode_component(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub fn is_temp_name(name: &str) -> bool {
    name.starts_with(".syncku-tmp-")
}

pub fn write_atomic(path: &Path, data: &[u8], mode: Option<u32>) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".syncku-tmp-{:016x}", rand::thread_rng().gen::<u64>()));
    fs::write(&tmp, data).with_context(|| format!("write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(m))?;
        }
    }
    fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

pub fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

pub fn is_skipped_rel(rel: &Path) -> bool {
    if rel == Path::new("syncku.json") {
        return true;
    }
    for comp in rel.components() {
        if let Component::Normal(os) = comp {
            let name = os.to_string_lossy();
            if name == ".syncku" || is_temp_name(&name) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rel_path_roundtrip() {
        for raw in [
            "plain.txt",
            "dir with space/naïve file.txt",
            "a/b/c.bin",
            "100%/weird#name?.txt",
        ] {
            let path = PathBuf::from(raw);
            let encoded = encode_rel_path(&path);
            assert_eq!(decode_rel_path(&encoded), path, "encoded as {}", encoded);
        }
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        assert!(!is_safe_rel(""));
        assert!(!is_safe_rel("/etc/passwd"));
        assert!(!is_safe_rel("../secret"));
        assert!(!is_safe_rel("a/../../b"));
        assert!(!is_safe_rel("a//b"));
        assert!(!is_safe_rel("a/./b"));
        assert!(is_safe_rel("a/b.txt"));
        assert!(is_safe_rel("na%C3%AFve.txt"));
    }

    #[test]
    fn protected_paths_are_skipped() {
        assert!(is_skipped_rel(Path::new("syncku.json")));
        assert!(is_skipped_rel(Path::new(".syncku/state.json")));
        assert!(is_skipped_rel(Path::new("a/.syncku/machine.json")));
        assert!(is_skipped_rel(Path::new("a/.syncku-tmp-123")));
        assert!(!is_skipped_rel(Path::new("a/normal.txt")));
    }

    #[test]
    fn ignore_rules_match_gitignore_patterns() {
        let dir = std::env::temp_dir().join(format!("syncku-ignore-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(IGNORE_NAME),
            "*.log\nbuild/\n!important.log\n",
        )
        .unwrap();
        let rules = IgnoreRules::load(&dir).unwrap();
        assert!(rules.is_ignored(Path::new("error.log"), false));
        assert!(!rules.is_ignored(Path::new("important.log"), false));
        assert!(rules.is_ignored(Path::new("build"), true));
        assert!(rules.is_ignored(Path::new("build/out.bin"), false));
        assert!(!rules.is_ignored(Path::new("src/main.rs"), false));
        let _ = fs::remove_dir_all(&dir);
    }
}
