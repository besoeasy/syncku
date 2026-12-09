use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CHUNK_SIZE: usize = 64 * 1024;

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn write_atomic(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = path.parent().context("missing parent")?;
    fs::create_dir_all(parent)?;
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    }
    fs::rename(&tmp, path).with_context(|| format!("rename {}", tmp.display()))?;
    Ok(())
}

pub fn is_safe_rel(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return false;
    }
    let p = Path::new(rel);
    for c in p.components() {
        match c {
            std::path::Component::Normal(_) => {}
            _ => return false,
        }
    }
    true
}

pub fn is_internal(rel: &str) -> bool {
    rel == "syncku.json" || rel == ".syncku" || rel.starts_with(".syncku/")
}

pub fn rel_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

pub fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Modification time as nanoseconds since epoch (0 on error). Used only as a
/// cache key, so it can be finer-grained than the seconds stored on the wire.
pub fn mtime_ns(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

pub fn set_mtime(path: &Path, secs: i64) -> Result<()> {
    let t = UNIX_EPOCH + std::time::Duration::from_secs(secs.max(0) as u64);
    fs::set_times(path, fs::FileTimes::new().set_modified(t))
        .with_context(|| format!("set mtime on {}", path.display()))?;
    Ok(())
}

/// Parse durations like `3600`, `30s`, `15m`, `48h`, `7d`, `1h30m`.
pub fn parse_duration_secs(s: &str) -> Result<i64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty duration");
    }
    if let Ok(n) = s.parse::<i64>() {
        if n < 0 {
            bail!("negative duration");
        }
        return Ok(n);
    }
    let (mut total, mut num) = (0i64, String::new());
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
        } else {
            let mult = match ch {
                's' => 1,
                'm' => 60,
                'h' => 3_600,
                'd' => 86_400,
                _ => bail!("bad duration unit {ch:?}"),
            };
            if num.is_empty() {
                bail!("missing number before {ch:?}");
            }
            total += num.parse::<i64>()? * mult;
            num.clear();
        }
    }
    if !num.is_empty() {
        bail!("trailing number without unit");
    }
    Ok(total)
}

/// `<stem>.sync-conflict-<tag8>-<now>.<ext>` next to `dest`, uniquified.
pub fn conflict_path(dest: &Path, tag: &str, now: i64) -> PathBuf {
    let short: String = tag.chars().take(8).collect();
    let stem = dest
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = dest
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    let dir = dest.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    for i in 0u32.. {
        let suffix = if i == 0 {
            format!(".sync-conflict-{short}-{now}")
        } else {
            format!(".sync-conflict-{short}-{now}-{i}")
        };
        let candidate = dir.join(format!("{stem}{suffix}{ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_secs("3600").unwrap(), 3600);
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("48h").unwrap(), 172800);
        assert_eq!(parse_duration_secs("7d").unwrap(), 604800);
        assert_eq!(parse_duration_secs("1h30m").unwrap(), 5400);
        assert!(parse_duration_secs("5x").is_err());
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("-5").is_err());
        assert!(parse_duration_secs("10m5").is_err());
    }

    #[test]
    fn paths() {
        assert!(is_safe_rel("a/b.txt"));
        assert!(!is_safe_rel("../x"));
        assert!(!is_safe_rel("/abs"));
        assert!(!is_safe_rel("a/../b"));
        assert!(is_internal("syncku.json"));
        assert!(is_internal(".syncku/state.json"));
        assert!(!is_internal("sub/syncku.json"));
    }
}
