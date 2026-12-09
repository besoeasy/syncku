use anyhow::Result;
use std::fs;
use std::path::Path;

/// Minimal `.synckuignore`: gitignore-style lines, `#` comments, `!` negation,
/// trailing `/` for directories. Patterns without a slash match any path
/// component; patterns with a slash are anchored at the sync root. `*` and
/// `?` globs are supported (no `**` special-casing — `*` may cross `/` in
/// anchored patterns, which is a fine approximation here).
#[derive(Debug, Default)]
pub struct Ignore {
    rules: Vec<Rule>,
}

#[derive(Debug)]
struct Rule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    pattern: String,
}

impl Ignore {
    pub fn load(folder: &Path) -> Self {
        let path = folder.join(".synckuignore");
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Self {
        let mut rules = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, rest) = match line.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, line),
            };
            let (dir_only, rest) = match rest.strip_suffix('/') {
                Some(r) => (true, r),
                None => (false, rest),
            };
            let anchored = rest.contains('/');
            let pattern = rest.trim_start_matches('/').to_string();
            if !pattern.is_empty() {
                rules.push(Rule {
                    negated,
                    dir_only,
                    anchored,
                    pattern,
                });
            }
        }
        Ignore { rules }
    }

    pub fn is_ignored(&self, rel: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir && !matches_parent_dir(rule, rel) {
                continue;
            }
            if rule_matches(rule, rel) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

/// A dir-only rule also matches everything under a matching directory when
/// evaluating a file path.
fn matches_parent_dir(rule: &Rule, rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() < 2 {
        return false;
    }
    for i in 1..parts.len() {
        let parent = parts[..i].join("/");
        if rule_matches(rule, &parent) {
            return true;
        }
    }
    false
}

fn rule_matches(rule: &Rule, rel: &str) -> bool {
    if rule.anchored {
        glob_match(&rule.pattern, rel) || glob_match(&format!("{}/*", rule.pattern), rel)
    } else {
        rel.split('/').any(|c| glob_match(&rule.pattern, c))
    }
}

/// Classic wildcard match with `*` and `?` (iterative, backtracking).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[allow(dead_code)]
fn _unused(_: Result<()>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        let ig = Ignore::parse("# comment\ntarget/\n*.log\n!important.log\nbuild/out\n");
        assert!(ig.is_ignored("target", true));
        assert!(ig.is_ignored("target/app.bin", false));
        assert!(ig.is_ignored("x/y.log", false));
        assert!(!ig.is_ignored("important.log", false));
        assert!(!ig.is_ignored("x/important.log", false));
        assert!(ig.is_ignored("build/out", false));
        assert!(ig.is_ignored("build/out/inner.txt", false));
        assert!(!ig.is_ignored("other/build/out", false));
        assert!(!ig.is_ignored("src/main.rs", false));
    }

    #[test]
    fn dir_only_does_not_match_file() {
        let ig = Ignore::parse("data/\n");
        assert!(ig.is_ignored("data", true));
        assert!(!ig.is_ignored("data", false));
        assert!(ig.is_ignored("data/file.txt", false));
    }
}
