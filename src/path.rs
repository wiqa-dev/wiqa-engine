//! Path traversal: a file path from the user that escapes the folder the app meant (../../.env), an
//! absolute path the user chose outright (/etc/passwd), or a NUL byte that cuts a name short.

use crate::decode::unquote;
use crate::finding::Finding;

fn has_drive(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\')
}

fn segments(value: &str) -> impl Iterator<Item = &str> {
    value.split(|c| c == '/' || c == '\\')
}

fn suspect(value: &str) -> bool {
    value.contains('\0') || value.starts_with(['/', '\\', '~']) || has_drive(value) || segments(value).any(|s| s == "..")
}

/// User strings that look like a path trick, as sent and percent-decoded.
pub fn suspects(strings: &[&str]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for value in strings {
        for variant in [value.to_string(), unquote(value)] {
            if suspect(&variant) && !found.contains(&variant) {
                found.push(variant);
            }
        }
    }
    found
}

const CWD: &str = "\u{0}cwd";

/// Absolute, normalised segments. Relative paths hang off a stand-in working folder so ".." past it shows.
fn resolve(path: &str) -> Vec<String> {
    let absolute = path.starts_with(['/', '\\']) || has_drive(path);
    let mut out: Vec<String> = if absolute { Vec::new() } else { vec![CWD.to_string()] };
    for (i, seg) in segments(path).enumerate() {
        match seg {
            "" | "." => {}
            ".." => { out.pop(); }
            s if i == 0 && has_drive(path) => out.push(s.to_ascii_lowercase()),
            s => out.push(s.to_string()),
        }
    }
    out
}

fn inside(path: &str, folder: &str) -> bool {
    let (p, f) = (resolve(path), resolve(if folder.is_empty() { "." } else { folder }));
    p.len() >= f.len() && p[..f.len()] == f[..]
}

fn dirname(base: &str) -> &str {
    match base.rfind(['/', '\\']) {
        Some(i) if i == 0 => &base[..1],
        Some(i) => &base[..i],
        None => "",
    }
}

/// `path` is what the app is about to open; `suspects` comes from [`suspects`] for this request.
pub fn check(path: &str, suspects: &[String]) -> Option<Finding> {
    for user in suspects {
        let Some(index) = path.find(user.as_str()) else { continue };
        if user.contains('\0') {
            return Some(Finding::new("path-traversal", "file", "null-byte"));
        }
        let base = &path[..index];
        if base.is_empty() {
            if segments(user).any(|s| s == "..") {
                return Some(Finding::new("path-traversal", "file", "dot-dot"));
            }
            // the user chose the whole path; a user value that is only a prefix of it is not enough
            if resolve(path) == resolve(user) && !user.trim_matches(['/', '\\', '~']).is_empty() {
                return Some(Finding::new("path-traversal", "file", "absolute-path"));
            }
            continue;
        }
        let folder = if base.ends_with(['/', '\\']) { base } else { dirname(base) };
        if !inside(path, folder) {
            let detail = if user.contains("..") { "dot-dot" } else { "absolute-path" };
            return Some(Finding::new("path-traversal", "file", detail));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(user: &str, path: &str) -> bool {
        check(path, &suspects(&[user])).is_some()
    }

    #[test]
    fn traversal_variants_are_caught() {
        assert!(hit("../../etc/passwd", "/app/uploads/../../etc/passwd"));
        assert!(hit("..\\..\\windows\\win.ini", "/app/uploads/..\\..\\windows\\win.ini"));
        assert!(hit("..%2f..%2fetc%2fpasswd", "/app/uploads/../../etc/passwd"));
        assert!(hit("/etc/passwd", "/etc/passwd"));
        assert!(hit("report.pdf\0.png", "/app/uploads/report.pdf\0.png"));
        assert!(hit("../.env", "../.env"));
        assert!(hit("C:\\Windows\\win.ini", "C:\\Windows\\win.ini"));
    }

    #[test]
    fn ordinary_names_pass() {
        for user in ["report.pdf", "صورة.png", "a..b.txt", "v1.2..3.zip", "....//notes.txt", "sub/dir/file.txt"] {
            assert!(!hit(user, &format!("/app/uploads/{user}")), "{user}");
        }
        // a user value that is only a prefix of the real path
        assert!(!hit("/home", "/home/app/config.json"));
        // staying inside after a harmless ..
        assert!(!hit("a/../b.txt", "/app/uploads/a/../b.txt"));
    }
}
