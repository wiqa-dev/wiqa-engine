//! Path traversal: a file path from the user that escapes the folder the app meant (../../.env), an
//! absolute path the user chose outright (/etc/passwd), or a NUL byte that cuts a name short.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use crate::decode::unquote;
use crate::finding::Finding;
use crate::many::{Many, Next};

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
    let mut seen = HashSet::new();
    strings.iter().flat_map(|value| [value.to_string(), unquote(value)])
        .filter(|variant| suspect(variant) && seen.insert(variant.clone())).collect()
}

/// No system opens a longer path; one is only a way to make the check slow, or to hide a ".." in.
const LONGEST: usize = 40_000;

const CWD: &str = "\u{0}cwd";

/// Absolute, normalised segments. Relative paths hang off a stand-in working folder so ".." past it shows.
fn resolve(path: &str) -> Vec<Cow<'_, str>> {
    let absolute = path.starts_with(['/', '\\']) || has_drive(path);
    let mut out: Vec<Cow<str>> = if absolute { Vec::new() } else { vec![CWD.into()] };
    for (i, seg) in segments(path).enumerate() {
        match seg {
            "" | "." => {}
            ".." => { out.pop(); }
            s if i == 0 && has_drive(path) => out.push(s.to_ascii_lowercase().into()),
            s => out.push(s.into()),
        }
    }
    out
}

/// Where a path stands at each of its separators, worked out once: a request may hold thousands of values that end there.
struct Folders<'a> {
    /// Each folder on the way, by its parent and name, so two ways to one folder get one number.
    names: HashMap<(usize, Cow<'a, str>), usize>,
    /// (place of the separator, folders above it, the folder's number)
    at: Vec<(usize, usize, usize)>,
    /// The numbers of the folders the whole path ends in.
    end: Vec<usize>,
}

impl<'a> Folders<'a> {
    fn of(path: &'a str) -> Self {
        let mut folders = Folders { names: HashMap::new(), at: Vec::new(), end: Vec::new() };
        let mut stack = Vec::new();
        if !(path.starts_with(['/', '\\']) || has_drive(path)) { folders.enter(&mut stack, CWD.into()); }
        let mut from = 0;
        for name in segments(path) {
            match name {
                "" | "." => {}
                ".." => { stack.pop(); }
                s if from == 0 && has_drive(path) => folders.enter(&mut stack, s.to_ascii_lowercase().into()),
                s => folders.enter(&mut stack, s.into()),
            }
            from += name.len();
            folders.at.push((from, stack.len(), stack.last().copied().unwrap_or(0)));
            from += 1;
        }
        folders.end = stack;
        folders
    }

    fn enter(&mut self, stack: &mut Vec<usize>, name: Cow<'a, str>) {
        let next = self.names.len() + 1;
        stack.push(*self.names.entry((stack.last().copied().unwrap_or(0), name)).or_insert(next));
    }

    /// Does the path end inside the folder that the part before `index` names?
    fn stays_inside(&self, path: &str, index: usize) -> bool {
        let Some(separator) = path[..index].rfind(['/', '\\']) else {
            return !path.starts_with(['/', '\\']) && self.names.get(&(0, CWD.into())).is_some_and(|cwd| self.end.first() == Some(cwd));
        };
        let (_, depth, folder) = self.at[self.at.partition_point(|(place, ..)| *place < separator)];
        depth == 0 || self.end.get(depth - 1) == Some(&folder)
    }
}

/// `path` is what the app is about to open; `suspects` comes from [`suspects`] for this request.
pub fn check(path: &str, suspects: &[String]) -> Option<Finding> {
    let suspects: Vec<&str> = suspects.iter().map(String::as_str).filter(|s| s.len() <= path.len()).collect();
    if suspects.is_empty() { return None; }
    let mut first: Vec<Option<usize>> = vec![None; suspects.len()];
    let searched = Many::new(&suspects).search(path.as_bytes(), |index, start| {
        first[index].get_or_insert(start);
        if path.len() > LONGEST { Next::Stop } else { Next::All }
    });
    if first.iter().all(Option::is_none) { return None; }
    if !searched || path.len() > LONGEST {
        return Some(Finding::new("path-traversal", "file", "dot-dot"));
    }
    let folders = Folders::of(path);
    let mut whole = None;
    for (user, found) in suspects.iter().zip(first) {
        let Some(index) = found else { continue };
        if user.contains('\0') {
            return Some(Finding::new("path-traversal", "file", "null-byte"));
        }
        let base = &path[..index];
        if base.is_empty() {
            if segments(user).any(|s| s == "..") {
                return Some(Finding::new("path-traversal", "file", "dot-dot"));
            }
            // the user chose the whole path; a user value that is only a prefix of it is not enough
            if *whole.get_or_insert_with(|| resolve(path)) == resolve(user) && !user.trim_matches(['/', '\\', '~']).is_empty() {
                return Some(Finding::new("path-traversal", "file", "absolute-path"));
            }
            continue;
        }
        if !folders.stays_inside(path, index) {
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
    fn long_paths_and_many_values_cost_little() {
        let started = std::time::Instant::now();
        let nested: Vec<String> = (1..300).map(|n| "/a".repeat(n)).collect();
        let mut users: Vec<&str> = nested.iter().map(String::as_str).collect();
        assert!(check(&format!("/app/u{}", "/a".repeat(19_000)), &suspects(&users)).is_none());
        assert!(check(&format!("/app/u{}", "/a".repeat(30_000)), &suspects(&users)).is_some());
        let many: Vec<String> = (0..50_000).map(|n| format!("%2f{n}")).collect();
        users.extend(many.iter().map(String::as_str));
        assert!(check("/app/u/x.txt", &suspects(&users)).is_none());
        assert!(started.elapsed().as_millis() < 2000, "{:?}", started.elapsed());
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
