//! A finding: what kind of attack, where it hit, and a short class of the payload (never the raw value).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    pub location: String,
    pub detail: &'static str,
}

impl Finding {
    pub fn new(kind: &'static str, location: impl Into<String>, detail: &'static str) -> Self {
        Finding { kind, location: location.into(), detail }
    }
}

/// Non-overlapping count, like Python's str.count.
pub fn count(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    haystack.matches(needle).count()
}

/// Every start index of `needle` in `haystack`, overlapping, like repeated str.find(needle, i + 1).
pub fn find_all(haystack: &str, needle: &str, limit: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() {
        return out;
    }
    let mut from = 0;
    while from <= haystack.len() && out.len() < limit {
        match haystack[from..].find(needle) {
            Some(i) => {
                let at = from + i;
                out.push(at);
                // advance by one character, not one byte
                from = at + haystack[at..].chars().next().map_or(1, char::len_utf8);
            }
            None => break,
        }
    }
    out
}

pub fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}
