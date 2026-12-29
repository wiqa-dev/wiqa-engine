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
/// Byte matches of valid UTF-8 always start on a character boundary, so byte search gives the same answer.
pub fn find_all(haystack: &str, needle: &str) -> Vec<usize> {
    overlapping(haystack.as_bytes(), needle.as_bytes())
}

/// Every start of `needle` in `hay`, overlapping, in linear time (Knuth-Morris-Pratt), so a long
/// repetitive input cannot make the check slow.
pub fn overlapping<T: PartialEq>(hay: &[T], needle: &[T]) -> Vec<usize> {
    let mut out = Vec::new();
    let m = needle.len();
    if m == 0 || hay.len() < m {
        return out;
    }
    let mut fail = vec![0usize; m];
    let mut k = 0;
    for i in 1..m {
        while k > 0 && needle[i] != needle[k] { k = fail[k - 1]; }
        if needle[i] == needle[k] { k += 1; }
        fail[i] = k;
    }
    k = 0;
    for (i, item) in hay.iter().enumerate() {
        while k > 0 && *item != needle[k] { k = fail[k - 1]; }
        if *item == needle[k] { k += 1; }
        if k == m {
            out.push(i + 1 - m);
            k = fail[k - 1];
        }
    }
    out
}

pub fn is_word_char(c: char) -> bool {
    // the Arabic letters first: asking Unicode about each took most of the time of a long Arabic text
    matches!(c, '\u{621}'..='\u{64a}') || c.is_alphanumeric() || c == '_'
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_letters_that_are_not_looked_up_are_letters() {
        assert!(('\u{621}'..='\u{64a}').all(char::is_alphanumeric));
    }
}
