//! Decoding the forms attackers use to hide text: percent-encoding and HTML character references.

/// Percent-decoding as UTF-8; bad sequences become U+FFFD, like Python's urllib.parse.unquote.
pub fn unquote(value: &str) -> String {
    if !value.contains('%') {
        return value.to_string();
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const NAMED: &[(&str, char)] = &[
    ("lt", '<'), ("gt", '>'), ("amp", '&'), ("quot", '"'), ("apos", '\''), ("colon", ':'), ("tab", '\t'),
    ("newline", '\n'), ("lpar", '('), ("rpar", ')'), ("sol", '/'), ("bsol", '\\'), ("equals", '='),
    ("grave", '`'), ("nbsp", '\u{a0}'), ("semi", ';'), ("comma", ','), ("period", '.'), ("excl", '!'),
];

/// HTML character references: &#106; &#x6A; &lt; &colon; ... (semicolon optional, as browsers allow).
pub fn html_unescape(value: &str) -> String {
    if !value.contains('&') {
        return value.to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '&' {
            if let Some((decoded, used)) = reference(&chars[i + 1..]) {
                out.push(decoded);
                i += 1 + used;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn reference(rest: &[char]) -> Option<(char, usize)> {
    if rest.first() == Some(&'#') {
        let (radix, mut j) = if matches!(rest.get(1), Some('x') | Some('X')) { (16, 2) } else { (10, 1) };
        let start = j;
        let mut code: u32 = 0;
        while j < rest.len() && j - start < 8 {
            match rest[j].to_digit(radix) {
                Some(d) => { code = code.saturating_mul(radix).saturating_add(d); j += 1; }
                None => break,
            }
        }
        if j == start { return None; }
        if rest.get(j) == Some(&';') { j += 1; }
        return Some((char::from_u32(code).unwrap_or('\u{fffd}'), j));
    }
    let mut j = 0;
    while j < rest.len() && j < 10 && rest[j].is_ascii_alphabetic() { j += 1; }
    let name: String = rest[..j].iter().collect::<String>().to_ascii_lowercase();
    let decoded = NAMED.iter().find(|(n, _)| *n == name)?.1;
    if rest.get(j) == Some(&';') { j += 1; }
    Some((decoded, j))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent() {
        assert_eq!(unquote("..%2f..%2Fetc"), "../../etc");
        assert_eq!(unquote("%D8%B9%D8%B1%D8%A8%D9%8A"), "عربي");
        assert_eq!(unquote("100%"), "100%");
        assert_eq!(unquote("%zz"), "%zz");
    }

    #[test]
    fn html() {
        assert_eq!(html_unescape("&#106;avascript&colon;x"), "javascript:x");
        assert_eq!(html_unescape("&#x3C;script&gt;"), "<script>");
        assert_eq!(html_unescape("fish &chips"), "fish &chips");
    }
}
