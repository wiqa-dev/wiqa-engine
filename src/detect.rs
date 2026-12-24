//! Value checks on what the user sent: a regex that can stall a search, and markup that runs script.

use crate::decode::{html_unescape, unquote};
use crate::finding::is_word_char;


/// At `i`: + or * or {n,m}. Returns the length matched.
fn quantifier(c: &[char], i: usize) -> Option<usize> {
    match c.get(i)? {
        '+' | '*' => Some(1),
        '{' => {
            let mut j = i + 1;
            let digits = |j: &mut usize| { let s = *j; while c.get(*j).map_or(false, |d| d.is_ascii_digit()) { *j += 1; } *j > s };
            if !digits(&mut j) { return None; }
            if c.get(j) == Some(&',') { j += 1; digits(&mut j); }
            (c.get(j) == Some(&'}')).then_some(j + 1 - i)
        }
        _ => None,
    }
}

fn skip_ws(c: &[char], mut i: usize) -> usize {
    while c.get(i).map_or(false, |ch| ch.is_whitespace()) { i += 1; }
    i
}

/// (a+)+, (\w*)*, (.+){2,}, (a|aa)+, ((ab)*)+ : catastrophic backtracking shapes.
pub fn regex_risk(value: &str) -> bool {
    if !value.contains('(') {
        return false;
    }
    let c: Vec<char> = value.chars().collect();
    let mut escaped = false; // "\\(" is a bracket in the text, not a group
    for open in 0..c.len() {
        let group = c[open] == '(' && !escaped;
        escaped = c[open] == '\\' && !escaped;
        if !group { continue; }
        let (mut j, mut quantified_inside, mut alternation) = (open + 1, false, false);
        let close = loop {
            match c.get(j) {
                None | Some('(') => break None,
                Some(')') => break Some(j),
                Some('\\') => { if j + 1 >= c.len() { break None; } j += 2; }
                Some(ch) => {
                    if "+*}".contains(*ch) { quantified_inside = true; }
                    if *ch == '|' { alternation = true; }
                    j += 1;
                }
            }
        };
        let Some(close) = close else { continue };
        let after = skip_ws(&c, close + 1);
        if quantified_inside && quantifier(&c, after).is_some() { return true; }
        if alternation && matches!(c.get(after), Some('+') | Some('*')) { return true; }
    }
    for i in 0..c.len() {
        if !"+*}".contains(c[i]) { continue; }
        let close = skip_ws(&c, i + 1);
        if c.get(close) == Some(&')') && quantifier(&c, skip_ws(&c, close + 1)).is_some() {
            return true;
        }
    }
    false
}

const ACTIVE_TAGS: &[&str] = &["script", "iframe", "frame", "frameset", "object", "embed", "applet", "base", "meta"];

fn active_tag(c: &[char], lt: usize) -> bool {
    let mut i = skip_ws(c, lt + 1);
    if c.get(i) == Some(&'/') { i = skip_ws(c, i + 1); }
    ACTIVE_TAGS.iter().any(|tag| {
        let n = tag.len();
        i + n <= c.len()
            && c[i..i + n].iter().copied().eq(tag.chars())
            && c.get(i + n).map_or(true, |ch| !is_word_char(*ch))
    })
}

/// `clean_until`: an earlier tag already scanned up to there and found no handler, so this one,
/// which ends at the same `>`, does not scan it again (keeps "<<<<..." without a ">" linear).
fn event_handler(c: &[char], lt: usize, clean_until: &mut usize) -> bool {
    let i = skip_ws(c, lt + 1);
    if !c.get(i).map_or(false, |ch| ch.is_ascii_lowercase()) { return false; }
    if i + 1 < *clean_until { return false; }
    let mut j = i + 1;
    while j < c.len() && c[j] != '>' {
        if (c[j].is_whitespace() || "/\"'".contains(c[j])) && c.get(j + 1) == Some(&'o') && c.get(j + 2) == Some(&'n') {
            let mut k = j + 3;
            while c.get(k).map_or(false, |ch| ch.is_ascii_lowercase()) { k += 1; }
            if k - (j + 3) >= 3 && c.get(skip_ws(c, k)) == Some(&'=') { return true; }
        }
        j += 1;
    }
    *clean_until = j;
    false
}

fn script_url(text: &[char]) -> bool {
    // browsers drop tabs and line ends anywhere in a link, and control characters before it
    let kept: Vec<usize> = (0..text.len()).filter(|&i| !text[i].is_control()).collect();
    let c: Vec<char> = kept.iter().map(|&i| text[i]).collect();
    for keyword in ["javascript", "vbscript"] {
        let k: Vec<char> = keyword.chars().collect();
        for start in 0..c.len() {
            if start + k.len() > c.len() || c[start..start + k.len()] != k[..] { continue; }
            // before it: the start of the text, or one of = ( " ' ` (spaces allowed)
            let mut b = start;
            while b > 0 && c[b - 1].is_whitespace() { b -= 1; }
            if b > 0 && !"=(\"'`".contains(c[b - 1]) { continue; }
            let colon = skip_ws(&c, start + k.len());
            if c.get(colon) != Some(&':') || c.get(colon + 1).map_or(true, |ch| ch.is_whitespace()) { continue; }
            // "JavaScript:" as the first line of a text is a heading
            if b == 0 && matches!(text[kept[colon] + 1], '\n' | '\r') { continue; }
            return true;
        }
    }
    false
}

fn data_html(c: &[char]) -> bool {
    let k: Vec<char> = "data".chars().collect();
    for start in 0..c.len() {
        if start + 4 > c.len() || c[start..start + 4] != k[..] { continue; }
        if start > 0 && is_word_char(c[start - 1]) { continue; }
        let colon = skip_ws(c, start + 4);
        if c.get(colon) != Some(&':') { continue; }
        let t = skip_ws(c, colon + 1);
        let rest: String = c[t.min(c.len())..].iter().take(9).collect();
        if rest == "text/html" { return true; }
    }
    false
}

/// Markup that would run script if rendered: <script>, <img onerror=...>, javascript: URLs, data:text/html.
/// Plain "<", "<3", "a < b" and HTML that cannot run script pass.
pub fn xss_risk(value: &str) -> bool {
    if !value.contains(['<', ':', '&', '%']) {
        return false;
    }
    let decoded = if value.contains(['&', '%']) { html_unescape(&unquote(value)) } else { value.to_string() };
    let c: Vec<char> = decoded.to_lowercase().chars().collect();
    let mut clean_until = 0;
    (0..c.len()).any(|i| c[i] == '<' && (active_tag(&c, i) || event_handler(&c, i, &mut clean_until))) || script_url(&c) || data_html(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex() {
        for bad in ["(a+)+", "(\\w*)*", "(.+){2,}", "(a|aa)+", "((ab)*)+", "^(\\d+)+$", "(x+x+)+y"] {
            assert!(regex_risk(bad), "{bad}");
        }
        for good in ["(abc)", "a+b*", "(a)+", "\\(a+\\)", "hello (world)", "[a-z]+", "مرحبا (يا) عالم"] {
            assert!(!regex_risk(good), "{good}");
        }
    }

    #[test]
    fn xss() {
        for bad in ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg/onload=alert(1)>",
                    "javascript:alert(1)", "<a href=\"javascript:alert(1)\">x</a>", "&#106;avascript&colon;alert(1)",
                    "%3Cscript%3E", "data:text/html,<b>x", "<a href=\"jav&#x09;ascript:alert(1)\">", "<a href='java&Tab;script:x'>",
                    "<a href='java&NewLine;script:x'>", "java\tscript:x", "javascript:\talert(1)", "<a href=\"\u{1}javascript:x\">", "<a href=java&#10;script:x>", "< ScRiPt >", "<iframe src=x>"] {
            assert!(xss_risk(bad), "{bad}");
        }
        for good in ["a < b", "<3", "I love <b>bold</b>", "use the online tool", "time: 10:30", "عربي <مرحبا>",
                     "Note: javascript is fun", "JavaScript:\n- arrays\n- maps", "I know\njavascript: a lot", "<p class=\"one\">"] {
            assert!(!xss_risk(good), "{good}");
        }
    }
}
