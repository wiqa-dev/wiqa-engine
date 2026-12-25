//! What an app makes of a text before it glues it into a statement or a command: an item of a list, a word of a search,
//! the text decoded once more, without its tags, with other spaces or in capitals.
//!
//! The user's own text is judged as it is, whatever it holds. A form of it is only a guess at what the app did, and a
//! statement of the app's own holds words that people write too ("ORDER BY", "id=5", 'new'). So only a form that could be
//! an attack by itself is looked for.

use std::collections::HashSet;

use crate::finding::is_word_char;
use crate::sql::meaningful;

/// How many times over a text is read as encoded.
const MOST_DECODING: usize = 2;
const SHORTEST_PIECE: usize = 3;
/// Letters in the longest text that an app makes a file name, an address or a search out of.
const LONGEST_NAME: usize = 4096;
/// Between the app's own quotes these join a text to the statement.
const OPERATORS: &[&str] = &[
    "or", "and", "xor", "not", "is", "in", "like", "ilike", "rlike", "regexp", "glob", "match", "between", "div", "mod", "collate",
];
const CLAUSES: &[&str] = &[
    "union", "select", "insert", "update", "delete", "drop", "exec", "execute", "having", "order", "group", "limit", "into", "from", "where",
];
/// Functions no app writes with a name people use: they wait, read files or tell about the server.
const FUNCTIONS: &[&str] = &[
    "sleep", "pg_sleep", "benchmark", "extractvalue", "updatexml", "load_file", "load_extension", "randomblob", "pg_read_file", "xp_cmdshell",
    "version", "database", "user", "current_setting", "char", "chr", "ascii", "substr", "substring",
];

/// What an app may make of these texts that could be an attack by itself, up to `most` bytes long each, in lower case (ASCII
/// letters): to be looked for in the statement or the command in lower case.
pub fn forms(texts: &[&str], shell: bool, most: usize) -> Vec<String> {
    let mut out = Forms { most, tells: if shell { runs } else { injects }, seen: HashSet::new(), kept: Vec::new() };
    each(texts, shell, most, |form| out.keep(form));
    out.kept
}

/// Could be an SQL injection by itself: what `forms` keeps of what `each` makes.
pub fn attacks_sql(form: &str) -> bool { injects(form) }

/// The same forms, with those that are no attack and those that come twice, each given to `keep`.
pub fn each(texts: &[&str], shell: bool, most: usize, mut keep: impl FnMut(&str)) {
    let mut keep = |form: &str| {
        let form = form.trim();
        if !form.is_empty() && form.len() <= most { keep(form); }
    };
    for text in texts {
        let text = text.trim();
        if !meaningful(text) && !text.contains(['\\', '$']) { continue; }
        for reading in readings(&text.to_ascii_lowercase()) {
            keep(&reading);
            tidied(&reading, most, &mut keep);
            if !shell { escaped_for(&reading, most, &mut keep); }
            pieces(&reading, shell, &mut keep);
        }
    }
}

struct Forms { most: usize, tells: fn(&str) -> bool, seen: HashSet<String>, kept: Vec<String> }

impl Forms {
    fn keep(&mut self, form: &str) {
        if form.len() > self.most || !(self.tells)(form) || self.seen.contains(form) { return; }
        self.seen.insert(form.to_string());
        self.kept.push(form.to_string());
    }
}

/// The text, and what it may have been encoded from.
fn readings(text: &str) -> Vec<String> {
    let mut all = vec![text.to_string()];
    let mut from = 0;
    for _ in 0..MOST_DECODING {
        let until = all.len();
        for i in from..until {
            for decoded in [percent(&all[i]), entities(&all[i])].into_iter().flatten() {
                if !all.contains(&decoded) { all.push(decoded); }
            }
        }
        from = until;
    }
    all
}

/// "%27+or" read as a form writes it.
fn percent(text: &str) -> Option<String> {
    if !text.contains(['%', '+']) { return None; }
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (bytes[i], hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
            (b'%', Some(high), Some(low)) => { out.push((high * 16 + low) as u8); i += 2; }
            (b'+', ..) => out.push(b' '),
            (other, ..) => out.push(other),
        }
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// "&#39; or" as a page shows it. Only the signs that can matter are read.
fn entities(text: &str) -> Option<String> {
    if !text.contains('&') { return None; }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.bytes().take(12).position(|b| b == b';');
        match end.and_then(|end| entity(&rest[1..end]).map(|c| (c, end))) {
            Some((c, end)) => { out.push(c); rest = &rest[end + 1..]; }
            None => { out.push('&'); rest = &rest[1..]; }
        }
    }
    out.push_str(rest);
    Some(out)
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "quot" => '"', "apos" => '\'', "lt" => '<', "gt" => '>', "amp" => '&', "nbsp" => '\u{a0}', "equals" => '=', "semi" => ';',
        "lpar" => '(', "rpar" => ')', "num" => '#', "comma" => ',', "sol" => '/', "ast" => '*', "bsol" => '\\', "grave" => '`',
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) { Some(hex) => u32::from_str_radix(hex, 16), None => number.parse() };
            return char::from_u32(code.ok()?);
        }
    })
}

/// Forms that would be longer than `most` are not made: the text may be megabytes long.
fn tidied(text: &str, most: usize, mut keep: impl FnMut(&str)) {
    if text.contains('\\') {
        let mut chars = text.chars();
        let mut bare = String::with_capacity(text.len());
        while let Some(c) = chars.next() {
            if c != '\\' { bare.push(c); } else if let Some(next) = chars.next() { bare.push(next); }
        }
        keep(&bare);
    }
    if text.contains('<') {
        for hole in ["", " "] { keep(&without_tags(text, hole)); }
    }
    if text.chars().any(char::is_whitespace) {
        let words: Vec<&str> = text.split_whitespace().collect();
        let letters: usize = words.iter().map(|word| word.len()).sum();
        if letters <= most { keep(&words.concat()); }
        if letters + words.len() - 1 <= most {
            keep(&words.join(" "));
            if letters <= LONGEST_NAME { ["_", "-", "+", "%"].iter().for_each(|between| keep(&words.join(between))); }
        }
    }
    if !text.is_ascii() && text.len() <= most.saturating_mul(4) { // letters beyond ASCII change their bytes with their case
        keep(&text.to_lowercase());
        keep(&text.to_uppercase().to_ascii_lowercase());
    }
}

/// Escaped for another server: \\' ends a string on PostgreSQL and SQLite, and \\'' on MySQL.
fn escaped_for(text: &str, most: usize, mut keep: impl FnMut(&str)) {
    if text.len() > most { return; }
    if text.contains(['\'', '"']) {
        keep(&escaped(text, |c| matches!(c, '\'' | '"' | '\\')));
        keep(&escaped(text, |c| c == '\''));
        if text.contains('\\') { keep(&text.replace('\'', "''")); }
    }
    if text.contains(['%', '_']) {
        keep(&escaped(text, |c| matches!(c, '%' | '_'))); // for LIKE
    }
}

fn escaped(text: &str, which: impl Fn(char) -> bool) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if which(c) { out.push('\\'); }
        out.push(c);
    }
    out
}

fn without_tags(text: &str, hole: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('<') {
        let Some(close) = rest[open..].find('>') else { break };
        out.push_str(&rest[..open]);
        out.push_str(hole);
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out
}

/// The words and the items of a text, for an app that makes a condition or an argument out of each.
fn pieces(text: &str, shell: bool, mut keep: impl FnMut(&str)) {
    let blank: fn(char) -> bool = char::is_whitespace;
    let separators: [fn(char) -> bool; 6] = [blank, |c| c == ',', |c| c == '\n', |c| c == ';', |c| c == '|', |c| c == '&'];
    for between in &separators[..if shell { 3 } else { 6 }] {
        if !text.contains(between) { continue; }
        text.split(between).map(str::trim).filter(|piece| piece.len() >= SHORTEST_PIECE).for_each(&mut keep);
    }
}

fn words(text: &str) -> impl Iterator<Item = &str> { text.split(|c: char| !is_word_char(c)).filter(|w| !w.is_empty()) }

fn any_of(text: &str, these: &[&str]) -> bool { words(text).any(|w| these.contains(&w)) }

fn all_digits(word: &str) -> bool { word.bytes().all(|b| b.is_ascii_digit()) }

/// Could this text, in lower case, be an SQL injection by itself?
fn injects(text: &str) -> bool {
    if text.contains(['\'', '"', '`']) {
        // "= 'open'": the end of a comparison, which does nothing without what it compares
        let compared = text.trim_start_matches(['=', '<', '>', '!', ' ']);
        return !quoted_name(text) && (compared.len() == text.len() || !whole_name(compared));
    }
    if text.contains("/*") || text.contains("$$") { return true; }
    // something before them that ends, or something after them that starts
    if text.contains("--") || text.contains('#') || text.contains("||") { return text.contains(is_word_char) && !text.starts_with(['-', '#']); }
    if text.split_once(';').is_some_and(|(_, after)| after.contains(is_word_char)) { return true; }
    let mut first = words(text);
    let number_first = first.next().is_some_and(all_digits) && text.starts_with(|c: char| c.is_ascii_digit());
    if !text.contains(['=', '<', '>', '(']) && words(text).all(|w| w == "between" || w == "and" || all_digits(w)) { return false; }
    if number_first && any_of(text, OPERATORS) { return true; }
    let has = |word: &str| words(text).any(|w| w == word);
    let compares = text.contains(['=', '<', '>']) || text.contains(|c: char| c.is_ascii_digit());
    (compares && (has("or") || has("and") || has("xor") || has("having")))
        || (has("select") && (has("union") || text.contains('('))) || (has("waitfor") && has("delay")) || (has("case") && has("when") && has("then"))
        || text.match_indices('(').any(|(at, _)| words(&text[..at]).last().is_some_and(|name| FUNCTIONS.contains(&name) && text[..at].trim_end().ends_with(name)))
}

/// A name in quotes ('new'), a part of one ('new), a possessive (the dogs'), a contraction (it's): people write them, and
/// they do nothing by themselves.
fn quoted_name(text: &str) -> bool {
    let text = text.trim_matches([',', '.', '?', '!', ':']);
    let text = text.strip_prefix('(').unwrap_or(text);
    let text = text.strip_suffix(')').unwrap_or(text);
    if !text.chars().all(|c| is_word_char(c) || is_quote(c) || matches!(c, ' ' | '.' | ':' | '@') || !c.is_ascii()) { return false; }
    !any_of(text, OPERATORS) && (whole_name(text) || !any_of(text, CLAUSES))
}

fn is_quote(c: char) -> bool { matches!(c, '\'' | '"' | '`') }

/// 'new': letters, digits and spaces between two quotes, with none inside.
fn whole_name(text: &str) -> bool {
    text.len() > 2 && text.starts_with(is_quote) && text.ends_with(is_quote)
        && text[1..text.len() - 1].chars().all(|c| is_word_char(c) || matches!(c, ' ' | '.' | ':' | '@') || !c.is_ascii())
}

/// Could this text, in lower case, make a shell do something by itself? "2>&1", "&&" and "$home" stand in commands of the app's own.
fn runs(text: &str) -> bool {
    if text.contains("$(") || text.contains('`') { return text.contains(is_word_char); }
    let signs = [';', '|', '&', '<', '>', '\n', '\r'];
    text.trim_matches(|c: char| signs.contains(&c) || c.is_whitespace()).contains(signs) && text.contains(char::is_alphabetic)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sql(text: &str) -> Vec<String> { forms(&[text], false, usize::MAX) }

    #[test]
    fn what_apps_make_of_a_text_is_among_its_forms() {
        for (text, form) in [
            ("tag,x' or '1'='1", "x' or '1'='1"), ("1;2 or 1=1", "2 or 1=1"), ("a x'or'1'='1 b", "x'or'1'='1"), ("x'  or   1=1", "x' or 1=1"),
            ("x' or 1=1", "x'or1=1"), ("x' o<b>r 1=1", "x' or 1=1"), ("x%27 or 1=1", "x' or 1=1"), ("x%2527 or 1=1", "x' or 1=1"),
            ("x&#39; or 1=1", "x' or 1=1"), ("x&#x27; or 1=1", "x' or 1=1"), ("x\\' or 1=1", "x' or 1=1"), ("x' or 1=1", "x\\' or 1=1"),
            ("x\\' or 1=1", "x\\'' or 1=1"), ("é' or 1=1", "É' or 1=1"), ("a\nx' or 1=1", "x' or 1=1"), ("a|sleep(5)", "sleep(5)"),
            ("1 OR 1=1", "1 or 1=1"), ("a,1 UNION SELECT 2", "1 union select 2"), ("a,(select 1)", "(select 1)"), ("a,1;drop table x", "1;drop table x"),
            ("a,x','admin", "a,x','admin"), ("red x'-0-' blue", "x'-0-'"), ("a,1--", "1--"), ("a,5 or id", "5 or id"),
        ] {
            assert!(sql(text).iter().any(|f| f == form), "{text} -> {form}: {:?}", sql(text));
        }
    }

    #[test]
    fn words_that_statements_hold_too_are_no_forms() {
        for text in [
            "red, or blue", "count(*) of rows", "a = b", "2024-01-01, 2024-02-01", "mail me@x.com;", "ORDER BY", "is not null",
            "not in", "Limit 1", "great shoes, limit 10", "/orders?tab=all&id=5", "page=2&active=1", "the 'new arrivals' section", "I love my dogs' toys",
            "He said \"open the door\"", "Jerry's 50 toys", "30.04, 31.23", "name, price", "<p>-</p>", "excel year(d) f", "between 5 and 6",
            "id <> 5", "active and verified", "محمد 'علي'", "update cart", "hello", "42",
        ] {
            for form in sql(text) { // whole texts may be kept, words and items of them not
                assert!(form.len() + 4 >= text.len() && form.contains(['\'', '"']), "{text} -> {form}");
            }
        }
        assert!(!sql("price - discount").iter().any(|form| form == "price - discount" || form == "-"));
    }

    #[test]
    fn commands() {
        let shell = |text: &str| forms(&[text], true, usize::MAX);
        for (text, form) in [("a.png,b.png; ID", "b.png; id"), ("x $(id) y", "$(id)"), ("a b|sh", "b|sh"), ("a,`id`", "`id`"), ("x%3Bid", "x;id")] {
            assert!(shell(text).iter().any(|f| f == form), "{text} -> {form}: {:?}", shell(text));
        }
        for text in ["use $HOME and 2>&1", "salt && pepper", "--verbose, please", "12\" vinyl (used)"] {
            assert!(shell(text).iter().all(|f| f.len() + 4 >= text.len()), "{text}: {:?}", shell(text));
            assert!(shell(text).iter().all(|f| !f.contains('\\')));
        }
    }

    #[test]
    fn long_texts_are_read_whole_and_only_short_forms_are_given_back() {
        let text = format!("{},x' or 1=1", "a ".repeat(500_000));
        assert_eq!(forms(&[&text], false, 100), ["x' or 1=1"]);
        let spread = format!("x'{}or 1=1", " ".repeat(500_000));
        assert!(forms(&[&spread], false, 100).contains(&"x' or 1=1".to_string()));
    }
}
