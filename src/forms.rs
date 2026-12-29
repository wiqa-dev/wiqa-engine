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
pub(crate) const LONGEST_NAME: usize = 4096;
/// Where apps cut a text: the sizes of columns, titles and messages, in letters.
const CUTS: &[usize] = &[10, 15, 16, 20, 25, 30, 32, 40, 50, 60, 64, 70, 80, 100, 120, 128, 140, 150, 160, 180, 191, 200, 250, 255, 256, 300, 500, 512, 1000, 1024];
/// Texts with the look of an attack that are spelled in every way. Of a request with more, each is spelled in the last way only.
const MOST_RESPELLED: usize = 1000;
/// Between the app's own quotes these join a text to the statement.
pub(crate) const OPERATORS: &[&str] = &[
    "or", "and", "xor", "not", "is", "in", "like", "ilike", "rlike", "regexp", "glob", "match", "between", "div", "mod", "collate",
];
const CLAUSES: &[&str] = &[
    "union", "select", "insert", "update", "delete", "drop", "exec", "execute", "having", "order", "group", "limit", "into", "from", "where",
];
/// Functions no app writes with a name people use: they wait, read files or tell about the server.
pub(crate) const FUNCTIONS: &[&str] = &[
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
    let mut respellings = 0;
    for text in texts {
        let text = text.trim();
        if !meaningful(text) && !text.contains(['\\', '$']) { continue; }
        for reading in readings(&text.to_ascii_lowercase()) {
            keep(&reading);
            tidied(&reading, most, &mut keep);
            if !shell {
                escaped_for(&reading, most, &mut keep);
                from_the_quote(&reading, &mut keep);
            }
            cut(&reading, shell, &mut keep);
            respellings += usize::from(respelled(&reading, if shell { runs } else { injects }, respellings < MOST_RESPELLED, &mut keep));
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
pub(crate) fn readings(text: &str) -> Vec<String> {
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
        let mut letters = 0;
        let words: Vec<&str> = text.split_whitespace().take_while(|word| { letters += word.len(); letters <= most }).collect();
        if letters <= most { keep(&words.concat()); }
        if !words.is_empty() && letters + words.len() - 1 <= most {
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

/// Whatever the app does to the name before the quote, and wherever after the comment it cuts the text, this part stays.
fn from_the_quote(text: &str, mut keep: impl FnMut(&str)) {
    let bare = text.trim_start_matches(['0', '@', '+', '$']);
    if bare.len() < text.len() && bare.starts_with(is_word_char) { keep(bare); }
    let part = text.find(is_quote).map_or(bare, |at| &text[at..]);
    // "a 'b'": a whole string of its own does nothing
    let whole = part.starts_with(is_quote) && part[1..].find(&part[..1]) == Some(part.len().saturating_sub(2));
    if !whole { keep(part); }
    if let Some(end) = ["--", "#", "/*"].iter().filter_map(|sign| part.find(sign).map(|at| at + sign.len())).min() { keep(&part[..end]); }
    if text.len() <= LONGEST_NAME && text.contains(is_quote) { keep(&text.chars().rev().collect::<String>()); }
}

/// The text as far as an app may keep it. Without a quote that is a piece of a statement that people may write too: "(a = 1 or".
fn cut(text: &str, shell: bool, mut keep: impl FnMut(&str)) {
    let mut ends = text.char_indices().map(|(at, _)| at).enumerate();
    for most in CUTS {
        let Some((_, end)) = ends.by_ref().find(|(letters, _)| letters == most) else { return };
        if shell { keep(&text[..end]); } else if let Some(at) = text[..end].find(is_quote) { keep(&text[at..end]); }
    }
}

/// The spellings that apps store and search by: an alef with a hamza as a bare one, digits and signs in ASCII, letters
/// without their marks. Only for a text that is an attack by itself, since there are many of them. Was it one?
fn respelled(text: &str, tells: fn(&str) -> bool, every: bool, mut keep: impl FnMut(&str)) -> bool {
    if text.is_ascii() || text.len() > LONGEST_NAME || !tells(&in_ascii(text)) { return false; }
    let changes: [fn(&str) -> String; 5] = [
        in_ascii,
        |text| text.chars().filter(|c| !is_mark(*c)).map(without_accent).collect(),
        |text| text.replace(['\u{622}', '\u{623}', '\u{625}', '\u{671}'], "\u{627}"),
        |text| text.replace('\u{649}', "\u{64a}"),
        |text| text.replace('\u{629}', "\u{647}"),
    ];
    let mut spellings = vec![text.to_string()];
    for change in changes {
        for i in 0..spellings.len() {
            let changed = change(&spellings[i]);
            if !spellings.contains(&changed) { spellings.push(changed); }
        }
    }
    // every way holds all that came before it, so the last one has all changes
    let from = if every { 1 } else { spellings.len() - 1 };
    for spelling in &spellings[from..] {
        keep(spelling);
        if let Some(at) = spelling.find(is_quote) { keep(&spelling[at..]); }
    }
    true
}

/// Full width signs, curly quotes, dashes, and Arabic and Persian digits as their ASCII ones.
fn in_ascii(text: &str) -> String { text.chars().map(ascii_of).collect() }

pub(crate) fn ascii_of(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from((c as u32 - 0xfee0) as u8).to_ascii_lowercase(),
        '\u{660}'..='\u{669}' => char::from(b'0' + (c as u32 - 0x660) as u8),
        '\u{6f0}'..='\u{6f9}' => char::from(b'0' + (c as u32 - 0x6f0) as u8),
        '\u{2018}' | '\u{2019}' | '\u{2bc}' | '\u{2032}' => '\'',
        '\u{201c}' | '\u{201d}' => '"',
        '\u{2013}' | '\u{2014}' => '-',
        '\u{3000}' | '\u{a0}' => ' ',
        _ => c,
    }
}

/// Accents and Arabic vowels that stand after their letter, the line that stretches a word, and signs without a width.
fn is_mark(c: char) -> bool {
    matches!(c, '\u{300}'..='\u{36f}' | '\u{640}' | '\u{64b}'..='\u{65f}' | '\u{670}' | '\u{200b}'..='\u{200f}' | '\u{feff}')
}

pub(crate) fn without_accent(c: char) -> char {
    if !matches!(c, '\u{c0}'..='\u{17f}') { return c; }
    ACCENTED.iter().find(|(_, letters)| letters.contains(c)).map_or(c, |(bare, _)| *bare)
}

const ACCENTED: &[(char, &str)] = &[
    ('a', "ÀÁÂÃÄÅàáâãäåĀāĂăĄą"),
    ('c', "ÇçĆćĈĉĊċČč"),
    ('d', "Ďď"),
    ('e', "ÈÉÊËèéêëĒēĔĕĖėĘęĚě"),
    ('g', "ĜĝĞğĠġĢģ"),
    ('h', "Ĥĥ"),
    ('i', "ÌÍÎÏìíîïĨĩĪīĬĭĮįİ"),
    ('j', "Ĵĵ"),
    ('k', "Ķķ"),
    ('l', "ĹĺĻļĽľ"),
    ('n', "ÑñŃńŅņŇň"),
    ('o', "ÒÓÔÕÖòóôõöŌōŎŏŐő"),
    ('r', "ŔŕŖŗŘř"),
    ('s', "ŚśŜŝŞşŠš"),
    ('t', "ŢţŤť"),
    ('u', "ÙÚÛÜùúûüŨũŪūŬŭŮůŰűŲų"),
    ('w', "Ŵŵ"),
    ('y', "ÝýÿŶŷŸ"),
    ('z', "ŹźŻżŽž"),
];

pub(crate) fn without_tags(text: &str, hole: &str) -> String {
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
    let mut keep = |piece: &str| if piece.len() >= SHORTEST_PIECE { keep(piece); };
    if text.contains(char::is_whitespace) { text.split(char::is_whitespace).for_each(&mut keep); }
    let separators = [',', '\n', ';', '|', '&'];
    for between in &separators[..if shell { 2 } else { 5 }] {
        if text.contains(*between) { text.split(*between).map(str::trim).for_each(&mut keep); }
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
            ("x' or 1=1 or 'abc'='abcdefgh", "' or 1=1 or 'abc'='"), ("a.b' or 1=1", "' or 1=1"), ("0100 or 1=1", "100 or 1=1"), ("1 or 1=1 -- abc", "1 or 1=1 --"), ("x' or 1=1 -- abc", "' or 1=1 --"),
            (" -- 1=1 ro 'x", "x' or 1=1 --"), ("\u{623}\u{645}\u{649}' or 1=1", "\u{627}\u{645}\u{64a}' or 1=1"),
            ("x' or '\u{623}\u{64f}\u{629}'='\u{627}\u{647}", "x' or '\u{627}\u{647}'='\u{627}\u{647}"), ("x' or \u{661}=\u{661}", "x' or 1=1"),
            ("x\u{ff07} or \u{ff11}=1", "x' or 1=1"), ("jos\u{e9}' or '\u{e9}'='e", "jose' or 'e'='e"), ("x\u{2019} or 1=1", "x' or 1=1"),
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
        assert!(!sql("(a = 1 or b = 2)?").contains(&"(a = 1 or".to_string()));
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
        assert_eq!(forms(&[&text], false, 100), ["' or 1=1", "x' or 1=1"]);
        let spread = format!("x'{}or 1=1", " ".repeat(500_000));
        assert!(forms(&[&spread], false, 100).contains(&"x' or 1=1".to_string()));
    }
}
