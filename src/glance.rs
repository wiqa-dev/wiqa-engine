//! Tells in a moment that nothing an app may have made of the user's texts (see forms.rs) can stand in a statement.
//!
//! A form is only looked for when it could be an attack by itself (`forms::attacks_sql`), and for that it holds certain
//! things together: "or" and a comparison, "union" and "select", a quote and what is beside it. So a form that stands in a
//! statement holds one of a few pieces of that statement: its cores. They hang on the statement alone, and the host keeps them.
//!
//! The texts are read once in a request, into their essence: every reading of each text, without all that the forms add,
//! drop or spell in another way. A form that holds a core has the essence of that core within the essence of its text.
//! When no core is in the essence, `sql::check_rewritten` finds nothing. The other way round says nothing.

use std::collections::HashSet;

use crate::finding::is_word_char;
use crate::forms::{self, FUNCTIONS, LONGEST_NAME, OPERATORS};
use crate::sql::meaningful;

/// A statement with more of them is no plain one, and looking for all would take longer than it saves.
const MOST_CORES: usize = 500;
/// Between two texts in the essence.
const MARK: char = '\u{1}';

/// The essence of every piece of this statement, in lower case, of which a form that is an attack holds at least one.
/// An empty one is in every essence: such a statement always takes the whole check.
pub fn cores(sql: &str) -> Vec<String> {
    let mut found: Vec<(usize, usize)> = Vec::new();
    for sign in ["/*", "$$", "--", "||", "#"] {
        found.extend(sql.match_indices(sign).map(|(at, _)| (at, at + sign.len())));
    }
    let reach = |from: usize| sql[from..].char_indices().find(|(_, c)| is_word_char(*c)).map(|(to, c)| from + to + c.len_utf8());
    found.extend(sql.match_indices(';').filter_map(|(at, _)| Some((at, reach(at)?))));

    let digits: Vec<_> = spans(sql, |c| c.is_ascii_digit());
    let compares: Vec<_> = spans(sql, |c| matches!(c, '=' | '<' | '>') || c.is_ascii_digit());
    for word in OPERATORS {
        // a number first, and an operator somewhere behind it
        found.extend(places(sql, word).filter(|at| at.0 > 0 && !joined(sql, at.0)).filter_map(|at| hull(before(&digits, at), at)));
    }
    for word in ["or", "and", "xor", "having"] {
        for at in places(sql, word) {
            // it is a word of the form: where a letter is beside it in the statement, the form ends
            if !joined(sql, at.0) { found.extend(hull(before(&compares, at), at)); }
            if !joined(sql, at.1) { found.extend(hull(after(&compares, at), at)); }
        }
    }
    for (word, others) in [("select", &["union", "("][..]), ("waitfor", &["delay"]), ("case", &["when"])] {
        let mut beside: Vec<_> = others.iter().flat_map(|other| places(sql, other)).collect();
        beside.sort_unstable();
        for at in places(sql, word) {
            found.extend(hull(before(&beside, at), at));
            found.extend(hull(after(&beside, at), at));
        }
    }
    for name in FUNCTIONS {
        for at in places(sql, name) {
            let blanks = sql[at.1..].len() - sql[at.1..].trim_start().len();
            if sql[at.1 + blanks..].starts_with('(') { found.push((at.0, at.1 + blanks + 1)); }
        }
    }

    let mut out: Vec<String> = found.into_iter().map(|(from, to)| plain(&sql[from..to])).collect();
    quotes(sql, &mut out);
    out.sort_unstable_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    out.dedup();
    if out.len() > MOST_CORES { return vec![String::new()]; }
    let mut least: Vec<String> = Vec::new(); // one that holds another says nothing more
    for core in out { if !least.iter().any(|less| core.contains(less.as_str())) { least.push(core); } }
    least
}

/// A quote and what is beside it: a quote alone, or with only spaces around it, is no attack.
fn quotes(sql: &str, out: &mut Vec<String>) {
    // what the essence drops, and what makes an attack of a quote all the same (see forms::quoted_name)
    let makes = |c: char| c.is_ascii() && dropped(c) && !matches!(c, ' ' | '_');
    let near = |c: &char| dropped(spelled(*c)) || is_quote(spelled(*c));
    let mut found: Vec<char> = Vec::new();
    for run in sql.split(|c| !near(&c)) {
        let run = run.trim(); // no form begins or ends with a blank
        let (Some(first), Some(last)) = (run.find(makes), run.rfind(makes)) else { continue };
        for (at, c) in run.char_indices().filter(|(_, c)| is_quote(*c)) {
            if (at < last || at > first) && !found.contains(&c) { found.push(c); }
        }
    }
    out.extend(found.iter().map(char::to_string));
    let essence: Vec<char> = plain(sql).chars().collect();
    for pair in essence.windows(2).filter(|pair| pair.iter().any(|c| is_quote(*c))) { out.push(pair.iter().collect()); }
}

/// All readings of these texts, as `plain` leaves them.
pub fn essence(texts: &[&str]) -> String {
    let mut seen = HashSet::new();
    let mut out = String::from(MARK);
    let mut keep = |text: String| {
        if text.is_empty() || seen.contains(&text) { return; }
        out.push_str(&text);
        out.push(MARK);
        seen.insert(text);
    };
    for text in texts {
        let text = text.trim();
        if !meaningful(text) && !text.contains(['\\', '$']) { continue; } // forms::each makes nothing of it
        for reading in forms::readings(&text.to_ascii_lowercase()) {
            let mut one = |text: &str| {
                let essence = plain(text);
                if text.contains(is_quote) && text.len() <= LONGEST_NAME { keep(essence.chars().rev().collect()); }
                keep(essence);
            };
            one(&reading);
            if reading.contains('<') { one(&forms::without_tags(&reading, "")); }
            if reading.chars().any(has_cases) { // a letter may be another one, or two, in the other case
                one(&reading.to_lowercase());
                one(&reading.to_uppercase());
            }
        }
    }
    out
}

/// A text without what the forms add, drop or change: blanks, the signs they join words with, backslashes, letters that are
/// not ASCII in any spelling, and a quote that is written twice.
fn plain(text: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let mut take = |c: u8| if !(is_quote(c as char) && out.last() == Some(&c)) { out.push(c) };
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] < 128 {
            if !dropped(bytes[at] as char) { take(bytes[at].to_ascii_lowercase()); }
            at += 1;
            continue;
        }
        let Some(c) = text[at..].chars().next() else { break };
        at += c.len_utf8();
        let c = spelled(c);
        if !dropped(c) { take(c as u8); }
    }
    String::from_utf8(out).unwrap_or_default() // ASCII alone: what is not is dropped
}

/// A letter beyond ASCII that is another in the other case. The Arabic ones are not, and are told apart at once.
fn has_cases(c: char) -> bool {
    !c.is_ascii() && !matches!(c, '\u{600}'..='\u{6ff}') && !(c.to_lowercase().eq([c]) && c.to_uppercase().eq([c]))
}

fn spelled(c: char) -> char {
    if c.is_ascii() { return c.to_ascii_lowercase(); }
    forms::without_accent(forms::ascii_of(c)).to_ascii_lowercase()
}

fn dropped(c: char) -> bool { !c.is_ascii() || c.is_whitespace() || matches!(c, '_' | '-' | '+' | '%' | '\\') }

fn is_quote(c: char) -> bool { matches!(c, '\'' | '"' | '`') }

type Span = (usize, usize);

fn spans(sql: &str, is: fn(char) -> bool) -> Vec<Span> {
    sql.char_indices().filter(|(_, c)| is(*c)).map(|(at, c)| (at, at + c.len_utf8())).collect()
}

fn places<'a>(sql: &'a str, word: &'a str) -> impl Iterator<Item = Span> + 'a {
    sql.match_indices(word).map(|(at, _)| (at, at + word.len()))
}

/// Do two characters of one word meet here?
fn joined(sql: &str, at: usize) -> bool { sql[..at].ends_with(is_word_char) && sql[at..].starts_with(is_word_char) }

fn before(spans: &[Span], at: Span) -> Option<Span> { spans[..spans.partition_point(|span| span.1 <= at.0)].last().copied() }

fn after(spans: &[Span], at: Span) -> Option<Span> { spans.get(spans.partition_point(|span| span.0 < at.1)).copied() }

fn hull(other: Option<Span>, at: Span) -> Option<Span> { other.map(|other| (other.0.min(at.0), other.1.max(at.1))) }

#[cfg(test)]
mod tests {
    use super::*;

    fn may(sql: &str, text: &str) -> bool {
        let essence = essence(&[text]);
        cores(sql).iter().any(|core| essence.contains(core.as_str()))
    }

    /// The way plain() and the other cases were read before they were made quicker.
    #[test]
    fn the_quick_way_reads_every_letter_as_the_plain_one() {
        let slow = |text: &str| {
            let mut out = String::new();
            for c in text.chars().map(spelled).filter(|c| !dropped(*c)) {
                if !(is_quote(c) && out.ends_with(c)) { out.push(c); }
            }
            out
        };
        for c in (0..=0x10ffff).filter_map(char::from_u32) {
            let text = format!("a{c}{c}'{c}'\"b");
            assert_eq!(plain(&text), slow(&text), "{:x}", c as u32);
            if !has_cases(c) && !c.is_ascii() {
                assert_eq!((c.to_lowercase().to_string(), c.to_uppercase().to_string()), (c.to_string(), c.to_string()), "{:x}", c as u32);
            }
        }
    }

    #[test]
    fn what_people_write_is_nothing_to_plain_statements() {
        for sql in ["select * from p where name = ? or id = ?", "select \"id\", \"name\" from \"users\" where \"id\" = $1 and \"open\" = $2 limit 10",
            "insert into `orders` (`name`, `note`) values (?, ?)", "update t set a = 'red' where id in (1, 2, 3)"] {
            for text in ["Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
                "\u{645}\u{62d}\u{645}\u{62f} \u{623}\u{62d}\u{645}\u{62f}", "https://shop.test/cart?a=1&b=2", "I don't like it, or do I?", "a@b.com", "010 1234 5678"] {
                assert!(!may(sql, text), "{text} in {sql}: {:?}", cores(sql));
            }
        }
    }

    #[test]
    fn a_text_that_an_app_changed_is_seen() {
        for (sql, text) in [
            ("select * from t where a = 1 or 1=1", "1 o<b>r 1=1"), ("select * from t where a = 'x' or '1'='1'", "1'='1' ro 'x"),
            ("select * from t where a = 1 or 1=1", "1%2520or%25201=1"),
            ("select * from t where a = 1 or 1=1", "\u{661} or \u{661}=\u{661}"), ("select * from t where a = 1;drop table t", "1;drop table t"),
            ("select * from t where a = 1 -- ", "1 --"), ("select * from t where a = 'x\\'-'", "x'-"),
        ] {
            assert!(may(sql, text), "{text} in {sql}: {:?} {:?}", cores(sql), essence(&[text]));
        }
    }
    #[test]
    fn a_statement_of_quotes_alone_takes_no_time() {
        for part in ["'", "' ", "'\t", "'\"", "\u{2019}'"] {
            let start = std::time::Instant::now();
            cores(&part.repeat(10_000));
            assert!(start.elapsed().as_millis() < 2_000, "{part:?} took {:?}", start.elapsed());
        }
    }
}
