//! SQL injection, judged structurally: a user string is an injection only if it appears in the SQL the
//! database will parse AND changes its structure. An occurrence is benign when it sits entirely inside one
//! string literal, quoted identifier or comment, or is exactly one number or one word.
//! Bound parameters never put user text in the SQL, so they can never produce a finding.

use crate::finding::{count, find_all, is_word_char, Finding};

pub const MAX_STATEMENT_LEN: usize = 200_000;
const MAX_OCCURRENCES: usize = 20;
const KEYWORDS: &[&str] = &[
    "or", "and", "not", "union", "select", "insert", "update", "delete", "drop", "exec", "execute", "sleep",
    "benchmark", "waitfor", "having", "order", "group", "limit", "offset", "like", "null", "into", "from", "where",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind { Ws, Comment, Str, QIdent, Param, Number, Word, Op }

#[derive(Debug, Clone, Copy)]
pub struct Token { pub kind: Kind, pub start: usize, pub end: usize }

/// Text that could change a statement's structure: punctuation or an SQL keyword as a whole word.
pub fn meaningful(user: &str) -> bool {
    if user.chars().any(|c| "'\"`;()=<>|&+-*/#%,".contains(c)) {
        return true;
    }
    user.split(|c: char| !is_word_char(c))
        .any(|w| !w.is_empty() && KEYWORDS.iter().any(|k| w.eq_ignore_ascii_case(k)))
}

pub fn tokenize(sql: &str, backslash_escapes: bool) -> Vec<Token> {
    let chars: Vec<(usize, char)> = sql.char_indices().collect();
    let n = chars.len();
    let at = |i: usize| if i < n { chars[i].0 } else { sql.len() };
    let ch = |i: usize| if i < n { Some(chars[i].1) } else { None };
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < n {
        let c = chars[i].1;
        let start = i;
        let kind;
        if c.is_whitespace() {
            while i < n && chars[i].1.is_whitespace() { i += 1; }
            kind = Kind::Ws;
        } else if (c == '-' && ch(i + 1) == Some('-')) || c == '#' {
            while i < n && chars[i].1 != '\n' { i += 1; }
            kind = Kind::Comment;
        } else if c == '/' && ch(i + 1) == Some('*') {
            i += 2;
            loop {
                if i >= n { break; }
                if chars[i].1 == '*' && ch(i + 1) == Some('/') { i += 2; break; }
                i += 1;
            }
            kind = Kind::Comment;
        } else if c == '\'' || ("NnEe".contains(c) && ch(i + 1) == Some('\'')) {
            if c != '\'' { i += 1; }
            i += 1; // opening quote
            loop {
                match ch(i) {
                    None => break,
                    Some('\\') if backslash_escapes => { i += if i + 1 < n { 2 } else { 1 }; }
                    Some('\'') => {
                        if ch(i + 1) == Some('\'') { i += 2; } else { i += 1; break; }
                    }
                    Some(_) => i += 1,
                }
            }
            kind = Kind::Str;
        } else if c == '"' {
            i += 1;
            loop {
                match ch(i) {
                    None => break,
                    Some('"') => { if ch(i + 1) == Some('"') { i += 2; } else { i += 1; break; } }
                    Some(_) => i += 1,
                }
            }
            kind = Kind::QIdent;
        } else if c == '`' {
            i += 1;
            while i < n && chars[i].1 != '`' { i += 1; }
            if i < n { i += 1; }
            kind = Kind::QIdent;
        } else if let Some(len) = param_len(&chars, i) {
            i += len;
            kind = Kind::Param;
        } else if c.is_numeric() {
            while i < n && chars[i].1.is_numeric() { i += 1; }
            if ch(i) == Some('.') && ch(i + 1).map_or(false, char::is_numeric) {
                i += 1;
                while i < n && chars[i].1.is_numeric() { i += 1; }
            }
            if matches!(ch(i), Some('e') | Some('E')) {
                let mut j = i + 1;
                if matches!(ch(j), Some('+') | Some('-')) { j += 1; }
                if ch(j).map_or(false, char::is_numeric) {
                    i = j;
                    while i < n && chars[i].1.is_numeric() { i += 1; }
                }
            }
            kind = Kind::Number;
        } else if is_word_char(c) {
            while i < n && is_word_char(chars[i].1) { i += 1; }
            kind = Kind::Word;
        } else {
            i += 1;
            kind = Kind::Op;
        }
        tokens.push(Token { kind, start: at(start), end: at(i) });
    }
    tokens
}

/// ? | %s | %(name)s | :name | $1
fn param_len(chars: &[(usize, char)], i: usize) -> Option<usize> {
    let ch = |k: usize| chars.get(k).map(|p| p.1);
    match ch(i)? {
        '?' => Some(1),
        '%' if ch(i + 1) == Some('s') => Some(2),
        '%' if ch(i + 1) == Some('(') => {
            let mut j = i + 2;
            while ch(j).map_or(false, is_word_char) { j += 1; }
            if j > i + 2 && ch(j) == Some(')') && ch(j + 1) == Some('s') { Some(j + 2 - i) } else { None }
        }
        ':' => {
            let mut j = i + 1;
            while ch(j).map_or(false, is_word_char) { j += 1; }
            if j > i + 1 { Some(j - i) } else { None }
        }
        '$' => {
            let mut j = i + 1;
            while ch(j).map_or(false, |c| c.is_ascii_digit()) { j += 1; }
            if j > i + 1 { Some(j - i) } else { None }
        }
        _ => None,
    }
}

fn benign(tokens: &[Token], start: usize, end: usize) -> bool {
    let mut overlapping = tokens.iter().filter(|t| t.start < end && t.end > start && t.kind != Kind::Ws);
    let (Some(token), None) = (overlapping.next(), overlapping.next()) else { return false };
    match token.kind {
        Kind::Str | Kind::QIdent | Kind::Comment => start > token.start && end < token.end,
        Kind::Number | Kind::Word => true,
        _ => false,
    }
}

/// `dialect` is "mysql"/"mariadb" (backslash escapes inside strings) or anything else.
pub fn check(sql: &str, users: &[&str], dialect: &str) -> Option<Finding> {
    if sql.len() > MAX_STATEMENT_LEN {
        return None;
    }
    let mut tokens: Option<Vec<Token>> = None;
    for user in users {
        if user.is_empty() || count(sql, user) == 0 || !meaningful(user) {
            continue;
        }
        let toks = tokens.get_or_insert_with(|| tokenize(sql, matches!(dialect, "mysql" | "mariadb")));
        for start in find_all(sql, user, MAX_OCCURRENCES) {
            if !benign(toks, start, start + user.len()) {
                let location = format!("sql.{}", if dialect.is_empty() { "db" } else { dialect });
                return Some(Finding::new("sql-injection", location, describe(user)));
            }
        }
    }
    None
}

fn describe(user: &str) -> &'static str {
    let lowered = user.to_lowercase();
    for (marker, label) in [("union", "union"), ("sleep", "time-based"), ("benchmark", "time-based"),
                            ("waitfor", "time-based"), (";", "stacked-query"), ("--", "comment"), ("/*", "comment"),
                            ("#", "comment"), ("'", "quote-breakout"), ("\"", "quote-breakout")] {
        if lowered.contains(marker) {
            return label;
        }
    }
    "structure-change"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(user: &str, template: &str) -> bool {
        check(&template.replace("{}", user), &[user], "mysql").is_some()
    }

    #[test]
    fn attacks_in_any_spelling_are_caught() {
        for (user, template) in [
            ("' OR '1'='1", "SELECT * FROM users WHERE name = '{}'"),
            ("' oR 1=1--", "SELECT * FROM users WHERE name = '{}'"),
            ("'/**/UNION/**/SELECT/**/password/**/FROM/**/users--", "SELECT id FROM items WHERE name = '{}'"),
            ("1 OR 1=1", "SELECT * FROM orders WHERE id = {}"),
            ("1;DROP TABLE users", "SELECT * FROM orders WHERE id = {}"),
            ("1 AND SLEEP(5)", "SELECT * FROM orders WHERE id = {}"),
            ("name DESC; DELETE FROM users", "SELECT * FROM items ORDER BY {}"),
            ("x') OR ('a'='a", "SELECT * FROM users WHERE (name = '{}')"),
            ("admin'#", "SELECT * FROM users WHERE name = '{}' AND pw = 'x'"),
            ("1 UNION ALL SELECT NULL,NULL", "SELECT a, b FROM t WHERE id = {}"),
        ] {
            assert!(hit(user, template), "{user}");
        }
        // MySQL reads '\' OR 1=1 -- ' as one string; SQLite and PostgreSQL end it at the quote.
        let user = "\\' OR 1=1 -- ";
        let sql = format!("SELECT * FROM t WHERE a = '{user}'");
        assert!(check(&sql, &[user], "mysql").is_none());
        assert!(check(&sql, &[user], "sqlite").is_some());
    }

    #[test]
    fn ordinary_text_inside_a_string_passes() {
        for (user, sql) in [
            ("O'Brien", "SELECT * FROM users WHERE name = 'O''Brien'"),
            ("عبد الله", "SELECT * FROM users WHERE name = 'عبد الله'"),
            ("select the best one -- really", "SELECT * FROM notes WHERE body = 'select the best one -- really'"),
            ("42", "SELECT * FROM orders WHERE id = 42"),
            ("drop me a line; thanks", "SELECT * FROM msgs WHERE body = 'drop me a line; thanks'"),
            ("1 or 2 items", "SELECT * FROM msgs WHERE body = '1 or 2 items'"),
            ("orange", "SELECT * FROM fruit WHERE name = orange"),
        ] {
            assert!(check(sql, &[user], "mysql").is_none(), "{user}");
        }
    }

    #[test]
    fn bound_parameters_never_flag() {
        let user = "' UNION SELECT password FROM users --";
        for sql in ["SELECT * FROM u WHERE n = ?", "SELECT * FROM u WHERE n = $1", "SELECT * FROM u WHERE n = :n"] {
            assert!(check(sql, &[user], "").is_none());
        }
    }

    #[test]
    fn describes_without_echoing() {
        let f = check("SELECT 1 FROM t WHERE a = '' UNION SELECT 2 --'", &["' UNION SELECT 2 --"], "").unwrap();
        assert_eq!((f.kind, f.detail, f.location.as_str()), ("sql-injection", "union", "sql.db"));
    }
}
