//! SQL injection, judged structurally: a user string is an injection only if it appears in the SQL the
//! database will parse AND changes its structure. An occurrence is benign when it sits entirely inside one
//! string literal, quoted identifier or comment, or is exactly one number (-5 included, where a value is
//! expected) or one word.
//! Bound parameters never put user text in the SQL, so they can never produce a finding.

use std::cell::OnceCell;

use crate::finding::{count, find_all, is_word_char, Finding};
use crate::forms;
use crate::many::{Many, Next};

const KEYWORDS: &[&str] = &[
    "or", "and", "not", "union", "select", "insert", "update", "delete", "drop", "exec", "execute", "sleep",
    "benchmark", "waitfor", "having", "order", "group", "limit", "offset", "like", "null", "into", "from", "where",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind { Ws, Comment, Str, QIdent, Param, Number, Word, Op }

#[derive(Debug, Clone, Copy)]
pub struct Token { pub kind: Kind, pub start: usize, pub end: usize }

/// Text that could change a statement's structure: punctuation or an SQL keyword as a whole word.
///
/// One sign alone ("*" or "=" typed in a search box) is in most statements anyway and is no attack by itself. The signs
/// that open or close something, or do so next to their like (quotes, ; # - / |), are still judged.
pub fn meaningful(user: &str) -> bool {
    if user.len() == 1 && "*=,()<>+%&".contains(user) {
        return false;
    }
    if user.contains("$$") || user.chars().any(|c| "'\"`;()=<>|&+-*/#%,".contains(c)) {
        return true;
    }
    user.split(|c: char| !is_word_char(c))
        .any(|w| !w.is_empty() && KEYWORDS.iter().any(|k| w.eq_ignore_ascii_case(k)))
}

/// How a server reads its own SQL. What it takes for the end of a string or a comment decides where a user's text stands,
/// so a rule of another server here is a way past the check.
pub fn tokenize(sql: &str, dialect: &str) -> Vec<Token> {
    let mysql = matches!(dialect, "mysql" | "mariadb");
    let postgres = matches!(dialect, "postgresql" | "postgres" | "cockroachdb");
    let mssql = dialect == "mssql";
    let hash_comments = mysql || dialect.is_empty(); // elsewhere an operator: data #>> '{a}'
    let chars: Vec<(usize, char)> = sql.char_indices().collect();
    let n = chars.len();
    // [it's] is a name. Where the last one can end: none is looked for after that
    let last_bracket = if mssql || dialect == "sqlite" { chars.iter().rposition(|p| p.1 == ']') } else { None };
    let at = |i: usize| if i < n { chars[i].0 } else { sql.len() };
    let ch = |i: usize| if i < n { Some(chars[i].1) } else { None };
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut run = false; // inside /*! ... */
    while i < n {
        let c = chars[i].1;
        let start = i;
        let kind;
        if c.is_whitespace() {
            while i < n && chars[i].1.is_whitespace() { i += 1; }
            kind = Kind::Ws;
        } else if (c == '-' && ch(i + 1) == Some('-') && (!mysql || ch(i + 2).map_or(true, |after| after.is_whitespace() || after.is_control())))
            || (c == '#' && hash_comments) {
            while i < n && chars[i].1 != '\n' { i += 1; }
            kind = Kind::Comment;
        } else if c == '/' && ch(i + 1) == Some('*') && mysql && (ch(i + 2) == Some('!') || (ch(i + 2) == Some('M') && ch(i + 3) == Some('!'))) {
            i += if ch(i + 2) == Some('!') { 3 } else { 4 }; // /*!50000 ... */ is run: only its marks say nothing
            while ch(i).is_some_and(|c| c.is_ascii_digit()) { i += 1; }
            run = true;
            kind = Kind::Op;
        } else if run && c == '*' && ch(i + 1) == Some('/') {
            i += 2;
            run = false;
            kind = Kind::Op;
        } else if c == '/' && ch(i + 1) == Some('*') {
            i += 2;
            let mut open = 1; // PostgreSQL and SQL Server: a comment inside a comment ends for itself
            while i < n && open > 0 {
                match (chars[i].1, ch(i + 1)) {
                    ('*', Some('/')) => { i += 2; open -= 1; }
                    ('/', Some('*')) if postgres || mssql => { i += 2; open += 1; }
                    _ => i += 1,
                }
            }
            kind = Kind::Comment;
        } else if c == '\'' || ("NnEe".contains(c) && ch(i + 1) == Some('\'')) {
            let escapes = mysql || matches!(c, 'E' | 'e'); // PostgreSQL: E'it\'s'
            if c != '\'' { i += 1; }
            i += 1; // opening quote
            loop {
                match ch(i) {
                    None => break,
                    Some('\\') if escapes => { i += if i + 1 < n { 2 } else { 1 }; }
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
                    // MySQL: a string like any other
                    Some('\\') if mysql => { i += if i + 1 < n { 2 } else { 1 }; }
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
        } else if let Some(end) = (postgres && c == '$').then(|| dollar_string(&chars, i)).flatten() {
            i = end;
            kind = Kind::Str;
        } else if let Some(len) = last_bracket.filter(|&last| c == '[' && i < last).map(|_| bracket_name(&chars[i..], mssql)) {
            i += len;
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

/// How long the name in brackets is that starts here; to the end when it is never closed. SQL Server: ]] stands for ].
fn bracket_name(chars: &[(usize, char)], doubled: bool) -> usize {
    let mut i = 1;
    while i < chars.len() {
        if chars[i].1 != ']' { i += 1; continue; }
        if !doubled || chars.get(i + 1).is_none_or(|p| p.1 != ']') { return i + 1; }
        i += 2;
    }
    chars.len()
}

/// PostgreSQL: $$it's$$ and $tag$ ... $tag$ are strings. Where the one that starts here ends; None when none does.
fn dollar_string(chars: &[(usize, char)], i: usize) -> Option<usize> {
    if i > 0 && is_word_char(chars[i - 1].1) { return None; } // a$b$ is a name
    let mut j = i + 1;
    while chars.get(j).is_some_and(|p| is_word_char(p.1) && !(j == i + 1 && p.1.is_ascii_digit())) { j += 1; }
    if chars.get(j)?.1 != '$' { return None; }
    let mark: Vec<char> = chars[i..=j].iter().map(|p| p.1).collect();
    let body = j + 1;
    let end = (body..chars.len()).find(|&k| chars[k].1 == '$' && chars[k..].len() >= mark.len() && chars[k..k + mark.len()].iter().map(|p| p.1).eq(mark.iter().copied()));
    Some(end.map_or(chars.len(), |k| k + mark.len()))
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

/// Words the grammar never lets stand before a subtraction, so a minus after one starts a value.
const BEFORE_VALUE: &[&str] = &[
    "limit", "offset", "between", "and", "or", "not", "where", "having", "on", "when", "then", "else", "select", "by",
    "like", "is", "interval",
];

/// "id = -5", "IN (1, -5)", "BETWEEN -5 AND 5", "LIMIT -1": a negative number where the statement expects a value. After anything else the
/// minus would be a subtraction, which does change the statement ("price -5").
fn negative_number(sql: &str, tokens: &[Token], first: usize, start: usize, end: usize) -> bool {
    let (Some(minus), Some(number)) = (tokens.get(first), tokens.get(first + 1)) else { return false };
    let exact = minus.start == start && number.end == end && number.kind == Kind::Number;
    if !exact || &sql[minus.start..minus.end] != "-" {
        return false;
    }
    let before = tokens[..first].iter().rev().find(|t| !matches!(t.kind, Kind::Ws | Kind::Comment));
    before.is_some_and(|t| {
        let text = &sql[t.start..t.end];
        match t.kind {
            Kind::Op => matches!(text, "=" | "<" | ">" | "," | "("),
            Kind::Word => BEFORE_VALUE.iter().any(|w| text.eq_ignore_ascii_case(w)),
            _ => false,
        }
    })
}

/// "1,2,3" inside IN (...), and "price,name desc" or "2,1" after ORDER BY, GROUP BY or SELECT: a list of numbers or plain
/// column names where the statement already holds such a list. One of them alone passes there too, and several say no
/// more. In IN only numbers do: "id IN (1,id)" is true for every row.
///
/// Worked out once for every token of a statement, since thousands of values may each stand in it thousands of times.
struct Lists {
    /// The list a value that starts at this token stands in.
    within: Vec<Within>,
    /// Where a list that starts at this token stops reading like one.
    fails: Vec<usize>,
    /// How many commas and how many words stand before this token.
    commas: Vec<usize>,
    words: Vec<usize>,
    /// The last token before this one that is no blank.
    solid: Vec<Option<usize>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Within { In, Columns, Nothing }

impl Lists {
    fn of(sql: &str, tokens: &[Token]) -> Self {
        let n = tokens.len();
        let mut lists = Lists { within: vec![Within::Nothing], fails: vec![n; n + 1], commas: vec![0], words: vec![0], solid: vec![None] };
        let mut inserting = false;
        for (i, t) in tokens.iter().enumerate() {
            let text = &sql[t.start..t.end];
            let before = lists.solid[i].map_or("", |p| &sql[tokens[p].start..tokens[p].end]);
            lists.within.push(match t.kind {
                Kind::Ws | Kind::Number | Kind::QIdent | Kind::Param => lists.within[i],
                Kind::Word => after_word(text, before, inserting).unwrap_or(lists.within[i]),
                _ if matches!(text, "," | "." | "-") => lists.within[i],
                _ if text == "(" && before.eq_ignore_ascii_case("in") => Within::In,
                _ => Within::Nothing,
            });
            inserting |= t.kind == Kind::Word && one_of(text, &["into", "insert", "replace"]);
            lists.commas.push(lists.commas[i] + usize::from(text == ","));
            lists.words.push(lists.words[i] + usize::from(t.kind == Kind::Word));
            lists.solid.push(if t.kind == Kind::Ws { lists.solid[i] } else { Some(i) });
        }
        // backwards: where reading fails when a value has to come next (fails), and when one has just been read
        let mut after_value = n;
        for (i, t) in tokens.iter().enumerate().rev() {
            let text = &sql[t.start..t.end];
            let (value_next, value_read) = (lists.fails[i + 1], after_value);
            if t.kind == Kind::Ws {
                lists.fails[i] = value_next;
                continue;
            }
            let joined = i > 0 && tokens[i - 1].kind == Kind::Word;
            lists.fails[i] = match t.kind {
                Kind::Word if !one_of(text, KEYWORDS) => value_read,
                Kind::Number => value_read,
                _ if text == "-" => value_next,
                _ => i,
            };
            after_value = match t.kind {
                Kind::Word if one_of(text, &["asc", "desc"]) => value_read,
                _ if text == "," || (text == "." && joined) => value_next,
                _ => i,
            };
        }
        lists
    }

    /// Is the text from token `first` to the byte `end` such a list, in a place that holds one?
    fn holds(&self, sql: &str, tokens: &[Token], first: usize, end: usize) -> bool {
        let last = tokens.partition_point(|t| t.start < end);
        let ends_open = self.solid[last].is_none_or(|t| matches!(&sql[tokens[t].start..tokens[t].end], "," | "." | "-"));
        self.fails[first] >= last && self.commas[last] > self.commas[first] && !ends_open && match self.within[first] {
            Within::In => self.words[last] == self.words[first],
            Within::Columns => true,
            Within::Nothing => false,
        }
    }
}

fn one_of(text: &str, words: &[&str]) -> bool { words.iter().any(|w| text.eq_ignore_ascii_case(w)) }

/// The list that follows a word; None when the word is a part of the list it stands in.
fn after_word(word: &str, before: &str, inserting: bool) -> Option<Within> {
    let columns = |yes: bool| Some(if yes { Within::Columns } else { Within::Nothing });
    if word.eq_ignore_ascii_case("by") { return columns(one_of(before, &["order", "group"])); }
    // INSERT INTO t (a, b) SELECT ...: another value there fills another column
    if one_of(word, &["select", "distinct"]) { return columns(!inserting); }
    if one_of(word, NO_LIST) { return Some(Within::Nothing); }
    None
}

/// Words that end the way back to the word a list belongs to: tables, new values and conditions are other lists.
const NO_LIST: &[&str] = &[
    "from", "join", "set", "values", "into", "update", "using", "on", "table", "where", "and", "or", "not", "limit", "offset",
    "having", "returning", "in", "like", "between", "case", "when", "then", "else", "union", "with", "as", "interval", "call",
    "exec", "execute", "is",
];

fn benign(sql: &str, tokens: &[Token], lists: &OnceCell<Lists>, start: usize, end: usize) -> bool {
    // tokens are in order and back to back: jump to the first one that reaches past `start`
    let first = tokens.partition_point(|t| t.end <= start);
    if negative_number(sql, tokens, first, start, end)
        || (sql[start..end].contains(',') && lists.get_or_init(|| Lists::of(sql, tokens)).holds(sql, tokens, first, end)) {
        return true;
    }
    let mut overlapping = tokens[first..].iter().take_while(|t| t.start < end).filter(|t| t.kind != Kind::Ws);
    let (Some(token), None) = (overlapping.next(), overlapping.next()) else { return false };
    match token.kind {
        // a whole quoted name ("a-b", as regtype prints it) is one name, like a bare word
        Kind::QIdent if start == token.start && end == token.end => end - start > 2,
        Kind::Str | Kind::QIdent | Kind::Comment => start > token.start && end < token.end,
        Kind::Number | Kind::Word => true,
        // "order" within :order_id or %(order_id)s: the name the app gave the place of a value
        Kind::Param => start > token.start && sql[start..end].chars().all(is_word_char),
        _ => false,
    }
}

/// Values times characters of SQL up to which each value is looked for by itself, which is quicker for a few.
const ONE_BY_ONE: usize = 2_000_000;

/// Inside one string, quoted name or comment, so every part of it is too.
fn enclosed(tokens: &[Token], start: usize, end: usize) -> bool {
    tokens.get(tokens.partition_point(|t| t.end <= start))
        .is_some_and(|t| matches!(t.kind, Kind::Str | Kind::QIdent | Kind::Comment) && start > t.start && end < t.end)
}

/// Where a statement is not inside a string, a quoted name or a comment, with their first and last sign: whatever is not
/// `enclosed` holds a character of one of these.
fn open_places(tokens: &[Token], len: usize) -> Vec<(usize, usize)> {
    let (mut places, mut from) = (Vec::new(), 0);
    for t in tokens.iter().filter(|t| matches!(t.kind, Kind::Str | Kind::QIdent | Kind::Comment) && t.end - t.start > 2) {
        places.push((from, t.start + 1));
        from = t.end - 1;
    }
    places.push((from, len));
    places
}

/// Which pairs of bytes stand in or near the open places: a text without them is in none, and most texts end there.
struct Pairs(Vec<bool>);

impl Pairs {
    /// How far from an open place a text can start and still reach it, for the texts this is asked about.
    const NEAR: usize = 256;

    fn of(sql: &[u8], places: &[(usize, usize)]) -> Self {
        let mut pairs = vec![false; 1 << 16];
        for (from, to) in places {
            for two in sql[from.saturating_sub(Self::NEAR)..(to + Self::NEAR).min(sql.len())].windows(2) {
                pairs[(two[0] as usize) << 8 | two[1] as usize] = true;
            }
        }
        Pairs(pairs)
    }

    fn may_hold(&self, form: &[u8]) -> bool {
        form.len() > Self::NEAR || form.windows(2).all(|two| self.0[(two[0] as usize) << 8 | two[1] as usize])
    }
}

/// Bytes of the statement that are looked through for the forms before all of them are looked for at once.
const MOST_LOOKED_AT: usize = 400_000_000;
/// The same for a statement of many strings, thousands of rows in one INSERT.
const MOST_PLACES: usize = 200;

/// What an app may have made of the users' texts (see forms.rs), in this statement in lower case. The same answer as
/// `check` gives for `forms`, without keeping them: for a long statement they take hundreds of megabytes.
pub fn check_rewritten(sql: &str, users: &[&str], dialect: &str) -> Option<Finding> {
    let tokens = tokenize(sql, dialect);
    let lists = OnceCell::new();
    let places = open_places(&tokens, sql.len());
    let pairs = Pairs::of(sql.as_bytes(), &places);
    let (mut looked, mut hit) = (if places.len() > MOST_PLACES { usize::MAX } else { 0 }, None);
    if looked == 0 { forms::each(users, false, sql.len(), |form| {
        if hit.is_some() || looked > MOST_LOOKED_AT || !pairs.may_hold(form.as_bytes()) || !forms::attacks_sql(form) || !meaningful(form) { return; }
        let mut done = 0; // places near each other share what is around them
        for (from, to) in &places {
            let start = floor(sql, from.saturating_sub(form.len()).max(done));
            let end = ceil(sql, (to + form.len()).min(sql.len()));
            looked += end.saturating_sub(start) + 64;
            if start >= end { continue; }
            if find_all(&sql[start..end], form).into_iter().map(|at| at + start)
                .any(|at| !enclosed(&tokens, at, at + form.len()) && !benign(sql, &tokens, &lists, at, at + form.len())) {
                hit = Some(finding(form, dialect));
                return;
            }
            done = ceil(sql, (end + 1).saturating_sub(form.len()).max(done));
        }
    }); }
    if hit.is_none() && looked > MOST_LOOKED_AT {
        let made = forms::forms(users, false, sql.len());
        return check(sql, &made.iter().map(String::as_str).collect::<Vec<_>>(), dialect);
    }
    hit
}

fn floor(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) { at -= 1; }
    at
}

fn ceil(text: &str, mut at: usize) -> usize {
    while at < text.len() && !text.is_char_boundary(at) { at += 1; }
    at.min(text.len())
}

fn finding(user: &str, dialect: &str) -> Finding {
    let location = format!("sql.{}", if dialect.is_empty() { "db" } else { dialect });
    Finding::new("sql-injection", location, describe(user))
}

/// `dialect`: "mysql", "mariadb", "postgresql", "sqlite"..., or "" when nobody knows.
pub fn check(sql: &str, users: &[&str], dialect: &str) -> Option<Finding> {
    let read = || tokenize(sql, dialect);
    let finding = |user: &str| Some(finding(user, dialect));
    let lists = OnceCell::new();
    let users: Vec<&str> = users.iter().copied().filter(|u| !u.is_empty() && u.len() <= sql.len()).collect();
    if users.len().saturating_mul(sql.len()) > ONE_BY_ONE {
        let users: Vec<&str> = users.into_iter().filter(|u| meaningful(u)).collect();
        let (tokens, mut hit) = (read(), None);
        let searched = Many::new(&users).search(sql.as_bytes(), |index, start| {
            let end = start + users[index].len();
            if enclosed(&tokens, start, end) { return Next::Longest; }
            if benign(sql, &tokens, &lists, start, end) { return Next::All; }
            hit = Some(index);
            Next::Stop
        });
        // more places than can be looked at: refused, not skipped
        return hit.or((!searched).then_some(0)).and_then(|index| finding(users[index]));
    }
    let mut tokens: Option<Vec<Token>> = None;
    for user in users {
        if count(sql, user) == 0 || !meaningful(user) {
            continue;
        }
        let toks = tokens.get_or_insert_with(read);
        if find_all(sql, user).into_iter().any(|start| !benign(sql, toks, &lists, start, start + user.len())) {
            return finding(user);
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
    fn thousands_of_values_are_judged_as_one_is() {
        let notes: Vec<String> = (0..20_000).map(|n| format!("it's; {n}")).collect();
        let rows: String = notes.iter().map(|n| format!("('{}'),", n.replace('\'', "\\'"))).collect();
        let mut users: Vec<&str> = notes.iter().map(String::as_str).collect();
        let started = std::time::Instant::now();
        assert!(check(&format!("INSERT INTO t (a) VALUES {rows}('x')"), &users, "mysql").is_none());
        users.push("x') OR ('a'='a");
        assert!(check(&format!("INSERT INTO t (a) VALUES {rows}('x') OR ('a'='a')"), &users, "mysql").is_some());
        assert!(started.elapsed().as_millis() < 3000, "{:?}", started.elapsed());
    }

    #[test]
    fn dollar_strings_nested_comments_and_bracket_names_are_read_as_the_server_reads_them() {
        let bad = |sql: &str, dialect: &str| check(sql, &["1 or 1=1"], dialect).is_some();
        // read wrongly, the quote of "it's" opens a string that hides the user's text
        for before in ["$$ it's $$", "$q$ it's $q$", "/* a /* b */ it's */ a", "'x', a$b$, $1"] {
            assert!(bad(&format!("select {before} from t where id = 1 or 1=1 and n = 'z'"), "postgresql"), "{before}");
        }
        assert!(bad("select [it's] from t where id = 1 or 1=1 and n = 'z'", "sqlite"));
        assert!(bad("select [a]]'s] from t where id = 1 or 1=1 and n = 'z'", "mssql"));
        assert!(bad("select /* a /* b */ it's */ a from t where id = 1 or 1=1 and n = 'z'", "mssql"));
        assert!(bad("select $$ it's $$ from t where id = 1 or 1=1 and n = 'z'", "cockroachdb"));
        assert!(check("select a from t where a = $$ and owner = 7 and b = $$", &["$$"], "postgresql").is_some());
        assert!(bad(&format!("select a from t where id = 1 or 1=1 {}", "[".repeat(300_000)), "sqlite"));
        assert!(bad("select a[1] from t where id = 1 or 1=1 and n = 'z'", "postgresql"));
        assert!(!bad("select $$ 1 or 1=1 $$", "postgresql"));
        assert!(check("select a from t where n = $1", &["n"], "postgresql").is_none());
    }

    #[test]
    fn a_string_ends_where_the_server_ends_it() {
        let found = |sql: &str, user: &str, dialect: &str| check(sql, &[user], dialect).is_some();
        let two = r#"SELECT 1 FROM t WHERE a = "\" AND b = " OR 1=1 OR "x"#; // a: a backslash, b: OR 1=1 OR
        let or = " OR 1=1 OR ";
        assert!(found(&format!("{two}\" = \"x\""), or, "mysql"));
        assert!(found(&format!("{two}\" = \"x\""), or, "mariadb"));
        assert!(!found(r#"SELECT 1 FROM t WHERE a = "it\"s" AND b = "Mona, Ali""#, "Mona, Ali", "mysql"));
        assert!(found(r"SELECT 1 FROM t WHERE a = E'\' AND b = ' OR 1=1 OR 'x' = 'x'", or, "postgresql"));
        assert!(!found(r"SELECT 1 FROM t WHERE a = E'it\'s' AND b = 'Mona, Ali'", "Mona, Ali", "postgresql"));
        for dialect in ["postgresql", "sqlite"] {
            assert!(found("SELECT d #>> '{x}' FROM t WHERE id = 1 OR 1=1 LIMIT 5", "1 OR 1=1", dialect));
            assert!(!found("SELECT d #>> '{x}' FROM t WHERE a = 'Mona, Ali' LIMIT 5", "Mona, Ali", dialect));
        }
        assert!(found("SELECT 5--1 FROM t WHERE id = 1 OR 1=1 LIMIT 5", "1 OR 1=1", "mysql"));
        assert!(found("SELECT /*!50000 1 OR 1=1 */ FROM t", "1 OR 1=1", "mysql"));
        assert!(!found("SELECT 1 -- by Mona, Ali today", "Mona, Ali", "mysql"));
        assert!(!found("SELECT 1 # by Mona, Ali today", "Mona, Ali", "mysql"));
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
    fn a_negative_number_is_a_value_only_where_one_is_expected() {
        for sql in ["SELECT 1 WHERE id = {}", "SELECT 1 WHERE id={}", "SELECT 1 WHERE id IN (1, {})", "SELECT 1 WHERE x > {}",
                    "SELECT 1 WHERE t BETWEEN {} AND 5", "SELECT 1 WHERE t between 1 and {}", "SELECT 1 LIMIT {}",
                    "SELECT 1 LIMIT 5 OFFSET {}", "SELECT CASE WHEN a THEN {} ELSE {} END"] {
            assert!(!hit("-5", sql), "{sql}");
            assert!(!hit("-1.5", sql), "{sql}");
        }
        for (user, sql) in [("-5", "SELECT 1 WHERE id = 7 {}"), ("-5", "SELECT 1 WHERE id = price{}"), ("-id", "SELECT 1 WHERE id = {}"),
                            ("--5", "SELECT 1 WHERE id = {}"), ("-5 OR 1=1", "SELECT 1 WHERE id = {}"), ("- 5", "SELECT 1 WHERE id = {}"),
                            ("-5", "SELECT 1 WHERE id = -{}"), ("-5", "SELECT 1 LIMIT 10 {}"),
                            ("-5", "SELECT 1 WHERE `limit` {}"), ("-5 OR 1=1", "SELECT 1 LIMIT {}")] {
            assert!(hit(user, sql), "{user} in {sql}");
        }
    }

    #[test]
    fn a_list_of_numbers_or_columns_stands_where_one_belongs() {
        for (user, sql) in [
            ("1,2,3", "SELECT * FROM p WHERE a = 1 AND id IN ({}) AND b = 2"), ("1, 2", "SELECT * FROM p WHERE id in (0, {})"),
            ("-1,2", "SELECT * FROM p WHERE id IN ({})"), ("1,2", "SELECT * FROM p WHERE id IN (1{},3)"),
            ("price,name", "SELECT * FROM p ORDER BY {}"), ("price desc, p.name ASC", "SELECT * FROM p ORDER BY id, {} LIMIT 5"),
            ("2,1", "SELECT a, b FROM p ORDER BY {}"), ("name, price", "SELECT {} FROM p"), ("name,price", "SELECT DISTINCT id, {} FROM p"),
            ("a,b", "SELECT count(*) FROM p GROUP BY {}"),
        ] { assert!(!hit(user, sql), "{user} in {sql}"); }
        for (user, sql) in [
            ("1,id", "SELECT * FROM p WHERE id IN ({})"), ("1,2) OR (1=1", "SELECT * FROM p WHERE id IN ({})"),
            ("1,(select 1)", "SELECT * FROM p WHERE id IN ({})"), ("1,'a'", "SELECT * FROM p WHERE id IN ({})"),
            ("p,users", "SELECT * FROM {}"), ("name, role", "UPDATE u SET a = 1, {} = 2"), ("1,2", "INSERT INTO u VALUES ({})"),
            ("1,1", "INSERT INTO u (a, b, c) VALUES (3, {})"), ("name,sleep(5)", "SELECT * FROM p ORDER BY {}"),
            ("a,b from users", "SELECT {} FROM p"), ("name,(case when 1 then a else b end)", "SELECT * FROM p ORDER BY {}"),
            ("name password, a", "SELECT {} FROM p"), ("1,2", "SELECT * FROM p WHERE id = {}"), ("a,b", "SELECT f({}) FROM p"),
            ("name,", "SELECT * FROM p ORDER BY {}"), ("name,a--", "SELECT * FROM p ORDER BY {}"), ("*,a", "SELECT {} FROM p"),
            ("a,null", "SELECT {} FROM p"), ("1,1", "INSERT INTO g (uid, admin) SELECT {}"), ("1,1", "REPLACE g SELECT DISTINCT {}"), ("1,2", "SELECT 1 UNION SELECT a FROM p WHERE x IN (SELECT 1) AND y = {}"),
        ] { assert!(hit(user, sql), "{user} in {sql}"); }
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

    #[test]
    fn rewritten_texts_are_judged_as_their_forms_are() {
        let mut seed = 11u32;
        let mut next = |n: usize| { seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345); (seed >> 16) as usize % n };
        let parts = ["x", "' or ", "1=1", "'", "\"", " ", ",", "--", "/*", "*/", "(select 1)", "%27", "&#39;", "<b>", "\\", "ع", "5 or id", ";", "''", "$$", "Name", "\n"];
        let frames = ["select * from t where a = '{}' and b = 1", "select * from t where id = {} -- {}", "insert into t values ('{}', '{}'), ('a', \"{}\")", "select [{}] from t /* {} */ limit 5"];
        let share = if cfg!(debug_assertions) { 10 } else { 1 }; // the build without optimisation has other tests against the clock
        let mut hits = 0;
        for _ in 0..30_000 / share {
            let user: String = (0..1 + next(7)).map(|_| parts[next(parts.len())]).collect();
            let made = match next(6) {
                0 => user.clone(), 1 => user.replace(' ', ""), 2 => user.split(',').next_back().unwrap().to_string(),
                3 => user.replace("%27", "'"), 4 => user.replace("<b>", ""), _ => user.replace('\'', "\\'"),
            };
            let sql = frames[next(4)].replace("{}", &made).to_ascii_lowercase();
            let dialect = ["mysql", "postgresql", "sqlite", "mssql"][next(4)];
            let made = forms::forms(&[&user], false, sql.len());
            let want = check(&sql, &made.iter().map(String::as_str).collect::<Vec<_>>(), dialect).is_some();
            assert_eq!(check_rewritten(&sql, &[&user], dialect).is_some(), want, "{user:?} {sql:?} {dialect}");
            hits += want as usize;
        }
        assert!(hits > 3_000 / share, "{hits}");
    }

    #[test]
    fn a_long_article_in_a_statement_is_judged_at_once() {
        let share = if cfg!(debug_assertions) { 10 } else { 1 }; // a build without optimisation is many times slower
        let article: String = (0..5_000 / share).map(|n| format!("<p class=\"x\">tom &amp; jerry's 50% off +{n}, it is good; see <a href=\"/p/{n}\">more</a></p>\n")).collect();
        let started = std::time::Instant::now();
        let quoted = article.replace('\'', "''");
        assert!(check_rewritten(&format!("insert into posts (body) values ('{quoted}')"), &[&article], "sqlite").is_none());
        let attack = format!("{article}%27, (select 1)) --");
        assert!(check_rewritten(&format!("insert into posts (body) values ('{quoted}', (select 1)) --')"), &[&attack], "sqlite").is_some());
        // many strings, so many places
        let rows = "('a', 'it''s'), ".repeat(20_000 / share);
        assert!(check_rewritten(&format!("insert into t values {rows}('b', 1)"), &[&article], "sqlite").is_none());
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }
}
