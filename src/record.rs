//! Which record does a SQL statement name? "UPDATE orders SET ... WHERE id = $2" names the order whose id is
//! the second parameter. The host looks up who owns it before the statement runs.
//!
//! Only what can be told for certain: one statement on a table that is not a subquery, and conditions that
//! every row must meet (joined by AND). Anything else gives nothing, and nothing is then checked.

use crate::sql::{tokenize, Kind, Token};

/// Words that end a WHERE.
const AFTER_WHERE: &[&str] = &["order", "group", "limit", "returning", "for", "having", "offset", "union", "intersect",
    "except", "window", "fetch", "on"];
/// Parentheses inside parentheses that are read; deeper ones, which nobody writes, give nothing.
const MAX_LEVELS: usize = 64;
/// Words that cannot be a table's alias.
const NOT_ALIAS: &[&str] = &["where", "set", "join", "inner", "left", "right", "full", "cross", "natural", "using",
    "tablesample", "index", "use", "force", "ignore", "partition"];

pub struct Record {
    pub verb: &'static str,
    /// As written, quotes and schema included.
    pub table: String,
    /// Columns the WHERE mentions anywhere.
    pub mentioned: Vec<String>,
    /// Column as written, and the values it must equal (one, or an IN list).
    pub conditions: Vec<(String, Vec<Value>)>,
    /// What a SELECT reads, as written.
    pub selected: String,
}

/// p<index> positional parameter | n<token> named parameter | l<text> literal as written
pub struct Value(pub String);

/// ordinals: for each token, how many positional parameters stand before it.
struct Reader<'a> { sql: &'a str, tokens: Vec<Token>, ordinals: Vec<usize> }

impl<'a> Reader<'a> {
    fn text(&self, i: usize) -> &'a str {
        self.tokens.get(i).map_or("", |t| &self.sql[t.start..t.end])
    }
    fn is(&self, i: usize, word: &str) -> bool {
        self.tokens.get(i).is_some_and(|t| matches!(t.kind, Kind::Word | Kind::Op)) && self.text(i).eq_ignore_ascii_case(word)
    }
    fn is_any(&self, i: usize, words: &[&str]) -> bool { words.iter().any(|w| self.is(i, w)) }
    fn is_name(&self, i: usize) -> bool {
        self.tokens.get(i).is_some_and(|t| t.kind == Kind::Word || t.kind == Kind::QIdent)
    }

    /// a.b.c starting at i: (position after it, last part)
    fn name(&self, i: usize) -> Option<(usize, usize)> {
        if !self.is_name(i) { return None; }
        let mut last = i;
        while self.is(last + 1, ".") && self.is_name(last + 2) { last += 2; }
        Some((last + 1, last))
    }
    fn written(&self, from: usize, to: usize) -> String { (from..to).map(|i| self.text(i)).collect() }

    fn value(&self, i: usize) -> Option<Value> {
        let token = self.tokens.get(i)?;
        let text = self.text(i);
        match token.kind {
            Kind::Param if text == "?" || text == "%s" => Some(Value(format!("p{}", self.ordinals[i]))),
            Kind::Param => match text.strip_prefix('$') {
                Some(n) => n.parse::<usize>().ok().filter(|n| *n > 0).map(|n| Value(format!("p{}", n - 1))),
                None => Some(Value(format!("n{text}"))),
            },
            Kind::Number => Some(Value(format!("l{text}"))),
            Kind::Str if !text.contains(['\n', '\t', '\\']) => Some(Value(format!("l{text}"))),
            _ => None,
        }
    }
}

pub fn plain(name: &str) -> String {
    name.trim_matches(['"', '`', '[', ']']).to_lowercase()
}

pub fn of(sql: &str, dialect: &str) -> Option<Record> {
    let tokens: Vec<Token> = tokenize(sql, matches!(dialect, "mysql" | "mariadb")).into_iter()
        .filter(|t| !matches!(t.kind, Kind::Ws | Kind::Comment)).collect();
    let ordinals = tokens.iter().scan(0, |seen, t| {
        let before = *seen;
        if t.kind == Kind::Param && matches!(&sql[t.start..t.end], "?" | "%s") { *seen += 1; }
        Some(before)
    }).collect();
    let mut r = Reader { sql, tokens, ordinals };
    while r.is(r.tokens.len().wrapping_sub(1), ";") { r.tokens.pop(); }
    if (0..r.tokens.len()).any(|i| r.is(i, ";")) { return None; }

    let (verb, table_at, selected) = if r.is(0, "update") {
        ("update", if r.is(1, "only") { 2 } else { 1 }, String::new())
    } else if r.is(0, "delete") && r.is(1, "from") {
        ("delete", if r.is(2, "only") { 3 } else { 2 }, String::new())
    } else if r.is(0, "select") {
        let mut depth = 0i32;
        let from = (1..r.tokens.len()).find(|&i| {
            if r.is(i, "(") { depth += 1; }
            if r.is(i, ")") { depth -= 1; }
            depth == 0 && r.is(i, "from")
        })?;
        ("select", from + 1, sql[r.tokens[1].start..r.tokens[from].start].to_string())
    } else {
        return None;
    };
    let (mut at, last) = r.name(table_at)?;
    let table = r.written(table_at, at);
    let mut names = vec![plain(r.text(last))];
    if r.is(at, "as") { at += 1; }
    if r.is_name(at) && !r.is_any(at, NOT_ALIAS) && !r.is_any(at, AFTER_WHERE) { names.push(plain(r.text(at))); }

    // the WHERE of this statement, not of a subquery in it
    let mut depth = 0i32;
    let start = (at..r.tokens.len()).find(|&i| {
        if r.is(i, "(") { depth += 1; }
        if r.is(i, ")") { depth -= 1; }
        depth == 0 && r.is(i, "where")
    })? + 1;
    let several = (at..start).any(|i| r.is(i, "join") || r.is(i, ",") && verb != "update" || r.is(i, "from"));
    let end = (start..r.tokens.len()).find(|&i| {
        if r.is(i, "(") { depth += 1; }
        if r.is(i, ")") { depth -= 1; }
        depth == 0 && r.is_any(i, AFTER_WHERE)
    }).unwrap_or(r.tokens.len());
    if (end..r.tokens.len()).any(|i| r.is_any(i, &["union", "intersect", "except"])) { return None; }

    let mentioned = (start..end).filter(|&i| r.is_name(i)).map(|i| plain(r.text(i))).collect();
    let mut conditions = Vec::new();
    if deepest(&r, start, end) <= MAX_LEVELS {
        all_of(&r, start, end, &mut |from, to| {
            if let Some(condition) = equality(&r, from, to, &names, several) { conditions.push(condition); }
        });
    }
    Some(Record { verb, table, mentioned, conditions, selected })
}

fn deepest(r: &Reader, from: usize, to: usize) -> usize {
    (from..to).fold((0usize, 0usize), |(depth, most), i| {
        let depth = if r.is(i, "(") { depth + 1 } else if r.is(i, ")") { depth.saturating_sub(1) } else { depth };
        (depth, most.max(depth))
    }).1
}

/// Calls `each` for every condition joined by AND between from and to, inside plain parentheses too.
fn all_of(r: &Reader, from: usize, to: usize, each: &mut impl FnMut(usize, usize)) {
    let mut depth = 0i32;
    let mut between = false;
    let mut cuts = vec![from];
    for i in from..to {
        if r.is(i, "(") { depth += 1; }
        if r.is(i, ")") { depth -= 1; }
        if depth != 0 { continue; }
        if r.is(i, "or") || r.is(i, "xor") || r.is(i, "|") { return; }
        if r.is(i, "between") { between = true; }
        if r.is(i, "and") {
            if between { between = false; } else { cuts.push(i + 1); }
        }
    }
    for (n, &start) in cuts.iter().enumerate() {
        let end = cuts.get(n + 1).map_or(to, |next| next - 1);
        if r.is(start, "(") && end > start + 1 && closes(r, start) == Some(end - 1) {
            all_of(r, start + 1, end - 1, each);
        } else {
            each(start, end);
        }
    }
}

fn closes(r: &Reader, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    (open..r.tokens.len()).find(|&i| {
        if r.is(i, "(") { depth += 1; }
        if r.is(i, ")") { depth -= 1; }
        depth == 0
    })
}

/// column = value, value = column, column IN (values); a cast after the value ("$1::int") is fine.
fn equality(r: &Reader, from: usize, to: usize, names: &[String], several: bool) -> Option<(String, Vec<Value>)> {
    let column = |i: usize| -> Option<(usize, String)> {
        let (next, last) = r.name(i)?;
        let ours = if last == i { !several } else { names.contains(&plain(r.text(last - 2))) };
        ours.then(|| (next, r.text(last).to_string()))
    };
    let ends = |i: usize| i == to || (r.is(i, ":") && r.is(i + 1, ":")) || (r.is(i, ":") && r.tokens.get(i + 1).is_some_and(|t| t.kind == Kind::Param));
    if let Some((next, name)) = column(from) {
        if r.is(next, "=") {
            let at = if r.is(next + 1, "=") { next + 2 } else { next + 1 };
            // PostgreSQL: id = ANY($1), the whole list in one parameter
            if r.is(at, "any") && r.is(at + 1, "(") {
                let value = r.value(at + 2)?;
                return (r.is(to - 1, ")") && closes(r, at + 1) == Some(to - 1) && (to - 1 == at + 3 || ends(at + 3)))
                    .then(|| (name, vec![value]));
            }
            let value = r.value(at)?;
            return ends(at + 1).then(|| (name, vec![value]));
        }
        if r.is(next, "in") && r.is(next + 1, "(") {
            let mut values = Vec::new();
            let mut i = next + 2;
            while i < to {
                values.push(r.value(i)?);
                i += 1;
                if r.is(i, ":") { while i < to && !r.is(i, ",") && !r.is(i, ")") { i += 1; } }
                if r.is(i, ")") { return (i + 1 == to).then_some((name, values)); }
                if !r.is(i, ",") { return None; }
                i += 1;
            }
        }
        return None;
    }
    let value = r.value(from)?;
    if !r.is(from + 1, "=") { return None; }
    let (next, name) = column(from + 2)?;
    (next == to).then(|| (name, vec![value]))
}

/// For the host: "verb\ttable\tmentioned,...\n" then "column\tvalue\tvalue" per condition, then what was selected.
pub fn encode(record: &Record) -> Vec<String> {
    let mut out = vec![record.verb.to_string(), record.table.clone(), record.mentioned.join(","), record.selected.clone()];
    out.extend(record.conditions.iter().map(|(column, values)| {
        let mut line = column.clone();
        for v in values { line.push('\t'); line.push_str(&v.0); }
        line
    }));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(sql: &str) -> String {
        match of(sql, "postgresql") {
            None => "-".into(),
            Some(r) => format!("{} {} {}", r.verb, r.table, r.conditions.iter()
                .map(|(c, v)| format!("{c}={}", v.iter().map(|v| v.0.as_str()).collect::<Vec<_>>().join("|"))).collect::<Vec<_>>().join(" ")),
        }
    }

    #[test]
    fn the_record_a_statement_names() {
        for (sql, want) in [
            ("SELECT * FROM orders WHERE id = $1", "select orders id=p0"),
            ("select a, (select 1 from x where id = 3) from orders o where o.id = ? and x = ?", "select orders id=p0 x=p1"),
            ("UPDATE \"orders\" SET a = ?, b = ? WHERE \"orders\".\"id\" = ? RETURNING id", "update \"orders\" \"id\"=p2"),
            ("DELETE FROM shop.orders WHERE id IN (%s, %s)", "delete shop.orders id=p0|p1"),
            ("DELETE FROM orders WHERE ((id = 5) AND (a > 3))", "delete orders id=l5"),
            ("SELECT * FROM orders WHERE id = '5' ORDER BY id LIMIT 1;", "select orders id=l'5'"),
            ("SELECT * FROM orders WHERE id = $1::int AND a BETWEEN 1 AND 2", "select orders id=p0"),
            ("DELETE FROM orders WHERE id = ANY($1::int[])", "delete orders id=p0"),
            ("DELETE FROM orders WHERE id = ANY($1)", "delete orders id=p0"),
            ("SELECT * FROM orders WHERE id = :id", "select orders id=n:id"),
            ("SELECT * FROM orders WHERE $1 = id", "select orders id=p0"),
            ("SELECT * FROM orders AS o JOIN c ON c.id = o.c WHERE o.id = $1 AND c.id = $2", "select orders id=p0"),
            // not certain: nothing
            ("SELECT * FROM orders WHERE id = $1 OR a = 1", "select orders "),
            ("SELECT * FROM orders WHERE NOT id = $1", "select orders "),
            ("SELECT * FROM orders WHERE id = $1 + 1", "select orders "),
            ("SELECT * FROM orders o JOIN c ON c.id = o.c WHERE id = $1", "select orders "),
            ("SELECT * FROM (SELECT 1) t WHERE id = 1", "-"),
            ("SELECT * FROM orders", "-"),
            ("SELECT 1 FROM orders WHERE id = 1; DELETE FROM orders WHERE id = 2", "-"),
            ("INSERT INTO orders VALUES (1)", "-"),
            ("", "-"),
        ] {
            assert_eq!(shown(sql), want, "{sql}");
        }
        assert_eq!(of("SELECT t FROM orders WHERE id = 1 AND \"OwnerId\" = 2", "").unwrap().mentioned, ["id", "and", "ownerid"]);
    }

    #[test]
    fn nested_parentheses_end() {
        for (levels, want) in [(60, "select t id=l1"), (100_000, "select t ")] {
            let started = std::time::Instant::now();
            assert_eq!(shown(&format!("select * from t where {}id = 1{}", "(".repeat(levels), ")".repeat(levels))), want);
            assert!(started.elapsed().as_secs() < 3);
        }
    }

    #[test]
    fn hostile_statements_take_no_time() {
        for (head, unit) in [("", "("), ("", "id = ("), ("", "a and "), ("id in (1", ",1"), ("id in (?", ",?"), ("", "a."), ("", "select ")] {
            let sql = format!("select * from t where {head}{}", unit.repeat(100_000));
            let started = std::time::Instant::now();
            of(&sql, "");
            assert!(started.elapsed().as_secs() < 5, "{unit}");
        }
    }
}
