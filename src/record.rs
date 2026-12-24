//! Which record does a SQL statement name? "UPDATE orders SET ... WHERE id = $2" names the order whose id is
//! the second parameter. The host looks up who owns it before the statement runs.
//!
//! Only what can be told for certain: conditions that every row must meet (joined by AND), and columns an ON makes
//! equal to them (JOIN orders o ON o.id = i.order_id WHERE i.order_id = $1). Anything else gives nothing, and
//! nothing is then checked.

use crate::sql::{tokenize, Kind, Token};
use std::collections::{BTreeMap, BTreeSet};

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
    /// Columns named by the conditions these rows have to meet, here and where the rows are handed on to. The owner among them
    /// is the app's own check.
    pub mentioned: Vec<String>,
    /// Column as written, and the values it must equal (one, or an IN list).
    pub conditions: Vec<(String, Vec<Value>)>,
    /// What a SELECT reads, as written.
    pub selected: String,
}

/// p<index> positional parameter | n<token> named parameter | l<text> literal as written; then \x1f<type> inside a CAST
#[derive(Clone)]
pub struct Value(pub String);

/// ordinals: for each token, how many positional parameters stand before it.
/// closing: for each "(" that is closed, where.
struct Reader<'a> { sql: &'a str, tokens: Vec<Token>, ordinals: Vec<usize>, closing: Vec<Option<usize>> }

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
    fn column(&self, i: usize) -> Option<(usize, Column)> {
        let (next, last) = self.name(i)?;
        Some((next, Column::bare((last > i).then(|| plain(self.text(last - 2))), self.text(last))))
    }
    /// The type written from i on: text, varchar(20), double precision. (position after it, as written)
    fn a_type(&self, i: usize) -> Option<(usize, String)> {
        let mut next = i;
        while next < i + 3 && self.tokens.get(next).is_some_and(|t| t.kind == Kind::Word)
            && !self.is_any(next, &["and", "or", "xor", "in", "between", "is", "not", "like"]) { next += 1; }
        if next == i { return None; }
        let mut written = (i..next).map(|i| self.text(i)).collect::<Vec<_>>().join(" ");
        if self.is(next, "(") {
            let close = closes(self, next).filter(|&close| close <= next + 4)?;
            if !(next + 1..close).all(|i| self.is(i, ",") || self.tokens[i].kind == Kind::Number) { return None; }
            written += &self.written(next, close + 1);
            next = close + 1;
        }
        Some((next, written))
    }
    /// A column, also as CAST(column AS type) or column::type.
    fn column_read(&self, i: usize) -> Option<(usize, Column)> {
        if self.is(i, "cast") && self.is(i + 1, "(") {
            let (next, column) = self.column(i + 2)?;
            if !self.is(next, "as") { return None; }
            let (end, cast) = self.a_type(next + 1)?;
            return self.is(end, ")").then_some((end + 1, Column { cast, ..column }));
        }
        let (next, column) = self.column(i)?;
        if !self.is(next, ":") { return Some((next, column)); }
        if self.is(next + 1, ":") {
            let (end, cast) = self.a_type(next + 2)?;
            return Some((end, Column { cast, ..column }));
        }
        // "::text" is read as ":" and the parameter ":text"
        let first = self.tokens.get(next + 1).filter(|t| t.kind == Kind::Param).and_then(|_| self.text(next + 1).strip_prefix(':'))?;
        let (end, more) = match self.a_type(next + 2) {
            Some((end, more)) => (end, format!(" {more}")),
            None if self.is(next + 2, "(") => {
                let close = closes(self, next + 2).filter(|&close| close <= next + 6)?;
                if !(next + 3..close).all(|i| self.is(i, ",") || self.tokens[i].kind == Kind::Number) { return None; }
                (close + 1, self.written(next + 2, close + 1))
            }
            None => (next + 2, String::new()),
        };
        Some((end, Column { cast: format!("{first}{more}"), ..column }))
    }
    /// A value, also as CAST(value AS type): the type then follows it after \x1f.
    fn value_read(&self, i: usize) -> Option<(usize, Value)> {
        if !(self.is(i, "cast") && self.is(i + 1, "(")) { return Some((i + 1, self.value(i)?)); }
        let value = self.value(i + 2)?;
        // CAST($1::text AS integer): "::text" is read as ":" and the parameter ":text"
        let first = self.is(i + 3, ":") && self.tokens.get(i + 4).is_some_and(|t| t.kind == Kind::Param || self.is(i + 4, ":"));
        let after = if first { self.at_top(i + 5, i + 12, &["as"])? } else { i + 3 };
        if !self.is(after, "as") { return None; }
        let (end, cast) = self.a_type(after + 1)?;
        self.is(end, ")").then(|| (end + 1, Value(format!("{}\x1f{cast}", value.0))))
    }
    /// The first of these words between from and to that stands outside parentheses.
    fn at_top(&self, from: usize, to: usize, words: &[&str]) -> Option<usize> {
        let mut depth = 0i32;
        (from..to).find(|&i| {
            if self.is(i, "(") { depth += 1; }
            if self.is(i, ")") { depth -= 1; }
            depth == 0 && self.is_any(i, words)
        })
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
            Kind::Str if !text.contains(['\n', '\t', '\\', '\x1f']) => Some(Value(format!("l{text}"))),
            _ => None,
        }
    }
}

/// plain(a) == plain(b), without writing either.
fn same_name(a: &str, b: &str) -> bool {
    const QUOTES: [char; 4] = ['"', '`', '[', ']'];
    let (a, b) = (a.trim_matches(QUOTES), b.trim_matches(QUOTES));
    if a.is_ascii() && b.is_ascii() { a.eq_ignore_ascii_case(b) } else { a.to_lowercase() == b.to_lowercase() }
}

pub fn plain(name: &str) -> String {
    name.trim_matches(['"', '`', '[', ']']).to_lowercase()
}

/// The marks around what only MySQL runs: /*!50000 ... */
fn is_mark(text: &str, kind: Kind) -> bool { kind == Kind::Op && (text == "*/" || text.starts_with("/*")) }

/// The records a statement names in `table` (its plain lower-case name), one per place the table stands: the statement's own
/// table, a joined one, one inside WITH or a subquery that hands its rows on.
pub fn of(sql: &str, dialect: &str, table: &str) -> Vec<Record> {
    let tokens: Vec<Token> = tokenize(sql, dialect).into_iter()
        .filter(|t| !matches!(t.kind, Kind::Ws | Kind::Comment) && !is_mark(&sql[t.start..t.end], t.kind)).collect();
    let ordinals = tokens.iter().scan(0, |seen, t| {
        let before = *seen;
        if t.kind == Kind::Param && matches!(&sql[t.start..t.end], "?" | "%s") { *seen += 1; }
        Some(before)
    }).collect();
    let mut r = Reader { sql, tokens, ordinals, closing: Vec::new() };
    while r.is(r.tokens.len().wrapping_sub(1), ";") { r.tokens.pop(); }
    if (0..r.tokens.len()).any(|i| r.is(i, ";")) { return Vec::new(); }
    r.closing = closing(&r);

    // WITH orders AS (...) SELECT ... FROM orders: the name is no table here
    if r.is(0, "with") && (1..r.tokens.len()).any(|i| r.is_name(i) && plain(r.text(i)) == table && defines(&r, i)) { return Vec::new(); }

    let mut parts: Vec<Part> = Vec::new();
    for block in blocks(&r) {
        let Some(mut part) = part(&r, block.from, block.to) else { continue };
        if let Some(open) = block.open {
            // the innermost part around it; an outer block always comes before the ones inside it
            let around = (0..parts.len()).rev().filter(|&p| parts[p].from < open && open < parts[p].to).max_by_key(|&p| parts[p].from);
            part.goes_to = match around {
                // WHERE id IN (SELECT x FROM (SELECT ...) t): decides which rows, is not returned
                Some(p) if parts[p].filter.contains(&open) => continue,
                Some(p) if parts[p].tables.contains(&open) => GoesTo::Part(p, open),
                Some(_) => GoesTo::Nowhere,
                None => named(&r, open).map_or(GoesTo::Nowhere, GoesTo::Name),
            };
        }
        parts.push(part);
    }
    let mut checks = Checks { r: &r, parts: &parts, after: vec![Known::No; parts.len()] };
    (0..parts.len()).filter(|&p| parts[p].sources.iter().any(|s| s.table == table)).flat_map(|p| {
        let mut outside = checks.after(p);
        outside.extend(checks.beside(p));
        parts[p].records(&r, table, &outside, &handed_back(&r, &parts, p, 0))
    }).take(MAX_BLOCKS).collect()
}

/// Conditions on the rows of a part where they are read, as conditions on its own columns:
/// SELECT ... FROM (SELECT * FROM orders) t WHERE t.id = $1 names the order $1.
fn handed_back(r: &Reader, parts: &[Part], part: usize, depth: usize) -> Vec<(Column, Vec<Value>)> {
    if depth > MAX_HANDED { return Vec::new(); }
    let readers: Vec<(usize, String)> = match &parts[part].goes_to {
        GoesTo::Answer | GoesTo::Nowhere => return Vec::new(),
        GoesTo::Part(to, open) => {
            let after = closes(r, *open).map_or(0, |close| if r.is(close + 1, "as") { close + 2 } else { close + 1 });
            let named = r.is_name(after) && !r.is_any(after, NOT_ALIAS) && !r.is_any(after, AFTER_WHERE);
            // t(id, x): the names are given anew, in another order than ours
            if named && r.is(after + 1, "(") { return Vec::new(); }
            vec![(*to, if named { plain(r.text(after)) } else { String::new() })]
        }
        GoesTo::Name(name) if (0..r.tokens.len()).any(|i| r.is(i + 1, "(") && r.is_name(i) && plain(r.text(i)) == *name) => return Vec::new(),
        GoesTo::Name(name) => (0..parts.len()).filter(|&p| p != part)
            .flat_map(|p| parts[p].sources.iter().filter(|s| s.table == *name).map(move |s| (p, s.alias.clone().unwrap_or_else(|| s.table.clone()))))
            .take(MAX_HANDED).collect(),
    };
    // a later arm of a UNION goes by the names of the first one, place by place
    let first = (0..part).find(|&p| parts[p].goes_to == parts[part].goes_to).unwrap_or(part);
    if parts[first].handed(r) != parts[part].handed(r) { return Vec::new(); }
    // the first arm reads no table: SELECT 0 AS id UNION SELECT ...
    if parts[first].from.checked_sub(1).is_some_and(|before| r.is_any(before, &["union", "all", "distinct", "intersect", "except"])) { return Vec::new(); }
    let columns = parts[part].columns(r);
    let mut found = Vec::new();
    for (to, name) in readers {
        let reader = &parts[to];
        if reader.tables.clone().any(|i| r.is(i + 1, "(") && r.is_name(i) && plain(r.text(i)) == name) { continue; } // FROM x t(id, n)
        let alone = reader.joins.is_empty() && r.at_top(reader.tables.start, reader.tables.end, JOINS).is_none();
        let ours = |c: &Column| match &c.of { Some(of) => *of == name, None => alone };
        let mut known: Vec<(Column, Vec<Value>)> = handed_back(r, parts, to, depth + 1);
        known.extend(reader.equal.iter().cloned());
        if !reader.turned { known.extend(reader.joins.iter().filter(|j| !j.outer).flat_map(|j| j.equal.iter().cloned())); }
        for (column, values) in known {
            let cast = &column.cast;
            let mut add = |c: &Column| if ours(c) {
                found.extend(columns.behind(&c.name).map(|own| (Column { cast: cast.clone(), ..own }, values.clone())));
            };
            add(&column);
            for (a, b) in &reader.same {
                if a.is(&column) { add(b); }
                if b.is(&column) { add(a); }
            }
            if found.len() >= MAX_PAIRS { break; }
        }
        found.truncate(MAX_PAIRS);
    }
    found
}
/// Subqueries inside subqueries, and places that read one, that are followed.
const MAX_HANDED: usize = 4;

/// name [(columns)] AS [NOT] [MATERIALIZED] (
fn defines(r: &Reader, name: usize) -> bool {
    let at = if r.is(name + 1, "(") { closes(r, name + 1).map_or(name + 1, |close| close + 1) } else { name + 1 };
    r.is(at, "as") && (r.is(at + 1, "(") || r.is_any(at + 1, &["not", "materialized"]))
}

/// The name WITH gives to the parenthesis at open.
fn named(r: &Reader, open: usize) -> Option<String> {
    let mut at = open.checked_sub(1)?;
    while r.is_any(at, &["not", "materialized"]) { at = at.checked_sub(1)?; }
    if !r.is(at, "as") { return None; }
    at = at.checked_sub(1)?;
    if r.is(at, ")") { at = r.closing.iter().position(|&close| close == Some(at))?.checked_sub(1)?; }
    r.is_name(at).then(|| plain(r.text(at)))
}

/// What a part's rows are checked by outside of the part itself.
struct Checks<'a> { r: &'a Reader<'a>, parts: &'a [Part], after: Vec<Known> }
#[derive(Clone)]
enum Known { No, Looking, Yes(BTreeSet<String>) }

impl Checks<'_> {
    fn names(&self, tokens: Vec<usize>) -> BTreeSet<String> { tokens.into_iter().map(|i| plain(self.r.text(i))).collect() }

    /// Names in the conditions the rows of a part have to meet after they left it:
    /// SELECT ... FROM (SELECT ... WHERE id = $1) o WHERE o.owner_id = $2
    fn after(&mut self, part: usize) -> BTreeSet<String> {
        if let Known::Yes(names) = &self.after[part] { return names.clone(); }
        self.after[part] = Known::Looking;
        let parts = self.parts;
        let names = match &parts[part].goes_to {
            GoesTo::Answer | GoesTo::Nowhere => BTreeSet::new(),
            GoesTo::Part(to, open) => {
                let own: Vec<usize> = (0..parts[*to].joins.len()).filter(|&j| parts[*to].joins[j].item.contains(open)).collect();
                self.met_in(*to, &own)
            }
            GoesTo::Name(name) => {
                let readers: Vec<usize> = (0..parts.len()).filter(|&p| parts[p].sources.iter().any(|s| s.table == *name)).collect();
                // one that only gives a value to another one leaves none of that one's rows out
                let giving = |p: &usize| !matches!(parts[*p].goes_to, GoesTo::Nowhere);
                let some = readers.iter().any(giving);
                let mut all: Option<BTreeSet<String>> = None;
                for p in readers.into_iter().filter(|p| !some || giving(p)) {
                    if matches!(self.after[p], Known::Looking) { continue; } // WITH RECURSIVE
                    let own: Vec<usize> = parts[p].sources.iter().filter(|s| s.table == *name).filter_map(|s| s.join).collect();
                    let names = self.met_in(p, &own);
                    all = Some(match all { Some(all) => all.intersection(&names).cloned().collect(), None => names });
                }
                all.unwrap_or_default()
            }
        };
        self.after[part] = Known::Yes(names.clone());
        names
    }

    fn met_in(&mut self, part: usize, own: &[usize]) -> BTreeSet<String> {
        let mut names = self.names(self.parts[part].checks(own));
        names.extend(self.beside(part));
        if !matches!(self.after[part], Known::Looking) { names.extend(self.after(part)); }
        names
    }

    /// Names checked inside what a part joins its rows to: orders o JOIN (SELECT ... FROM members WHERE owner_id = $2) m ON ...
    fn beside(&self, part: usize) -> BTreeSet<String> {
        let me = &self.parts[part];
        let Some(first) = me.joins.first().filter(|_| !me.turned) else { return BTreeSet::new() };
        let kept = |at: usize| match me.joins.iter().find(|j| j.item.contains(&at)) {
            Some(join) => !join.outer,
            None => !first.outer && at < first.item.start,
        };
        self.parts.iter().filter(|p| match &p.goes_to {
            GoesTo::Part(to, open) => *to == part && kept(*open),
            GoesTo::Name(name) => me.sources.iter().any(|s| s.table == *name && kept(s.at)),
            GoesTo::Answer | GoesTo::Nowhere => false,
        }).flat_map(|p| self.names(p.named.clone())).collect()
    }
}

/// Words before a "(SELECT" whose rows are handed on. After IN, EXISTS or = they only decide which other rows are.
const HANDED_ON: &[&str] = &["from", "join", "as", "materialized", "lateral", "select", ","];
/// SELECTs that are read in one statement; more, which nobody writes by hand, are left out.
const MAX_BLOCKS: usize = 32;
/// Pairs of equal columns that are kept.
const MAX_PAIRS: usize = 64;

/// A SELECT, UPDATE or DELETE: its first word, the end, and the parenthesis it stands in.
struct Block { from: usize, to: usize, open: Option<usize> }

fn blocks(r: &Reader) -> Vec<Block> {
    let end = r.tokens.len();
    let mut found = Vec::new();
    let first = if r.is_any(0, &["with", "insert", "replace"]) {
        r.at_top(1, end, &["select", "update", "delete"])
    } else {
        Some(0)
    };
    if let Some(first) = first { arms(r, first, end, None, &mut found); }
    for i in 2..end {
        if found.len() >= MAX_BLOCKS { break; }
        if r.is(i, "select") && r.is(i - 1, "(") && r.is_any(i - 2, HANDED_ON) {
            if let Some(close) = closes(r, i - 1) { arms(r, i, close, Some(i - 1), &mut found); }
        }
    }
    found
}

/// The SELECTs joined by UNION. What stands behind EXCEPT or INTERSECT is not handed on, so it ends the search.
fn arms(r: &Reader, from: usize, to: usize, open: Option<usize>, found: &mut Vec<Block>) {
    let mut start = from;
    while found.len() < MAX_BLOCKS {
        let cut = r.at_top(start, to, &["union", "intersect", "except"]);
        found.push(Block { from: start, to: cut.unwrap_or(to), open });
        match cut {
            Some(at) if r.is(at, "union") => start = if r.is_any(at + 1, &["all", "distinct"]) { at + 2 } else { at + 1 },
            _ => return,
        }
    }
}

/// A column as written, with the table or alias before it.
/// cast: the type it is read as, CAST(id AS text) or id::text.
#[derive(Clone)]
struct Column { of: Option<String>, name: String, cast: String }

impl Column {
    fn bare(of: Option<String>, name: &str) -> Column { Column { of, name: name.to_string(), cast: String::new() } }
}

/// A table in FROM or JOIN: what it may be called, and which ON belongs to it.
struct Source { table: String, written: String, alias: Option<String>, join: Option<usize>, at: usize }

/// An ON or USING, what it joins (item), and the names in its conditions; not those of a column made equal to another column,
/// which joins and checks nothing.
struct Join { outer: bool, equal: Vec<(Column, Vec<Value>)>, using: Vec<String>, item: std::ops::Range<usize>, names: Vec<usize> }

/// Where the rows of a part go: to the app, or as one value into another row, or to another part.
#[derive(PartialEq)]
enum GoesTo { Answer, Nowhere, Part(usize, usize), Name(String) }

/// The names a SELECT hands on, and the column behind each (None: something worked out).
struct Columns { named: BTreeMap<String, Option<Column>>, star: Option<Option<String>> }

impl Columns {
    /// "id", "o.id", "id AS order_id", or any with "*".
    fn behind(&self, name: &str) -> Option<Column> {
        match self.named.get(&plain(name)) {
            Some(column) => column.clone(),
            None => self.star.as_ref().map(|of| Column::bare(of.clone(), name)),
        }
    }
}

struct Part {
    from: usize,
    to: usize,
    /// FROM and its joins.
    tables: std::ops::Range<usize>,
    goes_to: GoesTo,
    /// The names in the WHERE.
    named: Vec<usize>,
    verb: &'static str,
    selected: String,
    sources: Vec<Source>,
    /// More than one place a column without a table's name before it could belong to.
    several: bool,
    joins: Vec<Join>,
    filter: std::ops::Range<usize>,
    equal: Vec<(Column, Vec<Value>)>,
    /// Conditions in the arms of an OR: the rows they name are among those returned.
    either: Vec<(Column, Vec<Value>)>,
    /// Columns that hold the same value: o.id = i.order_id
    same: Vec<(Column, Column)>,
    /// RIGHT or FULL JOIN: an ON then says nothing about the rows of the tables before it.
    turned: bool,
}

/// Words that start the next table of a FROM.
const JOINS: &[&str] = &["join", "inner", "left", "right", "full", "cross", "natural", "straight_join", ","];

fn part(r: &Reader, from: usize, to: usize) -> Option<Part> {
    let (verb, first, target) = if r.is(from, "update") {
        ("update", from + 1, None)
    } else if r.is(from, "delete") {
        let at = r.at_top(from, to, &["from"])?;
        // MySQL: DELETE o FROM orders o JOIN ...
        ("delete", at + 1, (at > from + 1).then(|| plain(r.text(from + 1))))
    } else if r.is(from, "select") {
        ("select", r.at_top(from, to, &["from"])? + 1, None)
    } else {
        return None;
    };
    let selected = if verb == "select" && first > from + 2 {
        r.sql[r.tokens[from + 1].start..r.tokens[first - 1].start].to_string()
    } else { String::new() };
    let filter = match r.at_top(first, to, &["where"]) {
        Some(at) => at + 1..r.at_top(at + 1, to, AFTER_WHERE).unwrap_or(to),
        None => to..to,
    };
    let tables = first..r.at_top(first, to, &["where", "set", "order", "group", "limit", "returning", "for", "having",
        "offset", "window", "fetch"]).unwrap_or(to);
    let named = filter.clone().filter(|&i| r.is_name(i)).collect();
    let mut part = Part { from, to, tables, goes_to: GoesTo::Answer, named, verb, selected, sources: Vec::new(), several: false, joins: Vec::new(), filter, equal: Vec::new(), either: Vec::new(),
        same: Vec::new(), turned: false };
    part.read_from(r, part.tables.start, part.tables.end);
    if verb != "select" {
        // UPDATE a SET ... FROM b, DELETE FROM a USING b: only the rows of a are written
        part.several |= part.sources.len() > 1 || (first..part.filter.start.min(to)).any(|i| r.is_any(i, &["from", "using"]));
        match target {
            Some(target) => part.sources.retain(|s| s.alias.as_ref().unwrap_or(&s.table) == &target),
            None => part.sources.truncate(1),
        }
    }
    let (from, to) = (part.filter.start, part.filter.end);
    part.equal = part.equalities(r, from, to);
    if deepest(r, from, to) <= MAX_LEVELS {
        arms_of_or(r, from, to, &mut |from, to| part.either.extend(equality(r, from, to)));
    }
    Some(part)
}

impl Part {
    fn read_from(&mut self, r: &Reader, from: usize, to: usize) {
        let mut at = from;
        let mut outer = false;
        while at < to {
            while r.is_any(at, &["only", "lateral"]) { at += 1; }
            let source = r.name(at).filter(|&(next, _)| next <= to && !r.is(next, "("));
            if let Some((next, last)) = source {
                let mut alias = if r.is(next, "as") { next + 1 } else { next };
                if alias >= to || !r.is_name(alias) || r.is_any(alias, NOT_ALIAS) || r.is_any(alias, AFTER_WHERE) { alias = 0; }
                self.sources.push(Source { table: plain(r.text(last)), written: r.written(at, next),
                    alias: (alias > 0).then(|| plain(r.text(alias))), join: None, at });
            } else {
                self.several = true; // a subquery or a function: its columns can have any name
            }
            let next = r.at_top(at, to, JOINS).unwrap_or(to);
            if let Some(on) = r.at_top(at, next, &["on", "using"]) {
                let mut join = Join { outer, equal: Vec::new(), using: Vec::new(), item: at..on, names: Vec::new() };
                if r.is(on, "using") {
                    join.using = (on + 1..next).filter(|&i| r.is_name(i)).map(|i| plain(r.text(i))).collect();
                } else {
                    join.equal = self.equalities(r, on + 1, next);
                    join.names = names_in_conditions(r, on + 1, next);
                }
                if source.is_some() { self.sources.last_mut().unwrap().join = Some(self.joins.len()); }
                self.joins.push(join);
            }
            at = next;
            outer = false;
            while at < to && r.is_any(at, JOINS) || r.is(at, "outer") {
                outer |= r.is(at, "left");
                self.turned |= r.is_any(at, &["right", "full"]);
                at += 1;
            }
        }
        self.several |= self.sources.len() > 1;
    }

    /// The conditions between from and to that every row must meet; those between two columns go to `same`.
    fn equalities(&mut self, r: &Reader, from: usize, to: usize) -> Vec<(Column, Vec<Value>)> {
        let mut found = Vec::new();
        if from >= to || deepest(r, from, to) > MAX_LEVELS { return found; }
        all_of(r, from, to, &mut |from, to| {
            if let Some(condition) = equality(r, from, to) { found.push(condition); }
            else if self.same.len() < MAX_PAIRS { self.same.extend(same_value(r, from, to)); }
        });
        found
    }

    /// Names in the conditions that rows joined by `own` have to meet: the WHERE, and each ON that leaves rows out.
    fn checks(&self, own: &[usize]) -> Vec<usize> {
        let mut names = self.named.clone();
        if !self.turned {
            names.extend(self.joins.iter().enumerate().filter(|(j, join)| !join.outer || own.contains(j)).flat_map(|(_, join)| &join.names));
        }
        names
    }

    /// The SELECT list as it is written.
    fn handed(&self, r: &Reader) -> String {
        (self.from + 1..self.tables.start.saturating_sub(1)).map(|i| plain(r.text(i)) + " ").collect()
    }

    fn columns(&self, r: &Reader) -> Columns {
        let mut columns = Columns { named: BTreeMap::new(), star: None };
        let Some(end) = self.tables.start.checked_sub(1) else { return columns };
        let mut at = self.from + 1;
        if r.is_any(at, &["distinct", "all"]) { at += 1; }
        while at < end {
            let next = r.at_top(at, end, &[","]).unwrap_or(end);
            if r.is(next - 1, "*") {
                // "*", or "o.*": then the column is one of o
                let of = (next - at == 3 && r.is(at + 1, ".")).then(|| plain(r.text(at)));
                if next - at == 1 || of.is_some() { columns.star.get_or_insert(of); }
            } else if r.is_name(next - 1) {
                let column = r.column(at).and_then(|(after, column)| {
                    let alias = if r.is(after, "as") { after + 1 } else { after };
                    (after == next || alias + 1 == next).then_some(column)
                });
                // "a + b" has no name; "a + b AS id" is something worked out, under this one
                let unnamed = next - at > 1 && r.tokens[next - 2].kind == Kind::Op && !r.is(next - 2, ")");
                if column.is_some() || !unnamed { columns.named.entry(plain(r.text(next - 1))).or_insert(column); }
            }
            at = next + 1;
        }
        columns
    }

    fn records(&self, r: &Reader, table: &str, outside: &BTreeSet<String>, back: &[(Column, Vec<Value>)]) -> Vec<Record> {
        let twice = self.sources.iter().filter(|s| s.table == table).count() > 1;
        self.sources.iter().filter(|s| s.table == table).take(MAX_BLOCKS).filter_map(|source| {
            let ours = |c: &Column| match &c.of {
                Some(of) => source.alias.as_ref() == Some(of) || (!(twice && source.alias.is_some()) && *of == source.table),
                None => !self.several,
            };
            let using = source.join.map_or(&[][..], |j| &self.joins[j].using);
            let mut known: Vec<&(Column, Vec<Value>)> = self.equal.iter().chain(back).collect();
            if !self.turned {
                known.extend(self.joins.iter().enumerate().filter(|(j, join)| !join.outer || source.join == Some(*j))
                    .flat_map(|(_, join)| &join.equal));
            }
            // o.id = i.order_id AND i.order_id = $1: a column of another table, and the names of ours that equal it
            let mut equals: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
            for (mine, other) in self.same.iter().flat_map(|(a, b)| [(a, b), (b, a)]).filter(|(mine, _)| ours(mine)) {
                if let Some(of) = &other.of { equals.entry((of, plain(&other.name))).or_default().push(&mine.name); }
            }
            let mut conditions = Vec::new();
            let either = known.len();
            known.extend(&self.either);
            for (n, (column, values)) in known.iter().enumerate() {
                let mut add = |name: &str| conditions.push((as_read(name, &column.cast, n >= either), values.iter().map(|v| Value(v.0.clone())).collect()));
                if ours(column) || using.contains(&plain(&column.name)) { add(&column.name); continue; }
                let Some(of) = &column.of else { continue };
                for mine in equals.get(&(of.as_str(), plain(&column.name))).into_iter().flatten() { add(mine); }
            }
            let own: Vec<usize> = source.join.into_iter().collect();
            let mentioned = self.checks(&own).iter().map(|&i| plain(r.text(i))).chain(outside.iter().cloned()).collect();
            (!conditions.is_empty() || !self.filter.is_empty()).then(|| Record { verb: self.verb, table: source.written.clone(),
                mentioned, conditions, selected: self.selected.clone() })
        }).collect()
    }
}

impl Column {
    fn is(&self, other: &Column) -> bool { self.of.is_some() && self.of == other.of && same_name(&self.name, &other.name) }
}

/// column = column, and nothing else.
fn same_value(r: &Reader, from: usize, to: usize) -> Option<(Column, Column)> {
    let (next, a) = r.column(from)?;
    if !r.is(next, "=") { return None; }
    let (end, b) = r.column(next + 1)?;
    (end == to).then_some((a, b))
}

/// The names between from and to, without those of "column = column".
fn names_in_conditions(r: &Reader, from: usize, to: usize) -> Vec<usize> {
    let mut joining = Vec::new();
    if deepest(r, from, to) <= MAX_LEVELS {
        all_of(r, from, to, &mut |from, to| if same_value(r, from, to).is_some() { joining.push((from, to)); });
    }
    let mut joining = joining.into_iter().peekable();
    (from..to).filter(|&i| {
        while joining.next_if(|&(_, end)| end <= i).is_some() {}
        r.is_name(i) && !joining.peek().is_some_and(|&(start, _)| start <= i)
    }).collect()
}

fn deepest(r: &Reader, from: usize, to: usize) -> usize {
    (from..to).fold((0usize, 0usize), |(depth, most), i| {
        let depth = if r.is(i, "(") { depth + 1 } else if r.is(i, ")") { depth.saturating_sub(1) } else { depth };
        (depth, most.max(depth))
    }).1
}

/// Calls `each` for every condition joined by AND between from and to, inside plain parentheses too.
fn all_of(r: &Reader, from: usize, to: usize, each: &mut dyn FnMut(usize, usize)) {
    all_of_parts(r, from, to, &mut |start, end| {
        if r.is(start, "(") && end > start + 1 && closes(r, start) == Some(end - 1) {
            all_of(r, start + 1, end - 1, each);
        } else {
            each(start, end);
        }
    });
}

/// The same, with parentheses left as they are.
fn all_of_parts(r: &Reader, from: usize, to: usize, each: &mut dyn FnMut(usize, usize)) {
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
        each(start, end);
    }
}

fn closes(r: &Reader, open: usize) -> Option<usize> { r.closing.get(open).copied().flatten() }

/// Where each "(" is closed, found in one pass.
fn closing(r: &Reader) -> Vec<Option<usize>> {
    let mut found = vec![None; r.tokens.len()];
    let mut open = Vec::new();
    for i in 0..r.tokens.len() {
        if r.is(i, "(") { open.push(i); }
        if r.is(i, ")") { if let Some(at) = open.pop() { found[at] = Some(i); } }
    }
    found
}

/// column = value, value = column, column IN (values), column BETWEEN value AND value (both ends are among the rows); a cast
/// after the value ("$1::int") is fine.
fn equality(r: &Reader, from: usize, to: usize) -> Option<(Column, Vec<Value>)> {
    let ends = |i: usize| i == to || (r.is(i, ":") && r.is(i + 1, ":")) || (r.is(i, ":") && r.tokens.get(i + 1).is_some_and(|t| t.kind == Kind::Param));
    if let Some((next, name)) = r.column_read(from) {
        if r.is(next, "=") {
            let at = if r.is(next + 1, "=") { next + 2 } else { next + 1 };
            // PostgreSQL: id = ANY($1), the whole list in one parameter
            if r.is(at, "any") && r.is(at + 1, "(") {
                let value = r.value(at + 2)?;
                return (r.is(to - 1, ")") && closes(r, at + 1) == Some(to - 1) && (to - 1 == at + 3 || ends(at + 3)))
                    .then(|| (name, vec![value]));
            }
            let (after, value) = r.value_read(at)?;
            return ends(after).then(|| (name, vec![value]));
        }
        if r.is(next, "between") {
            let and = r.at_top(next + 1, to, &["and"])?;
            let ((low_end, low), (high_end, high)) = (r.value_read(next + 1)?, r.value_read(and + 1)?);
            let cast = |i: usize, end: usize| i == end || (r.is(i, ":") && r.is(i + 1, ":"));
            return (cast(low_end, and) && cast(high_end, to)).then(|| (name, vec![low, high]));
        }
        if r.is(next, "in") && r.is(next + 1, "(") {
            let mut values = Vec::new();
            let mut i = next + 2;
            while i < to {
                let (after, value) = r.value_read(i)?;
                values.push(value);
                i = after;
                if r.is(i, ":") { while i < to && !r.is(i, ",") && !r.is(i, ")") { i += 1; } }
                if r.is(i, ")") { return (i + 1 == to).then_some((name, values)); }
                if !r.is(i, ",") { return None; }
                i += 1;
            }
        }
        if !r.is(from, "cast") { return None; }
    }
    let (next, value) = r.value_read(from)?;
    if !r.is(next, "=") { return None; }
    let (next, name) = r.column_read(next + 1)?;
    (next == to).then(|| (name, vec![value]))
}

/// WHERE id = $1 OR slug = $2: each arm of an OR brings its rows, whatever the others say. Calls `each` for the conditions in them.
fn arms_of_or(r: &Reader, from: usize, to: usize, each: &mut dyn FnMut(usize, usize)) {
    let mut starts = vec![from];
    let mut at = from;
    while let Some(or) = r.at_top(at, to, &["or", "xor", "|"]) {
        if !r.is(or, "or") { return; }
        starts.push(or + 1);
        at = or + 1;
    }
    if starts.len() > 1 {
        for (n, &start) in starts.iter().enumerate() {
            let end = starts.get(n + 1).map_or(to, |next| next - 1);
            all_of(r, start, end, each);
            arms_of_or(r, start, end, each);
        }
        return;
    }
    all_of_parts(r, from, to, &mut |start, end| {
        if r.is(start, "(") && end > start + 1 && closes(r, start) == Some(end - 1) { arms_of_or(r, start + 1, end - 1, each); }
    });
}

/// A condition's column for the host: the name, then \x1f and the type it is cast to, then \x1f and "or" in an arm of an OR.
fn as_read(name: &str, cast: &str, either: bool) -> String {
    match (cast, either) {
        ("", false) => name.to_string(),
        (cast, false) => format!("{name}\x1f{cast}"),
        (cast, true) => format!("{name}\x1f{cast}\x1for"),
    }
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

    fn shown_in(sql: &str, table: &str) -> String {
        let found = of(sql, "postgresql", table);
        if found.is_empty() { return "-".into(); }
        found.iter().map(|r| format!("{} {} {}", r.verb, r.table, r.conditions.iter()
            .map(|(c, v)| format!("{c}={}", v.iter().map(|v| v.0.as_str()).collect::<Vec<_>>().join("|"))).collect::<Vec<_>>().join(" ")))
            .collect::<Vec<_>>().join("; ")
    }
    fn shown(sql: &str) -> String { shown_in(sql, "orders") }

    #[test]
    fn the_record_a_statement_names() {
        for (sql, want) in [
            ("SELECT * FROM orders WHERE id = $1", "select orders id=p0"),
            ("select a, (select 1 from x where id = 3) from orders o where o.id = ? and x = ?", "select orders id=p0 x=p1"),
            ("UPDATE \"orders\" SET a = ?, b = ? WHERE \"orders\".\"id\" = ? RETURNING id", "update \"orders\" \"id\"=p2"),
            ("DELETE FROM shop.orders WHERE id IN (%s, %s)", "delete shop.orders id=p0|p1"),
            ("DELETE FROM orders WHERE ((id = 5) AND (a > 3))", "delete orders id=l5"),
            ("SELECT * FROM orders WHERE id = '5' ORDER BY id LIMIT 1;", "select orders id=l'5'"),
            ("SELECT * FROM orders WHERE id = $1::int AND a BETWEEN 1 AND 2", "select orders id=p0 a=l1|l2"),
            ("DELETE FROM orders WHERE id = ANY($1::int[])", "delete orders id=p0"),
            ("DELETE FROM orders WHERE id = ANY($1)", "delete orders id=p0"),
            ("SELECT * FROM orders WHERE id = :id", "select orders id=n:id"),
            ("SELECT * FROM orders WHERE $1 = id", "select orders id=p0"),
            ("SELECT * FROM orders AS o JOIN c ON c.id = o.c WHERE o.id = $1 AND c.id = $2", "select orders id=p0 c=p1"),
            // not certain: nothing
            ("SELECT * FROM orders WHERE id = $1 OR a = 1", "select orders id\x1f\x1for=p0 a\x1f\x1for=l1"),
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
        assert_eq!(of("SELECT t FROM orders WHERE id = 1 AND \"OwnerId\" = 2", "", "orders")[0].mentioned, ["id", "and", "ownerid"]);
    }

    #[test]
    fn a_record_named_in_other_ways() {
        let shown = |sql: &str| shown(sql).replace('\x1f', "~");
        for (sql, want) in [
            ("SELECT * FROM orders WHERE CAST(id AS text) = $1", "select orders id~text=p0"),
            ("SELECT * FROM orders o WHERE $1 = CAST(o.id AS varchar(20)) AND a = 1", "select orders id~varchar(20)=p0 a=l1"),
            ("DELETE FROM orders WHERE id::text = $1::text", "delete orders id~text=p0"),
            ("SELECT * FROM orders WHERE id::varchar(20) = $1", "select orders id~varchar(20)=p0"),
            ("SELECT * FROM orders WHERE id::character varying IN ($1, $2)", "select orders id~character varying=p0|p1"),
            ("SELECT * FROM orders WHERE id = CAST($1 AS integer)", "select orders id=p0~integer"),
            ("SELECT * FROM orders WHERE id = CAST($1::text AS integer)", "select orders id=p0~integer"),
            ("SELECT * FROM orders WHERE id = CAST($1::varchar(20) AS integer) AND a = 1", "select orders id=p0~integer a=l1"),
            ("SELECT * FROM orders WHERE id IN (CAST(? AS signed), ?)", "select orders id=p0~signed|p1"),
            ("SELECT * FROM orders WHERE id BETWEEN $1 AND $2 AND a = $3", "select orders id=p0|p1 a=p2"),
            ("SELECT * FROM (SELECT * FROM orders) t WHERE CAST(t.id AS text) = $1", "select orders id~text=p0"),
            ("SELECT * FROM orders WHERE id = $1 OR ref = $2", "select orders id~~or=p0 ref~~or=p1"),
            ("SELECT * FROM orders WHERE a = 1 AND (id = $1 OR (id = $2 AND b = 2))", "select orders a=l1 id~~or=p0 id~~or=p1 b~~or=l2"),
            ("SELECT * FROM orders WHERE a = 1 OR id::text = $1", "select orders a~~or=l1 id~text~or=p0"),
            ("SELECT * FROM orders WHERE (id = $1 OR $1 IS NULL)", "select orders id~~or=p0"),
            // not certain: nothing
            ("SELECT * FROM orders WHERE NOT (id = $1 OR a = 1)", "select orders "),
            ("SELECT * FROM orders WHERE id NOT BETWEEN $1 AND $2", "select orders "),
            ("SELECT * FROM orders WHERE id = $1 XOR a = 1", "select orders "),
            ("SELECT * FROM orders WHERE id > $1 AND id < $2", "select orders "),
            ("SELECT * FROM orders WHERE CAST(id + 1 AS text) = $1", "select orders "),
            ("SELECT * FROM orders WHERE CAST(id AS text) || 'x' = $1", "select orders "),
        ] { assert_eq!(shown(sql), want, "{sql}"); }
        for sql in ["SELECT * FROM orders WHERE id = ? /*! FOR UPDATE */", "SELECT /*!40001 SQL_NO_CACHE */ * FROM orders WHERE id = ?",
                    "SELECT * FROM orders WHERE /*M!100100 id = ? */", "SELECT * FROM orders WHERE id = ? /* note */"] {
            let found = of(sql, "mysql", "orders");
            assert_eq!(found.iter().flat_map(|r| &r.conditions).map(|(c, v)| format!("{c}={}", v[0].0)).collect::<Vec<_>>(), ["id=p0"], "{sql}");
        }
    }

    #[test]
    fn a_record_reached_through_other_tables() {
        for (sql, want) in [
            ("SELECT * FROM items i JOIN orders o ON o.id = i.order_id WHERE o.id = $1", "select orders id=p0"),
            ("SELECT * FROM items i JOIN orders o ON o.id = i.order_id WHERE i.order_id = $1", "select orders id=p0"),
            ("SELECT * FROM items i LEFT JOIN orders o ON i.order_id = o.id WHERE i.order_id = $1", "select orders id=p0"),
            ("SELECT * FROM items i, orders o WHERE i.order_id = o.id AND i.order_id = $1", "select orders id=p0"),
            ("SELECT * FROM items i JOIN orders o ON o.id = i.order_id AND o.id = $1", "select orders id=p0"),
            ("SELECT * FROM items i LEFT JOIN orders o ON o.id = $1", "select orders id=p0"),
            ("SELECT * FROM items JOIN orders USING (order_id) WHERE order_id = ?", "select orders order_id=p0"),
            ("SELECT * FROM orders a JOIN orders b ON b.parent = a.id WHERE b.id = $1", "select orders ; select orders id=p0"),
            ("SELECT x.* FROM (SELECT * FROM orders WHERE id = $1) x", "select orders id=p0"),
            ("WITH o AS (SELECT * FROM orders WHERE id = $1) SELECT * FROM o JOIN u ON u.id = o.owner_id", "select orders id=p0"),
            ("SELECT id FROM items WHERE a = 1 UNION ALL SELECT id FROM orders WHERE id = $1", "select orders id=p0"),
            ("SELECT name, (SELECT total FROM orders WHERE id = $1) FROM users", "select orders id=p0"),
            ("INSERT INTO copies SELECT * FROM orders WHERE id = $1", "select orders id=p0"),
            ("DELETE o FROM orders o JOIN items i ON i.order_id = o.id WHERE o.id = ?", "delete orders id=p0"),
            ("UPDATE orders o JOIN items i ON i.order_id = o.id SET o.a = ? WHERE o.id = ?", "update orders id=p1"),
            ("UPDATE orders SET a = 1 FROM items i WHERE orders.id = $1", "update orders id=p0"),
            // named where the rows are read
            ("WITH x AS (SELECT * FROM orders) SELECT note FROM x WHERE id = $1", "select orders id=p0"),
            ("SELECT note FROM (SELECT * FROM orders) t WHERE t.id = $1", "select orders id=p0"),
            ("SELECT note FROM (SELECT * FROM orders) WHERE id = $1", "select orders id=p0"),
            ("WITH x AS (SELECT id AS order_id, note FROM orders) SELECT * FROM x WHERE x.order_id = $1", "select orders id=p0"),
            ("WITH x AS (SELECT o.id, total FROM orders o), y AS (SELECT * FROM x) SELECT * FROM y WHERE id = $1", "select orders id=p0"),
            ("SELECT * FROM (SELECT * FROM orders) t JOIN items i ON i.order_id = t.id WHERE t.id = $1", "select orders id=p0"),
            ("SELECT * FROM (SELECT * FROM orders) t JOIN items i ON i.order_id = t.id WHERE i.order_id = $1", "select orders id=p0"),
            ("SELECT * FROM (SELECT o.*, row_number() OVER (ORDER BY id) n FROM orders o) t WHERE t.id = $1", "select orders id=p0"),
            ("SELECT * FROM (SELECT o.*, u.name FROM orders o JOIN users u ON u.id = o.owner_id) t WHERE t.id = $1", "select orders id=p0"),
            // its rows are named by something else
            ("SELECT * FROM (SELECT u.id, o.total FROM orders o JOIN users u ON u.id = o.owner_id) t WHERE t.id = $1", "select orders owner_id=p0"),
            ("SELECT * FROM (SELECT total + 1 AS id FROM orders) t WHERE t.id = $1", "-"),
            ("SELECT * FROM (SELECT count(*) id FROM orders) t WHERE t.id = $1", "-"),
            ("SELECT * FROM (SELECT * FROM orders) t JOIN items i ON i.order_id = t.id WHERE i.id = $1", "-"),
            ("SELECT * FROM (SELECT * FROM orders) t JOIN items i ON i.order_id = t.id WHERE id = $1", "-"),
            ("SELECT * FROM (SELECT * FROM orders) t WHERE t.id = $1 OR 1 = 1", "-"),
            ("WITH RECURSIVE x AS (SELECT * FROM orders UNION ALL SELECT * FROM x) SELECT * FROM x WHERE id = $1", "select orders id=p0 id=p0"),
            // not certain, not read, or not written: nothing
            ("SELECT * FROM orders o LEFT JOIN items i ON o.id = $1", "-"),
            ("SELECT * FROM orders o RIGHT JOIN items i ON o.id = $1 WHERE i.a = 1", "select orders "),
            ("SELECT * FROM items i JOIN orders o ON o.id = i.order_id WHERE i.order_id = $1 OR i.b = 2", "select orders id\x1f\x1for=p0"),
            ("SELECT * FROM items i JOIN orders o ON o.id > i.order_id WHERE i.order_id = $1", "select orders "),
            ("SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM orders WHERE id = $1)", "-"),
            ("SELECT * FROM items WHERE order_id IN (SELECT id FROM orders WHERE id = $1)", "-"),
            ("DELETE FROM items WHERE order_id IN (SELECT id FROM (SELECT id FROM orders WHERE id = $1) t)", "-"),
            ("WITH orders (id, total) AS (SELECT 2, 5) SELECT * FROM orders WHERE id = $1", "-"),
            ("SELECT id FROM items EXCEPT SELECT id FROM orders WHERE id = $1", "-"),
            ("DELETE i FROM orders o JOIN items i ON i.order_id = o.id WHERE o.id = ?", "-"),
            ("UPDATE items SET a = 1 FROM orders o WHERE o.id = $1", "-"),
            ("WITH orders AS (SELECT * FROM old WHERE a = 1) SELECT * FROM orders WHERE id = $1", "-"),
        ] {
            assert_eq!(shown(sql), want, "{sql}");
        }
        // the owner compared anywhere is the app's own check; the owner used to join is not
        let owner = |sql: &str| of(sql, "", "orders")[0].mentioned.iter().any(|m| m == "owner_id");
        assert!(owner("SELECT * FROM (SELECT * FROM orders WHERE id = $1) o WHERE o.owner_id = $2"));
        assert!(owner("SELECT * FROM items i JOIN orders o ON o.id = i.order_id AND o.owner_id = $2 WHERE o.id = $1"));
        for checked in [
            "SELECT * FROM items i LEFT JOIN orders o ON o.id = i.order_id AND o.owner_id = $2 WHERE o.id = $1",
            "SELECT * FROM orders o JOIN members m ON m.order_id = o.id AND (m.owner_id = $2 OR m.all) WHERE o.id = $1",
            "SELECT * FROM orders o JOIN members m ON m.order_id = o.id WHERE o.id = $1 AND m.owner_id = $2",
            "SELECT * FROM orders o WHERE id = $1 AND EXISTS (SELECT 1 FROM members m WHERE m.owner_id = $2)",
            "WITH o AS (SELECT * FROM orders WHERE id = $1), p AS (SELECT * FROM o) SELECT * FROM p WHERE owner_id = $2",
            "WITH o (id, owner_id) AS MATERIALIZED (SELECT * FROM orders WHERE id = $1) SELECT * FROM o WHERE owner_id = $2",
            "SELECT * FROM items i LEFT JOIN (SELECT * FROM orders WHERE id = $1) o ON o.id = i.order_id AND o.owner_id = $2",
            "SELECT * FROM (SELECT * FROM (SELECT * FROM orders WHERE id = $1) a) b WHERE owner_id = $2",
            "SELECT * FROM orders o JOIN (SELECT order_id FROM grants WHERE owner_id = $2) g ON g.order_id = o.id WHERE o.id = $1",
            "SELECT * FROM (SELECT order_id FROM grants WHERE owner_id = $2) g JOIN orders o ON g.order_id = o.id WHERE o.id = $1",
            "WITH g AS (SELECT * FROM grants WHERE owner_id = $2) SELECT * FROM orders o JOIN g ON g.order_id = o.id WHERE o.id = $1",
            "WITH o AS (SELECT * FROM orders WHERE id = $1) SELECT *, (SELECT count(*) FROM o) FROM o WHERE owner_id = $2",
            "WITH RECURSIVE o AS (SELECT * FROM orders WHERE id = $1 UNION ALL SELECT p.* FROM orders p JOIN o ON p.id = o.parent) SELECT * FROM o WHERE owner_id = $2",
        ] { assert!(owner(checked), "{checked}"); }
        // the owner column of something else, in a place that leaves no order out
        for unchecked in [
            "SELECT * FROM orders o JOIN users u ON u.id = o.owner_id WHERE o.id = $1",
            "SELECT * FROM orders o LEFT JOIN favorites f ON f.order_id = o.id AND f.owner_id = $2 WHERE o.id = $1",
            "SELECT o.total, (SELECT count(*) FROM favorites WHERE owner_id = $2) FROM orders o WHERE o.id = $1",
            "SELECT o.total, (SELECT n FROM (SELECT 1 n FROM favorites WHERE owner_id = $2) x) FROM orders o WHERE o.id = $1",
            "SELECT total FROM orders WHERE id = $1 UNION ALL SELECT order_id FROM favorites WHERE owner_id = $2",
            "SELECT (SELECT total FROM orders WHERE id = $1) FROM users WHERE owner_id = $2",
            "WITH f AS (SELECT * FROM favorites WHERE owner_id = $2) SELECT * FROM orders o LEFT JOIN f ON f.a = 1 WHERE o.id = $1",
            "WITH x AS (SELECT * FROM orders WHERE id = $1) SELECT total, (SELECT count(*) FROM x WHERE x.owner_id = $2) FROM x",
            "WITH x AS (SELECT * FROM orders WHERE id = $1) SELECT * FROM x WHERE owner_id = $2 UNION ALL SELECT * FROM x",
            "SELECT * FROM orders o LEFT JOIN (SELECT * FROM favorites WHERE owner_id = $2) f ON f.a = o.id WHERE o.id = $1",
            "SELECT * FROM orders o, (SELECT count(*) FROM favorites WHERE owner_id = $2) f WHERE o.id = $1",
            "SELECT * FROM (SELECT * FROM orders WHERE id = $1) o LEFT JOIN f ON f.owner_id = $2",
        ] { assert!(!owner(unchecked), "{unchecked}"); }
    }

    #[test]
    fn names_given_anew_are_not_ours() {
        for (sql, want) in [
            ("SELECT * FROM (SELECT user_id, id FROM orders) t(id, x) WHERE t.id = $1", "-"),
            ("WITH x(id, ref) AS (SELECT user_id, id FROM orders) SELECT * FROM x WHERE id = $1", "-"),
            ("SELECT * FROM (SELECT id, total FROM refunds UNION ALL SELECT user_id, id FROM orders) t WHERE t.id = $1", "-"),
            ("SELECT * FROM (SELECT user_id + 0 AS id, o.* FROM orders o) t WHERE t.id = $1", "-"),
            ("SELECT * FROM (SELECT 0 AS id, 0 AS n UNION SELECT user_id, id FROM orders) t WHERE t.id = $1", "-"),
            ("SELECT * FROM (SELECT 0 AS id, 0 AS n UNION ALL SELECT user_id, id FROM orders) t WHERE t.id = $1", "-"),
            ("WITH x AS (SELECT user_id, id FROM orders) SELECT * FROM x t(id, n) WHERE t.id = $1", "-"),
            ("SELECT * FROM (SELECT * FROM old UNION ALL SELECT * FROM orders) t WHERE t.id = $1", "select orders id=p0"),
            ("SELECT * FROM (SELECT o.*, total - id FROM orders o) t WHERE (t.id = $1)", "select orders id=p0"),
        ] { assert_eq!(shown(sql), want, "{sql}"); }
    }

    #[test]
    fn a_long_list_read_from_outside_takes_no_time() {
        let list: Vec<String> = (0..20_000).map(|i| format!("c{i}")).collect();
        for condition in ["t.zz = 1", "t.c5 = t.c6"] {
            let sql = format!("SELECT * FROM (SELECT {} FROM orders) t WHERE {}", list.join(","), vec![condition; 20_000].join(" AND "));
            let started = std::time::Instant::now();
            of(&sql, "", "orders");
            assert!(started.elapsed().as_secs() < 3, "{condition}");
        }
    }

    #[test]
    fn nested_parentheses_end() {
        for (levels, want) in [(60, "select t id=l1"), (100_000, "select t ")] {
            let started = std::time::Instant::now();
            assert_eq!(shown_in(&format!("select * from t where {}id = 1{}", "(".repeat(levels), ")".repeat(levels)), "t"), want);
            assert!(started.elapsed().as_secs() < 3);
        }
    }

    #[test]
    fn hostile_statements_take_no_time() {
        for (head, unit) in [("", "("), ("", "id = ("), ("", "a and "), ("id in (1", ",1"), ("id in (?", ",?"), ("", "a."), ("", "select "), ("", "(select * from t where "),
            ("1=1 union ", "select * from t where a = b union "), ("a = 1 and ", "a.b = t.c and a.b = 1 and "), ("1=1 union select * from ", "(select "),
            ("1=1 union select * from t where ", "x from (select "), ("1=1 union select * from t join ", "t on a = 1 join "), ("1=1 union select * from ", "t,")] {
            let sql = format!("select * from t where {head}{}", unit.repeat(50_000));
            let started = std::time::Instant::now();
            of(&sql, "", "t");
            assert!(started.elapsed().as_secs() < 5, "{unit}");
        }
    }
}
