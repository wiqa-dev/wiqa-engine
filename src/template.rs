//! Template injection: user text that becomes part of a template's code. Rendering "Hello {{name}}" with the
//! user's name as a value is safe whatever the name is. Building the template from it is not:
//! render("Hello " + name) runs {{ ... }} the user typed on the server.
//!
//! The user's text is code when it opens a tag of its own, or stands inside one of the template's tags and
//! holds more than a word. A tag that only names a value ({{ name }}, {{ user.name }}) is what people write in a
//! mail template editor, and is let through unless it names one of the engine's own objects.

use crate::finding::Finding;
use crate::many::{Many, Next};

/// (opens, closes). A tag that only prints a value comes first.
fn tags(syntax: &str) -> &'static [(&'static str, &'static str)] {
    match syntax {
        "jinja" => &[("{{", "}}"), ("{%", "%}")],
        "handlebars" => &[("{{", "}}")],
        "ejs" => &[("<%", "%>")],
        "lodash" => &[("<%", "%>"), ("${", "}")],
        "mako" => &[("${", "}"), ("<%", "%>")],
        "pug" => &[("#{", "}"), ("!{", "}")],
        _ => &[],
    }
}

/// Names that reach the engine or the process rather than a value the app passed.
const INNER: &[&str] = &["config", "self", "request", "settings", "session", "g", "cycler", "joiner", "namespace",
    "lipsum", "get_flashed_messages", "url_for", "process", "global", "globalthis", "require", "locals"];

/// name, user.name, items.0.title: a value the app passed.
fn names_a_value(inside: &str) -> bool {
    inside.trim().split('.').enumerate().all(|(n, part)| {
        !part.is_empty() && !part.starts_with('_') && part.chars().all(|c| c.is_alphanumeric() || c == '_')
            && !(n == 0 && (part.starts_with(char::is_numeric) || INNER.iter().any(|w| part.eq_ignore_ascii_case(w))))
            && !matches!(part, "constructor" | "prototype")
    })
}

/// Does this text open a tag that does something?
fn opens_code(user: &str, syntax: &str) -> bool {
    let opened = tags(syntax).iter().any(|(open, close)| {
        let mut rest = user;
        while let Some(at) = rest.find(open) {
            let after = &rest[at + open.len()..];
            let Some(end) = after.find(close) else { return true };
            // <%= name %> and <%- name %> print a value; {% name %} is always a statement
            let shown = after[..end].trim_start_matches(['=', '-']).trim_end_matches('-');
            if *open == "{%" || !names_a_value(shown) { return true; }
            rest = &after[end + close.len()..];
        }
        false
    });
    opened
}

/// The languages where a whole line may be code, and how such a line looks.
fn line_code(syntax: &str) -> Option<fn(&str) -> bool> {
    match syntax { "mako" => Some(|l| l.trim_start().starts_with('%')), "pug" => Some(pug_code), _ => None }
}

/// For each place in the source: do only blanks stand before it on its line?
fn line_starts(source: &str) -> Vec<bool> {
    let mut fresh = true;
    source.bytes().map(|b| { let now = fresh; fresh = matches!(b, b'\n' | b'\r') || (fresh && matches!(b, b' ' | b'\t')); now }).collect()
}

/// "- var a", "= a", "p= a", "a(href=b)", "if a", "include /etc/passwd"
fn pug_code(line: &str) -> bool {
    const WORDS: &[&str] = &["if", "unless", "else", "each", "for", "while", "case", "when", "include", "extends"];
    let line = line.trim_start();
    if line.starts_with(['-', '=']) || line.starts_with("!=") { return true; }
    if WORDS.iter().any(|w| line.strip_prefix(w).is_some_and(|rest| rest.starts_with([' ', '\t', ':']))) { return true; }
    let rest = line.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "#.-_:".contains(c));
    rest.len() < line.len() && (rest.starts_with(['=']) || rest.starts_with("!=") || rest.starts_with("&attributes")
        || (rest.starts_with('(') && rest.contains('=')))
}

/// A tag of the template: where it starts, where what it holds starts and ends, where it ends, and whether
/// it does more than print a value.
struct Span { from: usize, start: usize, end: usize, to: usize, code: bool }

/// The user wrote part of a tag's marks, the rest came from another field ("{{" and "7*7}}").
fn completes_a_tag(spans: &[Span], at: usize, end: usize) -> bool {
    let first = spans.partition_point(|s| s.to <= at);
    let last = spans.partition_point(|s| s.from < end);
    [Some(first), last.checked_sub(1)].into_iter().flatten().filter_map(|n| spans.get(n)).any(|s| {
        s.code && ((at < s.start && end > s.from) || (end > s.end && at < s.to))
    })
}

const MIN_INSIDE: usize = 4;

pub fn check(source: &str, users: &[&str], syntax: &str) -> Option<Finding> {
    let users: Vec<&str> = users.iter().copied().filter(|u| u.len() > 1 && u.len() <= source.len()).collect();
    if users.is_empty() { return None; }
    let spans = inside(source, syntax);
    let starts = if line_code(syntax).is_some() { line_starts(source) } else { Vec::new() };
    let mut seen: Vec<Option<Holds>> = vec![None; users.len()];
    let mut code = false;
    let searched = Many::new(&users).search(source.as_bytes(), |index, at| {
        let (user, end) = (users[index], at + users[index].len());
        let holds = *seen[index].get_or_insert_with(|| holds(user, syntax));
        let within = || spans.get(spans.partition_point(|s| s.end < end)).is_some_and(|s| s.start <= at);
        code = holds.code || (holds.line && starts[at]) || (holds.expression && within())
            || (holds.marks && completes_a_tag(&spans, at, end));
        if code { Next::Stop } else { Next::All }
    });
    (code || !searched).then(|| Finding::new("template-injection", syntax, "user-code"))
}

/// What a text the user sent holds. code: by itself. line: a first line that is code where it starts a line.
/// marks: a part of a tag's marks. expression: more than a word.
#[derive(Clone, Copy)]
struct Holds { code: bool, line: bool, marks: bool, expression: bool }

fn holds(user: &str, syntax: &str) -> Holds {
    let is_code = line_code(syntax).unwrap_or(|_| false);
    let mut lines = user.split(['\n', '\r']);
    let line = lines.next().is_some_and(is_code);
    Holds {
        code: opens_code(user, syntax) || lines.any(is_code), line,
        marks: user.contains(|c: char| "{}%<>$#!".contains(c)),
        expression: user.len() >= MIN_INSIDE
            && (user.contains("__") || user.contains(|c: char| "()[]{}|\"'`=+*;:,".contains(c))),
    }
}

/// Where the template's own tags are, without their marks, in order.
fn inside(source: &str, syntax: &str) -> Vec<Span> {
    let mut out = Vec::new();
    for (open, close) in tags(syntax) {
        let mut from = 0;
        while let Some(at) = source[from..].find(open) {
            let start = from + at + open.len();
            let Some(end) = source[start..].find(close) else { break };
            let shown = source[start..start + end].trim_start_matches(['=', '-']).trim_end_matches('-');
            let code = *open == "{%" || !names_a_value(shown);
            out.push(Span { from: from + at, start, end: start + end, to: start + end + close.len(), code });
            from = start + end + close.len();
        }
    }
    out.sort_unstable_by_key(|s| s.from);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_in_a_template() {
        for (syntax, before, user, after, hit) in [
            ("jinja", "Hello ", "{{7*7}}", "", true),
            ("jinja", "Hello ", "{{ config }}", "", true),
            ("jinja", "Hello ", "{{ ''.__class__ }}", "", true),
            ("jinja", "Hello ", "{% for x in y %}", "", true),
            ("jinja", "Hello ", "{{ name", " }}", true),
            ("jinja", "{{ ", "lipsum()", " }}", true),
            ("jinja", "{{ a }} ", "f(x) said", " {{ b }}", false),
            ("jinja", "Hello ", "{{ name }} and {{ order.id }}", "", false),
            ("jinja", "Hello ", "O'Brien (sales) {x}", "", false),
            ("jinja", "Hello ", "محمد", "", false),
            ("handlebars", "Hi ", "{{#with \"s\" as |x|}}", "", true),
            ("handlebars", "Hi ", "{{firstName}}", "", false),
            ("ejs", "Hi ", "<%= process.env %>", "", true),
            ("ejs", "Hi ", "<%= name %>", "", false),
            ("ejs", "Hi ", "100% <b>", "", false),
            ("lodash", "Hi ", "${ global.x }", "", true),
            ("lodash", "Hi ", "costs $5 {ok}", "", false),
            ("mako", "Hi ", "${self.module}", "", true),
            ("mako", "Hi ", "x\n% import os", "", true),
            ("pug", "p Hi ", "#{global.process}", "", true),
            ("pug", "p Hi ", "x\n- var a = 1", "", true),
            ("pug", "p Hi ", "we are #1", "", false),
        ] {
            let source = format!("{before}{user}{after}");
            assert_eq!(check(&source, &[user], syntax).is_some(), hit, "{syntax} {source}");
            assert!(check("Hello {{ name }}", &[user], syntax).is_none() || user == "{{ name", "bound: {user}");
        }
    }

    #[test]
    fn code_split_between_fields_and_lines() {
        for (syntax, source, users, hit) in [
            ("jinja", "Hello {{7*7}}", &["{{", "7*7}}"][..], true), ("jinja", "Hello {{7*7}}", &["{", "{7*7}}"], true),
            ("jinja", "Hello {{ config }}", &["{{ con", "fig }}"], true), ("jinja", "Hi {} and {{ name }}", &["{}", "name"], false),
            ("jinja", "Hi a}} {{ name }}", &["a}}"], false),
            ("pug", "h1 x\n- var a = 1", &["- var a = 1"], true), ("pug", "h1 x\np= global.process", &["p= global.process"], true),
            ("pug", "h1 x\na(href=global.process)", &["a(href=global.process)"], true), ("pug", "p x\ninclude /etc/passwd", &["x\ninclude /etc/passwd"], true),
            ("pug", "p - var a = 1", &["- var a = 1"], false), ("pug", "p Ali = best (a=1)", &["Ali = best (a=1)"], false),
            ("pug", "| first line\n| second", &["first line"], false), ("mako", "% import os", &["% import os"], true),
            ("mako", "sale: 50% off", &["50% off"], false),
        ] {
            assert_eq!(check(source, users, syntax).is_some(), hit, "{syntax} {source}");
        }
    }

    #[test]
    fn hostile_text_takes_no_time() {
        for unit in ["{{", "{{ a }}", "{{(", "}}"] {
            let user = unit.repeat(200_000);
            let started = std::time::Instant::now();
            check(&format!("Hi {user}"), &[&user], "jinja");
            assert!(started.elapsed().as_secs() < 3, "{unit}");
        }
    }
}
