//! Template injection: user text that becomes part of a template's code. Rendering "Hello {{name}}" with the
//! user's name as a value is safe whatever the name is. Building the template from it is not:
//! render("Hello " + name) runs {{ ... }} the user typed on the server.
//!
//! The user's text is code when it opens a tag of its own, or stands inside one of the template's tags and
//! holds more than a word. A tag that only names a value ({{ name }}, {{ user.name }}) is what people write in a
//! mail template editor, and is let through unless it names one of the engine's own objects.

use crate::finding::{find_all, Finding};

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
    let line_of_code = |mark: char| user.lines().skip(1).any(|l| l.trim_start().starts_with(mark));
    opened || (syntax == "mako" && line_of_code('%')) || (syntax == "pug" && line_of_code('-'))
}

const MIN_INSIDE: usize = 4;

pub fn check(source: &str, users: &[&str], syntax: &str) -> Option<Finding> {
    let mut spans: Option<Vec<(usize, usize)>> = None;
    for user in users {
        if user.len() < 3 || !source.contains(user) { continue; }
        let found = || Some(Finding::new("template-injection", syntax, "user-code"));
        if opens_code(user, syntax) { return found(); }
        if user.len() < MIN_INSIDE || !(user.contains("__") || user.contains(|c: char| "()[]{}|\"'`=+*;:,".contains(c))) { continue; }
        let spans = spans.get_or_insert_with(|| inside(source, syntax));
        if spans.is_empty() { continue; }
        for at in find_all(source, user) {
            let end = at + user.len();
            let n = spans.partition_point(|s| s.1 < end);
            if spans.get(n).is_some_and(|s| s.0 <= at) { return found(); }
        }
    }
    None
}

/// Where the template's own tags are, without their marks, in order.
fn inside(source: &str, syntax: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (open, close) in tags(syntax) {
        let mut from = 0;
        while let Some(at) = source[from..].find(open) {
            let start = from + at + open.len();
            let Some(end) = source[start..].find(close) else { break };
            out.push((start, start + end));
            from = start + end + close.len();
        }
    }
    out.sort_unstable();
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
    fn hostile_text_takes_no_time() {
        for unit in ["{{", "{{ a }}", "{{(", "}}"] {
            let user = unit.repeat(200_000);
            let started = std::time::Instant::now();
            check(&format!("Hi {user}"), &[&user], "jinja");
            assert!(started.elapsed().as_secs() < 3, "{unit}");
        }
    }
}
