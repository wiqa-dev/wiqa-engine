//! Does markup carry script? One forward pass that can stop and resume between any two characters, so a file
//! of any size is judged while it arrives, in constant memory, and nothing is ever skipped.
//!
//! Script means: an element that runs or embeds code, an on...= handler, a javascript: link target, SVG
//! animation that sets one of those, or an XML entity that hides markup. Plain drawings and documents pass.

const ACTIVE: &[&str] = &["script", "iframe", "object", "embed", "foreignobject"];
const LINKS: &[&str] = &["href", "src", "action", "formaction", "values", "to", "from", "by"];
/// Words that start with "on" and are no event handler ("one = 1" in an attribute position).
const NOT_HANDLERS: &[&str] = &["one", "ones", "once", "only", "onto", "ongoing", "onward"];
const TARGET: &[u8] = b"javascript:";
const NAME_KEPT: usize = 32;
const ENTITY_KEPT: usize = 16;

pub fn is_space(c: u32) -> bool { matches!(c, 9..=13 | 32 | 0xA0) }
fn lower(c: u32) -> u32 { if (65..=90).contains(&c) { c + 32 } else { c } }
fn is_letter(c: u32) -> bool { (97..=122).contains(&lower(c)) }
fn is_word(c: u32) -> bool { is_letter(c) || (48..=57).contains(&c) || c == 95 }
/// XML names may start with "_", ":" or any letter of any script.
fn starts_name(c: u32) -> bool { is_letter(c) || c == 95 || c == 58 || c >= 0x80 }
fn is(c: u32, ch: char) -> bool { c == ch as u32 }

/// The first characters of a name, lower-cased, and whether it was only ASCII letters.
#[derive(Default)]
struct Name { text: String, len: usize, letters: bool }

impl Name {
    fn start(&mut self, c: u32) { self.text.clear(); self.len = 0; self.letters = true; self.push(c); }
    fn clear(&mut self) { self.text.clear(); self.len = 0; }
    fn push(&mut self, c: u32) {
        self.len += 1;
        self.letters &= is_letter(c);
        // a namespace prefix can be any word, so only what follows the last ":" counts
        if is(c, ':') { self.text.clear(); return; }
        if self.text.len() < NAME_KEPT { self.text.push(char::from_u32(lower(c)).unwrap_or('?')); }
    }
    fn is_handler(&self) -> bool {
        self.letters && self.len > 2 && self.text.starts_with("on") && !NOT_HANDLERS.contains(&self.text.as_str())
    }
    fn target(&self) -> Option<Goal> {
        match self.text.as_str() {
            "attributename" => Some(Goal::Handler),
            "values" => Some(Goal::LinkList),
            name if LINKS.contains(&name) => Some(Goal::Link),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Goal { Link, LinkList, Handler }

/// Watches one attribute value, decoding character references, for "javascript:" (or, for attributeName, on...).
struct Value { goal: Goal, matched: usize, dead: bool, entity: Option<String> }

impl Value {
    fn new(goal: Goal) -> Self { Value { goal, matched: 0, dead: false, entity: None } }

    fn feed(&mut self, c: u32) -> bool {
        let Some(text) = self.entity.as_mut() else {
            if is(c, '&') { self.entity = Some(String::new()); return false; }
            return self.step(c);
        };
        if is(c, ';') {
            let text = self.entity.take().unwrap_or_default();
            return self.resolve(&text);
        }
        let numeric = text.starts_with('#');
        let hex = text.starts_with("#x");
        let more = match text.len() {
            0 => is(c, '#') || starts_name(c),
            1 if numeric => is(lower(c), 'x') || (48..=57).contains(&c),
            _ if hex => (48..=57).contains(&c) || (97..=102).contains(&lower(c)),
            _ if numeric => (48..=57).contains(&c),
            _ => starts_name(c) || is_word(c) || is(c, '-') || is(c, '.'),
        };
        if more {
            let zero_padding = numeric && is(c, '0') && (text == "#" || text == "#x");
            if !zero_padding && text.len() < ENTITY_KEPT { text.push(char::from_u32(lower(c)).unwrap_or('?')); }
            return false;
        }
        // "&#106avascript": a number needs no semicolon; "&next=" is a plain ampersand
        let text = self.entity.take().unwrap_or_default();
        let hit = match number(&text) { Some(code) => self.step(code), None => self.step('&' as u32) };
        hit || self.feed(c)
    }

    fn resolve(&mut self, text: &str) -> bool {
        if let Some(code) = number(text) { return self.step(code); }
        match text {
            "colon" => self.step(58),
            "tab" | "newline" => false,
            "amp" | "lt" | "gt" | "quot" | "apos" | "" => self.step('&' as u32),
            _ => !self.dead, // the file's own entity where the link begins: its text is not visible here
        }
    }

    fn step(&mut self, c: u32) -> bool {
        if c <= 32 || c == 0xA0 { return false; } // browsers drop these around and inside the scheme
        if self.goal == Goal::LinkList && is(c, ';') { self.matched = 0; self.dead = false; return false; }
        if self.dead { return false; }
        let c = lower(c);
        if self.goal == Goal::Handler {
            let fits = match self.matched { 0 => is(c, 'o'), 1 => is(c, 'n'), _ => is_letter(c) };
            self.matched += 1;
            self.dead = !fits;
            return fits && self.matched == 3;
        }
        self.dead = c != u32::from(TARGET[self.matched]);
        self.matched += 1;
        !self.dead && self.matched == TARGET.len()
    }
}

fn number(text: &str) -> Option<u32> {
    let digits = text.strip_prefix('#')?;
    let code = match digits.strip_prefix('x') { Some(hex) => u32::from_str_radix(hex, 16), None => digits.parse() };
    Some(code.unwrap_or(0xFFFD)) // nothing, or far out of range
}

#[derive(Clone, Copy, PartialEq)]
enum At { Text, Open, TagName, BeforeName, Name, AfterName, BeforeValue, Quoted(u32), Bare }

/// Inside <!ENTITY ...>: an entity whose text holds an escaped "<", or that is loaded from elsewhere.
#[derive(Default)]
struct Declaration { quote: Option<u32>, number: Option<String>, word: String }

pub struct Markup {
    at: At,
    name: Name,
    value: Option<Value>,
    /// "<" and a name inside a quoted value: either odd text, or a quote opened in a comment that hides a real
    /// tag from this reader. From there on quotes are not trusted and any handler or link target counts.
    loose: Option<Loose>,
    element: Option<String>, // the name after "<", without its prefix
    declaration: Option<Declaration>,
    found: bool,
}

#[derive(Default)]
struct Loose { name: Name, in_name: bool, spaced: bool, after_delimiter: bool, value: Option<Value>, value_begun: bool }

impl Loose {
    fn feed(&mut self, c: u32) -> bool {
        let quote = is(c, '"') || is(c, '\'');
        if let Some(value) = self.value.as_mut() {
            if !self.value_begun && (is_space(c) || quote) { self.value_begun = quote; }
            else {
                self.value_begun = true;
                if quote || is(c, '>') { self.value = None; } else if value.feed(c) { return true; }
            }
        }
        if is(c, '=') {
            let named = self.name.len > 0;
            if named && self.name.is_handler() { return true; }
            if named {
                if let Some(goal) = self.name.target() { self.value = Some(Value::new(goal)); self.value_begun = false; }
            }
            self.name.clear();
            self.in_name = false;
            self.after_delimiter = false;
        } else if is_space(c) {
            self.spaced = true;
            self.in_name = false;
            self.after_delimiter = true;
        } else if quote || is(c, '/') || is(c, '>') || is(c, '<') {
            self.name.clear();
            self.in_name = false;
            self.after_delimiter = true;
        } else if self.in_name {
            self.name.push(c);
        } else if self.after_delimiter {
            self.name.start(c);
            self.in_name = true;
            self.after_delimiter = false;
        } else {
            self.name.clear();
        }
        false
    }
}

impl Default for Markup { fn default() -> Self { Self::new() } }

impl Markup {
    pub fn new() -> Self {
        Markup { at: At::Text, name: Name::default(), value: None, loose: None, element: None, declaration: None, found: false }
    }

    /// True when nothing is open, so text without "<" can be skipped.
    pub fn idle(&self) -> bool {
        self.at == At::Text && self.loose.is_none() && self.element.is_none() && self.declaration.is_none()
    }

    /// Takes the next character; true once script was found.
    pub fn feed(&mut self, c: u32) -> bool {
        self.found = self.found || self.feed_element(c) || self.feed_declaration(c) || self.feed_tag(c)
            || self.loose.as_mut().is_some_and(|loose| loose.feed(c));
        self.found
    }

    pub fn finish(&mut self) -> bool {
        self.found = self.found || self.element.as_deref().is_some_and(|name| ACTIVE.contains(&name));
        self.found
    }

    /// "<script", "<x:script": wherever it stands, even in a comment or a value.
    fn feed_element(&mut self, c: u32) -> bool {
        if is(c, '<') {
            let hit = self.finish();
            self.element = Some(String::new());
            return hit;
        }
        let Some(name) = self.element.as_mut() else { return false };
        if is_word(c) || c >= 0x80 || is(c, '.') || (is(c, '-') && !ACTIVE.contains(&name.as_str())) || (is(c, '!') && name.is_empty()) {
            if name.len() < NAME_KEPT { name.push(char::from_u32(lower(c)).unwrap_or('?')); }
            return false;
        }
        if is(c, ':') && !name.is_empty() && !ACTIVE.contains(&name.as_str()) { name.clear(); return false; }
        if name == "!entity" && is_space(c) { self.declaration = Some(Declaration::default()); }
        let hit = ACTIVE.contains(&name.as_str());
        self.element = None;
        hit
    }

    fn feed_declaration(&mut self, c: u32) -> bool {
        let Some(open) = self.declaration.as_mut() else { return false };
        if open.quote.is_none() {
            if is(c, '"') || is(c, '\'') { open.quote = Some(c); open.word.clear(); return false; }
            if is(c, '>') { self.declaration = None; return false; }
            if is_letter(c) {
                if open.word.len() < NAME_KEPT { open.word.push(char::from_u32(lower(c)).unwrap_or('?')); }
                return false;
            }
            let word = std::mem::take(&mut open.word);
            return is(c, '%') || (is_space(c) && (word == "system" || word == "public"));
        }
        if open.quote == Some(c) { open.quote = None; open.number = None; return false; }
        if let Some(text) = open.number.as_mut() {
            if is(c, ';') {
                let code = number(text);
                open.number = None;
                return matches!(code, Some(60) | Some(38)); // an escaped "<", or "&" that builds one
            }
            let zero = is(c, '0') && (text == "#" || text == "#x");
            if !zero && text.len() < ENTITY_KEPT { text.push(char::from_u32(lower(c)).unwrap_or('?')); }
        }
        if is(c, '&') { open.number = Some(String::new()); }
        false
    }

    /// The tokenizer of the HTML standard, which reads well-formed XML the same way.
    fn feed_tag(&mut self, c: u32) -> bool {
        let space = is_space(c);
        match self.at {
            At::Text => if is(c, '<') { self.at = At::Open; },
            At::Open => self.at = if starts_name(c) { At::TagName } else if is(c, '<') { At::Open } else { At::Text },
            At::TagName => {
                if space || is(c, '/') { self.at = At::BeforeName; } else if is(c, '>') { self.at = At::Text; }
            }
            At::BeforeName => self.before_name(c),
            At::Name | At::AfterName => {
                if is(c, '=') {
                    if self.name.is_handler() { return true; }
                    self.value = self.name.target().map(Value::new);
                    self.at = At::BeforeValue;
                } else if space { self.at = At::AfterName; }
                else if is(c, '/') { self.at = At::BeforeName; }
                else if is(c, '>') { self.at = At::Text; }
                else if self.at == At::AfterName { self.before_name(c); }
                else { self.name.push(c); }
            }
            At::BeforeValue => {
                if space { return false; }
                if is(c, '"') || is(c, '\'') { self.at = At::Quoted(c); return false; }
                if is(c, '>') { self.at = At::Text; return false; }
                self.at = At::Bare;
                return self.value.as_mut().is_some_and(|value| value.feed(c));
            }
            At::Quoted(quote) => {
                if c == quote { self.at = At::BeforeName; self.element_in_value(false, c); return false; }
                self.element_in_value(true, c);
                return self.value.as_mut().is_some_and(|value| value.feed(c));
            }
            At::Bare => {
                if space { self.at = At::BeforeName; }
                else if is(c, '>') { self.at = At::Text; }
                else { return self.value.as_mut().is_some_and(|value| value.feed(c)); }
            }
        }
        false
    }

    fn before_name(&mut self, c: u32) {
        if is_space(c) || is(c, '/') { self.at = At::BeforeName; return; }
        if is(c, '>') { self.at = At::Text; return; }
        self.name.start(c);
        self.at = At::Name;
    }

    /// `element` was just opened by "<" and got its first character: a tag inside a quoted value.
    fn element_in_value(&mut self, inside: bool, c: u32) {
        let one = self.element.as_ref().is_some_and(|name| name.chars().count() == 1);
        if inside && one && starts_name(c) && self.loose.is_none() { self.loose = Some(Loose::default()); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn active(text: &str) -> bool {
        let mut markup = Markup::new();
        text.bytes().any(|b| markup.feed(u32::from(b))) || markup.finish()
    }

    #[test]
    fn script_in_any_disguise_is_found() {
        for text in [
            "<svg><script>x</script></svg>", "<svg onload=x>", "<svg/onload=x>", "<svg a='1'onload = x>", "<SVG ONLOAD=x>",
            "<x:script xmlns:x='http://www.w3.org/1999/xhtml'>", "<s-1.x:script>", "<iframe srcdoc=x>", "<svg><script",
            "<a href='javascript:x'>", "<a xlink:href=\" java\tscript:x\">", "<a z:href='javascript:x'>",
            "<a href='&#106;avascript:x'>", "<a href='&#x00006a;avascript&colon;x'>", "<a href=&#106avascript:x>",
            "<a href='&#1;javascript:x'>", "<a href='j&x;'>", "<a href='&x;'>",
            "<set attributeName='onload' to='x'>", "<animate attributeName=href values='#a;javascript:x'>",
            // a quote inside a name does not open a value
            "<svg x'y onload=z>", "<svg \"a onload=z \">",
            // a quote opened in a comment, a title or an instruction does not hide the tag behind it
            "<!-- <a x=\" --><svg onload=z>", "<title><a x='</title><svg onload=z>", "<?p <a x=\"?><svg><a href='javascript:z'>",
            "<!-- <a x=\" --><svg/onload=z>", "<!-- <a x=\" --><svg a='>' onload=z>",
            // markup written as entities
            "<!DOCTYPE svg [<!ENTITY x '&#60;svg onload=y&#62;'>]><svg>&x;</svg>", "<!DOCTYPE svg [<!ENTITY x '&#x3C;b'>]>",
            "<!DOCTYPE svg [<!ENTITY x SYSTEM 'file:///etc/hostname'>]>", "<!DOCTYPE svg [<!ENTITY % x 'y'>]>",
        ] {
            assert!(active(text), "{text}");
            // the same text after any amount of padding
            assert!(active(&format!("<svg>{}{text}", "<g id='a'/> ".repeat(500))), "padded {text}");
            assert!(active(&format!("<svg a='{}'>{text}", "0".repeat(2_000_000))), "after a long value {text}");
        }
    }

    #[test]
    fn plain_drawings_and_documents_pass() {
        for text in [
            "<svg xmlns='http://www.w3.org/2000/svg' width='10'><path d='M0 0'/><title>turn on = go, one=1</title></svg>",
            "<svg><title>javascript: the good parts</title><a href='https://example.com/?a=1&amp;b=2'>x</a></svg>",
            "<svg><text one='1' only='x' font='a'>onload = later</text></svg>", "<a href='?a=1&b=2'>", "<a href='&amp;x'>",
            "<!DOCTYPE svg [<!ENTITY ns_svg 'http://www.w3.org/2000/svg'><!ENTITY nbsp '&#160;'>]><svg xmlns='http://a'/>",
            "<p data-tip='<b>bold</b>' class='on'>Tom's <3</p>", "<scripture>", "<objective>", "a < b and c > d", "<image href='data:image/png;base64,AA=='/>",
            "<p title='use <b> to turn on'>on</p>", "<رسم اسم='عمر'>نص</رسم>",
        ] {
            assert!(!active(text), "{text}");
        }
    }
}
