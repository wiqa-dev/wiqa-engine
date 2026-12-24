//! Uploaded files: a file that is not what it claims to be, or that would run code when opened. Judged by
//! content, piece by piece as it arrives: a piece is checked before the app gets it, a file of any size takes
//! constant memory, and no part of it is skipped.
//!   disguised: the name or type says image, PDF, audio, video or text, but the content is a web page with
//!              script, a program (MZ/ELF) or holds PHP code
//!   active-svg / active-html: script in an SVG, or in an HTML or XML file
//!   server-script / server-config: server code in a .php/.asp/.jsp file; .htaccess, web.config
//! A real photo, a PDF, a PNG renamed .jpg, a CSV, a Word file, plain text and plain drawings pass.

use crate::markup::{is_space, Markup};

const IMAGE: &[&str] = &["jpg", "jpeg", "png", "gif", "webp", "bmp", "ico", "tif", "tiff", "heic", "avif"];
const DOCUMENT: &[&str] = &["pdf", "txt", "csv", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf"];
const MEDIA: &[&str] = &["mp3", "mp4", "m4a", "wav", "ogg", "webm", "mov", "avi", "mkv", "aac", "flac"];
const PASSIVE_TYPES: &[&str] = &["image/", "audio/", "video/", "application/pdf", "text/plain", "text/csv"];
const SERVER_SCRIPT: &[&str] = &["php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar", "pht", "asp", "aspx",
    "ashx", "asmx", "jsp", "jspx", "cgi"];
const SERVER_CONFIG: &[&str] = &[".htaccess", "web.config", ".user.ini"];
const MARKUP: &[&str] = &["html", "htm", "xhtml", "xht", "shtml", "xml", "xsl", "xslt"];
const MARKUP_TYPES: &[&str] = &["text/html", "application/xml", "text/xml", "application/xhtml+xml", "text/xhtml+xml"];
/// What a page or drawing starts with.
const PAGE_START: &[&str] = &["<!doctype", "<html", "<script", "<svg", "<?xml", "<iframe", "<body", "<head", "<meta", "<object", "<embed"];
/// What else a browser takes for a page when it sniffs a file with a wrong type (WHATWG MIME Sniffing).
const SNIFFED_START: &[&str] = &["<!--", "<h1", "<div", "<font", "<table", "<a", "<style", "<title", "<b", "<br", "<p"];
const START_WITHIN: usize = 2048;
const SHORT_ECHO: usize = 12; // characters after "<?=" that are looked at
const TAG_KEPT: usize = SHORT_ECHO + 2;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Encoding { Unknown, Bytes, Utf16Le, Utf16Be }

#[derive(Clone, Copy, PartialEq, Debug)]
enum Start { Waiting, Page, Other }

/// What to look for, from the file's name and declared type.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Rules {
    config: bool,
    server: bool,
    markup: Option<&'static str>,
    passive: bool,
    image: bool,
    sniffable: bool, // served with a type that some browser may second-guess
    program: bool,
}

fn base_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    // "shell.php\0.jpg" is written as shell.php by some systems
    base.split('\0').next().unwrap_or("").to_lowercase().trim_end_matches(['.', ' ']).to_string()
}

impl Rules {
    fn new(name: &str, content_type: &str) -> Self {
        let base = base_name(name);
        let ext = if base.contains('.') { base.rsplit('.').next().unwrap_or("") } else { "" };
        let kind = content_type.trim().to_lowercase();
        let has = |list: &[&str]| list.contains(&ext);
        let svg = ext == "svg" || kind.contains("svg");
        let markup = if svg { Some("active-svg") }
            else if has(MARKUP) || MARKUP_TYPES.iter().any(|t| kind.contains(t)) { Some("active-html") } else { None };
        let image = has(IMAGE);
        let passive = markup.is_none() && (image || has(DOCUMENT) || has(MEDIA) || PASSIVE_TYPES.iter().any(|t| kind.starts_with(t)));
        Rules {
            config: SERVER_CONFIG.contains(&base.as_str()),
            server: has(SERVER_SCRIPT),
            markup,
            passive,
            image: image && passive,
            sniffable: passive && (image || has(MEDIA) || ext == "pdf"),
            program: passive && (image || has(MEDIA) || ext == "pdf"),
        }
    }

    fn idle(&self) -> bool { !self.server && self.markup.is_none() && !self.passive }
}

pub struct FileScan {
    rules: Rules,
    verdict: Option<&'static str>,
    encoding: Encoding,
    head: Vec<u8>,
    half: Option<u8>, // the first byte of a UTF-16 unit split between two pieces
    chars: usize,
    start: Start,
    opening: String,
    tag: Option<String>, // what follows the last "<"
    markup: Markup,
    active: bool,
}

impl FileScan {
    pub fn new(name: &str, content_type: &str) -> Self {
        let rules = Rules::new(name, content_type);
        FileScan {
            rules, verdict: rules.config.then_some("server-config"), encoding: Encoding::Unknown, head: Vec::new(), half: None,
            chars: 0, start: if rules.passive { Start::Waiting } else { Start::Other }, opening: String::new(), tag: None,
            markup: Markup::new(), active: false,
        }
    }

    pub fn same_rules(&self, other: &FileScan) -> bool { self.rules == other.rules }

    /// Judges the next piece. Some(detail) from the piece that completes something harmful.
    pub fn push(&mut self, piece: &[u8]) -> Option<&'static str> {
        if self.verdict.is_some() || self.rules.idle() { return self.verdict; }
        if self.encoding != Encoding::Unknown { self.read(piece); return self.verdict; }
        self.head.extend_from_slice(piece);
        if self.head.len() >= 4 { self.begin(); }
        self.verdict
    }

    pub fn finish(&mut self) -> Option<&'static str> {
        if self.verdict.is_some() || self.rules.idle() { return self.verdict; }
        if self.encoding == Encoding::Unknown { self.begin(); }
        if let Some(tag) = self.tag.take() { self.judge_tag(&tag, None); }
        if self.markup.finish() { self.active = true; }
        if self.start == Start::Waiting { self.start = self.opened(true); }
        self.settle();
        self.verdict
    }

    fn begin(&mut self) {
        let head = std::mem::take(&mut self.head);
        let program = head.starts_with(b"MZ") || head.starts_with(b"\x7fELF");
        if self.rules.program && program { self.verdict = Some("disguised"); return; }
        // browsers read UTF-16 markup, which a search for bytes would miss
        self.encoding = match head.as_slice() {
            [0xFF, 0xFE, ..] | [b'<', 0, _, 0, ..] => Encoding::Utf16Le,
            [0xFE, 0xFF, ..] | [0, b'<', 0, _, ..] => Encoding::Utf16Be,
            _ => Encoding::Bytes,
        };
        self.read(&head);
    }

    fn read(&mut self, piece: &[u8]) {
        if self.encoding == Encoding::Bytes {
            let mut i = 0;
            while i < piece.len() {
                if self.between_tags() {
                    // nothing open: only a "<" can start something
                    match piece[i..].iter().position(|b| *b == b'<') { Some(skip) => i += skip, None => return }
                }
                if self.feed(u32::from(piece[i])) { return; }
                i += 1;
            }
            return;
        }
        for byte in piece {
            let Some(first) = self.half.take() else { self.half = Some(*byte); continue };
            let unit = if self.encoding == Encoding::Utf16Le { [first, *byte] } else { [*byte, first] };
            if self.feed(u32::from(u16::from_le_bytes(unit))) { return; }
        }
    }

    fn between_tags(&self) -> bool {
        self.start != Start::Waiting && self.tag.is_none() && (!self.reads_markup() || self.markup.idle())
    }

    fn reads_markup(&self) -> bool { self.rules.markup.is_some() || (self.rules.passive && self.start != Start::Other) }

    fn feed(&mut self, c: u32) -> bool {
        self.chars += 1;
        if self.start == Start::Waiting { self.open(c); }
        if self.reads_markup() && !self.active && self.markup.feed(c) { self.active = true; }
        if c == u32::from(b'<') {
            if let Some(tag) = self.tag.replace(String::new()) { self.judge_tag(&tag, Some(c)); }
        } else if let Some(mut tag) = self.tag.take() {
            if !self.judge_tag(&tag, Some(c)) && tag.len() < TAG_KEPT {
                tag.push(char::from_u32(c).unwrap_or('?').to_ascii_lowercase());
                self.tag = Some(tag);
            }
        }
        self.settle();
        self.verdict.is_some()
    }

    fn settle(&mut self) {
        if !self.active || self.verdict.is_some() { return; }
        self.verdict = self.rules.markup.or((self.start == Start::Page).then_some("disguised"));
    }

    /// `tag` is the text after "<" and `next` the character after it (None at the end). True when it is decided.
    fn judge_tag(&mut self, tag: &str, next: Option<u32>) -> bool {
        let word_goes_on = next.is_some_and(|c| c == 95 || char::from_u32(c).is_some_and(|c| c.is_ascii_alphanumeric()));
        if self.rules.server {
            // "<?" and "<?php" and "<?=" run; "<?xml" does not
            let code = tag == "%" || tag == "jsp:" || (tag.starts_with('?') && !"?xml".starts_with(tag) && !tag.starts_with("?xml"))
                || (tag.starts_with('?') && tag.len() < 4 && next.is_none()) || (tag == "?xml" && word_goes_on);
            if code { self.verdict = Some("server-script"); return true; }
        }
        let gap = next.map_or(true, is_space);
        // PHP needs the space, so it is never there by chance in a photo; it runs if the server includes the file
        let hidden = (self.rules.passive && ((tag == "?php" && gap) || short_echo(tag, next.is_none())))
            || (self.rules.image && tag == "script" && (gap || next == Some(u32::from(b'>'))));
        if hidden { self.verdict = Some("disguised"); }
        hidden
    }

    /// Collects the first characters, to tell a page from anything else.
    fn open(&mut self, c: u32) {
        let blank = is_space(c) || c == 0xFEFF || (self.chars <= 3 && matches!(c, 0xEF | 0xBB | 0xBF));
        if self.opening.is_empty() && blank {
            if self.chars >= START_WITHIN { self.start = Start::Other; }
            return;
        }
        self.opening.push(char::from_u32(c).unwrap_or('?').to_ascii_lowercase());
        self.start = self.opened(false);
    }

    fn opened(&self, ended: bool) -> Start {
        let text = self.opening.as_str();
        if PAGE_START.iter().any(|s| text.starts_with(s)) { return Start::Page; }
        let sniffed = |s: &&str| text.strip_prefix(*s).is_some_and(|rest| rest.starts_with([' ', '\t', '\n', '\r', '\x0c', '>', '/']));
        if self.rules.sniffable && SNIFFED_START.iter().any(|s| sniffed(&s)) { return Start::Page; }
        let possible = |s: &&&str| s.starts_with(text);
        if !ended && (PAGE_START.iter().any(|s| possible(&s)) || SNIFFED_START.iter().any(|s| possible(&s))) { return Start::Waiting; }
        Start::Other
    }
}

/// "<?=`id`?>" runs like "<?php". Three characters do turn up in a photo by chance (one 5 MB photo in three), so what
/// follows has to be something PHP runs: a request variable, a command in backquotes, or readable text with a call or a
/// variable that goes on for twelve characters or ends in "?>". By chance: about one photo in a hundred thousand.
fn short_echo(tag: &str, ended: bool) -> bool {
    let Some(code) = tag.strip_prefix("?=").map(|c| c.trim_start_matches([' ', '\t', '\n', '\r'])) else { return false };
    let letters = |s: &str| s.chars().take(3).filter(char::is_ascii_alphabetic).count() == 3;
    if code.strip_prefix("$_").is_some_and(letters) || code.strip_prefix("$globals").is_some() { return true; }
    let readable = |c: char| c == ' ' || c.is_ascii_graphic() || matches!(c, '\t' | '\n' | '\r');
    let run = code.find(|c| !readable(c)).map_or(code, |at| &code[..at]);
    if run.strip_prefix('`').and_then(|c| c.find('`')).is_some_and(|n| n >= 2) { return true; }
    let whole = run.find("?>").or((run.len() == code.len() && (tag.len() >= TAG_KEPT || (ended && run.len() > 3))).then_some(run.len()));
    whole.is_some_and(|end| run[..end].contains(['$', '(', '`']))
}

/// A whole file at once.
pub fn check(name: &str, content_type: &str, content: &[u8]) -> Option<&'static str> {
    let mut scan = FileScan::new(name, content_type);
    scan.push(content).or_else(|| scan.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00 <a <b ?>";

    fn utf16(text: &str, little: bool) -> Vec<u8> {
        text.encode_utf16().flat_map(|u| if little { u.to_le_bytes() } else { u.to_be_bytes() }).collect()
    }

    /// Every way of cutting the content must give the same answer, and nothing harmful may be handed over
    /// before the verdict: what passed must itself be judged harmless.
    fn judge(name: &str, kind: &str, content: &[u8]) -> Option<&'static str> {
        let whole = check(name, kind, content);
        for size in [1, 2, 3, 7, 64] {
            let mut scan = FileScan::new(name, kind);
            let mut cut = None;
            for piece in content.chunks(size) { cut = scan.push(piece); if cut.is_some() { break; } }
            assert_eq!(cut.or_else(|| scan.finish()), whole, "{name} cut every {size}");
        }
        whole
    }

    #[test]
    fn harmful_files() {
        let photo_then = |text: &str| [PNG, &[7u8; 300_000], text.as_bytes()].concat();
        for (name, kind, content, detail) in [
            ("a.jpg", "image/jpeg", b"<html><script>x</script>".to_vec(), "disguised"),
            ("a.jpg", "image/jpeg", b" \n<!-- --><p onclick=x>".to_vec(), "disguised"),
            ("a.png", "", photo_then("<?php echo 1;"), "disguised"),
            ("a.png", "", photo_then("<?php"), "disguised"),
            ("a.png", "", photo_then("<?= system($_GET[0]) ?>"), "disguised"),
            ("a.png", "", photo_then("<?=`$_GET[0]`?>"), "disguised"),
            ("a.png", "", photo_then("<?=`id`?>"), "disguised"),
            ("a.png", "", photo_then("<?=$_GET[0]?>"), "disguised"),
            ("a.png", "", photo_then("<?= `id`;"), "disguised"),
            ("a.png", "", photo_then("<?=system(ls)?>"), "disguised"),
            ("a.png", "", [photo_then("<?=`id`?>"), vec![0xFF; 20]].concat(), "disguised"),
            ("a.gif", "", b"GIF89a/*<script>x</script>".to_vec(), "disguised"),
            ("a.pdf", "", b"MZ\x90\x00program".to_vec(), "disguised"),
            ("a.txt", "", b"\xEF\xBB\xBF<!DOCTYPE html><body onload=x>".to_vec(), "disguised"),
            ("a.jpg", "", [&[0xFF, 0xFE][..], &utf16("<svg onload=x>", true)].concat(), "disguised"),
            ("a.svg", "", utf16("<svg onload=x>", false), "active-svg"),
            ("a.svg", "", utf16("<svg onload=x>", true), "active-svg"),
            ("logo", "image/svg+xml", b"<svg><script>x</script></svg>".to_vec(), "active-svg"),
            ("a.xml", "", b"<a><x:script xmlns:x='http://www.w3.org/1999/xhtml'/></a>".to_vec(), "active-html"),
            ("a.php", "", b"text <?= 1 ?>".to_vec(), "server-script"),
            ("a.php", "image/png", b"<?".to_vec(), "server-script"),
            ("a.php\0.jpg", "", b"<?php 1".to_vec(), "server-script"),
            ("C:\\x\\a.JSP. ", "", b"<% x %>".to_vec(), "server-script"),
            (".htaccess", "", b"x".to_vec(), "server-config"),
            ("a.php", "text/html", b"<svg onload=x>".to_vec(), "active-html"),
        ] {
            assert_eq!(judge(name, kind, &content), Some(detail), "{name} {kind}");
        }
    }

    #[test]
    fn ordinary_files() {
        for (name, kind, content) in [
            ("a.png", "image/png", PNG.to_vec()), ("a.jpg", "", PNG.to_vec()), ("a.pdf", "application/pdf", b"%PDF-1.7 <</Type/Page>>".to_vec()),
            ("a.csv", "text/csv", "الاسم,<السعر>\n1,2".into()), ("a.txt", "", b"use <script> tags carefully".to_vec()),
            ("a.txt", "", b"<div onclick=x> is how you do it".to_vec()), ("a.xml", "", b"<?xml version='1.0'?><a b='1'/>".to_vec()),
            ("a.php", "", b"<?xml version='1.0'?>".to_vec()), ("a.svg", "", b"<svg><path d='M0'/></svg>".to_vec()),
            ("setup.exe", "application/octet-stream", b"MZ\x90\x00".to_vec()), ("", "", Vec::new()), ("a.png", "", Vec::new()),
            ("a.docx", "", b"PK\x03\x04<?phpx".to_vec()), ("a.html", "", b"<p>hello</p>".to_vec()), ("a.jpg", "", b"<!--".to_vec()),
        ] {
            assert_eq!(judge(name, kind, &content), None, "{name} {kind}");
        }
    }
}
