//! A multipart/form-data body read while it arrives: every file is judged piece by piece (see upload.rs) and
//! every text field is handed back, whatever the size of the body. Used for uploads too big to hold.
//!
//! Parsers disagree on malformed bodies, and a disagreement can hide a file. So a boundary written in a way
//! real clients never write it is reported instead of guessed at.

use crate::upload::FileScan;

const MAX_HEADER: usize = 64_000;
/// Different file names or types one part may give. Real clients give one or two of each.
const MAX_READINGS: usize = 4;
const MAX_UNWANTED: usize = 20; // files of one body that are named in the log
const MAX_BOUNDARY: usize = 200; // the standard allows 70
const PIECE: usize = 65_536; // of a body, looked at at a time
const MAX_FIELDS: usize = 8_000_000; // of text kept in all, as for any other request

#[derive(Debug, PartialEq)]
pub enum Event {
    Field { name: String, value: String },
    File { field: String, name: String },
    /// detail: "disguised", "active-svg"..., or "malformed" for a body that parsers would read differently
    Finding { field: String, detail: &'static str },
    TooMuchText,
}

enum State { Preamble, Boundary, Header, Field { name: String, text: Vec<u8> }, File { field: String, scans: Vec<FileScan>, base64: Option<Base64> }, Done }

/// Some parsers decode "Content-Transfer-Encoding: base64", most do not: both readings are judged.
struct Base64 { bits: u32, count: u32, scans: Vec<FileScan> }

impl Base64 {
    fn decode(&mut self, piece: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(piece.len() * 3 / 4 + 3);
        for byte in piece {
            let six = match byte { b'A'..=b'Z' => byte - 65, b'a'..=b'z' => byte - 71, b'0'..=b'9' => byte + 4, b'+' => 62, b'/' => 63, _ => continue };
            self.bits = (self.bits << 6) | u32::from(six);
            self.count += 6;
            if self.count >= 8 { self.count -= 8; out.push((self.bits >> self.count) as u8); }
        }
        out
    }
}

pub struct Multipart {
    boundary: Vec<u8>,
    held: Vec<u8>,
    state: State,
    fresh: bool, // nothing of this part's content was seen yet, so a boundary may follow at once
    text: usize,
    failed: bool,
    looked: usize, // of a part's header, already searched for its end
    ambiguous: bool,
    full: bool, // more text than is kept
    unwanted: usize, // files reported so far
}

/// The boundary a Content-Type names; an error when parsers could read a different one, or find none where
/// another finds one: `x="boundary=A"; boundary=B`, two boundaries, boundary*=...
pub fn boundary_of(content_type: &str) -> Result<String, ()> {
    let mut found: Option<String> = None;
    let mut rest = content_type.find(';').map_or("", |at| &content_type[at + 1..]);
    let mut mentions = 0;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ';']);
        if rest.is_empty() { break; }
        let end = rest.find(['=', ';']).unwrap_or(rest.len());
        let key = rest[..end].trim().to_ascii_lowercase();
        rest = &rest[end..];
        let mut value = "";
        if let Some(after) = rest.strip_prefix('=') {
            let after = after.trim_start_matches([' ', '\t']);
            if let Some(quoted) = after.strip_prefix('"') {
                let close = quoted.find('"').ok_or(())?;
                value = &quoted[..close];
                rest = quoted[close + 1..].trim_start_matches([' ', '\t']);
                if !(rest.is_empty() || rest.starts_with(';')) { return Err(()); }
            } else {
                let close = after.find(';').unwrap_or(after.len());
                value = after[..close].trim_end_matches([' ', '\t']);
                rest = &after[close..];
            }
        }
        if key != "boundary" { continue; }
        mentions += 1;
        let plain = |c: char| c.is_ascii_graphic() && !matches!(c, '"' | '\\' | ';');
        if value.is_empty() || value.len() > MAX_BOUNDARY || !value.chars().all(|c| plain(c) || c == ' ') || found.is_some() { return Err(()); }
        found = Some(value.to_string());
    }
    // "boundary=" or "boundary*0=" anywhere else is something another parser may take for the parameter
    let lower = content_type.to_ascii_lowercase();
    let written = lower.match_indices("boundary").filter(|(at, word)| {
        lower[at + word.len()..].trim_start_matches(|c: char| c == '*' || c == ' ' || c == '\t' || c.is_ascii_digit()).starts_with('=')
    }).count();
    if written > mentions {
        return Err(());
    }
    found.ok_or(())
}

impl Multipart {
    /// For a whole Content-Type. A boundary that can be read in two ways fails with the first piece.
    pub fn of(content_type: &str) -> Self {
        let named = boundary_of(content_type);
        let ambiguous = named.is_err();
        Multipart { ambiguous, ..Multipart::new(&named.unwrap_or_default()) }
    }

    pub fn new(boundary: &str) -> Self {
        Multipart {
            boundary: format!("--{boundary}").into_bytes(), held: Vec::new(), state: State::Preamble, fresh: true, text: 0, failed: false, looked: 0,
            ambiguous: false, full: false, unwanted: 0,
        }
    }

    pub fn push(&mut self, piece: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        if self.failed { return events; }
        if self.ambiguous && !piece.is_empty() { self.fail("", "malformed", &mut events); return events; }
        for piece in piece.chunks(PIECE) {
            self.held.extend_from_slice(piece);
            while !self.failed && self.advance(&mut events) {}
        }
        events
    }

    pub fn finish(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        if self.failed { return events; }
        let rest = std::mem::take(&mut self.held);
        self.content(&rest, &mut events);
        self.end_part(&mut events);
        events
    }

    fn fail(&mut self, field: &str, detail: &'static str, events: &mut Vec<Event>) -> bool {
        self.failed = true;
        self.held = Vec::new();
        events.push(Event::Finding { field: field.to_string(), detail });
        false
    }

    /// A file the app should not get. The rest of the body is still read: where the host only logs this, the text after it counts.
    fn unwanted(&mut self, field: String, detail: &'static str, events: &mut Vec<Event>) {
        if let State::File { scans, base64, .. } = &mut self.state { scans.clear(); *base64 = None; }
        self.unwanted += 1;
        if self.unwanted <= MAX_UNWANTED { events.push(Event::Finding { field, detail }); }
    }

    /// One step over what is held; false when more bytes are needed.
    fn advance(&mut self, events: &mut Vec<Event>) -> bool {
        match self.state {
            State::Done => { self.held.clear(); false }
            State::Boundary => {
                if self.held.len() < 2 { return false; }
                if self.held.starts_with(b"--") { self.state = State::Done; return true; }
                let blanks = self.held.iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
                if self.held.len() < blanks + 2 { return if blanks > 1000 { self.fail("", "malformed", events) } else { false }; }
                if &self.held[blanks..blanks + 2] != b"\r\n" { return self.fail("", "malformed", events); }
                self.held.drain(..blanks); // the line break stays: a part may have no headers at all
                self.state = State::Header;
                true
            }
            State::Header => {
                let from = self.looked.saturating_sub(3);
                let Some(end) = find(&self.held[from..], b"\r\n\r\n").map(|at| at + from) else {
                    self.looked = self.held.len();
                    return if self.held.len() > MAX_HEADER { self.fail("", "malformed", events) } else { false };
                };
                let head: Vec<u8> = self.held.drain(..end + 4).collect();
                self.fresh = true;
                self.looked = 0;
                self.state = match self.open_part(&head[..end], events) {
                    Some(state) => state,
                    None => return self.fail("", "malformed", events),
                };
                if let State::File { field, scans, .. } = &mut self.state {
                    let field = field.clone();
                    if let Some(detail) = scans.iter_mut().find_map(|scan| scan.push(b"")) { self.unwanted(field, detail, events); }
                }
                true
            }
            _ => self.body(events),
        }
    }

    fn body(&mut self, events: &mut Vec<Event>) -> bool {
        let mut from = 0;
        while let Some(at) = find(&self.held[from..], &self.boundary).map(|i| i + from) {
            let before = &self.held[..at];
            let first = self.fresh && at == 0;
            if first || before.ends_with(b"\r\n") {
                let content = self.held[..at.saturating_sub(2)].to_vec();
                self.held.drain(..at + self.boundary.len());
                if !self.content(&content, events) || !self.end_part(events) { return false; }
                self.state = State::Boundary;
                return true;
            }
            if before.ends_with(b"\n") || before.ends_with(b"\r") { return self.fail("", "malformed", events); }
            from = at + 1;
        }
        // only what may be the beginning of a boundary waits; the rest is judged now, because the host hands
        // over the whole piece as soon as this returns
        let ready = self.held.len() - self.begun_boundary();
        if ready > 0 {
            let content: Vec<u8> = self.held.drain(..ready).collect();
            self.fresh = false;
            self.content(&content, events);
        }
        false
    }

    /// Length of the longest end of `held` that a boundary, with or without its line break, may start with.
    fn begun_boundary(&self) -> usize {
        let line = [b"\r\n", self.boundary.as_slice()].concat();
        let bare = [b"\r", self.boundary.as_slice()].concat();
        let starts = [&line[..], &line[1..], &line[2..], &bare[..]]; // "\n--" and "--" too: they are looked at when complete
        let longest = line.len().min(self.held.len());
        (1..=longest).rev().find(|n| starts.iter().any(|s| s.starts_with(&self.held[self.held.len() - n..]))).unwrap_or(0)
    }

    fn content(&mut self, piece: &[u8], events: &mut Vec<Event>) -> bool {
        let mut hit = None;
        match &mut self.state {
            State::Field { text, .. } => {
                self.text += piece.len();
                if self.text <= MAX_FIELDS { text.extend_from_slice(piece); }
                else if !self.full { self.full = true; events.push(Event::TooMuchText); } // the files that follow are still judged
            }
            State::File { field, scans, base64 } => {
                let mut detail = scans.iter_mut().find_map(|scan| scan.push(piece));
                if let (None, Some(b64)) = (detail, base64.as_mut()) {
                    let decoded = b64.decode(piece);
                    detail = b64.scans.iter_mut().find_map(|scan| scan.push(&decoded));
                }
                hit = detail.map(|d| (field.clone(), d));
            }
            _ => {}
        }
        if let Some((field, detail)) = hit { self.unwanted(field, detail, events); }
        true
    }

    fn end_part(&mut self, events: &mut Vec<Event>) -> bool {
        match std::mem::replace(&mut self.state, State::Done) {
            State::Field { .. } if self.full => {}
            State::Field { name, text } => events.push(Event::Field { name, value: String::from_utf8_lossy(&text).into_owned() }),
            State::File { field, mut scans, base64 } => {
                let mut decoded = base64.map(|b| b.scans).unwrap_or_default();
                if let Some(detail) = scans.iter_mut().chain(decoded.iter_mut()).find_map(FileScan::finish) { self.unwanted(field, detail, events); }
            }
            _ => {}
        }
        true
    }

    fn open_part(&mut self, head: &[u8], events: &mut Vec<Event>) -> Option<State> {
        let text = String::from_utf8_lossy(head).replace("\r\n ", " ").replace("\r\n\t", " "); // folded lines
        let (mut field, mut names, mut kinds, mut encoded) = (String::new(), Vec::new(), Vec::new(), false);
        for line in text.split(['\r', '\n']) {
            let Some((key, value)) = line.split_once(':') else { continue };
            match key.trim().to_ascii_lowercase().as_str() {
                "content-disposition" => for (key, value) in params(value) {
                    match key.as_str() { "name" => field = value, "filename" | "filename*" => names.push(value), _ => {} }
                },
                "content-type" => kinds.push(value.trim().to_string()),
                "content-transfer-encoding" => encoded = value.trim().eq_ignore_ascii_case("base64"),
                _ => {}
            }
        }
        if names.is_empty() { return Some(State::Field { name: field, text: Vec::new() }); }
        for list in [&mut names, &mut kinds] {
            let mut seen = std::collections::HashSet::new();
            list.retain(|item: &String| seen.insert(item.clone()));
            if list.len() > MAX_READINGS { return None; }
        }
        if kinds.is_empty() { kinds.push(String::new()); }
        // a header written twice is read by one parser as the first and by another as the last: judge every pair
        let scans = || names.iter().flat_map(|n| kinds.iter().map(move |k| FileScan::new(n, k)))
            .fold(Vec::<FileScan>::new(), |mut kept, scan| { if !kept.iter().any(|k| k.same_rules(&scan)) { kept.push(scan); } kept });
        for name in &names { events.push(Event::File { field: field.clone(), name: name.clone() }); }
        Some(State::File { scans: scans(), base64: encoded.then(|| Base64 { bits: 0, count: 0, scans: scans() }), field })
    }
}

/// `; name="a"; filename="x.jpg"; filename*=utf-8''%D8%B5.jpg` -> pairs. A quote escaped inside a name is read
/// both ways, and a name cut into filename*0, filename*1 is joined.
fn params(header: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut joined = String::new();
    let mut rest = header.find(';').map_or("", |at| &header[at + 1..]);
    while !rest.is_empty() {
        let Some(eq) = rest.find(['=', ';']) else { break };
        let key = rest[..eq].trim().to_ascii_lowercase();
        if rest[eq..].starts_with(';') { rest = &rest[eq + 1..]; continue; }
        rest = rest[eq + 1..].trim_start();
        let mut value = String::new();
        if let Some(quoted) = rest.strip_prefix('"') {
            let (mut end, mut escaped, mut readings) = (quoted.len(), false, 0);
            for (i, c) in quoted.char_indices() {
                if escaped { if c != '"' { value.push('\\'); } value.push(c); escaped = false; }
                else if c == '\\' { 
                    // one more than may differ is enough to refuse the part
                    if quoted[i + 1..].starts_with('"') && readings <= MAX_READINGS { readings += 1; out.push((key.clone(), value.clone())); }
                    escaped = true;
                }
                else if c == '"' { end = i + 1; break; }
                else { value.push(c); }
            }
            rest = &quoted[end..];
            rest = rest.find(';').map_or("", |at| &rest[at + 1..]);
        } else {
            let end = rest.find(';').unwrap_or(rest.len());
            value.push_str(rest[..end].trim());
            rest = rest.get(end + 1..).unwrap_or("");
        }
        if key.ends_with('*') { value = unescape(value.splitn(3, '\'').last().unwrap_or("")); }
        if key.starts_with("filename*") && key.len() > 9 { joined.push_str(&value); }
        out.push((key, value));
    }
    if !joined.is_empty() { out.push(("filename".into(), joined)); }
    out
}

fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let code = (bytes[i] == b'%').then(|| text.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        out.push(code.unwrap_or(bytes[i]));
        i += if code.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut from = 0;
    while let Some(at) = hay[from..].iter().position(|b| *b == first).map(|i| i + from) {
        if hay[at..].starts_with(needle) { return Some(at); }
        from = at + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(body: &[u8], size: usize) -> Vec<Event> {
        let mut scan = Multipart::new("XX");
        let mut events: Vec<Event> = body.chunks(size).flat_map(|piece| scan.push(piece)).collect();
        events.extend(scan.finish());
        events
    }

    fn all_cuts(body: &str) -> Vec<Event> {
        let whole = read(body.as_bytes(), body.len().max(1));
        for size in [1, 2, 3, 5, 17] { assert_eq!(read(body.as_bytes(), size), whole, "cut every {size}: {body}"); }
        whole
    }

    fn file(headers: &str, content: &str) -> String {
        format!("--XX\r\nContent-Disposition: form-data; name=\"f\"; {headers}\r\n\r\n{content}\r\n--XX--\r\n")
    }

    #[test]
    fn a_boundary_is_read_in_one_way_or_not_at_all() {
        for (header, want) in [
            ("multipart/form-data; boundary=XX", Some("XX")), ("multipart/form-data; charset=utf-8; BOUNDARY=\"X X\"", Some("X X")),
            ("multipart/form-data;boundary=----WebKitFormBoundaryAbC123", Some("----WebKitFormBoundaryAbC123")),
            ("multipart/form-data; boundary = XX ;", Some("XX")), ("multipart/form-data; boundary=\"=_Part(1),2:3/4?\"", Some("=_Part(1),2:3/4?")),
            ("multipart/form-data; x=\"boundary=AAA\"; boundary=BB", None), ("multipart/form-data; boundary=A; boundary=B", None),
            ("multipart/form-data; boundary*=utf-8''BB", None), ("multipart/form-data; boundary*0=A; boundary*1=B", None),
            ("multipart/form-data; boundary=\"A\\\"B\"", None), ("multipart/form-data; boundary=\"A", None),
            ("multipart/form-data; xboundary=A", None), ("multipart/form-data; boundary=\"A\"B", None),
            ("multipart/form-data; start=\"<boundary@x>\"; boundary=B; name=\"boundary_test\"", Some("B")), ("multipart/form-data; boundary=myboundary", Some("myboundary")), ("multipart/form-data", None),
        ] {
            assert_eq!(boundary_of(header).ok().as_deref(), want, "{header}");
        }
        let mut scan = Multipart::of("multipart/form-data; x=\"boundary=AAA\"; boundary=BB");
        assert_eq!(scan.push(b"--BB"), vec![Event::Finding { field: "".into(), detail: "malformed" }]);
    }

    #[test]
    fn hostile_headers_cost_nothing() {
        let body = file(&format!("{}\r\n{}", "filename=a;".repeat(1900), "Content-Type: x\r\n".repeat(1700)), "x");
        assert!(!read(body.as_bytes(), body.len()).iter().any(|e| matches!(e, Event::Finding { .. }))); // one name, one type
        let names: String = (0..1900).map(|n| format!("filename=a{n};")).collect();
        assert_eq!(read(file(&names, "x").as_bytes(), 9999), vec![Event::Finding { field: "".into(), detail: "malformed" }]);
        let started = std::time::Instant::now();
        assert_eq!(read(file(&format!("filename=\"{}\"", "\\\"".repeat(30_000)), "x").as_bytes(), 9999), vec![Event::Finding { field: "".into(), detail: "malformed" }]);
        read(file(&format!("x=\"{}\"", "\\\"".repeat(30_000)), "x").as_bytes(), 9999);
        assert!(boundary_of(&format!("multipart/form-data; boundary={}", "-".repeat(201))).is_err());
        read(&"--XX\r\n\r\nx\r\n".repeat(200_000).into_bytes(), 9_999_999);
        read(file(&format!("filename=a\r\nX: {}", "y".repeat(63_000)), "x").as_bytes(), 1);
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }

    #[test]
    fn fields_and_files_are_read_in_any_pieces() {
        let body = "--XX\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nمرحبا\r\n--XX\r\nContent-Disposition: form-data; \
                    name=\"empty\"\r\n\r\n\r\n--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a;b.png\"\r\n\
                    Content-Type: image/png\r\n\r\nPNG --XX data\r\n--XX--\r\nend";
        assert_eq!(all_cuts(body), vec![
            Event::Field { name: "title".into(), value: "مرحبا".into() }, Event::Field { name: "empty".into(), value: "".into() },
            Event::File { field: "f".into(), name: "a;b.png".into() },
        ]);
        assert_eq!(all_cuts(""), vec![]);
    }

    #[test]
    fn a_harmful_file_is_found_however_it_is_named() {
        let page = "<html><script>x</script>";
        for (headers, content) in [
            ("filename=\"a.jpg\"", page), ("filename=a.jpg", page), ("filename*=utf-8''a%2Ejpg", page),
            ("filename=\"a.txt\"; filename=\"a.php\"", "<?= 1"), ("filename=\"a.jpg\\\".php\"", "<?= 1"),
            ("filename*0=\"a.ph\"; filename*1=\"p\"", "<?= 1"), ("filename=\"a.bin\"\r\nContent-Type: a/b\r\nContent-Type: image/png", page),
            ("filename=\".htaccess\"", "x"), ("filename=\"a.jpg\"\r\nContent-Transfer-Encoding: base64", "PGh0bWw+PHNjcmlwdD54"),
            ("\r\n filename=\"a.jpg\"", page),
        ] {
            let events = all_cuts(&file(headers, content));
            assert!(matches!(events.last(), Some(Event::Finding { field, .. }) if field == "f"), "{headers}: {events:?}");
        }
    }

    #[test]
    fn what_follows_an_unwanted_file_is_still_read() {
        let bad = "--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\r\n\r\n<?php echo 1; ?>\r\n";
        let text = "--XX\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhello\r\n--XX--\r\n";
        let events = all_cuts(&format!("{bad}{bad}{text}"));
        assert_eq!(events.iter().filter(|e| matches!(e, Event::Finding { .. })).count(), 2, "{events:?}");
        assert_eq!(events.last(), Some(&Event::Field { name: "q".into(), value: "hello".into() }));
        let many = read(format!("{}{text}", bad.repeat(5_000)).as_bytes(), 9_999);
        let big = format!("--XX\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{}\r\n", "x".repeat(MAX_FIELDS + 1));
        let events = read(format!("{big}{bad}{text}").as_bytes(), 9_999);
        assert!(matches!(events[..], [Event::TooMuchText, Event::File { .. }, Event::Finding { .. }]), "{events:?}");
        assert_eq!(many.iter().filter(|e| matches!(e, Event::Finding { .. })).count(), MAX_UNWANTED);
    }

    #[test]
    fn code_is_reported_by_the_piece_that_holds_it() {
        let head = "--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\nPNG";
        let mut scan = Multipart::new("XX");
        assert_eq!(scan.push(head.as_bytes()).len(), 1);
        assert!(matches!(scan.push(b"<?php x").as_slice(), [Event::Finding { .. }]));
    }

    #[test]
    fn a_body_parsers_would_read_differently_is_reported() {
        for body in ["--XX\r\nA: b\r\n\r\nx\n--XX\r\nc", "--XXY\r\nA: b\r\n\r\nx", "--XX\nA: b\n\nx"] {
            assert_eq!(all_cuts(body), vec![Event::Finding { field: "".into(), detail: "malformed" }], "{body}");
        }
    }
}
