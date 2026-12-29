//! Wiqa engine: the structural checks shared by every Wiqa library that sits on Rust.
//! Pure functions, no I/O. The host (Node via WebAssembly) collects what the user sent,
//! hooks the dangerous calls, and asks the engine whether user input changed their shape.

pub mod decode;
pub mod detect;
pub mod finding;
pub mod forms;
pub mod glance;
pub mod many;
pub mod markup;
pub mod multipart;
pub mod path;
pub mod record;
pub mod shell;
pub mod sql;
pub mod ssrf;
pub mod template;
pub mod upload;

use finding::Finding;

pub const OP_SQL: u32 = 1;
pub const OP_SHELL: u32 = 2;
pub const OP_ARGV: u32 = 3;
pub const OP_PATH: u32 = 4;
pub const OP_USER_HOSTS: u32 = 5;
pub const OP_CLASSIFY: u32 = 6;
pub const OP_REGEX: u32 = 7;
pub const OP_XSS: u32 = 8;
pub const OP_SCAN: u32 = 9;
pub const OP_RECORD: u32 = 10;
pub const OP_TEMPLATE: u32 = 11;
pub const OP_FORMS: u32 = 12;
pub const OP_REWRITTEN: u32 = 13;
pub const OP_CORES: u32 = 14;
pub const OP_ESSENCE: u32 = 15;

fn line(f: Option<Finding>) -> String {
    f.map(|f| format!("{}\t{}\t{}", f.kind, f.location, f.detail)).unwrap_or_default()
}

/// One call from the host. `args` meaning per op:
/// 1 sql: [statement, dialect, users...]      -> "kind\tlocation\tdetail" or ""
/// 2 shell: [command, "1"|"0" windows, users...]
/// 3 argv: [argc, argv..., users...]
/// 4 path: [path, users...]
/// 5 user_hosts: [users...]                    -> hosts, one per line
/// 6 classify: [address]                       -> reason or ""
/// 7 regex / 8 xss: [value]                    -> "1" or ""
/// 9 scan: [values...]                         -> "index\tregex|xss" per risky value
/// 11 template: [source, syntax, users...]     -> like sql
/// 12 forms: [most, "sql"|"shell", texts...]   -> what an app may make of the texts, see `forms::forms`, as a JSON list
/// 13 rewritten: [statement in lower case, dialect, texts...] -> like sql, for what an app may make of the texts
/// 14 cores: [statement in lower case]         -> a JSON list: when none is in the essence of the texts, 13 finds nothing (see `glance`)
/// 15 essence: [texts...]
/// 10 record: [statement, dialect, table]      -> records split by U+001E, see `record::encode`, one per line ("selected" on one line)
pub fn dispatch(op: u32, args: &[&str]) -> String {
    let rest = |n: usize| if args.len() > n { &args[n..] } else { &[][..] };
    match op {
        OP_SQL if args.len() >= 2 => line(sql::check(args[0], rest(2), args[1])),
        OP_SHELL if args.len() >= 2 => line(shell::check_shell(args[0], rest(2), args[1] == "1")),
        OP_ARGV if !args.is_empty() => {
            let argc: usize = args[0].parse().unwrap_or(0).min(args.len() - 1);
            line(shell::check_argv(&args[1..1 + argc], rest(1 + argc)))
        }
        OP_PATH if !args.is_empty() => line(path::check(args[0], &path::suspects(rest(1)))),
        OP_USER_HOSTS => ssrf::user_hosts(args).join("\n"),
        OP_CLASSIFY if !args.is_empty() => ssrf::classify(args[0]).unwrap_or("").to_string(),
        OP_REGEX if !args.is_empty() => if detect::regex_risk(args[0]) { "1".into() } else { String::new() },
        OP_XSS if !args.is_empty() => if detect::xss_risk(args[0]) { "1".into() } else { String::new() },
        OP_SCAN => {
            let mut out = Vec::new();
            for (i, v) in args.iter().enumerate() {
                if detect::regex_risk(v) { out.push(format!("{i}\tregex")); }
                if detect::xss_risk(v) { out.push(format!("{i}\txss")); }
            }
            out.join("\n")
        }
        OP_RECORD if args.len() >= 3 => record::of(args[0], args[1], args[2]).iter()
            .map(|r| record::encode(r).iter().map(|l| l.replace(['\n', '\r', '\u{1e}'], " ")).collect::<Vec<_>>().join("\n"))
            .collect::<Vec<_>>().join("\u{1e}"),
        OP_TEMPLATE if args.len() >= 2 => line(template::check(args[0], rest(2), args[1])),
        OP_FORMS if args.len() >= 3 => json(&forms::forms(rest(2), args[1] == "shell", args[0].parse().unwrap_or(usize::MAX))),
        OP_REWRITTEN if args.len() >= 2 => line(sql::check_rewritten(args[0], rest(2), args[1])),
        OP_CORES if !args.is_empty() => json(&glance::cores(args[0])),
        OP_ESSENCE => glance::essence(args),
        _ => String::new(),
    }
}

fn json(texts: &[String]) -> String {
    if texts.is_empty() { return String::new(); }
    let mut out = String::from("[");
    for (i, text) in texts.iter().enumerate() {
        out.push_str(if i > 0 { ",\"" } else { "\"" });
        let mut from = 0;
        for (at, byte) in text.bytes().enumerate().filter(|(_, b)| *b < 0x20 || matches!(b, b'"' | b'\\')) {
            out.push_str(&text[from..at]);
            out.push_str(&format!("\\u{byte:04x}"));
            from = at + 1;
        }
        out.push_str(&text[from..]);
        out.push('"');
    }
    out.push(']');
    out
}

/// Input wire format: repeated (u32 little-endian byte length, UTF-8 bytes).
pub fn decode_args(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
        i += 4;
        let end = (i + n).min(bytes.len());
        out.push(String::from_utf8_lossy(&bytes[i..end]).into_owned());
        i = end;
    }
    out
}

// ---- files and multipart bodies, piece by piece ------------------------------------------------

/// What a host holds while an upload arrives.
pub enum Scan { File { field: String, scan: upload::FileScan }, Multipart(multipart::Multipart) }

impl Scan {
    /// ["file", field, name, content type] or ["multipart", the request's Content-Type]
    fn new(args: &[&str]) -> Option<Scan> {
        match args {
            ["file", field, name, kind] => Some(Scan::File { field: field.to_string(), scan: upload::FileScan::new(name, kind) }),
            ["multipart", content_type] => Some(Scan::Multipart(multipart::Multipart::of(content_type))),
            _ => None,
        }
    }

    /// The answer in the wire format: "finding" field detail | "field" name value | "file" field name | "overflow".
    fn step(&mut self, piece: Option<&[u8]>) -> Vec<u8> {
        use multipart::Event;
        let events = match self {
            Scan::File { field, scan } => match match piece { Some(p) => scan.push(p), None => scan.finish() } {
                Some(detail) => vec![Event::Finding { field: field.clone(), detail }],
                None => Vec::new(),
            },
            Scan::Multipart(scan) => match piece { Some(p) => scan.push(p), None => scan.finish() },
        };
        let mut out = Vec::new();
        for event in &events {
            match event {
                Event::Finding { field, detail } => encode(&mut out, &["finding", field, detail]),
                Event::Field { name, value } => encode(&mut out, &["field", name, value]),
                Event::File { field, name } => encode(&mut out, &["file", field, name]),
                Event::TooMuchText => encode(&mut out, &["overflow", "", ""]),
            }
        }
        out
    }
}

fn encode(out: &mut Vec<u8>, parts: &[&str]) {
    for part in parts {
        out.extend((part.len() as u32).to_le_bytes());
        out.extend(part.as_bytes());
    }
}

/// Starts a scan from encoded args. Free it with `wiqa_scan_free`. Null when the args make no sense.
///
/// # Safety
/// `ptr..ptr+len` must be readable.
#[no_mangle]
pub unsafe extern "C" fn wiqa_scan_new(ptr: *const u8, len: u32) -> *mut Scan {
    let owned = decode_args(if ptr.is_null() { &[] } else { std::slice::from_raw_parts(ptr, len as usize) });
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();
    Scan::new(&args).map_or(std::ptr::null_mut(), |scan| Box::into_raw(Box::new(scan)))
}

/// The next piece, or the end when `last` is not 0 (then `ptr` is not read). Returns the answer like
/// `wiqa_call_native`: the pointer, with its length in `out_len`; free it with `wiqa_free`.
///
/// # Safety
/// `scan` must come from `wiqa_scan_new` and be used by one thread at a time.
#[no_mangle]
pub unsafe extern "C" fn wiqa_scan_step(scan: *mut Scan, ptr: *const u8, len: u32, last: u32, out_len: *mut u32) -> *mut u8 {
    let piece = if ptr.is_null() || len == 0 { &[][..] } else { std::slice::from_raw_parts(ptr, len as usize) };
    let out = scan.as_mut().map_or_else(Vec::new, |scan| scan.step((last == 0).then_some(piece)));
    *out_len = out.len() as u32;
    leak(out)
}

/// # Safety
/// `scan` must come from `wiqa_scan_new` and be freed once.
#[no_mangle]
pub unsafe extern "C" fn wiqa_scan_free(scan: *mut Scan) {
    if !scan.is_null() { drop(Box::from_raw(scan)); }
}

// ---- WebAssembly ABI ------------------------------------------------------------------------

fn leak(bytes: Vec<u8>) -> *mut u8 {
    Box::into_raw(bytes.into_boxed_slice()) as *mut u8
}

/// A buffer of `len` bytes the host may write into. Free it with `wiqa_free(ptr, len)`.
#[no_mangle]
pub extern "C" fn wiqa_alloc(len: u32) -> *mut u8 {
    leak(vec![0u8; len as usize])
}

/// # Safety
/// `ptr`/`len` must come from `wiqa_alloc` or from a `wiqa_call` result, and be freed once.
#[no_mangle]
pub unsafe extern "C" fn wiqa_free(ptr: *mut u8, len: u32) {
    if !ptr.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len as usize)));
    }
}

/// Runs `op` on the encoded args at `ptr..ptr+len`. Returns `(out_ptr << 32) | out_len`;
/// the host reads the UTF-8 result there and frees it with `wiqa_free`.
///
/// # Safety
/// `ptr..ptr+len` must be a live buffer from `wiqa_alloc`.
#[no_mangle]
pub unsafe extern "C" fn wiqa_call(op: u32, ptr: *const u8, len: u32) -> u64 {
    let input = if ptr.is_null() { &[][..] } else { std::slice::from_raw_parts(ptr, len as usize) };
    let owned = decode_args(input);
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();
    let out = dispatch(op, &args).into_bytes();
    let out_len = out.len() as u64;
    let out_ptr = leak(out) as usize as u64;
    (out_ptr << 32) | out_len
}

/// Native hosts (a DLL/.so loaded with ctypes or FFI): pointers are 64-bit there, so the result
/// pointer is returned whole and its length written to `out_len`. Free it with `wiqa_free`.
///
/// # Safety
/// `ptr..ptr+len` must be a live buffer from `wiqa_alloc`; `out_len` must point to a writable u32.
#[no_mangle]
pub unsafe extern "C" fn wiqa_call_native(op: u32, ptr: *const u8, len: u32, out_len: *mut u32) -> *mut u8 {
    let input = if ptr.is_null() { &[][..] } else { std::slice::from_raw_parts(ptr, len as usize) };
    let owned = decode_args(input);
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();
    let out = dispatch(op, &args).into_bytes();
    if !out_len.is_null() {
        *out_len = out.len() as u32;
    }
    leak(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(args: &[&str]) -> Vec<u8> {
        let mut b = Vec::new();
        for a in args { b.extend((a.len() as u32).to_le_bytes()); b.extend(a.as_bytes()); }
        b
    }

    #[test]
    fn native_call_returns_the_whole_pointer_and_length() {
        let input = enc(&["SELECT * FROM t WHERE a = 'x' OR 1=1", "sqlite", "x' OR 1=1"]);
        let mut out_len = 0u32;
        unsafe {
            let ptr = wiqa_alloc(input.len() as u32);
            std::ptr::copy_nonoverlapping(input.as_ptr(), ptr, input.len());
            let out = wiqa_call_native(OP_SQL, ptr, input.len() as u32, &mut out_len);
            wiqa_free(ptr, input.len() as u32);
            let text = std::str::from_utf8(std::slice::from_raw_parts(out, out_len as usize)).unwrap().to_owned();
            wiqa_free(out, out_len);
            assert!(text.starts_with("sql-injection	"), "{text}");
        }
    }

    #[test]
    fn wire_round_trip() {
        let args = ["SELECT 1", "", "مرحبا"];
        assert_eq!(decode_args(&enc(&args)), args);
    }

    #[test]
    fn dispatch_ops() {
        let hit = dispatch(OP_SQL, &["SELECT * FROM t WHERE id = 1 OR 1=1", "sqlite", "1 OR 1=1"]);
        assert!(hit.starts_with("sql-injection\tsql.sqlite\t"), "{hit}");
        assert_eq!(dispatch(OP_SQL, &["SELECT * FROM t WHERE id = ?", "sqlite", "1 OR 1=1"]), "");
        assert!(!dispatch(OP_SHELL, &["ping -c 1 x; id", "0", "x; id"]).is_empty());
        assert!(!dispatch(OP_ARGV, &["2", "git", "--upload-pack=x", "--upload-pack=x"]).is_empty());
        assert!(!dispatch(OP_PATH, &["/srv/files/../../etc/passwd", "../../etc/passwd"]).is_empty());
        assert_eq!(dispatch(OP_USER_HOSTS, &["http://10.0.0.1/x", "hi"]), "10.0.0.1");
        assert_eq!(dispatch(OP_CLASSIFY, &["127.0.0.1"]), "loopback");
        assert_eq!(dispatch(OP_SCAN, &["ok", "(a+)+", "<script>"]), "1\tregex\n2\txss");
        assert_eq!(dispatch(99, &["x"]), "");
    }
}
