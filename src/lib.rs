//! Wiqa engine: the structural checks shared by every Wiqa library that sits on Rust.
//! Pure functions, no I/O. The host (Node via WebAssembly) collects what the user sent,
//! hooks the dangerous calls, and asks the engine whether user input changed their shape.

pub mod decode;
pub mod detect;
pub mod finding;
pub mod path;
pub mod shell;
pub mod sql;
pub mod ssrf;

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
        _ => String::new(),
    }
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
