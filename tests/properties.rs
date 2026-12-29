use std::hint::black_box;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};
use wiqa_engine::{decode, detect, finding, markup, multipart, path, record, shell, sql, ssrf, template, upload};
use wiqa_engine::*;

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self { Self(seed.max(1)) }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn usize(&mut self, end: usize) -> usize { (self.next() as usize) % end }
    fn byte(&mut self) -> u8 { self.next() as u8 }
}

fn run(seed: u64, name: &str, f: impl FnOnce()) {
    let result = catch_unwind(AssertUnwindSafe(f));
    assert!(result.is_ok(), "{name} failed with seed {seed:#018x}: {:?}", result.err());
}

fn random_bytes(rng: &mut Rng, max: usize) -> Vec<u8> {
    (0..rng.usize(max + 1)).map(|_| rng.byte()).collect()
}

fn random_unicode(rng: &mut Rng, max: usize) -> String {
    const EXTRA: &[char] = &['\u{627}', '\u{644}', '\u{645}', '\u{639}', '\u{631}', '\u{628}', '\u{64a}', '\u{621}', '\u{6f22}', '\u{5b57}', '\u{e9}', '\u{df}', '\u{301}', '\u{1f642}', '\u{200f}', '\u{a0}', '<', '\'', '%', '\0'];
    let mut out = String::new();
    for _ in 0..rng.usize(max + 1) {
        if rng.usize(3) == 0 {
            out.push(EXTRA[rng.usize(EXTRA.len())]);
        } else {
            let mut n = (rng.next() % 0x110000) as u32;
            if (0xd800..=0xdfff).contains(&n) { n = 0xfffd; }
            out.push(char::from_u32(n).unwrap_or('\u{fffd}'));
        }
    }
    out
}

fn wire(args: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for arg in args {
        out.extend((arg.len() as u32).to_le_bytes());
        out.extend(arg.as_bytes());
    }
    out
}

fn exercise_public_api(text: &str, bytes: &[u8], rng: &mut Rng) {
    let users = [text, "x", "", "\u{639}\u{631}\u{628}\u{64a}"];
    let suspects = path::suspects(&users);
    let hosts = ssrf::user_hosts(&users);

    let _ = decode::unquote(text);
    let _ = decode::html_unescape(text);
    let _ = detect::regex_risk(text);
    let _ = detect::xss_risk(text);
    let _ = finding::Finding::new("test", text, "test");
    let _ = finding::count(text, "x");
    let _ = finding::find_all(text, "x");
    let _ = finding::overlapping(bytes, b"xx");
    let _ = finding::is_word_char(rng.byte() as char);
    let _ = markup::is_space(rng.next() as u32);
    let mut mark = markup::Markup::new();
    let _ = mark.idle();
    for ch in text.chars() { let _ = mark.feed(ch as u32); }
    let _ = mark.feed(rng.next() as u32);
    let _ = mark.finish();

    let _ = multipart::boundary_of(text);
    let mut mp = multipart::Multipart::new(text);
    let _ = mp.push(bytes);
    let _ = mp.finish();
    let mut mp = multipart::Multipart::of(text);
    let _ = mp.push(bytes);
    let _ = mp.finish();

    let _ = path::suspects(&users);
    let _ = path::check(text, &suspects);
    let _ = record::plain(text);
    for record in record::of(text, "sqlite", "t") { let _ = record::encode(&record); }
    let _ = shell::looks_like_option(text);
    let _ = shell::check_shell(text, &users, false);
    let _ = shell::check_shell(text, &users, true);
    let _ = shell::check_argv(&users, &users);
    let _ = sql::meaningful(text);
    let _ = sql::tokenize(text, "postgresql");
    let _ = sql::tokenize(text, "mysql");
    let _ = sql::check(text, &users, "sqlite");
    let _ = ssrf::user_hosts(&users);
    let _ = ssrf::classify(text);
    let _ = ssrf::check(text, &[text], &hosts);
    let _ = template::check(text, &users, "jinja");
    let mut file = upload::FileScan::new(text, "text/plain");
    let other = upload::FileScan::new(text, "text/plain");
    let _ = file.same_rules(&other);
    let _ = file.push(bytes);
    let _ = file.finish();
    let _ = upload::check(text, "text/plain", bytes);

    let _ = decode_args(bytes);
    for op in 0..=15 {
        let _ = dispatch(op, &users);
    }
}

fn edited(rng: &mut Rng, source: &str) -> String {
    let mut chars: Vec<char> = source.chars().collect();
    let at = rng.usize(chars.len() + 1);
    match rng.usize(3) {
        0 => chars.insert(at, ['\'', '/', '%', '\u{639}', '\n'][rng.usize(5)]),
        1 if !chars.is_empty() => { chars.remove(at.min(chars.len() - 1)); }
        _ if !chars.is_empty() => { let index = at.min(chars.len() - 1); chars[index] = ['<', ' ', '\\', '\u{6f22}'][rng.usize(4)]; },
        _ => chars.push('x'),
    }
    chars.into_iter().collect()
}

#[test]
fn public_operations_do_not_panic_on_hostile_text() {
    for seed in [0x1a2b_3c4d, 0x9876_5432_10, 0xdead_beef, 0x1234_5678_9abc_def0] {
        let mut rng = Rng::new(seed);
        for case in 0..400 {
            let bytes = random_bytes(&mut rng, 96);
            let lossy = String::from_utf8_lossy(&bytes).into_owned();
            run(seed, &format!("random bytes case {case}"), || exercise_public_api(&lossy, &bytes, &mut rng));

            let unicode = random_unicode(&mut rng, 48);
            run(seed, &format!("random Unicode case {case}"), || exercise_public_api(&unicode, unicode.as_bytes(), &mut rng));

            let half = ["'", "\"", "%", "&#x", "<scr", "${", "{{", "--", "/*", "<?", "\\u", "\u{639}", "\u{6f22}"];
            let odd = half[rng.usize(half.len())];
            run(seed, &format!("half token case {case}"), || exercise_public_api(odd, odd.as_bytes(), &mut rng));

            let base = [
                "SELECT * FROM t WHERE name = 'ordinary'", "echo 'ordinary text'", "/srv/uploads/report.txt",
                "https://example.test/a", "<svg><title>ordinary</title></svg>", "Hello {{ name }}",
                "--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nvalue\r\n--B--\r\n",
            ][case % 7];
            let changed = edited(&mut rng, base);
            run(seed, &format!("edited valid input case {case}"), || exercise_public_api(&changed, changed.as_bytes(), &mut rng));
        }

        let deep = format!("SELECT * FROM t WHERE {}id = 1{}", "(".repeat(128), ")".repeat(128));
        run(seed, "deep nesting", || exercise_public_api(&deep, deep.as_bytes(), &mut rng));
        let mut huge = u32::MAX.to_le_bytes().to_vec();
        huge.extend_from_slice(b"short");
        run(seed, "huge wire length", || {
            let _ = decode_args(&huge);
            exercise_public_api("4294967295", &huge, &mut rng);
        });
    }
}

fn multipart_events(body: &[u8], cuts: &[usize]) -> Vec<multipart::Event> {
    let mut scan = multipart::Multipart::of("multipart/form-data; boundary=PX-123");
    let mut events = Vec::new();
    let mut from = 0;
    for &to in cuts {
        events.extend(scan.push(&body[from..to]));
        from = to;
    }
    events.extend(scan.push(&body[from..]));
    events.extend(scan.finish());
    events
}

fn every_single_cut(body: &[u8], seed: u64, name: &str) -> Vec<multipart::Event> {
    let whole = multipart_events(body, &[]);
    for cut in 0..=body.len() {
        let got = multipart_events(body, &[cut]);
        assert_eq!(got, whole, "{name} split at byte {cut}, seed {seed:#018x}");
    }
    let mut rng = Rng::new(seed);
    for _ in 0..400 {
        let mut cuts = Vec::new();
        let mut at = 0;
        while at < body.len() {
            at = (at + 1 + rng.usize(17)).min(body.len());
            cuts.push(at);
        }
        assert_eq!(multipart_events(body, &cuts), whole, "{name} cuts {cuts:?}, seed {seed:#018x}");
    }
    let cuts: Vec<_> = (0..=body.len()).collect();
    assert_eq!(multipart_events(body, &cuts), whole, "{name} byte chunks, seed {seed:#018x}");
    whole
}

fn file_result(name: &str, kind: &str, body: &[u8], cut: Option<usize>) -> Option<&'static str> {
    let mut scan = upload::FileScan::new(name, kind);
    if let Some(cut) = cut {
        let first = scan.push(&body[..cut]);
        let second = scan.push(&body[cut..]);
        let last = scan.finish();
        first.or(second).or(last)
    } else {
        let first = scan.push(body);
        let last = scan.finish();
        first.or(last)
    }
}

#[test]
fn upload_results_ignore_every_byte_split() {
    let seed = 0x51_117_10ad;
    let body = concat!(
        "--PX-123\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n",
        "Arabic \u{645}\u{631}\u{62d}\u{628}\u{627} and emoji \u{1f642}\r\n--PX-123\r\n",
        "Content-Disposition: form-data; name=\"note\"\r\n\r\n",
        "two\r\n--PX-123\r\n",
        "Content-Disposition: form-data; name=\"photo\"; filename=\"pic.png\"\r\n",
        "Content-Type: image/png\r\n\r\nPNG data\r\n--PX-123--\r\n"
    );
    let events = every_single_cut(body.as_bytes(), seed, "multipart fields and file");
    assert!(events.iter().any(|e| matches!(e, multipart::Event::Field { name, value } if name == "title" && value.contains('\u{1f642}'))), "seed {seed:#018x}");
    assert!(events.iter().any(|e| matches!(e, multipart::Event::File { field, name } if field == "photo" && name == "pic.png")), "seed {seed:#018x}");

    for (name, kind, text, little) in [
        ("a.svg", "image/svg+xml", "<svg onload=x>\u{645}\u{631}\u{62d}\u{628}\u{627}</svg>", true),
        ("a.svg", "image/svg+xml", "<svg onload=x>\u{1f642}</svg>", false),
    ] {
        let mut bytes = if little { vec![0xff, 0xfe] } else { vec![0xfe, 0xff] };
        bytes.extend(text.encode_utf16().flat_map(|u| if little { u.to_le_bytes() } else { u.to_be_bytes() }));
        let expected = upload::check(name, kind, &bytes);
        for cut in 0..=bytes.len() {
            assert_eq!(file_result(name, kind, &bytes, Some(cut)), expected,
                "UTF-16 file split at byte {cut}, seed {seed:#018x}");
        }
        assert_eq!(expected, Some("active-svg"), "seed {seed:#018x}");
    }

    let body = concat!(
        "--PX-123\r\nContent-Disposition: form-data; name=\"page\"; filename=\"a.html\"\r\n",
        "Content-Type: text/html\r\n\r\n<html><script>x</script>\r\n--PX-123--\r\n"
    );
    let events = every_single_cut(body.as_bytes(), seed, "multipart active file");
    assert!(events.iter().any(|e| matches!(e, multipart::Event::Finding { field, .. } if field == "page")), "seed {seed:#018x}");
}

#[test]
fn quoted_sql_values_and_plain_language_text_are_safe() {
    let seeds = [0xfeed_1, 0xfeed_2, 0xfeed_3];
    for seed in seeds {
        let mut rng = Rng::new(seed);
        for _ in 0..1500 {
            let mut value = random_unicode(&mut rng, 32);
            if value.is_empty() { value.push('x'); }
            if value.trim_matches(['\'', ' ']).is_empty() { continue; } // a lone quote is also the statement's own: the libraries settle it
            let escaped = value.replace('\'', "''");
            let query = format!("SELECT * FROM notes WHERE body = '{escaped}'");
            assert!(sql::check(&query, &[&value], "sqlite").is_none(),
                "quoted value {value:?}, seed {seed:#018x}");
            assert!(sql::check(&query, &[&value], "mysql").is_none(),
                "quoted MySQL value {value:?}, seed {seed:#018x}");
        }
    }
    for sign in ["*", "=", ",", "(", ")", "<", ">", "+", "%", "&"] {
        assert!(sql::check("SELECT a, (b + 1) FROM t WHERE c = 'x' AND d <> 2 AND e LIKE '%' AND f & 1 AND g < 3 AND h * 2 > 1", &[sign], "mysql").is_none(), "{sign}");
    }
    for value in [
        "Hello, this is a normal note.", "A short English sentence with 123 numbers.",
        "\u{645}\u{631}\u{62d}\u{628}\u{627}\u{60c} \u{647}\u{630}\u{627} \u{646}\u{635} \u{639}\u{631}\u{628}\u{64a} \u{639}\u{627}\u{62f}\u{64a}.", "\u{627}\u{644}\u{637}\u{642}\u{633} \u{62c}\u{645}\u{64a}\u{644} \u{627}\u{644}\u{64a}\u{648}\u{645}.", "Mix \u{639}\u{631}\u{628}\u{64a} and English text.",
    ] {
        let query = format!("SELECT * FROM notes WHERE body = '{value}'");
        assert!(sql::check(&query, &[value], "postgres").is_none(), "{value}");
        assert!(shell::check_shell(&format!("echo '{value}'"), &[value], false).is_none(), "{value}");
        assert!(!detect::xss_risk(value), "{value}");
        assert!(template::check(&format!("Hello {{ {{ name }} }} {value}"), &[value], "jinja").is_none(), "{value}");
    }
}

fn mixed_case(rng: &mut Rng, s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphabetic() && rng.usize(2) == 0 { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() }).collect()
}

#[test]
fn a_word_in_the_name_of_a_place_for_a_value_is_no_sql_attack() {
    for (user, query) in [("order", "SELECT * FROM o WHERE id = :order_id"), ("from", "SELECT * FROM o WHERE d > :from AND d < :to"),
        ("group", "SELECT * FROM o WHERE g = %(group)s")] {
        assert!(sql::check(query, &[user], "mysql").is_none(), "{user} in {query}");
    }
    for (user, query) in [(":order", "SELECT * FROM o WHERE id = :order_id"), ("order_id OR 1=1", "SELECT * FROM o WHERE id = :order_id OR 1=1")] {
        assert!(sql::check(query, &[user], "mysql").is_some(), "{user} in {query}");
    }
}

#[test]
fn sql_attacks_survive_case_and_ignored_comments() {
    let seeds = [0xabc_123, 0xabc_456, 0xabc_789];
    for seed in seeds {
        let mut rng = Rng::new(seed);
        for _ in 0..400 {
            let keyword = mixed_case(&mut rng, "OR");
            let gap = [" ", "\t", "\n", "/**/", "/* harmless */"][rng.usize(5)];
            let attack = format!("1{gap}{keyword}{gap}1=1");
            let query = format!("SELECT * FROM t WHERE id = {attack}");
            assert!(sql::check(&query, &[&attack], "postgres").is_some(),
                "attack {attack:?}, seed {seed:#018x}");
        }
    }
    assert!(detect::xss_risk("<sCrIpT>x</sCrIpT>"));
    assert!(detect::xss_risk("&#x3c;ScRiPt&#x3e;"));
    assert!(shell::check_shell("echo ok; id", &["ok; id"], false).is_some());
    assert!(path::check("/app/../secret", &path::suspects(&["../secret"])).is_some());
}

fn timed(f: impl FnOnce()) -> Duration {
    let start = Instant::now();
    f();
    start.elapsed()
}

fn growth(seed: u64, name: &str, small: impl FnOnce(), large: impl FnOnce()) {
    let a = timed(|| black_box(small()));
    let b = timed(|| black_box(large()));
    assert!(b <= a.saturating_mul(12) + Duration::from_millis(40),
        "{name} grew too quickly: n={a:?}, 4n={b:?}, seed {seed:#018x}");
}

#[test]
fn hostile_inputs_scale_with_size() {
    let seed = 0x117_4e57;
    let n = 20_000;
    let sizes = [n, n * 4];
    let repeated = |size: usize, unit: &str| unit.repeat(size);
    let sql_args = |size: usize| {
        let q = format!("SELECT '{}'", repeated(size, "OR "));
        vec![q, "sqlite".to_string(), "OR".to_string()]
    };
    growth(seed, "dispatch SQL", || { let a = sql_args(sizes[0]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_SQL, &r); },
        || { let a = sql_args(sizes[1]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_SQL, &r); });

    let shell_args = |size: usize| {
        let user = "$".repeat(size);
        vec![format!("echo '{user}'"), "0".into(), user]
    };
    growth(seed, "dispatch shell", || { let a = shell_args(sizes[0]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_SHELL, &r); },
        || { let a = shell_args(sizes[1]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_SHELL, &r); });

    let argv_args = |size: usize| { let opt = format!("--{}", "a".repeat(size)); vec!["2".into(), "git".into(), opt.clone(), opt] };
    growth(seed, "dispatch argv", || { let a = argv_args(sizes[0]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_ARGV, &r); },
        || { let a = argv_args(sizes[1]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_ARGV, &r); });

    let path_args = |size: usize| { let value = format!("../{}", "a/".repeat(size)); vec![value.clone(), value] };
    growth(seed, "dispatch path", || { let a = path_args(sizes[0]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_PATH, &r); },
        || { let a = path_args(sizes[1]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_PATH, &r); });

    let host_args = |size: usize| vec![format!("http://{}@127.0.0.1/", "a".repeat(size))];
    growth(seed, "dispatch user hosts", || { let a = host_args(sizes[0]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_USER_HOSTS, &r); },
        || { let a = host_args(sizes[1]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_USER_HOSTS, &r); });

    let address_args = |size: usize| vec!["8".repeat(size)];
    growth(seed, "dispatch classify", || { let a = address_args(sizes[0]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_CLASSIFY, &r); },
        || { let a = address_args(sizes[1]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_CLASSIFY, &r); });

    for op in [OP_REGEX, OP_XSS, OP_SCAN] {
        growth(seed, &format!("dispatch value operation {op}"),
            || { let a = vec!["<".repeat(sizes[0])]; let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(op, &r); },
            || { let a = vec!["<".repeat(sizes[1])]; let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(op, &r); });
    }

    let record_args = |size: usize| vec![format!("SELECT * FROM t WHERE id = 1 AND {}", "x = 2 AND ".repeat(size)), "sqlite".into(), "t".into()];
    growth(seed, "dispatch record", || { let a = record_args(sizes[0]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_RECORD, &r); },
        || { let a = record_args(sizes[1]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_RECORD, &r); });

    let template_args = |size: usize| vec!["a+b".repeat(size), "jinja".into(), "a+b".into()];
    growth(seed, "dispatch template", || { let a = template_args(sizes[0]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_TEMPLATE, &r); },
        || { let a = template_args(sizes[1]); let r: Vec<&str> = a.iter().map(String::as_str).collect(); dispatch(OP_TEMPLATE, &r); });

    let field_body = |size: usize| format!("--PX-123\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n{}\r\n--PX-123--\r\n", "a".repeat(size));
    growth(seed, "multipart field scan", || { let b = field_body(sizes[0]); multipart_events(b.as_bytes(), &[]); },
        || { let b = field_body(sizes[1]); multipart_events(b.as_bytes(), &[]); });

    let file_body = |size: usize| vec![b'a'; size];
    growth(seed, "streaming file scan", || { let b = file_body(sizes[0]); let _ = upload::check("a.svg", "image/svg+xml", &b); },
        || { let b = file_body(sizes[1]); let _ = upload::check("a.svg", "image/svg+xml", &b); });
}

#[test]
fn public_ffi_entry_points_accept_valid_buffers() {
    let args = wire(&["file", "upload", "a.txt", "text/plain"]);
    unsafe {
        let ptr = wiqa_alloc(args.len() as u32);
        std::ptr::copy_nonoverlapping(args.as_ptr(), ptr, args.len());
        let scan = wiqa_scan_new(ptr, args.len() as u32);
        wiqa_free(ptr, args.len() as u32);
        assert!(!scan.is_null());
        let mut out_len = 99;
        let out = wiqa_scan_step(scan, b"plain".as_ptr(), 5, 0, &mut out_len);
        assert_eq!(out_len, 0);
        wiqa_free(out, out_len);
        let out = wiqa_scan_step(scan, std::ptr::null(), 0, 1, &mut out_len);
        wiqa_free(out, out_len);
        wiqa_scan_free(scan);

        let args = wire(&["8.8.8.8"]);
        let ptr = wiqa_alloc(args.len() as u32);
        std::ptr::copy_nonoverlapping(args.as_ptr(), ptr, args.len());
        let out = wiqa_call_native(OP_CLASSIFY, ptr, args.len() as u32, &mut out_len);
        wiqa_free(ptr, args.len() as u32);
        assert_eq!(std::slice::from_raw_parts(out, out_len as usize), b"");
        wiqa_free(out, out_len);

        #[cfg(target_arch = "wasm32")]
        {
            let input = wire(&["8.8.8.8"]);
            let packed = wiqa_call(OP_CLASSIFY, input.as_ptr(), input.len() as u32);
            wiqa_free((packed >> 32) as usize as *mut u8, packed as u32);
        }
    }
}
