//! Whatever an app made of a text and put into a statement: the quick answer never says no to what the whole check finds.
use wiqa_engine::{forms, glance, sql};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 3) as usize
    }
    fn of<'a, T>(&mut self, list: &'a [T]) -> &'a T { &list[self.next() % list.len()] }
}

const BITS: &[&str] = &[
    "or", "and", "xor", "having", "union", "select", "waitfor", "delay", "case", "when", "then", "sleep(", "substring (", "user(", "not", "in", "is", "like",
    "between", "order", "from", "color", "android", "a", "id", "x", "1", "0", "42", "=", "<", ">", "(", ")", "'", "\"", "`", "''", "'1'", ";", "--", "#", "/*", "*/", "||", "$$",
    " ", " ", " ", " ", "  ", "\t", "\n", ",", ".", ":", "@", "%", "_", "-", "+", "\\", "\\'", "&", "|", "?", "$1", "<b>", "</b>", "<i", ">", "%27", "%2527", "%20", "%4f", "&#39;", "&#x27;",
    "&quot;", "&amp;#39;", "\u{e9}", "\u{c9}", "\u{130}", "\u{131}", "\u{17f}", "\u{212a}", "\u{df}", "\u{fb01}", "\u{661}", "\u{6f1}", "\u{ff07}", "\u{ff1d}", "\u{ff0d}", "\u{2019}", "\u{201c}",
    "\u{2014}", "\u{a0}", "\u{3000}", "\u{640}", "\u{64e}", "\u{200b}", "\u{623}", "\u{649}", "\u{629}", "\u{645}\u{62d}", "OR", "SELECT", "\u{1}", "\u{fffd}", "s\u{301}",
];
const STATEMENTS: &[(&str, &str)] = &[
    ("select * from t where a = ", ""), ("select * from t where a = '", "'"), ("select * from t where a = ", " or b = ?"), ("select \"a\" from \"t\" where \"a\" = ", " limit 10"),
    ("select * from `t` where a = 1", " and b in (1, 2)"), ("insert into t (a, b) values (", ", 2)"), ("select color", "der from t where x = 5"), ("", ""), ("select 1 fr", "; "),
];

fn compare(seed: u64, texts: usize) -> (usize, usize) {
    let mut rng = Rng(seed);
    let (mut in_statement, mut no) = (0, 0);
    for _ in 0..texts {
        let text: String = (0..1 + rng.next() % 9).map(|_| *rng.of(BITS)).collect();
        let mut made = Vec::new();
        forms::each(&[&text], false, 10_000, |form| made.push(form.to_ascii_lowercase()));
        let essence = glance::essence(&[&text]);
        for _ in 0..12 {
            let (before, behind) = rng.of(STATEMENTS);
            let form = if made.is_empty() { String::new() } else if rng.next() % 5 == 0 { (*rng.of(BITS)).to_string() } else { rng.of(&made).clone() };
            let statement = format!("{before}{form}{behind}").to_ascii_lowercase();
            let maybe = glance::cores(&statement).iter().any(|core| essence.contains(core.as_str()));
            let stands = made.iter().find(|form| forms::attacks_sql(form) && statement.contains(form.as_str()));
            in_statement += usize::from(stands.is_some());
            if maybe { continue; }
            no += 1;
            assert!(stands.is_none(), "seed {seed}: {text:?} made {stands:?} in {statement:?}: {:?} not in {essence:?}", glance::cores(&statement));
            for dialect in ["mysql", "postgresql", "sqlite"] {
                assert!(sql::check_rewritten(&statement, &[&text], dialect).is_none(), "seed {seed}: {text:?} in {statement:?}");
            }
        }
    }
    (in_statement, no)
}

#[test]
fn the_quick_no_is_never_wrong() {
    let texts = std::env::var("GLANCE_TEXTS").ok().and_then(|n| n.parse().ok()).unwrap_or(20_000);
    let from = std::env::var("GLANCE_SEED").ok().and_then(|n| n.parse().ok()).unwrap_or(1u64);
    let threads: Vec<_> = (0..4).map(|n| std::thread::spawn(move || compare(from * 1_000_003 + n * 7919, texts))).collect();
    let (mut stood, mut no) = (0, 0);
    for thread in threads {
        let (s, n) = thread.join().unwrap();
        stood += s;
        no += n;
    }
    println!("{} statements, {stood} with a form that may be an attack, {no} times a certain no", texts * 48);
    assert!(stood > texts && no > texts, "the comparison compares nothing: {stood} {no}");
}
