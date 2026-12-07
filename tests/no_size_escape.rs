//! Padding, decoys and long repetitive input: an attack must still be seen, and the check must stay fast.
use std::time::{Duration, Instant};
use wiqa_engine::{detect, shell, sql};

const FAST: Duration = Duration::from_secs(2);

#[test]
fn sql_attack_behind_a_long_statement_is_seen() {
    let user = "1 OR 1=1";
    let pad = "x".repeat(250_000);
    let q = format!("SELECT * FROM t WHERE note = '{pad}' AND id = {user}");
    assert!(sql::check(&q, &[user], "postgres").is_some());
}

#[test]
fn sql_attack_after_many_harmless_copies_is_seen() {
    let user = "a' OR 'x'='x";
    let safe = user.replace('\'', "''");
    let decoys = (0..50).map(|_| format!("'{safe}'")).collect::<Vec<_>>().join(",");
    let q = format!("SELECT * FROM t WHERE n IN ({decoys}) AND name = '{user}'");
    assert!(sql::check(&q, &[user], "postgres").is_some());
}

#[test]
fn sql_check_of_a_long_repetitive_statement_is_fast() {
    let user = "a".repeat(5_000) + "'";
    let q = format!("SELECT '{}'", "a".repeat(2_000_000));
    let t = Instant::now();
    let _ = sql::check(&q, &[user.as_str()], "postgres");
    assert!(t.elapsed() < FAST, "{:?}", t.elapsed());
}

#[test]
fn shell_attack_behind_a_long_command_is_seen() {
    let user = "x; echo pwned";
    let cmd = format!("echo {} {user}", "y".repeat(50_000));
    assert!(shell::check_shell(&cmd, &[user], false).is_some());
}

#[test]
fn shell_check_of_a_long_repetitive_command_is_fast() {
    let user = "a".repeat(200_000) + ";";
    let cmd = format!("echo {}", "a".repeat(1_000_000));
    let t = Instant::now();
    let _ = shell::check_shell(&cmd, &[user.as_str()], false);
    assert!(t.elapsed() < FAST, "{:?}", t.elapsed());
}

#[test]
fn long_values_are_still_judged() {
    let pad = "a".repeat(30_000);
    assert!(detect::xss_risk(&format!("{pad}<script>x</script>")));
    assert!(detect::regex_risk(&format!("{pad}(a+)+$")));
}

#[test]
fn long_markup_without_a_close_is_fast() {
    let v = "<a".repeat(500_000);
    let t = Instant::now();
    assert!(!detect::xss_risk(&v));
    assert!(t.elapsed() < FAST, "{:?}", t.elapsed());
}
