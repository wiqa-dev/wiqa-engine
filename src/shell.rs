//! Command injection: user text that changes the shape of a shell command.
//! Fires only when a value the user sent appears in the command and is not fully quoted: a shell
//! metacharacter the shell would act on, a quote that ends the quoting, or an option the user slipped in.

use std::collections::HashSet;

use crate::finding::Finding;
use crate::many::{Many, Next};

const POSIX_META: &str = ";|&`$()<>\n\r";
const WINDOWS_META: &str = "&|<>^\n\r%";
const POSIX_OPERATORS: &str = ";|&()<>\n\r";
const WINDOWS_OPERATORS: &str = "&|<>\n\r";

/// One shell word: each character and whether $ ` (or %) would still expand on it.
type Word = Vec<(char, bool)>;

fn posix_words(command: &str) -> Vec<Word> {
    let c: Vec<char> = command.chars().collect();
    let (mut words, mut word, mut in_word, mut quote) = (Vec::new(), Word::new(), false, '\0');
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if quote == '\'' {
            if ch == '\'' { quote = '\0'; } else { word.push((ch, false)); }
        } else if quote == '"' {
            if ch == '"' {
                quote = '\0';
            } else if ch == '\\' && i + 1 < c.len() && "$`\"\\\n".contains(c[i + 1]) {
                i += 1;
                word.push((c[i], false));
            } else {
                word.push((ch, true));
            }
        } else if ch == '\\' && i + 1 < c.len() {
            i += 1;
            if c[i] != '\n' { word.push((c[i], false)); }
            in_word = true;
        } else if ch == '\'' || ch == '"' {
            quote = ch;
            in_word = true;
        } else if ch.is_whitespace() && ch != '\n' && ch != '\r' {
            if in_word { words.push(std::mem::take(&mut word)); }
            in_word = false;
        } else if POSIX_OPERATORS.contains(ch) {
            if in_word { words.push(std::mem::take(&mut word)); }
            words.push(Word::new());
            in_word = false;
        } else {
            word.push((ch, true));
            in_word = true;
        }
        i += 1;
    }
    if in_word { words.push(word); }
    words
}

fn windows_words(command: &str) -> Vec<Word> {
    let c: Vec<char> = command.chars().collect();
    let (mut words, mut word, mut in_word, mut quoted) = (Vec::new(), Word::new(), false, false);
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch == '"' {
            quoted = !quoted;
            in_word = true;
        } else if ch == '%' {
            word.push((ch, true));
            in_word = true;
        } else if quoted {
            word.push((ch, false));
        } else if ch == '^' && i + 1 < c.len() {
            i += 1;
            word.push((c[i], false));
            in_word = true;
        } else if ch.is_whitespace() && ch != '\n' && ch != '\r' {
            if in_word { words.push(std::mem::take(&mut word)); }
            in_word = false;
        } else if WINDOWS_OPERATORS.contains(ch) {
            if in_word { words.push(std::mem::take(&mut word)); }
            words.push(Word::new());
            in_word = false;
        } else {
            word.push((ch, false));
            in_word = true;
        }
        i += 1;
    }
    if in_word { words.push(word); }
    words
}

/// %NAME% (cmd expands it); a lone % ("50%") is just text.
fn has_windows_variable(user: &str) -> bool {
    let c: Vec<char> = user.chars().collect();
    for (i, &ch) in c.iter().enumerate() {
        if ch != '%' { continue; }
        let mut j = i + 1;
        while j < c.len() && c[j] != '%' && !c[j].is_whitespace() { j += 1; }
        if j > i + 1 && j < c.len() && c[j] == '%' { return true; }
    }
    false
}

/// None when there are too many to count. For each value: how often the command holds it, and how often it does so inside one word, with nothing in it the shell expands.
fn occurrences(command: &str, words: &[Word], users: &[&str], windows: bool) -> Option<Vec<(usize, usize)>> {
    let many = Many::new(users);
    let (mut counts, mut free_from) = (vec![(0, 0); users.len()], vec![0; users.len()]);
    let counted = many.search(command.as_bytes(), |index, start| {
        if start >= free_from[index] { counts[index].0 += 1; free_from[index] = start + users[index].len(); }
        Next::All
    });
    if !counted { return None; }
    // on Windows a % is only text unless it opens a %NAME%
    let expands: Vec<bool> = users.iter().map(|u| !windows || has_windows_variable(u)).collect();
    let active = if windows { "%" } else { "$`" };
    for word in words {
        // live[i] = how many characters before byte i the shell would expand; a match is safe when none fall in it
        let (mut text, mut live) = (String::with_capacity(word.len()), vec![0usize]);
        for &(ch, expandable) in word {
            text.push(ch);
            live.resize(text.len() + 1, live[live.len() - 1] + usize::from(expandable && active.contains(ch)));
        }
        let counted = many.search(text.as_bytes(), |index, start| {
            if !expands[index] || live[start + users[index].len()] == live[start] { counts[index].1 += 1; }
            Next::All
        });
        if !counted { return None; }
    }
    Some(counts)
}

fn has_meta(user: &str, windows: bool) -> bool {
    let meta = if windows { WINDOWS_META } else { POSIX_META };
    user.chars().any(|c| meta.contains(c) || c == '\'' || c == '"')
}

/// -o, --upload-pack=x. ASCII only: an Arabic aside like "-ببساطة-" or a bare "--" is not an option.
pub fn looks_like_option(value: &str) -> bool {
    let rest = value.strip_prefix("--").or_else(|| value.strip_prefix('-'));
    let Some(rest) = rest else { return false };
    let name = rest.split('=').next().unwrap_or("");
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

fn option_words(user: &str) -> Vec<&str> {
    user.split_whitespace().filter(|w| looks_like_option(w)).collect()
}

fn describe(user: &str) -> &'static str {
    for (marker, label) in [(";", "command-chaining"), ("&&", "command-chaining"), ("||", "command-chaining"),
                            ("|", "pipe"), ("`", "substitution"), ("$(", "substitution"), ("$", "variable"),
                            (">", "redirect"), ("<", "redirect"), ("\n", "newline"), ("&", "background"),
                            ("'", "quote-breakout"), ("\"", "quote-breakout")] {
        if user.contains(marker) { return label; }
    }
    "structure-change"
}

/// A command line run through a shell (sh -c, or cmd.exe when `windows`).
pub fn check_shell(command: &str, users: &[&str], windows: bool) -> Option<Finding> {
    let users: Vec<&str> = users.iter().copied()
        .filter(|u| u.len() <= command.len() && (has_meta(u, windows) || !option_words(u).is_empty())).collect();
    if users.is_empty() { return None; }
    let words = if windows { windows_words(command) } else { posix_words(command) };
    let Some(counts) = occurrences(command, &words, &users, windows) else {
        return Some(Finding::new("command-injection", "shell", "structure-change"));
    };
    // after a bare -- nothing is an option any more
    let given: HashSet<String> = words.iter().map(|w| w.iter().map(|p| p.0).collect()).take_while(|w: &String| w != "--").collect();
    for (user, (held, safe)) in users.iter().zip(counts) {
        if held == 0 { continue; }
        if has_meta(user, windows) && safe < held {
            return Some(Finding::new("command-injection", "shell", describe(user)));
        }
        if option_words(user).iter().any(|option| given.contains(*option)) {
            return Some(Finding::new("command-injection", "shell", "option-injection"));
        }
    }
    None
}

/// No shell: arguments are data, except an option the user slipped in (git --upload-pack=..., -o file).
/// The program itself (argv[0]) is not checked.
pub fn check_argv(argv: &[&str], users: &[&str]) -> Option<Finding> {
    let options: HashSet<&str> = argv.iter().skip(1).copied().take_while(|arg| *arg != "--").filter(|arg| looks_like_option(arg)).collect();
    if options.is_empty() || !users.iter().any(|user| options.contains(user)) { return None; }
    Some(Finding::new("command-injection", "exec", "option-injection"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_variants_are_caught() {
        for user in ["8.8.8.8; id", "8.8.8.8 && id", "8.8.8.8 || id", "8.8.8.8 | id", "8.8.8.8\nid", "$(id)",
                     "`id`", "8.8.8.8;id", "x > /tmp/out", "a.png -write /tmp/x"] {
            let command = format!("ping -c 1 {user}");
            assert!(check_shell(&command, &[user], false).is_some(), "{user:?}");
        }
    }

    #[test]
    fn plain_and_quoted_values_pass() {
        for user in ["example.com", "8.8.8.8", "my-host_01", "عربي", "-ببساطة-"] {
            assert!(check_shell(&format!("ping -c 1 {user}"), &[user], false).is_none(), "{user}");
        }
        assert!(check_shell("echo 'hello; world'", &["hello; world"], false).is_none());
        assert!(check_shell("echo 'it'\"'\"'s; fine'", &["it's; fine"], false).is_none());
    }

    #[test]
    fn quote_breakout_is_caught() {
        let user = "x'; id; echo '";
        assert!(check_shell(&format!("echo '{user}'"), &[user], false).is_some());
    }

    #[test]
    fn thousands_of_values_do_not_make_it_slow() {
        let values: Vec<String> = (0..20_000).map(|n| format!("v;{n}")).collect();
        let users: Vec<&str> = values.iter().map(String::as_str).collect();
        let command = format!("echo '{}'", values.join("' '"));
        let started = std::time::Instant::now();
        assert!(check_shell(&command, &users, false).is_none());
        assert!(check_shell(&format!("{command} v;19999"), &users, false).is_some());
        assert!(started.elapsed().as_millis() < 3000, "{:?}", started.elapsed());
    }

    #[test]
    fn windows_rules() {
        assert!(check_shell("ping 8.8.8.8 & whoami", &["8.8.8.8 & whoami"], true).is_some());
        assert!(check_shell("echo \"50% off\"", &["50% off"], true).is_none());
        assert!(check_shell("echo \"%PATH%\"", &["%PATH%"], true).is_some());
    }

    #[test]
    fn argv_options() {
        assert!(check_argv(&["git", "clone", "--upload-pack=touch /tmp/x", "repo"], &["--upload-pack=touch /tmp/x"]).is_some());
        assert!(check_argv(&["git", "log", "--", "--oneline"], &["--oneline"]).is_none());
        assert!(check_argv(&["grep", "hello", "file"], &["hello"]).is_none());
    }
}
