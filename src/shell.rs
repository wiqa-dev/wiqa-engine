//! Command injection: user text that changes the shape of a shell command.
//! Fires only when a value the user sent appears in the command and is not fully quoted: a shell
//! metacharacter the shell would act on, a quote that ends the quoting, or an option the user slipped in.

use crate::finding::{count, overlapping, Finding};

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

fn safe_occurrences(words: &[Word], user: &str, windows: bool) -> usize {
    let active: &str = if windows { if has_windows_variable(user) { "%" } else { "" } } else { "$`" };
    let needle: Vec<char> = user.chars().collect();
    let mut total = 0;
    for word in words {
        if needle.is_empty() || word.len() < needle.len() { continue; }
        let chars: Vec<char> = word.iter().map(|p| p.0).collect();
        // live[i] = how many characters before i the shell would expand; a match is safe when none fall in it
        let mut live = Vec::with_capacity(word.len() + 1);
        live.push(0usize);
        for &(ch, expandable) in word.iter() {
            live.push(live[live.len() - 1] + usize::from(expandable && active.contains(ch)));
        }
        total += overlapping(&chars, &needle).into_iter()
            .filter(|&start| live[start + needle.len()] == live[start])
            .count();
    }
    total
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

fn option_slipped_in(words: &[Word], user: &str) -> bool {
    let options = option_words(user);
    if options.is_empty() { return false; }
    for word in words {
        let value: String = word.iter().map(|p| p.0).collect();
        if value == "--" { return false; }
        if options.contains(&value.as_str()) { return true; }
    }
    false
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
    let mut words: Option<Vec<Word>> = None;
    for user in users {
        if user.is_empty() || !(has_meta(user, windows) || !option_words(user).is_empty()) { continue; }
        let raw = count(command, user);
        if raw == 0 { continue; }
        let w = words.get_or_insert_with(|| if windows { windows_words(command) } else { posix_words(command) });
        if has_meta(user, windows) && safe_occurrences(w, user, windows) < raw {
            return Some(Finding::new("command-injection", "shell", describe(user)));
        }
        if option_slipped_in(w, user) {
            return Some(Finding::new("command-injection", "shell", "option-injection"));
        }
    }
    None
}

/// No shell: arguments are data, except an option the user slipped in (git --upload-pack=..., -o file).
/// The program itself (argv[0]) is not checked.
pub fn check_argv(argv: &[&str], users: &[&str]) -> Option<Finding> {
    for arg in argv.iter().skip(1) {
        if *arg == "--" { break; }
        if looks_like_option(arg) && users.contains(arg) {
            return Some(Finding::new("command-injection", "exec", "option-injection"));
        }
    }
    None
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
