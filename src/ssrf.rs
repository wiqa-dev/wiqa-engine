//! SSRF: a host from the user that makes the server connect inside its own network.
//! The caller resolves the name and passes the addresses; what they resolve to decides, so spellings like
//! 2130706433, 0x7f.1 or a public name pointing at 127.0.0.1 are caught the same way.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::finding::Finding;

fn clean(host: &str) -> String {
    host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_lowercase()
}

/// 127.1, 2130706433, 0x7f.0.0.1, 0177.0.0.1: numbers a resolver or a URL parser turns into an address.
fn number_address(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut address: u64 = 0;
    for (i, part) in parts.iter().enumerate() {
        let number = match part.strip_prefix("0x") {
            Some("") => 0,
            Some(hex) => u64::from_str_radix(hex, 16).ok()?,
            None if part.len() > 1 && part.starts_with('0') => u64::from_str_radix(part, 8).ok()?,
            None => part.parse().ok()?,
        };
        // the last number fills whatever bytes are left
        let bytes = if i + 1 == parts.len() { 4 - i } else { 1 };
        if number >= 1 << (8 * bytes) {
            return None;
        }
        address = (address << (8 * bytes)) | number;
    }
    Some(Ipv4Addr::from(address as u32))
}

fn percent_decoded(host: &str) -> String {
    let bytes = host.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| (*b as char).to_digit(16));
        match (bytes[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(high), Some(low)) => { out.push((high * 16 + low) as u8); i += 3; }
            (byte, ..) => { out.push(byte); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The host and what is known of its shape, from "user:password@host:port/path".
struct Authority { host: String, user: bool, port: bool, rest: bool }

/// `in_text`: the URL stands in a sentence, so a space ends it. (On its own, "http://a b@10.0.0.1/" is valid.)
fn authority(text: &str, in_text: bool) -> Authority {
    // browsers and fetch() read "\" as "/"
    let end = text.find(|c: char| "/\\?#".contains(c) || (in_text && c.is_whitespace())).unwrap_or(text.len());
    let rest = end < text.len();
    let (user, place) = match text[..end].rsplit_once('@') {
        Some((_, place)) => (true, place),
        None => (false, &text[..end]),
    };
    let (host, after) = match place.strip_prefix('[').and_then(|p| p.split_once(']')) {
        Some((inner, after)) => (inner, after),
        // an IPv6 address without brackets has more than one colon
        None if place.matches(':').count() > 1 && place.parse::<Ipv6Addr>().is_ok() => (place, ""),
        None => match place.find([':', '"', '\'', '<', '>', '(', ')', ',', ';', '`', '|', '{', '}']) {
            Some(i) => place.split_at(i),
            None => (place, ""),
        },
    };
    let digits = after.strip_prefix(':').unwrap_or("");
    let port = !digits.is_empty() && digits.len() <= 5 && digits.bytes().all(|b| b.is_ascii_digit());
    Authority { host: host.to_string(), user, port, rest }
}

/// Every spelling a client may connect with.
fn add(host: &str, hosts: &mut HashSet<String>) {
    let plain = clean(host);
    if plain.is_empty() || plain.contains(char::is_whitespace) {
        return;
    }
    if plain.contains('%') {
        add(&percent_decoded(&plain).replace('%', ""), hosts);
        if let Some((address, _zone)) = plain.split_once('%') {
            if address.parse::<Ipv6Addr>().is_ok() { add(address, hosts); }
        }
    }
    if let Ok(ip) = plain.parse::<Ipv6Addr>() {
        hosts.insert(ip.to_string());
        if let Some(v4) = ip.to_ipv4_mapped() {
            let o = v4.octets();
            hosts.insert(format!("::ffff:{:x}:{:x}", u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([o[2], o[3]])));
        }
    } else if let Some(ip) = number_address(&plain) {
        hosts.insert(ip.to_string());
        // a resolver may read "010" as eight or as ten
        if let Ok(decimal) = plain.split('.').map(|p| p.trim_start_matches('0')).map(|p| if p.is_empty() { "0" } else { p })
            .collect::<Vec<_>>().join(".").parse::<Ipv4Addr>() {
            hosts.insert(decimal.to_string());
        }
    }
    hosts.insert(plain);
}

const SPECIAL: [&str; 5] = ["http:", "https:", "ws:", "wss:", "ftp:"];
/// Dots of other scripts: a URL parser reads them as ".".
const DOTS: [char; 4] = ['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'];

fn named(value: &str, hosts: &mut HashSet<String>) {
    // URL parsers drop these wherever they are
    let joined: String;
    let value = if value.contains(['\t', '\n', '\r']) {
        joined = value.replace(['\t', '\n', '\r'], "");
        &joined
    } else {
        value
    };
    let value = value.trim_matches(|c: char| c <= ' ' || c.is_whitespace());
    let mut from = 0;
    while let Some(i) = value[from..].find("://") {
        from += i + 3;
        let text = value[from..].trim_start_matches(['/', '\\']);
        add(&authority(text, true).host, hosts);
        let end = text.find(|c: char| "/\\?#".contains(c) || c.is_whitespace());
        if end.is_some_and(|i| text[i..].starts_with(char::is_whitespace)) {
            add(&authority(text, false).host, hosts);
        }
    }
    if value.starts_with(['/', '\\']) {
        if value[1..].starts_with(['/', '\\']) {
            add(&authority(value.trim_start_matches(['/', '\\']), false).host, hosts);
        }
        return;
    }
    // "http:10.0.0.1" and "http:/10.0.0.1" are read as "http://10.0.0.1"
    for scheme in SPECIAL {
        if value.get(..scheme.len()).is_some_and(|start| start.eq_ignore_ascii_case(scheme)) {
            add(&authority(value[scheme.len()..].trim_start_matches(['/', '\\']), false).host, hosts);
            return;
        }
    }
    // no scheme: the app may put one in front ("http://" + value). A bare word is not a host, because the
    // app's own "db" or "redis" would then look like the user's; an email address names one only with an
    // address, a port or a path after the "@".
    let a = authority(value, false);
    if a.host.contains(char::is_whitespace) {
        return;
    }
    let plain = clean(&a.host);
    let local = plain == "localhost" || plain.ends_with(".localhost");
    let address = plain.parse::<IpAddr>().is_ok() || number_address(&plain).is_some();
    let dotted = plain.contains(DOTS) || plain.contains('%');
    if local || address || a.port || (dotted && (!a.user || a.rest)) {
        add(&a.host, hosts);
    }
}

/// Hosts the user named: the host of any URL they sent, an address, or a dotted name. Bare words never.
pub fn user_hosts(strings: &[&str]) -> Vec<String> {
    let mut hosts = HashSet::new();
    for value in strings {
        named(value, &mut hosts);
    }
    hosts.into_iter().collect()
}

fn v4_reason(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    if ip == Ipv4Addr::new(169, 254, 169, 254) || ip == Ipv4Addr::new(100, 100, 100, 200) {
        return Some("cloud-metadata");
    }
    if ip.is_loopback() { return Some("loopback"); }
    if ip.is_link_local() { return Some("link-local"); }
    if ip.is_unspecified() { return Some("unspecified"); }
    if ip.is_multicast() { return Some("multicast"); }
    let not_global = ip.is_private()
        || o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1]))           // carrier-grade NAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)              // IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)              // documentation
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))          // benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)           // documentation
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)            // documentation
        || o[0] >= 240;                                          // reserved and broadcast
    not_global.then_some("private-network")
}

fn v6_reason(ip: Ipv6Addr) -> Option<&'static str> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4_reason(v4);
    }
    let s = ip.segments();
    if s == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] { return Some("cloud-metadata"); }
    if ip.is_loopback() { return Some("loopback"); }
    if (s[0] & 0xffc0) == 0xfe80 { return Some("link-local"); }
    if ip.is_unspecified() { return Some("unspecified"); }
    if ip.is_multicast() { return Some("multicast"); }
    let not_global = (s[0] & 0xfe00) == 0xfc00                   // unique local
        || (s[0] == 0x2001 && s[1] == 0x0db8)                    // documentation
        || (s[0] == 0x2001 && s[1] < 0x0200)                     // IETF protocol assignments
        || (s[0] == 0x0064 && s[1] == 0xff9b)                    // NAT64, can reach IPv4 inside
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard-only
        || s[0] == 0;                                             // reserved, IPv4-compatible
    not_global.then_some("private-network")
}

/// None for a public address, else why it is internal.
pub fn classify(address: &str) -> Option<&'static str> {
    let address = address.split('%').next().unwrap_or("");
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => v4_reason(ip),
        IpAddr::V6(ip) => v6_reason(ip),
    }
}

/// `host` is about to be connected to and resolved to `addresses`; `user_hosts` from [`user_hosts`].
pub fn check(host: &str, addresses: &[&str], user_hosts: &[String]) -> Option<Finding> {
    if !user_hosts.contains(&clean(host)) {
        return None;
    }
    addresses.iter().find_map(|a| classify(a)).map(|reason| Finding::new("ssrf", "outbound", reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_resolving_inside_are_caught() {
        for (url, host, address) in [
            ("http://127.0.0.1/", "127.0.0.1", "127.0.0.1"),
            ("http://2130706433/", "2130706433", "127.0.0.1"),
            ("http://0x7f000001/", "0x7f000001", "127.0.0.1"),
            ("http://127.1/", "127.1", "127.0.0.1"),
            ("http://[::1]/", "::1", "::1"),
            ("http://[::ffff:127.0.0.1]/", "::ffff:127.0.0.1", "::ffff:127.0.0.1"),
            ("http://169.254.169.254/latest/meta-data/", "169.254.169.254", "169.254.169.254"),
            ("http://internal.example.com/", "internal.example.com", "10.0.0.5"),
            ("http://user:pw@localtest.me:8080/x", "localtest.me", "127.0.0.1"),
            ("10.0.0.7:6379", "10.0.0.7", "10.0.0.7"),
            // the app puts "http://" in front
            ("169.254.169.254/latest/meta-data", "169.254.169.254", "169.254.169.254"),
            ("127.0.0.1?x", "127.0.0.1", "127.0.0.1"),
            ("x@127.0.0.1", "127.0.0.1", "127.0.0.1"),
            ("a b:c@127.0.0.1:80/", "127.0.0.1", "127.0.0.1"),
            ("localhost/x", "localhost", "127.0.0.1"),
            ("redis:6379/x", "redis", "10.0.0.7"),
            ("internal.example.com\\x", "internal.example.com", "10.0.0.5"),
            // spellings URL parsers accept
            ("http:127.0.0.1", "127.0.0.1", "127.0.0.1"),
            ("HTTPS:/127.0.0.1/", "127.0.0.1", "127.0.0.1"),
            ("http:///127.0.0.1", "127.0.0.1", "127.0.0.1"),
            ("ht\ntp://127.0\t.0.1/", "127.0.0.1", "127.0.0.1"),
            ("http:\\\\127.0.0.1\\x", "127.0.0.1", "127.0.0.1"),
            ("/\\127.0.0.1", "127.0.0.1", "127.0.0.1"),
            ("http://%31%32%37.0.0.1/", "127.0.0.1", "127.0.0.1"),
            ("http://0177.0.0.1/", "127.0.0.1", "127.0.0.1"),
            ("http://0x7f.1/", "127.0.0.1", "127.0.0.1"),
            ("http://[0:0:0:0:0:0:0:1]/", "::1", "::1"),
            ("http://[::ffff:127.0.0.1]/", "::ffff:7f00:1", "127.0.0.1"),
            ("http://a b@127.0.0.1/", "127.0.0.1", "127.0.0.1"),
            ("see http://example.com and (http://10.0.0.5)", "10.0.0.5", "10.0.0.5"),
        ] {
            let hosts = user_hosts(&[url]);
            assert!(check(host, &[address], &hosts).is_some(), "{url}");
        }
    }

    #[test]
    fn public_or_not_chosen_by_the_user_passes() {
        assert!(check("example.com", &["93.184.216.34"], &user_hosts(&["https://example.com/a"])).is_none());
        assert!(check("db.internal", &["10.0.0.2"], &user_hosts(&["hello", "db"])).is_none());
        assert!(user_hosts(&["hello world", "redis", "عربي", "bob@corp.internal", "db/users", "10.0.0.1 is down"]).is_empty());
    }

    #[test]
    fn a_long_address_is_read_and_many_take_no_time() {
        let long = format!("http://{}@127.0.0.1/", "a".repeat(5_000));
        assert!(user_hosts(&[&long]).contains(&"127.0.0.1".to_string()));
        for unit in ["://a", "@", "http://%25", "[:", "://[", "a.b ", "%"] {
            let hostile = unit.repeat(2_000_000 / unit.len());
            let started = std::time::Instant::now();
            user_hosts(&[&hostile]);
            assert!(started.elapsed().as_secs() < 5, "{unit}");
        }
    }

    #[test]
    fn reasons() {
        assert_eq!(classify("169.254.169.254"), Some("cloud-metadata"));
        assert_eq!(classify("192.168.1.1"), Some("private-network"));
        assert_eq!(classify("fe80::1%eth0"), Some("link-local"));
        assert_eq!(classify("8.8.8.8"), None);
        assert_eq!(classify("2606:4700::1111"), None);
    }
}
