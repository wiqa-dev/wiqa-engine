//! SSRF: a host from the user that makes the server connect inside its own network.
//! The caller resolves the name and passes the addresses; what they resolve to decides, so spellings like
//! 2130706433, 0x7f.1 or a public name pointing at 127.0.0.1 are caught the same way.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::finding::Finding;

fn clean(host: &str) -> String {
    host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_lowercase()
}

fn host_chars_ok(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || "._-[]:".contains(c))
}

/// 127.1, 2130706433, 0x7f.0.0.1: numbers a resolver turns into an address.
fn ip_like(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() <= 4
        && parts.iter().all(|p| {
            let lower = p.to_ascii_lowercase();
            match lower.strip_prefix("0x") {
                Some(h) => !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()),
                None => !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()),
            }
        })
}

fn url_host(value: &str) -> Option<String> {
    let rest = match value.find("://") {
        Some(i) => &value[i + 3..],
        None => value.strip_prefix("//")?,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    (!host.is_empty()).then(|| clean(host))
}

/// Hosts the user named: the host of a URL they sent, an address, or a dotted name. Bare words never.
pub fn user_hosts(strings: &[&str]) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    let mut add = |h: String| if !hosts.contains(&h) { hosts.push(h) };
    for value in strings {
        let value = value.trim();
        if value.is_empty() || value.len() > 2_000 {
            continue;
        }
        if value.contains("://") || value.starts_with("//") {
            if let Some(host) = url_host(value) { add(host); }
            continue;
        }
        if value.contains(' ') || !host_chars_ok(value) {
            continue;
        }
        let host = if value.matches(':').count() == 1 { value.rsplit_once(':').unwrap().0 } else { value };
        let host = clean(host);
        if host.parse::<IpAddr>().is_ok() || ip_like(&host) || host.contains('.') {
            add(host);
        }
    }
    hosts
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
        ] {
            let hosts = user_hosts(&[url]);
            assert!(check(host, &[address], &hosts).is_some(), "{url}");
        }
    }

    #[test]
    fn public_or_not_chosen_by_the_user_passes() {
        assert!(check("example.com", &["93.184.216.34"], &user_hosts(&["https://example.com/a"])).is_none());
        assert!(check("db.internal", &["10.0.0.2"], &user_hosts(&["hello", "db"])).is_none());
        assert!(user_hosts(&["hello world", "redis", "عربي"]).is_empty());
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
