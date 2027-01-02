use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub use crate::env::is_valid_geo_dir;
use crate::sha256_hex8;

pub const IPV6_IID_MASK: u128 = 0x0000_0000_0000_0000_ffff_ffff_ffff_ffff;

/// Validate gateway ID: `1..=24` chars matching `^[a-z][a-z0-9_]{0,23}$`.
pub fn is_valid_gw_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 24 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate Linux interface name: `1..=15` chars matching `^[a-zA-Z0-9._@-]+$`, not starting with `-`.
pub fn is_valid_iface(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 || bytes[0] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

/// Validate `0x` / `0X` followed by `1..=8` hex digits.
pub fn is_valid_hex32(s: &str) -> bool {
    parse_hex32(s).is_some()
}

/// Parse `0x` / `0X` followed by `1..=8` hex digits into `u32`.
pub fn parse_hex32(s: &str) -> Option<u32> {
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))?;
    if digits.is_empty() || digits.len() > 8 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

pub fn format_hex32(val: u32) -> String {
    format!("0x{val:08x}")
}

/// Validate colon-separated 6-byte MAC address (`xx:xx:xx:xx:xx:xx`).
pub fn is_valid_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    parts
        .iter()
        .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Normalize a valid MAC address to lowercase `xx:xx:xx:xx:xx:xx`.
pub fn normalize_mac(s: &str) -> Option<String> {
    if is_valid_mac(s) {
        Some(s.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn is_nonzero_mac(s: &str) -> bool {
    normalize_mac(s).is_some_and(|m| m != "00:00:00:00:00:00")
}

/// Strict dotted-quad IPv4 validator (rejects leading zeros such as `01` and octets > 255).
pub fn is_valid_ipv4(s: &str) -> bool {
    parse_strict_ipv4(s).is_some()
}

pub fn parse_strict_ipv4(s: &str) -> Option<Ipv4Addr> {
    let mut parts = s.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

/// Validate `ipv4` or `ipv4/<0..=32>`.
pub fn is_valid_ipv4_cidr(s: &str) -> bool {
    Ipv4Cidr::parse(s).is_some()
}

/// Strict IPv6 validator (rejects zone IDs `%...` and IPv4-mapped dot forms).
pub fn is_valid_ipv6(s: &str) -> bool {
    parse_strict_ipv6(s).is_some()
}

pub fn parse_strict_ipv6(s: &str) -> Option<Ipv6Addr> {
    if s.is_empty() || s.contains('%') || s.contains('.') {
        return None;
    }
    Ipv6Addr::from_str(s).ok()
}

/// Validate `ipv6` or `ipv6/<0..=128>`.
pub fn is_valid_ipv6_cidr(s: &str) -> bool {
    Ipv6Cidr::parse(s).is_some()
}

/// Validate 64-bit IPv6 Interface Identifier suffix (`::` + 1..=4 colon-separated hex groups).
pub fn is_valid_ipv6_suffix(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("::") else {
        return false;
    };
    if rest.is_empty() || !is_valid_ipv6(s) {
        return false;
    }
    let groups: Vec<&str> = rest.split(':').collect();
    if groups.is_empty() || groups.len() > 4 {
        return false;
    }
    groups
        .iter()
        .all(|g| !g.is_empty() && g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Validate comma-separated port spec (`443`, `80,443`, `8000-8999`).
pub fn is_valid_port_spec(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    for tok in s.split(',') {
        if tok.is_empty() {
            return false;
        }
        if let Some((a, b)) = tok.split_once('-') {
            if a.is_empty()
                || b.is_empty()
                || !a.bytes().all(|c| c.is_ascii_digit())
                || !b.bytes().all(|c| c.is_ascii_digit())
            {
                return false;
            }
            let Ok(p1) = a.parse::<u16>() else {
                return false;
            };
            let Ok(p2) = b.parse::<u16>() else {
                return false;
            };
            if p1 < 1 || p2 < 1 || p1 > p2 {
                return false;
            }
        } else {
            if !tok.bytes().all(|c| c.is_ascii_digit()) {
                return false;
            }
            let Ok(p) = tok.parse::<u16>() else {
                return false;
            };
            if p < 1 {
                return false;
            }
        }
    }
    true
}

/// Validate domain name (`1..=253` chars, no `..`, labels `1..=63` of `[a-zA-Z0-9-]`,
/// no leading/trailing `-` or `.`, not pure digits+dots).
pub fn is_valid_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.contains("..") {
        return false;
    }
    if s.starts_with('.') || s.ends_with('.') || s.starts_with('-') || s.ends_with('-') {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Validate timeout duration (`^[0-9]+[smhd]$`).
pub fn is_valid_timeout(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    let unit = bytes[bytes.len() - 1];
    if !matches!(unit, b's' | b'm' | b'h' | b'd') {
        return false;
    }
    bytes[..bytes.len() - 1]
        .iter()
        .all(|b| b.is_ascii_digit())
}

pub fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

pub fn is_ipv6_link_local_str(s: &str) -> bool {
    parse_strict_ipv6(s).is_some_and(is_ipv6_link_local)
}

/// Parse and normalize a DNS upstream spec into dnsmasq format: `<ip>[%<dev>]#<port>`.
/// Link-local IPv6 (`fe80::/10`) attaches `%<default_dev>` if omitted, or returns `None` if no valid dev.
pub fn normalize_dns_server(raw: &str, default_dev: Option<&str>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    let (mut host_part, port_str) = if let Some(inner) = trimmed.strip_prefix('[') {
        if let Some((h, p)) = inner.split_once("]#") {
            (h, p)
        } else if let Some((h, p)) = inner.split_once("]:") {
            (h, p)
        } else if let Some(h) = inner.strip_suffix(']') {
            (h, "53")
        } else {
            return None;
        }
    } else if let Some((h, p)) = trimmed.split_once('#') {
        (h, p)
    } else {
        let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
        if colon_count == 1 {
            trimmed.split_once(':')?
        } else {
            (trimmed, "53")
        }
    };

    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }

    let mut dev_part: Option<&str> = None;
    if let Some((h, d)) = host_part.split_once('%') {
        if !is_valid_iface(d) {
            return None;
        }
        host_part = h;
        dev_part = Some(d);
    }

    if let Some(v4) = parse_strict_ipv4(host_part) {
        if dev_part.is_some() {
            return None;
        }
        return Some(format!("{v4}#{port}"));
    }

    if let Some(v6) = parse_strict_ipv6(host_part) {
        let norm_v6 = v6.to_string();
        let eff_dev = match dev_part {
            Some(d) => Some(d),
            None if is_ipv6_link_local(v6) => default_dev.filter(|d| is_valid_iface(d)),
            None => None,
        };
        if is_ipv6_link_local(v6) && eff_dev.is_none() {
            return None;
        }
        return match eff_dev {
            Some(d) => Some(format!("{norm_v6}%{d}#{port}")),
            None => Some(format!("{norm_v6}#{port}")),
        };
    }

    None
}

pub fn dns_server_extract_ip(raw: &str, default_dev: Option<&str>) -> Option<String> {
    let norm = normalize_dns_server(raw, default_dev)?;
    let before_port = norm.split('#').next()?;
    let ip = before_port.split('%').next()?;
    Some(ip.to_string())
}

pub fn dns_server_family(raw: &str, default_dev: Option<&str>) -> Option<&'static str> {
    let ip = dns_server_extract_ip(raw, default_dev)?;
    if is_valid_ipv4(&ip) {
        Some("v4")
    } else if is_valid_ipv6(&ip) {
        Some("v6")
    } else {
        None
    }
}

/// Sanitize a GeoIP/GeoSite tag or URL/file reference into a safe nftables identifier fragment.
pub fn sanitize_tag(raw: &str) -> String {
    if raw.starts_with("file:")
        || raw.starts_with("url:")
        || raw.starts_with("http://")
        || raw.starts_with("https://")
    {
        return format!("custom_{}", sha256_hex8(raw));
    }
    safe_nft_id(raw)
}

/// Sanitize any identifier string into lowercase `[a-z0-9_]` (`!` -> `not_`, collapsing `_`).
pub fn safe_nft_id(raw: &str) -> String {
    let replaced = raw.to_ascii_lowercase().replace('!', "not_");
    let mut out = String::with_capacity(replaced.len());
    let mut prev_underscore = false;

    for b in replaced.bytes() {
        let mapped = if b.is_ascii_lowercase() || b.is_ascii_digit() {
            b
        } else {
            b'_'
        };
        if mapped == b'_' {
            if !prev_underscore && !out.is_empty() {
                out.push('_');
                prev_underscore = true;
            }
        } else {
            out.push(mapped as char);
            prev_underscore = false;
        }
    }

    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Compute overflow-safe IPv4 prefix mask for `0..=32`.
pub fn v4_prefix_mask(prefix: u8) -> Option<u32> {
    match prefix {
        0 => Some(0),
        1..=32 => Some(u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0)),
        _ => None,
    }
}

/// Compute overflow-safe IPv6 prefix mask for `0..=128`.
pub fn v6_prefix_mask(prefix: u8) -> Option<u128> {
    match prefix {
        0 => Some(0),
        1..=128 => Some(u128::MAX.checked_shl((128 - prefix) as u32).unwrap_or(0)),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub prefix: u8,
}

impl Ipv4Cidr {
    pub fn from_parts(ip: Ipv4Addr, prefix: u8) -> Option<Self> {
        let mask = v4_prefix_mask(prefix)?;
        let network = u32::from(ip) & mask;
        Some(Self { network, prefix })
    }

    pub fn parse(s: &str) -> Option<Self> {
        if let Some((ip_str, mask_str)) = s.split_once('/') {
            let ip = parse_strict_ipv4(ip_str)?;
            if mask_str.is_empty() || !mask_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let prefix = mask_str.parse::<u8>().ok()?;
            Self::from_parts(ip, prefix)
        } else {
            let ip = parse_strict_ipv4(s)?;
            Self::from_parts(ip, 32)
        }
    }

    pub fn network_addr(self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    pub fn contains_addr(self, ip: Ipv4Addr) -> bool {
        let Some(mask) = v4_prefix_mask(self.prefix) else {
            return false;
        };
        (u32::from(ip) & mask) == self.network
    }

    /// True if `self` is completely covered by `parent` (including equality).
    pub fn is_subset_of(self, parent: Self) -> bool {
        if self.prefix < parent.prefix {
            return false;
        }
        let Some(parent_mask) = v4_prefix_mask(parent.prefix) else {
            return false;
        };
        (self.network & parent_mask) == parent.network
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network_addr(), self.prefix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Cidr {
    pub network: u128,
    pub prefix: u8,
}

impl Ipv6Cidr {
    pub fn from_parts(ip: Ipv6Addr, prefix: u8) -> Option<Self> {
        let mask = v6_prefix_mask(prefix)?;
        let network = u128::from(ip) & mask;
        Some(Self { network, prefix })
    }

    pub fn parse(s: &str) -> Option<Self> {
        if let Some((ip_str, mask_str)) = s.split_once('/') {
            let ip = parse_strict_ipv6(ip_str)?;
            if mask_str.is_empty() || !mask_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let prefix = mask_str.parse::<u8>().ok()?;
            Self::from_parts(ip, prefix)
        } else {
            let ip = parse_strict_ipv6(s)?;
            Self::from_parts(ip, 128)
        }
    }

    pub fn network_addr(self) -> Ipv6Addr {
        Ipv6Addr::from(self.network)
    }

    pub fn contains_addr(self, ip: Ipv6Addr) -> bool {
        let Some(mask) = v6_prefix_mask(self.prefix) else {
            return false;
        };
        (u128::from(ip) & mask) == self.network
    }

    /// True if `self` is completely covered by `parent` (including equality).
    pub fn is_subset_of(self, parent: Self) -> bool {
        if self.prefix < parent.prefix {
            return false;
        }
        let Some(parent_mask) = v6_prefix_mask(parent.prefix) else {
            return false;
        };
        (self.network & parent_mask) == parent.network
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network_addr(), self.prefix)
    }
}

pub fn cidr_contains_v4(cidr: &str, ip: &str) -> bool {
    let Some(c) = Ipv4Cidr::parse(cidr) else {
        return false;
    };
    let Some(addr) = parse_strict_ipv4(ip) else {
        return false;
    };
    c.contains_addr(addr)
}

pub fn cidr_contains_v6(cidr: &str, ip: &str) -> bool {
    let Some(c) = Ipv6Cidr::parse(cidr) else {
        return false;
    };
    let Some(addr) = parse_strict_ipv6(ip) else {
        return false;
    };
    c.contains_addr(addr)
}

pub fn cidr_is_subset_v4(child: &str, parent: &str) -> bool {
    let (Some(c), Some(p)) = (Ipv4Cidr::parse(child), Ipv4Cidr::parse(parent)) else {
        return false;
    };
    c.is_subset_of(p)
}

pub fn cidr_is_subset_v6(child: &str, parent: &str) -> bool {
    let (Some(c), Some(p)) = (Ipv6Cidr::parse(child), Ipv6Cidr::parse(parent)) else {
        return false;
    };
    c.is_subset_of(p)
}

/// Match lower 64 bits (Interface Identifier) of `ip` against `suffix`.
pub fn ipv6_suffix_matches(ip: &str, suffix: &str) -> bool {
    if !is_valid_ipv6_suffix(suffix) {
        return false;
    }
    let (Some(addr), Some(suf)) = (parse_strict_ipv6(ip), parse_strict_ipv6(suffix)) else {
        return false;
    };
    (u128::from(addr) & IPV6_IID_MASK) == (u128::from(suf) & IPV6_IID_MASK)
}

/// Check RFC 2544 / Fake-IP range `198.18.0.0/15`.
pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

/// Check local/reserved IPv4 ranges matching nftables `local_v4`.
pub fn is_local_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || a >= 224
}

/// Check private, local, reserved, multicast, or Fake-IP IPv4 addresses.
pub fn is_private_or_reserved_v4(ip: Ipv4Addr) -> bool {
    is_local_v4(ip) || is_fake_ip_v4(ip)
}

/// Rank unicast IPv6 scope for gateway selection (`link-local` > `ula` > `global`).
/// Returns `None` for unspecified `::`, loopback `::1`, and multicast `ff00::/8`.
pub fn ipv6_scope_rank(ip: Ipv6Addr) -> Option<(&'static str, u32)> {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return None;
    }
    let seg0 = ip.segments()[0];
    if (seg0 & 0xffc0) == 0xfe80 {
        Some(("link-local", 300))
    } else if (seg0 & 0xfe00) == 0xfc00 {
        Some(("ula", 200))
    } else {
        Some(("global", 100))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_match_strict_rules() {
        assert!(is_valid_gw_id("gw_main"));
        assert!(is_valid_gw_id("a"));
        assert!(is_valid_gw_id("a12345678901234567890123")); // 24 chars
        assert!(!is_valid_gw_id("a123456789012345678901234")); // 25 chars
        assert!(!is_valid_gw_id("1gw"));
        assert!(!is_valid_gw_id("Gw_main"));
        assert!(!is_valid_gw_id("gw-main"));
        assert!(!is_valid_gw_id(""));

        assert!(is_valid_iface("br-lan"));
        assert!(is_valid_iface("eth0.100"));
        assert!(is_valid_iface("pppoe-wan@v6"));
        assert!(!is_valid_iface("-bad"));
        assert!(!is_valid_iface("too_long_iface16"));
        assert!(!is_valid_iface("eth0;rm"));
        assert!(!is_valid_iface(""));

        assert!(is_valid_hex32("0x00ff0000"));
        assert!(is_valid_hex32("0X1"));
        assert_eq!(parse_hex32("0x00fe0000"), Some(0x00fe_0000));
        assert!(!is_valid_hex32("00ff0000"));
        assert!(!is_valid_hex32("0x123456789"));
        assert!(!is_valid_hex32("0x"));

        assert!(is_valid_mac("AA:BB:CC:DD:EE:01"));
        assert_eq!(
            normalize_mac("AA:BB:CC:DD:EE:01").as_deref(),
            Some("aa:bb:cc:dd:ee:01")
        );
        assert!(!is_valid_mac("aa:bb:cc:dd:ee"));
        assert!(!is_valid_mac("aa-bb-cc-dd-ee-01"));
        assert!(!is_nonzero_mac("00:00:00:00:00:00"));
        assert!(is_nonzero_mac("00:00:00:00:00:01"));

        assert!(is_valid_ipv4("10.10.10.2"));
        assert!(is_valid_ipv4("0.0.0.0"));
        assert!(!is_valid_ipv4("01.10.10.2"));
        assert!(!is_valid_ipv4("256.0.0.1"));
        assert!(!is_valid_ipv4("1.2.3"));
        assert!(is_valid_ipv4_cidr("192.168.1.0/24"));
        assert!(is_valid_ipv4_cidr("0.0.0.0/0"));
        assert!(is_valid_ipv4_cidr("1.1.1.1/32"));
        assert!(!is_valid_ipv4_cidr("1.1.1.1/33"));

        assert!(is_valid_ipv6("fe80::1"));
        assert!(is_valid_ipv6("2001:db8::1"));
        assert!(!is_valid_ipv6("fe80::1%lan4"));
        assert!(!is_valid_ipv6("::ffff:192.0.2.1"));
        assert!(!is_valid_ipv6("1::2::3"));
        assert!(is_valid_ipv6_cidr("fd00::/48"));
        assert!(is_valid_ipv6_cidr("::/0"));
        assert!(is_valid_ipv6_cidr("::1/128"));
        assert!(!is_valid_ipv6_cidr("::1/129"));

        assert!(is_valid_ipv6_suffix("::1"));
        assert!(is_valid_ipv6_suffix("::1234:5678:9abc:def0"));
        assert!(!is_valid_ipv6_suffix("::"));
        assert!(!is_valid_ipv6_suffix("1::1"));
        assert!(!is_valid_ipv6_suffix("::1:2:3:4:5"));

        assert!(is_valid_port_spec("443"));
        assert!(is_valid_port_spec("80,443,8000-8999"));
        assert!(!is_valid_port_spec("0"));
        assert!(!is_valid_port_spec("65536"));
        assert!(!is_valid_port_spec("9000-8000"));
        assert!(!is_valid_port_spec("80,"));

        assert!(is_valid_domain("openai.com"));
        assert!(is_valid_domain("sub-1.example.co.uk"));
        assert!(!is_valid_domain("1.2.3.4"));
        assert!(!is_valid_domain("-bad.com"));
        assert!(!is_valid_domain("bad..com"));
        assert!(!is_valid_domain(".bad.com"));
        assert!(!is_valid_domain("bad.com."));

        assert!(is_valid_timeout("6h"));
        assert!(is_valid_timeout("30s"));
        assert!(is_valid_timeout("5m"));
        assert!(is_valid_timeout("1d"));
        assert!(!is_valid_timeout("6w"));
        assert!(!is_valid_timeout("h"));

        assert!(is_valid_geo_dir("/etc/opensplit/geo"));
        assert!(!is_valid_geo_dir("/"));
        assert!(!is_valid_geo_dir("/etc/../geo"));
    }

    #[test]
    fn dns_normalization_and_tag_sanitization() {
        assert_eq!(
            normalize_dns_server("10.10.10.2", None).as_deref(),
            Some("10.10.10.2#53")
        );
        assert_eq!(
            normalize_dns_server("10.10.10.2:1053", None).as_deref(),
            Some("10.10.10.2#1053")
        );
        assert_eq!(
            normalize_dns_server("FD00::2", None).as_deref(),
            Some("fd00::2#53")
        );
        assert_eq!(
            normalize_dns_server("[fd00::2]:1053", None).as_deref(),
            Some("fd00::2#1053")
        );
        assert_eq!(
            normalize_dns_server("[fd00::2]#1053", None).as_deref(),
            Some("fd00::2#1053")
        );
        assert_eq!(
            normalize_dns_server("fe80::1%lan4", None).as_deref(),
            Some("fe80::1%lan4#53")
        );
        assert_eq!(
            normalize_dns_server("fe80::1", Some("lan4")).as_deref(),
            Some("fe80::1%lan4#53")
        );
        assert_eq!(
            normalize_dns_server("[FE80::1%lan4]:5353", None).as_deref(),
            Some("fe80::1%lan4#5353")
        );
        assert_eq!(normalize_dns_server("fe80::1", None), None);
        assert_eq!(normalize_dns_server("10.10.10.2%eth0", None), None);
        assert_eq!(normalize_dns_server("10.10.10.2#0", None), None);

        assert_eq!(
            dns_server_family("fd00::2#53", None),
            Some("v6")
        );
        assert_eq!(
            dns_server_extract_ip("[fe80::1%lan4]:53", None).as_deref(),
            Some("fe80::1")
        );

        assert_eq!(sanitize_tag("geolocation-!cn"), "geolocation_not_cn");
        assert_eq!(sanitize_tag("CN"), "cn");
        assert_eq!(
            sanitize_tag("file:/etc/opensplit/custom.txt"),
            format!("custom_{}", sha256_hex8("file:/etc/opensplit/custom.txt"))
        );
        assert_eq!(
            sanitize_tag("https://example.com/list.txt"),
            format!("custom_{}", sha256_hex8("https://example.com/list.txt"))
        );
        assert_eq!(safe_nft_id("My-Rule! 1"), "my_rulenot_1");
    }

    #[test]
    fn overflow_safe_cidr_math_and_ip_classification() {
        // /0, /32, /128 edge cases must never panic or wrap
        assert_eq!(v4_prefix_mask(0), Some(0));
        assert_eq!(v4_prefix_mask(32), Some(u32::MAX));
        assert_eq!(v4_prefix_mask(33), None);
        assert_eq!(v6_prefix_mask(0), Some(0));
        assert_eq!(v6_prefix_mask(128), Some(u128::MAX));
        assert_eq!(v6_prefix_mask(129), None);

        assert!(cidr_contains_v4("0.0.0.0/0", "1.2.3.4"));
        assert!(cidr_contains_v4("1.0.1.0/24", "1.0.1.42"));
        assert!(!cidr_contains_v4("1.0.1.0/24", "1.0.2.1"));
        assert!(cidr_contains_v4("8.8.8.8/32", "8.8.8.8"));
        assert!(!cidr_contains_v4("8.8.8.8/32", "8.8.8.9"));
        assert_eq!(
            Ipv4Cidr::parse("192.168.1.55/24").unwrap().to_string(),
            "192.168.1.0/24"
        );

        assert!(cidr_contains_v6("::/0", "2001:4860:4860::8888"));
        assert!(cidr_contains_v6("240e::/16", "240e:1234::1"));
        assert!(!cidr_contains_v6("240e::/16", "2409:1234::1"));
        assert!(cidr_contains_v6("2001:db8::1/128", "2001:db8::1"));
        assert!(!cidr_contains_v6("2001:db8::1/128", "2001:db8::2"));
        assert_eq!(
            Ipv6Cidr::parse("2001:db8:1:2::99/64").unwrap().to_string(),
            "2001:db8:1:2::/64"
        );

        assert!(cidr_is_subset_v4("1.0.1.0/24", "1.0.0.0/16"));
        assert!(cidr_is_subset_v4("1.0.1.0/24", "1.0.1.0/24"));
        assert!(!cidr_is_subset_v4("1.0.0.0/16", "1.0.1.0/24"));
        assert!(cidr_is_subset_v4("1.0.1.0/24", "0.0.0.0/0"));

        assert!(cidr_is_subset_v6("240e:100::/32", "240e::/16"));
        assert!(!cidr_is_subset_v6("240e::/16", "240e:100::/32"));
        assert!(cidr_is_subset_v6("240e:100::/32", "::/0"));

        assert!(ipv6_suffix_matches(
            "240e:390:1234:5678:0:0:0:1",
            "::1"
        ));
        assert!(ipv6_suffix_matches(
            "240e:390:1:2:1234:5678:9abc:def0",
            "::1234:5678:9abc:def0"
        ));
        assert!(!ipv6_suffix_matches("240e:390::2", "::1"));

        assert!(is_fake_ip_v4("198.18.0.1".parse().unwrap()));
        assert!(is_fake_ip_v4("198.19.255.254".parse().unwrap()));
        assert!(!is_fake_ip_v4("198.20.0.1".parse().unwrap()));

        assert!(is_private_or_reserved_v4("192.168.1.1".parse().unwrap()));
        assert!(is_private_or_reserved_v4("100.64.0.1".parse().unwrap()));
        assert!(is_private_or_reserved_v4("198.18.0.1".parse().unwrap()));
        assert!(!is_private_or_reserved_v4("1.1.1.1".parse().unwrap()));
        assert!(!is_private_or_reserved_v4("192.0.2.1".parse().unwrap()));

        assert_eq!(
            ipv6_scope_rank("fe80::1".parse().unwrap()),
            Some(("link-local", 300))
        );
        assert_eq!(
            ipv6_scope_rank("fd00::1".parse().unwrap()),
            Some(("ula", 200))
        );
        assert_eq!(
            ipv6_scope_rank("240e::1".parse().unwrap()),
            Some(("global", 100))
        );
        assert_eq!(ipv6_scope_rank("ff02::1".parse().unwrap()), None);
        assert_eq!(ipv6_scope_rank("::1".parse().unwrap()), None);
    }
}
