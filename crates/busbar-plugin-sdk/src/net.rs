// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! URL, host, IP/CIDR, and key-pin parsing and SSRF/internal-network classification.

use std::borrow::Cow;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// Refusal message for plugin-declared network destinations containing userinfo or `@`.
pub const DEST_USERINFO_REFUSED: &str = "a declared network destination holds userinfo or an '@': a plugin \
     must hand core a destination with no userinfo (a credential is never part of a destination; a literal '@' \
     in a path is written %40)";

/// Returns true if a non-`unix:` network destination contains `@` (userinfo or ambiguous authority separator).
pub fn dest_holds_userinfo(dest: &str) -> bool {
    !dest.starts_with("unix:") && dest.contains('@')
}

/// A native direct endpoint's authority, using the guard's host normalization and an explicit
/// port (or the caller's web-scheme default). Reject ambiguous or credential-bearing spelling.
pub fn canonical_network_authority(raw: &str, default_port: Option<u16>) -> Option<Box<str>> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || raw.contains(['@', '%', '/', '?', '#', '\\'])
    {
        return None;
    }
    let (host, port) = if raw.starts_with('[') {
        let end = raw.find(']')?;
        let host = &raw[..=end];
        let rest = &raw[end + 1..];
        (
            host,
            if rest.is_empty() {
                None
            } else {
                Some(rest.strip_prefix(':')?)
            },
        )
    } else {
        match raw.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            Some(_) => return None,
            None => (raw, None),
        }
    };
    let port = match port {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            p.parse::<u16>().ok()?
        }
        Some(_) => return None,
        None => default_port?,
    };
    if port == 0 || is_alternate_ipv4_encoding(host.trim_end_matches('.')) {
        return None;
    }
    let canonical = if let Some(literal) = host.strip_prefix('[') {
        let address: Ipv6Addr = literal.strip_suffix(']')?.parse().ok()?;
        format!("[{address}]:{port}")
    } else {
        let host = extract_normalized_authority_host(host)?.to_ascii_lowercase();
        // UTS #46 can map a non-ASCII spelling onto an alternate IPv4 one.
        if is_alternate_ipv4_encoding(host.trim_end_matches('.')) {
            return None;
        }
        format!("{host}:{port}")
    };
    let _: http::uri::Authority = canonical.parse().ok()?;
    Some(canonical.into_boxed_str())
}

mod reach;
pub use reach::ReachOrigin;

pub use std::net::{
    AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6,
};

/// Well-known cloud metadata and internal DNS names: the one list the check, the dial, a plane's judge and
/// `--print-metadata-blocklist` read.
pub const METADATA_HOSTS: &[&str] = &[
    "metadata",
    "metadata.goog",
    "metadata.google.internal",
    "metadata.internal",
    "metadata.azure.com",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "metadata.platformequinix.com",
    "metadata.packet.net",
    "instance-data",
    "instance-data.ec2.internal",
];

/// Whether the IPv4 address belongs to a range excluded by the connection guard.
pub fn ipv4_is_internal(v4: &Ipv4Addr) -> bool {
    /// The platform wire-server address (168.63.129.16): a cloud VM's hypervisor services answer on it.
    const PLATFORM_WIRE_SERVER_V4: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_link_local()
        || v4.is_private()
        || is_cgnat_shared_v4(v4)
        || v4.is_unspecified()
        || v4.is_broadcast()
        || *v4 == PLATFORM_WIRE_SERVER_V4
        || v4.is_multicast()
        || v4.is_documentation()
        || o[0] == 0
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4: reserved (RFC 1112 section 4), never a public destination.
        || o[0] >= 240
}

/// Returns true for any IPv6 address excluded by the connection guard.
pub fn ipv6_is_internal(v6: &Ipv6Addr) -> bool {
    if v6.is_loopback() || is_nat64_local_use(v6) {
        return true;
    }
    if let Some(v4) = embedded_ipv4(v6) {
        return ipv4_is_internal(&v4);
    }
    v6.is_unspecified()
        || v6.is_multicast()
        || is_unique_local_v6(v6)
        || is_link_local_v6(v6)
        || is_site_local_v6(v6)
}

/// Returns true if `addr` is a cloud metadata endpoint.
pub fn ip_is_cloud_metadata(addr: &IpAddr) -> bool {
    const NON_LINK_LOCAL_V4: &[Ipv4Addr] = &[
        Ipv4Addr::new(100, 100, 100, 200),
        Ipv4Addr::new(168, 63, 129, 16),
        Ipv4Addr::new(192, 0, 0, 192),
    ];
    const METADATA_V6: &[Ipv6Addr] = &[
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254),
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x23),
        Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x254),
        Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
        Ipv6Addr::new(0xfd00, 0x0042, 0, 0, 0, 0, 0, 0x42),
    ];
    fn is_metadata_v4(v4: &Ipv4Addr) -> bool {
        v4.is_link_local() || NON_LINK_LOCAL_V4.contains(v4)
    }
    match addr {
        IpAddr::V4(v4) => is_metadata_v4(v4),
        // The operator picks the prefix length (48, 56, 64 or 96), so the IPv4 address is read at each place
        // RFC 6052 section 2.2 puts it; byte 8 is never part of it.
        IpAddr::V6(v6) if is_nat64_local_use(v6) => {
            let mut o = v6.octets();
            o.copy_within(9.., 8);
            [6usize, 7, 8, 11]
                .iter()
                .any(|&at| is_metadata_v4(&Ipv4Addr::new(o[at], o[at + 1], o[at + 2], o[at + 3])))
        }
        IpAddr::V6(v6) => match embedded_ipv4(v6) {
            Some(v4) => is_metadata_v4(&v4),
            None => METADATA_V6.contains(v6),
        },
    }
}

/// Returns true for any IP address the connection guard refuses without an explicit opt-in.
pub fn ip_is_internal(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => ipv4_is_internal(v4),
        IpAddr::V6(v6) => ipv6_is_internal(v6),
    }
}

/// Whether this name denotes localhost, a localhost subdomain, or a known metadata endpoint.
pub fn dns_name_is_internal(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if METADATA_HOSTS.iter().any(|m| host.eq_ignore_ascii_case(m)) {
        return true;
    }
    host.eq_ignore_ascii_case("localhost")
        || host
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("localhost"))
}

/// The NAT64 local-use prefix `64:ff9b:1::/48` (RFC 8215): translation inside one network, never a public address.
fn is_nat64_local_use(addr: &Ipv6Addr) -> bool {
    addr.segments()[..3] == [0x0064, 0xff9b, 1]
}

/// IPv6 unique-local range `fc00::/7`.
pub fn is_unique_local_v6(addr: &Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xfe00) == 0xfc00
}

/// IPv6 site-local range `fec0::/10`: deprecated by RFC 3879 but still routed on real networks, and
/// covered by neither the unique-local nor the link-local mask.
pub fn is_site_local_v6(addr: &Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfec0
}

/// IPv6 link-local range `fe80::/10`.
pub fn is_link_local_v6(addr: &Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

/// Whether the address belongs to RFC 6598 shared address space.
pub fn is_cgnat_shared_v4(v4: &Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// Extract the IPv4 address from a recognized embedded IPv6 representation.
pub fn embedded_ipv4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4() {
        return Some(v4);
    }
    let seg = v6.segments();
    // SIIT IPv4-translated `::ffff:0:a.b.c.d` (RFC 7915/RFC 6052 §2.1).
    if seg[..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0 {
        let [a, b] = seg[6].to_be_bytes();
        let [c, d] = seg[7].to_be_bytes();
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    if seg[0] == 0x2002 {
        let [a, b] = seg[1].to_be_bytes();
        let [c, d] = seg[2].to_be_bytes();
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    if seg[0] == 0x2001 && seg[1] == 0 {
        let [a, b] = (!seg[6]).to_be_bytes();
        let [c, d] = (!seg[7]).to_be_bytes();
        return Some(Ipv4Addr::new(a, b, c, d));
    }

    const NAT64_WELL_KNOWN: u16 = 0;
    const NAT64_LOCAL_USE: u16 = 1;
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        let embeds_v4 = match seg[2] {
            NAT64_WELL_KNOWN => seg[3] == 0 && seg[4] == 0 && seg[5] == 0,
            NAT64_LOCAL_USE => true,
            _ => false,
        };
        if embeds_v4 {
            let [a, b] = seg[6].to_be_bytes();
            let [c, d] = seg[7].to_be_bytes();
            return Some(Ipv4Addr::new(a, b, c, d));
        }
    }
    None
}

/// Whether the host uses an alternate IPv4 spelling rejected by Rust's ordinary IP parser.
pub fn is_alternate_ipv4_encoding(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if !host.contains('.')
        && let Some(hex) = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if host.contains('.') {
        let parts: Vec<&str> = host.split('.').collect();
        let all_numeric = parts.iter().all(|p| {
            if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
            }
        });
        if !all_numeric {
            return false;
        }
        if parts.len() < 4 {
            return true;
        }
        return parts.iter().any(|p| {
            p.starts_with("0x")
                || p.starts_with("0X")
                || (p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()))
        });
    }
    host.bytes().all(|b| b.is_ascii_digit())
}

/// Expand an alternate IPv4 spelling into its IPv4 address.
pub fn expand_alternate_ipv4(host: &str) -> Option<Ipv4Addr> {
    if host.is_empty() {
        return None;
    }
    fn parse_component(p: &str) -> Option<u64> {
        if p.is_empty() {
            return None;
        }
        if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()
        } else if p.len() > 1 && p.starts_with('0') {
            if !p.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u64::from_str_radix(p, 8).ok()
        } else {
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse::<u64>().ok()
        }
    }
    let parts: Vec<&str> = host.split('.').collect();
    let vals: Vec<u64> = parts
        .iter()
        .map(|p| parse_component(p))
        .collect::<Option<Vec<u64>>>()?;
    let is_alternate_octet = |p: &&str, v: &u64| {
        *v > 255
            || p.starts_with("0x")
            || p.starts_with("0X")
            || (p.len() > 1 && p.starts_with('0'))
    };
    let is_canonical_quad = parts.len() == 4
        && !parts
            .iter()
            .zip(&vals)
            .any(|(p, v)| is_alternate_octet(p, v));
    if is_canonical_quad {
        return None;
    }
    let addr: u32 = match vals.as_slice() {
        [a] => u32::try_from(*a).ok()?,
        [a, b] => {
            if *a > 0xff || *b > 0x00ff_ffff {
                return None;
            }
            ((*a as u32) << 24) | (*b as u32)
        }
        [a, b, c] => {
            if *a > 0xff || *b > 0xff || *c > 0x0000_ffff {
                return None;
            }
            ((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32)
        }
        [a, b, c, d] => {
            if *a > 0xff || *b > 0xff || *c > 0xff || *d > 0xff {
                return None;
            }
            ((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr))
}

/// Parse a normalized host as an IP literal in a spelling accepted by the resolver.
pub fn host_ip(host: &str) -> Option<IpAddr> {
    let literal = if host.contains(':') {
        host.split('%').next().unwrap_or(host)
    } else {
        host
    };
    literal
        .parse::<IpAddr>()
        .ok()
        .or_else(|| expand_alternate_ipv4(literal).map(IpAddr::V4))
}

/// Strict loopback check for privilege-granting sites: `127.0.0.0/8`, `::1`, and IPv4-mapped `::ffff:127.x.y.z`.
/// Excludes deprecated IPv4-compatible `::127.x.y.z` (which an OS may route off-host).
#[must_use]
pub fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn bare_host(host: &str) -> &str {
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    bare.strip_suffix('.').unwrap_or(bare)
}

/// Strict loopback check for privilege-granting sites: a loopback IP literal ([`ip_is_loopback`])
/// or exact `localhost` (excludes `*.localhost` since DNS may resolve subdomains externally).
#[must_use]
pub fn host_is_loopback(host: &str) -> bool {
    let name = bare_host(host);
    match host_ip(name) {
        Some(ip) => ip_is_loopback(ip),
        None => name.eq_ignore_ascii_case("localhost"),
    }
}

/// Broad loopback check for deny/egress-guard sites: [`ip_is_loopback`] plus IPv4-compatible `::127.x.y.z`.
/// Never use to grant privileges.
#[must_use]
pub fn ip_may_be_loopback(ip: IpAddr) -> bool {
    ip_is_loopback(ip)
        || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4().is_some_and(|v4| v4.is_loopback()))
}

/// Broad loopback check for deny/egress-guard sites: [`ip_may_be_loopback`], `localhost`, or `*.localhost` (RFC 6761 §6.3).
#[must_use]
pub fn host_may_be_loopback(host: &str) -> bool {
    const UNDER: &str = ".localhost";
    let name = bare_host(host);
    match host_ip(name) {
        Some(ip) => ip_may_be_loopback(ip),
        None => {
            name.eq_ignore_ascii_case("localhost")
                || (name.len() > UNDER.len()
                    && name
                        .get(name.len() - UNDER.len()..)
                        .is_some_and(|tail| tail.eq_ignore_ascii_case(UNDER)))
        }
    }
}

/// Whether the normalized host names or resolves syntactically to a known metadata endpoint.
pub fn host_is_cloud_metadata(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    METADATA_HOSTS.iter().any(|m| name.eq_ignore_ascii_case(m))
        || host_ip(name).is_some_and(|ip| ip_is_cloud_metadata(&ip))
}

/// Whether the normalized host is an IPv6 link-local literal.
pub fn host_is_link_local_v6(host: &str) -> bool {
    matches!(host_ip(host), Some(IpAddr::V6(v6)) if is_link_local_v6(&v6))
}

/// `0.0.0.0/8`, "this network" (RFC 1122 §3.2.1.3): hosts that route it at all route it to themselves.
fn is_this_network_v4(ip: &Ipv4Addr) -> bool {
    ip.octets()[0] == 0
}

/// Whether the normalized host names localhost or a private, local, this-network or shared address.
pub fn host_is_private_or_loopback(host: &str) -> bool {
    // Defensively strip a trailing FQDN-root dot, like dns_name_is_internal and
    // host_is_cloud_metadata do, so a non-normalized "localhost." or "127.0.0.1." is
    // still caught.
    let host = host.strip_suffix('.').unwrap_or(host);
    let host_lc = host.to_ascii_lowercase();
    if host_lc == "localhost"
        || host_lc
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld == "localhost")
    {
        return true;
    }
    match host_ip(host) {
        Some(IpAddr::V4(v4)) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || is_this_network_v4(&v4)
                || is_cgnat_shared_v4(&v4)
        }
        Some(IpAddr::V6(v6)) => {
            let embedded = embedded_ipv4(&v6);
            v6.is_loopback()
                || v6.is_unspecified()
                || is_unique_local_v6(&v6)
                || is_link_local_v6(&v6)
                || is_site_local_v6(&v6)
                || embedded.is_some_and(|m| {
                    m.is_loopback()
                        || m.is_private()
                        || m.is_link_local()
                        || is_this_network_v4(&m)
                        || is_cgnat_shared_v4(&m)
                })
        }
        // An alternate spelling that does not expand stays refused-as-internal (fail closed).
        None => is_alternate_ipv4_encoding(host),
    }
}

/// Whether a URL claims the given scheme, case-insensitively.
pub fn scheme_is(url: &str, scheme: &str) -> bool {
    url.split_once("://")
        .is_some_and(|(s, _)| s.eq_ignore_ascii_case(scheme))
}

/// Strip an HTTP or HTTPS scheme case-insensitively and return the remaining text.
fn strip_scheme(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    (scheme.eq_ignore_ascii_case(http::uri::Scheme::HTTPS.as_str())
        || scheme.eq_ignore_ascii_case(http::uri::Scheme::HTTP.as_str()))
    .then_some(rest)
}

/// Percent-decode valid host escapes while preserving malformed escapes.
fn percent_decode_host(host: &str) -> Cow<'_, str> {
    if !host.contains('%') {
        return Cow::Borrowed(host);
    }
    String::from_utf8(percent_decoded_bytes(host)).map_or(Cow::Borrowed(host), Cow::Owned)
}

/// RFC 3986 unreserved bytes (`ALPHA`, `DIGIT`, `-`, `.`, `_`, `~`) kept unescaped during URI encoding.
pub const UNRESERVED_KEPT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Percent-decode `s` into a single pre-sized buffer so decoded credential bytes never trigger reallocation copies.
#[must_use]
pub fn percent_decoded_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    out.extend(percent_encoding::percent_decode_str(s));
    out
}

/// Trim leading and trailing C0 controls and spaces, then remove tab, LF and CR throughout.
fn strip_whatwg_removed(s: &str) -> Cow<'_, str> {
    let s = s.trim_matches(|c: char| c <= '\u{1f}' || c == ' ');
    if s.contains(['\t', '\n', '\r']) {
        let mut cleaned = String::with_capacity(s.len());
        cleaned.extend(s.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')));
        Cow::Owned(cleaned)
    } else {
        Cow::Borrowed(s)
    }
}

/// Extract the normalized host from an HTTP or HTTPS URL.
pub fn extract_normalized_host(url: &str) -> Option<String> {
    with_clean_url(url, |url| normalize_authority(strip_scheme(url)?))
}

/// Extract the normalized host from a schemeless authority.
pub fn extract_normalized_authority_host(authority: &str) -> Option<String> {
    with_clean_url(authority, |authority| {
        if authority.contains("://") {
            return None;
        }
        normalize_authority(authority)
    })
}

/// Normalize the authority after the scheme has been removed.
fn normalize_authority(rest: &str) -> Option<String> {
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host: &str = if let Some(after_bracket) = host_port.strip_prefix('[') {
        match after_bracket.split_once(']') {
            Some((inner, _)) => inner,
            None => after_bracket,
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((left, _)) if !left.contains(':') => left,
            _ => host_port,
        }
    };
    if host.is_empty() {
        return None;
    }
    let decoded = percent_decode_host(host);
    let mapped = url_host_to_ascii(decoded.as_ref()).ok()?;
    Some(
        mapped
            .strip_suffix('.')
            .unwrap_or(mapped.as_ref())
            .to_string(),
    )
}

/// Which rules a scheme's URLs are read by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlFamily {
    /// The web schemes [`UrlFamily::of`] names: the WHATWG URL rules (`\` is `/`, slashes after
    /// the scheme skipped, the host percent-decoded).
    Web,
    /// Every other scheme (`ftp`, `sftp`, …): RFC 3986 (the authority opens with
    /// exactly `//` and ends at the first `/`, `?` or `#`).
    Generic,
}

impl UrlFamily {
    /// The family a (lower-case) scheme is read by.
    #[must_use]
    pub fn of(scheme: &str) -> Self {
        // This is URL grammar, independent of which transport products are installed.
        // `http` supplies the HTTP scheme vocabulary; RFC 6455 supplies its ws and wss twins.
        static WEB: std::sync::LazyLock<[http::uri::Scheme; 4]> = std::sync::LazyLock::new(|| {
            [
                http::uri::Scheme::HTTP,
                http::uri::Scheme::HTTPS,
                "ws".parse().expect("RFC 6455 scheme"),
                "wss".parse().expect("RFC 6455 secure scheme"),
            ]
        });
        if WEB.iter().any(|protocol| protocol.as_str() == scheme) {
            UrlFamily::Web
        } else {
            UrlFamily::Generic
        }
    }
}

/// A URL read into the parts a destination check needs.
#[derive(Clone, PartialEq, Eq)]
pub struct UrlParts {
    /// The scheme, lower-cased.
    pub scheme: String,
    /// The rules it was read by.
    pub family: UrlFamily,
    /// The authority carried a userinfo (`…@`). The userinfo itself is never kept: a caller that
    /// must refuse one refuses on this, and nothing here can repeat a password.
    pub userinfo: bool,
    /// The host, unbracketed, percent-decoded, one trailing root dot removed. An ASCII host keeps its case as written. A
    /// non-ASCII one is read as `url` 2.5.8 read it: under a special scheme ([`is_special_scheme`])
    /// its UTS #46 punycode name ([`url_host_to_ascii`]), under any other its opaque spelling,
    /// percent-encoded. The host is always ASCII.
    pub host: String,
    /// The port the authority spelled, if it spelled one (an empty `:` is none, as WHATWG reads it).
    pub port: Option<u16>,
    /// Everything after the authority. For [`UrlFamily::Web`] it always opens with `/` (so
    /// `https://h?q` gives `/?q`) and every `\` is `/`; for [`UrlFamily::Generic`] it is verbatim
    /// and may be empty.
    pub path: String,
}

impl std::fmt::Debug for UrlParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlParts")
            .field("family", &self.family)
            .field("userinfo", &self.userinfo)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[test]
fn url_parts_debug_only_exposes_structural_facts() {
    let parts = parse_url("https://example.invalid:8080/fixture?blue=sample#green").unwrap();
    let rendered = format!("{parts:?}");
    assert!(rendered.contains("8080"));
    assert!(
        !rendered.contains("blue") && !rendered.contains("green") && !rendered.contains("fixture")
    );
}

/// Why [`parse_url`] would not read a string as a URL with a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlRefusal {
    /// No `scheme:` prefix.
    NoScheme,
    /// A [`UrlFamily::Generic`] URL whose scheme is not followed by `//`.
    NoAuthority,
    /// The host is empty, holds a byte no host may hold, or is a non-ASCII name UTS #46 refuses.
    NoHost,
    /// A `\` inside a [`UrlFamily::Generic`] authority, which RFC 3986 does not admit and which a
    /// WHATWG reader would read as a boundary.
    Backslash,
    /// An unclosed `[`, bytes after `]` that are not a port, a bracketed host that is not an IPv6
    /// literal, or an IPv6 literal without brackets.
    Bracket,
    /// A port that is not a decimal number from 0 to 65535.
    Port,
}

impl std::fmt::Display for UrlRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            UrlRefusal::NoScheme => "the URL names no scheme",
            UrlRefusal::NoAuthority => "the URL has no `//` authority",
            UrlRefusal::NoHost => "the URL has no usable host",
            UrlRefusal::Backslash => "the URL authority holds a backslash",
            UrlRefusal::Bracket => "the URL host is not a well-formed IPv6 literal",
            UrlRefusal::Port => "the URL port is not a number from 0 to 65535",
        })
    }
}

impl std::error::Error for UrlRefusal {}

/// A byte no host may hold once decoded: the WHATWG forbidden host code points, and controls.
fn forbidden_in_host(c: char) -> bool {
    c.is_ascii_control()
        || matches!(
            c,
            ' ' | '#' | '%' | '/' | ':' | '<' | '>' | '?' | '@' | '[' | '\\' | ']' | '^' | '|'
        )
}

/// Whether the character is forbidden in an opaque host spelling.
fn forbidden_in_opaque_host(c: char) -> bool {
    matches!(
        c,
        '\0' | '\t'
            | '\n'
            | '\r'
            | ' '
            | '#'
            | '/'
            | ':'
            | '<'
            | '>'
            | '?'
            | '@'
            | '['
            | '\\'
            | ']'
            | '^'
            | '|'
    )
}

/// Convert a decoded non-ASCII host to an ASCII domain name; borrow ASCII input directly.
pub fn url_host_to_ascii(host: &str) -> Result<Cow<'_, str>, UrlRefusal> {
    if host.is_ascii() {
        return Ok(Cow::Borrowed(host));
    }
    idna::domain_to_ascii_from_cow(Cow::Borrowed(host.as_bytes()), idna::AsciiDenyList::URL)
        .map_err(|_| UrlRefusal::NoHost)
}

/// Parse a numeric-ending ASCII host as IPv4 under URL rules.
pub fn url_host_ipv4(host: &str) -> Result<Option<Ipv4Addr>, UrlRefusal> {
    if !ends_in_a_number(host) {
        return Ok(None);
    }
    url_ipv4(host).map(Some).ok_or(UrlRefusal::NoHost)
}

/// Normalize a host for comparison with a destination rule.
pub fn judged_host(host: &str) -> Result<String, UrlRefusal> {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if let Some(at) = h.find('%')
        && h[..at].parse::<Ipv6Addr>().is_err()
    {
        return Err(UrlRefusal::NoHost);
    }
    let fold = |s: &str| s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    if h.contains(':') && (h.is_ascii() || host_ip(h).is_some()) {
        return Ok(fold(h));
    }
    let name = fold(url_host_to_ascii(h)?.as_ref());
    let agrees = match url_host_ipv4(&name) {
        Ok(None) => true,
        Ok(Some(v4)) => host_ip(&name) == Some(IpAddr::V4(v4)),
        Err(_) => false,
    };
    if agrees || is_alternate_ipv4_encoding(&name) {
        Ok(name)
    } else {
        Err(UrlRefusal::NoHost)
    }
}

/// Parse a URL of any scheme according to its [`UrlFamily`] rules.
pub fn parse_url(url: &str) -> Result<UrlParts, UrlRefusal> {
    parse_url_raw(url).map(|(parts, _)| parts)
}

/// Return the parsed URL together with the original host spelling, excluding IPv6 brackets.
fn parse_url_raw(url: &str) -> Result<(UrlParts, String), UrlRefusal> {
    with_clean_url(url, parse_clean_url)
}

fn parse_clean_url(url: &str) -> Result<(UrlParts, String), UrlRefusal> {
    let (scheme, family, rest) = authority_start(url)?;
    let parts = split_authority(Some(scheme), rest, family == UrlFamily::Web);
    let scheme = scheme.to_ascii_lowercase();
    let host_port = parts.host_port;
    if !parts.web && (host_port.contains('\\') || parts.userinfo.is_some_and(|u| u.contains('\\')))
    {
        return Err(UrlRefusal::Backslash);
    }
    let (host, raw_host, port) = if let Some(inner) = host_port.strip_prefix('[') {
        let (literal, after) = inner.split_once(']').ok_or(UrlRefusal::Bracket)?;
        if literal.parse::<Ipv6Addr>().is_err() {
            return Err(UrlRefusal::Bracket);
        }
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(UrlRefusal::Bracket)?),
        };
        (literal.to_string(), literal.to_string(), port)
    } else {
        let (raw, port) = match host_port.rsplit_once(':') {
            Some((h, _)) if h.contains(':') => return Err(UrlRefusal::Bracket),
            Some((h, p)) => (h, Some(p)),
            None => (host_port, None),
        };
        let decoded = percent_decode_host(raw);

        let read_decoded = is_special_scheme(&scheme)
            || (decoded.is_ascii() && !decoded.contains(forbidden_in_host));
        let host = if read_decoded {
            let mapped = url_host_to_ascii(decoded.as_ref())?;
            let host = mapped.strip_suffix('.').unwrap_or(mapped.as_ref());
            if host.is_empty() || host.contains(forbidden_in_host) {
                return Err(UrlRefusal::NoHost);
            }
            host.to_string()
        } else {
            if raw.contains(forbidden_in_opaque_host) {
                return Err(UrlRefusal::NoHost);
            }
            opaque_host(raw)
        };
        (host, raw.to_string(), port)
    };
    let port = match port {
        None | Some("") => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.parse::<u16>().map_err(|_| UrlRefusal::Port)?)
        }
        Some(_) => return Err(UrlRefusal::Port),
    };
    let tail = parts.tail;
    let path = match family {
        UrlFamily::Web if tail.starts_with(['/', '\\']) => tail.replace('\\', "/"),
        UrlFamily::Web => format!("/{}", tail.replace('\\', "/")),
        UrlFamily::Generic => tail.to_string(),
    };
    Ok((
        UrlParts {
            scheme,
            family,
            userinfo: parts.userinfo.is_some(),
            host,
            port,
            path,
        },
        raw_host,
    ))
}

/// Whether the scheme uses the special host rules for web URLs or FTP.
#[must_use]
pub fn is_special_scheme(scheme: &str) -> bool {
    UrlFamily::of(scheme) == UrlFamily::Web || scheme == "ftp"
}

/// Serialize an opaque host with bytes outside printable ASCII percent-encoded.
fn opaque_host(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if !(0x20..0x7f).contains(&b) {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Check the final nonempty domain label for URL IPv4-number syntax.
fn ends_in_a_number(host: &str) -> bool {
    let mut labels = host.rsplit('.');
    let last = match labels.next() {
        Some("") => match labels.next() {
            Some(l) => l,
            None => return false,
        },
        Some(l) => l,
        None => return false,
    };
    (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())) || ipv4_number(last).is_some()
}

// WHATWG IPv4 number parser: `0x` hex, leading-`0` octal, or decimal; `Some(None)` on overflow.
fn ipv4_number(mut part: &str) -> Option<Option<u32>> {
    if part.is_empty() {
        return None;
    }
    let mut radix = 10;
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        part = hex;
        radix = 16;
    } else if let Some(octal) = part.strip_prefix('0').filter(|o| !o.is_empty()) {
        part = octal;
        radix = 8;
    }
    if part.is_empty() {
        return Some(Some(0));
    }
    let valid = match radix {
        8 => part.bytes().all(|b| (b'0'..=b'7').contains(&b)),
        16 => part.bytes().all(|b| b.is_ascii_hexdigit()),
        _ => part.bytes().all(|b| b.is_ascii_digit()),
    };
    if !valid {
        return None;
    }
    Some(u32::from_str_radix(part, radix).ok())
}

/// Parse a URL IPv4 address with up to four number components and an optional trailing dot.
fn url_ipv4(host: &str) -> Option<Ipv4Addr> {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for part in parts {
        numbers.push(ipv4_number(part)??);
    }
    let mut ipv4 = numbers.pop()?;
    if ipv4 > u32::MAX >> (8 * numbers.len() as u32) {
        return None;
    }
    if numbers.iter().any(|n| *n > 255) {
        return None;
    }
    for (i, n) in numbers.iter().enumerate() {
        ipv4 += n << (8 * (3 - i as u32));
    }
    Some(Ipv4Addr::from(ipv4))
}

/// The host of a URL of any scheme, read by [`parse_url`]; `None` when it reads no host.
#[must_use]
pub fn url_host(url: &str) -> Option<String> {
    parse_url(url).ok().map(|p| p.host)
}

/// Extract the host from a URL or a schemeless dial target.
#[must_use]
pub fn target_host(target: &str) -> Option<String> {
    with_clean_url(target, |trimmed| {
        let web_scheme = trimmed
            .split_once(':')
            .is_some_and(|(s, _)| UrlFamily::of(&s.to_ascii_lowercase()) == UrlFamily::Web);
        if web_scheme || trimmed.contains("://") {
            let (parts, raw) = parse_clean_url(trimmed).ok()?;
            let literal = parts.host.contains(':');
            if !literal && percent_decode_host(&raw).contains(forbidden_in_host) {
                return None;
            }
            Some(parts.host)
        } else {
            normalize_authority(trimmed)
        }
    })
}

/// Borrowed URL authority split along dial-stack boundaries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Authority<'a> {
    /// The scheme as written, or `None` for a schemeless authority.
    pub scheme: Option<&'a str>,
    /// The userinfo: everything before the authority's LAST `@`. Never a host.
    pub userinfo: Option<&'a str>,
    /// `host[:port]`, as written (brackets and case kept).
    pub host_port: &'a str,
    /// Everything after the authority, as written, from its first delimiter on.
    pub tail: &'a str,
    /// The authority ends at a `\` as at a `/` (no scheme, or a [`UrlFamily::Web`] one).
    pub web: bool,
}

impl std::fmt::Debug for Authority<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("has_userinfo", &self.userinfo.is_some())
            .field("web", &self.web)
            .finish_non_exhaustive()
    }
}

/// Split a literal `scheme://` URL or a schemeless proxy authority, preserving its spelling.
/// Call [`with_url_authority`] for URLs subject to the dialling stack's preprocessing.
#[must_use]
pub fn url_authority(url: &str) -> Authority<'_> {
    match url.split_once("://") {
        Some((s, rest)) if valid_scheme(s) => split_authority(Some(s), rest, web_scheme(s)),
        _ => split_authority(None, url, true),
    }
}

fn valid_scheme(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn web_scheme(s: &str) -> bool {
    let mut lower = [0u8; 8];
    let Some(bytes) = lower.get_mut(..s.len()) else {
        return false;
    };
    bytes.copy_from_slice(s.as_bytes());
    bytes.make_ascii_lowercase();
    std::str::from_utf8(bytes).is_ok_and(|l| UrlFamily::of(l) == UrlFamily::Web)
}

fn authority_start(url: &str) -> Result<(&str, UrlFamily, &str), UrlRefusal> {
    let (scheme, after) = url.split_once(':').ok_or(UrlRefusal::NoScheme)?;
    if !valid_scheme(scheme) {
        return Err(UrlRefusal::NoScheme);
    }
    if web_scheme(scheme) {
        Ok((
            scheme,
            UrlFamily::Web,
            after.trim_start_matches(['/', '\\']),
        ))
    } else {
        Ok((
            scheme,
            UrlFamily::Generic,
            after.strip_prefix("//").ok_or(UrlRefusal::NoAuthority)?,
        ))
    }
}

fn with_clean_url<T>(url: &str, read: impl FnOnce(&str) -> T) -> T {
    match strip_whatwg_removed(url) {
        Cow::Borrowed(s) => read(s),
        Cow::Owned(s) => read(crate::secure::SecureString::from(s).as_str()),
    }
}

/// Read credentials and authority boundaries as [`parse_url`] does, before host validation.
/// Bare targets retain their schemeless authority grammar. Any temporary normalized URL is wiped.
pub fn with_url_authority<T>(url: &str, read: impl FnOnce(Authority<'_>) -> T) -> T {
    with_clean_url(url, |s| match authority_start(s) {
        Ok((scheme, family, rest)) => read(split_authority(
            Some(scheme),
            rest,
            family == UrlFamily::Web,
        )),
        Err(_) => read(split_authority(None, s, true)),
    })
}

fn split_authority<'a>(scheme: Option<&'a str>, rest: &'a str, web: bool) -> Authority<'a> {
    let end = if web {
        rest.find(['/', '?', '#', '\\'])
    } else {
        rest.find(['/', '?', '#'])
    }
    .unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };
    Authority {
        scheme,
        userinfo,
        host_port,
        tail,
        web,
    }
}

/// IP network (`IP/prefix` or bare host address) for allowlists and trusted-proxy matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    len: u8,
}

/// Why an entry is not an [`IpNet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNetError {
    /// Not an IP, and not `IP/prefix` with a prefix within the family's length.
    NotNetwork,
    /// `IP/prefix` with address bits set past the prefix length.
    HostBitsSet,
}

impl IpNet {
    /// Read `entry`: an IP, or `IP/prefix`. Trims and drops one trailing dot. An IPv6 address, or the
    /// whole network, may stand in one matching pair of brackets; nothing else may. `Ok(None)` when
    /// `entry` is not IP-shaped at all (a host name, for a list that also takes names); `Err` when it
    /// is IP-shaped and wrong.
    pub fn read(entry: &str) -> Result<Option<IpNet>, IpNetError> {
        let e = entry.trim();
        let e = e.strip_suffix('.').unwrap_or(e);
        if let Some((inner, after)) = e.strip_prefix('[').and_then(|e| e.split_once(']'))
            && (after.is_empty() || after.starts_with('/'))
        {
            return match Self::read_bare(&format!("{inner}{after}"))? {
                Some(net) if net.addr.is_ipv4() => Err(IpNetError::NotNetwork),
                net => Ok(net),
            };
        }
        Self::read_bare(e)
    }

    /// [`Self::read`] of an entry with no brackets left: one still in it is no IP.
    fn read_bare(e: &str) -> Result<Option<IpNet>, IpNetError> {
        if let Some((ip, len)) = e.split_once('/') {
            let ip: IpAddr = ip.parse().map_err(|_| IpNetError::NotNetwork)?;
            let len: u8 = len.parse().map_err(|_| IpNetError::NotNetwork)?;
            if len > Self::full(ip) {
                return Err(IpNetError::NotNetwork);
            }
            if Self::masked(ip, len) != ip {
                return Err(IpNetError::HostBitsSet);
            }
            return Ok(Some(IpNet { addr: ip, len }));
        }
        Ok(e.parse::<IpAddr>().ok().map(IpNet::host))
    }

    /// Read `entry` as a network, refusing anything that is not one.
    pub fn parse(entry: &str) -> Result<IpNet, IpNetError> {
        Self::read(entry)?.ok_or(IpNetError::NotNetwork)
    }

    /// The host-length network of `ip`.
    #[must_use]
    pub fn host(ip: IpAddr) -> IpNet {
        IpNet {
            addr: ip,
            len: Self::full(ip),
        }
    }

    /// The network address.
    #[must_use]
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Whether `addr` is inside this network. An IPv4 network also covers an IPv6 address that
    /// embeds an IPv4 address inside it ([`embedded_ipv4`]: mapped, 6to4, Teredo, NAT64).
    #[must_use]
    pub fn covers(&self, addr: IpAddr) -> bool {
        let canonical = match addr {
            IpAddr::V6(v6) => embedded_ipv4(&v6).map_or(addr, IpAddr::V4),
            v4 => v4,
        };
        match (self.addr, canonical, addr) {
            (IpAddr::V4(n), IpAddr::V4(a), _) => prefix_eq(&n.octets(), &a.octets(), self.len),
            (IpAddr::V6(n), _, IpAddr::V6(a)) => prefix_eq(&n.octets(), &a.octets(), self.len),
            _ => false,
        }
    }

    /// The host length of an address's family.
    #[must_use]
    pub fn full(ip: IpAddr) -> u8 {
        if ip.is_ipv4() { 32 } else { 128 }
    }

    /// `ip` with every bit past `len` cleared.
    #[must_use]
    pub fn masked(ip: IpAddr, len: u8) -> IpAddr {
        fn clear<const N: usize>(mut o: [u8; N], len: u8) -> [u8; N] {
            for (i, b) in o.iter_mut().enumerate() {
                let keep = len
                    .saturating_sub(u8::try_from(i * 8).unwrap_or(u8::MAX))
                    .min(8);
                *b &= if keep == 0 { 0 } else { 0xff_u8 << (8 - keep) };
            }
            o
        }
        match ip {
            IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(clear(v4.octets(), len))),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(clear(v6.octets(), len))),
        }
    }
}

fn prefix_eq(net: &[u8], addr: &[u8], len: u8) -> bool {
    let (whole, rest) = (usize::from(len / 8), len % 8);
    net[..whole] == addr[..whole]
        && (rest == 0 || (net[whole] ^ addr[whole]) & (0xff_u8 << (8 - rest)) == 0)
}

/// Prefix tag for canonical SHA-256 digests (`sha256/`).
pub const SHA256_TAG: &str = "sha256/";

/// Format a 32-byte SHA-256 digest as `sha256/<standard padded base64>`.
#[must_use]
pub fn tagged(digest: &[u8; 32]) -> String {
    format!("{SHA256_TAG}{}", STANDARD.encode(digest))
}

/// Prefix tag for canonical SPKI key pins (`sha256/`).
pub const KEY_PIN_TAG: &str = SHA256_TAG;

/// Error for a malformed SHA-256 key pin (never echoes the input value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadKeyPin(pub &'static str);

impl std::fmt::Display for BadKeyPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the key pin is not `sha256/<base64>` of a 32-byte SHA-256 SubjectPublicKeyInfo digest \
             (nor its plain base64 alias): {}",
            self.0
        )
    }
}

impl std::error::Error for BadKeyPin {}

/// Normalize a written key pin (`sha256/<base64>` or bare 32-byte base64) to canonical `sha256/<base64>`.
pub fn canonical_key_pin(written: &str) -> Result<String, BadKeyPin> {
    use base64::Engine as _;
    let decode = |encoded: &str| -> Option<[u8; 32]> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        bytes.try_into().ok()
    };
    let written = written.trim();
    let digest = written
        .strip_prefix(KEY_PIN_TAG)
        .and_then(decode)
        .or_else(|| decode(written))
        .ok_or(BadKeyPin(
            "it is neither `sha256/` and the standard, padded base64 of 32 bytes, nor that base64 \
             alone",
        ))?;
    Ok(tagged(&digest))
}

#[cfg(test)]
#[path = "tests/net_tests.rs"]
mod net_tests;
