// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-INFRASTRUCTURE R1: a CHECK endpoint in a private-reach egress class (operator infrastructure,
//! loopback allowed) is admitted only when the instance's operator-written settings name its host, and its port
//! when the settings value states one. Such an endpoint is the only way a plugin reaches a private address, so
//! the address must be the operator's, never the plugin's own choice.
//!
//! A settings string counts when it is a host (`db.internal`, `10.0.0.9`, `fd00::9`, `[fd00::9]`), a
//! `host:port`, or a URL (by its authority: host, and port when written). DNS names compare without case and
//! without one trailing dot; IP literals compare as addresses (so IPv6 spellings and brackets agree). Nothing at
//! a secret or trust position counts, nor a reference at a reference-capable position. The refusal never names
//! the host.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonType, JsonValueTrait as _, Value};
use busbar_contract::net::{IpAddr, Ipv6Addr};
use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::need::egress;
use busbar_ports::binder::NetworkEndpoint;

use super::{DeclaredEndpoint, OpenError};

/// A host as the rule compares it.
#[derive(PartialEq, Eq)]
enum Host {
    Ip(IpAddr),
    /// Lower case, IDNA-mapped, one trailing dot removed.
    Name(String),
}

/// Judge every declared endpoint in a private-reach class against `config`, the settings bag the operator wrote
/// for this instance (before any binding or plugin conversion). `opaque` are the D_SECRET_PATH and D_TRUST_PATH
/// pointers (nothing under them counts), `refs` the D_REF_PATH pointers (only a plain string written there counts).
pub(super) fn judge_operator_hosts(
    name: &str,
    module: &str,
    config: &[u8],
    opaque: &[&str],
    refs: &[&str],
    declared: &[DeclaredEndpoint],
) -> Result<(), OpenError> {
    let gated: Vec<(Host, u16)> = declared
        .iter()
        .filter(|ep| {
            matches!(
                ep.flags >> 16,
                egress::OPERATOR_INFRASTRUCTURE | egress::LOOPBACK_ALLOWED
            )
        })
        .filter_map(declared_authority)
        .collect();
    if gated.is_empty() {
        return Ok(());
    }
    let mut written = Vec::new();
    // A bag that is not JSON names no host: every gated endpoint is refused.
    if let Ok(doc) = json::parse_value(config) {
        let opaque: Vec<Vec<String>> = opaque.iter().filter_map(|p| tokens(p)).collect();
        let refs: Vec<Vec<String>> = refs.iter().filter_map(|p| tokens(p)).collect();
        collect(&doc, &mut Vec::new(), &opaque, &refs, &mut written);
    }
    let named = |(host, port): &(Host, u16)| {
        written
            .iter()
            .any(|(h, p): &(Host, Option<u16>)| h == host && p.is_none_or(|p| p == *port))
    };
    if gated.iter().all(named) {
        return Ok(());
    }
    Err(OpenError::Config {
        code: refused::R_CONFIG,
        text: format!(
            "{name} (module {module}) declares an endpoint in a private-reach egress class (operator \
             infrastructure or loopback) whose host its settings do not name; such an endpoint is admitted only \
             when the instance's own settings write its host, and its port when they state one"
        ),
        error: None,
    })
}

/// The host and port a declared endpoint dials, in the canonical form core freezes. None: a unix socket (no
/// host; core's own `unix_paths` gate it) or a dest the freeze refuses anyway.
fn declared_authority(ep: &DeclaredEndpoint) -> Option<(Host, u16)> {
    let canonical = NetworkEndpoint::new(ep.op, ep.flags, &ep.dest)?;
    let dest = &*canonical.dest;
    if dest.starts_with("unix:") {
        return None;
    }
    let authority = dest.split_once("://").map_or(dest, |(_, rest)| rest);
    match host_port(authority)? {
        (host, Some(port)) => Some((host, port)),
        (_, None) => None,
    }
}

/// What one settings string names, if it reads as a host, a `host:port` or a URL.
fn written_authority(raw: &str) -> Option<(Host, Option<u16>)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some((Host::Ip(ip), None));
    }
    let authority = busbar_contract::net::url_authority(raw);
    if authority.scheme.is_none() && raw.contains("://") {
        return None;
    }
    host_port(authority.host_port)
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`. A port is 1-65535 in decimal digits.
fn host_port(text: &str) -> Option<(Host, Option<u16>)> {
    let (host, port) = if let Some(inner) = text.strip_prefix('[') {
        let (literal, rest) = inner.split_once(']')?;
        let port = match rest {
            "" => None,
            rest => Some(rest.strip_prefix(':')?),
        };
        let v6: Ipv6Addr = literal.parse().ok()?;
        (Host::Ip(IpAddr::V6(v6)), port)
    } else {
        let (host, port) = match text.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            Some(_) => return None,
            None => (text, None),
        };
        (host_of(host)?, port)
    };
    let port = match port {
        None => None,
        Some(p) if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.parse::<u16>().ok().filter(|p| *p != 0)?)
        }
        Some(_) => return None,
    };
    Some((host, port))
}

fn host_of(host: &str) -> Option<Host> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'@')
    {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(Host::Ip(ip));
    }
    let name = busbar_contract::net::extract_normalized_authority_host(host)?;
    if name.is_empty() {
        return None;
    }
    Some(Host::Name(name.to_ascii_lowercase()))
}

/// Every string in `node` that names a host, skipping the opaque positions and references at `refs` positions.
fn collect(
    node: &Value,
    at: &mut Vec<String>,
    opaque: &[Vec<String>],
    refs: &[Vec<String>],
    out: &mut Vec<(Host, Option<u16>)>,
) {
    if opaque.iter().any(|p| names(p, at)) {
        return;
    }
    if !node.is_str() && refs.iter().any(|p| names(p, at)) {
        return;
    }
    match node.get_type() {
        JsonType::Object => {
            if let Some(map) = node.as_object() {
                for (key, child) in map.iter() {
                    at.push(key.to_owned());
                    collect(child, at, opaque, refs, out);
                    at.pop();
                }
            }
        }
        JsonType::Array => {
            if let Some(items) = node.as_array() {
                for (i, child) in items.iter().enumerate() {
                    at.push(i.to_string());
                    collect(child, at, opaque, refs, out);
                    at.pop();
                }
            }
        }
        JsonType::String => {
            if let Some(found) = node.as_str().and_then(written_authority) {
                out.push(found);
            }
        }
        _ => {}
    }
}

/// Whether the pointer `pattern` (`*` = any key or index, as the config binder reads it) names `at`.
fn names(pattern: &[String], at: &[String]) -> bool {
    pattern.len() == at.len()
        && pattern
            .iter()
            .zip(at.iter())
            .all(|(p, a)| p == "*" || p == a)
}

/// The unescaped RFC 6901 tokens of `pointer` (`""` = the whole document). None: not a JSON Pointer.
fn tokens(pointer: &str) -> Option<Vec<String>> {
    if pointer.is_empty() {
        return Some(Vec::new());
    }
    pointer
        .strip_prefix('/')?
        .split('/')
        .map(|raw| {
            let mut out = String::with_capacity(raw.len());
            let mut chars = raw.chars();
            while let Some(c) = chars.next() {
                if c != '~' {
                    out.push(c);
                    continue;
                }
                match chars.next() {
                    Some('0') => out.push('~'),
                    Some('1') => out.push('/'),
                    _ => return None,
                }
            }
            Some(out)
        })
        .collect()
}
