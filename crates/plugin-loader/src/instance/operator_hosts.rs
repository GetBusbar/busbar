// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-INFRASTRUCTURE R1: a CHECK endpoint in a private-reach egress class (operator infrastructure,
//! loopback allowed) is admitted only when the instance's operator-written settings name its host, and its port
//! when the settings value states one. Such an endpoint is the only way a plugin reaches a private address, so
//! the address must be the operator's, never the plugin's own choice. A default the plugin fills in when the
//! operator wrote nothing names nothing.
//!
//! A settings string counts when it is a host (`db.internal`, `10.0.0.9`, `fd00::9`, `[fd00::9]`), a
//! `host:port`, or a URL (by its authority: host, and port when written). DNS names compare without case and
//! without one trailing dot; IP literals compare as addresses (so IPv6 spellings and brackets agree). A plain
//! string at a secret or trust position does not count, and a reference's own text never counts.
//!
//! A secret reference the operator wrote (at a secret or reference position, or anywhere a converting bind took
//! one) counts by its RESOLVED value, read the same way (ruling option a). It is resolved only when the plain
//! strings leave an endpoint unnamed, through the `RefSource` the bind resolves plugin settings with
//! ([`Registry::judge_operator_reach`]); the value lives only in wiped custody (`SecureVec`, the host in a
//! `SecureString`) for the comparison and is never kept, logged or written into any text. A reference that does
//! not resolve refuses with the binder's unresolvable-reference words. The refusal never names the host.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonType, JsonValueTrait as _, Value};
use busbar_contract::net::{IpAddr, Ipv6Addr};
use busbar_contract::secure::{decode_json_string, SecureString, SecureVec};
use busbar_contract::spans::{resolve_pointer, Resolved};
use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::need::egress;
use busbar_plugin_abi::records::tag;
use busbar_ports::binder::{BindError, NetworkEndpoint, RefSource};

use super::{DeclaredEndpoint, InstanceSpec, OpenError, Registry};
use crate::chains::Unresolved;

/// A host as the rule compares it.
#[derive(PartialEq, Eq)]
enum Host {
    Ip(IpAddr),
    /// Lower case, IDNA-mapped, one trailing dot removed. Wiped on drop: it may come from a resolved secret.
    Name(SecureString),
}

/// The `RefSource` ordinal a comparison resolve of the `{"$secret": n}` handle `n` uses: above every D_REF_PATH
/// ordinal, so custody's scrub registration for it never replaces a reference binding's.
const COMPARISON_BINDING: u32 = 0x4000_0000;

/// Judge every declared endpoint in a private-reach class against `config`, the settings bag the operator wrote
/// for this instance (before any binding or plugin conversion), by its plain strings only. `opaque` are the
/// D_SECRET_PATH and D_TRUST_PATH pointers (no plain string under them counts), `refs` the D_REF_PATH pointers
/// (only a plain string written there counts).
/// The plain-string stage alone, as the unit tests judge it.
#[cfg(test)]
pub(super) fn judge_operator_hosts(
    name: &str,
    module: &str,
    config: &[u8],
    opaque: &[&str],
    refs: &[&str],
    declared: &[DeclaredEndpoint],
) -> Result<(), OpenError> {
    if unnamed(config, opaque, refs, declared).is_empty() {
        Ok(())
    } else {
        Err(refusal(name, module))
    }
}

/// The private-reach endpoints of `declared` that no plain string of `config` names (see [`judge_operator_hosts`]).
fn unnamed(
    config: &[u8],
    opaque: &[&str],
    refs: &[&str],
    declared: &[DeclaredEndpoint],
) -> Vec<(Host, u16)> {
    let mut gated: Vec<(Host, u16)> = declared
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
        return gated;
    }
    let mut written = Vec::new();
    // A bag that is not JSON names no host: every gated endpoint stays unnamed.
    if let Ok(doc) = json::parse_value(config) {
        let opaque: Vec<Vec<String>> = opaque.iter().filter_map(|p| tokens(p)).collect();
        let refs: Vec<Vec<String>> = refs.iter().filter_map(|p| tokens(p)).collect();
        collect(&doc, &mut Vec::new(), &opaque, &refs, &mut written);
    }
    for found in written {
        strike_one(&found, &mut gated);
    }
    gated
}

/// Drop from `unnamed` every endpoint `written` names.
fn strike_one(written: &(Host, Option<u16>), unnamed: &mut Vec<(Host, u16)>) {
    let (host, port) = written;
    unnamed.retain(|(h, p)| !(h == host && port.is_none_or(|w| w == *p)));
}

/// Drop from `unnamed` every endpoint a resolved reference value names. The value is borrowed from the caller's
/// wiped buffer; what is read from it is wiped when this returns.
fn strike(value: &[u8], unnamed: &mut Vec<(Host, u16)>) {
    if let Some(found) = resolved_authority(value) {
        strike_one(&found, unnamed);
    }
}

/// What a resolved reference value names, read inside the caller's wiped buffer: the authority is cut out in
/// place (after `scheme://`, before the first `/`, `?` or `#`) and everything up to and including its last `@` is
/// dropped before any helper sees it, so only the `host[:port]` slice reaches `host_port` (and only the host
/// reaches `busbar_contract::net`). No copy of the value, its userinfo or its path is made.
fn resolved_authority(value: &[u8]) -> Option<(Host, Option<u16>)> {
    let text = core::str::from_utf8(value).ok()?.trim();
    if text.is_empty() || text.len() > 2048 {
        return None;
    }
    let rest = match text.split_once("://") {
        Some((scheme, rest)) => {
            let first = scheme.bytes().next()?;
            if !first.is_ascii_alphabetic()
                || !scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return None;
            }
            rest
        }
        None => text,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port_text = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Ok(ip) = host_port_text.parse::<IpAddr>() {
        return Some((Host::Ip(ip), None));
    }
    host_port(host_port_text)
}

fn refusal(name: &str, module: &str) -> OpenError {
    OpenError::Config {
        code: refused::R_CONFIG,
        text: format!(
            "{name} (module {module}) declares an endpoint in a private-reach egress class (operator \
             infrastructure or loopback) whose host its settings do not name; such an endpoint is admitted only \
             when the instance's own settings write its host, and its port when they state one"
        ),
        error: None,
    }
}

/// The binder's refusal for a reference that does not resolve (core text: the pointer, never the reference or a
/// value).
fn unresolvable(name: &str, pointer: &str) -> OpenError {
    let shown = if pointer.is_empty() {
        "the top of the config"
    } else {
        pointer
    };
    crate::chains::bind_error(
        name,
        BindError::BadReference {
            pointer: pointer.into(),
            text: format!("the secret reference at {shown} could not be resolved").into(),
        },
    )
}

/// What the bind of one instance-to-be hands the R1 judgement: its id and slot, the bound bag, the `RefSource` it
/// resolved through, and what an unresolvable reference does.
pub(crate) struct Bind<'a> {
    pub(crate) id: u64,
    pub(crate) slot: u32,
    pub(crate) bound: &'a [u8],
    pub(crate) refs: &'a dyn RefSource,
    pub(crate) unresolved: Unresolved,
}

impl Registry {
    /// OPERATOR-INFRASTRUCTURE R1 at CHECK, after the DRY_RUN answer and before the freeze: the plain strings of
    /// the operator-written settings first; then, for any endpoint still unnamed, each reference the operator
    /// wrote, by its resolved value. `bound` is the bag the bind produced for instance `id` (D_REF_PATH values
    /// resolved in it, D_SECRET_PATH positions as `{"$secret": n}` handles); `refs` and `slot` are the ones that
    /// bind resolved through. The earliest point where the declared endpoints and the resolution meet. A reference
    /// `refs` cannot resolve refuses as the binder does, unless `unresolved` is `Defer` (`--validate`, which opens
    /// no secret source): then an endpoint still unnamed is left to the open, which judges it before any dial.
    pub(crate) async fn judge_operator_reach(
        &self,
        s: &InstanceSpec<'_>,
        bind: Bind<'_>,
        declared: &[DeclaredEndpoint],
    ) -> Result<(), OpenError> {
        let Bind {
            id,
            slot,
            bound,
            refs,
            unresolved,
        } = bind;
        let module = self
            .resolve_module(s.identity)
            .map_or(s.identity, |(identity, _, _)| identity);
        let items = self
            .images
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .map_or(&[][..], |e| e.described.items.as_slice());
        let paths = |wanted: u16| -> Vec<&str> {
            items
                .iter()
                .filter(|(t, _)| *t == wanted)
                .filter_map(|(_, b)| core::str::from_utf8(b).ok())
                .collect()
        };
        let (secret, trust, ref_paths) = (
            paths(tag::D_SECRET_PATH),
            paths(tag::D_TRUST_PATH),
            paths(tag::D_REF_PATH),
        );
        let opaque: Vec<&str> = secret.iter().chain(&trust).copied().collect();
        let mut open = unnamed(s.config_json, &opaque, &ref_paths, declared);
        if open.is_empty() {
            return Ok(());
        }
        let mut handles: Vec<(String, u32)> = Vec::new();
        if let Ok(doc) = json::parse_value(s.config_json) {
            let positions: Vec<Vec<String>> = secret
                .iter()
                .chain(&ref_paths)
                .filter_map(|p| tokens(p))
                .collect();
            let trust: Vec<Vec<String>> = trust.iter().filter_map(|p| tokens(p)).collect();
            let mut walk = References {
                bound,
                positions: &positions,
                trust: &trust,
                open: &mut open,
                handles: &mut handles,
            };
            walk.node(&doc, &mut Vec::new());
        }
        let mut deferred = false;
        for (pointer, handle) in handles {
            if open.is_empty() {
                break;
            }
            let reference = self
                .binder
                .secret(id, handle)
                .ok_or_else(|| unresolvable(s.name, &pointer))?;
            if reference.is_none() {
                continue;
            }
            let binding = COMPARISON_BINDING
                .checked_add(handle)
                .ok_or_else(|| unresolvable(s.name, &pointer))?;
            let resolved: Option<SecureVec> = refs.resolve(id, slot, binding, &reference).await;
            let Some(value) = resolved else {
                if unresolved == Unresolved::Defer {
                    deferred = true;
                    continue;
                }
                return Err(unresolvable(s.name, &pointer));
            };
            strike(value.as_slice(), &mut open);
        }
        // Deferred: a reference `--validate` could not resolve may name what is still unnamed; the open judges it.
        if open.is_empty() || deferred {
            Ok(())
        } else {
            Err(refusal(s.name, module))
        }
    }
}

/// The walk over the operator's settings that finds each reference the operator wrote, located in the bound bag
/// by its pointer: a value the bind resolved there (a JSON string where the operator wrote an object, at a secret
/// or reference position) is decoded into wiped custody and compared at once; a `{"$secret": n}` handle is kept
/// (pointer, n) for resolution. Trust positions are skipped. The bound bag is never parsed into a tree.
struct References<'a> {
    bound: &'a [u8],
    positions: &'a [Vec<String>],
    trust: &'a [Vec<String>],
    open: &'a mut Vec<(Host, u16)>,
    handles: &'a mut Vec<(String, u32)>,
}

impl References<'_> {
    fn node(&mut self, node: &Value, at: &mut Vec<String>) {
        if self.open.is_empty() || self.trust.iter().any(|p| names(p, at)) {
            return;
        }
        match node.get_type() {
            JsonType::Object => {
                let pointer = pointer_of(at);
                if let Resolved::Found(span) = resolve_pointer(self.bound, &pointer) {
                    let raw = span.of(self.bound);
                    if raw.first() == Some(&b'"') {
                        if self.positions.iter().any(|p| names(p, at)) {
                            let mut value = SecureVec::new();
                            if decode_json_string(raw, &mut value).is_some() {
                                strike(value.as_slice(), &mut *self.open);
                            }
                        }
                        return;
                    }
                    if let Some(handle) = secret_handle(raw) {
                        self.handles.push((pointer, handle));
                        return;
                    }
                }
                if let Some(map) = node.as_object() {
                    for (key, child) in map.iter() {
                        at.push(key.to_owned());
                        self.node(child, at);
                        at.pop();
                    }
                }
            }
            JsonType::Array => {
                if let Some(items) = node.as_array() {
                    for (i, child) in items.iter().enumerate() {
                        at.push(i.to_string());
                        self.node(child, at);
                        at.pop();
                    }
                }
            }
            _ => {}
        }
    }
}

/// `{"$secret": n}` exactly as the binder writes it (one member); None for anything else. Only a short object is
/// read, and an unknown member stops the read at its key, so no other value is decoded.
fn secret_handle(raw: &[u8]) -> Option<u32> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Handle {
        #[serde(rename = "$secret")]
        n: u32,
    }
    if raw.len() > 64 || raw.first() != Some(&b'{') {
        return None;
    }
    json::parse::<Handle>(raw).ok().map(|h| h.n)
}

/// The RFC 6901 pointer of the concrete position `at`.
fn pointer_of(at: &[String]) -> String {
    let mut out = String::new();
    for token in at {
        out.push('/');
        out.push_str(&token.replace('~', "~0").replace('/', "~1"));
    }
    out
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
    let mut name = busbar_contract::net::extract_normalized_authority_host(host)?;
    if name.is_empty() {
        return None;
    }
    // Lower-cased in place and adopted by wiped custody: no unwiped copy of the name is left behind.
    name.make_ascii_lowercase();
    Some(Host::Name(SecureString::from(name)))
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
