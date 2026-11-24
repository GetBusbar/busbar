// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-INFRASTRUCTURE R1: a CHECK endpoint in a private-reach egress class (operator infrastructure,
//! loopback allowed) is admitted only when the instance's operator-written settings name its host, and its port
//! when the settings value states one. Such an endpoint is the only way a plugin reaches a private address, so
//! the address must be the operator's, never the plugin's own choice. A default the plugin fills in when the
//! operator wrote nothing names nothing.
//!
//! A settings string counts only as an IP literal (`10.0.0.9`, `fd00::9`, `[fd00::9]`: any port), a `host:port`,
//! or an absolute URL (its host, at its explicit port or else its scheme's default port; a scheme with no known
//! default and no port names nothing). A bare word (`mysql`), a DNS name with no port and `user@host` with no
//! scheme name nothing (R1-CHECK-ENDPOINTS points 1-2, until the image declares its endpoint setting paths). DNS
//! names compare without case and without one trailing dot, stripped once on each side (the frozen dest is read
//! as frozen); IP literals compare as addresses. A plain string at a secret or trust position does not count, and
//! a reference's own text never counts.
//!
//! A secret reference the operator wrote (at a secret or reference position, or anywhere a converting bind took
//! one) counts by its RESOLVED value, read the same way, its host only in canonical form (ruling option a). It is
//! resolved only when the plain strings leave an endpoint unnamed, through the `RefSource` the bind resolves plugin settings with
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

/// What a resolved reference value names, read inside the caller's wiped buffer by the same rule as a plain
/// setting ([`authority_of`]): the authority is cut out in place and its userinfo dropped before any helper sees
/// it. The host is read only in the canonical form the freeze dials ([`canonical_host`]): nothing of a resolved
/// value is percent-decoded or IDNA-mapped, so no unwiped copy of it is made.
fn resolved_authority(value: &[u8]) -> Option<(Host, Option<u16>)> {
    authority_of(core::str::from_utf8(value).ok()?, canonical_host)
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
    /// Whether `module` answers to an admitted image that is not compiled into this build. A module no image
    /// answers to (a core-served source) is not dropped in.
    fn dropped_in(&self, module: &str) -> bool {
        self.resolve_module(module)
            .is_some_and(|(identity, _, _)| !self.images.linked(identity))
    }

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
            // R1-CHECK-ENDPOINTS point 3: a value a dropped-in secret image produces is that plugin's, not the
            // operator's: it names nothing, and it is not resolved for the comparison.
            if reference.is_none()
                || reference
                    .source_module()
                    .is_some_and(|m| self.dropped_in(m))
            {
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
        if open.is_empty() {
            return Ok(());
        }
        if !deferred {
            return Err(refusal(s.name, module));
        }
        // Deferred: a reference `--validate` could not resolve may name what is still unnamed; the open judges it
        // before any dial. `--validate` never reports that as judged: one note per such endpoint, core text only.
        let of = open.len();
        for (at, _) in open.iter().enumerate() {
            tracing::warn!(
                instance = s.name,
                module,
                endpoint = at + 1,
                of,
                "a private-reach CHECK endpoint is not judged: resolved at open (only a secret reference \
                 --validate does not resolve may name its host; the open refuses it unless the resolved value does)"
            );
        }
        Ok(())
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

/// The host and port a declared endpoint dials, in the canonical form core freezes, read as frozen: the freeze
/// already removed one trailing dot, so none is removed again ([`declared_host`]). None: a unix socket (no host;
/// core's own `unix_paths` gate it) or a dest the freeze refuses anyway.
fn declared_authority(ep: &DeclaredEndpoint) -> Option<(Host, u16)> {
    let canonical = NetworkEndpoint::new(ep.op, ep.flags, &ep.dest)?;
    let dest = &*canonical.dest;
    if dest.starts_with("unix:") {
        return None;
    }
    let authority = dest.split_once("://").map_or(dest, |(_, rest)| rest);
    match host_port(authority, declared_host)? {
        (host, Some(port)) => Some((host, port)),
        (_, None) => None,
    }
}

/// What one plain settings string names ([`authority_of`], the host normalised by [`host_of`]).
fn written_authority(raw: &str) -> Option<(Host, Option<u16>)> {
    authority_of(raw, host_of)
}

/// R1-CHECK-ENDPOINTS points 1 and 2: what one string names, until the image declares its endpoint-carrying
/// setting paths. An IP literal (`10.0.0.9`, `fd00::9`, `[fd00::9]`) names its address at any port. A URL
/// (`scheme://authority...`) names its host at its explicit port, else at its scheme's default port; a scheme
/// with no default ([`default_port`]) and no port names nothing. A schemeless `host:port` names the host at that
/// port. Anything else names nothing: a bare word (`mysql`), a DNS name with no port, `user@host` with no scheme.
fn authority_of(raw: &str, read: fn(&str) -> Option<Host>) -> Option<(Host, Option<u16>)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    if let Some(ip) = ip_literal(raw) {
        return Some((Host::Ip(ip), None));
    }
    let (host, port) = match raw.split_once("://") {
        Some((scheme, rest)) => {
            if !valid_scheme(scheme) {
                return None;
            }
            let authority = rest.split(['/', '\\', '?', '#']).next()?;
            let host_port_text = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            let (host, port) = host_port(host_port_text, read)?;
            (host, port.or_else(|| default_port(scheme))?)
        }
        None => {
            let (host, port) = host_port(raw, read)?;
            (host, port?)
        }
    };
    Some((host, Some(port)))
}

/// An IP literal written alone: an IPv4 or IPv6 address, or an IPv6 address in brackets.
fn ip_literal(raw: &str) -> Option<IpAddr> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(raw);
    inner.parse::<IpAddr>().ok()
}

/// `scheme` as RFC 3986 spells one.
fn valid_scheme(scheme: &str) -> bool {
    scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// The port a URL of `scheme` states when it writes none: the registered default of the web schemes and of the
/// infrastructure schemes an operator writes as a URL. Any other scheme states no port.
fn default_port(scheme: &str) -> Option<u16> {
    const DEFAULTS: &[(&str, u16)] = &[
        ("http", 80),
        ("https", 443),
        ("ws", 80),
        ("wss", 443),
        ("postgres", 5432),
        ("postgresql", 5432),
        ("mysql", 3306),
        ("mariadb", 3306),
        ("redis", 6379),
        ("rediss", 6379),
        ("valkey", 6379),
        ("valkeys", 6379),
        ("mongodb", 27017),
        ("amqp", 5672),
        ("amqps", 5671),
        ("nats", 4222),
        ("ldap", 389),
        ("ldaps", 636),
    ];
    DEFAULTS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(scheme))
        .map(|(_, port)| *port)
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`, the host read by `read`. A port is 1-65535 in decimal digits.
fn host_port(text: &str, read: fn(&str) -> Option<Host>) -> Option<(Host, Option<u16>)> {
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
        (read(host)?, port)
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

/// A plain setting's host, normalised as the freeze normalises a dest (case, IDNA, percent-encoding, one
/// trailing dot).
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

/// A frozen dest's host, as frozen: an IP literal, or the canonical name with nothing stripped again.
fn declared_host(host: &str) -> Option<Host> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(Host::Ip(ip));
    }
    (!host.is_empty()).then(|| Host::Name(SecureString::from(host.to_owned())))
}

/// A resolved value's host, only in the canonical form the freeze dials: an IP literal, or ASCII letters, digits,
/// `-` and `.` (any case), one trailing dot removed. Nothing is decoded or mapped; the one copy made (lower-cased,
/// at its final size) is adopted by wiped custody at once.
fn canonical_host(host: &str) -> Option<Host> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(Host::Ip(ip));
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return None;
    }
    Some(Host::Name(SecureString::from(name.to_ascii_lowercase())))
}

/// Every string in `node` that names a host, skipping the opaque positions and references at `refs` positions.
fn collect(
    node: &Value,
    at: &mut Vec<String>,
    opaque: &[Vec<String>],
    refs: &[Vec<String>],
    out: &mut Vec<(Host, Option<u16>)>,
) {
    plain_scalars(node, at, opaque, refs, &mut |_, node| {
        if let Some(found) = node.as_str().and_then(written_authority) {
            out.push(found);
        }
        true
    });
}

/// Every plain scalar of `node` (a string or a number) with its position, skipping the opaque positions and
/// references at `refs` positions. `visit` answering false stops the walk; so does this answering false.
fn plain_scalars(
    node: &Value,
    at: &mut Vec<String>,
    opaque: &[Vec<String>],
    refs: &[Vec<String>],
    visit: &mut dyn FnMut(&[String], &Value) -> bool,
) -> bool {
    if opaque.iter().any(|p| names(p, at)) {
        return true;
    }
    if !node.is_str() && refs.iter().any(|p| names(p, at)) {
        return true;
    }
    match node.get_type() {
        JsonType::Object => {
            if let Some(map) = node.as_object() {
                for (key, child) in map.iter() {
                    at.push(key.to_owned());
                    let more = plain_scalars(child, at, opaque, refs, visit);
                    at.pop();
                    if !more {
                        return false;
                    }
                }
            }
        }
        JsonType::Array => {
            if let Some(items) = node.as_array() {
                for (i, child) in items.iter().enumerate() {
                    at.push(i.to_string());
                    let more = plain_scalars(child, at, opaque, refs, visit);
                    at.pop();
                    if !more {
                        return false;
                    }
                }
            }
        }
        JsonType::String | JsonType::Number => return visit(at, node),
        _ => {}
    }
    true
}

/// A whole port scalar: a JSON integer 1-65535 or a string of decimal digits naming one.
fn port_scalar(node: &Value) -> Option<u16> {
    let port = match node.as_str() {
        Some(text)
            if !text.is_empty() && text.len() <= 5 && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            text.parse::<u16>().ok()?
        }
        Some(_) => return None,
        None => u16::try_from(node.as_u64()?).ok()?,
    };
    (port != 0).then_some(port)
}

/// R1-CHECK-ENDPOINTS 3a: an open's settled CONFIG answer is written back to config.yaml and read as the
/// operator's bag on the next boot, where it decides private reach, so it may name no (host, port) the
/// operator's own bag did not write (the thing checked must not write its own allow-list). The first pointer of
/// `settled` whose plain string names an authority ([`written_authority`], at the opaque and reference
/// positions [`Registry::judge_operator_reach`] skips) the operator did not write. A settled `(host, port)`
/// passes when `operator` names that host at that port (an explicit port or its scheme's default, or a bare IP
/// literal, which names any port: [`strike_one`]'s rule), or when the operator wrote the host as a whole plain
/// string ([`host_of`]) and the port is a whole port scalar of his bag ([`port_scalar`]): the host + port join.
/// A settled bare IP literal (any port) passes only when the operator wrote that bare IP literal. None: every
/// authority `settled` names is the operator's. `operator` None (not JSON) writes nothing. `opaque` are the
/// D_SECRET_PATH and D_TRUST_PATH pointers, `refs` the D_REF_PATH pointers.
pub(crate) fn introduced_host(
    operator: Option<&Value>,
    settled: &Value,
    opaque: &[&str],
    refs: &[&str],
) -> Option<String> {
    let opaque: Vec<Vec<String>> = opaque.iter().filter_map(|p| tokens(p)).collect();
    let refs: Vec<Vec<String>> = refs.iter().filter_map(|p| tokens(p)).collect();
    let mut named: Vec<(Host, Option<u16>)> = Vec::new();
    let mut bare: Vec<Host> = Vec::new();
    let mut ports: Vec<u16> = Vec::new();
    if let Some(operator) = operator {
        plain_scalars(operator, &mut Vec::new(), &opaque, &refs, &mut |_, node| {
            if let Some(port) = port_scalar(node) {
                ports.push(port);
            }
            if let Some(raw) = node.as_str() {
                if let Some(found) = written_authority(raw) {
                    named.push(found);
                } else if let Some(host) = host_of(raw.trim()) {
                    bare.push(host);
                }
            }
            true
        });
    }
    let written = |host: &Host, port: Option<u16>| -> bool {
        named
            .iter()
            .any(|(h, p)| h == host && (p.is_none() || *p == port))
            || port.is_some_and(|port| bare.contains(host) && ports.contains(&port))
    };
    let mut introduced = None;
    plain_scalars(
        settled,
        &mut Vec::new(),
        &opaque,
        &refs,
        &mut |at, node| match node.as_str().and_then(written_authority) {
            Some((host, port)) if !written(&host, port) => {
                introduced = Some(pointer_of(at));
                false
            }
            _ => true,
        },
    );
    introduced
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
