// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Egress endpoint freezing, operator-infrastructure reach enforcement, and FETCH/OPEN admission.

use busbar_plugin_sdk::host_side::codec::check::{holds_any, SETTLED_TAGS};
use busbar_plugin_sdk::host_side::{transport_verdict, Verdict};
use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Value};
use busbar_plugin_sdk::need::{egress, need_flag, op};
use busbar_plugin_sdk::net::{canonical_network_authority, dest_holds_userinfo, IpAddr, Ipv6Addr};
use busbar_plugin_sdk::plugin::{ENDPOINTS_MAX, ENDPOINT_DEST_MAX};
use busbar_plugin_sdk::records::{endpoint_purpose, tag, EndpointPathRec, FormatsRec, Records};
use busbar_plugin_sdk::records::{FMT_CHECK_SETTLES, FMT_NARRATES};

pub use busbar_plugin_sdk::host_side::Accept;

/// Refusal code when a private-reach endpoint is not named in operator config.
pub const PRIVATE_REACH_CODE: u16 = 3164;

pub(crate) fn bad_unix_path(path: &str) -> bool {
    !path.starts_with('/')
        || path.len() < 2
        || path.len() > 107
        || path.contains('\0')
        || path.contains("//")
        || path.contains("/./")
        || path.contains("/../")
        || path.ends_with("/.")
        || path.ends_with("/..")
}

/// Canonical frozen endpoint declared during `CHECK` (`scheme://host:port`, `host:port`, or `unix:` path).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub op: u32,
    pub flags: u32,
    pub dest: Box<str>,
}

impl Endpoint {
    /// Parses and canonicalizes a declared endpoint, returning `None` if malformed or disallowed.
    pub fn of(op_: u32, flags: u32, dest: &str) -> Option<Self> {
        let known = need_flag::TLS_MASK | need_flag::EGRESS_MASK;
        let tls = flags & need_flag::TLS_MASK;
        if dest.len() > ENDPOINT_DEST_MAX
            || flags & !known != 0
            || flags >> need_flag::EGRESS_SHIFT > egress::LOOPBACK_ALLOWED
            || dest_holds_userinfo(dest)
        {
            return None;
        }
        let dest: Box<str> = if op_ == op::OPEN {
            match dest.strip_prefix("unix:") {
                Some(path) => {
                    if tls != need_flag::TLS_NONE || bad_unix_path(path) {
                        return None;
                    }
                    dest.into()
                }
                None => canonical_network_authority(dest, None)?,
            }
        } else if op_ == op::FETCH {
            if dest.contains(['#', '\\'])
                || dest
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return None;
            }
            let (scheme, rest) = dest.split_once("://")?;
            let secured = matches!(tls, need_flag::TLS_REQUIRED | need_flag::TLS_MUTUAL);
            let (scheme, port) = if scheme.eq_ignore_ascii_case("https") && secured {
                ("https", 443)
            } else if scheme.eq_ignore_ascii_case("http") && tls == need_flag::TLS_NONE {
                ("http", 80)
            } else {
                return None;
            };
            let authority = rest.split(['/', '?']).next()?;
            let authority = canonical_network_authority(authority, Some(port))?;
            format!("{scheme}://{authority}").into_boxed_str()
        } else {
            return None;
        };
        Some(Self {
            op: op_,
            flags,
            dest,
        })
    }

    impl_one! { pub fn class(&self) -> u32 { self.flags >> need_flag::EGRESS_SHIFT } }
}

/// Address reachability tier permitted for an outbound dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Public,
    Loopback,
    /// Any non-metadata address (operator-infrastructure and core-configured dials).
    Private,
}

/// Whether an instance's `private_reach` consent list covers canonical endpoint `dest`
/// (`scheme://host:port` for FETCH, or `host:port` for OPEN).
pub fn private_reach_covers(lifts: &[String], dest: &str) -> bool {
    fn split(a: &str) -> (&str, Option<&str>) {
        if let Some((h, r)) = a.strip_prefix('[').and_then(|v| v.split_once(']')) {
            return (h, r.strip_prefix(':'));
        }
        match a.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            _ => (a, None),
        }
    }
    let (d_scheme, d_auth) = dest
        .split_once("://")
        .map_or((None, dest), |(s, a)| (Some(s), a));
    let (d_host, d_port) = split(d_auth);
    if d_host.is_empty() {
        return false;
    }
    lifts
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|e| {
            let (p_scheme, rest) = e.split_once("://").map_or((None, e), |(s, r)| {
                (Some(s), r.split(['/', '?', '#']).next().unwrap_or_default())
            });
            let scheme_ok = match (d_scheme, p_scheme) {
                (Some(d), Some(p)) => p.eq_ignore_ascii_case(d),
                (_, None) => true,
                (None, Some(_)) => false,
            };
            let (p_host, p_port) = split(rest);
            let port_ok = match (p_scheme, p_port) {
                (_, Some("*")) | (None, None) => true,
                (_, Some(p)) => Some(p) == d_port,
                (Some(ps), None) => {
                    let def = ps
                        .eq_ignore_ascii_case("https")
                        .then_some("443")
                        .or_else(|| ps.eq_ignore_ascii_case("http").then_some("80"));
                    d_port.is_some() && d_port == def
                }
            };
            scheme_ok && port_ok && crate::tls::matches(p_host, d_host)
        })
}

/// Evaluates allowed [`Reach`] for a FETCH without plaintext or `private_reach` lifts.
impl_one! { pub fn admitted(frozen: &[Endpoint], url: &str, class: u32) -> Option<Reach> { admitted_with_consent(frozen, url, class, false, &[]) } }

/// Evaluates allowed [`Reach`] for a FETCH with optional plaintext acceptance and `private_reach` consent.
pub fn admitted_with_consent(
    frozen: &[Endpoint],
    url: &str,
    class: u32,
    plaintext: bool,
    private_reach: &[String],
) -> Option<Reach> {
    if class > egress::LOOPBACK_ALLOWED {
        return None;
    }
    let is_http = plaintext
        && url
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"));
    let class_bits = class << need_flag::EGRESS_SHIFT;
    let endpoint = Endpoint::of(
        op::FETCH,
        if is_http { 0 } else { need_flag::TLS_REQUIRED } | class_bits,
        url,
    )?;
    let matches = || {
        frozen.contains(&endpoint)
            || (is_http
                && Endpoint::of(op::FETCH, need_flag::TLS_REQUIRED | class_bits, url)
                    .is_some_and(|e| frozen.contains(&e)))
    };
    let lifted = if private_reach_covers(private_reach, &endpoint.dest) {
        Reach::Private
    } else {
        Reach::Public
    };
    match class {
        egress::OPERATOR_INFRASTRUCTURE => matches().then_some(lifted),
        egress::LOOPBACK_ALLOWED => matches().then_some(if lifted == Reach::Private {
            Reach::Private
        } else {
            Reach::Loopback
        }),
        _ => Some(lifted),
    }
}

pub(crate) struct Check<'a> {
    pub name: &'a str,
    pub module: &'a str,
    pub accept: Accept,
    pub config: &'a [u8],
    pub describe: &'a [u8],
    pub defer: bool,
}

/// Validates a `CHECK` answer's endpoints against transport acceptance and operator-reach policy, returning frozen endpoints.
pub(crate) fn judged(
    answer: &[u8],
    c: &Check<'_>,
) -> Result<(Box<[Endpoint]>, Vec<String>), String> {
    let name = c.name;
    let mut declared: Vec<(u32, u32, String)> = Vec::new();
    busbar_plugin_sdk::host_side::codec::check::read_endpoints(answer, &mut |endpoint| {
        if dest_holds_userinfo(endpoint.dest) {
            return Err(busbar_plugin_sdk::net::DEST_USERINFO_REFUSED);
        }
        declared.push((endpoint.op, endpoint.flags, endpoint.dest.to_owned()));
        Ok(())
    })
    .map_err(|why| format!("{name}: the plugin declared an invalid ENDPOINT ({why})"))?;
    let formats = formats(c.describe);
    if formats & FMT_CHECK_SETTLES == 0 {
        match holds_any(answer, &SETTLED_TAGS) {
            Err(_) => return Err(format!("{name}: the check answer holds a malformed record")),
            Ok(true) => {
                return Err(format!(
                    "{name}: the check answer holds settled records, but the image does not state \
                     FMT_CHECK_SETTLES"
                ))
            }
            Ok(false) => {}
        }
    }
    if formats & FMT_NARRATES == 0 {
        match holds_any(answer, &[tag::BOOT_LINE]) {
            Err(_) => return Err(format!("{name}: the answer holds a malformed record")),
            Ok(true) => {
                return Err(format!(
                    "{name}: the answer holds boot lines, but the image does not state FMT_NARRATES"
                ))
            }
            Ok(false) => {}
        }
    }
    transported(name, c.module, c.accept, &declared)?;
    let readable: Vec<Endpoint> = declared
        .iter()
        .filter_map(|(op_, flags, dest)| Endpoint::of(*op_, *flags, dest))
        .collect();
    let lines = operator_reach(name, c.module, c.config, c.describe, &readable, c.defer)?;
    let mut out: Vec<Endpoint> = Vec::new();
    for (op_, flags, dest) in &declared {
        let endpoint = Endpoint::of(*op_, *flags, dest)
            .ok_or_else(|| format!("{name}: CHECK declared an invalid network endpoint"))?;
        match out
            .iter()
            .find(|e| e.op == endpoint.op && e.dest == endpoint.dest)
        {
            Some(held) if held.flags != endpoint.flags => {
                return Err(format!(
                    "{name}: CHECK network authority is missing, repeated or contradictory"
                ))
            }
            Some(_) => {}
            None => out.push(endpoint),
        }
    }
    if out.len() > ENDPOINTS_MAX {
        return Err(format!(
            "{name}: CHECK network authority is missing, repeated or contradictory"
        ));
    }
    Ok((out.into_boxed_slice(), lines))
}

fn formats(describe: &[u8]) -> u32 {
    Records::new(describe)
        .flatten()
        .find(|rec| rec.tag == tag::D_FORMATS)
        .and_then(|rec| rec.pod::<FormatsRec>().ok())
        .map_or(0, |formats| formats.flags)
}

/// Enforces cloud-metadata denial and `insecure_transport.accept` parity over declared endpoints.
pub(crate) fn transported(
    name: &str,
    module: &str,
    accept: Accept,
    declared: &[(u32, u32, String)],
) -> Result<(), String> {
    let (mut plain, mut waived) = (false, false);
    for (_, flags, dest) in declared {
        if let Some(host) = busbar_plugin_sdk::net::target_host(dest) {
            if busbar_plugin_sdk::net::host_is_cloud_metadata(&host)
                || busbar_plugin_sdk::net::host_is_link_local_v6(&host)
                || crate::needs::is_extra_blocked(&host)
            {
                return Err(format!(
                    "BUSBAR-3132: {name} (module {module}) declares the endpoint `{dest}`, which targets a blocked \
                     cloud-metadata host '{host}' (cloud-metadata/IMDS endpoints are denied and no configuration \
                     admits them)"
                ));
            }
        }
        match transport_verdict(accept, flags & need_flag::TLS_MASK, dest) {
            Verdict::Refuse => return Err(plaintext_refusal(name, module, dest)),
            Verdict::Plain => plain = true,
            Verdict::WaiveVerify => waived = true,
            Verdict::Verify => {}
        }
    }
    if declared.is_empty() {
        return Ok(());
    }
    let unused = (accept.0 & Accept::PLAINTEXT != 0 && !plain)
        || (accept.0 & Accept::UNVERIFIED_TLS != 0 && !waived);
    if unused {
        return Err(format!(
            "BUSBAR-3163: {name} (module {module}) sets insecure_transport, but none of its declared endpoints \
             needs it"
        ));
    }
    Ok(())
}

fn plaintext_refusal(name: &str, module: &str, dest: &str) -> String {
    let names = |prefix: &str| {
        dest.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    let class = if names("unix:") {
        "unix socket"
    } else if names("http://") {
        "http"
    } else {
        "tcp"
    };
    let host = dest_host(dest);
    format!(
        "BUSBAR-3160: {name} (module {module}) would connect to {dest} without TLS ({class}, plaintext).\n\
         busbar 1.6.0 connects only over verified TLS, and nothing is exempt: not loopback, not unix sockets.\n\
         Fix it one of two ways:\n\
         \x20 1. Turn on TLS for this connection (the plugin's docs name its TLS setting) and make the server's\n\
         \x20    certificate verifiable: put its CA under outbound.tls.trust_anchors, or pin its key under\n\
         \x20    outbound.tls.destinations (match: {host}, verify: pin).\n\
         \x20 2. If verified TLS is not possible here, accept the risk explicitly. Add this line to the {name}\n\
         \x20    block of your configuration, and replace the reason:\n\
         \x20      insecure_transport: {{ accept: plaintext, reason: \"<why this is acceptable>\" }}\n\
         See https://getbusbar.com/docs/1.6/errors/BUSBAR-3160 and docs/migration-1.6.md#transport-security"
    )
}

fn dest_host(dest: &str) -> &str {
    let rest = ["https://", "http://"]
        .iter()
        .find_map(|scheme| {
            dest.get(..scheme.len())
                .filter(|head| head.eq_ignore_ascii_case(scheme))
                .and_then(|_| dest.get(scheme.len()..))
        })
        .unwrap_or(dest);
    if rest
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("unix:"))
    {
        return rest;
    }
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.strip_prefix('[') {
        Some(inner) => inner
            .find(']')
            .and_then(|end| authority.get(..end + 2))
            .unwrap_or(authority),
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Host {
    Ip(IpAddr),
    Name(String),
}

impl Host {
    fn shown(&self, port: u16) -> String {
        match self {
            Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
            Host::Ip(ip) => format!("{ip}:{port}"),
            Host::Name(name) => format!("{name}:{port}"),
        }
    }
}

struct Positions {
    fetch: Vec<Vec<String>>,
    secret_paths: Vec<Vec<String>>,
}

impl Positions {
    fn of(describe: &[u8]) -> Self {
        let text = |body: &[u8]| std::str::from_utf8(body).ok().and_then(tokens);
        let mut out = Self {
            fetch: Vec::new(),
            secret_paths: Vec::new(),
        };
        for rec in Records::new(describe).flatten() {
            match rec.tag {
                tag::D_ENDPOINT_PATH => {
                    let Ok((head, pointer)) = rec.pod_tail::<EndpointPathRec>() else {
                        continue;
                    };
                    if head.purpose == endpoint_purpose::FETCH {
                        out.fetch.extend(text(pointer));
                    }
                }
                tag::D_SECRET_PATH | tag::D_REF_PATH => out.secret_paths.extend(text(rec.body)),
                _ => {}
            }
        }
        out
    }
}

/// Verifies every private-reach frozen endpoint is named (host + port) in an operator-configured `fetch` position.
/// When `defer` is true (`--validate`), unresolved secret/reference positions are deferred to `open`.
pub(crate) fn operator_reach(
    name: &str,
    module: &str,
    config: &[u8],
    describe: &[u8],
    frozen: &[Endpoint],
    defer: bool,
) -> Result<Vec<String>, String> {
    let mut open: Vec<(Host, u16)> = frozen
        .iter()
        .filter(|e| {
            matches!(
                e.class(),
                egress::OPERATOR_INFRASTRUCTURE | egress::LOOPBACK_ALLOWED
            )
        })
        .filter_map(declared_authority)
        .collect();
    if open.is_empty() {
        return Ok(Vec::new());
    }
    let positions = Positions::of(describe);
    let doc = json::parse_value(config).ok();
    let mut values: Vec<(String, &Value)> = Vec::new();
    if let Some(doc) = &doc {
        for pattern in &positions.fetch {
            walk(doc, pattern, &mut Vec::new(), &mut values);
        }
    }
    let (mut lines, mut references) = (Vec::new(), Vec::new());
    for (at, node) in &values {
        let tokens = pointer_tokens_of(at);
        if positions.secret_paths.iter().any(|p| names(p, &tokens)) {
            references.push((at.clone(), *node));
            continue;
        }
        if node.is_object() {
            references.push((at.clone(), *node));
            continue;
        }
        let Some(listed) = node.as_str().and_then(|text| authority_of(text, host_of)) else {
            continue;
        };
        for (host, port) in listed {
            let Some(port) = port else {
                return Err(refusal(name, module, Some(at.as_str())));
            };
            let before = open.len();
            open.retain(|(h, p)| !(*h == host && *p == port));
            if defer && open.len() < before {
                lines.push(format!(
                    "private reach: {} (module {}): the setting at {} grants {}",
                    name.escape_debug(),
                    module.escape_debug(),
                    at.escape_debug(),
                    host.shown(port).escape_debug()
                ));
            }
        }
    }
    let mut deferred = Vec::new();
    for (at, node) in references {
        if open.is_empty() {
            break;
        }
        let listed = match node.as_str() {
            // Resolved reference positions only accept canonical host forms (no decoding/IDNA).
            Some(text) if !defer => authority_of(text, canonical_host).unwrap_or_default(),
            _ if defer => {
                deferred.push(at);
                continue;
            }
            _ => {
                let shown = if at.is_empty() {
                    "the top of the config"
                } else {
                    at.as_str()
                };
                return Err(format!(
                    "{name}: {at}: the secret reference at {shown} could not be resolved"
                ));
            }
        };
        if listed.iter().any(|(_, port)| port.is_none()) {
            return Err(refusal(name, module, Some(at.as_str())));
        }
        for (host, port) in &listed {
            if let Some(port) = *port {
                open.retain(|(h, p)| !(h == host && *p == port));
            }
        }
    }
    if open.is_empty() {
        return Ok(lines);
    }
    if deferred.is_empty() {
        return Err(refusal(name, module, None));
    }
    for at in deferred {
        lines.push(format!(
            "private reach: {} (module {}): the setting at {} holds a secret reference; not judged: resolved at open",
            name.escape_debug(),
            module.escape_debug(),
            at.escape_debug()
        ));
    }
    Ok(lines)
}

fn refusal(name: &str, module: &str, portless: Option<&str>) -> String {
    let code = PRIVATE_REACH_CODE;
    match portless {
        Some(setting) => format!(
            "BUSBAR-{code}: {name} (module {module}) declares an endpoint in a private-reach egress class (operator \
             infrastructure or loopback), and its endpoint setting at {setting} names a host without a port; state \
             the port: write it as host:port or as a URL with its port (only an http, https, ws or wss URL may leave \
             its default). See https://getbusbar.com/docs/1.6/errors/BUSBAR-{code}"
        ),
        None => format!(
            "BUSBAR-{code}: {name} (module {module}) declares an endpoint in a private-reach egress class (operator \
             infrastructure or loopback) whose host and port no endpoint setting of the instance names; such an \
             endpoint is admitted only when a value the operator writes at one of the module's declared fetch \
             endpoint settings names it. See https://getbusbar.com/docs/1.6/errors/BUSBAR-{code}"
        ),
    }
}

/// Collects RFC 6901 JSON pointers matching `pattern` (`*` wildcard) under `node` in document order.
fn walk<'v>(
    node: &'v Value,
    pattern: &[String],
    at: &mut Vec<String>,
    out: &mut Vec<(String, &'v Value)>,
) {
    let Some((head, rest)) = pattern.split_first() else {
        let pointer = pointer_of(at);
        if !out.iter().any(|(p, _)| *p == pointer) {
            out.push((pointer, node));
        }
        return;
    };
    if let Some(object) = node.as_object() {
        for (key, child) in object.iter() {
            if head == "*" || head == key {
                at.push(key.to_owned());
                walk(child, rest, at, out);
                at.pop();
            }
        }
    } else if let Some(items) = node.as_array() {
        for (i, child) in items.iter().enumerate() {
            if head == "*" || *head == i.to_string() {
                at.push(i.to_string());
                walk(child, rest, at, out);
                at.pop();
            }
        }
    }
}

fn pointer_of(at: &[String]) -> String {
    let mut out = String::new();
    for token in at {
        out.push('/');
        out.push_str(&token.replace('~', "~0").replace('/', "~1"));
    }
    out
}

impl_one! {
    fn pointer_tokens_of(pointer: &str) -> Vec<String> { tokens(pointer).unwrap_or_default() }
}

fn tokens(pointer: &str) -> Option<Vec<String>> {
    let rest = pointer.strip_prefix('/')?;
    rest.split('/')
        .map(|token| {
            let mut decoded = String::with_capacity(token.len());
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                if c != '~' {
                    decoded.push(c);
                    continue;
                }
                match chars.next()? {
                    '0' => decoded.push('~'),
                    '1' => decoded.push('/'),
                    _ => return None,
                }
            }
            Some(decoded)
        })
        .collect()
}

impl_one! {
    fn names(pattern: &[String], at: &[String]) -> bool { pattern.len() == at.len() && pattern.iter().zip(at).all(|(p, a)| p == "*" || p == a) }
}

fn declared_authority(e: &Endpoint) -> Option<(Host, u16)> {
    if e.dest.starts_with("unix:") {
        return None;
    }
    let authority = e.dest.split_once("://").map_or(&*e.dest, |(_, rest)| rest);
    let declared = |host: &str| -> Option<Host> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(Host::Ip(ip));
        }
        (!host.is_empty()).then(|| Host::Name(host.to_owned()))
    };
    match host_port(authority, declared)? {
        (host, Some(port)) => Some((host, port)),
        (_, None) => None,
    }
}

/// Parses host/port authorities from a config value (bare host, `host:port`, URL, or comma-separated authority list).
pub(crate) fn authority_of(
    raw: &str,
    read: fn(&str) -> Option<Host>,
) -> Option<Vec<(Host, Option<u16>)>> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    let inner = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']'));
    let literal = inner.unwrap_or(raw);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Some(vec![(Host::Ip(ip), None)]);
    }
    match raw.split_once("://") {
        Some((scheme, rest)) => {
            let valid = scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
            if !valid {
                return None;
            }
            let authority = rest.split(['/', '\\', '?', '#']).next()?;
            let listed = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            listed
                .split(',')
                .map(|one| {
                    let (host, port) = host_port(one, read)?;
                    Some((host, port.or_else(|| default_port(scheme))))
                })
                .collect()
        }
        None if raw.contains('@') => None,
        None => Some(vec![host_port(raw, read)?]),
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    const DEFAULTS: &[(&str, u16)] = &[("http", 80), ("https", 443), ("ws", 80), ("wss", 443)];
    DEFAULTS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(scheme))
        .map(|(_, port)| *port)
}

fn host_port(text: &str, read: impl Fn(&str) -> Option<Host>) -> Option<(Host, Option<u16>)> {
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

pub(crate) fn host_of(host: &str) -> Option<Host> {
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
    let name = busbar_plugin_sdk::net::extract_normalized_authority_host(host)?;
    (!name.is_empty()).then(|| Host::Name(name.to_ascii_lowercase()))
}

// Accepts only canonical IP literals or ASCII hostnames (no decoding or IDNA mapping).
fn canonical_host(host: &str) -> Option<Host> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(Host::Ip(ip));
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    let readable = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
    readable.then(|| Host::Name(name.to_ascii_lowercase()))
}
