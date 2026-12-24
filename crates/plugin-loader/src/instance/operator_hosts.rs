// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Private-reach endpoint authorization for plugin CHECK endpoints.
//!
//! A plugin endpoint in a private-reach egress class (operator infrastructure or loopback) is
//! admitted only when an operator-written value at a declared `fetch` `D_ENDPOINT_PATH` position
//! names its exact host and port. Plain strings at secret positions and plugin-supplied defaults
//! grant nothing. Secret references at `fetch` positions are resolved only if plain values leave
//! an endpoint unnamed, kept in wiped custody (`SecureVec`/`SecureString`), and never trusted
//! when produced by a dropped-in secret plugin. Refusals emit `BUSBAR-3164` without echoing
//! hosts or values and are rate-limited to [`set_reach_audit`].

use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use busbar_contract::json;
use busbar_contract::net::{IpAddr, Ipv6Addr};
use busbar_contract::secure::{
    decode_json_string, JsonKind, SecureJson, SecureJsonView, SecureString, SecureVec,
};
use busbar_contract::spans::{self, resolve_pointer, Resolved};
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::records::tag;
use busbar_plugin_sdk::secret::SUGAR_ROLE_FILL;
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::binder::{BindError, NetworkEndpoint, RefSource};
use busbar_ports::codec::endpoint_paths::{pointer_tokens, EndpointPath, Purpose};

use super::{DeclaredEndpoint, InstanceSpec, OpenError, Registry};
use crate::chains::Unresolved;

/// Error code for an unnamed private-reach endpoint refusal (`CONFIG_PRIVATE_REACH_UNNAMED`).
pub const PRIVATE_REACH_CODE: u16 = 3164;

#[derive(PartialEq, Eq)]
enum Host {
    Ip(IpAddr),
    /// Lowercase, IDNA-mapped, single trailing dot stripped; wiped on drop in case it came from a secret.
    Name(SecureString),
}

/// Ordinal above all `D_REF_PATH` ordinals so comparison scrub registrations never clobber binding slots.
const COMPARISON_BINDING: u32 = 0x4000_0000;

/// Audit sink invoked on private-reach refusal with `(instance, module)` (never the host).
pub type ReachAudit = fn(instance: &str, module: &str);

static AUDIT: OnceLock<ReachAudit> = OnceLock::new();

/// Per-instance rate-limit window for private-reach refusal audits.
pub const AUDIT_WINDOW: Duration = Duration::from_secs(60);
const AUDIT_REMEMBERED: usize = 4096;

static AUDITED: Mutex<Vec<(Box<str>, Instant)>> = Mutex::new(Vec::new());

/// Install the process-wide private-reach refusal audit sink (set once; later calls are ignored).
pub fn set_reach_audit(sink: ReachAudit) {
    let _ = AUDIT.set(sink);
}

pub(crate) fn audit_due(
    audited: &mut Vec<(Box<str>, Instant)>,
    instance: &str,
    now: Instant,
) -> bool {
    if let Some((_, at)) = audited.iter_mut().find(|(i, _)| &**i == instance) {
        if now.saturating_duration_since(*at) < AUDIT_WINDOW {
            return false;
        }
        *at = now;
        return true;
    }
    if audited.len() == AUDIT_REMEMBERED {
        audited.remove(0);
    }
    audited.push((instance.into(), now));
    true
}

fn refused_reach(name: &str, module: &str, portless: Option<&str>) -> OpenError {
    let due = {
        let mut audited = AUDITED.lock().unwrap_or_else(PoisonError::into_inner);
        audit_due(&mut audited, name, Instant::now())
    };
    if due {
        if let Some(sink) = AUDIT.get() {
            sink(name, module);
        }
    }
    refusal(name, module, portless)
}

fn refusal(name: &str, module: &str, portless: Option<&str>) -> OpenError {
    let text = match portless {
        Some(setting) => format!(
            "BUSBAR-{PRIVATE_REACH_CODE}: {name} (module {module}) declares an endpoint in a private-reach egress \
             class (operator infrastructure or loopback), and its endpoint setting at {setting} names a host \
             without a port; state the port: write it as host:port or as a URL with its port (only an http, \
             https, ws or wss URL may leave its default). See \
             https://getbusbar.com/docs/1.6/errors/BUSBAR-{PRIVATE_REACH_CODE}"
        ),
        None => format!(
            "BUSBAR-{PRIVATE_REACH_CODE}: {name} (module {module}) declares an endpoint in a private-reach egress \
             class (operator infrastructure or loopback) whose host and port no endpoint setting of the instance \
             names; such an endpoint is admitted only when a value the operator writes at one of the module's \
             declared fetch endpoint settings names it. See \
             https://getbusbar.com/docs/1.6/errors/BUSBAR-{PRIVATE_REACH_CODE}"
        ),
    };
    OpenError::Config {
        code: refused::R_CONFIG,
        text,
        error: None,
    }
}

/// Outcome recorded by `--validate` for a private-reach endpoint grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Operator-written plain value naming this `host:port`.
    Host(Box<str>),
    /// Secret reference deferred to open-time resolution (no host shown).
    NotJudged,
}

/// Per-instance private-reach grant summary emitted by `--validate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachNote {
    pub instance: Box<str>,
    pub module: Box<str>,
    pub setting: Box<str>,
    pub reach: Reach,
}

const NOTES_KEPT: usize = 1024;

static NOTES: Mutex<Vec<ReachNote>> = Mutex::new(Vec::new());

fn note(n: ReachNote) {
    let mut notes = NOTES.lock().unwrap_or_else(PoisonError::into_inner);
    if notes.len() < NOTES_KEPT && !notes.contains(&n) {
        notes.push(n);
    }
}

/// Drain private-reach notes accumulated during `--validate`.
pub fn take_reach_notes() -> Vec<ReachNote> {
    core::mem::take(&mut *NOTES.lock().unwrap_or_else(PoisonError::into_inner))
}

fn gated(declared: &[DeclaredEndpoint]) -> Vec<(Host, u16)> {
    declared
        .iter()
        .filter(|ep| {
            matches!(
                ep.flags >> 16,
                egress::OPERATOR_INFRASTRUCTURE | egress::LOOPBACK_ALLOWED
            )
        })
        .filter_map(declared_authority)
        .collect()
}

fn fetch_tokens(paths: &[EndpointPath]) -> Vec<Vec<String>> {
    paths
        .iter()
        .filter(|p| p.purpose == Purpose::Fetch)
        .map(|p| p.tokens.iter().map(|t| t.to_string()).collect())
        .collect()
}

fn at_fetch_positions<'v>(
    doc: SecureJsonView<'v>,
    paths: &[EndpointPath],
) -> Vec<(Vec<SecureString>, SecureJsonView<'v>)> {
    let mut out = Vec::new();
    for pattern in fetch_tokens(paths) {
        walk(doc, &pattern, &mut Vec::new(), &mut out);
    }
    out
}

pub(crate) fn at_browser_redirect_positions<'v>(
    doc: SecureJsonView<'v>,
    paths: &[EndpointPath],
) -> Vec<(String, SecureJsonView<'v>)> {
    let mut out = Vec::new();
    for path in paths
        .iter()
        .filter(|p| p.purpose == Purpose::BrowserRedirect)
    {
        let pattern: Vec<String> = path.tokens.iter().map(|t| t.to_string()).collect();
        walk(doc, &pattern, &mut Vec::new(), &mut out);
    }
    out.into_iter()
        .map(|(at, node)| (pointer_of(&at), node))
        .collect()
}

fn walk<'v>(
    node: SecureJsonView<'v>,
    pattern: &[String],
    at: &mut Vec<SecureString>,
    out: &mut Vec<(Vec<SecureString>, SecureJsonView<'v>)>,
) {
    let Some((head, rest)) = pattern.split_first() else {
        if !out.iter().any(|(p, _)| p == at) {
            out.push((at.clone(), node));
        }
        return;
    };
    match node.kind() {
        JsonKind::Object => {
            for (key, child) in node.members() {
                if head == "*" || key.eq_str(head) {
                    at.push(SecureString::from(key.expose()));
                    walk(child, rest, at, out);
                    at.pop();
                }
            }
        }
        JsonKind::Array => {
            for (i, child) in node.items().enumerate() {
                if head == "*" || *head == i.to_string() {
                    at.push(SecureString::from(i.to_string()));
                    walk(child, rest, at, out);
                    at.pop();
                }
            }
        }
        _ => {}
    }
}

fn plain(
    doc: SecureJsonView<'_>,
    paths: &[EndpointPath],
    secret: &[Vec<String>],
    open: &mut Vec<(Host, u16)>,
    grants: &mut Vec<(String, String)>,
) -> Result<(), String> {
    for (setting, host, port) in fetch_values(doc, paths, secret) {
        let Some(port) = port else {
            return Err(setting);
        };
        for granted in strike(&host, port, open) {
            grants.push((setting.clone(), granted));
        }
    }
    Ok(())
}

fn fetch_values(
    doc: SecureJsonView<'_>,
    paths: &[EndpointPath],
    secret: &[Vec<String>],
) -> Vec<(String, Host, Option<u16>)> {
    let mut out = Vec::new();
    for (at, node) in at_fetch_positions(doc, paths) {
        if secret.iter().any(|p| names(p, &at)) {
            continue;
        }
        let Some(listed) = node
            .as_text()
            .and_then(|text| written_authority(text.expose()))
        else {
            continue;
        };
        let pointer = pointer_of(&at);
        for (host, port) in listed {
            out.push((pointer.clone(), host, port));
        }
    }
    out
}

/// Reject any settled `fetch` authority or secret reference not already present in the operator's
/// bag at a `fetch` position, so a plugin cannot write its own private-reach allowlist on config write-back.
pub(crate) fn settled_unwritten_host(
    operator: Option<&SecureJson>,
    settled: &SecureJson,
    paths: &[EndpointPath],
    secret: &[&str],
) -> Option<String> {
    let secret: Vec<Vec<String>> = secret.iter().filter_map(|p| tokens(p)).collect();
    let written: Vec<(Host, Option<u16>)> = operator
        .map(|doc| fetch_values(doc.view(), paths, &secret))
        .unwrap_or_default()
        .into_iter()
        .map(|(_, host, port)| (host, port))
        .collect();
    if let Some(at) = fetch_values(settled.view(), paths, &secret)
        .into_iter()
        .find(|(_, host, port)| !written.iter().any(|(h, p)| h == host && p == port))
        .map(|(at, _, _)| at)
    {
        return Some(at);
    }
    let references: Vec<SecureJsonView<'_>> = operator
        .map(|doc| at_fetch_positions(doc.view(), paths))
        .unwrap_or_default()
        .into_iter()
        .map(|(_, node)| node)
        .filter(|node| node.is_object())
        .collect();
    at_fetch_positions(settled.view(), paths)
        .into_iter()
        .find(|(_, node)| node.is_object() && !references.iter().any(|held| held.same(*node)))
        .map(|(at, _)| pointer_of(&at))
}

/// Reject duplicate object keys (or unparseable JSON) in settled config so two readers cannot
/// disagree on first-vs-last key precedence.
pub(crate) fn settled_repeated_member(settled: &[u8]) -> Option<String> {
    repeated_under(settled, 0)
}

fn repeated_under(b: &[u8], start: usize) -> Option<String> {
    let skip = |i: usize| {
        i + b
            .get(i..)
            .unwrap_or_default()
            .iter()
            .take_while(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
            .count()
    };
    let i = skip(start);
    match b.get(i) {
        Some(b'{') => {
            let Some(object) = spans::members(b, i) else {
                return Some(String::new());
            };
            for (n, member) in object.members.iter().enumerate() {
                let step = || pointer_of(core::slice::from_ref(&member.key));
                if object.members[..n].iter().any(|m| m.key == member.key) {
                    return Some(step());
                }
                if let Some(rest) = repeated_under(b, member.value_start) {
                    return Some(step() + &rest);
                }
            }
            None
        }
        Some(b'[') => {
            let mut at = skip(i + 1);
            if b.get(at) == Some(&b']') {
                return None;
            }
            let mut n = 0usize;
            loop {
                let Some(end) = spans::value_end(b, at) else {
                    return Some(String::new());
                };
                if let Some(rest) = repeated_under(b, at) {
                    return Some(format!("/{n}{rest}"));
                }
                at = skip(end);
                match b.get(at) {
                    Some(b',') => at = skip(at + 1),
                    Some(b']') => return None,
                    _ => return Some(String::new()),
                }
                n += 1;
            }
        }
        _ => None,
    }
}

fn strike(host: &Host, port: u16, open: &mut Vec<(Host, u16)>) -> Vec<String> {
    let mut granted = Vec::new();
    open.retain(|(h, p)| {
        let hit = h == host && *p == port;
        if hit {
            granted.push(shown(h, *p));
        }
        !hit
    });
    granted
}

fn shown(host: &Host, port: u16) -> String {
    match host {
        Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
        Host::Ip(ip) => format!("{ip}:{port}"),
        Host::Name(name) => format!("{}:{port}", name.as_str()),
    }
}

/// Parse a resolved secret in place using only `canonical_host` (no percent-decode or IDNA copy
/// outside wiped custody).
fn resolved_authority(value: &[u8]) -> Option<Vec<(Host, Option<u16>)>> {
    authority_of(core::str::from_utf8(value).ok()?, canonical_host)
}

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

pub(crate) struct Bind<'a> {
    pub(crate) id: u64,
    pub(crate) slot: u32,
    pub(crate) bound: &'a [u8],
    pub(crate) refs: &'a dyn RefSource,
    pub(crate) unresolved: Unresolved,
}

enum Written {
    /// A value the binder already resolved, with [`Registry::written_source_names_reach`] of its reference.
    Resolved(SecureVec, Option<bool>),
    Handle(u32),
}

impl Registry {
    /// Whether the secret source `module` (a configured instance, a module or a shorthand word) may
    /// authorize operator private reach. `None` when no admitted image answers to it.
    fn source_names_reach(&self, module: &str) -> Option<bool> {
        // A reference routes to the exact configured instance name first.
        let instance = self.applied_identity(KindCode::Secret, module);
        let identity = instance
            .as_deref()
            .and_then(|identity| self.resolve_module(identity))
            .or_else(|| self.resolve_module(module))
            .map(|(identity, _, _)| identity)
            .or_else(|| {
                self.sugars()
                    .iter()
                    .find(|sugar| &*sugar.word == module)
                    .map(|sugar| &*sugar.identity)
            })?;
        Some(self.images.may_name_operator_reach(identity))
    }

    /// [`Self::source_names_reach`] of the source an operator-written reference names: canonical
    /// `{module, settings}`, a core template, or a declared shorthand `{word: value}`.
    fn written_source_names_reach(&self, reference: SecureJsonView<'_>) -> Option<bool> {
        if let Some(module) = reference.get("module") {
            return self.source_names_reach(module.as_text()?.expose());
        }
        if let Some(template) = reference.get("template") {
            if let Some(source) = template.get("source") {
                return self.source_names_reach(source.get("module")?.as_text()?.expose());
            }
            let fill = self
                .sugars()
                .iter()
                .find(|sugar| sugar.role == SUGAR_ROLE_FILL)?;
            return self.source_names_reach(&fill.word);
        }
        let mut members = reference.members();
        let (Some((word, _)), None) = (members.next(), members.next()) else {
            return None;
        };
        self.source_names_reach(word.expose())
    }

    /// Enforce private-reach endpoint authorization at CHECK before freezing endpoints.
    /// Checks plain `fetch` settings first, then resolves `fetch` secret references if needed.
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
        let mut open = gated(declared);
        if open.is_empty() {
            return Ok(());
        }
        let module = self
            .resolve_module(s.identity)
            .map_or(s.identity, |(identity, _, _)| identity);
        let described = self
            .images
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .map(|e| &e.described);
        let paths = described.map(|d| d.endpoint_paths()).unwrap_or_default();
        let secret: Vec<Vec<String>> = described
            .map(|d| d.paths(tag::D_SECRET_PATH).filter_map(tokens).collect())
            .unwrap_or_default();
        let refs_at: Vec<Vec<String>> = described
            .map(|d| d.paths(tag::D_REF_PATH).filter_map(tokens).collect())
            .unwrap_or_default();
        let doc = SecureJson::parse(s.config_json).ok();
        let mut grants = Vec::new();
        if let Some(doc) = &doc {
            plain(doc.view(), paths, &secret, &mut open, &mut grants)
                .map_err(|setting| refused_reach(s.name, module, Some(&setting)))?;
        }
        let deferring = unresolved == Unresolved::Defer;
        if deferring {
            for (setting, host) in grants {
                note(ReachNote {
                    instance: s.name.into(),
                    module: module.into(),
                    setting: setting.into(),
                    reach: Reach::Host(host.into()),
                });
            }
        }
        if open.is_empty() {
            return Ok(());
        }
        let mut written: Vec<(String, Written)> = Vec::new();
        if let Some(doc) = &doc {
            for (at, node) in at_fetch_positions(doc.view(), paths) {
                if !node.is_object() {
                    continue;
                }
                let pointer = pointer_of(&at);
                let Resolved::Found(span) = resolve_pointer(bound, &pointer) else {
                    continue;
                };
                let raw = span.of(bound);
                if raw.first() == Some(&b'"') {
                    if secret.iter().chain(&refs_at).any(|p| names(p, &at)) {
                        let mut value = SecureVec::new();
                        if decode_json_string(raw, &mut value).is_some() {
                            let reach = self.written_source_names_reach(node);
                            written.push((pointer, Written::Resolved(value, reach)));
                        }
                    }
                } else if let Some(handle) = secret_handle(raw) {
                    written.push((pointer, Written::Handle(handle)));
                }
            }
        }
        let mut deferred: Vec<String> = Vec::new();
        for (pointer, reference) in written {
            if open.is_empty() {
                break;
            }
            // Dropped-in secret plugins cannot authorize operator private reach, however their value
            // arrived. A source no admitted image answers to authorizes nothing either; a dry run
            // without secrets reports it as not judged.
            let value = match reference {
                Written::Resolved(value, Some(true)) => value,
                Written::Resolved(_, None) if deferring => {
                    deferred.push(pointer);
                    continue;
                }
                Written::Resolved(..) => continue,
                Written::Handle(handle) => {
                    let reference = self
                        .binder
                        .secret(id, handle)
                        .ok_or_else(|| unresolvable(s.name, &pointer))?;
                    // The explicit `none` names no source.
                    let Some(source) = reference.source_module() else {
                        continue;
                    };
                    match self.source_names_reach(source) {
                        Some(true) => {}
                        None if deferring => {}
                        _ => continue,
                    }
                    let binding = COMPARISON_BINDING
                        .checked_add(handle)
                        .ok_or_else(|| unresolvable(s.name, &pointer))?;
                    match refs.resolve(id, slot, binding, &reference).await {
                        Some(value) => value,
                        None if deferring => {
                            deferred.push(pointer);
                            continue;
                        }
                        None => return Err(unresolvable(s.name, &pointer)),
                    }
                }
            };
            let listed = resolved_authority(value.as_slice()).unwrap_or_default();
            if listed.iter().any(|(_, port)| port.is_none()) {
                return Err(refused_reach(s.name, module, Some(&pointer)));
            }
            for (host, port) in &listed {
                if let Some(port) = *port {
                    strike(host, port, &mut open);
                }
            }
        }
        if open.is_empty() {
            return Ok(());
        }
        if deferred.is_empty() {
            return Err(refused_reach(s.name, module, None));
        }
        for setting in deferred {
            note(ReachNote {
                instance: s.name.into(),
                module: module.into(),
                setting: setting.into(),
                reach: Reach::NotJudged,
            });
        }
        Ok(())
    }
}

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

fn pointer_of<T: AsRef<str>>(at: &[T]) -> String {
    let mut out = String::new();
    for token in at {
        out.push('/');
        out.push_str(&token.as_ref().replace('~', "~0").replace('/', "~1"));
    }
    out
}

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

fn written_authority(raw: &str) -> Option<Vec<(Host, Option<u16>)>> {
    authority_of(raw, host_of)
}

/// Parse an IP literal, `host[:port]`, or URL (including comma-separated multi-host authorities)
/// into `(host, optional_port)` pairs.
fn authority_of(raw: &str, read: fn(&str) -> Option<Host>) -> Option<Vec<(Host, Option<u16>)>> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    if let Some(ip) = ip_literal(raw) {
        return Some(vec![(Host::Ip(ip), None)]);
    }
    match raw.split_once("://") {
        Some((scheme, rest)) => {
            if !valid_scheme(scheme) {
                return None;
            }
            let authority = rest.split(['/', '\\', '?', '#']).next()?;
            let host_port_text = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            host_port_text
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

fn ip_literal(raw: &str) -> Option<IpAddr> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(raw);
    inner.parse::<IpAddr>().ok()
}

fn valid_scheme(scheme: &str) -> bool {
    scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Default ports for web schemes only (RFC 3986 / RFC 6455); other schemes must state a port explicitly.
fn default_port(scheme: &str) -> Option<u16> {
    const DEFAULTS: &[(&str, u16)] = &[("http", 80), ("https", 443), ("ws", 80), ("wss", 443)];
    DEFAULTS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(scheme))
        .map(|(_, port)| *port)
}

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
    // Lowercase in place before wrapping in wiped custody.
    name.make_ascii_lowercase();
    Some(Host::Name(SecureString::from(name)))
}

fn declared_host(host: &str) -> Option<Host> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(Host::Ip(ip));
    }
    (!host.is_empty()).then(|| Host::Name(SecureString::from(host.to_owned())))
}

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

fn names(pattern: &[String], at: &[SecureString]) -> bool {
    pattern.len() == at.len()
        && pattern
            .iter()
            .zip(at.iter())
            .all(|(p, a)| p == "*" || p.as_str() == a.as_str())
}

fn tokens(pointer: &str) -> Option<Vec<String>> {
    pointer_tokens(pointer).map(|tokens| tokens.iter().map(|t| t.to_string()).collect())
}
