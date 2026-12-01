// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-INFRASTRUCTURE R1 over the declared endpoint positions (INTERFACE-MOVE row 17; R1-CHECK-ENDPOINTS
//! points 1, 2, 6 and 7). A CHECK endpoint in a private-reach egress class (operator infrastructure, loopback
//! allowed) is admitted only when a value the operator wrote at one of the image's D_ENDPOINT_PATH positions of
//! purpose `fetch` names its host and port. Such an endpoint is the only way a plugin reaches a private address,
//! so the address must be the operator's, never the plugin's own choice. A value anywhere else in the settings
//! (a protocol word, an e-mail address, a note) grants nothing, and neither does a `browser-redirect` position. A
//! default the plugin fills in when the operator wrote nothing names nothing.
//!
//! A value at a `fetch` position is read as an IP literal, a `host:port`, or an absolute URL (its host, at its
//! explicit port or else, for an http, https, ws or wss URL only, its scheme's default port; a URL's comma host
//! list names each listed host so, as 1.5.5's SQL store dialled each). It must state its
//! port: when the instance declares a private-reach endpoint, a value at a `fetch` position that names a host with
//! no port refuses the check with the remedy, "state the port" (point 2). DNS names compare without case and
//! without one trailing dot, stripped once on each side (the frozen dest is read as frozen); IP literals compare
//! as addresses. A plain string at a secret position does not count, and a reference's own text never counts.
//!
//! A secret reference the operator wrote AT A `fetch` POSITION counts by its RESOLVED value, read the same way,
//! its host only in canonical form; a reference anywhere else is never resolved for the comparison (point 6). It
//! is resolved only when the plain values leave an endpoint unnamed, through the `RefSource` the bind resolves
//! plugin settings with ([`Registry::judge_operator_reach`]); the value lives only in wiped custody (`SecureVec`,
//! the host in a `SecureString`) for the comparison and is never kept, logged or written into any text. A
//! reference that does not resolve refuses with the binder's unresolvable-reference words. A value a dropped-in
//! secret image produces names nothing (point 3).
//!
//! A refusal is BUSBAR-3164 and names neither the host nor a value; each one is handed to the audit sink the
//! composition root installs ([`set_reach_audit`]), once per instance per [`AUDIT_WINDOW`] (point 7). On
//! `--validate` each grant is noted per instance ([`take_reach_notes`]): which setting names which host, or that
//! a secret reference is judged at open (points 1 and 4). Nothing here runs on a request.

use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use busbar_contract::json::{self, JsonContainerTrait as _, JsonType, JsonValueTrait as _, Value};
use busbar_contract::net::{IpAddr, Ipv6Addr};
use busbar_contract::secure::{decode_json_string, SecureString, SecureVec};
use busbar_contract::spans::{self, resolve_pointer, Resolved};
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::records::tag;
use busbar_ports::binder::{BindError, NetworkEndpoint, RefSource};
use busbar_ports::codec::endpoint_paths::{pointer_tokens, EndpointPath, Purpose};

use super::{DeclaredEndpoint, InstanceSpec, OpenError, Registry};
use crate::chains::Unresolved;

/// The published code of a private-reach refusal (the kernel catalogue's CONFIG_PRIVATE_REACH_UNNAMED).
pub const PRIVATE_REACH_CODE: u16 = 3164;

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

/// The audit sink of a private-reach refusal: (instance, module), both as configured (the sink escapes them).
pub type ReachAudit = fn(instance: &str, module: &str);

static AUDIT: OnceLock<ReachAudit> = OnceLock::new();

/// How often one instance's private-reach refusal reaches the audit sink.
pub const AUDIT_WINDOW: Duration = Duration::from_secs(60);
/// The most instances the audit limiter remembers; past it the oldest are forgotten.
const AUDIT_REMEMBERED: usize = 4096;

static AUDITED: Mutex<Vec<(Box<str>, Instant)>> = Mutex::new(Vec::new());

/// R1-CHECK-ENDPOINTS point 7: the composition root installs where a private-reach refusal is audited (one
/// rejected row naming instance and module, never the host). Set once per process; a second call is ignored.
pub fn set_reach_audit(sink: ReachAudit) {
    let _ = AUDIT.set(sink);
}

/// Whether `instance`'s refusal at `now` is due for the audit sink: the first in [`AUDIT_WINDOW`] is.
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

/// Point 7: the refusal, coded, and its rate-limited audit.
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

/// The refusal text: core words, the instance, its module and (point 2) the endpoint setting that states no port;
/// never a host or a value.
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

/// What `--validate` prints for one private-reach grant (R1-CHECK-ENDPOINTS points 1 and 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The plain value the operator wrote at the setting names this `host:port` (as frozen).
    Host(Box<str>),
    /// A secret reference at the setting may name an endpoint still unnamed: not judged, resolved at open (which
    /// refuses unless the resolved value names it). No host is shown.
    NotJudged,
}

/// One `--validate` line: instance, module, the setting's concrete pointer, and what it grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachNote {
    pub instance: Box<str>,
    pub module: Box<str>,
    pub setting: Box<str>,
    pub reach: Reach,
}

/// The most notes kept until `--validate` takes them.
const NOTES_KEPT: usize = 1024;

static NOTES: Mutex<Vec<ReachNote>> = Mutex::new(Vec::new());

fn note(n: ReachNote) {
    let mut notes = NOTES.lock().unwrap_or_else(PoisonError::into_inner);
    if notes.len() < NOTES_KEPT && !notes.contains(&n) {
        notes.push(n);
    }
}

/// The grants the `--validate` checks noted so far, in check order, taken once (`--validate` prints them).
pub fn take_reach_notes() -> Vec<ReachNote> {
    core::mem::take(&mut *NOTES.lock().unwrap_or_else(PoisonError::into_inner))
}

/// The plain-value stage alone, as the unit tests judge it: `config` the operator's bag, `paths` the image's
/// declared endpoint positions, `secret` its D_SECRET_PATH pointers (no plain string under them counts).
#[cfg(test)]
pub(super) fn judge_operator_hosts(
    name: &str,
    module: &str,
    config: &[u8],
    paths: &[EndpointPath],
    secret: &[&str],
    declared: &[DeclaredEndpoint],
) -> Result<(), OpenError> {
    let secret: Vec<Vec<String>> = secret.iter().filter_map(|p| tokens(p)).collect();
    let mut open = gated(declared);
    if open.is_empty() {
        return Ok(());
    }
    let doc = json::parse_value(config).ok();
    if let Some(doc) = &doc {
        plain(doc, paths, &secret, &mut open, &mut Vec::new())
            .map_err(|setting| refusal(name, module, Some(&setting)))?;
    }
    if open.is_empty() {
        Ok(())
    } else {
        Err(refusal(name, module, None))
    }
}

/// The private-reach endpoints of `declared`, as (host, port) in the frozen form.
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

/// The `fetch` positions of `paths` as token lists.
fn fetch_tokens(paths: &[EndpointPath]) -> Vec<Vec<String>> {
    paths
        .iter()
        .filter(|p| p.purpose == Purpose::Fetch)
        .map(|p| p.tokens.iter().map(|t| t.to_string()).collect())
        .collect()
}

/// Every concrete position of `doc` a `fetch` path of `paths` names, with its node, in document order.
fn at_fetch_positions<'v>(doc: &'v Value, paths: &[EndpointPath]) -> Vec<(Vec<String>, &'v Value)> {
    let mut out = Vec::new();
    for pattern in fetch_tokens(paths) {
        walk(doc, &pattern, &mut Vec::new(), &mut out, false);
    }
    out
}

/// INTERFACE-MOVE row 26: every concrete position of `doc` a `browser-redirect` path of `paths` names, with its
/// node, in document order, as (concrete pointer, node): the same walk the `fetch` reading uses.
pub(crate) fn at_browser_redirect_positions<'v>(
    doc: &'v Value,
    paths: &[EndpointPath],
) -> Vec<(String, &'v Value)> {
    browser_redirect_values(doc, paths, false)
}

/// Designer 2A R11: [`at_browser_redirect_positions`] keeping EVERY occurrence, a member a JSON object repeats
/// included, so a check over a bag that will be written back judges each value the next reader might take.
pub(crate) fn every_browser_redirect_value<'v>(
    doc: &'v Value,
    paths: &[EndpointPath],
) -> Vec<(String, &'v Value)> {
    browser_redirect_values(doc, paths, true)
}

fn browser_redirect_values<'v>(
    doc: &'v Value,
    paths: &[EndpointPath],
    every: bool,
) -> Vec<(String, &'v Value)> {
    let mut out = Vec::new();
    for path in paths
        .iter()
        .filter(|p| p.purpose == Purpose::BrowserRedirect)
    {
        let pattern: Vec<String> = path.tokens.iter().map(|t| t.to_string()).collect();
        walk(doc, &pattern, &mut Vec::new(), &mut out, every);
    }
    out.into_iter()
        .map(|(at, node)| (pointer_of(&at), node))
        .collect()
}

/// The nodes under `node` the rest of `pattern` names (`*` = every member or element); a position reached twice
/// is kept once unless `every`.
fn walk<'v>(
    node: &'v Value,
    pattern: &[String],
    at: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, &'v Value)>,
    every: bool,
) {
    let Some((head, rest)) = pattern.split_first() else {
        if every || !out.iter().any(|(p, _)| p == at) {
            out.push((at.clone(), node));
        }
        return;
    };
    match node.get_type() {
        JsonType::Object => {
            if let Some(map) = node.as_object() {
                for (key, child) in map.iter() {
                    if head == "*" || head == key {
                        at.push(key.to_owned());
                        walk(child, rest, at, out, every);
                        at.pop();
                    }
                }
            }
        }
        JsonType::Array => {
            if let Some(items) = node.as_array() {
                for (i, child) in items.iter().enumerate() {
                    if head == "*" || *head == i.to_string() {
                        at.push(i.to_string());
                        walk(child, rest, at, out, every);
                        at.pop();
                    }
                }
            }
        }
        _ => {}
    }
}

/// The plain stage: every plain string the operator wrote at a `fetch` position (outside a secret position)
/// strikes the endpoints it names; each strike is pushed to `grants` as (setting, `host:port`). Err(setting): a
/// value there names a host without a port (point 2).
fn plain(
    doc: &Value,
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

/// THE ONE READING of which host a bag names under the declared endpoint positions, used by the CHECK judgement
/// ([`plain`]) and by the settle check ([`settled_unwritten_host`]): every plain string at a `fetch` position
/// (outside a secret position) that names a host, as (concrete pointer, host, port as stated): one entry per host
/// a URL's comma host list names ([`authority_of`]), each at the same pointer.
fn fetch_values(
    doc: &Value,
    paths: &[EndpointPath],
    secret: &[Vec<String>],
) -> Vec<(String, Host, Option<u16>)> {
    let mut out = Vec::new();
    for (at, node) in at_fetch_positions(doc, paths) {
        if secret.iter().any(|p| names(p, &at)) {
            continue;
        }
        let Some(listed) = node.as_str().and_then(written_authority) else {
            continue;
        };
        let pointer = pointer_of(&at);
        for (host, port) in listed {
            out.push((pointer.clone(), host, port));
        }
    }
    out
}

/// R1-CHECK-ENDPOINTS 3a in the row-17 form: an open's settled CONFIG answer is written back to config.yaml and
/// read as the operator's bag on the next boot, so it may not make any value count under a declared `fetch`
/// position unless the operator's own bag already NAMES that authority (host and port, as stated) at one of the
/// image's `fetch` positions (the thing checked must not write its own allow-list). A conversion may move a value
/// the operator wrote; it never introduces a host or a port, and never joins a bare host with a port (designer
/// 2A withdrew the join). The first pointer of `settled` naming an authority `operator` does not; None when every
/// one is the operator's. `operator` None (not JSON) names nothing. Both bags are read by [`fetch_values`], the
/// one reading the CHECK judgement uses.
///
/// Designer 2A-move E2: a secret reference at a `fetch` position counts by its resolved value on the next boot,
/// so the settled bag may hold one there only when the operator's own bag holds that same reference at one of
/// the image's `fetch` positions (moved, never new and never another): the pointer of the first one that is not.
pub(crate) fn settled_unwritten_host(
    operator: Option<&Value>,
    settled: &Value,
    paths: &[EndpointPath],
    secret: &[&str],
) -> Option<String> {
    let secret: Vec<Vec<String>> = secret.iter().filter_map(|p| tokens(p)).collect();
    let written: Vec<(Host, Option<u16>)> = operator
        .map(|doc| fetch_values(doc, paths, &secret))
        .unwrap_or_default()
        .into_iter()
        .map(|(_, host, port)| (host, port))
        .collect();
    if let Some(at) = fetch_values(settled, paths, &secret)
        .into_iter()
        .find(|(_, host, port)| !written.iter().any(|(h, p)| h == host && p == port))
        .map(|(at, _, _)| at)
    {
        return Some(at);
    }
    let is_reference = |node: &Value| matches!(node.get_type(), JsonType::Object);
    let references: Vec<&Value> = operator
        .map(|doc| at_fetch_positions(doc, paths))
        .unwrap_or_default()
        .into_iter()
        .map(|(_, node)| node)
        .filter(|node| is_reference(node))
        .collect();
    at_fetch_positions(settled, paths)
        .into_iter()
        .find(|(_, node)| is_reference(node) && !references.contains(node))
        .map(|(at, _)| pointer_of(&at))
}

/// PT2b, the settle check's first step: the pointer of the first member any object of the settled bytes states
/// twice (the second occurrence), None when no key repeats. The settle check reads the bag keeping the last of a
/// repeated member while another reader of the written-back bytes may keep the first, so a repeated key is
/// refused before either reads it and no two readers can disagree. Bytes the span reader cannot walk are refused
/// at the top (`""`): the check never passes what it could not read.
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

/// Drop from `open` every endpoint (`host`, `port`) names; the `host:port` of each one dropped.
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

/// A frozen endpoint's `host:port` as `--validate` prints it (IPv6 in brackets).
fn shown(host: &Host, port: u16) -> String {
    match host {
        Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
        Host::Ip(ip) => format!("{ip}:{port}"),
        Host::Name(name) => format!("{}:{port}", name.as_str()),
    }
}

/// What a resolved reference value names, read inside the caller's wiped buffer by the same rule as a plain
/// setting ([`authority_of`]): the authority is cut out in place and its userinfo dropped before any helper sees
/// it. The host is read only in the canonical form the freeze dials ([`canonical_host`]): nothing of a resolved
/// value is percent-decoded or IDNA-mapped, so no unwiped copy of it is made.
fn resolved_authority(value: &[u8]) -> Option<Vec<(Host, Option<u16>)>> {
    authority_of(core::str::from_utf8(value).ok()?, canonical_host)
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

/// A reference the operator wrote at a `fetch` position, found in the bound bag.
enum Written {
    /// The bind resolved it there (a D_REF_PATH value): its value, in wiped custody.
    Resolved(SecureVec),
    /// The bind left the `{"$secret": n}` handle `n` there.
    Handle(u32),
}

impl Registry {
    /// Whether a value `module` produces names nothing (R1 point 3): it answers to an admitted image whose
    /// admission did not grant it [`Images::may_name_operator_reach`](super::Images::may_name_operator_reach)
    /// (every dropped-in image). A module no image answers to (a core-served source) keeps its answer: it names.
    fn names_no_reach(&self, module: &str) -> bool {
        self.resolve_module(module)
            .is_some_and(|(identity, _, _)| !self.images.may_name_operator_reach(identity))
    }

    /// OPERATOR-INFRASTRUCTURE R1 at CHECK, after the DRY_RUN answer and before the freeze: the plain values the
    /// operator wrote at the image's `fetch` endpoint positions first; then, for any endpoint still unnamed, each
    /// reference the operator wrote at such a position, by its resolved value. `bound` is the bag the bind
    /// produced for instance `id` (D_REF_PATH values resolved in it, D_SECRET_PATH positions as `{"$secret": n}`
    /// handles); `refs` and `slot` are the ones that bind resolved through. A reference `refs` cannot resolve
    /// refuses as the binder does, unless `unresolved` is `Defer` (`--validate`, which opens no secret source):
    /// then an endpoint still unnamed is left to the open, which judges it before any dial, and noted as not
    /// judged. On `Defer` every grant is noted for `--validate` to print.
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
        // A bag that is not JSON names no host: every gated endpoint stays unnamed.
        let doc = json::parse_value(s.config_json).ok();
        let mut grants = Vec::new();
        if let Some(doc) = &doc {
            plain(doc, paths, &secret, &mut open, &mut grants)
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
        // The references the operator wrote at `fetch` positions, in document order (point 6: no other is
        // resolved for the comparison).
        let mut written: Vec<(String, Written)> = Vec::new();
        if let Some(doc) = &doc {
            for (at, node) in at_fetch_positions(doc, paths) {
                if !matches!(node.get_type(), JsonType::Object) {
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
                            written.push((pointer, Written::Resolved(value)));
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
            let value = match reference {
                Written::Resolved(value) => value,
                Written::Handle(handle) => {
                    let reference = self
                        .binder
                        .secret(id, handle)
                        .ok_or_else(|| unresolvable(s.name, &pointer))?;
                    // Point 3: a value a secret image produces speaks for the operator only when its admission
                    // granted that (a dropped-in image's value is that plugin's): else it names nothing, and it
                    // is not resolved for the comparison.
                    if reference.is_none()
                        || reference
                            .source_module()
                            .is_some_and(|m| self.names_no_reach(m))
                    {
                        continue;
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
                    // A host learned from a reference is never shown: `--validate` resolves none, so it notes
                    // nothing for it.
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
        // Point 4: `--validate` never reports what it did not judge as judged: one note per reference that may
        // name what is still unnamed; the open judges it before any dial.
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
fn written_authority(raw: &str) -> Option<Vec<(Host, Option<u16>)>> {
    authority_of(raw, host_of)
}

/// What one value at a `fetch` position names. An IP literal (`10.0.0.9`, `fd00::9`, `[fd00::9]`) or a bare host
/// names its host with no port. A URL (`scheme://authority...`) names its host at its explicit port, else at its
/// scheme's default port (a web scheme only, [`default_port`]), else with no port. A schemeless `host:port` names
/// the host at that port. `user@host` with no scheme, and anything that is not an address, names nothing.
/// (Host, None) is the point 2 case: refused by the caller.
///
/// PT1 MULTIHOST (reviewer 2A-sec 21:53): a URL whose authority lists hosts separated by commas after its last
/// `@` (`scheme://u@a:5432,b:5433/db`, as 1.5.5's SQL store dialled it) names each listed host, each read
/// exactly as a single host is; when any one of them is not a `host[:port]`, the whole value names nothing. A
/// comma in the userinfo is no list. One host is a list of one.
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

/// The port a URL of `scheme` states when it writes none: the registered default of the four web schemes (URL
/// syntax, RFC 3986 / 6455, IANA), which core reads to compare an operator-written authority with a dialled one.
/// The list is closed at these four (boundary ruling, designer 2A-sec-A 16:07; a fifth needs a ruling). Any other
/// scheme states no port: the operator states it.
fn default_port(scheme: &str) -> Option<u16> {
    const DEFAULTS: &[(&str, u16)] = &[("http", 80), ("https", 443), ("ws", 80), ("wss", 443)];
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

/// Whether the pointer `pattern` (`*` = any key or index, as the config binder reads it) names `at`.
fn names(pattern: &[String], at: &[String]) -> bool {
    pattern.len() == at.len()
        && pattern
            .iter()
            .zip(at.iter())
            .all(|(p, a)| p == "*" || p == a)
}

/// The unescaped RFC 6901 tokens of a describe pointer, read by the one parser the endpoint paths are judged with
/// ([`pointer_tokens`]). None: not a JSON Pointer, or `""` (the whole bag, which is never a position a value at a
/// declared endpoint position lies at).
fn tokens(pointer: &str) -> Option<Vec<String>> {
    pointer_tokens(pointer).map(|tokens| tokens.iter().map(|t| t.to_string()).collect())
}
