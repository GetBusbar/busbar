// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane-owned root sections: member/set extraction, plugin settings bags, trust approvals, and plane validation.

use crate::load::{coded, json_sorted, DocExt as _, Provider, Settled, CORE_WORDS};
use std::fmt::Write as _;

use busbar_plugin_sdk::yaml::prelude::*;

/// What one linked plane declares for its block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plane {
    /// D_ROOT_TERM: the root key whose block the plane owns.
    pub term: String,
    /// D_PROVIDER_PROTOCOL: the provider `protocol` words it serves.
    pub protocols: Vec<String>,
    /// D_UPSTREAM_PATH: where its members sit in its block (RFC 6901, ending in `/*`).
    pub members: Vec<String>,
    /// D_GROUP_PATH: where its member sets sit in its block (RFC 6901, ending in `/*`; default `/*`).
    pub groups: Vec<String>,
    /// Whether it states a D_PROVIDER_SCHEMA: the provider catalog serves its members, whose callers may bring the
    /// upstream's own key (`upstream_credentials: passthrough`). Every other plane's members are registrations.
    pub catalog: bool,
    /// Legacy root keys this plane adopts into its block (`D_ADOPTS_ROOT`).
    pub adopts: Vec<String>,
    /// Whether this plane carries 1.5.5's legacy rate sheet (`D_LEGACY_CLASS`).
    pub legacy: bool,
    /// Plane-owned member keys declared via `D_WANT_KEY` and `D_PROVIDER_SCHEMA` properties.
    pub member_keys: Vec<String>,
    /// True when the plane's section member schema closes unknown member keys (`additionalProperties: false`).
    pub strict_member_keys: bool,
    /// Optional member property key marked `"x-busbar-role": "upstream-name"` in `D_SCHEMA`.
    pub upstream_name_key: Option<String>,
    /// Whether the plane declares `FB_TRIP_ONLY` (no below-threshold soft cooldown by default).
    pub trip_only: bool,
    /// Whether the plane can verify manifests on call (`FB_VERIFY_MANIFEST`, or rev 1..5 `M_PROBE` sighting plane).
    /// `None` in synthetic unit fixtures; `Some(false)` refuses `verify_ttl` and `trust.<term>.*`.
    pub can_verify_manifest: Option<bool>,
}

/// One stdio member's child command (`command: { argv, cwd, env }`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StdioCommand {
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: Vec<(String, String)>,
}

/// One member of a plane's block, as the request walk reads it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Entry {
    /// Its name: the key it sits under at its member path.
    pub name: String,
    /// The provider entry it is served by, when it names one.
    pub provider: Option<String>,
    /// Its own upstream URL (a registration), when it states one.
    pub url: Option<String>,
    /// Its child command (a stdio registration), when it states `command: { argv, ... }`.
    pub command: Option<StdioCommand>,
    /// Its lifetime request budget (`max_requests`; negative: unlimited).
    pub max_requests: Option<i64>,
    /// Per-member concurrency cap (`max_concurrent`), when stated.
    pub max_concurrent: Option<u64>,
    /// Per-attempt time-to-response-headers cap (`attempt_timeout_ms`), when stated.
    pub attempt_timeout_ms: Option<u64>,
    /// A registration's own `tls:` block (`trust`, `pin_spki`), on top of the outbound store.
    pub tls: Option<busbar_host::tls::Trust>,
    /// A registration's inline `auth: { bearer: <secret> }` credential, when stated.
    pub bearer: Option<crate::Key>,
    /// Optional `auth.cache_max_s` lease ceiling in seconds for `bearer`.
    pub bearer_cache_max_s: Option<u64>,
    /// A registration's inline `auth: <instance_or_style>` word, when stated.
    pub style: Option<String>,
    /// A registration's inline `auth: { connection: { ... } }` settings as JSON, when stated.
    pub connection: Option<String>,
    /// The callback path from `auth.connection.redirect_uri`, when stated.
    pub connect_callback: Option<String>,
    /// A registration's own `insecure_transport` plaintext acceptance.
    pub accepts_plaintext: bool,
    /// Explicit `allow_private: true` consent on an inline registration.
    pub allow_private: bool,
    /// Optional wire identifier for this member, when it differs from the configured member name.
    pub upstream_name: Option<String>,
    /// Optional inline protocol word (`protocol`), when stated on a registration (e.g. `ag-ui`).
    pub protocol: Option<String>,
    /// Scalar plane-owned member parameters forwarded via `Target.params` (e.g. `reasoning`, `prompt_caching`, `default_max_tokens`, `context_max`, `path`).
    pub params: Vec<(String, String)>,
    /// Hook names attached directly to this member entry (`hooks: [...]`).
    pub hooks: Vec<String>,
    /// On-call manifest verification TTL in milliseconds (`verify_ttl`, or deprecated `reverify_ttl`).
    pub verify_ttl_ms: Option<u64>,
    /// Recovery backoff in milliseconds (`recovery_backoff`) throttling probe retries after failure/quarantine.
    pub recovery_backoff_ms: Option<u64>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("name", &self.name)
            .field("provider", &self.provider)
            .field(
                "url",
                &self
                    .url
                    .as_deref()
                    .map(busbar_host::image::fetch::printable_url),
            )
            .field("protocol", &self.protocol)
            .finish()
    }
}

/// `trust.<term>.<registration>` approval entry (Ed25519 SPKI root key, catalogue fingerprint, item SHA-256 digests).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Approval {
    pub root: Option<String>,
    /// The root's `mechanism` word (the plane's), kept with every ruling as the declaration it was made under.
    pub mechanism: Option<String>,
    pub fingerprint: Option<String>,
    pub items: Vec<(String, String)>,
}

/// Per-member routing parameters in a member set: `(weight, capacities)`.
pub type SetMemberParams = (u64, Vec<(String, u64)>);

/// The operator's words on one member of a member set (`tier:`, `tags:`, `attempt_timeout_ms:`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Labels {
    pub tier: Option<String>,
    pub tags: Vec<String>,
    /// The member object's own `attempt_timeout_ms`, else its set's.
    pub attempt_timeout_ms: Option<u64>,
}

/// Which signal trips a member set's circuit breaker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BreakerTripMode {
    /// Trip after `consecutive_n` failures in a row.
    #[default]
    Consecutive,
    /// Trip when the sliding-window error fraction reaches `threshold` (with at least `min_requests`).
    ErrorRate,
}

impl_one! {
    /// A lane's circuit breaker configuration.
    #[derive(Clone, Copy, Debug)] pub struct Breaker { pub consecutive_n: u64, pub trip_mode: BreakerTripMode, pub threshold: f64, pub window_secs: u64, pub min_requests: u64, pub base_cooldown_secs: u64, pub max_cooldown_secs: u64, pub soft_cooldown: bool, } impl PartialEq for Breaker { fn eq(&self, other: &Self) -> bool { self.consecutive_n == other.consecutive_n && self.trip_mode == other.trip_mode && self.threshold.to_bits() == other.threshold.to_bits() && self.window_secs == other.window_secs && self.min_requests == other.min_requests && self.base_cooldown_secs == other.base_cooldown_secs && self.max_cooldown_secs == other.max_cooldown_secs && self.soft_cooldown == other.soft_cooldown } } impl Eq for Breaker {} impl Default for Breaker { fn default() -> Self { BREAKER } }  pub const BREAKER: Breaker = Breaker { consecutive_n: 3, trip_mode: BreakerTripMode::Consecutive, threshold: 0.5, window_secs: 30, min_requests: 5, base_cooldown_secs: 15, max_cooldown_secs: 120, soft_cooldown: false, };  pub const FAILOVER: (u64, u64) = (3, 120);  pub const HEDGE_MAX_BODY_BYTES: usize = 1024 * 1024;  pub const HEDGE_MAX_EXTRA: u8 = 8;  #[derive(Clone, Debug, PartialEq, Eq)] pub struct Hedge {  pub after_ms: u64,  pub max_extra: u8,  pub retry_on_status: Vec<u16>,  pub max_body_bytes: usize, }
}

/// A plane's members and member sets ([`Settled::walks`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Walks {
    pub members: Vec<Entry>,
    /// Each member set: its name and the member names it lists, in order.
    pub sets: Vec<(String, Vec<String>)>,
    /// Per set (parallel to `sets`): `(weight, capacities)` for each listed member.
    pub set_params: Vec<Vec<SetMemberParams>>,
    /// Per set (parallel to `sets`): the tier and tags of each listed member, which a gate restricts and ranks by.
    pub set_labels: Vec<Vec<Labels>>,
    /// Per set (parallel to `sets`): optional strategy/policy word (e.g. `cheapest`, `fastest`).
    pub set_strategies: Vec<Option<String>>,
    /// Per set (parallel to `sets`): optional `on_exhausted.fallback` set name.
    pub set_fallback: Vec<Option<String>>,
    /// Per set (parallel to `sets`): whether `weights:` or any member's object form was written (a list of bare names
    /// alone is walked in strict config order).
    pub set_explicit_weights: Vec<bool>,
    /// Per set (parallel to `sets`): its circuit breaker, [`BREAKER`] where a field is not written.
    pub set_breaker: Vec<Breaker>,
    /// Per set (parallel to `sets`): its failover budget, `(max_hops, timeout_secs)`.
    pub set_failover: Vec<(u64, u64)>,
    /// Per set (parallel to `sets`): optional `failover.hedge` policy.
    pub set_hedge: Vec<Option<Hedge>>,
    /// Per set (parallel to `sets`): hook names attached to this member set (`hooks: [...]`).
    pub set_hooks: Vec<Vec<String>>,
}

/// A member object's numbers that are not capacities.
const NOT_CAPACITY: [&str; 2] = ["weight", "attempt_timeout_ms"];

/// Core's section-level words (stripped from a plane block before the plane opens).
/// The member keys core consumes before a plane reads its block (D_UPSTREAM_PATH): the provider reference and the
/// connection words.
const MEMBER_WORDS: &str = "provider protocol base_url api_key url command tls auth \
    upstream_credentials allow_private";

/// Default on-call verification TTL (`5s`) applied to pinned/approved counterparties when `verify_ttl` is omitted.
pub const DEFAULT_VERIFY_TTL_MS: u64 = 5_000;
/// Default recovery backoff (`5s`) throttling re-probes after a probe failure when `recovery_backoff` is omitted.
pub const DEFAULT_RECOVERY_BACKOFF_MS: u64 = 5_000;

impl_one! {
    /// Parses a `<n><s|m|h|d>` duration string into milliseconds (`0s` = 0 ms, verify on every call).
    pub fn parse_verify_duration_ms(raw: &str) -> Result<u64, &'static str> { let t = raw.trim(); let cut = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()); let (d, u) = t.split_at(cut); if d.is_empty() || u.is_empty() { return Err("expected `<n><s|m|h|d>`"); } let n: u64 = d.parse().map_err(|_| "duration overflows u64")?; let f: u64 = match u { "s" => 1_000, "m" => 60_000, "h" => 3_600_000, "d" => 86_400_000, _ => return Err("duration unit must be s, m, h, or d") }; n.checked_mul(f).ok_or("duration in ms overflows u64") }
    fn judge_verify_fields(plane: &Plane, term: &str, at: &str, member: &Value, lines: &mut Vec<String>) { let v_ttl = member.get("verify_ttl").filter(|v| !v.is_null()); let r_ttl = member.get("reverify_ttl").filter(|v| !v.is_null()); if v_ttl.is_some() && r_ttl.is_some() { lines.push(coded(SECTION_INVALID, format!("`{at}` sets both `verify_ttl` and deprecated alias `reverify_ttl`; keep only `verify_ttl`"))); } for (f, val) in [("verify_ttl", v_ttl), ("reverify_ttl", r_ttl), ("recovery_backoff", member.get("recovery_backoff").filter(|v| !v.is_null()))] { let Some(val) = val else { continue }; if f != "recovery_backoff" && plane.can_verify_manifest == Some(false) { lines.push(coded(SECTION_INVALID, format!("`{at}.{f}`: plane `{term}` does not declare `FB_VERIFY_MANIFEST` and cannot verify upstream manifests"))); continue; } match val.as_str() { Some(raw) => { if let Err(why) = parse_verify_duration_ms(raw) { lines.push(coded(SECTION_INVALID, format!("`{at}.{f}`: invalid duration `{raw}` ({why})"))); } } None => lines.push(coded(SECTION_INVALID, format!("`{at}.{f}` must be a duration string in `<n><s|m|h|d>` format"))) } } }
    pub(crate) fn hook_names_of(value: Option<&Value>) -> Vec<String> { let mut out = Vec::new(); let push_seq = |seq: &[Value], out: &mut Vec<String>| { for item in seq { if let Some(name) = item.as_str().or_else(|| item.str_of("name")) { out.push(name.to_owned()); } } }; let Some(val) = value else { return out }; if let Some(seq) = val.as_sequence() { push_seq(seq, &mut out); } else if let Some(map) = val.as_mapping() { for (_, v) in map { if let Some(seq) = v.as_sequence() { push_seq(seq, &mut out); } else if let Some(name) = v.as_str() { out.push(name.to_owned()); } } } out }
    fn warn_reverify_ttl(plane: &Plane, pointer: &str, name: &Value, entry: &Value, out: &mut Vec<String>) { if entry.get("reverify_ttl").is_some_and(|v| !v.is_null()) { if let Some(name) = name.as_str() { let path = pointer.trim_start_matches('/').trim_end_matches("/*").replace('/', "."); out.push(format!("warning: {}.{path}.{name}.reverify_ttl is deprecated; rename it to `{}.{path}.{name}.verify_ttl`", plane.term, plane.term)); } } }
}
const WEIGHTED: &str = "weighted";
const BREAKER_INVALID: u16 = 3110;
const SET_HOOKS_INVALID: u16 = 3111;
const MEMBER_SET_MEMBERS_INVALID: u16 = 3105;
const HOOK_INVALID: u16 = 3112;
const PROTOCOL_UNKNOWN: u16 = 3126;
const MEMBER_SET_FIELD_UNKNOWN: u16 = 3127;
const REFERENCE_UNKNOWN: u16 = 3128;
const SECTION_INVALID: u16 = 3129;
const RATE_CARD_INVALID: u16 = 3118;
const CREDENTIALS: &str = "upstream_credentials";
const PASSTHROUGH: &str =
    "would send the caller's credential to this plane's upstream; this plane does not take a \
     caller's own upstream key. Use `own` (Busbar's credential)";

fn unnamed_lanes(plane: &crate::Priced, missing: &[String]) -> String {
    let zero: Vec<String> = plane
        .things
        .iter()
        .filter(|class| !matches!(class.as_str(), "per_request" | "per_session"))
        .map(|class| format!("{class}: 0"))
        .collect();
    let zero = zero.join(", ");
    let (section, one) = (plane.term.as_str(), missing.len() == 1);
    let mut stub = String::new();
    if plane.legacy {
        let width = missing.iter().map(String::len).max().unwrap_or(0) + 1;
        for member in missing {
            let named = format!("{member}:");
            let _ = writeln!(stub, "    {named:width$} {{ units: {{ {zero} }} }}");
        }
        let (noun, has) = if one {
            (&plane.member, "has")
        } else {
            (&plane.members, "have")
        };
        return format!(
            "{section}.rate_card is present but {} configured {noun} {has} no rate entry (rate_card is \
             AUTHORITATIVE and COMPLETE: you either price nothing or price everything).\n\
             Paste these under {section}.rate_card and fill in your rates (micro-units per token):\n\n{stub}",
            missing.len()
        );
    }
    for member in missing {
        let _ = writeln!(stub, "    {member}: {{ units: {{ {zero} }} }}");
    }
    format!(
        "{section}.rate_card is present but {} {}{} no rate entry (a present rate card is AUTHORITATIVE and \
         COMPLETE: you either price nothing or price everything).\n\
         Paste these under {section}.rate_card and fill in your rates:\n\n{stub}",
        missing.len(),
        plane.subject,
        if one { " has" } else { "s have" }
    )
}

fn section_default(doc: &Value, term: &str) -> Option<String> {
    let mode = doc.get(term)?.get(CREDENTIALS).filter(|m| !m.is_null())?;
    let line = match mode.as_str() {
        Some("own") => return None,
        Some("passthrough") => format!(
            "`{term}.{CREDENTIALS}: passthrough` {PASSTHROUGH}, or state `connection` on each registration."
        ),
        Some("connection") => format!(
            "`{term}.{CREDENTIALS}`: a section credential default applies only to the members busbar's provider \
             catalog serves, and `{term}` has none, so it would be honoured by nothing. Remove it, or state the \
             mode on each registration."
        ),
        _ => format!("`{term}.{CREDENTIALS}` must be `own`, `passthrough` or `connection`"),
    };
    Some(coded(SECTION_INVALID, line))
}

/// The protocol words a plane declares, for a refusal: "`a`, `b`", or "no protocol word".
fn words(protocols: &[String]) -> String {
    if protocols.is_empty() {
        return "no protocol word".to_owned();
    }
    let quoted: Vec<String> = protocols.iter().map(|w| format!("`{w}`")).collect();
    quoted.join(", ")
}

/// The Ed25519 SubjectPublicKeyInfo DER head (RFC 8410) a `root.key` starts with, before its 32 key bytes.
const ED25519_SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

// Validates a `trust.<term>.<name>` approval mapping: optional `root`
// (`{mechanism, key}` with base64 Ed25519 SPKI), optional `fingerprint`,
// and optional `items` (`sha256:` digests).
fn approval_shape(at: &str, value: &Value) -> Result<(), String> {
    let map = value
        .as_mapping()
        .ok_or_else(|| format!("`{at}` must be a mapping"))?;
    if let Some((key, _)) = map
        .iter()
        .find(|(k, _)| !matches!(k.as_str(), Some("root" | "fingerprint" | "items")))
    {
        let key = key.as_str().unwrap_or_default();
        return Err(format!(
            "`{at}.{key}` is not a trust approval key; the keys are root, fingerprint, items"
        ));
    }
    let text = |v: Option<&Value>, name: &str| -> Result<Option<String>, String> {
        match v {
            None => Ok(None),
            Some(v) if v.is_null() => Ok(None),
            Some(v) => match v.as_str() {
                Some(s) if s.trim().is_empty() => Ok(None),
                Some(s) => Ok(Some(s.to_owned())),
                None => Err(format!("`{at}.{name}` must be text")),
            },
        }
    };
    text(value.get("fingerprint"), "fingerprint")?;
    if let Some(root) = value.get("root").filter(|v| !v.is_null()) {
        if !root.is_mapping() {
            return Err(format!("`{at}.root` must be a mapping"));
        }
        let mechanism = text(root.get("mechanism"), "root.mechanism")?
            .ok_or_else(|| format!("`{at}.root.mechanism` is required"))?;
        let key = text(root.get("key"), "root.key")?
            .ok_or_else(|| format!("`{at}.root.key` is required"))?;
        let der = busbar_plugin_sdk::codec::base64_decode(key.trim().as_bytes());
        let ed25519 = der.is_some_and(|der| {
            let raw = der.as_slice().strip_prefix(&ED25519_SPKI_HEAD[..]);
            let raw: Option<[u8; 32]> = raw.and_then(|raw| raw.try_into().ok());
            raw.is_some_and(|raw| busbar_host::crypto::ed25519_point(&raw))
        });
        if !ed25519 {
            return Err(format!(
                "`{at}.root.key` is not an Ed25519 public key (RFC 8410 SubjectPublicKeyInfo, standard base64), \
                 which `root.mechanism: {mechanism}` verifies signatures with"
            ));
        }
    }
    if let Some(items) = value.get("items").filter(|v| !v.is_null()) {
        let items = items
            .as_mapping()
            .ok_or_else(|| format!("`{at}.items` must be a mapping"))?;
        for (item, digest) in items {
            let item = item.as_str().unwrap_or_default();
            let Some(digest) = text(Some(digest), &format!("items.{item}"))? else {
                continue;
            };
            let hex = digest
                .strip_prefix("sha256:")
                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            if hex.is_none() {
                let why = format!("`{at}.items.{item}` must be `sha256:` and 64 hex digits");
                return Err(why);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn trust(doc: &Value, planes: &[Plane], out: &mut Vec<String>) {
    judge_trust(doc, planes, &[], &Default::default(), out);
}

/// Judges the `trust:` block; an outbound root counts for an upstream only where it reaches that upstream's host.
fn judge_trust(
    doc: &Value,
    planes: &[Plane],
    providers: &[Provider],
    outbound: &busbar_host::tls::Outbound,
    out: &mut Vec<String>,
) {
    let blocks = doc.map_of("trust");
    for (term, approvals) in blocks.into_iter().flatten() {
        let term = term.as_str().unwrap_or_default();
        let Some(plane) = planes.iter().find(|p| p.term == term) else {
            out.push(format!(
                "`trust.{term}`: `{term}` is not an admitted plane's section key; a trust approval belongs to a \
                 plane section's configured upstream"
            ));
            continue;
        };
        let block = doc.get(term);
        let member = |name: &str| {
            let mut all = plane
                .members
                .iter()
                .filter_map(|p| block.and_then(|b| parent(b, p)));
            all.find_map(|pairs| pairs.iter().find(|(k, _)| k.as_str() == Some(name)))
                .map(|(_, v)| v)
        };
        let mut named: Vec<(&str, &Value)> = approvals
            .pairs()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str()?, v)))
            .collect();
        named.sort_by_key(|entry| entry.0);
        let shaped = named.iter().find_map(|(name, approval)| {
            approval_shape(&format!("trust.{term}.{name}"), approval).err()
        });
        if let Some(why) = shaped {
            out.push(why);
            continue;
        }
        if let Some((stray, _)) = named.iter().find(|entry| member(entry.0).is_none()) {
            out.push(format!(
                "`trust.{term}.{stray}`: plane `{term}` configures no upstream `{stray}`; a trust approval belongs \
                 to one of the instance's configured upstreams"
            ));
            continue;
        }
        // Judged on the block as it is read, so either pin spelling counts and so does the provider catalog's.
        let has_tls_root = |tls: Option<&busbar_host::tls::Trust>| {
            tls.is_some_and(|t| !t.pins.is_empty() || !t.anchors.is_empty())
        };
        let outbound_rooted = |m: &Value| {
            let named = m.str_of("provider");
            let entry = providers.iter().find(|p| Some(p.name.as_str()) == named);
            let url = m.str_of("url").or_else(|| m.str_of("base_url"));
            url.or_else(|| entry.map(|p| p.base_url.as_str()))
                .and_then(busbar_plugin_sdk::net::url_host)
                .map(|host| outbound.trust(&host))
                .is_some_and(|t| !t.pins.is_empty() || !t.anchors.is_empty())
        };
        let unrooted = named.iter().find(|entry| {
            let (name, approval) = **entry;
            let items = approval.map_of("items");
            let m = member(name);
            let named = m.and_then(|m| m.str_of("provider"));
            let provider = providers.iter().find(|p| Some(p.name.as_str()) == named);
            let own_tls = m.and_then(|m| crate::outbound::provider(name, m).ok().flatten());
            let program = m.and_then(|m| m.get("command")).and_then(|c| c.get("pin"));
            let has_program_pin = program.is_some_and(|p| {
                if let Some(s) = p.as_str() {
                    let s = s.trim();
                    !s.is_empty() && s != "unpinned"
                } else if let Some(map) = p.as_mapping() {
                    let has_mech = map
                        .iter()
                        .find(|(k, _)| k.as_str() == Some("mechanism"))
                        .and_then(|(_, v)| v.as_str())
                        .is_some_and(|m| {
                            let m = m.trim();
                            !m.is_empty() && m != "unpinned"
                        });
                    let has_key = map.iter().any(|(k, v)| {
                        matches!(k.as_str(), Some("key" | "sha256" | "digest"))
                            && v.as_str().is_some_and(|s| !s.trim().is_empty())
                    });
                    has_mech && has_key
                } else {
                    false
                }
            });
            items.is_some_and(|items| !items.is_empty())
                && approval.get("root").is_none_or(Value::is_null)
                && !has_tls_root(own_tls.as_ref())
                && !has_tls_root(provider.and_then(|p| p.tls.as_ref()))
                && outbound.base.anchors.is_empty()
                && !m.is_some_and(outbound_rooted)
                && !has_program_pin
        });
        if let Some((name, _)) = unrooted {
            out.push(format!(
                "`trust.{term}.{name}.items`: `{term}.{name}` has no authenticity root (no \
                 `trust.{term}.{name}.root`, and no key pin, operator CA or program pin on the upstream), so it is \
                 unpinned and approves nothing; pin the upstream, or remove its item approvals"
            ));
        }
    }
}

impl_one! {
    /// Parses an inline secret reference (`{ env: NAME }`, `{ file: PATH }`, `{ module: env|file, settings: ... }`, or literal text).
    fn secret_ref(value: &Value) -> Option<crate::Key> { if let Some(s) = value.as_str() { return (s != "none" && !s.trim().is_empty()).then(|| crate::Key::Text(s.to_owned())); } value.as_mapping()?; crate::load::env_or_file(value).or_else(|| crate::load::parse_module_key(value)) }
    fn bad_unit(loc: &str, unit: &str, all_list: &str) -> String { coded(RATE_CARD_INVALID, format!("{loc}: `{unit}` is not a unit any admitted plane ledgers; the units are: {all_list}")) }
}

impl_one! {
    fn check_plane_fees(doc: &Value, section: &str, declared: &crate::Priced, _all_list: &str, out: &mut Vec<String>) { let plane_list = declared.things.join(", "); let bad = |loc: &str, why: &str| coded(RATE_CARD_INVALID, format!("{loc} {why}")); if let Some(fees) = doc.get(section).and_then(|b| b.get("fees")) { if let Some(m) = fees.as_mapping() { for (mk, v) in m { match mk.as_str() { Some(k @ ("per_request" | "per_session")) => { if crate::money::valid_fee(v).is_none() { out.push(bad(&format!("{section}.fees.{k}"), "must be a non-negative integer within i64::MAX")); } } Some(other) => out.push(bad(&format!("{section}.fees.{other}"), "is not a recognized fee key (expected per_request or per_session)")), None => out.push(bad(&format!("{section}.fees"), "keys must be strings")), } } } else { out.push(bad(&format!("{section}.fees"), "must be a mapping")); } }; if declared.legacy && doc.get("per_request_fee").is_some_and(|v| crate::money::valid_fee(v).is_none()) { out.push(bad("per_request_fee", "must be a non-negative integer within i64::MAX")); }; if let Some(exp) = doc.get(section).and_then(|b| b.get("expected_units")) { if let Some(m) = exp.as_mapping() { for (ek, ev) in m { let Some(k) = ek.as_str() else { out.push(bad(&format!("{section}.expected_units"), "keys must be strings")); continue; }; let loc = format!("{section}.expected_units.{k}"); if !declared.things.iter().any(|t| t == k) { out.push(bad_unit(&loc, k, &plane_list)); }; if crate::money::expected_count(ev).is_none() { out.push(bad(&loc, "must be a finite non-negative number")); } } } else { out.push(bad(&format!("{section}.expected_units"), "must be a mapping")); } } }
    fn check_lane_rates(section: &str, lane: &str, spec: &Value, declared: &crate::Priced, _all_list: &str, out: &mut Vec<String>) { let plane_list = declared.things.join(", "); let bad_rate = |loc: String| coded(RATE_CARD_INVALID, format!("{loc}: rate must be a non-negative exact nano-unit value (<= u64::MAX nanos)")); if let Some(u) = spec.get("units") { if let Some(m) = spec.as_mapping() { for (sk, _) in m { if sk.as_str() != Some("units") { let name = sk.as_str().unwrap_or("<non-string>"); out.push(coded(RATE_CARD_INVALID, format!("{section}.rate_card.{lane}.{name}: unexpected sibling key alongside `units`"))); } } }; let Some(units) = u.as_mapping() else { out.push(coded(RATE_CARD_INVALID, format!("{section}.rate_card.{lane}.units must be a mapping"))); return; }; let mut seen: Vec<&str> = Vec::new(); for (uk, rv) in units { let Some(unit) = uk.as_str() else { out.push(coded(RATE_CARD_INVALID, format!("{section}.rate_card.{lane}.units keys must be strings"))); continue; }; let loc = format!("{section}.rate_card.{lane}.units.{unit}"); if seen.contains(&unit) { out.push(coded(RATE_CARD_INVALID, format!("{loc}: duplicate unit `{unit}`"))); } else { seen.push(unit); }; if matches!(unit, "per_request" | "per_session") { out.push(coded(RATE_CARD_INVALID, format!("{loc}: `{unit}` is a fee key and must be configured under `{section}.fees`, not lane `units`"))); } else if !declared.things.iter().any(|t| t == unit) { out.push(bad_unit(&loc, unit, &plane_list)); }; if crate::money::nanos(rv).is_none() { out.push(bad_rate(loc)); } } } else if !declared.legacy { out.push(coded(RATE_CARD_INVALID, format!("{section}.rate_card.{lane} must define a `units` mapping"))); } else if let Some(pairs) = spec.as_mapping() { let mut seen: Vec<&str> = Vec::new(); for (uk, rv) in pairs { let Some(raw) = uk.as_str() else { out.push(coded(RATE_CARD_INVALID, format!("{section}.rate_card.{lane} keys must be strings"))); continue; }; let loc = format!("{section}.rate_card.{lane}.{raw}"); let Some(unit) = raw.strip_suffix("_utok").filter(|s| !s.is_empty()) else { out.push(coded(RATE_CARD_INVALID, format!("{loc}: legacy lane key must end in `_utok` or use `units:`"))); continue; }; if seen.contains(&unit) { out.push(coded(RATE_CARD_INVALID, format!("{loc}: duplicate unit `{unit}`"))); } else { seen.push(unit); }; if matches!(unit, "per_request" | "per_session") { out.push(coded(RATE_CARD_INVALID, format!("{loc}: `{unit}` is a fee key and must be configured under `{section}.fees`, not lane rates"))); } else if !declared.things.iter().any(|t| t == unit) { out.push(bad_unit(&loc, unit, &plane_list)); }; if crate::money::nanos(rv).is_none() { out.push(bad_rate(loc)); } } } else { out.push(coded(RATE_CARD_INVALID, format!("{section}.rate_card.{lane} must be a mapping"))); } }
    /// `set`'s `breaker:`, [`BREAKER`] for each field it does not write (`soft_cooldown` defaults to
    /// `true` for multi-member sets on planes that do not state `FB_TRIP_ONLY`, and `false` otherwise).
    fn breaker_of(set: &Value, member_count: usize, trip_only: bool) -> Breaker { let trip = set.path("breaker", "trip"); let has_error_rate_fields = trip.is_some_and(|t| { t.get("threshold").is_some_and(|v| !v.is_null()) || t.get("window_secs").is_some_and(|v| !v.is_null()) || t.get("min_requests").is_some_and(|v| !v.is_null()) }); let trip_mode = match trip.and_then(|t| t.str_of("mode")) { Some("error_rate") => BreakerTripMode::ErrorRate, Some("consecutive") => BreakerTripMode::Consecutive, None if has_error_rate_fields => BreakerTripMode::ErrorRate, _ => BreakerTripMode::Consecutive, }; let consecutive_n = trip .and_then(|t| t.u64_of("consecutive_n")) .unwrap_or(BREAKER.consecutive_n) .max(1); let threshold = trip .and_then(|t| t.get("threshold")) .and_then(ValueExt::as_f64) .filter(|v| v.is_finite() && *v > 0.0 && *v <= 1.0) .unwrap_or(BREAKER.threshold); let window_secs = trip .and_then(|t| t.u64_of("window_secs")) .unwrap_or(BREAKER.window_secs) .max(1); let min_requests = trip .and_then(|t| t.u64_of("min_requests")) .unwrap_or(BREAKER.min_requests) .max(1); let base_cooldown_secs = set .at_u64("breaker", "base_cooldown_secs") .unwrap_or(BREAKER.base_cooldown_secs) .max(1); let max_cooldown_secs = set .at_u64("breaker", "max_cooldown_secs") .unwrap_or(BREAKER.max_cooldown_secs); let soft_cooldown = set .at_bool("breaker", "soft_cooldown") .unwrap_or(!trip_only && member_count > 1); Breaker { consecutive_n, trip_mode, threshold, window_secs, min_requests, base_cooldown_secs, max_cooldown_secs, soft_cooldown, } }  fn judge_breaker(noun: &str, set: &str, entry: &Value, out: &mut Vec<String>) { let Some(breaker) = entry.get("breaker").filter(|v| !v.is_null()) else { return; }; if !breaker.is_mapping() { out.push(coded( BREAKER_INVALID, format!("{noun} '{set}' breaker must be a mapping"), )); return; } let mut eff_base = Some(BREAKER.base_cooldown_secs); if let Some(v) = breaker.get("base_cooldown_secs").filter(|v| !v.is_null()) { match v.as_u64() { Some(n) if n >= 1 => eff_base = Some(n), _ => { eff_base = None; out.push(coded( BREAKER_INVALID, format!("{noun} '{set}' breaker base_cooldown_secs must be an integer >= 1"), )); } } } let mut eff_max = Some(BREAKER.max_cooldown_secs); if let Some(v) = breaker.get("max_cooldown_secs").filter(|v| !v.is_null()) { match v.as_u64() { Some(n) if n >= 1 => eff_max = Some(n), _ => { eff_max = None; out.push(coded( BREAKER_INVALID, format!("{noun} '{set}' breaker max_cooldown_secs must be an integer >= 1"), )); } } }
    if let (Some(base), Some(max)) = (eff_base, eff_max) { if max < base { out.push(coded( BREAKER_INVALID, format!( "{noun} '{set}' breaker max_cooldown_secs ({max}) must be >= base_cooldown_secs ({base})" ), )); } }
    if let Some(v) = breaker.get("soft_cooldown").filter(|v| !v.is_null()) { if v.as_bool().is_none() { out.push(coded( BREAKER_INVALID, format!("{noun} '{set}' breaker soft_cooldown must be a boolean"), )); } }
    if let Some(trip) = breaker.get("trip").filter(|v| !v.is_null()) { if !trip.is_mapping() { out.push(coded( BREAKER_INVALID, format!("{noun} '{set}' breaker.trip must be a mapping"), )); return; }
    if let Some(v) = trip.get("mode").filter(|v| !v.is_null()) { if !matches!(v.as_str(), Some("consecutive" | "error_rate")) { out.push(coded( BREAKER_INVALID, format!( "{noun} '{set}' breaker.trip.mode must be `consecutive` or `error_rate`" ), )); } }
    if let Some(v) = trip.get("consecutive_n").filter(|v| !v.is_null()) { if !v.as_u64().is_some_and(|n| n >= 1) { out.push(coded( BREAKER_INVALID, format!("{noun} '{set}' breaker.trip.consecutive_n must be an integer >= 1"), )); } }
    if let Some(v) = trip.get("threshold").filter(|v| !v.is_null()) { if !v .as_f64() .is_some_and(|t| t.is_finite() && t > 0.0 && t <= 1.0) { out.push(coded( BREAKER_INVALID, format!( "{noun} '{set}' breaker.trip.threshold must be a finite number in (0.0, 1.0]" ), )); } }
    if let Some(v) = trip.get("window_secs").filter(|v| !v.is_null()) { if !v.as_u64().is_some_and(|n| n >= 1) { out.push(coded( BREAKER_INVALID, format!("{noun} '{set}' breaker.trip.window_secs must be an integer >= 1"), )); } }
    if let Some(v) = trip.get("min_requests").filter(|v| !v.is_null()) { if !v.as_u64().is_some_and(|n| n >= 1) { out.push(coded( BREAKER_INVALID, format!("{noun} '{set}' breaker.trip.min_requests must be an integer >= 1"), )); } } } }
    /// `set`'s `failover:` budget, [`FAILOVER`] for each field it does not write.
    fn failover_of(set: &Value) -> (u64, u64) { (set.at_u64("failover", "max_hops").unwrap_or(FAILOVER.0).max(1), set.at_u64("failover", "timeout_secs").unwrap_or(FAILOVER.1).clamp(1, 86_400)) }
    /// `set`'s optional `failover.hedge:` configuration, when present and valid.
    fn hedge_of(set: &Value) -> Option<Hedge> { let h = set.path("failover", "hedge").filter(|v| v.is_mapping())?; let after_ms = h.u64_of("after_ms").filter(|&ms| ms >= 1)?; let max_extra = h.u64_of("max_extra").filter(|&n| n <= u64::from(HEDGE_MAX_EXTRA)).and_then(|n| u8::try_from(n).ok())?; let retry_on_status = h.seq_of("retry_on_status").into_iter().flatten().filter_map(Value::as_u64).filter(|s| (400..=599).contains(s)).filter_map(|s| u16::try_from(s).ok()).collect(); let max_body_bytes = h.u64_of("max_body_bytes").and_then(|n| usize::try_from(n).ok()).unwrap_or(HEDGE_MAX_BODY_BYTES); Some(Hedge { after_ms, max_extra, retry_on_status, max_body_bytes }) }
    fn pointer_noun<'a>(pointer: &'a str, fallback: &'a str) -> &'a str { let n = pointer.strip_suffix("/*").and_then(|p| p.rsplit('/').next()).filter(|s| !s.is_empty()).unwrap_or(fallback); n.strip_suffix('s').unwrap_or(n) }
    /// One advisory per `limits:` key that is still read for compatibility but that nothing in this release acts on.
    fn inert_limits(doc: &Value) -> Vec<String> { include_str!("inert_limits.txt").lines().filter(|k| !k.starts_with('#')).filter(|k| doc.path("limits", k).is_some_and(|v| !v.is_null())).map(|k| format!("warning: limits.{k} is accepted for compatibility and has no effect")).collect() }
    /// Whether the written list `names` holds `name`.
    fn lists(names: Option<&Vec<Value>>, name: &str) -> bool { names.is_some_and(|names| names.iter().any(|n| n.as_str() == Some(name))) }
}

impl_one! { fn group_pointers(plane: &Plane) -> Vec<&str> { if plane.groups.is_empty() { vec!["/*"] } else { plane.groups.iter().map(String::as_str).collect() } } }

/// The pairs of the map at `pointer`'s parent (e.g. `/items/*`: the block's `items` map).
fn parent<'v>(block: &'v Value, pointer: &str) -> Option<&'v Vec<(Value, Value)>> {
    let mut at = block;
    let keys = pointer.strip_suffix("/*")?.split('/');
    for key in keys.filter(|k| !k.is_empty()) {
        let pairs = at.as_mapping()?;
        at = &pairs.iter().find(|(k, _)| k.as_str() == Some(key))?.1;
    }
    at.as_mapping()
}

/// Sets `value` at JSON pointer `pointer` (e.g. `"/public_url"`) inside mapping `root`, creating intermediate maps.
fn inject_pointer(root: &mut Value, pointer: &str, value: Value) {
    let parts: Vec<&str> = pointer.split('/').filter(|k| !k.is_empty()).collect();
    let Some((leaf, parents)) = parts.split_last() else {
        return;
    };
    let mut at = root;
    for key in parents {
        let Value::Map(pairs) = at else {
            return;
        };
        if let Some(pos) = pairs.iter().position(|(k, _)| k.as_str() == Some(*key)) {
            at = &mut pairs[pos].1;
        } else {
            pairs.push((Value::Text((*key).to_owned()), Value::Map(Vec::new())));
            let Some((_, next)) = pairs.last_mut() else {
                return;
            };
            at = next;
        }
    }
    let Value::Map(pairs) = at else {
        return;
    };
    if let Some((_, existing)) = pairs.iter_mut().find(|(k, _)| k.as_str() == Some(*leaf)) {
        *existing = value;
    } else {
        pairs.push((Value::Text((*leaf).to_owned()), value));
    }
}

/// The upstream registration secret references an `auth:` block may state, with their field paths.
fn auth_secret_fields(auth: &Value) -> [(&'static str, Option<&Value>); 3] {
    [
        ("auth.bearer", auth.get("bearer")),
        ("auth.api_key.secret", auth.path("api_key", "secret")),
        (
            "auth.token_exchange.subject_token",
            auth.path("token_exchange", "subject_token"),
        ),
    ]
}

/// [`parent`], to change.
fn parent_mut<'v>(block: &'v mut Value, pointer: &str) -> Option<&'v mut Vec<(Value, Value)>> {
    let mut at = block;
    let keys = pointer.strip_suffix("/*")?.split('/');
    for key in keys.filter(|k| !k.is_empty()) {
        let Value::Map(pairs) = at else { return None };
        at = &mut pairs.iter_mut().find(|(k, _)| k.as_str() == Some(key))?.1;
    }
    match at {
        Value::Map(pairs) => Some(pairs),
        _ => None,
    }
}

impl_one! {
    /// The names a `hooks:` list or stage map holds.
    fn hooks(block: &Value) -> Vec<String> { hook_names_of(block.get("hooks")) }
    /// The refusal of a `hooks:` value [`hook_names_of`] would read as fewer hooks than it writes (a dropped hook fails open).
    fn hook_shape(code: u16, at: &str, block: &Value) -> Option<String> { let list = |v: &Value| v.as_sequence().is_some_and(|s| s.iter().all(|i| i.as_str().or_else(|| i.str_of("name")).is_some())); let ok = block.get("hooks").is_none_or(|v| v.is_null() || list(v) || v.as_mapping().is_some_and(|m| m.iter().all(|(_, v)| v.is_null() || v.as_str().is_some() || list(v)))); (!ok).then(|| coded(code, format!("{at}.hooks: expected a list of hook names or a stage map of lists"))) }
    /// The refusals of a member's `command:` whose `argv` or `env` holds a value that is not text (never echoed), which [`StdioCommand`] would drop.
    fn command_shape(at: &str, member: &Value) -> Vec<String> { let Some(command) = member.get("command") else { return Vec::new(); }; let mut bad = Vec::new(); if let Some(argv) = command.get("argv") { if !argv.is_sequence() { bad.push("argv must be a list of text".to_owned()); } bad.extend(argv.items().iter().enumerate().filter(|(_, v)| v.as_str().is_none()).map(|(i, _)| format!("argv[{i}] must be text; quote numbers"))); }; if let Some(env) = command.get("env").filter(|v| !v.is_null()) { if !env.is_mapping() { bad.push("env must map names to text".to_owned()); } bad.extend(env.pairs().iter().filter(|(k, v)| k.as_str().is_none() || v.as_str().is_none()).map(|(k, _)| format!("env.{} must be text", k.as_str().unwrap_or("<a name that is not text>")))); } bad.iter().map(|why| coded(SECTION_INVALID, format!("{at}.command.{why}"))).collect() }
    /// The refusal of member `name`'s weight `w` (its own `weight:` or its `weights:` entry) when it is no whole number from 1 to `u32::MAX`.
    fn bad_weight(set: &str, name: &str, w: &Value) -> Option<String> { let got = w.as_u64(); if got.is_some_and(|w| (1..=u64::from(u32::MAX)).contains(&w)) { return None; } let got = if got == Some(0) { "(got 0)" } else { "as a whole number, at most 4294967295" }; Some(coded(MEMBER_SET_MEMBERS_INVALID, format!("member set '{set}' member '{name}' weight must be >= 1 {got}"))) }
    fn bad_weights(set: &str, entry: &Value) -> Vec<String> { entry.map_of("weights").into_iter().flatten().filter_map(|(name, w)| bad_weight(set, name.as_str().unwrap_or_default(), w)).collect() }
    /// The refusal of an `upstream_credentials` value written `at` that is none of its three words, which would be read as `own`.
    fn bad_mode(at: &str, block: &Value) -> Option<String> { let mode = block.get(CREDENTIALS).filter(|m| !m.is_null())?; (!matches!(mode.as_str(), Some("own" | "passthrough" | "connection"))).then(|| coded(SECTION_INVALID, format!("`{at}.{CREDENTIALS}` must be `own`, `passthrough` or `connection`"))) }
    /// `block`'s `attempt_timeout_ms:`, when it is one.
    fn attempt_timeout(block: &Value) -> Option<u64> { block.u64_of("attempt_timeout_ms").filter(|ms| *ms > 0) }
    /// The refusal of a written `attempt_timeout_ms:` that is no whole number of at least 1; `at` leads the line.
    fn bad_timeout(code: u16, at: &str, block: &Value) -> Option<String> { block.get("attempt_timeout_ms").filter(|v| !v.is_null() && attempt_timeout(block).is_none()).map(|_| coded(code, format!("{at}attempt_timeout_ms must be a positive integer (>= 1 ms)"))) }
    /// The refusals of a member set entry's `tier:` and `tags:` a gate could not read.
    fn bad_labels(set: &str, name: &str, member: &Value) -> Vec<String> { let stated = |key: &str| member.get(key).filter(|v| !v.is_null()); let rows = [(stated("tier").is_some_and(|t| t.as_str().is_none()), "tier must be text"), (stated("tags").is_some_and(|t| !crate::load::all_text(t)), "tags must be a list of text")]; rows.into_iter().filter(|(bad, _)| *bad).map(|(_, why)| coded(MEMBER_SET_MEMBERS_INVALID, format!("member set '{set}' member '{name}' {why}"))).collect() }
    fn bad_hook(at: &str, hook: &str) -> String { coded(HOOK_INVALID, format!("{at}.hooks: names `{hook}`, which is not defined in the top-level `hooks:` map. Define it there, or remove the reference.")) }
}

/// A plane section's `routes` block: core's settings of each route, by its id (written as a number or as text).
pub struct RouteBlocks {
    at: String,
    routes: Vec<(Value, Value)>,
}

impl RouteBlocks {
    fn of(&self, id: u32) -> Option<&Value> {
        let named = |k: &Value| match k.as_str() {
            Some(text) => text.parse::<u32>() == Ok(id),
            None => k.as_u64() == Some(u64::from(id)),
        };
        self.routes.iter().find(|(k, _)| named(k)).map(|(_, r)| r)
    }

    /// The auth instances route `id` is bound to (`auth_instances`), in order.
    pub fn auth_instances(&self, id: u32) -> Vec<String> {
        let bound = self.of(id).and_then(|r| r.seq_of("auth_instances"));
        let names = bound.into_iter().flatten().filter_map(Value::as_str);
        names.map(str::to_owned).collect()
    }

    /// Route `id`'s own RFC 8707 resource audience (`audience`), when written.
    pub fn audience(&self, id: u32) -> Option<String> {
        self.of(id)?.str_of("audience").map(str::to_owned)
    }

    /// The IP address route `id`'s media sessions bind (`media.listen`), when written; or why what is written is none.
    pub fn media_listen(&self, id: u32) -> Result<Option<std::net::IpAddr>, String> {
        let Some(route) = self.of(id) else {
            return Ok(None);
        };
        media_listen(&format!("{}.{id}", self.at), route)
    }
}

/// `route`'s `media.listen` as a bare IP address; `at` names the route in the refusal of anything else.
fn media_listen(at: &str, route: &Value) -> Result<Option<std::net::IpAddr>, String> {
    let Some(listen) = route.path("media", "listen") else {
        return Ok(None);
    };
    let ip = listen.as_str().and_then(|s| s.trim().parse().ok());
    ip.map(Some).ok_or_else(|| {
        format!("{at}.media.listen must be an IP address with no port: each media session binds a port of its own")
    })
}

impl_one! {
    fn strip_bag_verify_words(plane: &Plane, words: &mut Vec<(Value, Value)>) { let has_mk = |name: &str| plane.member_keys.iter().any(|mk| mk == name); if !plane.member_keys.is_empty() && !has_mk("verify_ttl") && has_mk("reverify_ttl") { if let Some((_, val)) = words.iter().find(|(k, _)| k.as_str() == Some("verify_ttl")).cloned() { words.insert_key(Value::Text("reverify_ttl".into()), val); } } words.retain(|(k, _)| k.as_str().is_none_or(|k| !MEMBER_WORDS.split(' ').any(|w| w == k) && if matches!(k, "verify_ttl" | "recovery_backoff" | "reverify_ttl") { if !plane.member_keys.is_empty() { has_mk(k) } else { !(plane.catalog && matches!(k, "verify_ttl" | "recovery_backoff")) } } else { true })); }
}

impl Settled {
    /// Every `{ module, settings }` secret reference authored under any section's member `auth` block
    /// (`<section>.<collection>.<member>.auth.{bearer,api_key.secret,token_exchange.subject_token}`).
    pub fn module_auth_secrets(&self) -> Vec<(String, String, String)> {
        let doc = self.document();
        let Some(root) = doc.as_mapping() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (section_k, section_v) in root {
            let (Some(section), Some(section_map)) = (section_k.as_str(), section_v.as_mapping())
            else {
                continue;
            };
            for (coll_k, coll_v) in section_map {
                let (Some(coll), Some(members)) = (coll_k.as_str(), coll_v.as_mapping()) else {
                    continue;
                };
                for (name_k, member) in members {
                    let (Some(name), Some(auth)) = (name_k.as_str(), member.get("auth")) else {
                        continue;
                    };
                    let at = format!("{section}.{coll}.{name}");
                    for (field, val) in auth_secret_fields(auth) {
                        if let Some(crate::Key::Module {
                            module,
                            settings_json,
                        }) = val.and_then(crate::load::parse_module_key)
                        {
                            out.push((format!("{at}.{field}"), module, settings_json));
                        }
                    }
                }
            }
        }
        out
    }

    /// Whether the document writes `term`'s block.
    pub fn writes(&self, term: &str) -> bool {
        self.document()
            .get(term)
            .is_some_and(|block| !block.is_null())
    }

    /// The `trust.<term>` approvals, by registration name, in config order ([`Approval`]; judged by
    /// [`Settled::judge_planes`]).
    pub fn approvals(&self, term: &str) -> Vec<(String, Approval)> {
        let doc = self.document();
        let block = doc.get("trust").and_then(|t| t.get(term));
        let text = |v: Option<&Value>| {
            v.and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        };
        let mut out = Vec::new();
        for (name, entry) in block.and_then(Value::as_mapping).into_iter().flatten() {
            let Some(name) = name.as_str() else {
                continue;
            };
            let items = entry.map_of("items");
            out.push((
                name.to_owned(),
                Approval {
                    root: text(entry.path("root", "key")),
                    mechanism: text(entry.path("root", "mechanism")),
                    fingerprint: text(entry.get("fingerprint")),
                    items: items
                        .into_iter()
                        .flatten()
                        .filter_map(|(item, digest)| {
                            Some((
                                item.as_str()?.to_owned(),
                                text(Some(digest))?.to_ascii_lowercase(),
                            ))
                        })
                        .collect(),
                },
            ));
        }
        out
    }

    /// `term`'s `routes` block, read once for all of its routes.
    pub fn route_blocks(&self, term: &str) -> RouteBlocks {
        let doc = self.document();
        let routes = doc.at_map(term, "routes").cloned().unwrap_or_default();
        RouteBlocks {
            at: format!("{term}.routes"),
            routes,
        }
    }

    /// The block as the plane's members are judged in it: core's section words lifted off.
    fn written(&self, doc: &Value, plane: &Plane) -> Value {
        let mut block = doc
            .get(plane.term.as_str())
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Map(Vec::new()));
        if let Value::Map(pairs) = &mut block {
            pairs.retain(|(k, _)| {
                k.as_str().is_none_or(|k| {
                    (plane.legacy && k == "work") || !CORE_WORDS.split(' ').any(|w| w == k)
                })
            });
            for key in &plane.adopts {
                if key == "per_request_fee" || CORE_WORDS.split(' ').any(|w| w == key) {
                    continue;
                }
                if let Some(adopted) = doc.get(key.as_str()) {
                    match pairs
                        .iter_mut()
                        .find(|(k, _)| k.as_str() == Some(key.as_str()))
                    {
                        Some((_, Value::Map(into))) => {
                            into.extend(adopted.pairs().iter().cloned());
                        }
                        Some(_) => {}
                        None => pairs.push((Value::Text(key.clone()), adopted.clone())),
                    }
                }
            }
        }
        block
    }

    /// The settings bag `plane` opens with, as JSON: its block less core's section words, each member less the words
    /// core consumes.
    pub fn bag(&self, plane: &Plane) -> String {
        self.bag_with_public_url(plane, None)
    }

    /// [`Self::bag`], injecting top-level `public_url` (JSON string or `null`) at JSON pointer `public_url_path`
    /// when the plane declares `D_PUBLIC_URL_PATH`.
    pub fn bag_with_public_url(&self, plane: &Plane, public_url_path: Option<&str>) -> String {
        let mut block = if plane.legacy {
            self.written(&self.document(), plane)
        } else {
            let mut block = self.written(&self.document(), plane);
            let carry_protocol = !plane.catalog && plane.protocols.len() > 1;
            for pointer in &plane.members {
                for (_, member) in parent_mut(&mut block, pointer).into_iter().flatten() {
                    if let Value::Map(words) = member {
                        let resolved_proto = carry_protocol
                            .then(|| {
                                words
                                    .get_key("provider")
                                    .and_then(Value::as_str)
                                    .and_then(|p| self.provider(p))
                                    .map(|p| p.protocol.clone())
                                    .or_else(|| {
                                        words
                                            .get_key("protocol")
                                            .and_then(Value::as_str)
                                            .map(str::to_owned)
                                    })
                                    .filter(|p| !p.is_empty())
                            })
                            .flatten();
                        strip_bag_verify_words(plane, words);
                        if let Some(proto) = resolved_proto {
                            words.insert_key(Value::Text("protocol".into()), Value::Text(proto));
                        }
                    }
                }
            }
            block
        };
        if let Some(pointer) = public_url_path {
            let val = match self.public_url() {
                Some(url) => Value::Text(url),
                None => Value::Null,
            };
            inject_pointer(&mut block, pointer, val);
        }
        let mut out = String::new();
        json_sorted(&block, &mut out);
        out
    }

    fn parse_member(
        plane_term: &str,
        name: &str,
        entry: &Value,
        upstream_name_key: Option<&str>,
    ) -> Entry {
        let text = |key: &str| entry.str_of(key).map(str::to_owned);
        let auth = entry.get("auth");
        let bearer = auth.and_then(|a| a.get("bearer")).and_then(secret_ref);
        let bearer_cache_max_s = auth
            .and_then(|a| a.get("cache_max_s"))
            .and_then(Value::as_u64);
        let (connection, connect_callback) = match auth.and_then(|a| a.get("connection")) {
            Some(conn) if conn.is_mapping() => {
                let mut json = String::new();
                json_sorted(conn, &mut json);
                let cb = conn.str_of("redirect_uri").and_then(|u| {
                    let rest = u
                        .strip_prefix("https://")
                        .or_else(|| u.strip_prefix("http://"))?;
                    let tail = &rest[rest.find('/')?..];
                    let path = &tail[..tail.find(['?', '#']).unwrap_or(tail.len())];
                    (!path.is_empty()).then(|| path.to_owned())
                });
                (Some(json), cb)
            }
            _ => (None, None),
        };
        let style = auth
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| connection.is_some().then(|| "caller-connection".to_owned()));
        let accepts_plaintext = entry
            .get("insecure_transport")
            .and_then(|v| crate::rules::acceptance_at("", v).ok())
            .is_some_and(|bits| bits & 1 != 0);
        let command = entry.get("command").and_then(|c| {
            let argv: Vec<String> = c
                .seq_of("argv")?
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            (!argv.is_empty()).then(|| StdioCommand {
                argv,
                cwd: c.str_of("cwd").map(str::to_owned),
                env: c
                    .map_of("env")
                    .into_iter()
                    .flatten()
                    .filter_map(|(k, v)| Some((k.as_str()?.to_owned(), v.as_str()?.to_owned())))
                    .collect(),
            })
        });
        let mut params = Vec::new();
        for (k, v) in entry.pairs() {
            let Some(k) = k.as_str() else { continue };
            if MEMBER_WORDS.split(' ').any(|w| w == k)
                || matches!(
                    k,
                    "verify_ttl"
                        | "reverify_ttl"
                        | "recovery_backoff"
                        | "insecure_transport"
                        | "hooks"
                        | "max_requests"
                        | "max_concurrent"
                        | "attempt_timeout_ms"
                )
            {
                continue;
            }
            let rendered = v
                .as_bool()
                .map(|b| if b { "true" } else { "false" }.to_owned())
                .or_else(|| v.as_u64().map(|n| n.to_string()))
                .or_else(|| v.as_i64().map(|n| n.to_string()))
                .or_else(|| v.as_str().map(str::to_owned));
            if let Some(val) = rendered {
                params.push((k.to_owned(), val));
            }
        }
        let _ = plane_term;
        let verify_ttl_ms = entry
            .str_of("verify_ttl")
            .or_else(|| entry.str_of("reverify_ttl"))
            .and_then(|r| parse_verify_duration_ms(r).ok());
        let recovery_backoff_ms = entry
            .str_of("recovery_backoff")
            .and_then(|r| parse_verify_duration_ms(r).ok());
        Entry {
            name: name.to_owned(),
            provider: text("provider"),
            url: text("url").or_else(|| text("base_url")),
            command,
            max_requests: entry.get("max_requests").and_then(Value::as_i64),
            max_concurrent: entry.get("max_concurrent").and_then(Value::as_u64),
            attempt_timeout_ms: attempt_timeout(entry),
            tls: crate::outbound::provider(name, entry).ok().flatten(),
            bearer,
            bearer_cache_max_s,
            style,
            connection,
            connect_callback,
            accepts_plaintext,
            allow_private: entry.bool_of("allow_private") == Some(true),
            upstream_name: upstream_name_key.and_then(text),
            protocol: text("protocol"),
            params,
            hooks: hook_names_of(entry.get("hooks")),
            verify_ttl_ms,
            recovery_backoff_ms,
        }
    }

    /// What the request walk reads of `plane`'s block: each member at its member paths (its provider reference, its
    /// own `url`, its lifetime `max_requests`), and each member set (an entry whose `members` is a list) with the
    /// member names it lists, in config order.
    pub fn walks(&self, plane: &Plane) -> Walks {
        let block = self.written(&self.document(), plane);
        let (mut out, mut words) = (Walks::default(), Vec::new());
        fn tail(p: &str) -> Option<&str> {
            p.strip_suffix("/*")
                .and_then(|s| s.rsplit('/').find(|seg| !seg.is_empty()))
        }
        for pointer in &plane.members {
            if let Some(w) = tail(pointer) {
                words.push(w.trim_end_matches('s').to_owned());
            }
            for (name, entry) in parent(&block, pointer).into_iter().flatten() {
                if let Some(name) = name.as_str() {
                    out.members.push(Self::parse_member(
                        &plane.term,
                        name,
                        entry,
                        plane.upstream_name_key.as_deref(),
                    ));
                }
            }
        }
        for pointer in group_pointers(plane) {
            let t = tail(pointer).unwrap_or(&plane.term).trim_end_matches('s');
            let fb_key = format!("fallback_{t}");
            for (set, entry) in parent(&block, pointer).into_iter().flatten() {
                let (Some(set), Some(listed)) = (set.as_str(), entry.seq_of("members")) else {
                    continue;
                };
                let (mut names, mut params, mut labels) = (Vec::new(), Vec::new(), Vec::new());
                let set_weights = entry.map_of("weights");
                for member in listed {
                    let Some(name) = member
                        .as_str()
                        .or_else(|| {
                            words
                                .iter()
                                .find_map(|word| member.get(word.as_str()).and_then(Value::as_str))
                        })
                        .or_else(|| member.str_of("name"))
                        // An excluded member is never walked through its set, first or as a failover; only by its own name.
                        .filter(|n| !lists(entry.at_seq("failover", "exclusions"), n))
                    else {
                        continue;
                    };
                    names.push(name.to_owned());
                    let weight = member
                        .u64_of("weight")
                        .or_else(|| {
                            set_weights.and_then(|map| {
                                map.iter()
                                    .find(|(k, _)| k.as_str() == Some(name))
                                    .and_then(|(_, v)| v.as_u64())
                            })
                        })
                        .filter(|&w| w >= 1)
                        .unwrap_or(1);
                    let caps = member.pairs().iter().filter_map(|(k, v)| {
                        let k = k.as_str().filter(|k| !NOT_CAPACITY.contains(k))?;
                        Some((k.to_owned(), v.as_u64()?))
                    });
                    params.push((weight, caps.collect()));
                    let tags = member.seq_of("tags").into_iter().flatten();
                    let tier = member
                        .str_of("tier")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            entry
                                .str_of("tier")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .map(str::to_owned);
                    labels.push(Labels {
                        tier,
                        tags: tags.filter_map(Value::as_str).map(str::to_owned).collect(),
                        attempt_timeout_ms: attempt_timeout(member).or(attempt_timeout(entry)),
                    });
                }
                let strat = ["strategy", "policy", "routing"]
                    .into_iter()
                    .find_map(|k| entry.str_of(k))
                    .map(str::to_owned);
                let fb = entry.get("on_exhausted").and_then(|v| {
                    ["fallback_set", fb_key.as_str(), "fallback"]
                        .into_iter()
                        .find_map(|k| v.str_of(k))
                        .map(str::to_owned)
                });
                let member_count = names.len();
                out.sets.push((set.to_owned(), names));
                out.set_params.push(params);
                out.set_labels.push(labels);
                out.set_strategies.push(strat);
                out.set_fallback.push(fb);
                out.set_explicit_weights
                    .push(set_weights.is_some() || listed.iter().any(ValueExt::is_mapping));
                out.set_breaker
                    .push(breaker_of(entry, member_count, plane.trip_only));
                out.set_failover.push(failover_of(entry));
                out.set_hedge.push(hedge_of(entry));
                out.set_hooks.push(hook_names_of(entry.get("hooks")));
            }
        }
        out
    }

    impl_one! {
        /// The members of `plane` a call by their own name takes upstream on the caller's key (`upstream_credentials: passthrough`,
        /// their own word, else the block's default), and whether the word is their own.
        pub fn passthrough_members(&self, plane: &Plane) -> Vec<(String, bool)> {
            let (doc, passes, mut out) = (self.document(), |word: &str| word == "passthrough", Vec::new());
            let default = doc.get(plane.term.as_str()).and_then(|b| b.str_of(CREDENTIALS)).is_some_and(passes);
            let block = self.written(&doc, plane);
            for (name, member) in plane.members.iter().filter_map(|pointer| parent(&block, pointer)).flatten() {
                let own = member.str_of(CREDENTIALS);
                out.extend(name.as_str().filter(|_| own.map_or(default, passes)).map(|name| (name.to_owned(), own.is_some())));
            }
            out
        }
    }

    /// The member sets the planes' blocks write (an entry whose `members` is a list).
    pub fn member_sets(&self, planes: &[Plane]) -> usize {
        let doc = self.document();
        planes
            .iter()
            .map(|plane| {
                let block = self.written(&doc, plane);
                group_pointers(plane)
                    .into_iter()
                    .flat_map(|p| parent(&block, p).into_iter().flatten())
                    .filter(|(_, s)| s.seq_of("members").is_some())
                    .count()
            })
            .sum()
    }

    /// Total configured members across every declared plane.
    pub fn member_count(&self, planes: &[Plane]) -> usize {
        planes.iter().map(|p| self.walks(p).members.len()).sum()
    }

    impl_one! {
        /// Collects non-fatal boot advisories (heterogeneous member-set protocols, unreferenced providers, skipped exports).
        pub fn advisories(&self, planes: &[Plane]) -> Vec<String> { let doc = self.document(); let mut out = Vec::new(); for plane in planes { let set_word = plane.term.strip_suffix('s').unwrap_or(plane.term.as_str()); let block = self.written(&doc, plane); for (set, entry) in block.pairs() { let (Some(set), Some(members)) = (set.as_str(), entry.seq_of("members")) else { continue; }; let mut protocols = std::collections::BTreeSet::new(); for pointer in &plane.members { let Some(path) = pointer.strip_suffix("/*") else { continue; }; let word = path.rsplit('/').next().unwrap_or(path); let word = word.strip_suffix('s').unwrap_or(word); let named = parent(&block, pointer); for member in members { let keyed = member.str_of(word).or_else(|| member.str_of("name")); let Some(name) = member.as_str().or(keyed) else { continue; }; let provider = named .into_iter() .flatten() .find(|(key, _)| key.as_str() == Some(name)) .and_then(|(_, m)| m.str_of("provider")) .and_then(|provider| self.provider(provider)); if let Some(provider) = provider.filter(|p| !p.protocol.is_empty()) { protocols.insert(provider.protocol.as_str()); } } }
    if protocols.len() > 1 { let label = set_word.replace(' ', "_"); let protocols: Vec<&str> = protocols.into_iter().collect(); out.push(format!( "heterogeneous {set_word}: cross-protocol failover translates via the IR and may not \
                         preserve all provider features {label}={set} protocols={}", protocols.join("+") )); } } }  let mut referenced_providers: Vec<String> = Vec::new(); for plane in planes { let block = self.written(&doc, plane); for pointer in &plane.members { for (name, entry) in parent(&block, pointer).into_iter().flatten() { if let Some(p) = entry.str_of("provider") { referenced_providers.push(p.to_owned()); } warn_reverify_ttl(plane, pointer, name, entry, &mut out); } } } let declared_protocols: Vec<&str> = planes .iter() .flat_map(|p| p.protocols.iter().map(String::as_str)) .collect(); if !declared_protocols.is_empty() { for provider in &self.providers { let proto = provider.protocol.as_str(); if !proto.is_empty() && !declared_protocols.contains(&proto) && !referenced_providers.iter().any(|r| r == &provider.name) { out.push(format!( "warning: providers.{} speaks protocol `{proto}`, which no admitted plane declares; it is inert", provider.name )); } } } let has_send_or_output_hooks = doc.map_of("hooks").is_some_and(|hooks| { hooks.iter().any(|(_, def)| { matches!( def.str_of("kind"), Some("send_gate" | "send_tap" | "output_gate" | "output_tap") ) }) }); for plane in planes { let walks = self.walks(plane); for (set_idx, (set_name, listed)) in walks.sets.iter().enumerate() { if let Some(b) = walks.set_breaker.get(set_idx).filter(|b| b.trip_mode == BreakerTripMode::ErrorRate && b.window_secs > 1023) { out.push(format!( "warning: {}.{set_name}: breaker.trip.window_secs {} is judged over the last 1023 seconds, the most a member's outcomes are kept", plane.term, b.window_secs )); }; if !walks .set_hedge .get(set_idx) .and_then(Option::as_ref) .is_some_and(|h| h.max_extra > 0) { continue; }
    if has_send_or_output_hooks { out.push(format!( "warning: {}.{set_name}: failover.hedge is skipped when send or output hooks are configured", plane.term )); } let raw_params = walks.set_params.get(set_idx); for (m_idx, m_name) in listed.iter().enumerate() { let has_caps = raw_params .and_then(|p| p.get(m_idx)) .is_some_and(|(_, caps)| !caps.is_empty()); let entry = walks.members.iter().find(|e| e.name == *m_name); let has_params = entry.is_some_and(|e| !e.params.is_empty()); let has_minted = entry .and_then(|e| e.provider.as_deref()) .and_then(|p| self.provider(p)) .is_some_and(|p| p.style.as_deref().is_some_and(|s| s != "bearer")); if has_caps || has_params || has_minted { out.push(format!( "warning: {}.{set_name}: failover.hedge is skipped for member `{m_name}` (uses numeric capacities, params, or minted credentials)", plane.term )); } } } } out.extend(inert_limits(&doc)); out.extend( crate::strict::carried(&crate::load::document(&self.source.0).unwrap_or(Value::Null)).1, ); out }
    }

    fn reference(
        &self,
        doc: &Value,
        planes: &[Plane],
        plane: &Plane,
        at: &str,
        name: &str,
    ) -> Option<String> {
        let term = plane.term.as_str();
        let stated = doc.get("providers").and_then(|p| p.get(name)).is_some();
        let Some(entry) = self.provider(name).filter(|_| stated) else {
            return Some(format!(
                "`{at}.provider` names `providers.{name}`, which is not configured"
            ));
        };
        let speaks = words(&plane.protocols);
        let word = entry.protocol.as_str();
        if word.is_empty() {
            return (plane.protocols.len() != 1).then(|| {
                format!(
                    "`providers.{name}` (referenced by `{at}`) states no `protocol`, and the plane of `{term}` \
                     speaks {speaks}: state the one it speaks"
                )
            });
        }
        if plane.protocols.iter().any(|w| w == word) {
            return None;
        }
        let owner = planes
            .iter()
            .find(|p| p.protocols.iter().any(|w| w == word));
        Some(match owner {
            Some(owner) => format!(
                "`{at}` is written in `{term}`, but `providers.{name}` speaks protocol `{word}`, which the plane of \
                 `{o}` declares: an entry belongs to the plane declaring its protocol, and only that plane's \
                 registrations reference it. Reference it from `{o}`, or use an entry speaking one of {speaks}",
                o = owner.term
            ),
            None => format!(
                "`providers.{name}` (referenced by `{at}`) speaks protocol `{word}`, which no admitted plane \
                 declares; the plane of `{term}` speaks {speaks}"
            ),
        })
    }

    /// Validates plane rate cards for lane coverage (every configured member or `*`) and unit limits.
    pub fn judge_rate_cards(&self, planes: &[Plane], priced: &[crate::Priced]) -> Vec<String> {
        let doc = self.document();
        let mut out = Vec::new();
        let mut all_units: Vec<String> = Vec::new();
        for p in priced {
            for u in p.things.iter().chain(&p.sums) {
                if !all_units.iter().any(|seen| seen == u) {
                    all_units.push(u.clone());
                }
            }
        }
        let all_list = all_units.join(", ");
        for plane in planes {
            let Some(declared) = priced.iter().find(|p| p.term == plane.term) else {
                continue;
            };
            let section = plane.term.as_str();
            check_plane_fees(&doc, section, declared, &all_list, &mut out);
            // The plane carrying 1.5.5's rate sheet also reads one still written at the document's root.
            let root = doc.get("rate_card").filter(|_| declared.legacy);
            let Some(raw_rc) = doc
                .get(section)
                .and_then(|block| block.get("rate_card"))
                .or(root)
            else {
                continue;
            };
            let Some(rate_card) = raw_rc.as_mapping() else {
                out.push(coded(
                    RATE_CARD_INVALID,
                    format!("{section}.rate_card must be a mapping"),
                ));
                continue;
            };
            for (lane_k, spec) in rate_card {
                let Some(lane) = lane_k.as_str() else {
                    out.push(coded(
                        RATE_CARD_INVALID,
                        format!("{section}.rate_card lane keys must be strings"),
                    ));
                    continue;
                };
                check_lane_rates(section, lane, spec, declared, &all_list, &mut out);
            }
            let named: Vec<&str> = rate_card.iter().filter_map(|(l, _)| l.as_str()).collect();
            if named.contains(&"*") {
                continue;
            }
            let block = self.written(&doc, plane);
            let mut missing: Vec<String> = Vec::new();
            for pointer in &plane.members {
                for (name, _) in parent(&block, pointer).into_iter().flatten() {
                    match name.as_str() {
                        Some(name) if !named.contains(&name) => missing.push(name.to_owned()),
                        _ => {}
                    }
                }
            }
            missing.sort();
            missing.dedup();
            if !missing.is_empty() {
                out.push(coded(RATE_CARD_INVALID, unnamed_lanes(declared, &missing)));
            }
        }
        // A key the parser does not read itself becomes a unit limit, which only a ledgered unit can trip.
        for (gk, group) in doc.map_of("groups").into_iter().flatten() {
            let gname = gk.as_str().unwrap_or("");
            let unit = |word: &str| all_units.iter().any(|u| u == word);
            let child = group.get("child_default").and_then(|c| c.seq_of("limits"));
            for (path, entries) in [
                ("limits", group.seq_of("limits")),
                ("child_default.limits", child),
            ] {
                let loc = format!("groups.{gname}.{path}");
                for entry in entries.into_iter().flatten() {
                    let of = entry.str_of("of");
                    // `amount` counts any built-in metric its `of` names; a `budget` is of money, requests or a unit.
                    let counted =
                        |o: &str| entry.get("amount").is_some() && crate::Metric::of(o).is_some();
                    let of = of.filter(|o| {
                        !matches!(*o, "usd" | "cost" | "requests") && !counted(o) && !unit(o)
                    });
                    let keys = entry.pairs().iter().filter_map(|(k, _)| k.as_str());
                    let keys = keys.filter(|k| !crate::money::limit_word(k) && !unit(k));
                    let bad = of.into_iter().chain(keys);
                    out.extend(bad.map(|k| bad_unit(&loc, k, &all_list)));
                }
            }
        }
        out
    }

    pub fn judge_planes(&self, planes: &[Plane], words: &[String]) -> Vec<String> {
        let doc = self.document();
        let hook_rows = doc.map_of("hooks").into_iter().flatten();
        let defined: Vec<&str> = hook_rows.filter_map(|(n, _)| n.as_str()).collect();
        let mut names: Vec<&str> = self.providers.iter().map(|p| p.name.as_str()).collect();
        names.sort();
        let valid = if names.is_empty() {
            "(none configured)".to_owned()
        } else {
            names.join(", ")
        };
        let (mut out, mut lines) = (Vec::new(), Vec::new());
        crate::rules::judge_roots(&doc, planes, &mut out);
        let mut reached: Vec<&Provider> = Vec::new();
        for plane in planes {
            let term = plane.term.as_str();
            if doc.path(term, "usage_observations").is_some() {
                out.push(coded(3171, format!("`{term}.usage_observations` is reserved and not supported in 1.6.0: usage is recorded by the plane. Remove it")));
            }
            if let Some(routes) = doc.at_map(term, "routes") {
                for (rk, rv) in routes {
                    let rid = rk
                        .as_str()
                        .map(str::to_owned)
                        .or_else(|| rk.as_u64().map(|n| n.to_string()))
                        .unwrap_or_default();
                    let media = media_listen(&format!("{term}.routes.{rid}"), rv).err();
                    out.extend(media.map(|why| coded(SECTION_INVALID, why)));
                    if let Some(ai) = rv.get("auth_instances").filter(|v| !v.is_null()) {
                        let bad = match ai.as_sequence() {
                            Some(seq) if !seq.is_empty() => seq
                                .iter()
                                .any(|v| v.as_str().is_none_or(|s| s.trim().is_empty())),
                            _ => true,
                        };
                        if bad {
                            out.push(format!(
                                "{term}.routes.{rid}.auth_instances must be a non-empty list of auth instance names"
                            ));
                        }
                    }
                }
            }
            let section = doc.get(term);
            lines.extend(section.and_then(|b| hook_shape(HOOK_INVALID, term, b)));
            for hook in section.into_iter().flat_map(hooks) {
                if !defined.contains(&hook.as_str()) {
                    lines.push(bad_hook(term, &hook));
                }
            }
            let block = self.written(&doc, plane);
            for pointer in &plane.members {
                let path = pointer
                    .trim_start_matches('/')
                    .trim_end_matches("/*")
                    .replace('/', ".");
                let mut seen: Vec<&str> = Vec::new();
                for (name, member) in parent(&block, pointer).into_iter().flatten() {
                    let Some(name) = name.as_str() else {
                        continue;
                    };
                    let at = format!("{term}.{path}.{name}");
                    // A legacy root block adopted into this one may restate a name: neither definition may win silently.
                    if seen.contains(&name) {
                        lines.push(coded(SECTION_INVALID, format!("`{at}` is defined twice (here and under the root `{path}:`); keep one")));
                    }
                    seen.push(name);
                    lines.extend(bad_mode(&at, member));
                    let accepted = member.get("insecure_transport").filter(|v| !v.is_null());
                    let judged =
                        |v| crate::rules::acceptance_at(&format!("{at}.insecure_transport"), v);
                    lines.extend(accepted.and_then(|v| judged(v).err()));
                    lines.extend(hook_shape(HOOK_INVALID, &at, member));
                    lines.extend(command_shape(&at, member));
                    for hook in hooks(member) {
                        if !defined.contains(&hook.as_str()) && !words.iter().any(|w| w == &hook) {
                            lines.push(bad_hook(&at, &hook));
                        }
                    }
                    if let Err(why) = crate::outbound::provider(&at, member) {
                        lines.push(coded(SECTION_INVALID, why.text));
                    }
                    judge_verify_fields(plane, term, &at, member, &mut lines);
                    // Judge upstream registration secret references (`auth.bearer`, `auth.api_key.secret`,
                    // `auth.token_exchange.subject_token`, `command.env`, `tls.client_identity`) at validate & boot.
                    if let Some(auth) = member.get("auth") {
                        for (field, val) in auth_secret_fields(auth) {
                            let Some(key) = val.and_then(crate::load::env_or_file) else {
                                continue;
                            };
                            if key.value().is_none() {
                                let desc = match &key {
                                    crate::Key::Env(var) => {
                                        format!("env:{var} (secret module 'env')")
                                    }
                                    crate::Key::File(_) => "secret module 'file'".to_owned(),
                                    _ => "secret module 'secret'".to_owned(),
                                };
                                lines.push(coded(
                                    SECTION_INVALID,
                                    format!("`{at}.{field}`: {desc} did not resolve (unset, unreadable or empty)"),
                                ));
                            }
                        }
                    }
                    let mode = member.str_of(CREDENTIALS);
                    if !plane.catalog && mode == Some("passthrough") {
                        lines.push(coded(
                            SECTION_INVALID,
                            format!(
                                "`{at}.{CREDENTIALS}: passthrough` {PASSTHROUGH} or `connection`."
                            ),
                        ));
                    }
                    lines.extend(bad_timeout(SECTION_INVALID, &format!("{at}."), member));
                    let Some(provider) = member.str_of("provider") else {
                        continue;
                    };
                    if !plane.catalog {
                        const RESTATED: [&str; 5] =
                            ["base_url", "url", "protocol", "api_key", "auth"];
                        if let Some(field) = RESTATED
                            .iter()
                            .find(|field| member.get(**field).is_some_and(|v| !v.is_null()))
                        {
                            lines.push(coded(
                                SECTION_INVALID,
                                format!(
                                    "`{at}` names `providers.{provider}`, which states the connection; remove `{field}`"
                                ),
                            ));
                        }
                        if let Some(entry) = self.provider(provider) {
                            let keyed = entry
                                .api_key
                                .as_ref()
                                .is_some_and(|k| *k != crate::Key::None);
                            if keyed {
                                lines.push(coded(
                                    SECTION_INVALID,
                                    format!(
                                        "`providers.{provider}.api_key`: protocol `{}` accepts no `api_key`; configure `providers.<name>.auth` (`auth:`) or use token exchange for per-caller credentials",
                                        entry.protocol
                                    ),
                                ));
                            }
                        }
                        lines.extend(self.reference(&doc, planes, plane, &at, provider));
                        continue;
                    }
                    let Some(entry) = self.provider(provider) else {
                        lines.push(coded(
                            REFERENCE_UNKNOWN,
                            format!(
                                "member '{name}' references unknown provider '{provider}' ({at}.provider); valid \
                                 providers: {valid}. Define it in the top-level `providers:` map, or fix the \
                                 reference."
                            ),
                        ));
                        continue;
                    };
                    if !reached.iter().any(|p| p.name == entry.name) {
                        reached.push(entry);
                    }
                    let protocol = entry.protocol.as_str();
                    if !protocol.is_empty() && !plane.protocols.iter().any(|w| w == protocol) {
                        lines.push(format!(
                            "{at}.provider '{provider}' resolves to protocol '{protocol}', but this plane speaks \
                             only: {}. Point it at a provider whose protocol resolves to one of those, or remove \
                             the reference.",
                            plane.protocols.join(", ")
                        ));
                    }
                }
            }
            if plane.catalog {
                lines.extend(section.and_then(|b| bad_mode(term, b)));
            } else {
                lines.extend(section_default(&doc, term));
            }
            for pointer in group_pointers(plane) {
                let noun = pointer_noun(pointer, term);
                let member_noun = plane
                    .members
                    .first()
                    .map_or("member", |p| pointer_noun(p, "member"));
                for (set, entry) in parent(&block, pointer).into_iter().flatten() {
                    let (Some(set), Some(listed)) = (set.as_str(), entry.seq_of("members")) else {
                        continue;
                    };
                    if listed.is_empty() {
                        lines.push(coded(
                            MEMBER_SET_MEMBERS_INVALID,
                            format!("{noun} '{set}' has no members"),
                        ));
                    }
                    judge_breaker(noun, set, entry, &mut lines);
                    if entry
                        .path("failover", "timeout_secs")
                        .is_some_and(|r| !r.as_u64().is_some_and(|t| (1..=86_400).contains(&t)))
                    {
                        lines.push(coded(
                            3106,
                            format!("{noun} '{set}': failover.timeout_secs must be an integer 1..=86400"),
                        ));
                    }
                    let at = format!("{noun} '{set}': ");
                    lines.extend(bad_timeout(MEMBER_SET_MEMBERS_INVALID, &at, entry));
                    if entry
                        .get("tier")
                        .filter(|v| !v.is_null())
                        .is_some_and(|v| v.as_str().is_none_or(|s| s.trim().is_empty()))
                    {
                        lines.push(coded(
                            MEMBER_SET_MEMBERS_INVALID,
                            format!("{noun} '{set}': tier must be a non-empty string"),
                        ));
                    }
                    if let Some(hedge) = entry.path("failover", "hedge").filter(|v| !v.is_null()) {
                        crate::rules::judge_hedge(&format!("{noun} '{set}'"), hedge, &mut lines);
                    }
                    for member in listed {
                        let name = member.get(member_noun).or_else(|| member.get("name"));
                        let name = name.and_then(Value::as_str).unwrap_or_default();
                        let weight = member.get("weight").filter(|w| !w.is_null());
                        lines.extend(weight.and_then(|w| bad_weight(set, name, w)));
                        lines.extend(bad_labels(set, name, member));
                        let at = format!("member set '{set}' member '{name}' ");
                        lines.extend(bad_timeout(MEMBER_SET_MEMBERS_INVALID, &at, member));
                        if plane.strict_member_keys {
                            const CORE_MEMBER_KEYS: [&str; 5] =
                                ["name", "weight", "tier", "tags", "attempt_timeout_ms"];
                            for (k, _) in member.pairs() {
                                let Some(k) = k.as_str() else {
                                    continue;
                                };
                                let ok = k == member_noun
                                    || CORE_MEMBER_KEYS.contains(&k)
                                    || plane.member_keys.iter().any(|allowed| allowed == k);
                                if !ok {
                                    let expected: Vec<String> = std::iter::once(member_noun)
                                        .chain(
                                            CORE_MEMBER_KEYS
                                                .into_iter()
                                                .filter(|&c| c != member_noun),
                                        )
                                        .chain(plane.member_keys.iter().map(String::as_str))
                                        .map(|f| format!("`{f}`"))
                                        .collect();
                                    lines.push(coded(
                                        MEMBER_SET_FIELD_UNKNOWN,
                                        format!("{noun} '{set}': unknown field `{k}`, expected one of {}", expected.join(", ")),
                                    ));
                                }
                            }
                        }
                    }
                    lines.extend(bad_weights(set, entry));
                    lines.extend(bad_mode(&format!("{term}.{set}"), entry));
                    let at = format!("member set '{set}'");
                    lines.extend(hook_shape(SET_HOOKS_INVALID, &at, entry));
                    for hook in hooks(entry) {
                        if hook != WEIGHTED
                            && !defined.contains(&hook.as_str())
                            && !words.iter().any(|w| w == &hook)
                        {
                            lines.push(coded(
                                SET_HOOKS_INVALID,
                                format!(
                                    "member set '{set}' references unknown hook '{hook}'; define it under top-level \
                                     `hooks:`"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        // docs/errors/1.6/BUSBAR-3126.md: the words in sorted order, one stable list whatever the admission order.
        let mut declared: Vec<&str> = planes
            .iter()
            .flat_map(|plane| plane.protocols.iter().map(String::as_str))
            .collect();
        declared.sort();
        declared.dedup();
        for provider in reached {
            let protocol = provider.protocol.as_str();
            if !protocol.is_empty() && !declared.contains(&protocol) {
                out.push(coded(
                    PROTOCOL_UNKNOWN,
                    format!(
                        "provider '{}' has unknown protocol '{protocol}': must be one of: {}",
                        provider.name,
                        declared.join(", ")
                    ),
                ));
            }
        }
        let resolved_sets: Vec<String> = planes
            .iter()
            .flat_map(|p| self.walks(p).sets.into_iter().map(|(s, _)| s))
            .collect();
        let set_refs: Vec<&str> = resolved_sets.iter().map(String::as_str).collect();
        crate::money::judge_group_sets(&doc, &set_refs, &mut out);
        out.append(&mut lines);
        judge_trust(&doc, planes, &self.providers, &self.outbound, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decisions() -> Plane {
        Plane {
            term: "decisions".into(),
            protocols: vec!["jev".into(), "nanojev".into()],
            members: vec!["/models/*".into()],
            groups: Vec::new(),
            catalog: true,
            adopts: Vec::new(),
            legacy: false,
            member_keys: Vec::new(),
            strict_member_keys: false,
            upstream_name_key: None,
            trip_only: false,
            can_verify_manifest: None,
        }
    }

    #[test]
    fn omitted_and_partial_breaker_and_failover_fields_have_defaults() {
        let config = crate::load::read("decisions:\n  first: {members: [a]}\n  second:\n    members: [b]\n    breaker: {trip: {consecutive_n: 2}, max_cooldown_secs: 90}\n    failover: {timeout_secs: 12}\n").expect("settles");
        let walks = config.walks(&decisions());
        assert_eq!(
            walks.set_breaker,
            [
                BREAKER,
                Breaker {
                    consecutive_n: 2,
                    max_cooldown_secs: 90,
                    ..BREAKER
                }
            ]
        );
        assert_eq!(walks.set_failover, [(3, 120), (3, 12)]);
    }

    #[test]
    fn excluded_members_leave_the_walk_with_their_weights() {
        let config = crate::load::read("decisions:\n  first:\n    members: [{name: a, weight: 7}, b]\n    failover: {exclusions: [a]}\n").expect("settles");
        let walks = config.walks(&decisions());
        assert_eq!(walks.sets, vec![("first".to_owned(), vec!["b".to_owned()])]);
        assert_eq!(walks.set_params, vec![vec![(1, Vec::new())]]);
    }

    fn llm() -> Plane {
        Plane {
            term: "pools".into(),
            protocols: vec!["openai".into(), "anthropic".into()],
            members: vec!["/models/*".into()],
            groups: Vec::new(),
            catalog: true,
            adopts: vec!["models".into()],
            legacy: true,
            member_keys: Vec::new(),
            strict_member_keys: false,
            upstream_name_key: Some("upstream_model".into()),
            trip_only: false,
            can_verify_manifest: None,
        }
    }

    const PROVIDERS: &str =
        "providers:\n  mock: {protocol: anthropic, base_url: \"http://127.0.0.1:9\"}\n";

    pub(super) fn judged(text: &str) -> Vec<String> {
        let settled = crate::load::read(&format!("{PROVIDERS}{text}")).expect("settles");
        settled.judge_planes(&[llm(), decisions()], &["cheapest".into()])
    }

    #[test]
    fn a_member_names_a_provider_its_plane_speaks() {
        let refused = judged("decisions:\n  models:\n    verdicts: {provider: ghost}\n");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].starts_with(
            "BUSBAR-3128: member 'verdicts' references unknown provider 'ghost' \
             (decisions.models.verdicts.provider); valid providers: mock."
        ));
        let refused = judged("decisions:\n  models:\n    verdicts: {provider: mock}\n");
        assert!(refused[0].starts_with(
            "decisions.models.verdicts.provider 'mock' resolves to protocol 'anthropic', but this plane speaks \
             only: jev, nanojev. "
        ));
        assert!(judged("models:\n  m: {provider: mock}\n").is_empty());
    }

    #[test]
    fn an_unknown_protocol_names_every_declared_word_sorted() {
        let settled = crate::load::read(
            "providers:\n  mock: {protocol: bogus}\nmodels:\n  m: {provider: mock}\n",
        )
        .expect("settles");
        let refused = settled.judge_planes(&[llm(), decisions()], &[]);
        assert!(refused[0].starts_with(
            "BUSBAR-3126: provider 'mock' has unknown protocol 'bogus': must be one of: anthropic, jev, nanojev, \
             openai. See "
        ));
    }

    #[test]
    fn hooks_name_a_definition_or_a_declared_word() {
        let refused = judged("decisions:\n  hooks: [ghost-hook]\n");
        assert!(
            refused[0].contains("decisions.hooks: names `ghost-hook`"),
            "{refused:?}"
        );
        assert!(
            judged("pools:\n  ranked: {hooks: [cheapest], members: [{model: m}]}\n").is_empty()
        );
        let refused = judged("pools:\n  ranked: {hooks: [dearest], members: [{model: m}]}\n");
        assert!(
            refused[0].contains("'ranked' references unknown hook 'dearest'"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_set_reaching_two_protocols_is_advised_once() {
        let settled = crate::load::read(
            "providers:\n  a: {protocol: anthropic}\n  o: {protocol: openai}\n\
             models:\n  ma: {provider: a}\n  mo: {provider: o}\n\
             pools:\n  mixed:\n    members:\n      - model: ma\n      - model: mo\n  \
             plain:\n    members:\n      - model: ma\n",
        )
        .expect("settles");
        assert_eq!(
            settled.advisories(&[llm(), decisions()]),
            vec![
                "heterogeneous pool: cross-protocol failover translates via the IR and may not preserve all \
                 provider features pool=mixed protocols=anthropic+openai"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn a_bag_is_the_block_less_cores_words() {
        let settled = crate::load::read(
            "decisions:\n  insecure_transport: {accept: plaintext}\n  hooks: []\n  models:\n    v: {provider: p, upstream_model: x}\n",
        )
        .expect("settles");
        assert!(settled.writes("decisions"));
        assert!(!settled.writes("tools"));
        assert_eq!(
            settled.bag(&decisions()),
            r#"{"models":{"v":{"upstream_model":"x"}}}"#
        );
        let scalar = crate::load::read("decisions: hello\n").expect("settles");
        assert_eq!(scalar.bag(&decisions()), r#""hello""#);
        let sets = crate::load::read(
            "pools:\n  a: {members: []}\n  models: {}\nmodels: {m: {provider: p}}\n",
        )
        .expect("settles");
        assert_eq!(sets.member_sets(&[llm(), decisions()]), 1);
    }

    #[test]
    fn adopted_core_money_keys_are_not_copied_into_plane_bag() {
        let mut plane = llm();
        plane.adopts = vec![
            "models".into(),
            "rate_card".into(),
            "per_request_fee".into(),
        ];
        let settled = crate::load::read(
            "per_request_fee: 0\nrate_card: {}\nmodels:\n  m: {provider: p}\npools: {}\n",
        )
        .expect("settles");
        let bag = settled.bag(&plane);
        assert!(
            !bag.contains("per_request_fee") && !bag.contains("rate_card"),
            "core-owned money keys must not enter plane bag: {bag}"
        );
    }

    #[test]
    fn trust_authenticity_root_rejects_empty_trust_and_non_string_program_pin_and_accepts_scalar_pin(
    ) {
        let h = "ab".repeat(32);
        let check = |member_yaml: &str| {
            let text = format!(
                "decisions:\n  models:\n    v: {member_yaml}\ntrust:\n  decisions:\n    v:\n      items:\n        tool: \"sha256:{h}\"\n"
            );
            let doc = crate::load::document(&text).expect("doc");
            let mut out = Vec::new();
            trust(&doc, &[decisions()], &mut out);
            out
        };
        assert!(
            !check("{tls: {trust: []}}").is_empty(),
            "empty trust: [] must not count as an authenticity root"
        );
        assert!(
            !check("{command: {pin: false}}").is_empty(),
            "non-string command.pin must not count as an authenticity root"
        );
        assert!(
            check(&format!("{{tls: {{pin_spki: \"sha256:{h}\"}}}}")).is_empty(),
            "scalar pin_spki must count as an authenticity root"
        );
    }

    #[test]
    fn invalid_member_tls_is_refused_by_judge_planes() {
        let refused = judged(
            "decisions:\n  models:\n    v: {url: \"https://a.example\", tls: {pin_spki: [\"sha256:zz\"]}}\n",
        );
        assert!(
            !refused.is_empty(),
            "invalid member tls.pin_spki must be refused"
        );
    }

    #[test]
    fn limit_on_exhaustion_is_accepted_as_a_limit_key() {
        let settled = crate::load::read(
            "groups:\n  finishing:\n    limits:\n      - { budget: 10, per: day, on_exhaustion: finish }\n",
        )
        .expect("settles");
        let priced = [crate::Priced {
            term: "streams".into(),
            things: vec!["per_session".into()],
            ..crate::Priced::default()
        }];
        let refused = settled.judge_rate_cards(&[], &priced);
        assert!(
            refused.is_empty(),
            "on_exhaustion must be accepted as a limit key: {refused:?}"
        );
    }

    #[test]
    fn limit_keys_are_the_parsers_own_words_with_or_without_declared_units() {
        let judge = |limit: &str, priced: &[crate::Priced]| {
            let settled =
                crate::load::read(&format!("groups:\n  acme:\n    limits:\n      - {limit}\n"))
                    .expect("settles");
            settled.judge_rate_cards(&[], priced)
        };
        let units = [crate::Priced {
            term: "streams".into(),
            things: vec!["input".into()],
            ..crate::Priced::default()
        }];
        for silent in [
            "{ usd: 50, per: day }",
            "{ cost: 50, per: day }",
            "{ spend: 50, per: day }",
            "{ usd_micros: 50, per: day }",
            "{ in_flight: 4 }",
        ] {
            assert!(
                !judge(silent, &[]).is_empty(),
                "`{silent}` would be a unit limit nothing ledgers: refused even with no unit-declaring plane"
            );
            assert!(
                !judge(silent, &units).is_empty(),
                "`{silent}` would be a unit limit nothing ledgers: refused"
            );
        }
        for real in [
            "{ tokens: 100000, per: day }",
            "{ of: cost, amount: 250, per: day }",
            "{ requests: 10, per: minute }",
            "{ concurrent: 5 }",
            "{ input: 100, per: day }",
        ] {
            assert!(
                judge(real, &units).is_empty(),
                "`{real}` is a limit the parser reads: accepted {:?}",
                judge(real, &units)
            );
        }
    }

    #[test]
    fn on_exhausted_fallback_pool_is_preserved_for_upgraded_configs() {
        let settled = crate::load::read(
            "config_version: 1\npools:\n  primary:\n    on_exhausted: { fallback_pool: backup }\n    members: [{ model: m1 }]\n",
        )
        .expect("settles");
        let plane = Plane {
            term: "pools".into(),
            ..Plane::default()
        };
        let walks = settled.walks(&plane);
        assert_eq!(walks.set_fallback, vec![Some("backup".to_owned())]);
    }

    #[test]
    fn judge_planes_validates_object_map_and_member_hook_forms() {
        let plane = Plane {
            term: "pools".into(),
            protocols: vec!["openai".into()],
            members: vec!["/models/*".into()],
            catalog: true,
            legacy: true,
            ..Plane::default()
        };
        let base = "config_version: 1\nproviders:\n  p:\n    protocol: openai\n    base_url: https://api.example\n    api_key: none\nhooks:\n  real_guard:\n    module: guard\n";
        for (label, section) in [
            (
                "set object hook",
                "pools:\n  models:\n    m1: { provider: p }\n  fast:\n    hooks: [{ name: ghost }]\n    members: [m1]\n",
            ),
            (
                "set stage-map hook",
                "pools:\n  models:\n    m1: { provider: p }\n  fast:\n    hooks: { pre: [ghost] }\n    members: [m1]\n",
            ),
            (
                "member bare hook",
                "pools:\n  models:\n    m1: { provider: p, hooks: [ghost] }\n",
            ),
            (
                "member object hook",
                "pools:\n  models:\n    m1: { provider: p, hooks: [{ name: ghost }] }\n",
            ),
            (
                "section object hook",
                "pools:\n  hooks: [{ name: ghost }]\n  models:\n    m1: { provider: p }\n",
            ),
            (
                "section stage-map hook",
                "pools:\n  hooks: { pre: [ghost] }\n  models:\n    m1: { provider: p }\n",
            ),
        ] {
            let settled = crate::load::read(&format!("{base}{section}")).expect("settles");
            let refused = settled.judge_planes(std::slice::from_ref(&plane), &[]);
            assert!(
                refused.iter().any(|r| r.contains("ghost")),
                "{label} must refuse undefined hook `ghost`: {refused:?}"
            );
        }
        let valid = crate::load::read(&format!(
            "{base}pools:\n  hooks: [{{ name: real_guard }}]\n  models:\n    m1: {{ provider: p, hooks: {{ pre: [real_guard] }} }}\n  fast:\n    hooks: {{ post: [{{ name: real_guard }}] }}\n    members: [m1]\n"
        ))
        .expect("valid settles");
        let refused = valid.judge_planes(&[plane], &[]);
        assert!(
            refused.is_empty(),
            "defined hooks in object/map/member forms must be accepted: {refused:?}"
        );
    }

    #[test]
    fn fix1_a_hooks_value_that_would_drop_a_hook_is_refused() {
        for shape in ["ghost", "7", "[7]", "[{nme: x}]", "{pre: {a: b}}"] {
            for text in [
                format!("decisions:\n  hooks: {shape}\n"),
                format!("decisions:\n  models:\n    v: {{hooks: {shape}}}\n"),
                format!("pools:\n  s: {{hooks: {shape}, members: [{{model: m}}]}}\n"),
            ] {
                let refused = judged(&text);
                assert!(
                    refused.iter().any(|r| r.contains("hooks: expected a list")),
                    "{text}: {refused:?}"
                );
            }
        }
        let fine = judged("decisions:\n  hooks: []\n  models:\n    v: {hooks: null}\n");
        assert!(fine.is_empty(), "{fine:?}");
    }

    #[test]
    fn fix1_a_command_word_that_is_not_text_is_refused_by_its_place() {
        let command = |block: &str| {
            judged(&format!(
                "decisions:\n  models:\n    v: {{command: {block}}}\n"
            ))
        };
        for (bad, place) in [
            ("{argv: [run, 8080]}", "decisions.models.v.command.argv[1]"),
            ("{argv: run}", "decisions.models.v.command.argv"),
            (
                "{argv: [run], env: {PORT: 8080}}",
                "decisions.models.v.command.env.PORT",
            ),
            (
                "{argv: [run], env: {TOKEN: {env: X}}}",
                "decisions.models.v.command.env.TOKEN",
            ),
        ] {
            let refused = command(bad);
            assert!(
                refused.iter().any(|r| r.contains(place)),
                "{bad}: {refused:?}"
            );
        }
        let fine = command("{argv: [run, \"8080\"], env: {PORT: \"8080\"}}");
        assert!(fine.is_empty(), "{fine:?}");
    }

    #[test]
    fn fix1_a_weights_value_below_one_or_not_a_number_is_refused() {
        let weights = |value: &str| {
            judged(&format!(
                "pools:\n  s: {{weights: {{a: {value}}}, members: [a]}}\n"
            ))
        };
        for bad in ["0", "-1", "\"3\"", "heavy"] {
            let refused = weights(bad);
            assert!(
                refused
                    .iter()
                    .any(|r| r.contains("BUSBAR-3105") && r.contains("'a'")),
                "{bad}: {refused:?}"
            );
        }
        let fine = weights("3");
        assert!(fine.is_empty(), "{fine:?}");
    }

    #[test]
    fn fix1_an_object_member_anywhere_in_a_set_makes_its_weights_explicit() {
        let config = crate::load::read(
            "decisions:\n  last: {members: [a, {name: b}]}\n  first: {members: [{name: b}, a]}\n  \
             bare: {members: [a, b]}\n",
        )
        .expect("settles");
        assert_eq!(
            config.walks(&decisions()).set_explicit_weights,
            [true, true, false]
        );
    }

    #[test]
    fn fix1_an_outbound_root_counts_only_for_the_host_it_matches() {
        let h = "ab".repeat(32);
        let unrooted = |entry: &str| {
            let refused = judged(&format!(
                "decisions:\n  models:\n    v: {{url: \"https://up.example/x\"}}\noutbound:\n  tls:\n    \
                 destinations:\n      - {entry}\ntrust:\n  decisions:\n    v:\n      items:\n        tool: \
                 \"sha256:{h}\"\n"
            ));
            refused.iter().any(|r| r.contains("no authenticity root"))
        };
        let pin = format!("pin_spki: \"sha256:{h}\"");
        assert!(unrooted(&format!("{{match: other.example, {pin}}}")));
        assert!(unrooted("{match: up.example}"));
        assert!(!unrooted(&format!("{{match: up.example, {pin}}}")));
    }

    #[test]
    fn fix1_a_null_section_still_adopts_its_legacy_roots() {
        let config = crate::load::read("pools:\nmodels:\n  m: {provider: p}\n").expect("settles");
        assert_eq!(config.walks(&llm()).members.len(), 1);
    }

    #[test]
    fn fix1_a_mixed_set_of_bare_or_name_members_is_advised() {
        let config = crate::load::read(
            "providers:\n  a: {protocol: anthropic}\n  o: {protocol: openai}\n\
             models:\n  ma: {provider: a}\n  mo: {provider: o}\n\
             pools:\n  mixed: {members: [ma, {name: mo}]}\n",
        )
        .expect("settles");
        let advised = config.advisories(&[llm()]);
        assert!(
            advised.iter().any(|a| a.contains("pool=mixed")),
            "{advised:?}"
        );
    }

    #[test]
    fn fix1_a_limit_nothing_reads_is_advised_by_name() {
        let config = crate::load::read(
            "limits: {idle_conn_timeout_secs: 5, hard_down_cooldown_secs: 5, upstream_request_timeout_secs: 5}\n",
        )
        .expect("settles");
        let advised = config.advisories(&[]).join("\n");
        for inert in ["idle_conn_timeout_secs", "hard_down_cooldown_secs"] {
            assert!(advised.contains(&format!("limits.{inert} ")), "{advised}");
        }
        assert!(!advised.contains("upstream_request_timeout_secs"));
    }
}

#[cfg(test)]
#[path = "attempt_timeout_tests.rs"]
mod attempt_timeout_tests;

#[cfg(test)]
#[path = "trust_tests.rs"]
mod trust_tests;
