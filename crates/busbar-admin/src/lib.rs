// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admin HTTP listener and built-in token issuer.
//!
//! [`Admin`] serves process probes and `/api/v1/admin` routes gated by `auth.admin_auth`
//! (operator auth plugin or key with an admin grant).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod budget;
mod control;
mod groups;
pub mod issuer;
mod keys;
mod openapi;
mod planes;
mod rates;
mod reads;
mod streams;
mod trust;
mod usage;
mod versions;
mod wire;

use busbar_config::load::DocExt as _;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use busbar_config::Settled;
use busbar_engine::pipeline::{whole, Opened};
use busbar_engine::{Chain, Link, Node, Outcome, Principal, Serving};
use busbar_host::carriers::{Exchange, Request, Respond};
use busbar_host::errors::quote;
use busbar_host::kinds::{method_and_target, Auth};
use busbar_host::Image;
use busbar_plugin_sdk::records::{tag as g, Records};
use busbar_plugin_sdk::yaml::{self, prelude::*};

pub use control::{
    compose_boot, load_persisted_config_overlay, load_persisted_config_overlay_raw, LoadedOverlay,
};
pub use groups::{
    abort_store_transition, begin_store_transition, commit_store_transition, config_identity,
    release_boot_claim, verify_boot_digest, BootRegistration, HighWaterUpdate, TransitionState,
};
pub use reads::{blocked_hosts, METADATA};

use groups::Groups;
use wire::refusal;

const MOUNT: &str = "/api/v1/admin";
const API_REVISION: u32 = 1;
const CHALLENGE: &[u8] = b"Bearer";
/// Fallback deployment id used in config ETags before a Store assigns one.
const NO_DEPLOYMENT: &str = "dep_00000000000000000000000000000000";

const JSON: &[u8] = b"application/json";
const TEXT: &[u8] = b"text/plain; charset=utf-8";

#[derive(Debug, Default)]
pub(crate) struct Answer {
    status: u16,
    body: Cow<'static, str>,
    refusal: Option<Box<(&'static str, String)>>,
    etag: Option<Box<str>>,
    config_version: Option<u64>,
    stream: Option<Box<streams::Feed>>,
    fields: Vec<(&'static str, String)>,
    /// Whether the store may have applied what this refusal reports: its `Idempotency-Key` stays claimed.
    unsettled: bool,
}

pub(crate) fn query_of(head: Records<'_>) -> &str {
    method_and_target(head)
        .1
        .split_once('?')
        .map_or("", |(_, q)| q)
}

pub(crate) fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|p| p.strip_prefix(name)?.strip_prefix('='))
}

impl Answer {
    busbar_engine::impl_one! {
        pub(crate) fn new(status: u16, body: impl Into<Cow<'static, str>>) -> Self { Self { status, body: body.into(), ..Self::default() } }
        pub(crate) fn streamed(feed: streams::Feed) -> Self { Self { stream: Some(Box::new(feed)), ..Self::new(200, "") } }
        pub(crate) fn with(mut self, name: &'static str, value: impl Into<String>) -> Self { self.fields.push((name, value.into())); self }
        pub(crate) fn refuse(status: u16, reason: &'static str, message: impl Into<String>) -> Self { Self::refuse_details(status, reason, message, String::new()) }
        pub(crate) fn bad(reason: &'static str, message: impl Into<String>) -> Self { Self::refuse(400, reason, message) }
        pub(crate) fn unknown(message: impl Into<String>) -> Self { Self::refuse(404, "unknown_resource", message) }
        pub(crate) fn page_with(items: &[String], next: Option<String>) -> Self { Self::new(200, format!(r#"{{"items":[{}],"next_cursor":{}}}"#, items.join(","), crate::opt_quote(next.as_deref()))) }
        pub(crate) fn conflict(reason: &'static str, message: impl Into<String>) -> Self { Self::refuse(409, reason, message) }
        pub(crate) fn tagged(mut self, etag: String) -> Self { self.etag = Some(etag.into_boxed_str()); self }
        pub(crate) fn tagged_ver(mut self, etag: String, ver: u64) -> Self { self.etag = Some(etag.into_boxed_str()); self.config_version = Some(ver); self }
    }

    pub(crate) fn refuse_details(
        status: u16,
        reason: &'static str,
        message: impl Into<String>,
        details: String,
    ) -> Self {
        Self {
            refusal: Some(Box::new((reason, message.into()))),
            ..Self::new(status, details)
        }
    }
}

pub(crate) fn rlock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn wlock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn lock_of<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn chain_verifiers(chain: &Chain) -> Vec<Verifier> {
    chain
        .0
        .iter()
        .filter_map(|link| match link {
            Link::Plugin {
                name,
                auth,
                operator,
            } => Some(Verifier {
                name: name.clone(),
                auth: Arc::clone(auth),
                operator: *operator,
            }),
            _ => None,
        })
        .collect()
}

/// Authenticated admin caller identity and authorization grants.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Who {
    principal: String,
    kind: &'static str,
    id: String,
    scope: String,
    /// Restricted verb allow-list (`admin.verbs`); `None` allows all verbs of `scope`.
    verbs: Option<Vec<String>>,
    /// Sorted, deduplicated roles asserted for identity-provider principals.
    roles: Vec<String>,
}

struct OpSpec {
    method: String,
    segs: Vec<String>,
    verb: String,
    full: bool,
    /// The audit action its rows state (`x-busbar-audit-action`), when it writes any.
    action: Option<String>,
    /// Whether it is served below the admin mount.
    mounted: bool,
}

static OPENAPI_OPS: std::sync::LazyLock<Vec<OpSpec>> = std::sync::LazyLock::new(|| {
    use busbar_plugin_sdk::json;
    let mut ops = Vec::new();
    let Ok(doc) = json::parse_value(openapi::document().as_bytes()) else {
        return ops;
    };
    let Some(paths) = doc.get("paths").and_then(|v| v.as_object()) else {
        return ops;
    };
    for (path, item) in paths.iter() {
        let Some(methods) = item.as_object() else {
            continue;
        };
        let segs: Vec<String> = path
            .strip_prefix(MOUNT)
            .unwrap_or(path)
            .trim_start_matches('/')
            .split('/')
            .map(str::to_owned)
            .collect();
        for (m, op) in methods.iter() {
            let Some(verb) = op.get("x-busbar-verb").and_then(|v| v.as_str()) else {
                continue;
            };
            ops.push(OpSpec {
                method: m.to_ascii_uppercase(),
                segs: segs.clone(),
                verb: verb.to_owned(),
                full: op.get("x-busbar-required-scope").and_then(|v| v.as_str()) == Some("full"),
                action: op
                    .get("x-busbar-audit-action")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                mounted: path.starts_with(MOUNT),
            });
        }
    }
    ops.sort_by_key(|o| std::cmp::Reverse(o.segs.iter().filter(|s| !s.starts_with('{')).count()));
    ops
});

busbar_engine::impl_one! {
    fn always_allowed_verb(v: &str) -> bool { matches!(v, "get_whoami" | "get_openapi_json" | "get_operations_key") }
    #[inline(never)] fn sort_indices(len: usize, cmp: &mut dyn FnMut(usize, usize) -> std::cmp::Ordering) -> Vec<usize> { let mut idx: Vec<usize> = (0..len).collect(); idx.sort_by(|&a, &b| cmp(a, b)); let mut inv = vec![0usize; len]; for (dst, &src) in idx.iter().enumerate() { inv[src] = dst; } inv }
    #[inline(never)] fn apply_perm(mut inv: Vec<usize>, swap: &mut dyn FnMut(usize, usize)) { for i in 0..inv.len() { while inv[i] != i { let j = inv[i]; swap(i, j); inv.swap(i, j); } } }
    pub(crate) fn cold_sort_by<T>(slice: &mut [T], mut cmp: impl FnMut(&T, &T) -> std::cmp::Ordering) { if slice.len() < 2 { return; } let inv = sort_indices(slice.len(), &mut |a, b| cmp(&slice[a], &slice[b])); apply_perm(inv, &mut |a, b| slice.swap(a, b)); }
}

/// Whether `verb` names an admin operation of the served document.
pub(crate) fn known_verb(verb: &str) -> bool {
    OPENAPI_OPS.iter().any(|op| op.verb == verb)
}

/// The operation of the served document `method` on `route` is.
fn op_of(method: &str, route: &str) -> Option<&'static OpSpec> {
    let segs: Vec<&str> = route.trim_start_matches('/').split('/').collect();
    OPENAPI_OPS.iter().find(|op| op.matches(method, &segs))
}

/// The audit action of `method` on `route`, for an operation that writes rows.
pub(crate) fn audit_action(method: &str, route: &str) -> Option<&'static str> {
    op_of(method, route)?.action.as_deref()
}

busbar_engine::impl_one! {
    /// `405` with the methods `route` takes, when it is a core route served under others than `method`.
    fn wrong_method(method: &str, route: &str) -> Option<Answer> { let segs: Vec<&str> = route.trim_start_matches('/').split('/').collect(); let named = |op: &&OpSpec| op.mounted && op.segs.first().is_some_and(|s| !s.starts_with('{')); let mut takes: Vec<&str> = Vec::new(); for op in OPENAPI_OPS.iter().filter(named).filter(|op| op.at(&segs)) { takes.push(&op.method); if op.method == "GET" { takes.push("HEAD"); } } takes.sort_unstable(); takes.dedup(); if takes.is_empty() || takes.contains(&method) { return None; } let allow = takes.join(", "); let why = format!("this path takes {allow}, not {method}"); Some(Answer::refuse(405, "method_not_allowed", why).with("allow", allow)) }
}

/// Why `settled` cannot be served: a role binding naming no admin operation, a cap that is no number, a base group
/// the tree cannot read. One judgement for `--validate`, boot, apply and reload.
pub fn judge(settled: &Settled) -> Vec<String> {
    let mut out = settled.judge_verbs(known_verb);
    out.extend(settled.judge_sprawl_caps());
    out.extend(groups::judge(&settled.source.0));
    out
}

impl OpSpec {
    busbar_engine::impl_one! {
        fn matches(&self, method: &str, segs: &[&str]) -> bool { let m = if method == "HEAD" { "GET" } else { method }; self.method == m && self.at(segs) }
        /// Whether its path is `segs`.
        fn at(&self, segs: &[&str]) -> bool { if self.segs.len() == segs.len() { return self.segs.iter().zip(segs).all(|(p, s)| !s.is_empty() && (p.starts_with('{') || p == s)); } self.segs.last().is_some_and(|p| p == "{target}") && segs.len() > self.segs.len() && self.segs[..self.segs.len() - 1].iter().zip(segs).all(|(p, s)| !s.is_empty() && (p.starts_with('{') || p == s)) && segs[self.segs.len() - 1..].iter().all(|s| !s.is_empty()) }
    }
}

impl Who {
    busbar_engine::impl_one! {
        /// Whether this principal is permitted to call `(method, route)` using canonical OpenAPI verbs and required scopes.
        fn permits(&self, method: &str, route: &str) -> bool { let read = matches!(method, "GET" | "HEAD"); match op_of(method, route) { Some(op) => (!op.full || self.scope == "full") && self.verbs.as_ref().is_none_or(|vs| always_allowed_verb(&op.verb) || vs.iter().any(|h| h == &op.verb)), None if read => self.reads_all(), None => self.scope == "full" && self.verbs.is_none() } }
        /// Whether it holds every read: a verb list that names them all (a `read-only` role beside a `verbs:` one) is one.
        fn reads_all(&self) -> bool { self.verbs.as_ref().is_none_or(|vs| !vs.is_empty() && OPENAPI_OPS.iter().filter(|op| !op.full).all(|op| vs.contains(&op.verb))) }
    }

    busbar_engine::impl_one! {
        /// What `roles` of the identity provider `provider` hold: `(scope, verbs)`, the union of their bindings under the
        /// provider's ceiling; `None` when no binding grants any admin authority.
        fn bound(live: &Live, provider: &str, roles: &[String]) -> Option<(&'static str, Option<Vec<String>>)> { let ceil = live.idp_max_scope.iter().find(|(p, _)| *p == provider); let capped = ceil.is_none_or(|(_, s)| s != "full"); let holds = |m: &str, r: &str| m == provider && (r == "*" || roles.iter().any(|h| h == r)); let scopes: Vec<&str> = live.admin_bindings.iter().filter(|(m, r, _)| holds(m, r)).map(|(_, _, s)| s.as_str()).collect(); let (full, reads) = (scopes.contains(&"full"), !scopes.is_empty()); let named: Vec<&String> = live.verb_bindings.iter().filter(|(m, r, _)| holds(m, r)).flat_map(|(_, _, verbs)| verbs).collect(); if full && !capped { return Some(("full", None)); } else if full || (reads && named.is_empty()) { return Some(("read-only", None)); } else if named.is_empty() { return None; }
        // A named verb is held whatever scope it needs, within the ceiling.
        let mut verbs = std::collections::BTreeSet::new(); let mut scope = "read-only"; for op in OPENAPI_OPS.iter() { let asked = named.iter().any(|v| **v == op.verb); if (asked && !(op.full && capped)) || (reads && !op.full) { verbs.insert(op.verb.clone()); if op.full { scope = "full"; } } } (!verbs.is_empty()).then(|| (scope, Some(verbs.into_iter().collect()))) }
    }

    busbar_engine::impl_one! {
        #[cfg(test)]
        fn of(outcome: Outcome, keys: &busbar_engine::Keys, live: &Live) -> Option<Self> { Self::of_with(outcome, keys, live, None) }
        fn of_with(outcome: Outcome, keys: &busbar_engine::Keys, live: &Live, holds: Option<&busbar_engine::directory::HoldSet>) -> Option<Self> { match outcome { Outcome::Verified(Principal::Identity { provider, subject, operator, roles, facts, .. }) => { if facts.live_until.is_some_and(|t| t <= busbar_engine::authn::now_s()) || holds.is_some_and(|h| h.holds(&provider, &subject)) { return None; } let ((scope, verbs), kind) = if operator { (("full", None), "operator") } else { (Self::bound(live, &provider, &roles)?, "identity_provider") }; let mut norm_roles = roles; norm_roles.sort(); norm_roles.dedup(); let principal = if operator { subject } else { format!("{provider}:{subject}") }; Some(Self { principal, kind, id: provider, scope: scope.into(), verbs, roles: norm_roles }) } Outcome::Verified(Principal::Key { id, admin: Some(scope), .. }) => { let key = keys.get(&id).filter(|k| k.audience.is_none() && !holds.is_some_and(|h| k.idp.as_ref().is_some_and(|(p, s)| h.holds(p, s))))?; Some(Self { principal: format!("key:{id}"), kind: "key", verbs: key.admin_verbs, roles: Vec::new(), id, scope }) } _ => None } }
    }

    fn view(&self, req_im: bool, expires_at: Option<u64>) -> String {
        let exp = expires_at.map_or_else(|| "null".to_owned(), |at| at.to_string());
        let subject = self.principal.strip_prefix(&format!("{}:", self.id));
        let (id, prov) = match self.kind {
            "key" => (quote(&self.id), "null".to_owned()),
            "operator" => ("null".to_owned(), quote(&self.id)),
            _ => (opt_quote(subject), quote(&self.id)),
        };
        let (p, k) = (quote(&self.principal), quote(self.kind));
        let (s, va) = (quote(&self.scope), self.verbs.is_none());
        let verbs: std::collections::BTreeSet<&str> = OPENAPI_OPS
            .iter()
            .filter(|op| !op.full || self.scope == "full")
            .map(|op| op.verb.as_str())
            .filter(|v| {
                always_allowed_verb(v)
                    || self.verbs.as_ref().is_none_or(|l| l.iter().any(|h| h == v))
            })
            .collect();
        let vs = quoted_join(&verbs.into_iter().collect::<Vec<_>>());
        format!(
            r#"{{"principal":{p},"credential":{{"kind":{k},"id":{id},"provider":{prov},"expires_at":{exp}}},"scope":{s},"verbs":[{vs}],"verbs_all":{va},"require_if_match":{req_im}}}"#
        )
    }
}

/// Why a request has no admin principal: its credential was refused, or nothing could judge it now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unjudged {
    Refused,
    Unavailable,
}

/// The answer while the admin auth chain cannot judge a credential: retryable, never a verdict on it.
fn auth_unavailable() -> Answer {
    let why = "the admin auth provider cannot judge this credential now; retry";
    Answer::refuse(503, "service_unavailable", why).with("retry-after", "1")
}

/// Opened auth plugin verifier available for `PUT /admin-auth` chain composition.
struct Verifier {
    name: String,
    auth: Arc<Auth>,
    operator: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Instance {
    kind: &'static str,
    id: String,
    plugin: String,
    version: String,
}

/// Admitted plugin entry for `GET /plugins` and `GET /info` (`build.plugins_loaded`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoadedPlugin {
    pub(crate) file: String,
    pub(crate) name: String,
    pub(crate) kind: &'static str,
    pub(crate) version: String,
}

impl LoadedPlugin {
    /// The `PluginView` row, with the `fips` object `{status, compliant, notice}` a FIPS backend classifies it by.
    pub(crate) fn json(&self) -> String {
        let (bundled, n, k) = (self.file.is_empty(), quote(&self.name), quote(self.kind));
        let (f, v) = (
            opt_quote((!bundled).then_some(self.file.as_str())),
            quote(&self.version),
        );
        let (loader, fips) = (if bundled { "compiled-in" } else { "plugin" }, self.fips());
        let archive = (!bundled).then(|| busbar_host::image::archive_of(&self.name));
        let sha = opt_quote(archive.flatten().as_deref());
        format!(
            r#"{{"file":{f},"name":{n},"kind":{k},"version":{v},"archive_sha256":{sha},"type":{k},"loader":"{loader}","active":null,"target":{n},"has_schema":false{fips}}}"#
        )
    }

    busbar_engine::impl_one! {
        fn dropped_in(&self) -> Option<String> { (!self.file.is_empty()).then(|| self.json()) }
        fn fips(&self) -> String { busbar_host::image::fips_of(&self.name).map_or_else(String::new, |(s, why)| format!(r#","fips":{{"status":{},"compliant":{},"notice":{}}}"#, quote(s), s == "fips_verified", opt_quote(why.as_deref()))) }
        fn fips_warning(&self, since_ms: u64) -> Option<String> { let (s, why) = busbar_host::image::fips_of(&self.name).filter(|t| t.0 != "fips_verified")?; let text = format!("Engine is running in FIPS mode; plugin '{}' ({}) is {s}: {}", self.name, self.version, why.as_deref().unwrap_or("not verified as FIPS-compliant")); Some(format!(r#"{{"code":"non_fips_plugin_loaded","message":{},"since_ms":{since_ms}}}"#, quote(&text))) }
    }
}

/// The SHA-256 of the running executable, read once; `None` where `/proc/self/exe` cannot be read.
fn executable_sha256() -> Option<&'static str> {
    static SUM: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
        let bytes = std::fs::read("/proc/self/exe").ok()?;
        Some(hex(&busbar_crypto::sha256(&bytes)))
    });
    SUM.as_deref()
}

busbar_engine::impl_one! {
    /// The `core/process` instance's state.
    pub(crate) fn process_state() -> String { format!(r#"{{"crypto":{}}}"#, crypto_json()) }
    /// The JSON Schema of [`process_state`].
    pub(crate) const PROCESS_SCHEMA: &str = r#"{"type":"object","required":["crypto"],"properties":{"crypto":{"type":"object","required":["backend","module","api","validated_mode","validation"],"properties":{"backend":{"type":"string"},"module":{"type":"string"},"api":{"type":"integer"},"validated_mode":{"type":"boolean"},"validation":{"type":["string","null"]}}}}}"#;
    /// Renders the linked crypto backend status of `core/process`.
    fn crypto_json() -> String { format!(r#"{{"backend":{},"module":{},"api":{},"validated_mode":{},"validation":{}}}"#, quote(busbar_crypto::BACKEND), quote(busbar_crypto::module_version()), busbar_crypto::API, busbar_crypto::VALIDATED_MODE, opt_quote(busbar_crypto::VALIDATION)) }
}

/// Callback compiling the next generation for config apply/reload.
pub type Rebuild =
    dyn Fn(&Settled) -> Result<(Vec<Serving>, Chain, Chain), Vec<String>> + Send + Sync;

struct Rebuilder(Box<Rebuild>);

/// What runs once a generation is published ([`Admin::published`]).
struct Published(Box<dyn Fn(&Settled) + Send + Sync>);

/// Process-local state no configuration states.
#[derive(Default)]
struct Aside {
    published: Option<Published>,
    custody: Option<Arc<busbar_engine::secrets::SecretCustody>>,
    /// When each readiness reason now holding was first seen, in epoch milliseconds.
    unready_since: std::sync::Mutex<std::collections::BTreeMap<&'static str, u64>>,
}

/// The configuration in force: its text, its provider library, `GET /config`'s members, and its paired
/// durable generation + process-local version (published as one immutable `Arc<Live>` snapshot).
#[derive(Clone)]
struct Live {
    generation: u64,
    version: u64,
    digest: String,
    source: busbar_config::Source,
    providers: Vec<busbar_config::Provider>,
    configured: String,
    effective_public: Value,
    base_public: Value,
    overlay_public: Value,
    desired_revision: String,
    desired_status: &'static str,
    reload_to_apply: Vec<String>,
    root_settings_json: busbar_plugin_sdk::secure::SecureString,
    telemetry_disabled: bool,
    require_if_match: bool,
    admin_bindings: Vec<(String, String, String)>,
    /// `(provider, role, verbs)` of every binding granting admin operations by name.
    verb_bindings: Vec<(String, String, Vec<String>)>,
    idp_max_scope: Vec<(String, String)>,
    listeners: (String, Option<String>),
    tls: Vec<(&'static str, Result<busbar_config::TlsRefs, String>)>,
    admin_require_mtls: bool,
    plugins: busbar_host::image::dir::Plugins,
}

impl Default for Live {
    busbar_engine::impl_one! {
        fn default() -> Self { Self { generation: 0, version: 0, digest: String::new(), source: busbar_config::Source::default(), providers: Vec::new(), configured: String::new(), effective_public: Value::Map(Vec::new()), base_public: Value::Map(Vec::new()), overlay_public: Value::Map(Vec::new()), desired_revision: String::new(), desired_status: "absent", reload_to_apply: Vec::new(), root_settings_json: "{}".into(), telemetry_disabled: false, require_if_match: false, admin_bindings: Vec::new(), verb_bindings: Vec::new(), idp_max_scope: Vec::new(), listeners: (String::new(), None), tls: Vec::new(), admin_require_mtls: false, plugins: busbar_host::image::dir::Plugins::default() } }
    }
}

impl Live {
    /// Only the encoded map stays in the snapshot. Decode the validated bytes at the point of use.
    fn root_settings(&self) -> Value {
        yaml::from_str(self.root_settings_json.as_str()).unwrap_or_else(|_| Value::Map(Vec::new()))
    }

    busbar_engine::impl_one! {
        fn from_settled(settled: &Settled, generation: u64, version: u64) -> Self { let admin_bindings = settled.bindings().into_iter().filter_map(|b| b.admin_scope.map(|s| (b.member, b.role, s))).collect(); let doc = yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null); let eff = control::project_public_config(&doc, Some(settled)); let eff_json = control::to_json(&eff); let digest = hex(&busbar_crypto::sha256(eff_json.as_bytes())); let configured = configured(settled, &eff); Self { generation, version, digest, source: settled.source.clone(), providers: settled.providers.clone(), configured, effective_public: eff.clone(), base_public: eff, overlay_public: Value::Map(Vec::new()), desired_revision: String::new(), desired_status: "absent", reload_to_apply: Vec::new(), root_settings_json: "{}".into(), telemetry_disabled: !settled.telemetry_enabled(), require_if_match: settled.require_if_match(), admin_bindings, verb_bindings: settled.verb_bindings(), idp_max_scope: settled.admin_idp_max_scopes(), listeners: (settled.listen.clone(), settled.admin_listen.clone()), tls: settled.tls.clone(), admin_require_mtls: !matches!(doc.get("admin_require_mtls"), Some(Value::Bool(false))), plugins: settled.plugins.clone() } }
    }
}

/// Admin listener HTTP handler and runtime configuration state.
pub struct Admin {
    node: Arc<Node>,
    chain: RwLock<Arc<Chain>>,
    /// Serializes `admin_auth` overlay persistence and live chain swaps across `PUT /admin-auth` and root clear.
    admin_auth_lock: tokio::sync::Mutex<()>,
    /// Serializes `If-Match` precondition checks with `PATCH`/`DELETE` `/keys/{id}` mutations.
    key_write_lock: std::sync::Mutex<()>,
    /// Serializes `Live` snapshot publications, generation monotonicity, and version-history records.
    publish_lock: std::sync::Mutex<()>,
    boot_chain: RwLock<Arc<Chain>>,
    boot_source: RwLock<String>,
    boot_providers: RwLock<String>,
    live_providers: RwLock<String>,
    verifiers: RwLock<Vec<Verifier>>,
    groups: Groups,
    config_version: AtomicU64,
    live: RwLock<Arc<Live>>,
    desired_source: RwLock<String>,
    providers_path: RwLock<PathBuf>,
    overlay_remerged: AtomicBool,
    rebuild: Option<Rebuilder>,
    validator: Option<Validator>,
    files: Option<(PathBuf, Option<String>)>,
    instances: Vec<Instance>,
    planes: Vec<planes::PlaneKind>,
    release: &'static str,
    config_only: bool,
    locked: bool,
    hooks_store: RwLock<Vec<(String, Value)>>,
    started_at_ms: u64,
    incarnation: Option<String>,
    node_id: Option<String>,
    auth_modules: Vec<String>,
    pub(crate) hook_plugins: Vec<String>,
    pub(crate) loaded_plugins: Vec<LoadedPlugin>,
    versions: versions::Versions,
    grants: Vec<String>,
    shapes: Vec<(
        String,
        busbar_plugin_sdk::host_side::codec::auth::IssuedShape,
    )>,
    issuer: Option<Arc<issuer::Issuer>>,
    exports: Option<Arc<busbar_engine::export::ExportHub>>,
    retired_header: Option<&'static str>,
    budget: budget::Budget,
    next_id: AtomicU64,
    boot_reg: std::sync::Mutex<groups::BootRegistration>,
    doc_stages: RwLock<Vec<Value>>,
    prov_stages: RwLock<Vec<Value>>,
    typed_overrides: RwLock<Value>,
    overlay_base_digest: RwLock<String>,
    persisted_overlay_raw: RwLock<Option<Vec<u8>>>,
    aside: Aside,
}

/// Authoritative boot-time overlay context resolved before advancing durable config generation.
pub struct BootOverlayContext {
    pub disk_boot_source: String,
    pub disk_boot_providers: Option<String>,
    pub effective_providers: Option<String>,
    pub root_settings_json: Option<String>,
    pub expected_overlay_cfg: Option<Vec<u8>>,
    pub expected_boot_gen: Option<Vec<u8>>,
    pub transition_guard: Option<Vec<u8>>,
    pub allow_digest_replace: bool,
}

type ValidatorFn = Box<dyn Fn(&Settled) -> Vec<String> + Send + Sync>;
struct Validator(ValidatorFn);
busbar_engine::opaque_debug!(Admin => "Admin(..)", Live => "Live(..)", Verifier => "Verifier(..)", Rebuilder => "Rebuilder", Validator => "Validator(..)");

impl Admin {
    busbar_engine::impl_one! {
        /// The admin side of `node`, for the config that settled as `settled`, authenticating by `chain`.
        pub fn try_new(node: Arc<Node>, chain: Chain, settled: &Settled, release: &'static str, config_only: bool) -> Result<Self, String> { Self::try_new_boot(node, chain, settled, release, config_only, None) }
        pub fn new(node: Arc<Node>, chain: Chain, settled: &Settled, release: &'static str, config_only: bool) -> Self { Self::try_new(node, chain, settled, release, config_only).unwrap_or_else(|why| panic!("admin initialization failed: {why}")) }
    }

    busbar_engine::impl_one! {
    /// Boot constructor binding resolved overlay context and CAS boot guards before advancing generation.
    pub fn try_new_boot(node: Arc<Node>, chain: Chain, settled: &Settled, release: &'static str, config_only: bool, boot_ctx: Option<BootOverlayContext>) -> Result<Self, String> {
        let (started_at_ms, verifiers, incarnation) = (now_ms(), chain_verifiers(&chain), busbar_crypto::random::<16>().ok().map(|b| hex(&b)));
        let parsed = yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null);
        let (boot_source, boot_prov, locked, prov, root_json, exp_cfg, exp_gen, tx_guard, allow_dig_rep) = match boot_ctx {
            Some(ctx) => {
                let lck = yaml::from_str::<Value>(&ctx.disk_boot_source).ok().and_then(|v| v.at_bool("config", "locked")) == Some(true);
                let disk_p = ctx.disk_boot_providers.unwrap_or_else(|| settled.providers_source.0.clone());
                let eff_prov = ctx.effective_providers.unwrap_or_else(|| disk_p.clone());
                let rj = match ctx.root_settings_json {
                    Some(raw) => { let v = yaml::from_str::<Value>(&raw).ok().filter(Value::is_mapping).ok_or_else(|| "boot overlay has malformed `root_settings` mapping".to_owned())?; control::validate_root_settings(&v, &settled.source.0, &eff_prov)? }
                    None => "{}".to_owned(),
                };
                (ctx.disk_boot_source, disk_p, lck, eff_prov, rj, Some(ctx.expected_overlay_cfg), Some(ctx.expected_boot_gen), ctx.transition_guard, ctx.allow_digest_replace)
            }
            None => (settled.source.0.clone(), settled.providers_source.0.clone(), parsed.at_bool("config", "locked") == Some(true), settled.providers_source.0.clone(), "{}".to_owned(), None, None, None, true),
        };
        let (init_doc_stages, init_prov_stages, init_typed_ov, mut init_base_dig) = if locked { (Vec::new(), Vec::new(), Value::Map(Vec::new()), String::new()) } else { exp_cfg.as_ref().and_then(Option::as_deref).map(control::decode_overlay_meta).unwrap_or_else(|| (Vec::new(), Vec::new(), Value::Map(Vec::new()), String::new())) };
        if !locked && init_base_dig.is_empty() && !boot_source.is_empty() { init_base_dig = hex(&busbar_crypto::sha256(boot_source.as_bytes())); }
        let init_persisted_raw = if locked { None } else { exp_cfg.as_ref().and_then(Clone::clone) };
        let (_, init_hooks) = control::overlay_caches(&parsed, &[]);
        let servings = node.servings();
        let known_sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect();
        // Read before the groups register this boot in the Store, so a refusal here leaves no claim behind.
        let kept_chain = if config_only { None } else { control::load_persisted_admin_auth(&node, &verifiers)? };
        let boot_guard = exp_cfg.as_ref().zip(exp_gen.as_ref()).map(|(c, g)| (c.as_deref(), g.as_deref()));
        let (groups, boot_reg) = Groups::try_from_config_boot(&settled.source.0, &settled.source.0, &prov, &root_json, boot_guard, tx_guard.as_deref(), allow_dig_rep, node.store().cloned(), config_only, &known_sets)?;
        let (boot_gen, history) = (groups.generation(), versions::Versions::default());
        history.record_with(0, "system", "boot", init_hooks.clone(), control::global_hooks_of(&settled.source.0));
        let node_id = settled.node_id().or_else(|| busbar_crypto::random::<8>().ok().map(|b| format!("node_{}", hex(&b))));
        let init_chain = Arc::new(chain);
        let active = kept_chain.map_or_else(|| Arc::clone(&init_chain), Arc::new);
        drop(servings);
        let mut init_live = Live::from_settled(settled, boot_gen, 0);
        init_live.root_settings_json = root_json.into();
        let admin = Self {
            node, chain: RwLock::new(active), admin_auth_lock: tokio::sync::Mutex::new(()), key_write_lock: std::sync::Mutex::new(()), publish_lock: std::sync::Mutex::new(()),
            boot_chain: RwLock::new(init_chain), boot_source: RwLock::new(boot_source), boot_providers: RwLock::new(boot_prov), live_providers: RwLock::new(prov), verifiers: RwLock::new(verifiers), groups,
            config_version: AtomicU64::new(0), live: RwLock::new(Arc::new(init_live)), desired_source: RwLock::new(settled.source.0.clone()),
            providers_path: RwLock::new(settled.providers_path.clone()), overlay_remerged: AtomicBool::new(!config_only), rebuild: None, validator: None, files: None,
            instances: Vec::new(), planes: Vec::new(), release, config_only, locked, hooks_store: RwLock::new(init_hooks), started_at_ms, incarnation, node_id,
            auth_modules: vec!["keys".to_owned()], hook_plugins: Vec::new(), loaded_plugins: Vec::new(), grants: Vec::new(), shapes: Vec::new(),
            versions: history, issuer: None, exports: None, retired_header: None, budget: budget::Budget::default(), next_id: AtomicU64::new(1),
            boot_reg: std::sync::Mutex::new(boot_reg), doc_stages: RwLock::new(init_doc_stages), prov_stages: RwLock::new(init_prov_stages), typed_overrides: RwLock::new(init_typed_ov), overlay_base_digest: RwLock::new(init_base_dig), persisted_overlay_raw: RwLock::new(init_persisted_raw), aside: Aside::default(),
        };
        admin.adopt_caps(settled);
        { let mut lg = wlock(&admin.live); let mut l = (**lg).clone(); admin.refresh_live_views(&mut l); *lg = Arc::new(l); }
        admin.meter_groups();
        Ok(admin)
    }
    }

    /// Preserves disk config source (`locked` comes from disk, never an overlay), live overlay catalog, and authored root settings.
    #[must_use]
    pub fn with_boot_source(
        mut self,
        source: String,
        live_providers: Option<String>,
        root_settings_json: Option<String>,
    ) -> Self {
        let d = yaml::from_str::<Value>(&source).ok();
        self.locked = d.and_then(|v| v.at_bool("config", "locked")) == Some(true);
        *wlock(&self.boot_source) = source;
        if let Some(p) = live_providers {
            *wlock(&self.live_providers) = p;
        }
        if let Some(raw) = root_settings_json {
            if let Ok(val) = yaml::from_str::<Value>(&raw) {
                if val.is_mapping() {
                    let mut next = (*self.live()).clone();
                    next.root_settings_json = control::to_json(&val).into();
                    self.refresh_live_views(&mut next);
                    *wlock(&self.live) = Arc::new(next);
                }
            }
        }
        {
            let mut lg = wlock(&self.live);
            let mut l = (**lg).clone();
            self.refresh_live_views(&mut l);
            *lg = Arc::new(l);
        }
        self
    }

    #[must_use]
    pub fn with_images(mut self, images: &[Image]) -> Self {
        use busbar_plugin_sdk::ffi::KindCode as K;
        use busbar_plugin_sdk::host_side::codec::auth::decode_issued_shape;
        let instances = control::instances(images, &self.live().source.0);
        self.instances = instances;
        self.planes = planes::kinds_of(images);
        let (mut grants, mut shapes, mut hooks, mut loaded) = (vec![], vec![], vec![], vec![]);
        let mut auth = vec!["keys".to_owned()];
        for i in images {
            if i.is_plane() {
                if let Some(term) = i.declared().term {
                    grants.push(format!("allowed_{term}"));
                }
            }
            if i.kind == K::Auth {
                if let Ok(d) = i.describe() {
                    if let Ok(Some((k, s))) = decode_issued_shape(Records::new(&d)) {
                        shapes.push((k.into_string(), s));
                    }
                }
                let name = i.alias.to_string();
                if !auth.contains(&name) {
                    auth.push(name);
                }
            } else if i.kind == K::Hook {
                hooks.push(i.name.clone());
            }
            let file = if i.bundled { "" } else { i.alias.as_ref() };
            loaded.push(LoadedPlugin {
                file: file.to_owned(),
                name: i.name.clone(),
                kind: busbar_host::image::kind_str(i.kind),
                version: i.version.clone(),
            });
        }
        hooks.sort();
        hooks.dedup();
        crate::cold_sort_by(&mut loaded, |a, b| a.file.cmp(&b.file));
        self.grants = grants;
        self.shapes = shapes;
        self.auth_modules = auth;
        self.hook_plugins = hooks;
        self.loaded_plugins = loaded;
        {
            let mut lg = wlock(&self.live);
            let mut l = (**lg).clone();
            self.refresh_live_views(&mut l);
            *lg = Arc::new(l);
        }
        self
    }

    /// This admin side serving `issuer`'s consent page to the operator.
    #[must_use]
    pub fn issuing(mut self, issuer: Option<Arc<issuer::Issuer>>) -> Self {
        self.issuer = issuer;
        self
    }

    /// Records the distribution's retired operator auth header (`[package.metadata.busbar.operator-auth]`).
    #[must_use]
    pub fn with_retired_header(mut self, header: Option<&'static str>) -> Self {
        self.retired_header = header;
        self
    }

    /// This admin side serving mounted `KindCode::Export` pull scopes (`/metrics`, `/metrics/hooks`).
    #[must_use]
    pub fn exporting(mut self, exports: Arc<busbar_engine::export::ExportHub>) -> Self {
        self.exports = Some(exports);
        self
    }

    /// This admin side reloading from `config` (and `providers`, the `--providers` override) on `POST
    /// /config/reload`.
    #[must_use]
    pub fn reloading(mut self, config: PathBuf, providers: Option<String>) -> Self {
        self.files = Some((config, providers));
        self
    }

    /// This admin side publishing a changed configuration on `POST /config/apply` and `/config/reload` through
    /// `rebuild` (boot's own judging, opening and compiling).
    #[must_use]
    pub fn rebuilding(
        mut self,
        rebuild: impl Fn(&Settled) -> Result<(Vec<Serving>, Chain, Chain), Vec<String>>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.rebuild = Some(Rebuilder(Box::new(rebuild)));
        self
    }

    busbar_engine::impl_one! {
        /// This admin side running `after` once for each generation it publishes, after the commit and never for a refused one.
        #[must_use]
        pub fn published(mut self, after: impl Fn(&Settled) + Send + Sync + 'static) -> Self { self.aside.published = Some(Published(Box::new(after))); self }
        /// Attaches secret custody so live reload/apply resolves `auth.signing_key: { module: ... }`.
        #[must_use]
        pub fn with_custody(mut self, custody: Arc<busbar_engine::secrets::SecretCustody>) -> Self { self.aside.custody = Some(custody); self }
        pub(crate) fn signer_for(&self, settled: &Settled) -> Result<Option<busbar_engine::tokens::Signer>, String> { let read = || busbar_engine::tokens::Signer::configured_with(settled, self.aside.custody.as_deref()); match crate::blocked_hosts(&settled.source.0) { Some(hosts) => busbar_host::needs::with_candidate_blocked_hosts(hosts, read), None => read() } }
    }

    /// Holds mints and rebinds to `settled`'s anti-sprawl caps.
    pub(crate) fn adopt_caps(&self, settled: &Settled) {
        let (keys, leaves) = settled.sprawl_caps();
        self.node.keys().cap_group_keys(keys);
        self.groups.cap_auto_provisioned(leaves);
    }

    /// Registers boot's side-effect-free validator for `POST /config/validate` dry-run checks.
    #[must_use]
    pub fn validating(
        mut self,
        validate: impl Fn(&Settled) -> Vec<String> + Send + Sync + 'static,
    ) -> Self {
        self.validator = Some(Validator(Box::new(validate)));
        self
    }

    /// The immutable live configuration snapshot in force (paired with its generation and version).
    fn live(&self) -> Arc<Live> {
        Arc::clone(&rlock(&self.live))
    }

    busbar_engine::impl_one! {
        /// Returns and clears the transient boot claim token and staged Store bytes captured during `try_new_boot`.
        pub fn take_boot_registration(&self) -> groups::BootRegistration { std::mem::take(&mut *lock_of(&self.boot_reg)) }
        pub(crate) fn next_version(&self) -> u64 { self.config_version.fetch_add(1, Ordering::AcqRel).saturating_add(1) }
        pub(crate) fn refresh_live_views(&self, next: &mut Live) { let (bs, bp, ds, lp, pp) = (rlock(&self.boot_source).clone(), rlock(&self.boot_providers).clone(), rlock(&self.desired_source).clone(), rlock(&self.live_providers).clone(), rlock(&self.providers_path).clone()); let live_admin: Vec<Value> = control::chain_names(&self.chain()).into_iter().map(Value::Text).collect(); let mut changed_eff = false; if !live_admin.is_empty() { let cur_aa = next.effective_public.get("auth").and_then(|a| a.get("admin_auth")); let want_aa = Value::Array(live_admin); if !cur_aa.is_some_and(|v| yaml::same_tree(v, &want_aa)) { if let Some(root) = next.effective_public.as_mapping_mut() { let auth = root.entry_or_insert_with("auth", || Value::Map(Vec::new())); if !auth.is_mapping() { *auth = Value::Map(Vec::new()); } let am_opt = auth.as_mapping_mut(); if let Some(am) = am_opt { am.insert_key(Value::Text("admin_auth".into()), want_aa); } } changed_eff = true; } } let rebuild_cfg = changed_eff || !self.planes.is_empty(); if rebuild_cfg { next.digest = hex(&busbar_crypto::sha256(control::to_json(&next.effective_public).as_bytes())); if let Ok(s) = busbar_config::load::read_with(&next.source.0, &lp, pp) { next.configured = configured_for(&s, &next.effective_public, &self.planes); } } let base_doc = yaml::from_str::<Value>(&bs).unwrap_or(Value::Map(Vec::new())); let des_doc = yaml::from_str::<Value>(if ds.is_empty() { &next.source.0 } else { &ds }).unwrap_or(Value::Map(Vec::new())); let mut base_pub = control::project_public_config(&base_doc, None); if !bp.trim().is_empty() { if let Some(m) = base_pub.as_mapping_mut() { m.insert_key(Value::Text("provider_catalog".into()), Value::Map(vec![(Value::Text("public".into()), control::project_catalog_public(&bp))])); } } next.base_public = base_pub; next.overlay_public = control::diff_public_overlay(&base_doc, &des_doc, &bp, &lp); let (d_st, p_st, t_ov, b_dg, p_raw) = (rlock(&self.doc_stages).clone(), rlock(&self.prov_stages).clone(), rlock(&self.typed_overrides).clone(), rlock(&self.overlay_base_digest).clone(), rlock(&self.persisted_overlay_raw).clone()); let rev_bytes = match p_raw { Some(raw) => raw, None => control::desired_rev_bytes(&ds, &lp, &next.root_settings_json, &d_st, &p_st, &t_ov, &b_dg) }; next.desired_revision = format!("sha256:{}", hex(&busbar_crypto::sha256(&rev_bytes))); let has_ov_meta = !d_st.is_empty() || !p_st.is_empty() || t_ov.as_mapping().is_some_and(|m| !m.is_empty()); let has_diff = (!ds.is_empty() && !bs.is_empty() && !yaml::same_tree(&des_doc, &base_doc)) || !control::same_catalog(&lp, &bp) || has_ov_meta; next.desired_status = if self.locked || self.node.store().is_none() { "disabled" } else if next.root_settings_json.as_str() != "{}" || has_diff { "loaded" } else { "absent" }; }
        pub(crate) fn publish_live(&self, mut next: Live, gen: u64) -> u64 { let _p = lock_of(&self.publish_lock); let mut guard = wlock(&self.live); let ver = self.next_version(); let mono = guard.generation.max(gen); next.generation = mono; next.version = ver; self.refresh_live_views(&mut next); self.groups.publish_generation(mono); *guard = Arc::new(next); ver }
        pub(crate) fn publish_meta(&self, gen: u64, reload_to_apply: Option<Vec<String>>, root_settings: Option<Value>) -> u64 { let _p = lock_of(&self.publish_lock); let mut guard = wlock(&self.live); let mut next = (**guard).clone(); let ver = self.next_version(); let mono = next.generation.max(gen); next.generation = mono; next.version = ver; if let Some(r) = reload_to_apply { next.reload_to_apply = r; } let rs_opt = root_settings; if let Some(rs) = rs_opt { next.root_settings_json = control::to_json(&rs).into(); } self.refresh_live_views(&mut next); self.groups.publish_generation(mono); *guard = Arc::new(next); ver }
        pub(crate) fn publish_group_event(&self, gen: u64, actor: &str, summary: Option<&str>) -> u64 { let _p = lock_of(&self.publish_lock); let mut guard = wlock(&self.live); let mut next = (**guard).clone(); let ver = self.next_version(); let mono = next.generation.max(gen); next.generation = mono; next.version = ver; self.groups.publish_generation(mono); let src = next.source.0.clone(); *guard = Arc::new(next); drop(guard); if let Some(s) = summary { let hooks = rlock(&self.hooks_store).clone(); let globals = control::global_hooks_of(&src); self.versions.record_with(ver, actor, s, hooks, globals); } ver }
    }

    busbar_engine::impl_one! {
        fn chain(&self) -> Arc<Chain> { Arc::clone(&rlock(&self.chain)) }
        /// Extracts audit attribution headers and computes canonical `op_{digest}` when `Idempotency-Key` is present.
        pub(crate) fn request_audit_meta(method: &str, target: &str, body: &[u8], head: Records<'_>) -> (Option<String>, Option<String>, Option<String>, Option<bool>) { let uncond = Some(header(head, "if-match").is_some_and(|v| v.trim() == "*")); let crid = wire::client_request_id(head).map(str::to_owned); let trace = wire::trace(head).map(|(id, _)| id.to_owned()); let op = header(head, "idempotency-key").filter(|s| !s.is_empty() && s.len() <= 128).map(|_| format!("op_{}", hex(&trust::request_digest(method, target, body)))); (crid, trace, op, uncond) }
    }

    /// The admin principal `request` authenticates as, claiming its credential's replay nonce.
    fn who_req(&self, request: &Request) -> Result<Who, Unjudged> {
        let peer = request.peer.map(|ip| ip.to_string()).unwrap_or_default();
        let cert = request.tls_peer_cert.as_deref().unwrap_or(&[]);
        self.who_with(Records::new(&request.head), &peer, cert)
    }

    busbar_engine::impl_one! {
        /// [`Self::who_req`] for a request already admitted once: its nonce is not claimed again.
        fn who_again(&self, request: &Request) -> Result<Who, Unjudged> { let peer = request.peer.map(|ip| ip.to_string()).unwrap_or_default(); let cert = request.tls_peer_cert.as_deref().unwrap_or(&[]); let (head, keys) = (Records::new(&request.head), self.node.keys()); let outcome = self.chain().authenticate_for_recheck(head, &[], &peer, cert, keys, None); if outcome == Outcome::Unavailable { return Err(Unjudged::Unavailable); } Who::of_with(outcome, keys, &self.live(), self.node.holds_arc().as_deref()).ok_or(Unjudged::Refused) }
        /// Judges a queued admin write again under the serialization lock. One whose authority no longer stands is refused
        /// with one `admin.forbidden` row naming the principal it was admitted as and why.
        pub(crate) fn revalidate_write(&self, request: &Request, who: &Who, method: &str, route: &str) -> Result<Who, Answer> { let why = match self.who_again(request) { Err(Unjudged::Unavailable) => return Err(auth_unavailable()), Ok(fresh) => { let sorted = |w: &Who| { let mut roles = w.roles.clone(); roles.sort(); roles.dedup(); roles }; let same = (&fresh.principal, fresh.kind, &fresh.id) == (&who.principal, who.kind, &who.id) && sorted(&fresh) == sorted(who); if same && fresh.permits(method, route) { return Ok(fresh); } "binding_or_ceiling_changed" } Err(Unjudged::Refused) if who.kind == "key" => "key_not_standing", Err(Unjudged::Refused) => { let chain = control::chain_names(&self.chain()); if chain.contains(&who.id) { "credential_rotated" } else { "provider_removed" } } }; let data = format!(r#"{{"reason":"{why}"}}"#); self.node.ledger().admin_typed(&busbar_engine::audit::AdminRow { action: "admin.forbidden", resource: route, outcome: "rejected", actor: &who.principal, data: &data,..Default::default() }); Err(self.scope_refusal(method, route, "the admin credential's authority changed before this write was admitted")) }
        /// Whether the caller of an open stream still holds the read it opened, else the closing reason and message.
        fn stream_stands(&self, request: &Request, who: &Who, route: &str) -> Result<(), (&'static str, &'static str)> { match self.who_again(request) { Ok(fresh) if fresh.principal == who.principal && fresh.permits("GET", route) => Ok(()), Err(Unjudged::Unavailable) => { Err(("unavailable", "the credential cannot be judged now")) } _ => Err(("unauthorized", "the credential no longer holds this read")), } }
        /// `403 insufficient_scope` naming the scope and verb `method` on `route` needs.
        fn scope_refusal(&self, method: &str, route: &str, why: &str) -> Answer { let op = op_of(method, route); let read = matches!(method, "GET" | "HEAD"); let scope = match op { Some(op) if !op.full => "read-only", None if read => "read-only", _ => "full", }; let verb = opt_quote(op.map(|op| op.verb.as_str())); let details = format!(r#"{{"required_scope":"{scope}","required_verb":{verb}}}"#); Answer::refuse_details(403, "insufficient_scope", why, details).with("www-authenticate", format!(r#"Bearer error="insufficient_scope", scope="{scope}""#)) }
        fn who_with(&self, head: Records<'_>, peer: &str, tls_peer_cert: &[u8]) -> Result<Who, Unjudged> { let outcome = self.chain().authenticate_for(head, &[], peer, tls_peer_cert, self.node.keys(), None); if outcome == Outcome::Unavailable { return Err(Unjudged::Unavailable); }
        let holds = self.node.holds_arc();
        if let Outcome::Verified(Principal::Identity { provider, subject, .. }) = &outcome { if holds.as_deref().is_some_and(|h| h.holds(provider, subject)) { return Err(Unjudged::Refused); } }
        // Claim one-time replay nonces under an admin-only namespace separate from the data chain.
        if let Outcome::Verified(Principal::Identity { provider, replay: Some((key, ttl)),.. }) = &outcome { let scope = format!("admin:{provider}"); match self.node.keys().claim_replay(&scope, key, *ttl) { Some(true) => {} Some(false) => return Err(Unjudged::Refused), None => return Err(Unjudged::Unavailable), } } Who::of_with(outcome, self.node.keys(), &self.live(), holds.as_deref()).ok_or(Unjudged::Refused) }
    }

    /// Audits a rejected non-read key route attempt (`key.create`, `key.patch`, `key.delete`, `key.rotate`, `key.revoke`).
    /// Applied mutations commit their audit row atomically inside `Keys` in the same store transaction.
    fn audit_key_rejected(&self, who: &Who, method: &str, route: &str) {
        let rest = route.strip_prefix("/keys/").map(|r| (r, r.split_once('/')));
        let (act, res) = match (method, rest) {
            ("POST", None) if route == "/keys" => ("key.create", "key".to_owned()),
            ("PATCH", Some((r, None))) => ("key.patch", format!("key:{r}")),
            ("DELETE", Some((r, None))) => ("key.delete", format!("key:{r}")),
            ("POST", Some((_, Some((id, "rotate"))))) => ("key.rotate", format!("key:{id}")),
            ("POST", Some((_, Some((id, "revoke"))))) => ("key.revoke", format!("key:{id}")),
            (_, Some((r, _))) => ("key.mutate", format!("key:{r}")),
            _ => ("key.mutate", "key".to_owned()),
        };
        let (ledger, p) = (self.node.ledger(), &who.principal);
        if let Err(why) = ledger.try_admin(act, &res, "rejected", p) {
            busbar_host::say!(
                1,
                "ERROR busbar: audit persist failed action={act} resource={res} error={why}"
            );
        }
    }

    fn denied(&self, who: &Who, method: &str, route: &str) -> Option<Answer> {
        if who.permits(method, route) {
            return None;
        }
        // Throttle forbidden-action audit rows to one per window per caller.
        let c = budget::Class::Forbidden;
        if self.budget.check(&who.principal, c, now_secs())
            == (budget::Check::Denied { first: true })
        {
            let ledger = self.node.ledger();
            ledger.admin("admin.forbidden", route, "rejected", &who.principal);
        }
        let msg = "admin credential does not hold the required permission";
        Some(self.scope_refusal(method, route, msg))
    }

    /// The engine's ledger judges the group tree in force: taken again after a write published a generation.
    #[cfg(test)]
    fn route(&self, who: &Who, method: &str, route: &str, request: &Request) -> Answer {
        busbar_host::rt::current_thread()
            .expect("test rt")
            .block_on(self.route_async(who, method, route, request))
    }

    #[cfg(test)]
    fn who(&self, head: Records<'_>) -> Option<Who> {
        self.who_with(head, "", &[]).ok()
    }

    busbar_engine::impl_one! {
        fn meter_groups(&self) { self.groups.publish_to(self.node.ledger()); }
        pub(crate) fn etag_of(&self, gen: u64) -> String { format!("\"{}.{}\"", busbar_host::deployment_id().unwrap_or_else(|| NO_DEPLOYMENT.to_owned()), gen) }
        fn precondition(&self, head: Records<'_>) -> Result<(), Answer> { let snap = self.live(); check_etag(header(head, "if-match"), snap.require_if_match, "config", || Some(self.etag_of(snap.generation))) }
    }

    #[cfg(test)]
    fn etag(&self) -> String {
        self.etag_of(self.live().generation)
    }

    /// `GET /info`: live `InfoView` with real deployment/node identity, Ed25519 engine identity proof,
    /// config digest, build surface, and readiness invariant (`ready == reasons.is_empty()`).
    fn info(&self) -> String {
        let reasons = self.node.readiness_reasons();
        let (ready, dep) = (reasons.is_empty(), busbar_host::deployment_id());
        let (snap, ts) = (self.live(), now_ms());
        let reasons_j = self.readiness_json(&reasons, ts);
        let proof = self.incarnation.as_deref().and_then(|inc| {
            let d = dep.as_deref().unwrap_or("");
            let n = self.node_id.as_deref().unwrap_or("");
            self.node.keys().engine_identity_proof(d, n, inc, ts)
        });
        let id_j = proof.map_or_else(
            || "null".to_owned(),
            |(id, pk, sig)| {
                let (qi, qp, qs) = (quote(&id), quote(&pk), quote(&sig));
                format!(r#"{{"identity":{qi},"public_key":{qp},"observed_at_ms":{ts},"signature":{qs}}}"#)
            },
        );
        let lp = &self.loaded_plugins;
        let pl: Vec<String> = lp.iter().filter_map(LoadedPlugin::dropped_in).collect();
        let (ver, dep_q) = (quote(self.release), opt_quote(dep.as_deref()));
        let nid_q = opt_quote(self.node_id.as_deref());
        let arch = quote(std::env::consts::ARCH);
        let am = quoted_join(&self.auth_modules);
        let hp = quoted_join(&self.hook_plugins);
        let (pl_j, inc_q) = (pl.join(","), opt_quote(self.incarnation.as_deref()));
        let (gen, dig_q) = (snap.generation, quote(&snap.digest));
        let (st, r_j) = (self.started_at_ms, reasons_j);
        let exe = executable_sha256().map_or_else(String::new, |sum| {
            format!(r#","executable_sha256":{}"#, quote(sum))
        });
        let overlay = format!(
            r#"{{"code":"overlay_ignored","message":"booted with --config-only: the persisted config overlay was not merged; a later reload or apply re-merges it","since_ms":{st}}}"#
        );
        let mut warn: Vec<String> = (self.config_only
            && !self.overlay_remerged.load(Ordering::Acquire))
        .then_some(overlay)
        .into_iter()
        .collect();
        warn.extend(lp.iter().filter_map(|p| p.fips_warning(st)));
        let (warn, validated) = (warn.join(","), busbar_crypto::VALIDATED_MODE);
        let crypto = format!(
            r#"{{"validated_mode":{validated},"validation":{}}}"#,
            opt_quote(busbar_crypto::VALIDATION)
        );
        format!(
            r#"{{"version":{ver},"api_revision":{API_REVISION},"deployment_id":{dep_q},"node_id":{nid_q},"engine_identity":{id_j},"build":{{"arch":{arch},"auth_modules":[{am}],"hook_plugins":[{hp}],"plugins_loaded":[{pl_j}],"weighted_floor":true{exe}}},"incarnation":{inc_q},"started_at_ms":{st},"config_generation":{gen},"config_digest":{dig_q},"warnings":[{warn}],"readiness":{{"ready":{ready},"reasons":[{r_j}]}},"crypto":{crypto}}}"#
        )
    }

    busbar_engine::impl_one! {
        /// `InfoReadiness.reasons`: each condition as its catalogued code and the moment this node first saw it hold.
        fn readiness_json(&self, reasons: &[&'static str], now: u64) -> String { let mut since = lock_of(&self.aside.unready_since); since.retain(|reason, _| reasons.contains(reason)); let rows: Vec<String> = reasons.iter().map(|&reason| { let at = *since.entry(reason).or_insert(now); let code = match reason { "no_usable_lanes" => "BUSBAR-5053",
        // `draining`: the process is shutting down.
        _ => "BUSBAR-9027", }; format!(r#"{{"code":"{code}","since_ms":{at}}}"#) }).collect(); rows.join(",") }
        /// `GET /auth`: the data listener's chain, its upstream-credential mode, and whether it admits anyone.
        fn data_auth(&self) -> Answer { let doc = yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null); let auth = doc.get("auth"); let mut chain: Vec<&str> = auth.and_then(|a| a.seq_of("chain")).into_iter().flatten().filter_map(Value::as_str).collect(); let written = auth.and_then(|a| a.get("chain")).is_some_and(|c| !c.is_null()); if !written || (chain.is_empty() && doc.get("config_version").is_none()) { chain = vec!["anonymous"]; } let mode = auth.and_then(|a| a.get("upstream_credentials")); let mode = mode.and_then(|m| m.as_str().or_else(|| m.str_of("mode"))).unwrap_or("own"); let open = chain.contains(&"anonymous"); Answer::new(200, format!(r#"{{"chain":[{}],"upstream_credentials":{},"open":{open}}}"#, quoted_join(&chain), quote(mode))) }
        /// When the credential behind `who` expires: a key's as its presented token was signed.
        fn credential_expiry(&self, who: &Who, head: Records<'_>) -> Option<u64> { if who.kind != "key" { return None; } let keys = self.node.keys(); header(head, "authorization").and_then(|line| line.split_once(' ')).filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer")).and_then(|(_, token)| keys.verified(token.trim())).filter(|(id, ..)| *id == who.id).map(|(_, _, held)| held.exp).or_else(|| keys.get(&who.id).and_then(|key| key.expires_at)) }
    }

    busbar_engine::impl_one! {
        fn config_answer(&self) -> Answer { let snap = self.live(); Answer::new(200, format!(r#"{{"version":{},"config_generation":{},"config_digest":{},{},"reload_to_apply":[{}]}}"#, snap.version, snap.generation, quote(&snap.digest), snap.configured, quoted_join(&snap.reload_to_apply))).tagged(self.etag_of(snap.generation)) }
    }

    fn flush_auth_cache(&self, who: &Who, body: &[u8]) -> Answer {
        let empty = || body.is_empty().then(|| Value::Map(Vec::new()));
        let Some(doc) = object(body).or_else(empty) else {
            return Answer::bad("malformed_body", "expected a JSON object");
        };
        let module = doc.get("module").filter(|v| !v.is_null());
        if module.is_some_and(|v| v.as_str().is_none()) {
            return Answer::bad("malformed_body", "`module` must be a string or null");
        }
        let flushed = self.node.keys().flush_caches();
        let ledger = self.node.ledger();
        ledger.admin(
            "auth.cache_flush",
            "/auth/cache/flush",
            "applied",
            &who.principal,
        );
        Answer::new(200, format!(r#"{{"flushed":{flushed}}}"#))
    }

    /// Holds `POST /restart` to its `If-Match`: the config ETag, or the bare quoted `config_version` it took first.
    fn restart_precondition(&self, head: Records<'_>) -> Result<(), Answer> {
        let bare = format!("\"{}\"", self.live().version);
        if header(head, "if-match").is_some_and(|asked| asked.trim() == bare) {
            return Ok(());
        }
        self.precondition(head)
    }

    /// Judges `POST /restart` (`RestartReq`) without acting on it: `202` when the node may drain and exit.
    fn judge_restart(&self, head: Records<'_>, body: &[u8]) -> Answer {
        if let Err(refused) = self.restart_precondition(head) {
            return refused;
        }
        let empty = || body.is_empty().then(|| Value::Map(Vec::new()));
        let Some(doc) = object(body).or_else(empty) else {
            return Answer::bad("malformed_body", "expected a JSON object");
        };
        if let Some(o) = control::unknown_field(&doc, &["confirm"]) {
            let msg = format!("unknown field `{o}`, expected `confirm`");
            return Answer::bad("malformed_body", msg);
        }
        let Some(confirm) = doc.get("confirm").map_or(Some(false), Value::as_bool) else {
            return Answer::bad("malformed_body", "`confirm` must be a boolean");
        };
        let env = ["NOTIFY_SOCKET", "INVOCATION_ID", "KUBERNETES_SERVICE_HOST"];
        if !confirm && !env.iter().any(|k| std::env::var_os(k).is_some()) {
            return Answer::conflict(
                "supervisor_not_detected",
                "no process supervisor detected; pass {\"confirm\":true} to confirm draining and exiting",
            );
        }
        let inc = opt_quote(self.incarnation.as_deref());
        let key = header(head, "idempotency-key")
            .map_or_else(String::new, |k| format!(r#","operation_key":{}"#, quote(k)));
        Answer::new(
            202,
            format!(
                r#"{{"restarting":true,"incarnation_before":{inc},"note":"draining live requests and exiting for supervisor restart"{key}}}"#
            ),
        )
    }

    busbar_engine::impl_one! {
        /// `POST /restart`: the drain is requested once its `Idempotency-Key` claim is settled, so a retry after the
        /// restart replays the answer instead of restarting again.
        async fn restart(&self, who: &Who, request: &Request) -> Answer { let accepted = std::cell::Cell::new(false); let decide = async { let answer = self.judge_restart(Records::new(&request.head), &request.body); accepted.set(answer.status < 300); (answer, accepted.get()) }; let by = trust::By::of(&self.node, &who.principal, request); let answer = trust::replayable(&by, "restart", request, decide, |_, _, _| {}).await; if accepted.get() {
        // Queued while the notary can still commit it: the node stops next.
        self.node.ledger().admin("admin.restart", "/restart", "applied", &who.principal); self.node.stop(); busbar_host::carriers::request_shutdown(); } answer }
    }

    busbar_engine::impl_one! {
    /// The answer to `method` on `route` (the path below [`MOUNT`]) for the caller `who`. A read-only caller is
    /// refused every method but a read (403); a config write is held to its `If-Match` first.
    #[cfg(test)]
    async fn route_async(&self, who: &Who, method: &str, route: &str, request: &Request) -> Answer { self.route_async_checked(who, method, route, request, false).await }
    async fn route_async_checked(&self, who: &Who, method: &str, route: &str, request: &Request, reauth: bool) -> Answer {
        let read = matches!(method, "GET" | "HEAD");
        if let Some(refused) = self.denied(who, method, route) {
            return refused;
        }
        let is_group_write = !read && (route == "/groups" || route.starts_with("/groups/"));
        let config_write = !read
            && (route == "/admin-auth"
                || (route.starts_with("/config/") && route != "/config/validate")
                || route.starts_with("/hooks")
                || route.starts_with("/overlay/"));
        let head = Records::new(&request.head);
        if (config_write || is_group_write) && self.locked {
            return control::locked_refusal();
        }
        if config_write {
            if let Err(refused) = self.precondition(head) {
                return refused;
            }
        }
        let body = request.body.as_slice();
        let (_, target) = method_and_target(head);
        let query = target.split_once('?').map_or("", |(_, q)| q);
        let snap = self.live();
        let tagged = |answer: Answer| answer.tagged(self.etag_of(snap.generation));
        let (m, r, q) = (method, route, query);
        let (k, g) = (self.node.keys(), &self.groups);
        match (m, r) {
            ("GET" | "HEAD", "/openapi.json") => Answer::new(200, openapi::OPENAPI.as_str()),
            ("GET" | "HEAD", "/info") => Answer::new(200, self.info()),
            ("GET" | "HEAD", "/config") => self.config_answer(),
            ("GET" | "HEAD", "/config/diff") => tagged(self.versions.diff(q)),
            ("GET" | "HEAD", "/config/settings") => self.get_settings(),
            ("POST", "/config/validate") => self.validate_config(body),
            ("GET" | "HEAD", "/auth") => tagged(self.data_auth()),
            ("GET" | "HEAD", "/admin-auth") => tagged(self.admin_auth()),
            ("POST", "/auth/cache/flush") => {
                let _s = self.admin_auth_lock.lock().await;
                let fw; let w = if reauth { fw = match self.revalidate_write(request, who, m, r) { Ok(v) => v, Err(e) => return e }; &fw } else { who };
                let decide = async { let a = self.flush_auth_cache(w, body); let ok = a.status < 300; (a, ok) };
                let by = trust::By::of(&self.node, &w.principal, request);
                trust::replayable(&by, "cache_flush", request, decide, |_, _, _| {}).await
            }
            ("POST", "/restart") => { let _s = self.admin_auth_lock.lock().await; let fw; let w = if reauth { fw = match self.revalidate_write(request, who, m, r) { Ok(v) => v, Err(e) => return e }; &fw } else { who }; Box::pin(self.restart(w, request)).await }
            ("GET" | "HEAD", "/whoami") => {
                let mut view = who.view(snap.require_if_match, self.credential_expiry(who, head));
                view.pop();
                let rate = self.budget.rates(&who.principal, now_secs());
                Answer::new(200, format!(r#"{view},"rate":{rate}}}"#))
            }
            ("GET" | "HEAD", "/plugins") => {
                let Some(raw_t) = query_param(q, "type") else {
                    return Answer::bad("invalid_query_value", "missing required query parameter `type`");
                };
                let norm = match raw_t {
                    "auth" | "secret" | "store" | "export" | "plane" | "transport" => raw_t,
                    "hook" | "hooks" => "hook",
                    _ => return Answer::bad("invalid_query_value", format!("unknown plugin type `{raw_t}`")),
                };
                let fhash = hex(&busbar_crypto::sha256(format!("some:{norm}").as_bytes())[..8]);
                let prefix = format!("k1.plugins.{fhash}..");
                let (limit, cursor) = match parse_page_query(q, &prefix, 200, &["type"]) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let mut items: Vec<&LoadedPlugin> = self
                    .loaded_plugins
                    .iter()
                    .filter(|p| p.kind.trim_end_matches('s') == norm)
                    .filter(|p| cursor.as_deref().is_none_or(|a| p.name.as_str() > a))
                    .collect();
                crate::cold_sort_by(&mut items, |a, b| a.name.cmp(&b.name));
                items.truncate(limit.saturating_add(1));
                finish_keyset_page(items, limit, &prefix, |p| p.name.clone(), |p| p.json())
            }
            ("GET" | "HEAD", "/config/tree") => self.config_tree(q),
            ("POST", "/commit-upgrade") => { let _s = self.admin_auth_lock.lock().await; let fw; let w = if reauth { fw = match self.revalidate_write(request, who, m, r) { Ok(v) => v, Err(e) => return e }; &fw } else { who }; Box::pin(self.commit_upgrade(w, request)).await }
            ("POST", "/chain-break") => { let _s = self.admin_auth_lock.lock().await; if reauth { if let Err(e) = self.revalidate_write(request, who, m, r) { return e; } } Answer::conflict("state_conflict", control::NO_BREAK) }
            ("GET" | "HEAD", "/config/versions") => self.versions.list_query(q),
            ("GET" | "HEAD", "/hooks") => tagged(self.hooks(q)),
            ("GET" | "HEAD", "/kinds") => planes::list(&self.planes, &self.node.servings(), &self.instances, self.configured_kind_counts(), q),
            _ => {
                let lei = raw_header(head, "last-event-id");
                if let Some(a) = r
                    .strip_prefix("/config/versions/")
                    .filter(|_| read)
                    .map(|v| self.versions.one(v))
                    .or_else(|| self.route_hooks(m, r, body).map(tagged))
                    .or_else(|| self.route_overlay_and_plugins(m, r, body))
                    .or_else(|| self.route_kinds(m, r, q))
                {
                    return a;
                }
                if read {
                    if let Some(a) = streams::open(&self.node, r, q, lei).await {
                        return a;
                    }
                    if let Some(a) = trust::operation(&self.node, &who.principal, r, q).await {
                        return a;
                    }
                    if let Some(a) = usage::route(&self.node, r, request).await {
                        return a;
                    }
                }
                if is_group_write {
                    // Serialize group writes with config writes and revalidate authorization under the lock.
                    let _serial = self.admin_auth_lock.lock().await;
                    let fresh_w;
                    let who = if reauth { fresh_w = match self.revalidate_write(request, who, m, r) { Ok(w) => w, Err(refused) => return refused }; &fresh_w } else { who };
                    let by = trust::By::of(&self.node, &who.principal, request);
                    let act = audit_action(m, r).unwrap_or("group.patch");
                    let decide = async {
                        let meta_own = Self::request_audit_meta(m, target, body, head);
                        let meta = (meta_own.0.as_deref(), meta_own.1.as_deref(), meta_own.2.as_deref(), meta_own.3);
                        if let Err(refused) = self.precondition(head) {
                            self.node.ledger().admin_config_meta_async(act, r, "rejected", &who.principal, None, meta).await;
                            return (refused, false);
                        }
                        let exp_gen = if_match_gen(head);
                        let servings = self.node.servings();
                        let known_sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect();
                        let Some((answer, committed_gen)) = g.route_write_checked(k, m, r, body, exp_gen, &known_sets) else { return (Answer::new(404, ""), false); };
                        let ok = answer.status < 300;
                        let out = if ok { "applied" } else if keys::is_indeterminate(&answer) { "degraded" } else { "rejected" };
                        self.node.ledger().admin_config_meta_async(act, r, out, &who.principal, committed_gen.filter(|_| ok), meta).await;
                        if ok {
                            let gen = if let Some(gen) = committed_gen { let sum = versions::group_write(m, r, body); let _ = self.publish_group_event(gen, &who.principal, sum.as_deref()); gen } else { self.live().generation };
                            (answer.tagged(self.etag_of(gen)), true)
                        } else { (answer, false) }
                    };
                    return trust::replayable(&by, "group_write", request, decide, |_, _, _| {}).await;
                }
                if let Some(answer) = g.route_read(m, r, q) {
                    return tagged(answer);
                }
                let _policy_serial = if is_key_mutation(m, r) { Some(self.admin_auth_lock.lock().await) } else { None };
                let fresh_key_who;
                let eff_who = if reauth && is_key_mutation(m, r) { fresh_key_who = match self.revalidate_write(request, who, m, r) { Ok(w) => w, Err(refused) => return refused }; &fresh_key_who } else { who };
                let audit = Some((self.node.ledger(), eff_who.principal.as_str()));
                let is_mint = (m, r) == ("POST", "/keys");
                let is_rot = m == "POST" && r.starts_with("/keys/") && r.ends_with("/rotate");
                let mut provisioned: keys::GroupEvent = None;
                let ceiling = |grants: &[(String, String)]| self.node.mint_ceiling(&eff_who.roles, grants);
                let servings = self.node.servings();
                let caller_sets: Vec<String> = servings.iter().flat_map(|s| &s.snapshot.sets).filter(|set| set.caller.is_some()).map(|set| set.name.clone()).collect();
                let caller = keys::Caller { scope: eff_who.scope.as_str(), verbs: eff_who.verbs.as_deref(), ceiling: Some(&ceiling), ceiled: self.node.has_mint_ceiling(&eff_who.roles), caller_sets: Some(&caller_sets), if_match: header(head, "if-match").filter(|_| matches!(m, "PATCH" | "DELETE")) };
                let mut run_keys = || {
                    let misnamed = (is_mint || (m == "PATCH" && r.starts_with("/keys/"))).then(|| keys::misnamed_grant(&self.grants, body)).flatten();
                    if let Some(refused) = misnamed {
                        refused
                    } else if is_mint {
                        keys::mint_issuing_audited(k, g, body, &self.shapes, &caller, audit, &mut provisioned)
                    } else {
                        keys::route_as(k, g, m, r, q, body, audit, &caller, &mut provisioned)
                            .unwrap_or_else(|| Answer::new(404, ""))
                    }
                };
                let (answer, outcome, applied) = if is_mint || is_rot {
                    let (st, ik) = (self.node.store(), raw_header(head, "idempotency-key"));
                    keys::with_idempotency(st, g, &eff_who.principal, m, target, ik, body, run_keys)
                        .await
                } else if is_key_mutation(m, r) {
                    let ran = std::cell::Cell::new(false);
                    let decide = async {
                        ran.set(true);
                        let _g = lock_of(&self.key_write_lock);
                        let kid = r.strip_prefix("/keys/").filter(|x| matches!(m, "PATCH" | "DELETE") && !x.is_empty() && !x.contains('/'));
                        let stale = kid.and_then(|id| keys::check_key_if_match(k, id, header(head, "if-match"), self.live().require_if_match).err());
                        let a = stale.unwrap_or_else(run_keys);
                        let ok = a.status < 300;
                        (a, ok)
                    };
                    let by = trust::By::of(&self.node, &eff_who.principal, request);
                    let a = trust::replayable(&by, "key_write", request, decide, |_, _, _| {}).await;
                    let ok = a.status < 300;
                    let outcome = if ran.get() { trust::IdempOutcome::Executed } else if ok { trust::IdempOutcome::Replayed } else { trust::IdempOutcome::Refused };
                    (a, outcome, ok && ran.get())
                } else {
                    (run_keys(), trust::IdempOutcome::Executed, false)
                };
                if let Some((gname, gen, is_create)) = provisioned {
                    let act = if is_create { "group.create" } else { "group.delete" };
                    let _ = self.publish_group_event(gen, &who.principal, Some(&format!("{act} group:{gname}")));
                    self.meter_groups();
                }
                for (rb_name, rb_gen) in g.drain_pending_rollbacks(k) {
                    let _ = self.publish_group_event(rb_gen, "system", Some(&format!("group.delete group:{rb_name}")));
                    self.node.ledger().admin_typed(&busbar_engine::audit::AdminRow { action: "group.delete", resource: &format!("/groups/{rb_name}"), outcome: "applied", actor: "system", config_generation: Some(rb_gen), ..Default::default() });
                    self.meter_groups();
                }
                if is_key_mutation(m, r) {
                    match outcome {
                        trust::IdempOutcome::Executed if applied => self.node.ledger().seal_admin(answer.status),
                        trust::IdempOutcome::Executed if !keys::is_indeterminate(&answer) => self.audit_key_rejected(who, m, r),
                        trust::IdempOutcome::Refused => self.audit_key_rejected(who, m, r),
                        _ => {}
                    }
                }
                answer
            }
        }
    }
    }
}

enum AdminAction<'a> {
    Whole(Opened),
    Metrics {
        head: Box<busbar_plugin_sdk::records::Reply>,
        payload: Vec<u8>,
    },
    Cut,
    Stream {
        id: String,
        feed: Box<streams::Feed>,
        who: Box<Who>,
        route: &'a str,
    },
    Verb {
        id: String,
        answer: Box<Answer>,
        who: Box<Who>,
        method: &'a str,
        route: &'a str,
    },
}

impl Exchange for Admin {
    // A change that began is finished, published and audited whether or not its caller stays.
    const DROPPED_WITH_CALLER: bool = false;

    busbar_engine::impl_one! {
        async fn serve<R: Respond>(&self, request: &Request, out: &mut R) {
            match Box::pin(self.dispatch(request)).await {
                AdminAction::Whole(opened) => emit_opened(out, opened),
                AdminAction::Metrics { head, payload } => emit_metrics(out, head.as_bytes(), &payload),
                AdminAction::Cut => out.cut(),
                AdminAction::Stream { id, feed, who, route } => {
                    let stands = || self.stream_stands(request, &who, route);
                    return streams::serve(&self.node, *feed, &id, &stands, out).await;
                }
                AdminAction::Verb { id, answer, who, method, route } => {
                    let mut answer = *answer;
                    let ids = wire::ids_of(Records::new(&request.head), &id);
                    // The authority is judged again under the write lock, then the lock is released: the plane's
                    // exchange waits on its upstream, and every other admin write waits on the lock.
                    let refused = if matches!(method, "GET" | "HEAD") { None } else { let _s = self.admin_auth_lock.lock().await; busbar_engine::audit::for_request(ids, async { self.revalidate_write(request, &who, method, route).err() }).await };
                    if let Some(refused) = refused { answer = refused; }
                    else if Box::pin(self.node.admin_verb(method, route, request, out)).await { if let Err(why) = out.flush().await { busbar_host::say!(2, " WARN busbar: admin answer not written: {why}"); } return; }
                    emit_opened(out, Self::pack_echoing(Records::new(&request.head), &id, answer));
                }
            }
            if let Err(why) = out.flush().await { busbar_host::say!(2, " WARN busbar: admin answer not written: {why}"); }
        }
    }
}

impl Admin {
    busbar_engine::impl_one! {
        /// Non-generic admin request router compiled once inside `busbar-admin`.
        #[inline(never)]
        async fn dispatch<'a>(&self, request: &'a Request) -> AdminAction<'a> {
            let head = Records::new(&request.head);
            let (method, target) = method_and_target(head);
            let path = target.split_once('?').map_or(target, |(path, _)| path);
            let raw_route = path.strip_prefix(MOUNT).filter(|rest| rest.is_empty() || rest.starts_with('/'));
            if let Some((status, body)) = self.node.probe(method, path) {
                AdminAction::Whole(Opened { status, kind: TEXT.to_vec(), fields: Vec::new(), body: body.to_owned() })
            } else if request.budget_exhausted {
                AdminAction::Whole(self.pack_error_answer(Answer::refuse(503, "service_unavailable", "this node is at capacity; retry").with("retry-after", "1")))
            } else if request.over {
                AdminAction::Whole(self.pack_refusal(413))
            } else if let Some(owner) = self.issuer.as_deref().filter(|_| path == issuer::CONSENT_PATH || path == issuer::OPERATOR_DEVICE_PATH) {
                // Consent/device routes perform durable writes (including GET session/form/PAR) and hold the shared write lock.
                match self.who_req(request) {
                    Err(Unjudged::Unavailable) => AdminAction::Whole(self.pack_error_answer(auth_unavailable())),
                    Ok(who) if who.scope == "full" && who.permits(method, path) => {
                        let _s = self.admin_auth_lock.lock().await;
                        match self.revalidate_write(request, &who, method, path) {
                            Ok(fw) if fw.scope == "full" && fw.permits(method, path) => {}
                            _ => return AdminAction::Whole(self.pack_refusal(403)),
                        }
                        AdminAction::Whole(Box::pin(owner.operator(method, target, request)).await.unwrap_or_else(issuer::not_found))
                    }
                    who => AdminAction::Whole(self.pack_refusal(if who.is_ok() { 403 } else { 401 })),
                }
            } else if let Some(raw_route) = raw_route {
                let who = self.who_req(request);
                let id = format!("r_{:016x}", self.next_id.fetch_add(1, Ordering::Relaxed));
                let decoded = match wire::decoded(raw_route) {
                    Ok(route) => route,
                    Err(refused) => return AdminAction::Whole(Self::pack_echoing(head, &id, if who.is_ok() { refused } else { Answer::new(401, "") })),
                };
                let route = decoded.as_str();
                let n = &self.node;
                let answering = async { match &who {
                    Err(Unjudged::Unavailable) => auth_unavailable(),
                    Ok(who) => {
                        if let Some(refused) = self.denied(who, method, route) {
                            refused
                        } else if let Some((refused, first)) = self.spend(who, method, (route, raw_route), path) {
                            if first && is_key_mutation(method, route) { self.audit_key_rejected(who, method, route); }
                            else if first && (method, route) == ("POST", "/config/rollback") {
                                let mo = Self::request_audit_meta(method, target, &request.body, head);
                                let res = control::rollback_audit_resource(&request.body);
                                n.ledger().admin_config_meta_async("config.rollback", &res, "rejected", &who.principal, None, (mo.0.as_deref(), mo.1.as_deref(), mo.2.as_deref(), mo.3)).await;
                            }
                            refused
                        } else {
                            let (m, r, q) = (method, route, request);
                            let is_mut = !matches!(m, "GET" | "HEAD");
                            let is_tr = m == "POST" && (r == "/trust/approve" || r == "/trust/revoke" || r == "/ledger/amend-rate-history" || (!r.starts_with("/config") && !r.starts_with("/keys") && !r.starts_with("/groups") && !r.starts_with("/hooks") && !r.starts_with("/overlay") && !r.starts_with("/plugins") && !r.starts_with("/auth") && r != "/admin-auth" && r != "/restart" && r != "/commit-upgrade" && r != "/chain-break"));
                            let mut a = if is_tr {
                                let _s = self.admin_auth_lock.lock().await;
                                match self.revalidate_write(q, who, m, r) {
                                    Ok(fw) => {
                                        let p = (fw.principal.as_str(), fw.scope == "full");
                                        match Box::pin(trust::route(n, p, m, r, q)).await { Some(ans) => Some(ans), None => Box::pin(rates::route(n, p, m, r, q)).await }
                                    }
                                    Err(refused) => Some(refused),
                                }
                            } else if !is_mut {
                                let p = (who.principal.as_str(), who.scope == "full");
                                match Box::pin(trust::route(n, p, m, r, q)).await { Some(ans) => Some(ans), None => Box::pin(rates::route(n, p, m, r, q)).await }
                            } else { None };
                            if a.is_none() { a = Box::pin(self.config_write_checked(who, m, r, q, true)).await; }
                            let answer = match a { Some(x) => x, None => Box::pin(self.route_async_checked(who, m, r, q, true)).await };
                            self.meter_groups();
                            // Every refused write leaves one row: a handler that wrote none is audited here.
                            let served = answer.status != 404 || answer.refusal.is_some();
                            if is_mut && served && answer.status >= 400 && !busbar_engine::audit::request_audited() {
                                if let Some(action) = audit_action(m, r) { n.ledger().admin_async(action, r, "rejected", &who.principal).await; }
                            }
                            answer
                        }
                    }
                    Err(Unjudged::Refused) => {
                        let retired = self.retired_header.filter(|&r| header(head, r).is_some());
                        if let Some(r) = retired.filter(|_| header(head, "authorization").is_none()) {
                            if self.budget.check("\0retired_header", budget::Class::Forbidden, now_secs()) == (budget::Check::Denied { first: true }) {
                                busbar_host::say!(2, " WARN busbar: admin request presented retired header {r}");
                                n.ledger().admin_async("admin.retired_header", r, "rejected", "anonymous").await;
                            }
                            Answer::refuse(401, "credential_invalid", format!("{r} is retired; send the operator credential in Authorization: Bearer <token>"))
                        } else {
                            if let Some(r) = retired { if self.budget.check("\0retired_header_auth", budget::Class::Forbidden, now_secs()) == (budget::Check::Denied { first: true }) { busbar_host::say!(2, " WARN busbar: admin request presented retired header {r}"); } }
                            if raw_header(head, "authorization").is_some() && self.budget.check("\0admin_auth", budget::Class::Forbidden, now_secs()) == (budget::Check::Denied { first: true }) { n.ledger().admin_async("admin.auth_failed", route, "rejected", "anonymous").await; }
                            if let Some(reason) = n.keys().admin_cred_reason(head) { Answer::refuse(401, reason, "missing or invalid admin credential (Bearer)") } else { Answer::new(401, "") }
                        }
                    }
                } };
                let mut answer = busbar_engine::audit::for_request(wire::ids_of(head, &id), Box::pin(answering)).await;
                if let Ok(who) = who {
                    // A route core does not serve is a plane's, matched on the path as it was sent.
                    if answer.status == 404 && answer.refusal.is_none() && answer.body.is_empty() {
                        let answer = wrong_method(method, route).unwrap_or(answer);
                        if who.scope == "full" || matches!(method, "GET" | "HEAD") { return AdminAction::Verb { id, answer: Box::new(answer), who: Box::new(who), method, route: raw_route }; }
                        return AdminAction::Whole(Self::pack_echoing(head, &id, answer));
                    }
                    if let Some(feed) = answer.stream.take() { return AdminAction::Stream { id, feed, who: Box::new(who), route: raw_route }; }
                }
                AdminAction::Whole(Self::pack_echoing(head, &id, answer))
            } else if matches!(method, "GET" | "HEAD") && (path == "/metrics" || path == "/metrics/hooks" || self.exports.as_deref().is_some_and(|h| h.has_scope(path))) {
                self.dispatch_metrics(request, path)
            } else if (method == "GET" && path.starts_with("/metrics/")) || issuer::owns_path(path) || path.starts_with("/.well-known/") {
                AdminAction::Whole(self.pack_refusal(404))
            } else {
                AdminAction::Whole(self.pack_refusal(401))
            }
        }
        fn dispatch_metrics(&self, request: &Request, path: &str) -> AdminAction<'static> {
            let head = Records::new(&request.head);
            let who = match self.who_req(request) {
                Ok(who) => who,
                Err(Unjudged::Refused) => return AdminAction::Whole(self.pack_refusal(401)),
                Err(Unjudged::Unavailable) => return AdminAction::Whole(self.pack_error_answer(auth_unavailable())),
            };
            if !who.permits("GET", path) { return AdminAction::Whole(self.pack_error_answer(self.scope_refusal("GET", path, "admin credential does not hold the required permission"))); }
            if rlock(&self.live).telemetry_disabled { return AdminAction::Whole(self.pack_error_answer(Answer::refuse(503, "telemetry_disabled", "telemetry is disabled"))); }
            let repr = negotiate_metrics(header(head, "accept"));
            let gzip = accepts_gzip(header(head, "accept-encoding"));
            if repr != MetricsRepr::Json {
                if let Some(res) = self.exports.as_deref().and_then(|h| h.render_scope(path)) {
                    return match res {
                        Ok((ct, b)) if repr == MetricsRepr::OpenMetrics && !ct.contains("json") => pack_metrics(OPENMETRICS_CT, text_to_openmetrics(&String::from_utf8_lossy(&b)).into_bytes(), gzip),
                        Ok((ct, b)) => pack_metrics(ct.as_bytes(), b, gzip),
                        Err(why) => { busbar_host::say!(1, "ERROR busbar: export of {path} failed: {why}"); AdminAction::Whole(self.pack_refusal(500)) }
                    };
                }
            }
            let mut fams = busbar_engine::metrics::registry().default_families();
            if path == "/metrics/hooks" { fams.retain(busbar_engine::metrics::of_hooks); }
            let (ct, body) = render_builtin_metrics(&fams, repr);
            pack_metrics(ct, body.into_bytes(), gzip)
        }
        fn pack_error_answer(&self, answer: Answer) -> Opened { let id = format!("r_{:016x}", self.next_id.fetch_add(1, Ordering::Relaxed)); Self::pack_answer(&id, answer) }
        fn pack_refusal(&self, status: u16) -> Opened { self.pack_error_answer(Answer::new(status, "")) }
    }
}

impl Admin {
    busbar_engine::impl_one! {
        fn pack_answer(id: &str, answer: Answer) -> Opened { let refused = answer.status >= 400; let body = if refused { refusal(&answer, id) } else { answer.body.into_owned() }; let mut fields = vec![("cache-control".to_owned(), b"no-store".to_vec()), ("x-request-id".to_owned(), id.as_bytes().to_vec())]; let scoped = answer.status == 403 && answer.refusal.as_deref().is_none_or(|(reason, _)| *reason == "insufficient_scope"); let challenged = answer.fields.iter().any(|(n, _)| *n == "www-authenticate"); if answer.status == 401 { fields.push(("www-authenticate".to_owned(), CHALLENGE.to_vec())); } else if scoped && !challenged { let line = br#"Bearer error="insufficient_scope", scope="full""#; fields.push(("www-authenticate".to_owned(), line.to_vec())); }; if let Some(etag) = answer.etag { fields.push(("etag".to_owned(), String::from(etag).into_bytes())); } let own = answer.fields.into_iter(); fields.extend(own.map(|(n, v)| (n.to_owned(), v.into_bytes()))); Opened { status: answer.status, kind: JSON.to_vec(), fields, body, } }
    }

    /// [`Self::pack_answer`] with the request's own ids echoed.
    fn pack_echoing(head: Records<'_>, id: &str, answer: Answer) -> Opened {
        let mut opened = Self::pack_answer(id, answer);
        opened.fields.extend(wire::echoed(head, id));
        opened
    }
}

busbar_engine::impl_one! {
    fn emit_opened<R: Respond>(out: &mut R, o: Opened) { let body = busbar_plugin_sdk::secure::SecureString::from(o.body); let f: Vec<_> = o.fields.iter().map(|(n, v)| (n.as_str(), v.as_slice())).collect(); whole(out, o.status, &o.kind, &body, &f); }
    fn emit_metrics<R: Respond>(out: &mut R, head: &[u8], payload: &[u8]) { use busbar_plugin_sdk::transport as t; let sent = out.emit(t::E_HEAD, 0, &[head]).and_then(|()| { for piece in payload.chunks(64 * 1024) { out.emit(t::E_BODY, 0, &[piece])?; } out.emit(t::E_END, 0, &[&[]]) }); if let Err(why) = sent { busbar_host::say!(2, " WARN busbar: {why}"); out.cut(); } }
}

const OPENMETRICS_CT: &[u8] = b"application/openmetrics-text; version=1.0.0; charset=utf-8";

#[derive(Clone, Copy, PartialEq, Eq)]
enum MetricsRepr {
    PlainText,
    OpenMetrics,
    Json,
}

fn parse_q<'a>(params: impl Iterator<Item = &'a str>) -> Option<f64> {
    let mut q = 1.0_f64;
    for (k, v) in params.filter_map(|p| p.split_once('=')) {
        if k.trim().eq_ignore_ascii_case("q") {
            let x: f64 = v.trim().parse().ok()?;
            q = (0.0..=1.0).contains(&x).then_some(x)?;
        }
    }
    Some(q)
}

fn ver_ok(p: std::str::Split<'_, char>, ok: &[&str]) -> bool {
    p.filter_map(|x| x.split_once('=')).all(|(k, v)| {
        !k.trim().eq_ignore_ascii_case("version") || ok.contains(&v.trim().trim_matches('"'))
    })
}

/// RFC 9110 §12.5.1: each representation takes the q of its most specific matching range; the highest q wins,
/// then the more specific range, then the earlier one. No acceptable match serves the 0.0.4 text default.
fn negotiate_metrics(accept: Option<&str>) -> MetricsRepr {
    use MetricsRepr::{Json, OpenMetrics as Om, PlainText as Pt};
    let mut got = [(0u8, 0.0_f64, usize::MAX); 3];
    for (pos, item) in accept.unwrap_or("").split(',').enumerate() {
        let mut p = item.split(';');
        let media = p.next().unwrap_or("").trim().to_ascii_lowercase();
        let Some(q) = parse_q(p.clone()) else {
            continue;
        };
        let hits: &[(usize, u8)] = match media.as_str() {
            "*/*" => &[(0, 1), (1, 1), (2, 1)],
            "text/*" => &[(0, 2)],
            "application/*" => &[(1, 2), (2, 2)],
            "text/plain" if ver_ok(p.clone(), &["0.0.4", "1.0.0"]) => &[(0, 3)],
            "application/openmetrics-text" if ver_ok(p.clone(), &["1.0.0", "0.0.1"]) => &[(1, 3)],
            "application/json" => &[(2, 3)],
            _ => continue,
        };
        for &(i, s) in hits {
            if (s, q) > (got[i].0, got[i].1) {
                got[i] = (s, q, pos);
            }
        }
    }
    let mut best = ((0.0, 0u8, 0usize), Pt);
    for (i, r) in [Pt, Om, Json].into_iter().enumerate() {
        // `q=0` says never.
        if got[i].1 <= 0.0 {
            continue;
        }
        let key = (got[i].1, got[i].0, usize::MAX - got[i].2);
        if key > best.0 {
            best = (key, r);
        }
    }
    best.1
}

fn accepts_gzip(enc: Option<&str>) -> bool {
    let (mut gz, mut any) = (None, None);
    for i in enc.unwrap_or("").split(',') {
        let mut p = i.split(';');
        match p.next().unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => gz = gz.or(parse_q(p)),
            "*" => any = any.or(parse_q(p)),
            _ => {}
        }
    }
    gz.or(any).is_some_and(|q| q > 0.0)
}

/// Convert 0.0.4 text exposition into OpenMetrics 1.0.0 ABNF text exposition.
fn text_to_openmetrics<'b>(body: &'b str) -> String {
    let counters: std::collections::BTreeSet<&str> = body
        .lines()
        .filter_map(|l| l.strip_prefix("# TYPE ")?.split_once(' '))
        .filter_map(|(n, t)| (t.trim() == "counter").then_some(n))
        .collect();
    let base = |n: &'b str| match n.strip_suffix("_total") {
        Some(b) if counters.contains(n) => b,
        _ => n,
    };
    let mut out = String::with_capacity(body.len() + 16);
    for line in body.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut p = rest.split_whitespace();
            let _ = match (p.next(), p.next()) {
                (Some(n), Some("counter")) => writeln!(out, "# TYPE {} counter", base(n)),
                (Some(n), Some("untyped")) => writeln!(out, "# TYPE {n} unknown"),
                (Some(n), Some(t)) => writeln!(out, "# TYPE {n} {t}"),
                _ => Ok(()),
            };
        } else if let Some((n, h)) = line.strip_prefix("# HELP ").and_then(|r| r.split_once(' ')) {
            let _ = write!(out, "# HELP {} ", base(n));
            let mut bs = false;
            for ch in h.chars() {
                if ch == '"' && !bs {
                    out.push('\\');
                }
                bs = ch == '\\' && !bs;
                out.push(ch);
            }
            out.push('\n');
        } else if let Some((n, u)) = line.strip_prefix("# UNIT ").and_then(|r| r.split_once(' ')) {
            let _ = writeln!(out, "# UNIT {} {u}", base(n));
        } else if !line.is_empty() && !line.starts_with('#') {
            let i = line.find(['{', ' ', '\t']).unwrap_or(line.len());
            let (m, r) = line.split_at(i);
            let add = counters.contains(m) && !m.ends_with("_total");
            let s = if add { "_total" } else { "" };
            let _ = writeln!(out, "{m}{s}{r}");
        }
    }
    out.push_str("# EOF\n");
    out
}

/// `input` as one RFC 1952 gzip member, compressed for speed over size.
fn gzip_fast(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let sink = Vec::with_capacity(input.len() / 4 + 32);
    let mut enc = flate2::write::GzEncoder::new(sink, flate2::Compression::fast());
    std::io::Write::write_all(&mut enc, input)?;
    enc.finish()
}

fn pack_metrics(ct: &[u8], body: Vec<u8>, gzip: bool) -> AdminAction<'static> {
    use busbar_plugin_sdk::records::{Reply, U32Rec, Writer as _};
    // A body the encoder fails on is sent plain.
    let packed = gzip.then(|| gzip_fast(&body).ok()).flatten();
    let (gzip, payload) = (packed.is_some(), packed.unwrap_or(body));
    let (len, mut head) = (payload.len().to_string(), Reply::new());
    let mut wrote = head
        .put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .and_then(|()| head.put_pair(g::PAIR, "content-type", ct))
        .and_then(|()| head.put_pair(g::PAIR, "content-length", len.as_bytes()))
        .and_then(|()| head.put_pair(g::PAIR, "vary", b"Accept, Accept-Encoding"));
    if gzip {
        wrote = wrote.and_then(|()| head.put_pair(g::PAIR, "content-encoding", b"gzip"));
    }
    match wrote {
        Ok(()) => AdminAction::Metrics {
            head: Box::new(head),
            payload,
        },
        Err(_) => {
            busbar_host::say!(2, " WARN busbar: metrics head overflow");
            AdminAction::Cut
        }
    }
}

fn fmt_f64(v: f64) -> String {
    let s = v.to_string().replace("inf", "Inf");
    s.replacen("Inf", "+Inf", usize::from(v > 0.0))
}

fn render_builtin_metrics(
    families: &[busbar_engine::metrics::Family],
    repr: MetricsRepr,
) -> (&'static [u8], String) {
    use busbar_plugin_sdk::export::{
        FAMILY_COUNTER, FAMILY_GAUGE, FAMILY_SUMMARY, SAMPLE_COUNT, SAMPLE_QUANTILE, SAMPLE_SUM,
    };
    let kind = |k| match k {
        FAMILY_COUNTER => "counter",
        FAMILY_GAUGE => "gauge",
        FAMILY_SUMMARY => "summary",
        _ => "untyped",
    };
    let suffix = |role| match role {
        SAMPLE_SUM => "_sum",
        SAMPLE_COUNT => "_count",
        _ => "",
    };
    let mut out = String::new();
    if repr == MetricsRepr::Json {
        let mut fams = Vec::with_capacity(families.len());
        for f in families {
            let mut ss = Vec::with_capacity(f.samples.len());
            let mut names: Vec<&str> = Vec::new();
            for s in &f.samples {
                let quantile = (s.role == SAMPLE_QUANTILE).then_some("quantile");
                for name in s.labels.iter().map(|(k, _)| k.as_str()).chain(quantile) {
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                let pair = |k: &str, v: &str| format!("{}:{}", quote(k), quote(v));
                let mut ls: Vec<_> = s.labels.iter().map(|(k, v)| pair(k, v)).collect();
                if s.role == SAMPLE_QUANTILE {
                    ls.push(pair("quantile", &fmt_f64(s.bound)));
                }
                let name = match suffix(s.role) {
                    "" => String::new(),
                    suf => pair("name", &format!("{}{suf}", f.name)) + ",",
                };
                let v = s.value.is_finite().then(|| s.value.to_string());
                let (l, v) = (ls.join(","), v.as_deref().unwrap_or("null"));
                ss.push(format!(r#"{{{name}"labels":{{{l}}},"value":{v}}}"#));
            }
            let (n, k, h) = (quote(&f.name), quote(kind(f.kind)), quote(&f.help));
            let core = f.name.starts_with("busbar_");
            let owner = if core { "core" } else { "plugin" };
            fams.push(format!(
                r#"{{"name":{n},"type":{k},"labels":[{}],"help":{h},"owner":"{owner}","series":[{}]}}"#,
                quoted_join(&names),
                ss.join(",")
            ));
        }
        let families = fams.join(",");
        return (
            JSON,
            format!(r#"{{"families":[{families}],"cursor":null}}"#),
        );
    }
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    };
    for f in families {
        let (n, k) = (&f.name, kind(f.kind));
        let help = f.help.replace('\\', "\\\\").replace('\n', "\\n");
        let _ = write!(out, "# HELP {n} {help}\n# TYPE {n} {k}\n");
        for s in &f.samples {
            let suf = suffix(s.role);
            let mut ls: Vec<_> = s
                .labels
                .iter()
                .map(|(lk, lv)| format!("{lk}=\"{}\"", esc(lv)))
                .collect();
            if s.role == SAMPLE_QUANTILE {
                ls.push(format!("quantile=\"{}\"", fmt_f64(s.bound)));
            }
            let val = fmt_f64(s.value);
            if ls.is_empty() {
                let _ = writeln!(out, "{n}{suf} {val}");
            } else {
                let _ = writeln!(out, "{n}{suf}{{{}}} {val}", ls.join(","));
            }
        }
    }
    if repr == MetricsRepr::OpenMetrics {
        (OPENMETRICS_CT, text_to_openmetrics(&out))
    } else {
        (b"text/plain; version=0.0.4; charset=utf-8", out)
    }
}

busbar_engine::impl_one! {
    fn opt_quote(s: Option<&str>) -> String { s.map_or_else(|| "null".to_owned(), quote) }
    pub(crate) fn object(body: &[u8]) -> Option<Value> { yaml::from_str::<Value>(std::str::from_utf8(body).ok()?).ok().filter(Value::is_mapping) }
    fn hex(bytes: &[u8]) -> String { busbar_plugin_sdk::codec::hex_lower(bytes) }
    pub(crate) fn make_cursor(prefix: &str, last: &str) -> String { format!("{prefix}{}", hex(last.as_bytes())) }
    fn configured(settled: &Settled, eff: &Value) -> String { configured_for(settled, eff, &[]) }
    fn configured_for(settled: &Settled, eff: &Value, planes: &[planes::PlaneKind]) -> String { let auth_j = eff.get("auth").map(control::to_json).unwrap_or_else(|| "{}".to_owned()); let mut out = format!(r#""auth":{auth_j},"planes":["#); let mut plane_terms: Vec<&str> = planes.iter().map(|p| p.term.as_str()).collect(); if plane_terms.is_empty() { if let Some(term) = busbar_engine::audit::first_plane_term() { plane_terms.push(term); } } let mut emitted_plane = false; for term in plane_terms { let bag = settled.block_json(term); if bag != "{}" { let inst = busbar_engine::audit::instance_of(term); let safe = yaml::from_str::<Value>(&bag).map(|v| control::to_json(&control::project_plane_section(term, &v))).unwrap_or_else(|_| "{}".to_owned()); if emitted_plane { out.push(','); } emitted_plane = true; let _ = write!(out, r#"{{"instance":{},"settings":{safe}}}"#, quote(inst)); } } out.push_str(r#"],"providers":["#); for (n, p) in settled.providers.iter().enumerate() { let sep = if n == 0 { "" } else { "," }; let prov_doc = eff.get("providers").and_then(|m| m.get(&p.name)); let auth_st = prov_doc.and_then(|d| d.str_of("auth_style")).map(quote).unwrap_or_else(|| "null".to_owned()); let proto_ov = prov_doc.and_then(|d| d.str_of("protocol_override")).map(quote).unwrap_or_else(|| "null".to_owned()); let health_j = prov_doc.and_then(|d| d.get("health")).map(control::to_json).unwrap_or_else(|| "null".to_owned()); let _ = write!(out, r#"{sep}{{"name":{},"protocol":{},"protocol_override":{proto_ov},"auth_style":{auth_st},"health":{health_j},"base_url_present":{},"accepts_plaintext":{},"allow_private":{}}}"#, quote(&p.name), quote(&p.protocol), !p.base_url.is_empty(), p.accepts_plaintext, p.private_reach); } let hooks = settled.hooks(); let h = hooks.iter().map(|h| quote(&h.name)).collect::<Vec<_>>().join(","); let g = hooks.iter().filter(|h| h.global).map(|h| quote(&h.name)).collect::<Vec<_>>().join(","); let sec_j = control::to_json(eff); let cat_val = eff.get("provider_catalog").and_then(|c| c.get("public")); let cat_j = cat_val.map(control::to_json).unwrap_or_else(|| "{}".to_owned()); let mut lib_names: Vec<&str> = cat_val.and_then(Value::as_mapping).into_iter().flatten().filter_map(|(k, _)| k.as_str()).collect(); lib_names.sort(); let lib_j = quoted_join(&lib_names); let _ = write!(out, r#"],"provider_catalog":{{"public":{cat_j}}},"sections":{sec_j},"library":[{lib_j}],"hooks":[{h}],"global_hooks":[{g}]"#); out }
}

fn quoted_join<S: AsRef<str>>(items: &[S]) -> String {
    items
        .iter()
        .map(|s| quote(s.as_ref()))
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn raw_header<'h>(head: Records<'h>, name: &str) -> Option<&'h [u8]> {
    head.flatten().find_map(|rec| {
        let (k, v) = (rec.tag == g::PAIR).then(|| rec.pair().ok())??;
        k.eq_ignore_ascii_case(name).then_some(v)
    })
}

fn header<'h>(head: Records<'h>, name: &str) -> Option<&'h str> {
    raw_header(head, name).and_then(|v| std::str::from_utf8(v).ok())
}

pub(crate) fn if_match_gen(head: Records<'_>) -> Option<u64> {
    header(head, "if-match")
        .map(str::trim)
        .filter(|v| *v != "*")
        .and_then(|v| {
            v.trim_matches('"')
                .rsplit_once('.')
                .and_then(|(_, g)| g.parse::<u64>().ok())
        })
}

pub(crate) fn finish_keyset_page<T>(
    mut page: Vec<T>,
    limit: usize,
    prefix: &str,
    key_of: impl Fn(&T) -> String,
    render: impl Fn(&T) -> String,
) -> Answer {
    let more = page.len() > limit;
    if more {
        page.truncate(limit);
    }
    let next = page
        .last()
        .filter(|_| more)
        .map(|row| make_cursor(prefix, &key_of(row)));
    let items: Vec<String> = page.iter().map(render).collect();
    Answer::page_with(&items, next)
}

busbar_engine::impl_one! {
    pub(crate) fn parse_page_query(query: &str, prefix: &str, default_limit: usize, allowed: &[&str]) -> Result<(usize, Option<String>), Answer> { let (mut limit, mut cursor, mut seen) = (None, None, Vec::new()); for part in query.split('&').filter(|p| !p.is_empty()) { let Some((k, v)) = part.split_once('=') else { return Err(Answer::bad("invalid_query_value", "malformed query parameter")); }; match k { "limit" => { if limit.is_some() || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) { return Err(Answer::bad("invalid_query_value", "invalid `limit`")); } limit = Some(v.parse::<usize>().unwrap_or(1000).clamp(1, 1000)); } "cursor" => { if cursor.is_some() { return Err(Answer::bad("invalid_query_value", "duplicate `cursor`")); } let bad = || Answer::bad("malformed_cursor", "invalid pagination cursor"); let (head, raw) = v.split_once("..").filter(|(h, _)| h.starts_with("k1.")).ok_or_else(bad)?; let bytes = busbar_plugin_sdk::codec::hex_decode(raw.as_bytes()).ok_or_else(bad)?; let decoded = String::from_utf8(bytes.as_slice().to_vec()).map_err(|_| bad())?; if format!("{head}..") != prefix { return Err(Answer::bad("cursor_mismatch", "cursor does not match this list or filter set")); } cursor = Some(decoded); } _ if allowed.contains(&k) => { if k != "label" && seen.contains(&k) { return Err(Answer::bad("invalid_query_value", format!("duplicate query parameter `{k}`"))); } seen.push(k); } _ => return Err(Answer::bad("invalid_query_value", format!("unknown query parameter `{k}`"))), } } Ok((limit.unwrap_or(default_limit), cursor)) }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
std::thread_local! {
    static TEST_NOW_SECS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn check_etag(
    if_match: Option<&str>,
    require: bool,
    kind: &str,
    current: impl FnOnce() -> Option<String>,
) -> Result<(), Answer> {
    let Some(raw) = if_match.map(str::trim) else {
        if require {
            let msg = "If-Match header is required when auth.require_if_match is true";
            return Err(Answer::refuse(428, "precondition_required", msg));
        }
        return Ok(());
    };
    if raw == "*" {
        return Ok(());
    }
    if raw.starts_with("W/") || !(raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"')) {
        let msg = format!("malformed If-Match: expected a strong quoted {kind} ETag or *");
        return Err(Answer::bad("malformed_if_match", msg));
    }
    if let Some(cur) = current().filter(|c| raw != c) {
        let msg = format!("If-Match {raw} is stale (current is {cur})");
        return Err(Answer::conflict("stale_if_match", msg));
    }
    Ok(())
}

fn now_secs() -> u64 {
    #[cfg(test)]
    if let Some(fixed) = TEST_NOW_SECS.with(std::cell::Cell::get) {
        return fixed;
    }
    now_ms() / 1000
}

busbar_engine::impl_one! {
    /// Recovers persisted groups overlay (or advances boot generation in `--config-only` mode) for admin-less boots.
    pub fn recover_groups_with(node: &Node, source: &str, providers: &str, root_settings_json: &str, boot_guard: Option<groups::BootGuard<'_>>, tx_guard: Option<&[u8]>, allow_digest_replace: bool, config_only: bool) -> Result<BootRegistration, String> { let servings = node.servings(); let known_sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect(); let (g, reg) = groups::Groups::try_from_config_boot(source, source, providers, root_settings_json, boot_guard, tx_guard, allow_digest_replace, node.store().cloned(), config_only, &known_sets)?; g.publish_to(node.ledger()); Ok(reg) }
}

fn is_key_mutation(method: &str, route: &str) -> bool {
    !matches!(method, "GET" | "HEAD") && (route == "/keys" || route.starts_with("/keys/"))
}

impl busbar_engine::pipeline::GroupTree for Admin {
    busbar_engine::impl_one! {
        /// Holds the provisioned personal group pin and its authoritative generation guard across self-service key issuance.
        fn with_leaf(&self, leaf: &str, parent: &str, keys: &busbar_engine::authn::Keys, run: &mut dyn FnMut(Option<busbar_engine::store::HostCasGuard<'_>>) -> Result<(), busbar_engine::authn::SelfMint>) -> Result<(), busbar_engine::authn::SelfMint> { let fb = || "the group cannot be provisioned".to_owned(); let pin = self.groups.acquire_for_mint(leaf, Some(parent)).map_err(|r| busbar_engine::authn::SelfMint::Failed(r.refusal.map_or_else(fb, |refusal| refusal.1)))?; let res = run(pin.gen_guard()); let kept = matches!(&res, Ok(())) || matches!(&res, Err(busbar_engine::authn::SelfMint::Failed(why)) if why.starts_with("indeterminate:")); if kept { if let Some(gen) = pin.commit() { let _ = self.publish_group_event(gen, "system", Some(&format!("group.create group:{leaf}"))); self.node.ledger().admin_typed(&busbar_engine::audit::AdminRow { action: "group.create", resource: &format!("/groups/{leaf}"), outcome: "applied", actor: "system", config_generation: Some(gen), ..Default::default() }); } } else if let Ok(Some(rb_gen)) = pin.rollback(keys) { let _ = self.publish_group_event(rb_gen, "system", Some(&format!("group.delete group:{leaf}"))); self.node.ledger().admin_typed(&busbar_engine::audit::AdminRow { action: "group.delete", resource: &format!("/groups/{leaf}"), outcome: "applied", actor: "system", config_generation: Some(rb_gen), ..Default::default() }); } for (rb_name, rb_gen) in self.groups.drain_pending_rollbacks(keys) { let _ = self.publish_group_event(rb_gen, "system", Some(&format!("group.delete group:{rb_name}"))); self.node.ledger().admin_typed(&busbar_engine::audit::AdminRow { action: "group.delete", resource: &format!("/groups/{rb_name}"), outcome: "applied", actor: "system", config_generation: Some(rb_gen), ..Default::default() }); } self.meter_groups(); res }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use busbar_engine::authn::Mint;
    use busbar_plugin_sdk::records::{Reply, Writer as _};

    /// Config writes re-authenticate the caller against the candidate's configured signer.
    pub(crate) struct WriteConfig {
        pub(crate) source: String,
        key: PathBuf,
    }

    impl WriteConfig {
        pub(crate) fn new(extra: &str) -> Self {
            use std::io::Write as _;
            let id = hex(&busbar_crypto::random::<16>().expect("fixture id"));
            let key = std::env::temp_dir().join(format!("admin-config-{id}.key"));
            std::fs::File::create_new(&key)
                .expect("create test key")
                .write_all(&[7; 32])
                .expect("write test key");
            let source = format!(
                "config_version: 1\nlisten: 127.0.0.1:8080\nstore: {{ module: memory }}\nproviders: {{}}\nauth:\n  chain: [keys]\n  admin_auth: [keys]\n  signing_key: {{ file: {} }}\n{extra}",
                quote(&key.to_string_lossy())
            );
            Self { source, key }
        }
    }

    impl Drop for WriteConfig {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.key);
        }
    }

    fn admin(chain: Chain, config_only: bool) -> Admin {
        let initial_chain = Arc::new(chain);
        Admin {
            node: Arc::new(
                Node::default()
                    .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("a signer")),
            ),
            chain: RwLock::new(Arc::clone(&initial_chain)),
            admin_auth_lock: tokio::sync::Mutex::new(()),
            key_write_lock: std::sync::Mutex::new(()),
            publish_lock: std::sync::Mutex::new(()),
            boot_chain: RwLock::new(initial_chain),
            boot_source: RwLock::new(String::new()),
            boot_providers: RwLock::new(String::new()),
            desired_source: RwLock::new(String::new()),
            live_providers: RwLock::new(String::new()),
            verifiers: RwLock::new(Vec::new()),
            groups: Groups::default(),
            live: RwLock::new(Arc::new(Live {
                configured: String::from(r#""planes":[]"#),
                ..Live::default()
            })),
            config_version: AtomicU64::new(0),
            providers_path: RwLock::new(PathBuf::new()),
            overlay_remerged: AtomicBool::new(!config_only),
            rebuild: None,
            validator: None,
            files: None,
            instances: Vec::new(),
            planes: Vec::new(),
            release: "1.6.0",
            config_only,
            locked: false,
            hooks_store: RwLock::new(Vec::new()),
            started_at_ms: 7,
            incarnation: None,
            node_id: Some("node_0000000000000001".into()),
            auth_modules: vec!["keys".into()],
            hook_plugins: Vec::new(),
            loaded_plugins: Vec::new(),
            grants: vec!["allowed_pools".to_owned()],
            shapes: Vec::new(),
            versions: versions::Versions::default(),
            issuer: None,
            budget: budget::Budget::default(),
            next_id: AtomicU64::new(1),
            boot_reg: std::sync::Mutex::new((None, None)),
            doc_stages: RwLock::new(Vec::new()),
            prov_stages: RwLock::new(Vec::new()),
            typed_overrides: RwLock::new(Value::Map(Vec::new())),
            overlay_base_digest: RwLock::new(String::new()),
            persisted_overlay_raw: RwLock::new(None),
            exports: None,
            retired_header: None,
            aside: Aside::default(),
        }
    }

    fn head(pairs: &[(&str, &str)]) -> Reply {
        let mut head = Reply::new();
        for (name, value) in pairs {
            head.put_pair(g::PAIR, name, value.as_bytes())
                .expect("fits");
        }
        head
    }

    fn bearer(token: &str) -> String {
        format!("Bearer {token}")
    }

    fn request(pairs: &[(&str, &str)], body: &[u8]) -> Request {
        Request {
            stream: 0,
            head: head(pairs).as_bytes().to_vec(),
            body: body.to_vec(),
            ..Request::default()
        }
    }

    fn mint(admin: &Admin, scope: Option<&str>) -> (String, String) {
        let asked = Mint {
            name: "k".into(),
            admin: scope.map(str::to_owned),
            ..Mint::default()
        };
        let (key, token) = admin.node.keys().mint(asked).expect("mints");
        (key.id, token)
    }

    #[test]
    fn only_a_key_holding_an_admin_grant_is_admitted_by_a_keys_chain() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let ((full, full_token), (_, data_token)) =
            (mint(&admin, Some("full")), mint(&admin, None));
        let judge = |token: Option<&str>| {
            let line = token.map(bearer);
            let pairs: Vec<(&str, &str)> =
                line.iter().map(|l| ("Authorization", l.as_str())).collect();
            admin.who(Records::new(head(&pairs).as_bytes()))
        };
        let who = judge(Some(full_token.as_str())).expect("admitted");
        assert_eq!(who.principal, format!("key:{full}"));
        assert_eq!(who.scope, "full");
        assert!(who.view(false, None).contains(r#""scope":"full""#));
        assert_eq!(judge(Some(data_token.as_str())), None);
        assert_eq!(judge(None), None, "no credential");
        assert_eq!(judge(Some("bbk_not.a.signed.key")), None);
        assert_eq!(judge(Some("not-the-operator-token")), None);
    }

    #[test]
    fn a_read_only_caller_is_refused_every_write() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let who = Who {
            principal: "key:vk_1".into(),
            kind: "key",
            id: "vk_1".into(),
            scope: "read-only".into(),
            verbs: None,
            roles: Vec::new(),
        };
        let post = request(&[], b"{}");
        assert_eq!(admin.route(&who, "POST", "/keys", &post).status, 403);
        assert_eq!(
            admin.route(&who, "GET", "/keys", &request(&[], b"")).status,
            200
        );
    }

    #[test]
    fn info_states_the_overlay_warning_only_under_config_only() {
        assert!(admin(Chain::default(), true)
            .info()
            .contains(r#""code":"overlay_ignored""#));
        let info = admin(Chain::default(), false).info();
        assert!(info.contains(r#""warnings":[]"#), "{info}");
        assert!(
            info.contains(r#""readiness":{"ready":true,"reasons":[]}"#),
            "{info}"
        );
    }

    #[test]
    fn the_admin_chain_is_replaced_only_when_it_keeps_the_caller() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, token) = mint(&admin, Some("full"));
        let line = bearer(&token);
        let who = admin
            .who(Records::new(head(&[("Authorization", &line)]).as_bytes()))
            .expect("admitted");
        let put = |body: &[u8], if_match: Option<&str>| {
            let mut pairs = vec![("Authorization", line.as_str())];
            pairs.extend(if_match.map(|tag| ("If-Match", tag)));
            let req = request(&pairs, body);
            rt.block_on(admin.config_write(&who, "PUT", "/admin-auth", &req))
                .expect("handled by config_write")
        };
        let read = admin.route(&who, "GET", "/admin-auth", &request(&[], b""));
        assert_eq!(
            &*read.body,
            r#"{"configured":true,"modules":["keys"],"default":false}"#
        );
        assert_eq!(read.etag.as_deref(), Some(admin.etag().as_str()));
        let empty = put(br#"{"admin_auth":[]}"#, None);
        assert_eq!(empty.status, 409);
        let unknown = put(br#"{"admin_auth":["corp"]}"#, None);
        assert_eq!(unknown.refusal.map(|r| r.0), Some("unknown_module"));
        let stale = put(br#"{"admin_auth":["keys"]}"#, Some("\"dep_x.9\""));
        assert_eq!(stale.refusal.map(|r| r.0), Some("stale_if_match"));
        let tag = admin.etag();
        let no_store = put(br#"{"admin_auth":["keys"]}"#, Some(tag.as_str()));
        assert_eq!(no_store.status, 503, "{}", no_store.body);
    }

    #[test]
    fn a_refusal_is_rc1s_envelope_with_its_reason() {
        let refused = Answer::refuse(409, "stale_if_match", "If-Match \"a\" is stale");
        let body = refusal(&refused, "r_1");
        assert_eq!(
            body,
            r#"{"code":"BUSBAR-8106","error":{"code":"version_conflict","reason":"stale_if_match","message":"If-Match \"a\" is stale","request_id":"r_1","retryable":false,"details":{}}}"#
        );
        assert!(refusal(&Answer::new(404, ""), "r_2").contains(r#""code":"BUSBAR-8101""#));
        assert!(refusal(&Answer::refuse(409, "bound_keys", "m"), "r_3")
            .contains(r#""code":"BUSBAR-8107""#));
    }

    #[test]
    fn text_is_quoted_as_json() {
        assert_eq!(quote("a\"b\\c\n"), r#""a\"b\\c\n""#);
    }

    #[test]
    fn all_key_mutations_are_audited() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (key, token) = mint(&admin, Some("full"));
        let line = bearer(&token);
        let who = admin
            .who(Records::new(head(&[("Authorization", &line)]).as_bytes()))
            .expect("admitted");
        let created = admin.route(&who, "POST", "/keys", &request(&[], br#"{"name":"t"}"#));
        assert_eq!(created.status, 201);
        let id = object(created.body.as_bytes())
            .and_then(|d| d.get("id").and_then(Value::as_str).map(str::to_owned))
            .expect("id");
        assert_eq!(
            admin
                .route(
                    &who,
                    "PATCH",
                    &format!("/keys/{id}"),
                    &request(&[], br#"{"enabled":false}"#)
                )
                .status,
            200
        );
        assert_eq!(
            admin
                .route(
                    &who,
                    "POST",
                    &format!("/keys/{id}/rotate"),
                    &request(&[], b"")
                )
                .status,
            200
        );
        assert_eq!(
            admin
                .route(
                    &who,
                    "POST",
                    &format!("/keys/{id}/revoke"),
                    &request(&[], b"")
                )
                .status,
            200
        );
        assert_eq!(
            admin
                .route(&who, "DELETE", &format!("/keys/{id}"), &request(&[], b""))
                .status,
            204
        );
        let audit = admin.route(&who, "GET", "/audit", &request(&[], b""));
        for action in [
            r#""action":"key.create""#,
            r#""action":"key.patch""#,
            r#""action":"key.rotate""#,
            r#""action":"key.revoke""#,
            r#""action":"key.delete""#,
        ] {
            assert!(
                audit.body.contains(action),
                "expected {action} in audit log: {}",
                audit.body
            );
        }
        let _ = key;
    }

    struct ClockPin;
    impl Drop for ClockPin {
        fn drop(&mut self) {
            TEST_NOW_SECS.with(|c| c.set(None));
        }
    }

    #[test]
    fn outer_permission_and_budget_refusals_audit_key_mutations() {
        #[derive(Default)]
        struct Capture {
            status: u32,
            body: Vec<u8>,
        }
        impl Respond for Capture {
            fn emit(&mut self, _: u32, _: u32, parts: &[&[u8]]) -> Result<(), String> {
                if let Some(first) = parts.first() {
                    for rec in Records::new(first).flatten() {
                        if rec.tag == g::H_STATUS {
                            if let Ok(s) = rec.pod::<busbar_plugin_sdk::records::U32Rec>() {
                                self.status = s.value;
                            }
                        }
                    }
                }
                if let Some(body) = parts.get(1) {
                    self.body.extend_from_slice(body);
                }
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
        }

        let rt = busbar_host::rt::current_thread().expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, ro_token) = mint(&admin, Some("read-only"));
        let (_, full_token) = mint(&admin, Some("full"));
        let call = |method: &str, path: &str, tok: &str, body: &[u8]| -> Capture {
            let mut h = Reply::new();
            h.put_text(g::H_METHOD, method).expect("m");
            h.put_text(g::H_PATH, path).expect("p");
            h.put_pair(g::PAIR, "Authorization", bearer(tok).as_bytes())
                .expect("a");
            let req = Request {
                stream: 0,
                head: h.as_bytes().to_vec(),
                body: body.to_vec(),
                ..Request::default()
            };
            let mut cap = Capture::default();
            rt.block_on(admin.serve(&req, &mut cap));
            cap
        };

        TEST_NOW_SECS.with(|c| c.set(Some(1_700_000_000)));
        let _clock_pin = ClockPin;

        // 1) Read-only caller rejected by the outer permission gate -> 403 and audited once per window as admin.forbidden.
        let r403 = call("POST", "/api/v1/admin/keys", &ro_token, br#"{"name":"x"}"#);
        assert_eq!(r403.status, 403);
        let r403_dup = call("POST", "/api/v1/admin/keys", &ro_token, br#"{"name":"y"}"#);
        assert_eq!(r403_dup.status, 403);
        let audit_after_403 = admin
            .node
            .ledger()
            .audit("action=admin.forbidden")
            .expect("audit");
        assert_eq!(
            audit_after_403.matches(r#""outcome":"rejected""#).count(),
            1,
            "repeated 403 key refusals in the same window must be rate-limited: {audit_after_403}"
        );

        // 1b) A read-only caller refused a non-key mutation is audited once per window as `admin.forbidden`.
        let (_, ro2_token) = mint(&admin, Some("read-only"));
        for body in [&br#"{}"#[..], b"[]"] {
            let refused = call("POST", "/api/v1/admin/trust", &ro2_token, body);
            assert_eq!(refused.status, 403);
        }
        let forbidden = admin
            .node
            .ledger()
            .audit("action=admin.forbidden&resource=/trust")
            .expect("audit");
        assert_eq!(
            forbidden.matches(r#""outcome":"rejected""#).count(),
            1,
            "a refused non-key admin mutation must be audited once per window: {forbidden}"
        );

        // 2) Full caller exhausts Crud mutation budget (60/min) -> 429 and audited once per window as rejected key.delete.
        for _ in 0..60 {
            let r = call("DELETE", "/api/v1/admin/keys/missing", &full_token, b"");
            assert_eq!(r.status, 404);
        }
        let r429 = call("DELETE", "/api/v1/admin/keys/k_over", &full_token, b"");
        assert_eq!(r429.status, 429);
        let r429_dup = call("DELETE", "/api/v1/admin/keys/k_over2", &full_token, b"");
        assert_eq!(r429_dup.status, 429);
        let audit_after_429 = admin
            .node
            .ledger()
            .audit("action=key.delete&resource=key:k_over")
            .expect("audit");
        assert!(
            audit_after_429.contains(r#""outcome":"rejected""#),
            "{audit_after_429}"
        );
        let audit_after_429_dup = admin
            .node
            .ledger()
            .audit("action=key.delete&resource=key:k_over2")
            .expect("audit");
        assert!(
            !audit_after_429_dup.contains(r#""outcome":"rejected""#),
            "repeated 429 key refusals in the same window must be rate-limited: {audit_after_429_dup}"
        );
    }

    #[test]
    fn mint_honors_idempotency_key_and_root_clear_guards_lockout() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (store, _held) = crate::issuer::shared_tests::fixture::store("mint-idemp-r4");
        let settled = busbar_config::load::read(
            "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n",
        )
        .expect("settled");
        let node = Arc::new(
            Node::default()
                .storing(Some(Arc::clone(&store)))
                .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer")),
        );
        let admin = Admin::new(node, Chain(vec![Link::Keys]), &settled, "1.6.0", false);
        let (full_key, full_tok) = mint(&admin, Some("full"));
        let who = Who {
            principal: format!("key:{full_key}"),
            kind: "key",
            id: full_key.clone(),
            scope: "full".into(),
            verbs: None,
            roles: Vec::new(),
        };
        let req1 = request(&[("Idempotency-Key", "mint-idem-r4-1")], br#"{"name":"a"}"#);
        let r1 = admin.route(&who, "POST", "/keys", &req1);
        assert_eq!(r1.status, 201);
        let r2 = admin.route(&who, "POST", "/keys", &req1);
        assert_eq!(r2.status, 201);
        assert_eq!(
            r2.body, r1.body,
            "replayed mint must return identical credential"
        );
        assert!(
            r2.fields
                .iter()
                .any(|(k, v)| *k == "idempotent-replayed" && v == "true"),
            "replay must set idempotent-replayed header: {:?}",
            r2.fields
        );
        assert_eq!(
            admin.node.keys().list().len(),
            2,
            "replay must not mint a second key"
        );

        let req_diff = request(&[("Idempotency-Key", "mint-idem-r4-1")], br#"{"name":"b"}"#);
        let r_diff = admin.route(&who, "POST", "/keys", &req_diff);
        assert_eq!(
            r_diff.status, 409,
            "different body with same key must conflict"
        );
        assert_eq!(admin.node.keys().list().len(), 2);

        let req_bad = request(&[("Idempotency-Key", "bad key!")], br#"{"name":"c"}"#);
        let r_bad = admin.route(&who, "POST", "/keys", &req_bad);
        assert_eq!(
            r_bad.status, 400,
            "malformed Idempotency-Key must be rejected"
        );

        // DELETE /overlay/root must refuse with 409 lockout_self if restoring boot_chain would drop caller's full scope.
        let locked_admin = admin;
        *wlock(&locked_admin.boot_chain) = Arc::new(Chain(vec![]));
        let mut h = Reply::new();
        h.put_text(g::H_METHOD, "DELETE").expect("m");
        h.put_text(g::H_PATH, "/api/v1/admin/overlay/root")
            .expect("p");
        h.put_pair(g::PAIR, "Authorization", bearer(&full_tok).as_bytes())
            .expect("a");
        let clear_req = Request {
            stream: 0,
            head: h.as_bytes().to_vec(),
            body: Vec::new(),
            ..Request::default()
        };
        let cleared = rt
            .block_on(locked_admin.config_write(&who, "DELETE", "/overlay/root", &clear_req))
            .expect("config_write");
        assert_eq!(
            cleared.status, 409,
            "root overlay clear must refuse self-lockout: {cleared:?}"
        );
        assert_eq!(
            cleared.refusal.as_deref().map(|(r, _)| *r),
            Some("lockout_self")
        );
        assert_eq!(
            locked_admin.chain().0.len(),
            1,
            "live chain must stay intact on lockout refusal"
        );

        // A definite refusal (no signing key) releases Idempotency-Key so retry succeeds once configured.
        let (r5_store, _r5_held) =
            crate::issuer::shared_tests::fixture::store("mint-idemp-r5-nosign");
        let r5_node = Arc::new(
            Node::default()
                .storing(Some(Arc::clone(&r5_store)))
                .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer")),
        );
        let r5_admin = Admin::new(r5_node, Chain(vec![Link::Keys]), &settled, "1.6.0", false);
        r5_admin.node.keys().resign(None);
        let req_ns = request(
            &[("Idempotency-Key", "mint-idem-r5-nosign")],
            br#"{"name":"ns"}"#,
        );
        assert_eq!(r5_admin.route(&who, "POST", "/keys", &req_ns).status, 409);
        r5_admin.node.keys().resign(Some(
            busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("s"),
        ));
        assert_eq!(
            r5_admin.route(&who, "POST", "/keys", &req_ns).status,
            201,
            "a definite refusal must release the Idempotency-Key reservation"
        );

        // Clearing an already-empty /overlay/root is a no-op (changed:false, version/ETag unchanged).
        let gen_before = r5_admin.groups.generation();
        let etag_before = r5_admin.etag();
        let noop = rt
            .block_on(r5_admin.config_write(&who, "DELETE", "/overlay/root", &clear_req))
            .expect("noop clear");
        assert_eq!(noop.status, 200);
        assert!(
            noop.body.contains(r#""changed":false"#),
            "empty root overlay clear must report changed:false: {}",
            noop.body
        );
        assert_eq!(r5_admin.groups.generation(), gen_before);
        assert_eq!(r5_admin.etag(), etag_before);
    }

    #[test]
    fn external_idp_admin_scope_requires_role_binding_and_respects_max_admin_scope() {
        let keys = busbar_engine::Keys::default();
        let make = |roles: &[&str]| {
            Outcome::Verified(Principal::Identity {
                provider: "corp".into(),
                subject: "alice".into(),
                operator: false,
                roles: roles.iter().map(|r| (*r).to_owned()).collect(),
                replay: None,
                facts: Default::default(),
            })
        };
        let empty = Live::default();
        assert!(
            Who::of(make(&["viewer"]), &keys, &empty).is_none(),
            "external IdP with zero admin_scope role bindings must be refused"
        );
        let holds = busbar_engine::directory::HoldSet::default();
        holds.hold("corp", "alice");
        let capped = Live {
            admin_bindings: vec![
                ("corp".into(), "viewer".into(), "read-only".into()),
                ("corp".into(), "admin".into(), "full".into()),
            ],
            idp_max_scope: vec![("corp".into(), "read-only".into())],
            ..Live::default()
        };
        assert!(
            Who::of_with(make(&["admin"]), &keys, &capped, Some(&holds)).is_none(),
            "held external IdP subject must be refused admin access"
        );
        let capped = Live {
            admin_bindings: vec![
                ("corp".into(), "viewer".into(), "read-only".into()),
                ("corp".into(), "admin".into(), "full".into()),
            ],
            idp_max_scope: vec![("corp".into(), "read-only".into())],
            ..Live::default()
        };
        assert!(Who::of(make(&["unbound"]), &keys, &capped).is_none());
        assert_eq!(
            Who::of(make(&["viewer"]), &keys, &capped)
                .expect("viewer admitted")
                .scope,
            "read-only"
        );
        assert_eq!(
            Who::of(make(&["admin"]), &keys, &capped)
                .expect("capped admin")
                .scope,
            "read-only"
        );
        let full = Live {
            idp_max_scope: vec![("corp".into(), "full".into())],
            ..capped
        };
        assert_eq!(
            Who::of(make(&["admin"]), &keys, &full)
                .expect("full admin")
                .scope,
            "full"
        );
    }

    #[test]
    fn require_if_match_enforces_428_and_reports_in_whoami() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        Arc::make_mut(&mut *wlock(&admin.live)).require_if_match = true;
        let req_head = Reply::new();
        let err = admin
            .precondition(Records::new(req_head.as_bytes()))
            .expect_err("missing If-Match must return 428");
        assert_eq!(err.status, 428);
        let who = Who {
            principal: "op".into(),
            kind: "operator",
            id: "admin-tokens".into(),
            scope: "full".into(),
            verbs: None,
            roles: Vec::new(),
        };
        assert!(who.view(true, None).contains(r#""require_if_match":true"#));
    }

    #[test]
    fn builtin_metrics_renders_prometheus_openmetrics_and_json() {
        let fam = vec![busbar_engine::metrics::Family {
            name: "busbar_test_requests_total".into(),
            help: "Test counter".into(),
            kind: busbar_plugin_sdk::export::FAMILY_COUNTER,
            samples: vec![busbar_engine::metrics::Sample {
                role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                bound: f64::NAN,
                value: 42.0,
                labels: vec![("pool".into(), "fast".into())],
            }],
        }];
        let (ct_prom, body_prom) = render_builtin_metrics(&fam, MetricsRepr::PlainText);
        assert!(std::str::from_utf8(ct_prom).unwrap().contains("0.0.4"));
        assert!(body_prom.contains("busbar_test_requests_total{pool=\"fast\"} 42"));
        let (ct_om, body_om) = render_builtin_metrics(&fam, MetricsRepr::OpenMetrics);
        assert!(std::str::from_utf8(ct_om)
            .unwrap()
            .contains("openmetrics-text"));
        assert!(body_om.ends_with("# EOF\n"));
        let (ct_json, body_json) = render_builtin_metrics(&fam, MetricsRepr::Json);
        assert_eq!(ct_json, JSON);
        assert!(body_json.contains(r#""name":"busbar_test_requests_total""#));
    }

    #[test]
    fn wave_c1_admin_endpoints_reflect_real_state_deltas() {
        let mut admin = admin(Chain(vec![Link::Keys]), false);
        admin.incarnation = Some("0123456789abcdef0123456789abcdef".into());
        admin.versions.record(0, "system", "boot");
        let (full_key, _) = mint(&admin, Some("full"));
        let denied_who = Who {
            principal: format!("key:{full_key}"),
            kind: "key",
            id: full_key.clone(),
            scope: "full".into(),
            verbs: Some(Vec::new()),
            roles: Vec::new(),
        };
        assert!(
            !denied_who.permits("GET", "/trust"),
            "explicit empty admin_verbs must deny all routes"
        );
        assert!(denied_who
            .view(false, None)
            .contains(r#""verbs_all":false"#));
        let who = Who {
            verbs: None,
            ..denied_who
        };
        assert!(
            who.permits("GET", "/trust"),
            "unrestricted admin_verbs (None) must allow all verbs of scope"
        );
        assert!(who.view(false, None).contains(r#""verbs_all":true"#));

        // 1) /info carries real config_digest, node_id, engine_identity proof, and readiness invariant.
        let info_ready = admin.route(&who, "GET", "/info", &Request::default());
        assert_eq!(info_ready.status, 200);
        assert!(
            !info_ready.body.contains(r#""config_digest":null"#),
            "config_digest must be real SHA-256 hex: {}",
            info_ready.body
        );
        assert!(
            info_ready
                .body
                .contains(r#""engine_identity":{"identity":"#),
            "engine_identity proof must be signed when auth.signing_key is present: {}",
            info_ready.body
        );
        assert!(
            info_ready
                .body
                .contains(r#""readiness":{"ready":true,"reasons":[]}"#),
            "ready node must have empty reasons: {}",
            info_ready.body
        );

        // 2) POST /auth/cache/flush returns 200 and preserves replay protection.
        assert_eq!(
            admin.node.keys().claim_replay("admin:op", b"nonce-1", 60),
            Some(true)
        );
        assert_eq!(
            admin.node.keys().claim_replay("admin:op", b"nonce-1", 60),
            Some(false)
        );
        let flushed = admin.route(&who, "POST", "/auth/cache/flush", &request(&[], br#"{}"#));
        assert_eq!(flushed.status, 200);
        assert_eq!(
            admin.node.keys().claim_replay("admin:op", b"nonce-1", 60),
            Some(false),
            "POST /auth/cache/flush must never clear replay protection"
        );
        let flush_rows = admin.node.ledger().audit("action=auth.cache_flush");
        assert!(
            flush_rows
                .expect("audit")
                .contains(r#""outcome":"applied""#),
            "POST /auth/cache/flush must write its audit row"
        );

        // 3) POST /plugins/reload & /plugins/rollback return honest 501 (never fake 200).
        assert_eq!(
            admin
                .route(&who, "POST", "/plugins/reload", &request(&[], br#"{}"#))
                .status,
            501
        );
        assert_eq!(
            admin
                .route(&who, "POST", "/plugins/rollback", &request(&[], br#"{}"#))
                .status,
            501
        );

        // 4) GET /config/diff computes real hook delta between versions.
        admin.versions.record_with(
            1,
            "op",
            "add hook",
            vec![("h1".into(), Value::Map(Vec::new()))],
            vec!["h1".into()],
        );
        let mut h = Reply::new();
        h.put_text(g::H_METHOD, "GET").expect("m");
        h.put_text(g::H_PATH, "/api/v1/admin/config/diff?from=0&to=1")
            .expect("p");
        let diff_req = Request {
            head: h.as_bytes().to_vec(),
            ..Request::default()
        };
        let diff = admin.route(&who, "GET", "/config/diff", &diff_req);
        assert_eq!(diff.status, 200);
        assert!(
            diff.body.contains(r#""added":["h1"]"#),
            "config diff must report added hook: {}",
            diff.body
        );

        // 5) GET /keys/{id} returns ETag and PATCH rejects stale If-Match with 409.
        let key_get = admin.route(
            &who,
            "GET",
            &format!("/keys/{full_key}"),
            &Request::default(),
        );
        assert_eq!(key_get.status, 200);
        assert!(key_get.etag.is_some(), "GET /keys/{{id}} must carry ETag");
        let stale_patch = admin.route(
            &who,
            "PATCH",
            &format!("/keys/{full_key}"),
            &request(&[("If-Match", "\"stale\"")], br#"{"enabled":true}"#),
        );
        assert_eq!(stale_patch.status, 409);

        // 6) POST /restart with confirm:true flips node readiness to ready:false with reasons:["draining"].
        let restarted = admin.route(
            &who,
            "POST",
            "/restart",
            &request(&[], br#"{"confirm":true}"#),
        );
        assert_eq!(restarted.status, 202);
        let restart_rows = admin.node.ledger().audit("action=admin.restart");
        assert!(
            restart_rows
                .expect("audit")
                .contains(r#""outcome":"applied""#),
            "POST /restart must write its audit row before the node stops"
        );
        let info_draining = admin.route(&who, "GET", "/info", &Request::default());
        assert!(
            info_draining.body.contains(
                r#""readiness":{"ready":false,"reasons":[{"code":"BUSBAR-9027","since_ms":"#
            ),
            "draining node must report ready:false with draining reason: {}",
            info_draining.body
        );
    }

    struct MetricsCapture {
        head: Vec<u8>,
        body: Vec<u8>,
        cut: bool,
    }

    impl Respond for MetricsCapture {
        fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
            use busbar_plugin_sdk::transport as t;
            let mut idx = 0;
            if pieces & t::E_HEAD != 0 {
                if let Some(p) = parts.get(idx) {
                    self.head.extend_from_slice(p);
                }
                idx += 1;
            }
            if pieces & t::E_BODY != 0 {
                if let Some(p) = parts.get(idx) {
                    self.body.extend_from_slice(p);
                }
            }
            Ok(())
        }

        async fn flush(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn cut(&mut self) {
            self.cut = true;
        }
    }

    fn gunzip_for_test(gz: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(gz), &mut out)
            .expect("a whole gzip member");
        out
    }

    #[test]
    fn fix1_gzip_metrics_body_is_smaller_than_the_plain_one() {
        let body = b"busbar_requests_total 1\n".repeat(3_000);
        let AdminAction::Metrics { payload, .. } = pack_metrics(b"text/plain", body.clone(), true)
        else {
            panic!("a metrics answer");
        };
        let mut plain = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(payload.as_slice()),
            &mut plain,
        )
        .expect("a whole gzip member");
        assert_eq!(plain, body);
        assert!(
            payload.len() < body.len() / 4,
            "{} bytes for {} plain",
            payload.len(),
            body.len()
        );
    }

    #[test]
    fn fix1_json_metrics_name_sums_label_quantiles_and_stay_parseable() {
        use busbar_plugin_sdk::export as x;
        let sample = |role, bound, value| busbar_engine::metrics::Sample {
            role,
            bound,
            value,
            labels: vec![("pool".into(), "fast".into())],
        };
        let fams = vec![
            busbar_engine::metrics::Family {
                name: "busbar_wait_seconds".into(),
                help: "Wait".into(),
                kind: x::FAMILY_SUMMARY,
                samples: vec![
                    sample(x::SAMPLE_QUANTILE, 0.5, 2.0),
                    sample(x::SAMPLE_SUM, f64::NAN, 9.0),
                    sample(x::SAMPLE_COUNT, f64::NAN, 3.0),
                ],
            },
            busbar_engine::metrics::Family {
                name: "busbar_edge".into(),
                help: "Edge".into(),
                kind: x::FAMILY_GAUGE,
                samples: vec![sample(x::SAMPLE_VALUE, f64::NAN, f64::NAN)],
            },
        ];
        let (_, body) = render_builtin_metrics(&fams, MetricsRepr::Json);
        let doc = busbar_plugin_sdk::json::parse_value(body.as_bytes()).expect("valid JSON");
        let of = &doc["families"][0]["series"];
        assert_eq!(of[0]["labels"]["quantile"].as_str(), Some("0.5"), "{body}");
        assert_eq!(of[0]["labels"]["pool"].as_str(), Some("fast"), "{body}");
        assert_eq!(of[1]["name"].as_str(), Some("busbar_wait_seconds_sum"));
        assert_eq!(of[2]["name"].as_str(), Some("busbar_wait_seconds_count"));
        assert_eq!(of[2]["value"].as_f64(), Some(3.0));
        let edge = &doc["families"][1]["series"][0];
        assert!(edge["value"].is_null() && edge.get("value").is_some());
    }

    #[test]
    fn metrics_accept_q_negotiation_and_gzip_encoding_parse() {
        let neg = |accept: Option<&str>| match negotiate_metrics(accept) {
            MetricsRepr::PlainText => "text",
            MetricsRepr::OpenMetrics => "om",
            MetricsRepr::Json => "json",
        };
        for (accept, want) in [
            (
                "text/plain;version=0.0.4;q=0.5, application/openmetrics-text;version=1.0.0;q=0.9",
                "om",
            ),
            (
                "application/openmetrics-text;version=1.0.0,application/openmetrics-text;version=0.0.1;q=0.75,text/plain;version=0.0.4;q=0.5,*/*;q=0.1",
                "om",
            ),
            (
                "application/openmetrics-text;version=1.0.0;q=0.1, text/plain;q=0.9",
                "text",
            ),
            (
                "application/openmetrics-text;version=1.0.0;q=0, text/plain;q=0.5",
                "text",
            ),
            (
                "application/openmetrics-text;version=2.0.0;q=1.0, text/plain;q=0.5",
                "text",
            ),
            (
                "application/openmetrics-text;version=2.0.0;q=1.0, application/openmetrics-text;version=1.0.0;q=0.6, text/plain;q=0.4",
                "om",
            ),
            ("application/openmetrics-text; Q=0.8, text/plain; Q=0.2", "om"),
            ("application/json;q=0.9, text/plain;q=0.5", "json"),
            ("*/*", "text"),
            ("application/json;q=0.5, */*", "text"),
            ("application/openmetrics-text, */*;q=0.1", "om"),
            ("application/openmetrics-text, */*", "om"),
            ("text/plain;q=0, */*;q=0.8", "om"),
            (
                "text/plain;q=0, application/openmetrics-text;q=0.8, */*;q=0.9",
                "json",
            ),
            (
                "text/plain;version=9;q=1, application/openmetrics-text;q=0.9",
                "om",
            ),
            ("application/*;q=0.9, text/plain;q=0.5", "om"),
        ] {
            assert_eq!(neg(Some(accept)), want, "{accept}");
        }
        assert_eq!(neg(None), "text");

        for (enc, want) in [
            ("gzip", true),
            ("deflate, gzip;q=0.8", true),
            ("GZIP; Q=0.5", true),
            ("x-gzip", true),
            ("identity;q=0, *;q=1", true),
            ("gzip;q=0", false),
            ("gzip;q=0, *", false),
            ("*;q=0", false),
            ("br, deflate", false),
        ] {
            assert_eq!(accepts_gzip(Some(enc)), want, "{enc}");
        }
        assert!(!accepts_gzip(None));
    }

    #[test]
    fn text_to_openmetrics_enforces_abnf_and_gzip_round_trips() {
        let prom = concat!(
            "# arbitrary comment should be stripped\r\n",
            "# HELP busbar_billing_truncated_total Units \"truncated\" by plane\r\n",
            "# TYPE busbar_billing_truncated_total counter\r\n",
            "busbar_billing_truncated_total 0\r\n",
            "\r\n",
            "# HELP work_items Already \\\"escaped\\\" and \"raw\"\n",
            "# TYPE work_items counter\n",
            "work_items{source=\"a\"} 2\n",
            "\n",
            "# HELP busbar_misc Misc metric\n",
            "# TYPE busbar_misc untyped\n",
            "busbar_misc 1\n",
            "\n",
            "  # indented comment\n",
            "# TYPE jobs_created counter\n",
            "  jobs_created 1\n",
        );
        let om = text_to_openmetrics(prom);
        assert!(!om.contains('\r'), "must be LF-only: {om:?}");
        assert!(!om.contains("\n\n"), "must contain no blank lines: {om:?}");
        assert!(
            !om.contains("arbitrary comment"),
            "non-metadata comments forbidden in OM 1.0: {om:?}"
        );
        assert!(om.contains("# HELP busbar_billing_truncated Units \\\"truncated\\\" by plane\n"));
        assert!(om.contains("# TYPE busbar_billing_truncated counter\n"));
        assert!(om.contains("busbar_billing_truncated_total 0\n"));
        assert!(om.contains("# HELP work_items Already \\\"escaped\\\" and \\\"raw\\\"\n"));
        assert!(om.contains("# TYPE work_items counter\n"));
        assert!(om.contains("work_items_total{source=\"a\"} 2\n"));
        assert!(om.contains("# TYPE busbar_misc unknown\n"));
        assert!(om.contains("# TYPE jobs_created counter\njobs_created_total 1\n"));
        assert!(!om.contains("indented"));
        assert!(om.ends_with("# EOF\n"));
        assert_eq!(text_to_openmetrics(""), "# EOF\n");

        // Built-in renderer must format non-finite floats per OpenMetrics ABNF (+Inf/-Inf/NaN).
        let counter = |name: &str, value: f64| busbar_engine::metrics::Family {
            name: name.into(),
            help: "Requests".into(),
            kind: busbar_plugin_sdk::export::FAMILY_COUNTER,
            samples: vec![busbar_engine::metrics::Sample {
                role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                bound: f64::NAN,
                value,
                labels: Vec::new(),
            }],
        };
        let fams = vec![
            counter("busbar_requests_total", 3.0),
            counter("busbar_jobs", 1.0),
            busbar_engine::metrics::Family {
                name: "busbar_edge_gauge".into(),
                help: "Edge \"values\"".into(),
                kind: busbar_plugin_sdk::export::FAMILY_GAUGE,
                samples: vec![
                    busbar_engine::metrics::Sample {
                        role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                        bound: f64::NAN,
                        value: f64::INFINITY,
                        labels: vec![("k".into(), "pos".into())],
                    },
                    busbar_engine::metrics::Sample {
                        role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                        bound: f64::NAN,
                        value: f64::NEG_INFINITY,
                        labels: vec![("k".into(), "neg".into())],
                    },
                    busbar_engine::metrics::Sample {
                        role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                        bound: f64::NAN,
                        value: f64::NAN,
                        labels: vec![("k".into(), "nan".into())],
                    },
                ],
            },
        ];
        let (ct, body) = render_builtin_metrics(&fams, MetricsRepr::OpenMetrics);
        assert_eq!(ct, OPENMETRICS_CT);
        assert!(body.contains("# HELP busbar_edge_gauge Edge \\\"values\\\"\n"));
        assert!(body.contains("busbar_edge_gauge{k=\"pos\"} +Inf\n"));
        assert!(body.contains("busbar_edge_gauge{k=\"neg\"} -Inf\n"));
        assert!(body.contains("busbar_edge_gauge{k=\"nan\"} NaN\n"));
        assert!(body.contains("# HELP busbar_requests Requests\n# TYPE busbar_requests counter\n"));
        assert!(body.contains("\nbusbar_requests_total 3\n"));
        assert!(body.contains("# TYPE busbar_jobs counter\nbusbar_jobs_total 1\n"));
        assert!(!body.contains("untyped"));
        assert!(body.ends_with("# EOF\n"));

        // Verify RFC 1952 gzip round-trip for empty, small, and multi-chunk (>64 KiB) payloads.
        let round = |plain: &[u8]| gunzip_for_test(&gzip_fast(plain).expect("gzips"));
        assert_eq!(round(b""), b"");
        assert_eq!(round(om.as_bytes()), om.as_bytes());
        let big = vec![b'x'; 70_000];
        assert_eq!(round(&big), big);
    }

    #[test]
    fn serve_metrics_negotiates_openmetrics_and_gzip_end_to_end() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, token) = mint(&admin, Some("full"));
        let auth = bearer(&token);
        let rt = busbar_host::rt::current_thread().expect("test rt");

        let mut h = Reply::new();
        h.put_text(g::H_METHOD, "GET").expect("m");
        h.put_text(g::H_PATH, "/metrics").expect("p");
        h.put_pair(g::PAIR, "Authorization", auth.as_bytes())
            .expect("a");
        h.put_pair(
            g::PAIR,
            "Accept",
            b"text/plain;version=0.0.4;q=0.5, application/openmetrics-text;version=1.0.0;q=0.9",
        )
        .expect("acc");
        h.put_pair(g::PAIR, "Accept-Encoding", b"deflate, gzip;q=0.8")
            .expect("ae");
        let req = Request {
            head: h.as_bytes().to_vec(),
            ..Request::default()
        };
        let mut cap = MetricsCapture {
            head: Vec::new(),
            body: Vec::new(),
            cut: false,
        };
        rt.block_on(admin.serve(&req, &mut cap));
        assert!(!cap.cut, "response must not be cut");
        let recs = Records::new(&cap.head);
        assert_eq!(
            header(recs, "content-type").map(str::as_bytes),
            Some(OPENMETRICS_CT)
        );
        assert_eq!(header(recs, "content-encoding"), Some("gzip"));
        assert_eq!(header(recs, "vary"), Some("Accept, Accept-Encoding"));
        assert_eq!(
            header(recs, "content-length"),
            Some(cap.body.len().to_string().as_str())
        );
        let plain = gunzip_for_test(&cap.body);
        let text = std::str::from_utf8(&plain).expect("valid UTF-8");
        assert!(!text.is_empty());
        assert!(!text.contains('\r'));
        assert!(!text.contains("\n\n"));
        assert!(text.ends_with("# EOF\n"));
    }

    #[derive(Default)]
    pub(crate) struct TestCapture {
        pub(crate) status: u32,
        pub(crate) body: Vec<u8>,
    }
    impl Respond for TestCapture {
        fn emit(&mut self, _: u32, _: u32, parts: &[&[u8]]) -> Result<(), String> {
            if let Some(first) = parts.first() {
                for rec in Records::new(first).flatten() {
                    if rec.tag == g::H_STATUS {
                        if let Ok(s) = rec.pod::<busbar_plugin_sdk::records::U32Rec>() {
                            self.status = s.value;
                        }
                    }
                }
            }
            if let Some(body) = parts.get(1) {
                self.body.extend_from_slice(body);
            }
            Ok(())
        }
        async fn flush(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn cut(&mut self) {}
    }

    pub(crate) fn test_call(
        admin: &Admin,
        rt: &tokio::runtime::Runtime,
        tok: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (u32, String) {
        let mut h = Reply::new();
        h.put_text(g::H_METHOD, method).expect("m");
        h.put_text(g::H_PATH, path).expect("p");
        h.put_pair(g::PAIR, "Authorization", bearer(tok).as_bytes())
            .expect("a");
        let req = Request {
            stream: 0,
            head: h.as_bytes().to_vec(),
            body: body.to_vec(),
            ..Request::default()
        };
        let mut cap = TestCapture::default();
        rt.block_on(admin.serve(&req, &mut cap));
        (cap.status, String::from_utf8_lossy(&cap.body).into_owned())
    }

    #[test]
    fn ledger_migration_reconciliation_and_totals_serve_openapi_shapes() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, ro_tok) = mint(&admin, Some("read-only"));
        let call = |path: &str| test_call(&admin, &rt, &ro_tok, "GET", path, b"");
        let (st, body) = call("/api/v1/admin/ledger/migration");
        assert_eq!(st, 200, "{body}");
        assert!(body.contains(r#""migrated":false"#), "{body}");
        assert!(body.contains(r#""marker":null"#), "{body}");

        let (st, body) = call("/api/v1/admin/ledger/reconciliation");
        assert_eq!(st, 200, "{body}");
        assert!(body.contains(r#""holds":true"#), "{body}");
        assert!(body.contains(r#""discrepancies":[]"#), "{body}");

        let (st, body) = call("/api/v1/admin/ledger/totals");
        assert_eq!(st, 200, "{body}");
        assert!(body.contains(r#""rows":[]"#), "{body}");
        assert!(body.contains(r#""refused":[]"#), "{body}");
    }

    #[test]
    fn keys_groups_and_versions_honor_limit_and_cursor_pagination() {
        use busbar_plugin_sdk::json;
        let rt = busbar_host::rt::current_thread().expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, full_tok) = mint(&admin, Some("full"));
        for _ in 0..3 {
            let _ = mint(&admin, None);
        }
        let call = |method: &str, path: &str, body: &[u8]| {
            test_call(&admin, &rt, &full_tok, method, path, body)
        };
        for name in ["g1", "g2", "g3"] {
            let (st, b) = call(
                "POST",
                "/api/v1/admin/groups",
                format!(r#"{{"name":"{name}","config":{{}}}}"#).as_bytes(),
            );
            assert_eq!(st, 201, "{b}");
        }
        for path in [
            "/api/v1/admin/keys?limit=2",
            "/api/v1/admin/groups?limit=2",
            "/api/v1/admin/config/versions?limit=2",
        ] {
            let (st, b1) = call("GET", path, b"");
            assert_eq!(st, 200, "{path}: {b1}");
            let doc = json::parse_value(b1.as_bytes()).expect("json");
            let items = doc.get("items").and_then(|v| v.as_array()).expect("items");
            assert_eq!(items.len(), 2, "{path}: {b1}");
            let cursor = doc
                .get("next_cursor")
                .and_then(|v| v.as_str())
                .expect("non-null next_cursor");
            let base = path.split('?').next().expect("base");
            let (st2, b2) = call("GET", &format!("{base}?limit=2&cursor={cursor}"), b"");
            assert_eq!(st2, 200, "{path}: {b2}");
            let doc2 = json::parse_value(b2.as_bytes()).expect("json2");
            let items2 = doc2
                .get("items")
                .and_then(|v| v.as_array())
                .expect("items2");
            assert!(!items2.is_empty(), "{path}: {b2}");
            for item in items2 {
                assert!(
                    !items.contains(item),
                    "page 2 repeats a row of page 1: {path}: {b2}"
                );
            }
        }
    }

    #[test]
    fn conditional_config_write_idempotency_replay_succeeds_after_etag_advances() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (store, _held) = crate::issuer::shared_tests::fixture::store("cfg-idemp-retry");
        let config = WriteConfig::new("");
        let settled = busbar_config::load::read(&config.source).expect("settled");
        let node = Arc::new(
            Node::default()
                .storing(Some(Arc::clone(&store)))
                .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer")),
        );
        let admin = Admin::new(node, Chain(vec![Link::Keys]), &settled, "1.6.0", false);
        let (_, full_tok) = mint(&admin, Some("full"));
        let who = Who {
            principal: "key:op".into(),
            kind: "key",
            id: "op".into(),
            scope: "full".into(),
            verbs: None,
            roles: Vec::new(),
        };
        let etag0 = admin.etag();
        let req = request(
            &[
                ("Authorization", &bearer(&full_tok)),
                ("If-Match", &etag0),
                ("Idempotency-Key", "cfg-retry-1"),
            ],
            br#"{}"#,
        );
        let first = rt
            .block_on(admin.config_write(&who, "PUT", "/config/settings", &req))
            .expect("config_write");
        assert_eq!(first.status, 200, "{first:?}");
        assert_ne!(admin.etag(), etag0, "generation must advance on write");
        let replay = rt
            .block_on(admin.config_write(&who, "PUT", "/config/settings", &req))
            .expect("config_write replay");
        assert_eq!(
            replay.status, 200,
            "idempotent retry with original If-Match must replay 200, got: {replay:?}"
        );
    }

    busbar_engine::impl_one! {
    #[test]
    fn config_version_is_process_local_settings_persist_restart_fields_and_overlay_guards_tree() {
        use busbar_plugin_sdk::json;
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (store, _held) = crate::issuer::shared_tests::fixture::store("cfg-v-m4-m5-h1");
        let config = WriteConfig::new("groups:\n  parent-g: {}\n");
        let base_yaml = config.source.as_str();
        let settled = busbar_config::load::read(base_yaml).expect("settled");
        let make_admin = |s: &Arc<busbar_engine::store::CoreStore>| {
            let node = Arc::new(
                Node::default()
                    .storing(Some(Arc::clone(s)))
                    .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer")),
            );
            Admin::new(node, Chain(vec![Link::Keys]), &settled, "1.6.0", false)
        };
        let a1 = make_admin(&store);
        let (_, tok1) = mint(&a1, Some("full"));

        // Process-local config_version starts at 0 even when durable config_generation >= 1.
        let (st, cfg1) = test_call(&a1, &rt, &tok1, "GET", "/api/v1/admin/config", b"");
        assert_eq!(st, 200, "{cfg1}");
        let doc1 = json::parse_value(cfg1.as_bytes()).expect("cfg1 json");
        assert_eq!(doc1.get("version").and_then(|v| v.as_u64()), Some(0), "{cfg1}");
        let gen1 = doc1.get("config_generation").and_then(|v| v.as_u64()).expect("gen1");
        assert!(gen1 >= 1, "{cfg1}");

        // Create an API overlay child group under base `parent-g` (sets durable overlay).
        let (st, cr) = test_call(
            &a1,
            &rt,
            &tok1,
            "POST",
            "/api/v1/admin/groups",
            br#"{"name":"child-g","config":{"parent":"parent-g"}}"#,
        );
        assert_eq!(st, 201, "{cr}");
        let gen_cr = a1.live().generation.to_string();

        // Replacing base config removing `parent-g` must fail closed with 409 invalid_tree.
        let orphan_base = "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\ngroups: {}\n";
        let err = rt
            .block_on(a1.groups.publish_with_overlay(Some(orphan_base), None, false, &[], &[], &[], None, None))
            .expect_err("removing parent of durable overlay child must be refused");
        assert_eq!(err.status, 409, "{err:?}");
        assert_eq!(err.refusal.as_ref().map(|r| r.0), Some("invalid_tree"));

        // PUT /config/settings persists restart-scoped `listen` and reports reload_to_apply.
        let (st, put_b) = test_call(
            &a1,
            &rt,
            &tok1,
            "PUT",
            "/api/v1/admin/config/settings",
            br#"{"listen":"127.0.0.1:9090"}"#,
        );
        assert_eq!(st, 200, "{put_b}");
        assert!(put_b.contains(r#""reload_to_apply":["listen"]"#), "{put_b}");
        let (st, get_cfg) = test_call(&a1, &rt, &tok1, "GET", "/api/v1/admin/config", b"");
        assert_eq!(st, 200, "{get_cfg}");
        assert!(get_cfg.contains(r#""reload_to_apply":["listen"]"#), "{get_cfg}");

        // Verify audit rows record rejected group writes and applied writes' config_generation.
        let who = Who { principal: "key:op".into(), kind: "key", id: "op".into(), scope: "full".into(), verbs: None, roles: Vec::new() };
        let stale_req = request(&[("Authorization", &bearer(&tok1)), ("If-Match", "\"bogus\"")], br#"{"name":"x","config":{}}"#);
        let stale_ans = rt.block_on(a1.route_async(&who, "POST", "/groups", &stale_req));
        assert_eq!(stale_ans.status, 409, "{stale_ans:?}");
        assert_eq!(stale_ans.refusal.as_ref().map(|r| r.0), Some("stale_if_match"));
        let audit_page = a1.node.ledger().audit("limit=50").expect("audit");
        let audit_doc = json::parse_value(audit_page.as_bytes()).expect("audit json");
        let audit_items = audit_doc.get("items").and_then(|v| v.as_array()).expect("audit items");
        assert!(
            audit_items.iter().any(|r| {
                r.get("action").and_then(|v| v.as_str()) == Some("group.create")
                    && r.get("resource").and_then(|v| v.as_str()) == Some("/groups")
                    && r.get("outcome").and_then(|v| v.as_str()) == Some("rejected")
            }),
            "M12 rejected group.create must be audited: {audit_page}"
        );
        assert!(
            audit_items.iter().any(|r| {
                r.get("action").and_then(|v| v.as_str()) == Some("group.create")
                    && r.get("outcome").and_then(|v| v.as_str()) == Some("applied")
                    && r.get("config_generation").and_then(|v| v.as_str()) == Some(gen_cr.as_str())
            }),
            "M11 applied group.create must carry exact committed config_generation {gen_cr}: {audit_page}"
        );

        // Reload persisted overlay across restart through `Admin::try_new_boot` + `BootOverlayContext`.
        let loaded = control::load_persisted_config_overlay_raw(&store, base_yaml).expect("persisted overlay raw");
        let (overlaid_src, overlaid_prov, overlaid_root) = loaded.overlay.expect("some overlay");
        assert!(overlaid_src.contains("127.0.0.1:9090"), "{overlaid_src}");
        assert!(overlaid_root.as_deref().is_some_and(|r| r.contains("127.0.0.1:9090")), "{overlaid_root:?}");
        let s2 = busbar_config::load::read_with(&overlaid_src, "", PathBuf::new()).expect("overlaid settled");
        assert_eq!(s2.listen, "127.0.0.1:9090");
        let n2 = Arc::new(Node::default().storing(Some(Arc::clone(&store))).signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer")));
        let boot_ctx = BootOverlayContext {
            disk_boot_source: base_yaml.to_owned(),
            disk_boot_providers: None,
            effective_providers: overlaid_prov,
            root_settings_json: overlaid_root,
            expected_overlay_cfg: loaded.cfg_raw,
            expected_boot_gen: loaded.gen_raw,
            transition_guard: None,
            allow_digest_replace: true,
        };
        let a2 = Admin::try_new_boot(n2, Chain(vec![Link::Keys]), &s2, "1.6.0", false, Some(boot_ctx)).expect("admin2");
        let (_, tok2) = mint(&a2, Some("full"));
        let (st, gs2) = test_call(&a2, &rt, &tok2, "GET", "/api/v1/admin/config/settings", b"");
        assert_eq!(st, 200, "{gs2}");
        assert!(gs2.contains(r#""listen":"127.0.0.1:9090""#), "M19 authored root settings must survive restart: {gs2}");
        let (st, cfg2) = test_call(&a2, &rt, &tok2, "GET", "/api/v1/admin/config", b"");
        assert_eq!(st, 200, "{cfg2}");
        let doc2 = json::parse_value(cfg2.as_bytes()).expect("cfg2 json");
        assert_eq!(doc2.get("version").and_then(|v| v.as_u64()), Some(0), "{cfg2}");
        assert!(doc2.get("config_generation").and_then(|v| v.as_u64()).unwrap_or(0) > gen1, "{cfg2}");
    }

    #[test]
    fn paginated_list_routes_key_rotation_and_deleted_key_usage_name() {
        use busbar_plugin_sdk::json;
        let rt = busbar_host::rt::current_thread().expect("rt");
        let mut a = admin(Chain(vec![Link::Keys]), false);
        a.loaded_plugins = vec![
            LoadedPlugin { file: "a.bbp".into(), name: "p-a".into(), kind: "hook", version: "1".into() },
            LoadedPlugin { file: "b.bbp".into(), name: "p-b".into(), kind: "hook", version: "1".into() },
        ];
        a.instances = vec![
            Instance { kind: "store", id: "s1".into(), plugin: "p".into(), version: "1".into() },
            Instance { kind: "store", id: "s2".into(), plugin: "p".into(), version: "1".into() },
        ];
        *wlock(&a.hooks_store) = vec![("h1".into(), Value::Map(Vec::new())), ("h2".into(), Value::Map(Vec::new()))];
        let (_, tok) = mint(&a, Some("full"));

        // Paginate /plugins, /hooks, /kinds/store/instances with distinct, strictly ordered identities.
        for (path, next_base, key_field, expected_ids) in [
            ("/api/v1/admin/plugins?type=hook&limit=1", "/api/v1/admin/plugins?type=hook&limit=1&cursor=", "name", ["p-a", "p-b"]),
            ("/api/v1/admin/hooks?limit=1", "/api/v1/admin/hooks?limit=1&cursor=", "name", ["h1", "h2"]),
            ("/api/v1/admin/kinds/store/instances?limit=1", "/api/v1/admin/kinds/store/instances?limit=1&cursor=", "id", ["s1", "s2"]),
        ] {
            let (st, b1) = test_call(&a, &rt, &tok, "GET", path, b"");
            assert_eq!(st, 200, "{path}: {b1}");
            let d1 = json::parse_value(b1.as_bytes()).expect("d1");
            let items1 = d1.get("items").and_then(|v| v.as_array()).expect("items1");
            assert_eq!(items1.len(), 1, "{path} page 1: {b1}");
            let id1 = items1[0].get(key_field).and_then(|v| v.as_str());
            assert_eq!(id1, Some(expected_ids[0]), "{path} page 1: {b1}");
            let cur = d1.get("next_cursor").and_then(|v| v.as_str()).expect("cursor");
            let (st2, b2) = test_call(&a, &rt, &tok, "GET", &format!("{next_base}{cur}"), b"");
            assert_eq!(st2, 200, "{path}: {b2}");
            let d2 = json::parse_value(b2.as_bytes()).expect("d2");
            let items2 = d2.get("items").and_then(|v| v.as_array()).expect("items2");
            assert_eq!(items2.len(), 1, "{path} page 2: {b2}");
            let id2 = items2[0].get(key_field).and_then(|v| v.as_str());
            assert_eq!(id2, Some(expected_ids[1]), "{path} page 2: {b2}");
            assert!(d2.get("next_cursor").is_some_and(|v| v.is_null()), "{path} end cursor: {b2}");
        }
        let (st, ak) = test_call(&a, &rt, &tok, "GET", "/api/v1/admin/audit/keys?limit=1", b"");
        assert_eq!(st, 200, "{ak}");
        assert!(ak.contains(r#""next_cursor":null"#), "{ak}");

        // Key rotation reflects real generation/rotated_at/count; revoke clears enabled.
        let (kid, _) = mint(&a, None);
        let (st, rot) = test_call(&a, &rt, &tok, "POST", &format!("/api/v1/admin/keys/{kid}/rotate"), b"{}");
        assert_eq!(st, 200, "{rot}");
        assert!(rot.contains(r#""generation":"2""#) && rot.contains(r#""count":"1""#), "{rot}");
        let (st, rev) = test_call(&a, &rt, &tok, "POST", &format!("/api/v1/admin/keys/{kid}/revoke"), b"{}");
        assert_eq!(st, 200, "{rev}");
        let (st, got_rev) = test_call(&a, &rt, &tok, "GET", &format!("/api/v1/admin/keys/{kid}"), b"");
        assert_eq!(st, 200, "{got_rev}");
        assert!(got_rev.contains(r#""enabled":false"#), "{got_rev}");

        // Active key renders its name in /usage and `name: null` after deletion.
        let (del_id, _) = mint(&a, None);
        a.node.ledger().seal(busbar_engine::audit::Unit {
            arrived_ms: now_ms(),
            instance: "llm".into(),
            key: Some(del_id.clone()),
            status: 200,
            counted: true,
            ..Default::default()
        });
        let (st, before_usage) = test_call(&a, &rt, &tok, "GET", "/api/v1/admin/usage", b"");
        assert_eq!(st, 200, "{before_usage}");
        assert!(before_usage.contains(&format!(r#""id":{},"name":"k""#, quote(&del_id))), "{before_usage}");
        let (st, _) = test_call(&a, &rt, &tok, "DELETE", &format!("/api/v1/admin/keys/{del_id}"), b"");
        assert_eq!(st, 204);
        let (st, usage) = test_call(&a, &rt, &tok, "GET", "/api/v1/admin/usage", b"");
        assert_eq!(st, 200, "{usage}");
        assert!(usage.contains(&format!(r#""id":{},"name":null"#, quote(&del_id))), "{usage}");
    }

    #[test]
    fn delete_overlay_root_empty_matches_peer_boot_digest_and_config_clear_updates_desired_source() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (store, _held) = crate::issuer::shared_tests::fixture::store("overlay-clear-parity");
        let cfg = WriteConfig::new("limits:\n  request_body_read_timeout_secs: 15\n");
        let base_yaml = cfg.source.as_str();
        let settled = busbar_config::load::read_with(base_yaml, "", PathBuf::new()).expect("settled");
        let signer = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer");
        let node = Arc::new(Node::default().storing(Some(Arc::clone(&store))).signing(signer));
        let boot_ctx = BootOverlayContext {
            disk_boot_source: base_yaml.to_owned(),
            disk_boot_providers: None,
            effective_providers: None,
            root_settings_json: None,
            expected_overlay_cfg: None,
            expected_boot_gen: None,
            transition_guard: None,
            allow_digest_replace: true,
        };
        let a = Admin::try_new_boot(node, Chain(vec![Link::Keys]), &settled, "1.6.0", false, Some(boot_ctx))
            .expect("boot admin")
            .rebuilding(|cand| {
                let s = busbar_engine::tokens::Signer::configured(cand).map_err(|e| vec![e])?;
                let _ = s;
                Ok((Vec::new(), busbar_engine::Chain(Vec::new()), Chain(vec![Link::Keys])))
            });
        let (_, tok) = mint(&a, Some("full"));

        // 1) Persist a restart-only root override (`listen`), then clear it with DELETE /overlay/root.
        let (st, put_b) = test_call(
            &a,
            &rt,
            &tok,
            "PUT",
            "/api/v1/admin/config/settings",
            br#"{"listen":"127.0.0.1:9090"}"#,
        );
        assert_eq!(st, 200, "{put_b}");
        let (st, clr_b) = test_call(&a, &rt, &tok, "DELETE", "/api/v1/admin/overlay/root", b"");
        assert_eq!(st, 200, "{clr_b}");
        assert!(clr_b.contains(r#""cleared":true"#), "{clr_b}");

        // A joining peer booting from base YAML with allow_digest_replace=false must accept the digest.
        let loaded = control::load_persisted_config_overlay_raw(&store, base_yaml).expect("overlay raw");
        assert!(loaded.overlay.is_none(), "empty overlay must be deleted");
        let n_peer = Arc::new(
            Node::default()
                .storing(Some(Arc::clone(&store)))
                .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer")),
        );
        let peer_ctx = BootOverlayContext {
            disk_boot_source: base_yaml.to_owned(),
            disk_boot_providers: None,
            effective_providers: None,
            root_settings_json: None,
            expected_overlay_cfg: loaded.cfg_raw,
            expected_boot_gen: loaded.gen_raw,
            transition_guard: None,
            allow_digest_replace: false,
        };
        Admin::try_new_boot(n_peer, Chain(vec![Link::Keys]), &settled, "1.6.0", false, Some(peer_ctx))
            .expect("peer boot with identical base YAML must accept cleared overlay digest");

        // 2) Apply a live document patch, then DELETE /overlay/config (changed-live branch),
        // and verify a subsequent PUT /config/settings does not resurrect the cleared setting.
        let (st, dp_b) = test_call(
            &a,
            &rt,
            &tok,
            "PUT",
            "/api/v1/admin/config/settings",
            br#"{"document_patch":{"set":{"/limits/request_body_read_timeout_secs":45}}}"#,
        );
        assert_eq!(st, 200, "{dp_b}");
        let (st, del_cfg) = test_call(&a, &rt, &tok, "DELETE", "/api/v1/admin/overlay/config", b"");
        assert_eq!(st, 200, "{del_cfg}");
        let (st, after_s) = test_call(
            &a,
            &rt,
            &tok,
            "PUT",
            "/api/v1/admin/config/settings",
            br#"{"listen":"127.0.0.1:9092"}"#,
        );
        assert_eq!(st, 200, "{after_s}");
        let desired_doc = yaml::from_str::<Value>(&rlock(&a.desired_source)).expect("desired yaml");
        assert_eq!(
            desired_doc
                .get("limits")
                .and_then(|l| l.u64_of("request_body_read_timeout_secs")),
            Some(15),
            "cleared live overlay setting 45 must not resurrect into desired_source: {}",
            rlock(&a.desired_source)
        );
    }
    }

    #[test]
    fn project_public_config_preserves_pools_models() {
        let src = concat!(
            "config_version: 1\n",
            "pools:\n",
            "  models:\n",
            "    interpref-model:\n",
            "      provider: interpref\n",
        );
        let doc = yaml::from_str::<Value>(src).expect("yaml");
        let projected = control::project_public_config(&doc, None);
        let provider = projected
            .get("pools")
            .and_then(|p| p.get("definitions"))
            .and_then(|d| d.get("models"))
            .and_then(|m| m.get("interpref-model"))
            .and_then(|e| e.str_of("provider"));
        assert_eq!(
            provider,
            Some("interpref"),
            "pools.models must project member names and providers: {}",
            control::to_json(&projected)
        );
    }

    #[test]
    fn project_public_config_omits_expected_units_from_pools() {
        let src = concat!(
            "config_version: 1\n",
            "pools:\n",
            "  expected_units:\n",
            "    input: 100\n",
            "  models:\n",
            "    interpref-model:\n",
            "      provider: interpref\n",
        );
        let doc = yaml::from_str::<Value>(src).expect("yaml");
        let projected = control::project_public_config(&doc, None);
        assert!(
            projected
                .get("pools")
                .and_then(|p| p.get("definitions"))
                .and_then(|d| d.get("expected_units"))
                .is_none(),
            "pools.expected_units must not project as a phantom pool definition: {}",
            control::to_json(&projected)
        );
        assert!(
            projected
                .get("pools")
                .and_then(|p| p.get("authored"))
                .and_then(|a| a.get("definitions"))
                .and_then(|d| d.get("expected_units"))
                .is_none(),
            "pools.expected_units must not project as a phantom authored pool: {}",
            control::to_json(&projected)
        );
    }

    #[test]
    fn load_persisted_admin_auth_fails_closed_on_malformed_or_unavailable_overlay() {
        let settled = busbar_config::load::read("config_version: 1\n").expect("settled");
        for (name, payload) in [
            ("malformed-admin-auth", b"not-a-list".as_slice()),
            (
                "missing-verifier-admin-auth",
                br#"["missing-idp"]"#.as_slice(),
            ),
        ] {
            let (store, _held) = crate::issuer::shared_tests::fixture::store(name);
            busbar_engine::store::host_put_sync(
                &store,
                "admin-overlay",
                "overlay",
                b"admin_auth",
                payload,
            )
            .expect("seed admin_auth overlay");
            let signer = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer");
            let node = Arc::new(Node::default().storing(Some(store)).signing(signer));
            let res = Admin::try_new_boot(
                node,
                Chain(vec![Link::Keys]),
                &settled,
                "1.6.0",
                false,
                None,
            );
            assert!(
                res.is_err(),
                "{name}: boot must fail closed rather than falling back to config.yaml admin chain"
            );
        }
    }

    #[test]
    fn fix1_rollback_refusals_are_audited_once_per_window() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (ro_id, ro) = mint(&admin, Some("read-only"));
        let (_, full) = mint(&admin, Some("full"));
        TEST_NOW_SECS.with(|c| c.set(Some(1_700_000_000)));
        let _clock_pin = ClockPin;
        let post = |tok: &str, body: &[u8]| {
            test_call(
                &admin,
                &rt,
                tok,
                "POST",
                "/api/v1/admin/config/rollback",
                body,
            )
            .0
        };
        for _ in 0..3 {
            assert_eq!(post(&ro, br#"{"version":111}"#), 403);
        }
        let rows = |filter: &str| admin.node.ledger().audit(filter).expect("audit");
        let forbidden = rows("action=admin.forbidden");
        assert_eq!(
            forbidden.matches(r#""outcome":"rejected""#).count(),
            1,
            "{forbidden}"
        );
        assert!(forbidden.contains(&format!("key:{ro_id}")), "{forbidden}");
        let denied = rows("action=config.rollback");
        assert!(!denied.contains(r#""outcome":"rejected""#), "{denied}");

        for _ in 0..10 {
            assert_ne!(post(&full, br#"{"version":222}"#), 429);
        }
        for _ in 0..3 {
            assert_eq!(post(&full, br#"{"version":333}"#), 429);
        }
        let over = rows("action=config.rollback&resource=config:v333");
        assert_eq!(over.matches(r#""outcome":"rejected""#).count(), 1, "{over}");
    }

    #[test]
    fn fix1_failed_key_preconditions_are_audited_as_rejected() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, token) = mint(&admin, Some("full"));
        let (id, _) = mint(&admin, None);
        let line = bearer(&token);
        let who = admin
            .who(Records::new(head(&[("Authorization", &line)]).as_bytes()))
            .expect("admitted");
        let route = format!("/keys/{id}");
        let stale = [("If-Match", "\"stale\"")];
        let rejected = |action: &str| {
            let filter = format!("action={action}&resource=key:{id}");
            let page = admin.node.ledger().audit(&filter).expect("audit");
            page.matches(r#""outcome":"rejected""#).count()
        };
        let patch = br#"{"enabled":false}"#;
        let send = |method: &str, pairs: &[(&str, &str)], body: &[u8]| {
            admin
                .route(&who, method, &route, &request(pairs, body))
                .status
        };
        assert_eq!(send("PATCH", &stale, patch), 409);
        assert_eq!(rejected("key.patch"), 1);
        assert_eq!(send("DELETE", &stale, b""), 409);
        assert_eq!(rejected("key.delete"), 1);
        Arc::make_mut(&mut *wlock(&admin.live)).require_if_match = true;
        assert_eq!(send("PATCH", &[], patch), 428);
        assert_eq!(rejected("key.patch"), 2);
    }

    #[test]
    fn fix1_failed_admin_credentials_are_audited_once_per_window() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        TEST_NOW_SECS.with(|c| c.set(Some(1_700_000_000)));
        let _clock_pin = ClockPin;
        for _ in 0..2 {
            let (st, body) = test_call(&admin, &rt, "wrong", "GET", "/api/v1/admin/info", b"");
            assert_eq!(st, 401, "{body}");
        }
        let page = admin
            .node
            .ledger()
            .audit("action=admin.auth_failed")
            .expect("audit");
        assert_eq!(
            page.matches(r#""action":"admin.auth_failed""#).count(),
            1,
            "{page}"
        );
    }

    #[test]
    fn fix1_provider_subjects_never_share_a_principal() {
        let live = Live {
            admin_bindings: vec![
                ("corp".into(), "viewer".into(), "read-only".into()),
                ("other".into(), "viewer".into(), "read-only".into()),
            ],
            ..Live::default()
        };
        let who = |provider: &str, subject: &str| {
            let outcome = Outcome::Verified(Principal::Identity {
                provider: provider.into(),
                subject: subject.into(),
                operator: false,
                roles: vec!["viewer".into()],
                replay: None,
                facts: Default::default(),
            });
            Who::of(outcome, &busbar_engine::Keys::default(), &live).expect("admitted")
        };
        let alice = who("corp", "alice");
        assert_ne!(alice.principal, who("other", "alice").principal);
        assert_ne!(who("corp", "key:vk_1").principal, "key:vk_1");
        let view = alice.view(false, None);
        assert!(view.contains(r#""id":"alice","provider":"corp""#), "{view}");
    }

    #[test]
    fn unauthenticated_retired_header_is_rate_limited_to_one_audit_row_per_window() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let settled = busbar_config::load::read("config_version: 1\n").expect("settled");
        let signer = busbar_engine::tokens::Signer::of_secret(&[8; 32]).expect("signer");
        let node = Arc::new(Node::default().signing(signer));
        let admin = Admin::new(
            Arc::clone(&node),
            Chain(vec![Link::Keys]),
            &settled,
            "1.6.0",
            false,
        )
        .with_retired_header(Some("x-admin-token"));
        for _ in 0..5 {
            let mut h = Reply::new();
            h.put_text(g::H_METHOD, "GET").expect("m");
            h.put_text(g::H_PATH, "/api/v1/admin/info").expect("p");
            h.put_pair(g::PAIR, "x-admin-token", b"bogus").expect("hdr");
            let req = Request {
                head: h.as_bytes().to_vec(),
                ..Request::default()
            };
            let mut cap = TestCapture::default();
            rt.block_on(admin.serve(&req, &mut cap));
            assert_eq!(cap.status, 401);
        }
        let page = node
            .ledger()
            .audit("action=admin.retired_header")
            .expect("audit");
        assert_eq!(
            page.matches(r#""action":"admin.retired_header""#).count(),
            1,
            "unauthenticated retired_header flood must be capped to 1 audit row per window: {page}"
        );
    }

    #[test]
    fn hook_edit_after_temporary_apply_does_not_persist_temporary_provider_catalog() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (store, _held) = crate::issuer::shared_tests::fixture::store("hook-edit-temp-cat");
        let cfg = WriteConfig::new("log: info\n");
        let base_yaml = cfg.source.as_str();
        let boot_prov = r#"{"acme":{"protocol":"openai","base_url":"https://boot.example/v1"}}"#;
        let settled =
            busbar_config::load::read_with(base_yaml, boot_prov, PathBuf::new()).expect("settled");
        let signer = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer");
        let node = Arc::new(
            Node::default()
                .storing(Some(Arc::clone(&store)))
                .signing(signer),
        );
        let boot_ctx = BootOverlayContext {
            disk_boot_source: base_yaml.to_owned(),
            disk_boot_providers: Some(boot_prov.to_owned()),
            effective_providers: Some(boot_prov.to_owned()),
            root_settings_json: None,
            expected_overlay_cfg: None,
            expected_boot_gen: None,
            transition_guard: None,
            allow_digest_replace: true,
        };
        let a = Admin::try_new_boot(
            node,
            Chain(vec![Link::Keys]),
            &settled,
            "1.6.0",
            false,
            Some(boot_ctx),
        )
        .expect("boot admin")
        .rebuilding(|cand| {
            let _ = busbar_engine::tokens::Signer::configured(cand).map_err(|e| vec![e])?;
            Ok((
                Vec::new(),
                busbar_engine::Chain(Vec::new()),
                Chain(vec![Link::Keys]),
            ))
        });
        let (_, tok) = mint(&a, Some("full"));

        // 1) Persist a durable providers_patch.
        let (st, put_b) = test_call(
            &a,
            &rt,
            &tok,
            "PUT",
            "/api/v1/admin/config/settings",
            br#"{"providers_patch":{"set":{"/acme/base_url":"https://durable.example/v1"}}}"#,
        );
        assert_eq!(st, 200, "{put_b}");

        // 2) Apply a TEMPORARY provider catalog via /config/apply (persisted: false).
        let cfg_doc: busbar_plugin_sdk::yaml::Value =
            busbar_plugin_sdk::yaml::from_str(base_yaml).expect("parse base");
        let mut cfg_json = String::new();
        busbar_config::load::json(&cfg_doc, &mut cfg_json);
        let apply_body = format!(
            r#"{{"config":{cfg_json},"providers":{{"acme":{{"protocol":"openai","base_url":"https://temporary.example/v1"}}}}}}"#
        );
        let (st, app_b) = test_call(
            &a,
            &rt,
            &tok,
            "POST",
            "/api/v1/admin/config/apply",
            apply_body.as_bytes(),
        );
        assert_eq!(st, 200, "{app_b}");

        // 3) Perform an unrelated hook edit (goes through apply_doc_with).
        let (st, hook_b) = test_call(
            &a,
            &rt,
            &tok,
            "POST",
            "/api/v1/admin/hooks",
            br#"{"name":"audit-tap","config":{"module":"m","settings":{"a":1}}}"#,
        );
        assert_eq!(st, 201, "{hook_b}");

        // 4) Durable overlay in Store MUST still carry durable.example, NEVER temporary.example!
        let persisted = control::load_persisted_config_overlay(&store, base_yaml)
            .expect("load persisted overlay")
            .expect("overlay present");
        let dur_prov = persisted.1.expect("durable providers present");
        assert!(
            dur_prov.contains("https://durable.example/v1"),
            "durable provider catalog lost: {dur_prov}"
        );
        assert!(
            !dur_prov.contains("https://temporary.example/v1"),
            "hook edit must NOT persist temporary /config/apply provider catalog: {dur_prov}"
        );
    }

    #[test]
    fn fix1_rollback_keeps_the_durable_provider_catalog() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (store, _held) = crate::issuer::shared_tests::fixture::store("fix1-rollback-cat");
        let cfg = WriteConfig::new("log: info\n");
        let base_yaml = cfg.source.as_str();
        let durable = r#"{"acme":{"protocol":"openai","base_url":"https://durable.example/v1"}}"#;
        let disk = r#"{"acme":{"protocol":"openai","base_url":"https://disk.example/v1"}}"#;
        let raw = format!(
            r#"{{"__busbar_overlay_bundle":1,"config":{},"providers":{},"providers_authored":true}}"#,
            quote(base_yaml),
            quote(durable)
        )
        .into_bytes();
        busbar_engine::store::host_put_sync(&store, "admin-overlay", "overlay", b"config", &raw)
            .expect("seed the durable bundle");
        let settled =
            busbar_config::load::read_with(base_yaml, durable, PathBuf::new()).expect("settled");
        let signer = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer");
        let node = Arc::new(
            Node::default()
                .storing(Some(Arc::clone(&store)))
                .signing(signer),
        );
        let boot_ctx = BootOverlayContext {
            disk_boot_source: base_yaml.to_owned(),
            disk_boot_providers: Some(disk.to_owned()),
            effective_providers: Some(durable.to_owned()),
            root_settings_json: None,
            expected_overlay_cfg: Some(raw),
            expected_boot_gen: None,
            transition_guard: None,
            allow_digest_replace: true,
        };
        let a = Admin::try_new_boot(
            node,
            Chain(vec![Link::Keys]),
            &settled,
            "1.6.0",
            false,
            Some(boot_ctx),
        )
        .expect("boot admin")
        .rebuilding(|_| {
            Ok((
                Vec::new(),
                busbar_engine::Chain(Vec::new()),
                Chain(vec![Link::Keys]),
            ))
        });
        let (_, tok) = mint(&a, Some("full"));
        let post = |path: &str, body: &[u8]| test_call(&a, &rt, &tok, "POST", path, body);
        let (st, body) = post(
            "/api/v1/admin/hooks",
            br#"{"name":"audit-tap","config":{"module":"m","settings":{"a":1}}}"#,
        );
        assert_eq!(st, 201, "{body}");
        let (st, body) = post("/api/v1/admin/config/rollback", br#"{"version":0}"#);
        assert_eq!(st, 200, "{body}");
        let live = rlock(&a.live_providers).clone();
        assert!(control::same_catalog(&live, durable), "{live}");
        let kept = control::load_persisted_config_overlay(&store, base_yaml)
            .expect("load persisted overlay")
            .expect("overlay present")
            .1
            .expect("durable providers present");
        assert!(control::same_catalog(&kept, durable), "{kept}");
    }

    #[test]
    fn fix1_a_malformed_admin_auth_row_refuses_a_reload_until_it_is_cleared() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (store, _held) = crate::issuer::shared_tests::fixture::store("fix1-admin-auth-row");
        let cfg = WriteConfig::new("log: info\n");
        let path = cfg.key.with_extension("yaml");
        std::fs::write(&path, &cfg.source).expect("write config");
        let settled = busbar_config::load(&path, None).expect("settled");
        let signer = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer");
        let node = Arc::new(
            Node::default()
                .storing(Some(Arc::clone(&store)))
                .signing(signer),
        );
        let a = Admin::new(node, Chain(vec![Link::Keys]), &settled, "1.6.0", false)
            .reloading(path.clone(), None)
            .rebuilding(|_| {
                Ok((
                    Vec::new(),
                    busbar_engine::Chain(Vec::new()),
                    Chain(vec![Link::Keys]),
                ))
            });
        let (_, tok) = mint(&a, Some("full"));
        let call = |method: &str, route: &str, body: &[u8]| {
            let path = format!("/api/v1/admin{route}");
            test_call(&a, &rt, &tok, method, &path, body)
        };
        let (st, body) = call("PUT", "/admin-auth", br#"{"admin_auth":["keys"]}"#);
        assert_eq!(st, 200, "{body}");
        let (st, body) = call("POST", "/config/reload", b"");
        assert_eq!(st, 200, "a well-formed row reloads: {body}");
        busbar_engine::store::host_put_sync(
            &store,
            "admin-overlay",
            "overlay",
            b"admin_auth",
            b"not-a-list",
        )
        .expect("corrupt the row");
        let (st, body) = call("POST", "/config/reload", b"");
        assert_eq!(st, 503, "{body}");
        assert_eq!(control::chain_names(&a.chain()), ["keys"]);
        let (st, body) = call("DELETE", "/overlay/root", b"");
        assert_eq!(st, 200, "{body}");
        let row =
            busbar_engine::store::host_get_sync(&store, "admin-overlay", "overlay", b"admin_auth");
        assert_eq!(row.expect("read the row"), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fix1_an_operation_lookup_batches_its_legacy_probes() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (store, held) = crate::issuer::shared_tests::fixture::store("fix1-op-probes");
        let settled = busbar_config::load::read(
            "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n",
        )
        .expect("settled");
        let signer = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer");
        let node = Arc::new(
            Node::default()
                .storing(Some(Arc::clone(&store)))
                .signing(signer),
        );
        let a = Admin::new(node, Chain(vec![Link::Keys]), &settled, "1.6.0", false);
        let (full_id, tok) = mint(&a, Some("full"));
        let mut last = String::new();
        for _ in 0..200 {
            last = mint(&a, None).0;
        }
        let reads = || held.lock().expect("held").read_calls;
        let call = |key: &str| {
            let path = format!("/api/v1/admin/operations/{key}");
            test_call(&a, &rt, &tok, "GET", &path, b"")
        };
        let before = reads();
        let (st, body) = call("fix1-missing");
        assert_eq!(st, 404, "{body}");
        let spent = reads() - before;
        assert!(spent <= 16, "a lookup over 200 keys took {spent} reads");

        let named = format!("key:{full_id}\0POST\0/keys/{last}/rotate\0fix1-rotated");
        busbar_engine::store::host_put_sync(
            &store,
            "busbar.idemp",
            "key.v1",
            &busbar_crypto::sha256(named.as_bytes()),
            b"in_flight|00",
        )
        .expect("legacy row");
        let (st, body) = call("fix1-rotated");
        assert_eq!(st, 200, "{body}");
        assert!(body.contains(r#""state":"in_flight""#), "{body}");
    }
}
#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod rates_tests;
