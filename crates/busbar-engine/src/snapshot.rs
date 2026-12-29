// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Immutable per-plane request-path snapshot compiled at boot/reload from settled config and `describe` items.

use busbar_config::load::DocExt as _;
use std::sync::Arc;
use std::time::Duration;

use busbar_config::{Key as CfgKey, Settled};
use busbar_host::egress::Accept;
use busbar_host::errors::Refusal;
use busbar_host::mint::{self, declares, Minter};
use busbar_host::Image;
use busbar_plugin_sdk::auth::tag::D_OUTBOUND_STYLE as OUTBOUND_STYLE;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::plane::{tag as pt, HeadRouteRec, RouteAdmissionRec, RouteCallerRec};
use busbar_plugin_sdk::plane::{RouteHeaderRec, RouteRec, CALLER_SIGNED, MONEY_UNIT};
use busbar_plugin_sdk::plane::{
    ROUTE_ADMIN, ROUTE_CATALOG, ROUTE_LINE, ROUTE_RECOVERY, ROUTE_UPGRADE, SCOPE_WALK,
};
use busbar_plugin_sdk::records::{tag as g, Records, U32Rec, U64Rec};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::yaml::{self, prelude::*};

const BOOT_FATAL: u16 = 9007;
const CREDENTIAL_UNRESOLVED: u16 = 8020;
pub const LEGACY_TERM: &str = crate::frozen_customer_text::LEGACY_TERM;

/// One of the plane's routes: its id, method bits (METHOD_*), class (ROUTE_*), caller class, admission scope
/// (SCOPE_*; 0 when the describe states none) and path pattern.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Route {
    pub id: u32,
    pub methods: u32,
    pub flags: u32,
    pub caller: u32,
    pub scope: u32,
    /// Its units issue a credential (D_ROUTE_ISSUES): its caller must issue as itself, never as the anonymous caller.
    pub issues: bool,
    /// Money moves on it (its admission states MONEY_UNIT): its units are priced, billed a fee and held to budgets.
    pub money: bool,
    /// Declared money-unit classes (D_ROUTE_CHARGES): `None` charges every declared class, `Some(empty)` charges
    /// none (counted unit), `Some(list)` charges only the listed classes.
    pub charges: Option<Vec<String>>,
    /// RFC 8707 resource audience bound to this route (from `<term>.routes.<id>.audience`, `<term>.canonical_uri`,
    /// or `<public_url><D_MOUNT>`), when any.
    pub audience: Option<String>,
    /// Per-route `routes.<id>.auth_instances` chain override, when configured.
    pub auth_instances: Vec<String>,
    /// Per-route `routes.<id>.media.listen` UDP bind address, when configured.
    pub media_listen: Option<std::net::IpAddr>,
    /// Declared entry span name (`D_ROUTE_SPAN`), when present.
    pub span: Option<String>,
    pub route_has_upgrade: bool,
    pub route_can_flat: bool,
    pub pattern: String,
}

/// One head-field entry-span rule (`D_HEAD_SPAN`): checked in describe order before `Route.span`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadSpan {
    pub field: String,
    pub prefix: Option<String>,
    pub span: Option<String>,
    pub routes: Vec<(u32, bool)>,
}

/// One member: what one attempt on it needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Member {
    /// The member's wire name (the name the request addresses).
    pub name: String,
    /// The provider entry it is served by (a registration: its own name).
    pub provider: String,
    /// Whether `provider` names a provider entry; false for a registration, whose own name may equal one's.
    pub provider_backed: bool,
    /// The provider entry's protocol word.
    pub protocol: String,
    /// Configured upstream name visible to the plane (`catalog-<n>` for catalog destinations, else registration name).
    pub upstream: String,
    /// `http` or `https`.
    pub scheme: String,
    /// The dial host and port.
    pub host: String,
    pub port: u16,
    /// Precomputed `host_is_loopback(&host)` (populated at compile time; `None` falls back to live check).
    pub is_loopback: Option<bool>,
    /// The head's authority: the host, with the scheme's default port elided.
    pub authority: String,
    /// The base URL's path, joined before the plane's H_PATH (no trailing `/`).
    pub prefix: String,
    /// The credential line's value, when the entry's protocol binds `bearer` and its key is set at boot.
    pub credential: Option<Secret>,
    /// Leased registration bearer (`auth: { bearer, cache_max_s }`), renewed on lapse and dropped on two misses.
    pub bearer_lease: Option<std::sync::Arc<BearerLease>>,
    /// The provider entry's `auth:` style, when it mints its credential at a token endpoint (client-credentials,
    /// `jwt-bearer`): no static credential is sent for it.
    pub mints: Option<String>,
    /// Canonical JSON of `auth.connection` settings for a caller-connection registration (`STYLE_CALLER`).
    pub connection: Option<String>,
    /// Path component of `auth.connection.redirect_uri` for a caller-connection registration.
    pub connect_callback: Option<String>,
    /// Active health probe interval when `health: {mode: active}` and not keyless (`api_key: none` is never probed).
    pub probe: Option<std::time::Duration>,
    /// Active health probe timeout (`health.timeout_secs`), when configured.
    pub probe_timeout: Option<std::time::Duration>,
    /// Its lifetime request budget (`max_requests`), when it states a non-negative one.
    pub max_requests: Option<u64>,
    /// Its configured concurrency cap (`max_concurrent`), when stated.
    pub max_concurrent: Option<u64>,
    /// Per-attempt time-to-response-headers cap (`attempt_timeout_ms`), when stated on this member.
    pub attempt_timeout: Option<std::time::Duration>,
    /// The client config an `https` member is dialled with: the outbound store's trust for its host, its provider
    /// entry's (or its registration's) own `tls:` on top. `None` for `http`.
    pub tls: Option<busbar_host::tls::Client>,
    /// Whether this member (via its provider entry or plane/registration `insecure_transport`) accepts plaintext HTTP.
    pub accepts_plaintext: bool,
    /// Wire upstream identifier sent to the plane as `Target.member` when it differs from `name`.
    pub upstream_name: Option<String>,
    /// Whether this member's dials may reach private/loopback addresses (operator-written URL or `allow_private: true`).
    pub private_reach: bool,
    /// Plane-owned provider keys projected against `D_PROVIDER_SCHEMA` as canonical JSON (`"{}"` when none).
    pub provider_json: String,
    /// Child process command (`command: { argv, cwd, env }`) for a stdio registration.
    pub command: Option<busbar_config::StdioCommand>,
    /// Scalar member parameters forwarded to the plane via `Target.params`.
    pub params: Vec<(String, String)>,
    /// Hook names attached directly to this member entry (`hooks: [...]`).
    pub hooks: Vec<String>,
    /// The carrier a call that names this member presents its own upstream key on, when the member is `passthrough` (its own
    /// word or the block's default); an empty field refuses every such call.
    pub caller: Option<Caller>,
}

impl Member {
    /// The provider entry it is served by; `None` for a registration, whatever its name.
    fn backing<'s>(&self, settled: &'s Settled) -> Option<&'s busbar_config::Provider> {
        settled
            .provider(&self.provider)
            .filter(|_| self.provider_backed)
    }

    pub(crate) fn egress_reach(&self) -> busbar_host::egress::Reach {
        use busbar_host::egress::Reach as R;
        match (self.private_reach, self.accepts_plaintext) {
            (true, _) => R::Private,
            (false, true) if matches!(&*self.scheme, "http" | "ws") => R::Loopback,
            _ => R::Public,
        }
    }

    pub(crate) fn plaintext_refusal(&self, in_clear: bool) -> Option<(u16, &'static str)> {
        if !(matches!(self.scheme.as_str(), "http" | "ws") || self.tls.is_none()) {
            return None;
        }
        let loopback = self
            .is_loopback
            .unwrap_or_else(|| busbar_plugin_sdk::net::host_is_loopback(&self.host));
        if self.accepts_plaintext && (!in_clear || loopback) {
            return None;
        }
        let status = if loopback { 502 } else { 503 };
        let text = if in_clear {
            "plaintext upstream with credential refused"
        } else {
            "plaintext upstream refused without insecure_transport acceptance"
        };
        Some((status, text))
    }
}

/// A member set: its name and its members (indexes into [`Snapshot::members`]), in config order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Set {
    pub name: String,
    pub members: Vec<usize>,
    /// Per-member weights (parallel to `members`; default 1).
    pub weights: Vec<u64>,
    /// Per-member numeric capacities (parallel to `members`, e.g. `context_max`).
    pub capacities: Vec<Vec<(String, u64)>>,
    /// Per-member tier and tags (parallel to `members`).
    pub labels: Vec<busbar_config::Labels>,
    /// Optional routing strategy word (e.g. `cheapest`, `fastest`, `least_busy`, `usage`).
    pub strategy: Option<String>,
    /// Optional fallback member-set name (`on_exhausted.fallback`).
    pub fallback: Option<String>,
    /// Whether `weights:` or any member's object form was written (false = strict config order).
    pub explicit_weights: bool,
    /// Its lanes' circuit breaker.
    pub breaker: busbar_config::Breaker,
    /// Its failover budget: `(max_hops, timeout_secs)`.
    pub failover: (u64, u64),
    /// The carrier its callers present their own upstream key on, for a set whose members are
    /// `upstream_credentials: passthrough` (fixed at assembly; `None` for every other set).
    pub caller: Option<Caller>,
    /// Optional request-hedging policy (`failover.hedge`) for this member set.
    pub hedge: Option<std::sync::Arc<busbar_config::Hedge>>,
    /// Hook names attached directly to this member set (`hooks: [...]`).
    pub hooks: Vec<String>,
}

/// Carrier carrying a passthrough set's caller-supplied upstream key (`D_PROTOCOL_CALLER_CARRIER`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    /// Carrier place (`CF_HEADER` = 1, `CF_QUERY` = 2, `CF_COOKIE` = 3; `0` defaults to `CF_HEADER`).
    pub place: u32,
    pub field: String,
    pub bearer: bool,
    /// Optional auth scheme word (e.g. `"Bearer"`, `"Token"`, `"ApiKey"`, `"Payment"`).
    pub scheme: Option<String>,
}

/// A credential: never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl_one! {
    /// Wiped as a [`SecureVec`] is.
    impl Drop for Secret { fn drop(&mut self) { drop(SecureVec::from(std::mem::take(&mut self.0).into_bytes())); } }
    fn precompute_route_flags(routes: &mut [Route]) { for i in 0..routes.len() { let id = routes[i].id; let up = routes.iter().any(|r| r.id == id && r.flags & ROUTE_UPGRADE != 0); routes[i].route_has_upgrade = up; routes[i].route_can_flat = !up && routes[i].flags & (ROUTE_LINE | ROUTE_CATALOG | ROUTE_ADMIN | ROUTE_RECOVERY | ROUTE_UPGRADE) == 0; } }
}

/// A registration bearer with `auth.cache_max_s`: re-read from its source once the lease elapses, and dropped
/// (logging BUSBAR-8027 without naming any path or secret) once two consecutive renewals fail to resolve.
pub struct BearerLease {
    key: busbar_config::Key,
    custody: Option<crate::secrets::SecretCustody>,
    ttl: std::time::Duration,
    fast: arc_swap::ArcSwapOption<(Secret, std::time::Instant)>,
    state: std::sync::Mutex<(Option<Secret>, std::time::Instant, u8)>,
    refresh: Arc<tokio::sync::Mutex<()>>,
}

/// Outcome of resolving a leased registration bearer (`BearerLease::resolve_async`).
pub enum Lease {
    /// The `Bearer <secret>` header value, wiped on drop.
    Value(Secret),
    Revoked,
}

impl BearerLease {
    pub(crate) fn new(
        key: busbar_config::Key,
        custody: Option<&crate::secrets::SecretCustody>,
        ttl: std::time::Duration,
        initial: Option<Secret>,
    ) -> Self {
        let now = std::time::Instant::now();
        let fast = arc_swap::ArcSwapOption::new(initial.clone().map(|s| Arc::new((s, now))));
        Self {
            key,
            custody: custody.map(crate::secrets::SecretCustody::for_lease),
            ttl,
            fast,
            state: std::sync::Mutex::new((initial, now, 0)),
            refresh: Arc::default(),
        }
    }

    fn fresh_or_stale(&self) -> (Option<Lease>, Option<Secret>) {
        if let Some((s, _)) = self
            .fast
            .load()
            .as_deref()
            .filter(|(_, at)| at.elapsed() < self.ttl)
        {
            return (Some(Lease::Value(s.clone())), None);
        }
        let guard = crate::lock_of(&self.state);
        let (cached, checked, misses) = &*guard;
        if checked.elapsed() < self.ttl {
            if let Some(s) = cached.as_ref() {
                return (Some(Lease::Value(s.clone())), None);
            }
            if *misses > 0 {
                return (Some(Lease::Revoked), None);
            }
        }
        (None, cached.clone())
    }

    impl_one! {
        /// Current `Bearer <secret>` header value, or [`Lease::Revoked`] once two consecutive scheduled renewals fail.
        /// One renewal runs at a time, on a thread of its own that always records its result: a caller that goes away
        /// while the source hangs never hides the miss. Meanwhile the others are served the stale value.
        pub async fn resolve_async(self: &Arc<Self>, member: &str) -> Lease { let (fresh, stale) = self.fresh_or_stale(); if let Some(lease) = fresh { return lease; } let turn = match Arc::clone(&self.refresh).try_lock_owned() { Ok(turn) => turn, Err(_) => match stale { Some(val) => return Lease::Value(val), None => Arc::clone(&self.refresh).lock_owned().await, }, }; if let (Some(lease), _) = self.fresh_or_stale() { return lease; } let (say, said) = tokio::sync::oneshot::channel(); let (lease, name) = (Arc::clone(self), member.to_owned()); let renewal = move || { let now = lease.settle(&name, lease.read()); drop(turn); let _gone = say.send(now); }; let thread = std::thread::Builder::new().name("busbar-lease".to_owned()); if thread.spawn(renewal).is_err() { return self.settle(member, None); } said.await.unwrap_or(Lease::Revoked) }
    }

    /// The source, read now.
    fn read(&self) -> Option<Secret> {
        let value = resolve_secret(&self.key, self.custody.as_ref()).ok()??;
        let text = std::str::from_utf8(value.as_slice()).ok()?;
        Some(Secret(format!("Bearer {text}")))
    }

    impl_one! {
        /// Records one renewal: a value starts a new lease; a miss keeps the cached value for one more, then drops it.
        fn settle(&self, member: &str, resolved: Option<Secret>) -> Lease { let now = std::time::Instant::now(); let mut guard = crate::lock_of(&self.state); let (cached, checked, misses) = &mut *guard; *checked = now; if let Some(secret) = resolved { self.fast.store(Some(Arc::new((secret.clone(), now)))); *cached = Some(secret.clone()); *misses = 0; return Lease::Value(secret); } *misses = misses.saturating_add(1); if let Some(secret) = cached.as_ref().filter(|_| *misses < 2) { self.fast.store(Some(Arc::new((secret.clone(), now)))); return Lease::Value(secret.clone()); }; if cached.take().is_some() { busbar_host::say!(2, " WARN busbar: BUSBAR-8027: member '{member}' upstream credential revoked at source; dropping cached credential"); } self.fast.store(None); Lease::Revoked }
    }
}

crate::opaque_debug!(BearerLease => "BearerLease(..)");

impl PartialEq for BearerLease {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.ttl == other.ttl
    }
}

impl Eq for BearerLease {}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The compiled request-path state of one plane.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The plane's root term.
    pub term: String,
    /// Whether the plane declared `D_PROVIDER_SCHEMA` (served by the provider catalog).
    pub catalog: bool,
    /// Whether the plane declared `D_LEGACY_CLASS` (legacy rate-sheet plane).
    pub legacy: bool,
    /// Configured top-level `public_url` when the plane declared `D_PUBLIC_URL_PATH` (for RFC 9728 PRM).
    pub public_url: Option<String>,
    /// The block's `resource.authorization_servers` (or an adopted root block's): the RFC 9728 document names them.
    pub authorization_servers: Vec<String>,
    /// Scrubbed plane-visible settings JSON (no connection URLs, credentials, or TLS keys).
    pub plane_bag: String,
    pub routes: Vec<Route>,
    pub members: Vec<Member>,
    pub sets: Vec<Set>,
    /// Hook names attached at the plane section level (`<term>.hooks`).
    pub section_hooks: Vec<String>,
    /// Walk route patterns omitted because no members are configured (unless `D_ROUTE_EMPTY_WALK` is set).
    pub unmounted: Vec<String>,
    /// The routes whose plane renders every refusal core decides before the caller is verified (D_REFUSAL_ENVELOPE).
    pub enveloped: Vec<u32>,
    /// What boot says of this plane's routes, one WARN line each (a signed route not mounted for want of a binding).
    pub said: Vec<String>,
    /// Each protocol word's default outbound binding the plane declares other than `bearer` (D_PROTOCOL_AUTH): the
    /// word, the style and its settings (one JSON object), bound opaque to the auth instance declaring the style.
    pub protocol_auth: Vec<(String, String, String)>,
    /// The operator-authored auth instances provider entries bind to (`auth:` naming an `identity-providers`
    /// entry): its name, module word, its own settings (JSON) and the outbound style they state.
    pub authored: Vec<(String, String, String, Option<String>)>,
    /// Each route's walk kind, as its D_ROUTE_ADMISSION names it: what a delegated token's scopes are keyed by.
    pub kinds: Vec<(u32, String)>,
    /// The admin verbs (ROUTE_ADMIN), served below the admin listener's mount.
    pub admin: Vec<Route>,
    /// The line-carrier route (`ROUTE_LINE`), served by `--stdio` and never mounted on HTTP listeners.
    pub line_route: Option<Route>,
    /// The admin operations the plane holds to the config budget (`x-busbar-rate-class: config` in its D_ADMIN_OPENAPI
    /// fragment): `(route id, METHOD_* bits)`.
    pub admin_config: Vec<(u32, u32)>,
    /// The trust book's counterparties and their configured approvals ([`crate::trust`]).
    pub parties: Vec<(String, busbar_config::Approval)>,
    /// Per-counterparty verify-on-call policy `(party, verify_ttl_ms, recovery_backoff_ms)`.
    pub verify_policies: Vec<(String, Option<u64>, Option<u64>)>,
    /// Declared head-field entry-span rules (`D_HEAD_SPAN`), in describe order.
    pub head_spans: Vec<HeadSpan>,
    /// Operator-declared `outbound.block_private_addresses == false` policy.
    pub outbound_allow_private: bool,
    /// Lowercase header field names declared via `D_PROTOCOL_CALLER_CARRIER`, stripped before reaching the plane.
    pub caller_carriers: Vec<String>,
    /// The client head fields the plane reads (`D_HEAD_READ`: an exact lowercase name, or a `prefix*`).
    pub head_read: Vec<String>,
    /// `D_TICK_S`: the period of its `admin(ADMIN_TICK)` (0: never), `D_SESSION_CEILING_S` and `D_RETAIN_MAX`.
    pub tick_s: u64,
    pub session_ceiling_s: Option<u64>,
    pub retain_max: Option<u64>,
    /// `limits.max_honored_retry_after_secs`: ceiling on honored upstream `Retry-After` cooldowns (0 = 86400).
    pub max_honored_retry_after_secs: u64,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("term", &self.term)
            .field("catalog", &self.catalog)
            .field(
                "public_url",
                &self
                    .public_url
                    .as_deref()
                    .map(busbar_host::image::fetch::printable_url),
            )
            .field("routes", &self.routes.len())
            .field("members", &self.members.len())
            .finish()
    }
}

/// What a request names, resolved against the plane's walks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walk<'s> {
    /// A member set, by its name.
    Set(&'s Set),
    /// One member on its own, by its index.
    Member(usize),
}

impl Snapshot {
    impl_one! {
        /// Compiles the plane `spec` declares (the legacy catalog plane when `None`) against its `describe` items.
        pub fn compile(settled: &Settled, spec: Option<&busbar_config::Plane>, describe: Records<'_>) -> Result<Self, Refusal> { Self::compile_with(settled, spec, describe, None) }
    }

    fn base_inline(
        entry: &busbar_config::Entry,
        spec: Option<&busbar_config::Plane>,
        max_requests: Option<u64>,
    ) -> Member {
        let protocol = entry
            .protocol
            .clone()
            .or_else(|| spec.and_then(|s| s.protocols.first()).cloned())
            .unwrap_or_default();
        Member {
            name: entry.name.clone(),
            provider: entry.name.clone(),
            protocol,
            upstream: entry.name.clone(),
            max_requests,
            max_concurrent: entry.max_concurrent,
            attempt_timeout: entry.attempt_timeout_ms.map(Duration::from_millis),
            upstream_name: entry.upstream_name.clone(),
            provider_json: "{}".to_owned(),
            params: entry.params.clone(),
            hooks: entry.hooks.clone(),
            ..Member::default()
        }
    }

    /// Compiles `spec` against `describe`, resolving `Key::Module` secrets via `custody` when present.
    pub fn compile_with(
        settled: &Settled,
        spec: Option<&busbar_config::Plane>,
        describe: Records<'_>,
        custody: Option<&crate::secrets::SecretCustody>,
    ) -> Result<Self, Refusal> {
        let mut routes: Vec<Route> = Vec::new();
        let (mut callers, mut admissions) = (Vec::new(), Vec::new());
        let mut charges: Vec<(u32, Vec<String>)> = Vec::new();
        let mut mount: Option<String> = None;
        let mut has_public_url = false;
        let mut bearer = Vec::new();
        let mut protocol_auth: Vec<(String, String, String)> = Vec::new();
        let mut empty_walk = Vec::new();
        let mut issuing = Vec::new();
        let mut route_spans: Vec<(u32, String)> = Vec::new();
        let mut head_spans: Vec<HeadSpan> = Vec::new();
        let mut enveloped = Vec::new();
        let mut kinds = Vec::new();
        let mut carriers: Vec<(String, u32, String, Option<String>)> = Vec::new();
        let (mut head_read, mut tick_s, mut session_ceiling_s, mut retain_max) =
            (Vec::new(), 0, None, None);
        let mut openapi: Option<String> = None;
        let mut schema_keys: Vec<(String, bool)> = Vec::new();
        // Whether the plane described itself (`--validate`'s check compiles with no describe: no binding is judged).
        let mut described = false;
        for rec in describe.flatten() {
            described = true;
            match rec.tag {
                pt::D_ADMIN_OPENAPI => openapi = rec.text().ok().map(str::to_owned),
                pt::D_HEAD_READ => head_read.extend(rec.text().ok().map(str::to_owned)),
                pt::D_TICK_S => tick_s = rec.pod::<U64Rec>().map_or(0, |r| r.value),
                pt::D_SESSION_CEILING_S => {
                    session_ceiling_s = rec.pod::<U64Rec>().ok().map(|r| r.value)
                }
                pt::D_RETAIN_MAX => retain_max = rec.pod::<U64Rec>().ok().map(|r| r.value),
                pt::D_PROVIDER_SCHEMA => {
                    if let Ok(text) = rec.text() {
                        schema_keys.extend(provider_schema_keys(text).0);
                    }
                }
                pt::D_ROUTE => {
                    if let Ok((route, pattern)) = rec.pod_tail::<RouteRec>() {
                        // A recovery route is never mounted on the data listener; admin and line routes are
                        // split out after their route metadata (caller, admission, audience) is attached.
                        if route.flags & ROUTE_RECOVERY != 0 {
                            continue;
                        }
                        routes.push(Route {
                            id: route.route,
                            methods: route.methods,
                            flags: route.flags,
                            pattern: String::from_utf8_lossy(pattern).into_owned(),
                            ..Route::default()
                        });
                    }
                }
                pt::D_ROUTE_CALLER => callers.extend(rec.pod::<RouteCallerRec>()),
                pt::D_ROUTE_EMPTY_WALK => empty_walk.extend(rec.pod::<U32Rec>().map(|r| r.value)),
                pt::D_ROUTE_ISSUES => issuing.extend(rec.pod::<U32Rec>().map(|r| r.value)),
                pt::D_ROUTE_SPAN => {
                    if let Ok((hdr, tail)) = rec.pod_tail::<RouteHeaderRec>() {
                        if let Ok(name) = std::str::from_utf8(tail) {
                            if !name.is_empty() {
                                route_spans.push((hdr.route, name.to_owned()));
                            }
                        }
                    }
                }
                pt::D_HEAD_SPAN => {
                    let (mut field, mut prefix, mut span, mut rts) = (None, None, None, Vec::new());
                    for item in Records::new(rec.body).flatten() {
                        match item.tag {
                            pt::HS_FIELD => field = item.text().ok().map(str::to_ascii_lowercase),
                            pt::HS_PREFIX => prefix = item.text().ok().map(str::to_owned),
                            pt::HS_SPAN => span = item.text().ok().map(str::to_owned),
                            pt::HS_ROUTE => {
                                if let Ok(hr) = item.pod::<HeadRouteRec>() {
                                    rts.push((hr.route, hr.own != 0));
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(field) = field.filter(|_| !rts.is_empty()) {
                        head_spans.push(HeadSpan {
                            field,
                            prefix,
                            span,
                            routes: rts,
                        });
                    }
                }
                pt::D_REFUSAL_ENVELOPE => {
                    enveloped.extend(rec.pod::<RouteHeaderRec>().map(|r| r.route))
                }
                pt::D_CHECKED_KIND => {
                    if let Some(kind) = rec.text().ok().filter(|kind| !kind.is_empty()) {
                        kinds.push((0, kind.to_owned()));
                    }
                }
                pt::D_ROUTE_ADMISSION => {
                    if let Ok((admission, kind)) = rec.pod_tail::<RouteAdmissionRec>() {
                        if let Some(kind) = std::str::from_utf8(kind)
                            .ok()
                            .filter(|kind| !kind.is_empty())
                        {
                            kinds.push((admission.route, kind.to_owned()));
                        }
                        admissions.push(admission);
                    }
                }
                pt::D_ROUTE_CHARGES => {
                    let malformed = |why| Refusal::new(BOOT_FATAL, why);
                    let (head, mut tail) = rec.body.split_at_checked(4).ok_or_else(|| {
                        malformed("malformed D_ROUTE_CHARGES record: missing route id".to_owned())
                    })?;
                    let id = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
                    let bad_class = |why| {
                        malformed(format!(
                            "malformed D_ROUTE_CHARGES record for route {id}: {why} class name"
                        ))
                    };
                    let mut names = Vec::new();
                    while let Some((&len, rest)) = tail.split_first() {
                        let (name, after) = rest
                            .split_at_checked(usize::from(len))
                            .ok_or_else(|| bad_class("truncated"))?;
                        let text =
                            std::str::from_utf8(name).map_err(|_| bad_class("invalid UTF-8"))?;
                        names.push(text.to_owned());
                        tail = after;
                    }
                    charges.push((id, names));
                }
                pt::D_MOUNT => {
                    if let Ok(text) = rec.text() {
                        mount = Some(text.to_owned());
                    }
                }
                pt::D_PUBLIC_URL_PATH => has_public_url = true,
                pt::D_PROTOCOL_CALLER_CARRIER => {
                    use busbar_plugin_sdk::auth::{CarrierRec, CF_COOKIE, CF_HEADER, CF_QUERY};
                    use busbar_plugin_sdk::host_side::codec::auth::{decode_carrier, CarrierPlace};
                    if let Ok((head, tail)) = rec.pod_tail::<CarrierRec>() {
                        let mut inner = Records::new(tail);
                        let word = match inner.next() {
                            Some(Ok(r)) if r.tag == g::TEXT => r.text().ok().map(str::to_owned),
                            _ => None,
                        };
                        if let (Some(w), Ok(declared)) = (word, decode_carrier(&head, &mut inner)) {
                            let place = match declared.place {
                                CarrierPlace::Header => CF_HEADER,
                                CarrierPlace::Query => CF_QUERY,
                                CarrierPlace::Cookie => CF_COOKIE,
                            };
                            carriers.push((
                                w,
                                place,
                                declared.field.into_string(),
                                declared.scheme.map(String::from),
                            ));
                        }
                    }
                }
                pt::D_PROTOCOL_AUTH => {
                    let mut texts = rec.nested().flatten().filter_map(|r| r.text().ok());
                    match (texts.next(), texts.next(), texts.next()) {
                        (Some(word), Some("bearer"), _) => bearer.push(word.to_owned()),
                        (Some(word), Some(style), settings) => protocol_auth.push((
                            word.to_owned(),
                            style.to_owned(),
                            settings.unwrap_or("{}").to_owned(),
                        )),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        for caller in callers {
            if let Some(route) = routes.iter_mut().find(|r| r.id == caller.route) {
                route.caller = caller.class;
            }
        }
        for route in routes.iter_mut().filter(|r| issuing.contains(&r.id)) {
            route.issues = true;
        }
        for admission in admissions {
            if let Some(route) = routes.iter_mut().find(|r| r.id == admission.route) {
                route.scope = admission.scope;
                route.money = admission.money == MONEY_UNIT;
            }
        }
        for (id, names) in charges {
            if let Some(route) = routes.iter_mut().find(|r| r.id == id) {
                if names.is_empty() {
                    route.money = false;
                }
                route.charges = Some(names);
            }
        }
        let term = spec.map_or(LEGACY_TERM, |spec| spec.term.as_str());
        let adopts = spec.map_or(&[][..], |spec| spec.adopts.as_slice());
        let default_aud = plane_audience(settled, term, adopts, mount.as_deref());
        let written = settled.route_blocks(term);
        for route in &mut routes {
            route.audience = written.audience(route.id).or_else(|| default_aud.clone());
            route.auth_instances = written.auth_instances(route.id);
            route.media_listen = written
                .media_listen(route.id)
                .map_err(|why| Refusal::new(BOOT_FATAL, why))?;
            if let Some((_, name)) = route_spans.iter().find(|(id, _)| *id == route.id) {
                route.span = Some(name.clone());
            }
        }
        // Core reserves its issuer and delegated-credential paths on the data listener: any plane route claiming one
        // refuses boot, naming the plane and the path (`issuer_path_reserved`).
        let plane = crate::audit::instance_of(term);
        for route in routes
            .iter()
            .filter(|r| r.flags & (ROUTE_ADMIN | ROUTE_LINE) == 0)
        {
            let norm = format!(
                "/{}",
                route
                    .pattern
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("/")
            );
            let reserved = if norm == "/auth/delegate" || norm.starts_with("/auth/delegate/") {
                Some("delegated credentials")
            } else if norm == crate::frozen_customer_text::WELL_KNOWN_AUTH_SERVER
                || matches!(
                    norm.as_str(),
                    "/token"
                        | "/authorize"
                        | "/register"
                        | "/revoke"
                        | "/jwks.json"
                        | "/.well-known/openid-configuration"
                )
            {
                Some("its issuer")
            } else {
                None
            };
            if let Some(owner) = reserved {
                return Err(Refusal::new(
                    BOOT_FATAL,
                    format!(
                        "plane `{plane}` route declaration refused: route {} claims {}, a path core reserves for {owner}",
                        route.id, route.pattern
                    ),
                ));
            }
        }
        // Omit signed routes that no opened auth instance verifies and emit a boot warning.
        let mut said = Vec::new();
        routes.retain(|route| {
            let unbound = route.caller == CALLER_SIGNED && route.auth_instances.is_empty();
            if unbound {
                said.push(format!(
                    "route '{}/{id}' ({}) is not served: no signature verifier is configured for this route (a \
                     signed route is served only once `routes.{id}.auth_instances` in its plane's section binds it \
                     to its auth instances)",
                    crate::audit::instance_of(term),
                    route.pattern,
                    id = route.id,
                ));
            }
            !unbound
        });
        // The admin verbs (ROUTE_ADMIN) are served on the admin listener, below its mount; a line route
        // (ROUTE_LINE) is served on `--stdio`; neither is mounted on the HTTP data listener.
        let admin: Vec<Route> = routes
            .iter()
            .filter(|r| r.flags & ROUTE_ADMIN != 0)
            .cloned()
            .collect();
        let line_route: Option<Route> = routes.iter().find(|r| r.flags & ROUTE_LINE != 0).cloned();
        routes.retain(|r| r.flags & (ROUTE_ADMIN | ROUTE_LINE) == 0);
        precompute_route_flags(&mut routes);
        use crate::frozen_customer_text as f;
        let fallback = busbar_config::Plane {
            term: LEGACY_TERM.to_owned(),
            members: vec![format!("/{}/*", f::LEGACY_ADOPT_ROOT)],
            adopts: vec![f::LEGACY_ADOPT_ROOT.to_owned()],
            legacy: true,
            upstream_name_key: Some(f::LEGACY_UPSTREAM_NAME_KEY.to_owned()),
            ..busbar_config::Plane::default()
        };
        let plane_spec = spec.unwrap_or(&fallback);
        let walks = settled.walks(plane_spec);
        let legacy = plane_spec.legacy;
        let catalog = legacy || plane_spec.catalog;
        let entries = &walks.members;
        let mut names: Vec<&str> = entries.iter().map(|m| m.name.as_str()).collect();
        names.sort();
        let mut members = Vec::with_capacity(entries.len());
        let default_probe_timeout = settled
            .default_probe_timeout_secs()
            .map(std::time::Duration::from_secs);
        let mut clients: Vec<(&str, busbar_host::tls::Client)> = Vec::new();
        let section = if legacy {
            crate::frozen_customer_text::LEGACY_ADOPT_ROOT
        } else {
            term
        };
        let plane_plaintext = settled.accept(&[term]) & 1 != 0;
        for entry in entries {
            let refuse =
                |why: &str| Refusal::new(BOOT_FATAL, format!("{section}.{}: {why}", entry.name));
            let at = names.iter().position(|n| *n == entry.name).unwrap_or(0);
            let max_requests = entry.max_requests.and_then(|max| u64::try_from(max).ok());
            let (provider, url) = (entry.provider.as_deref(), entry.url.as_deref());
            if let (None, Some(url)) = (provider, url) {
                // A registration: its own URL, in the plane's own protocol, with no provider credential.
                let origin = Origin::of(url).ok_or_else(|| refuse(&no_url(url)))?;
                // Its client config: the outbound store's trust for its host, its own `tls:` on top.
                let tls = if origin.scheme == "https" || origin.scheme == "wss" {
                    match client_for(settled, entry.tls.as_ref(), &origin.host) {
                        Ok(client) => Some(client),
                        Err(why) => return Err(refuse(&format!("the TLS trust: {why}"))),
                    }
                } else {
                    None
                };
                // An unleased bearer that does not resolve refuses the generation; a leased one is retried by its lease.
                let resolved = match entry.bearer.as_ref().map(|key| resolve_text(key, custody)) {
                    Some(Err(why)) if entry.bearer_cache_max_s.is_none() => {
                        let what = format!("{section}.{}: `auth.bearer`", entry.name);
                        return Err(unresolved(&what, &why));
                    }
                    Some(resolved) => resolved.unwrap_or_default(),
                    None => None,
                };
                let initial_bearer = resolved.map(|key| Secret(format!("Bearer {key}")));
                let bearer_lease = match (entry.bearer.as_ref(), entry.bearer_cache_max_s) {
                    (Some(key), Some(secs)) => Some(Arc::new(BearerLease::new(
                        key.clone(),
                        custody,
                        Duration::from_secs(secs.max(1)),
                        initial_bearer.clone(),
                    ))),
                    _ => None,
                };
                members.push(Member {
                    is_loopback: Some(busbar_plugin_sdk::net::host_is_loopback(&origin.host)),
                    scheme: origin.scheme,
                    host: origin.host,
                    port: origin.port,
                    authority: origin.authority,
                    prefix: origin.prefix,
                    credential: bearer_lease.is_none().then_some(initial_bearer).flatten(),
                    bearer_lease,
                    mints: entry.style.clone().filter(|s| s != "bearer"),
                    connection: entry.connection.clone(),
                    connect_callback: entry.connect_callback.clone(),
                    tls,
                    accepts_plaintext: entry.accepts_plaintext || plane_plaintext,
                    private_reach: entry.allow_private || settled.outbound.allow_private,
                    ..Self::base_inline(entry, spec, max_requests)
                });
                continue;
            }
            if let (None, None, Some(command)) = (provider, url, entry.command.as_ref()) {
                members.push(Member {
                    accepts_plaintext: true,
                    private_reach: true,
                    command: Some(command.clone()),
                    ..Self::base_inline(entry, spec, max_requests)
                });
                continue;
            }
            let Some(provider) = provider.and_then(|name| settled.provider(name)) else {
                if legacy {
                    let named = provider.unwrap_or_default();
                    return Err(refuse(&format!("names no provider entry `{named}`")));
                }
                continue;
            };
            let origin = Origin::of(&provider.base_url)
                .ok_or_else(|| refuse(&no_url(&provider.base_url)))?;
            // One client config per provider entry, built once here: the outbound store's trust for its host, the
            // entry's own `tls:` on top.
            let tls = if origin.scheme == "https" || origin.scheme == "wss" {
                let known = clients
                    .iter()
                    .find(|(name, _)| *name == provider.name.as_str())
                    .map(|(_, client)| client.clone());
                let client = match known {
                    Some(client) => client,
                    None => match client_for(settled, provider.tls.as_ref(), &origin.host) {
                        Ok(client) => {
                            clients.push((provider.name.as_str(), client.clone()));
                            client
                        }
                        Err(why) => {
                            let why = format!("the TLS trust of `{}`: {why}", provider.name);
                            return Err(refuse(&why));
                        }
                    },
                };
                Some(client)
            } else {
                None
            };
            // The entry's own `auth:` style word wins over its protocol's default binding (D_PROTOCOL_AUTH).
            let binds = provider.style.as_deref().map_or_else(
                || bearer.contains(&provider.protocol),
                |style| style == "bearer",
            );
            // Declared `auth:` binds `<p>-outbound`; keyed entries without one bind `<p>-<d>-outbound` from D_PROTOCOL_AUTH.
            let keyed = provider
                .api_key
                .as_ref()
                .is_some_and(|key| *key != busbar_config::Key::None);
            let mints = match provider.style.as_deref() {
                Some("bearer") => None,
                Some(style) => Some(style.to_owned()),
                None if !keyed || bearer.contains(&provider.protocol) => None,
                None => match protocol_auth
                    .iter()
                    .find(|(word, _, _)| *word == provider.protocol)
                {
                    Some((_, style, _)) => Some(style.clone()),
                    None if described => {
                        return Err(Refusal::new(
                            BOOT_FATAL,
                            format!(
                                "member '{}': provider '{}' states no `auth:` and its plane states no outbound \
                                 binding for the protocol '{}'",
                                entry.name, provider.name, provider.protocol
                            ),
                        ));
                    }
                    None => None,
                },
            };
            let credential = match provider.api_key.as_ref().filter(|_| binds) {
                Some(key) => resolve_text(key, custody).map_err(|why| {
                    unresolved(&format!("provider '{}' api_key", provider.name), &why)
                })?,
                None => None,
            };
            members.push(Member {
                provider: provider.name.clone(),
                provider_backed: true,
                protocol: provider.protocol.clone(),
                // A registration naming a library entry is still the registration (its own name); only the catalog
                // serves `catalog-<n>` destinations.
                upstream: if catalog {
                    format!("catalog-{at}")
                } else {
                    entry.name.clone()
                },
                is_loopback: Some(busbar_plugin_sdk::net::host_is_loopback(&origin.host)),
                scheme: origin.scheme,
                host: origin.host,
                port: origin.port,
                authority: origin.authority,
                prefix: origin.prefix,
                credential: credential.map(|key| Secret(format!("Bearer {key}"))),
                mints,
                connection: entry.connection.clone(),
                connect_callback: entry.connect_callback.clone(),
                probe: provider
                    .probe_secs
                    .filter(|_| provider.api_key != Some(busbar_config::Key::None))
                    .map(std::time::Duration::from_secs),
                probe_timeout: provider
                    .probe_timeout_secs
                    .map(std::time::Duration::from_secs)
                    .or(default_probe_timeout),
                tls,
                accepts_plaintext: provider.accepts_plaintext || plane_plaintext,
                private_reach: provider.private_reach || settled.outbound.allow_private,
                provider_json: project_provider(&provider.extra, &schema_keys),
                ..Self::base_inline(entry, spec, max_requests)
            });
        }
        let sets = walks
            .sets
            .iter()
            .enumerate()
            .map(|(set_idx, (name, listed))| {
                let raw_params = walks.set_params.get(set_idx);
                let mut idx_list = Vec::new();
                let mut weights = Vec::new();
                let mut capacities = Vec::new();
                let mut labels = Vec::new();
                for (m_idx, n) in listed.iter().enumerate() {
                    if let Some(pos) = members.iter().position(|m: &Member| m.name == *n) {
                        idx_list.push(pos);
                        let (w, caps) = raw_params
                            .and_then(|p| p.get(m_idx))
                            .cloned()
                            .unwrap_or((1, Vec::new()));
                        weights.push(w);
                        capacities.push(caps);
                        let of_set = walks.set_labels.get(set_idx);
                        labels.push(
                            of_set
                                .and_then(|l| l.get(m_idx))
                                .cloned()
                                .unwrap_or_default(),
                        );
                    }
                }
                Set {
                    name: name.clone(),
                    members: idx_list,
                    weights,
                    capacities,
                    labels,
                    strategy: walks.set_strategies.get(set_idx).cloned().flatten(),
                    fallback: walks.set_fallback.get(set_idx).cloned().flatten(),
                    explicit_weights: walks.set_explicit_weights.get(set_idx) == Some(&true),
                    breaker: walks
                        .set_breaker
                        .get(set_idx)
                        .copied()
                        .unwrap_or(busbar_config::BREAKER),
                    failover: walks
                        .set_failover
                        .get(set_idx)
                        .copied()
                        .unwrap_or(busbar_config::FAILOVER),
                    caller: None,
                    hedge: walks
                        .set_hedge
                        .get(set_idx)
                        .and_then(Option::clone)
                        .map(std::sync::Arc::new),
                    hooks: walks.set_hooks.get(set_idx).cloned().unwrap_or_default(),
                }
            })
            .collect::<Vec<Set>>();
        // Passthrough sets (BYOK): each fixed to the one carrier its callers present their own key on.
        let sets = match spec {
            Some(plane) => {
                crate::byok::assemble(settled, plane, &routes, sets, &mut members, &carriers)?
            }
            None => sets,
        };
        // The trust book's counterparties: every non-catalog registration, plus any catalog member
        // that sets `verify_ttl` or has a `trust.<term>.<name>` entry.
        let approvals = settled.approvals(term);
        let mut parties = Vec::new();
        let mut verify_policies = Vec::new();
        for m in &members {
            let approval = approvals
                .iter()
                .find(|(name, _)| *name == m.name)
                .map(|(_, a)| a.clone());
            let entry = walks.members.iter().find(|e| e.name == m.name);
            let verify_ttl_ms = entry.and_then(|e| e.verify_ttl_ms);
            let recovery_backoff_ms = entry.and_then(|e| e.recovery_backoff_ms);
            if !catalog || approval.is_some() || verify_ttl_ms.is_some() {
                parties.push((m.name.clone(), approval.unwrap_or_default()));
                verify_policies.push((m.name.clone(), verify_ttl_ms, recovery_backoff_ms));
            }
        }
        // Entries whose `auth:` names an authored `identity-providers` instance bind to that instance directly.
        let mut authored: Vec<(String, String, String, Option<String>)> = Vec::new();
        for member in &members {
            let Some(word) = member
                .backing(settled)
                .and_then(|provider| provider.style.clone())
                .or_else(|| member.mints.clone())
            else {
                continue;
            };
            if authored.iter().any(|(name, _, _, _)| *name == word) {
                continue;
            }
            if let Some(busbar_config::Member::Provider {
                name,
                module,
                settings: Some(settings),
            }) = settled.identity_provider(&word)
            {
                let style = {
                    busbar_plugin_sdk::json::parse_value(settings.as_bytes())
                        .ok()
                        .and_then(|doc| {
                            doc.get("style").and_then(|v| v.as_str()).map(str::to_owned)
                        })
                };
                authored.push((name, module, settings.into_string(), style));
            }
        }
        for member in &mut members {
            if member.connect_callback.is_none() {
                member.connect_callback = member
                    .mints
                    .as_deref()
                    .and_then(|word| authored.iter().find(|(n, _, _, _)| n == word))
                    .and_then(|(_, _, settings, _)| callback_path_of(settings));
            }
        }
        let mut unmounted = Vec::new();
        if spec.is_some_and(|spec| !spec.protocols.is_empty()) && members.is_empty() {
            routes.retain(|route: &Route| {
                let kept = route.scope & SCOPE_WALK == 0
                    || route.flags & busbar_plugin_sdk::plane::ROUTE_CATALOG != 0
                    || empty_walk.contains(&route.id);
                if !kept {
                    unmounted.push(route.pattern.clone());
                }
                kept
            });
        }
        let admin_config = declared_config(&admin, openapi.as_deref()).map_err(|why| {
            let plane = crate::audit::instance_of(term);
            Refusal::new(
                BOOT_FATAL,
                format!("plane `{plane}` route declaration refused: {why}"),
            )
        })?;
        let public_url = has_public_url
            .then(|| {
                yaml::from_str::<Value>(&settled.source.0)
                    .ok()
                    .and_then(|d| d.str_of("public_url").map(str::to_owned))
            })
            .flatten();
        let mut caller_carriers: Vec<String> = Vec::new();
        for (_, place, field, _) in carriers {
            if place == busbar_plugin_sdk::auth::CF_HEADER
                && !caller_carriers.iter().any(|c| c == &field)
            {
                caller_carriers.push(field);
            }
        }
        let plane_bag = settled.bag(plane_spec);
        Ok(Self {
            term: term.to_owned(),
            catalog,
            legacy: spec.is_some_and(|s| s.legacy),
            public_url,
            authorization_servers: authorization_servers(settled, term, adopts),
            plane_bag,
            routes,
            members,
            sets,
            section_hooks: settled.plane_hooks(term),
            unmounted,
            enveloped,
            said,
            protocol_auth,
            authored,
            kinds,
            admin_config,
            admin,
            line_route,
            parties,
            verify_policies,
            head_spans,
            outbound_allow_private: settled.outbound.allow_private,
            caller_carriers,
            head_read,
            tick_s,
            session_ceiling_s,
            retain_max,
            max_honored_retry_after_secs: settled.max_honored_retry_after_secs(),
        })
    }

    /// Whether the plane is lent client head field `name`: one its `D_HEAD_READ` names (exact, or by a `prefix*`); a
    /// plane that states none is lent every field core does not withhold (planes written before `D_HEAD_READ`).
    #[must_use]
    pub fn lends(&self, name: &str) -> bool {
        let named = |p: &String| match p.strip_suffix('*') {
            Some(stem) => name
                .get(..stem.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(stem)),
            None => p.eq_ignore_ascii_case(name),
        };
        self.head_read.is_empty() || self.head_read.iter().any(named)
    }

    impl_one! {
        /// Resolves the entry span name for `route` and incoming request head records (`D_HEAD_SPAN` first,
        /// then `D_ROUTE_SPAN`), preserving exact `head_spans` rule precedence in a single pass over `head`.
        #[must_use] pub fn entry_span<'a>(&'a self, route: &'a Route, head: Records<'_>) -> Option<&'a str> { if self.head_spans.is_empty() { return route.span.as_deref(); } let mut best: Option<(usize, bool)> = None; for rec in head.flatten() { if rec.tag != busbar_plugin_sdk::records::tag::PAIR { continue; } let Ok((name, val)) = rec.pair() else { continue; }; let limit = best.map_or(self.head_spans.len(), |(idx, _)| idx); for (idx, rule) in self.head_spans[..limit].iter().enumerate() { if !name.eq_ignore_ascii_case(&rule.field) || rule.prefix.as_deref().is_some_and(|p| !val.starts_with(p.as_bytes())) { continue; }; if let Some(&(_, own)) = rule.routes.iter().find(|(id, _)| *id == route.id) { best = Some((idx, own)); break; } }; if matches!(best, Some((0, _))) { break; } } match best { Some((_, true)) | None => route.span.as_deref(), Some((idx, false)) => self.head_spans[idx].span.as_deref() } }
        /// Resolves every member of `settled` (its provider entry and origin) with no plane: `--validate`'s check.
        pub fn check(settled: &Settled) -> Result<Self, Refusal> { Self::compile(settled, None, Records::new(&[])) }
        /// The route `method` and `path` (no query) match: the one with the most literal segments, and how many.
        pub fn route(&self, method: &str, path: &str) -> Option<&Route> { self.matched(method, path).map(|(_, route)| route) }
        /// The admin verb `method` and `path` (below the admin mount) match.
        pub fn admin_route(&self, method: &str, path: &str) -> Option<&Route> { best(&self.admin, method, path).map(|(_, route)| route) }
        /// [`Snapshot::route`] with its count of literal segments (the node picks the plane whose route is the most
        /// literal).
        pub fn matched(&self, method: &str, path: &str) -> Option<(usize, &Route)> { best(&self.routes, method, path) }
    }

    impl_one! {
        /// The METHOD_* bits of every route whose pattern `path` matches, whatever its method.
        pub fn allowed(&self, path: &str) -> u32 { self.routes.iter().filter(|r| matches(&r.pattern, path).is_some()).fold(0, |bits, r| bits | r.methods) }
    }

    impl_one! {
        /// The walk `name` names: a member set first (the group the operator named wins), else one member.
        pub fn walk(&self, name: &str) -> Option<Walk<'_>> { if let Some(set) = self.sets.iter().find(|s| s.name == name) { return Some(Walk::Set(set)); } self.members.iter().position(|m| m.name == name).map(Walk::Member) }
        /// The carrier the callers of `walk` present their own upstream key on, when it takes one: Busbar's key is then never sent.
        pub(crate) fn caller_of<'s>(&'s self, walk: Walk<'s>) -> Option<&'s Caller> { match walk { Walk::Set(set) => set.caller.as_ref(), Walk::Member(at) => self.members.get(at)?.caller.as_ref() } }
    }

    impl_one! {
        /// The walk kind route `id`'s admission names, falling back to any plane-wide `D_CHECKED_KIND`.
        pub fn kind(&self, id: u32) -> Option<&str> { self.kinds.iter().find(|(route, _)| *route == id).or_else(|| self.kinds.iter().find(|(route, _)| *route == 0)).map(|(_, kind)| kind.as_str()) }
    }

    impl_one! {
        /// Every name a caller may be granted here (each set and each member), sorted, once each.
        pub fn names(&self) -> Vec<&str> { let mut names: Vec<&str> = self.sets.iter().map(|s| s.name.as_str()).chain(self.members.iter().map(|m| m.name.as_str())).collect(); names.sort(); names.dedup(); names }
        pub fn set_names(&self) -> Vec<&str> { let mut names: Vec<&str> = self.sets.iter().map(|s| s.name.as_str()).collect(); names.sort(); names.dedup(); names }
    }
}

/// Extracts plane-owned member keys, whether unknown section member keys are refused, and the upstream name key.
pub fn plane_member_keys(
    image: &Image,
    is_section: bool,
    members: &[String],
) -> (Vec<String>, bool, Option<String>) {
    let Ok(items) = image.describe() else {
        return (Vec::new(), false, None);
    };
    let (mut keys, mut strict, mut upstream_name) = (Vec::new(), false, None);
    for rec in Records::new(&items).flatten() {
        match rec.tag {
            pt::D_WANT_KEY => {
                if let Some(k) = rec.text().ok().filter(|k| !k.is_empty()) {
                    if !keys.iter().any(|e| e == k) {
                        keys.push(k.to_owned());
                    }
                }
            }
            pt::D_PROVIDER_SCHEMA => {
                if let Some(doc) = rec
                    .text()
                    .ok()
                    .and_then(|t| json::parse_value(t.as_bytes()).ok())
                {
                    if is_section
                        && doc.get("additionalProperties").and_then(|v| v.as_bool()) == Some(false)
                    {
                        strict = true;
                    }
                    for (k, _) in doc
                        .get("properties")
                        .and_then(|v| v.as_object())
                        .into_iter()
                        .flat_map(|o| o.iter())
                    {
                        if !keys.iter().any(|e| e == k) {
                            keys.push(k.to_owned());
                        }
                    }
                }
            }
            g::D_SCHEMA if upstream_name.is_none() => {
                if let Ok(doc) = json::parse_value(rec.body) {
                    upstream_name = members.iter().find_map(|path| {
                        let parts: Vec<&str> = path.strip_prefix('/')?.split('/').collect();
                        find_upstream_name(&doc, &doc, &parts, 0)
                    });
                }
            }
            _ => {}
        }
    }
    (keys, strict, upstream_name)
}

fn find_upstream_name(
    root: &json::Value,
    node: &json::Value,
    parts: &[&str],
    depth: u8,
) -> Option<String> {
    if depth > 8 {
        return None;
    }
    if let Some(ptr) = node
        .get("$ref")
        .and_then(|v| v.as_str())
        .and_then(|s| s.strip_prefix("#/"))
    {
        let target = ptr.split('/').try_fold(root, |cur, seg| {
            cur.get(seg.replace("~1", "/").replace("~0", "~").as_str())
        })?;
        return find_upstream_name(root, target, parts, depth + 1);
    }
    for kw in ["anyOf", "oneOf", "allOf"] {
        if let Some(found) = node.get(kw).and_then(|v| v.as_array()).and_then(|a| {
            a.iter()
                .find_map(|b| find_upstream_name(root, b, parts, depth + 1))
        }) {
            return Some(found);
        }
    }
    let Some((&head, tail)) = parts.split_first() else {
        return node
            .get("properties")?
            .as_object()?
            .iter()
            .find_map(|(k, p)| {
                (p.get("x-busbar-role")?.as_str()? == "upstream-name").then(|| k.to_owned())
            });
    };
    let next = if head == "*" {
        node.get("additionalProperties")?
    } else {
        node.get("properties")?
            .get(head.replace("~1", "/").replace("~0", "~").as_str())?
    };
    find_upstream_name(root, next, tail, depth)
}

fn decode_pattern_key(pat: &str) -> Option<(String, bool)> {
    let (mut out, mut ci, mut b) = (
        String::new(),
        false,
        pat.strip_prefix('^')?.strip_suffix('$')?.as_bytes(),
    );
    while let Some(&c) = b.first() {
        if c == b'[' && b.len() >= 4 && b[3] == b']' && b[1].eq_ignore_ascii_case(&b[2]) {
            out.push(b[2] as char);
            ci = true;
            b = &b[4..];
        } else {
            out.push(c as char);
            b = &b[1..];
        }
    }
    Some((out, ci))
}

fn provider_schema_keys(text: &str) -> (Vec<(String, bool)>, bool) {
    let Ok(doc) = json::parse_value(text.as_bytes()) else {
        return (Vec::new(), false);
    };
    let deny = doc.get("additionalProperties").and_then(|v| v.as_bool()) == Some(false);
    let mut keys: Vec<_> = doc
        .get("properties")
        .and_then(|v| v.as_object())
        .into_iter()
        .flat_map(|o| o.iter().map(|(k, _)| (k.to_owned(), false)))
        .collect();
    if let Some(pats) = doc.get("patternProperties").and_then(|v| v.as_object()) {
        keys.extend(pats.iter().filter_map(|(p, _)| decode_pattern_key(p)));
    }
    (keys, deny)
}

impl_one! { fn key_matches(allowed: &[(String, bool)], key: &str) -> bool { allowed.iter().any(|(p, ci)| { if *ci { p.eq_ignore_ascii_case(key) } else { p == key } }) } }

/// Validates non-core provider keys (`providers.<name>`) against the owning plane's `D_PROVIDER_SCHEMA`.
#[must_use]
pub fn judge_providers(images: &[Image], settled: &Settled) -> Vec<String> {
    let mut refusals = Vec::new();
    let providers = || {
        settled
            .providers
            .iter()
            .filter(|p| !p.extra.is_empty() && !p.protocol.is_empty())
    };
    if providers().next().is_none() {
        return refusals;
    }
    let mut style_keys: Vec<String> = vec!["command".into(), "resource".into()];
    for img in images
        .iter()
        .filter(|i| i.kind == busbar_plugin_sdk::ffi::KindCode::Auth)
    {
        let Ok(bytes) = img.describe() else { continue };
        for rec in Records::new(&bytes)
            .flatten()
            .filter(|r| r.tag == g::D_SCHEMA)
        {
            if let Some(props) = json::parse_value(rec.body)
                .ok()
                .and_then(|d| d.get("properties").cloned())
            {
                if let Some(o) = props.as_object() {
                    style_keys.extend(o.iter().map(|(k, _)| k.to_owned()));
                }
                if let Some(sp) = props
                    .get("settings")
                    .and_then(|v| v.get("properties"))
                    .and_then(|v| v.as_object())
                {
                    style_keys.extend(sp.iter().map(|(k, _)| k.to_owned()));
                }
            }
        }
    }
    for p in providers() {
        let Some(img) = images
            .iter()
            .find(|i| i.is_plane() && i.declared().protocols.iter().any(|w| w == &p.protocol))
        else {
            continue;
        };
        let Ok(items) = img.describe() else { continue };
        let Some(text) = Records::new(&items)
            .flatten()
            .find(|r| r.tag == pt::D_PROVIDER_SCHEMA)
            .and_then(|r| r.text().ok())
        else {
            continue;
        };
        let (allowed, deny) = provider_schema_keys(text);
        if !deny {
            continue;
        }
        let expected = allowed
            .iter()
            .map(|(k, _)| format!("`{k}`"))
            .collect::<Vec<_>>()
            .join(", ");
        for k in p
            .extra
            .keys()
            .filter(|k| !style_keys.iter().any(|s| s == *k) && !key_matches(&allowed, k))
        {
            refusals.push(format!(
                "providers.{}: unknown field `{k}`, expected one of {expected} for protocol `{}`",
                p.name, p.protocol
            ));
        }
    }
    refusals
}

/// Projects `extra` (non-core provider keys serialized as canonical JSON) onto the keys declared by a plane's
/// `D_PROVIDER_SCHEMA`, returning a canonical UTF-8 JSON object (`"{}"` when none match).
fn project_provider(
    extra: &std::collections::BTreeMap<String, String>,
    schema_keys: &[(String, bool)],
) -> String {
    let pairs: Vec<String> = extra
        .iter()
        .filter(|(k, _)| key_matches(schema_keys, k))
        .map(|(k, v)| format!("{}:{v}", busbar_host::errors::quote(k)))
        .collect();
    format!("{{{}}}", pairs.join(","))
}

/// A minting credential's value, read straight into a buffer wiped on drop (its variable's or file's bytes adopted,
/// never copied into a plain `String`), a file's trailing whitespace dropped; `None` when it is unset, unreadable, empty or
/// `none`.
fn trim_secret(key: &CfgKey, mut value: SecureVec) -> Option<SecureVec> {
    let kept = value
        .as_slice()
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |at| at + 1);
    if kept == 0 {
        return None;
    }
    if matches!(key, CfgKey::File(_)) {
        value.truncate(kept);
    }
    Some(value)
}

fn secret_of(key: &CfgKey) -> Option<SecureVec> {
    trim_secret(key, crate::secrets::SecretCustody::read_static(key)?)
}

/// `key`'s value: `None` when it states none. With custody (a generation that will serve) every other key resolves or
/// says why, naming its module and never its value; `Err` never carries a plugin's own text.
fn resolve_secret(
    key: &CfgKey,
    custody: Option<&crate::secrets::SecretCustody>,
) -> Result<Option<SecureVec>, String> {
    let Some(custody) = custody else {
        return Ok(secret_of(key));
    };
    let module = match key {
        CfgKey::None => return Ok(None),
        CfgKey::Text(_) => "inline",
        CfgKey::Env(_) => "env",
        CfgKey::File(_) => "file",
        CfgKey::Module { module, .. } => module.as_str(),
    };
    let why = |class: &str| format!("(secret module '{module}') did not resolve: {class}");
    let read = match key {
        // A build that links no `env` or `file` module reads the source itself; a sealed file is never its own value.
        CfgKey::Env(_) | CfgKey::File(_) if !custody.admits(module) => {
            let sealed = busbar_config::stamp::LIFTED.marker;
            secret_of(key).filter(|v| !v.as_slice().starts_with(sealed))
        }
        _ => custody
            .resolve_key_coded_sync(key)
            .map_err(|(code, _)| why(crate::secrets::SecretCustody::class_text(code)))?
            .and_then(|value| trim_secret(key, value)),
    };
    read.map(Some)
        .ok_or_else(|| why("unset, unreadable or empty"))
}

fn resolve_text(
    key: &CfgKey,
    custody: Option<&crate::secrets::SecretCustody>,
) -> Result<Option<String>, String> {
    let Some(value) = resolve_secret(key, custody)? else {
        return Ok(None);
    };
    match std::str::from_utf8(value.as_slice()) {
        Ok(text) => Ok(Some(text.to_owned())),
        Err(_) if custody.is_none() => Ok(None),
        Err(_) => Err("resolved to a value that is not UTF-8 text".to_owned()),
    }
}

/// The refusal of a stated credential that did not resolve (BUSBAR-8020); `what` names it.
fn unresolved(what: &str, why: &str) -> Refusal {
    Refusal::new(CREDENTIAL_UNRESOLVED, format!("{what} {why}"))
}

/// The refusal text of `url`, which gives no dial origin: never the user name or password it may hold.
fn no_url(url: &str) -> String {
    if url.contains('@') {
        let why = "its URL is no http(s) URL (not shown: it may hold a user name or password)";
        return why.to_owned();
    }
    let shown = busbar_host::image::fetch::printable_url(url);
    format!("`{shown}` is no http(s) URL")
}

/// Whether at least one configured plane declares a `ROUTE_LINE` route (`--stdio`).
pub fn has_line_plane(images: &[busbar_host::Image], settled: &Settled) -> bool {
    images.iter().any(|img| {
        if !img.is_plane() {
            return false;
        }
        let d = img.declared();
        let written = d.term.as_deref().is_some_and(|t| settled.writes(t))
            || d.adopts.iter().any(|k| settled.writes(k));
        if !written {
            return false;
        }
        img.describe().ok().is_some_and(|bytes| {
            Records::new(&bytes).flatten().any(|rec| {
                rec.tag == busbar_plugin_sdk::plane::tag::D_ROUTE
                    && rec
                        .pod_tail::<RouteRec>()
                        .is_ok_and(|(r, _)| r.flags & ROUTE_LINE != 0)
            })
        })
    })
}

/// `--stdio` pre-flight refusal: empty `auth.chain` or unclaimed line carrier (`None` when ready to serve).
pub fn stdio_refusal(images: &[busbar_host::Image], settled: &Settled) -> Option<Refusal> {
    if settled.chains().data.is_empty() {
        return Some(Refusal::new(BOOT_FATAL, crate::authn::EMPTY_CHAIN));
    }
    if !has_line_plane(images, settled) {
        return Some(Refusal::new(
            BOOT_FATAL,
            "`--stdio`: no configured plane serves a line route",
        ));
    }
    None
}

/// What an opened minter is shared by: provider entries and authored instances are named apart.
#[derive(PartialEq, Eq)]
enum MinterKey<'s> {
    Provider(&'s str),
    Authored(&'s str),
}

impl_one! {
    /// Each member's minting binding (by member index; `None` for a member that mints nothing), opened over `images` on
    /// `transport` with the outbound store's trust and optional [`crate::secrets::SecretCustody`].
    pub fn minters_with(images: &[Image], settled: &Settled, snapshot: &Snapshot, transport: &Arc<busbar_host::kinds::Transport>, records: Option<&Arc<dyn busbar_host::needs::Records>>, audit: Option<&busbar_host::needs::Opening>, custody: Option<&crate::secrets::SecretCustody>,) -> Result<Vec<Option<Arc<Minter>>>, Refusal> { let refused = judge_bindings(images, settled, snapshot); if !refused.is_empty() { return Err(Refusal::new(BOOT_FATAL, refused.join("; "))); } let outbound = Arc::new(settled.outbound.clone()); let mut opened: Vec<(MinterKey<'_>, Arc<Minter>)> = Vec::new(); let mut out = Vec::with_capacity(snapshot.members.len()); let open_minter = |spec: mint::Spec<'_>| { Minter::open(images, spec, Arc::clone(transport), Arc::clone(&outbound), audit,).map(Arc::new) }; for member in &snapshot.members { let Some(style) = &member.mints else { out.push(None); continue; }; let Some(provider) = member.backing(settled) else { if let Some((name, module, config, word)) = snapshot.authored.iter().find(|(n, _, _, _)| n == style) { if let Some((_, minter)) = opened.iter().find(|(k, _)| *k == MinterKey::Authored(name)) { out.push(Some(Arc::clone(minter))); continue; } let (bound_cfg, bound_secrets, bound_trust) = match custody.and_then(|c| { mint::owner(images, name, word.as_deref().unwrap_or_default(), Some(module),).ok().map(|img| (c, img)) }) { Some((c, img)) => { let (rewritten, secrets, trust) = c.bind_config(img, config)?; (Some(rewritten), secrets, trust) } None => (None, Vec::new(), std::collections::HashMap::new()), }; let spec = mint::Spec { provider: &member.name, style: word.as_deref().unwrap_or_default(), secrets: bound_secrets, trust: bound_trust, records: records.cloned(), name: Some(name), module: Some(module), config: Some(bound_cfg.as_deref().unwrap_or(config)), accept: Accept(settled.accept(&["identity-providers", name])),..Default::default() }; let minter = open_minter(spec)?; opened.push((MinterKey::Authored(name), Arc::clone(&minter))); out.push(Some(minter)); } else if let Some(connection) = member.connection.as_deref() { let inst_name = format!("{}-{}-connection", snapshot.term, member.name); let spec = mint::Spec { provider: &member.name, style, records: records.cloned(), settings: Some(connection), name: Some(&inst_name), accept: Accept(u8::from(member.accepts_plaintext)),..Default::default() }; out.push(Some(open_minter(spec)?)); } else { out.push(None); } continue; }; if let Some((_, minter)) = opened.iter().find(|(k, _)| *k == MinterKey::Provider(&provider.name)) { out.push(Some(Arc::clone(minter))); continue; } let credential = match provider.api_key.as_ref() { None | Some(CfgKey::None) => None, Some(key) => match custody { Some(c) => match c.resolve_key_coded_sync(key) { Ok(bytes) => bytes.and_then(|v| trim_secret(key, v)), Err((code, _)) if matches!(key, CfgKey::File(_) | CfgKey::Module { .. }) => { let m = match key { CfgKey::File(_) => "file", CfgKey::Module { module, .. } => module.as_str(), _ => "env", }; let class = crate::secrets::SecretCustody::class_text(code); return Err(Refusal::new(CREDENTIAL_UNRESOLVED, format!("provider '{}' api_key (secret module '{m}') did not resolve: {class}", provider.name),)); } Err(_) => None, }, None => secret_of(key), }, }; let mut bound = Bound::of(snapshot, member, provider, style); let mut authored_secrets: Vec<SecureVec> = Vec::new(); let mut authored_trust: std::collections::HashMap<u32, busbar_host::tls::Trust> = std::collections::HashMap::new(); if let (Some(_), Some(c), Some(cfg)) = (bound.module, custody, bound.config.as_deref()) { if let Ok(img) = mint::owner(images, &bound.name, &bound.style, bound.module) { let (rewritten, secrets, trust) = c.bind_config(img, cfg)?; bound.config = Some(rewritten); authored_secrets = secrets; authored_trust = trust; } } let spec = mint::Spec { provider: &provider.name, style: &bound.style, credential: if bound.module.is_some() { None } else { credential }, secrets: authored_secrets, trust: authored_trust, token_url: provider.token_url.as_deref(), scope: provider.scope.as_deref(), subject: provider.subject.as_deref(), records: records.cloned(), settings: bound.settings, name: Some(&bound.name), module: bound.module, config: bound.config.as_deref(), accept: Accept(match bound.module { Some(_) => settled.accept(&["identity-providers", &bound.name]), None => provider.accept, }), private_reach: provider.token_private_reach.clone(), }; let minter = open_minter(spec)?; opened.push((MinterKey::Provider(&provider.name), Arc::clone(&minter))); out.push(Some(minter)); } Ok(out) }
}

// Resolved outbound auth binding for one member (implicit style or authored `identity-providers` instance).
struct Bound<'s> {
    name: String,
    style: String,
    module: Option<&'s str>,
    config: Option<String>,
    settings: Option<&'s str>,
    /// For an authored instance, the core fill it took (`None`: none), judged one per instance.
    fill: Option<String>,
}

impl<'s> Bound<'s> {
    fn of(
        snapshot: &'s Snapshot,
        member: &Member,
        provider: &busbar_config::Provider,
        style: &str,
    ) -> Self {
        let stated = |bound: &str| {
            snapshot
                .protocol_auth
                .iter()
                .find(|(word, binding, _)| *word == member.protocol && binding == bound)
                .map(|(_, _, settings)| settings.as_str())
        };
        let authored = provider
            .style
            .as_deref()
            .filter(|word| *word == style)
            .and_then(|_| {
                snapshot
                    .authored
                    .iter()
                    .find(|(name, _, _, _)| name == style)
            });
        if let Some((name, module, config, word)) = authored {
            let (config, fill) = match word.as_deref().and_then(stated) {
                Some(settings) => filled(config, settings),
                None => (config.clone(), None),
            };
            return Self {
                name: name.clone(),
                style: word.clone().unwrap_or_default(),
                module: Some(module.as_str()),
                config: Some(config),
                settings: None,
                fill,
            };
        }
        let implicit = provider.style.is_none();
        Self {
            name: if implicit {
                format!("{}-{}-outbound", provider.name, member.protocol)
            } else {
                format!("{}-outbound", provider.name)
            },
            style: style.to_owned(),
            module: None,
            config: None,
            settings: stated(style).filter(|_| implicit),
            fill: None,
        }
    }
}

/// An authored instance's `config` with `stated`'s settings filled in under `settings` (the instance's own keys win),
/// and the fill it took (the keys core added, as JSON; `None` when it added none). Unreadable JSON fills nothing.
fn filled(config: &str, stated: &str) -> (String, Option<String>) {
    use busbar_plugin_sdk::json;
    let (Ok(mut doc), Ok(stated)) = (
        json::parse_value(config.as_bytes()),
        json::parse_value(stated.as_bytes()),
    ) else {
        return (config.to_owned(), None);
    };
    let Some(stated) = stated.as_object() else {
        return (config.to_owned(), None);
    };
    let Some(root) = doc.as_object_mut() else {
        return (config.to_owned(), None);
    };
    if root.get("settings").is_none() {
        root.insert("settings".to_owned(), json::Value::Object(json::Map::new()));
    }
    let Some(own) = root.get_mut("settings").and_then(|v| v.as_object_mut()) else {
        return (config.to_owned(), None);
    };
    let mut fill = json::Map::new();
    for (key, value) in stated.iter() {
        if own.get(key).is_none() {
            own.insert(key.clone(), value.clone());
            fill.insert(key.clone(), value.clone());
        }
    }
    if fill.is_empty() {
        return (config.to_owned(), None);
    }
    let fill = Some(json::to_string(&fill).unwrap_or_default());
    match json::to_string(&doc) {
        Ok(text) => (text, fill),
        Err(_) => (config.to_owned(), None),
    }
}

/// Runs `--validate` dry-run checks on explicitly styled provider outbound bindings (`<p>-outbound`).
pub fn judge_styled(images: &[busbar_host::Image], settled: &Settled) -> Vec<String> {
    let mut out = Vec::new();
    // The client transport `--validate`'s opens answer their NEEDs over: opened at the first open, once.
    let mut opening: Option<Option<busbar_host::needs::Opening>> = None;
    for provider in &settled.providers {
        let Some(word) = provider.style.as_deref().filter(|word| *word != "bearer") else {
            continue;
        };
        let declared = images
            .iter()
            .any(|image| declares(image, OUTBOUND_STYLE, word));
        if !declared || settled.identity_provider(word).is_some() {
            continue;
        }
        let accept = busbar_host::egress::Accept(provider.accept);
        let name = format!("{}-outbound", provider.name);
        let image = match busbar_host::mint::owner(images, &name, word, None) {
            Ok(image) => image,
            Err(why) => {
                out.push(why);
                continue;
            }
        };
        let key = provider
            .api_key
            .as_ref()
            .filter(|key| **key != busbar_config::Key::None);
        let config = busbar_host::mint::implicit_config_with_subject(
            word,
            key.is_some(),
            provider.token_url.as_deref(),
            provider.scope.as_deref(),
            provider.subject.as_deref(),
            None,
        );
        let refused = |error: &busbar_host::kinds::Declined| {
            format!(
                "provider '{}' {word} binding `auth.{name}` was refused: {error}",
                provider.name
            )
        };
        if let Err(error) =
            busbar_host::kinds::Auth::check(image, &name, config.as_bytes(), &[], accept)
        {
            out.push(refused(&error));
            continue;
        }
        // Credentials not resolvable offline (e.g. unset env vars) are deferred to boot.
        let resolvable = match key {
            Some(busbar_config::Key::Env(variable)) => !settled.unset.contains(variable),
            Some(busbar_config::Key::File(_)) => true,
            _ => false,
        };
        let Some(key) = key.filter(|_| resolvable) else {
            continue;
        };
        let from = reference_of(key);
        let credential_invalid = |text: &str| {
            Refusal::new(
                CREDENTIAL_INVALID,
                format!(
                    "provider '{}' {word} credential (from {from}) is invalid: {text}",
                    provider.name
                ),
            )
            .to_string()
        };
        let unresolved =
            |why: &str| format!("{name}: /credential: the secret reference at /credential {why}");
        let value = secret_of(key);
        if declares(
            image,
            busbar_plugin_sdk::auth::tag::D_JUDGE_CREDENTIAL,
            word,
        ) {
            let Some(value) = &value else {
                out.push(credential_invalid(&unresolved("could not be resolved")));
                continue;
            };
            let Some(resolved) = busbar_host::mint::resolved_config(&config, value.as_slice())
            else {
                out.push(credential_invalid(&unresolved(
                    "resolved to a value that is not UTF-8 text",
                )));
                continue;
            };
            match busbar_host::kinds::Auth::check(
                image,
                &name,
                resolved.as_slice(),
                &[value.as_slice()],
                accept,
            ) {
                Ok(()) => {}
                Err(busbar_host::kinds::Declined::Config { text, .. }) => {
                    out.push(credential_invalid(&text));
                    continue;
                }
                Err(error) => {
                    out.push(refused(&error));
                    continue;
                }
            }
        }
        // Open and immediately close the binding to surface credential validation refusals under --validate.
        let Some(opening) = opening
            .get_or_insert_with(|| validate_opening(images, settled))
            .as_ref()
        else {
            continue;
        };
        let secrets: Vec<&[u8]> = value.iter().map(|value| value.as_slice()).collect();
        let opening = opening.clone().holding(value.clone());
        if let Err(error) = busbar_host::kinds::Auth::probe(
            image,
            &name,
            config.as_bytes(),
            &opening,
            &secrets,
            accept,
        ) {
            out.push(match &error {
                busbar_host::kinds::Declined::Config { text, .. }
                | busbar_host::kinds::Declined::Failed { text, .. }
                    if text.starts_with("credential: ") =>
                {
                    format!(
                        "provider '{}' {word} credential (from {from}) is invalid: {}",
                        provider.name,
                        &text["credential: ".len()..]
                    )
                }
                _ => refused(&error),
            });
        }
    }
    out
}

// Builds the bootstrap `Opening` for `--validate` (data listener client transport + outbound trust, no records).
// Returns `None` if the transport fails to open so boot reports the transport failure directly.
fn validate_opening(images: &[Image], settled: &Settled) -> Option<busbar_host::needs::Opening> {
    let image = busbar_host::carriers::supplier(images, "listen").ok()?;
    let transport = busbar_host::kinds::Transport::open(image, "listen").ok()?;
    Some(busbar_host::needs::Opening::new(
        Arc::new(transport),
        Arc::new(settled.outbound.clone()),
        None,
    ))
}

fn reference_of(key: &CfgKey) -> String {
    match key {
        CfgKey::Env(name) => format!("env:{name}"),
        CfgKey::File(path) => format!("file:{}", path.display()),
        CfgKey::Module { module, .. } => format!("module:{module}"),
        CfgKey::None => "none".to_owned(),
        CfgKey::Text(_) => "inline".to_owned(),
    }
}

const CREDENTIAL_INVALID: u16 = 3125;

/// Validates provider outbound bindings across `snapshot.members` against admitted auth `images`.
pub fn judge_bindings(
    images: &[busbar_host::Image],
    settled: &Settled,
    snapshot: &Snapshot,
) -> Vec<String> {
    let mut out = Vec::new();
    let push = |why: String, out: &mut Vec<String>| {
        if !out.contains(&why) {
            out.push(why);
        }
    };
    let authored = |name: &str| {
        matches!(
            settled.identity_provider(name),
            Some(busbar_config::Member::Provider {
                settings: Some(_),
                ..
            })
        )
    };
    // authored instance -> (provider, fill) per member reaching it.
    let mut reached: Vec<(String, String, Option<String>)> = Vec::new();
    for member in &snapshot.members {
        let Some(style) = &member.mints else {
            continue;
        };
        let Some(provider) = member.backing(settled) else {
            // A registration mints through its own `connection`, or the authored instance its `auth:` names.
            let bound = member.connection.is_some()
                || snapshot.authored.iter().any(|(name, ..)| name == style);
            if !bound {
                push(
                    format!(
                        "{}.{}: `auth: {style}` names no `identity-providers` entry that states `settings`",
                        snapshot.term, member.name
                    ),
                    &mut out,
                );
            }
            continue;
        };
        let bound = Bound::of(snapshot, member, provider, style);
        if bound.module.is_none() && authored(&bound.name) {
            push(
                format!(
                    "`auth.{}` is the name core gives an implicit outbound binding; name it in `providers.{}.auth`",
                    bound.name, provider.name
                ),
                &mut out,
            );
            continue;
        }
        if bound.module.is_some() {
            reached.push((
                bound.name.clone(),
                provider.name.clone(),
                bound.fill.clone(),
            ));
        }
        match busbar_host::mint::owner(images, &bound.name, &bound.style, bound.module) {
            Ok(image)
                if bound.module.is_some()
                    && !bound.style.is_empty()
                    && !declares(image, OUTBOUND_STYLE, &bound.style) =>
            {
                push(
                    format!(
                        "`auth.{}`: its module declares no outbound style `{}`",
                        bound.name, bound.style
                    ),
                    &mut out,
                );
            }
            Ok(_) => {}
            Err(why) => push(
                bound.module.map_or(why, |module| {
                    busbar_host::image::dir::not_admitted(
                        &settled.plugins,
                        images,
                        &bound.name,
                        module,
                    )
                }),
                &mut out,
            ),
        }
    }
    // One fill per authored instance: one provider, one value.
    for (instance, first, filled) in &reached {
        let group = || reached.iter().filter(|(name, _, _)| name == instance);
        if group().any(|(_, _, fill)| fill.is_some())
            && group().any(|(_, p, fill)| p != first || fill != filled)
        {
            push(
                format!(
                    "`auth.{instance}`: its core settings differ between the providers, wire formats or serving \
                     planes that reach it; write `settings` explicitly"
                ),
                &mut out,
            );
        }
    }
    out
}

/// The client config a dial of `host` is verified with: the outbound store's trust for the host, the entry's own
/// `tls.trust` anchors and `tls.pin_spki` pins on top.
fn client_for(
    settled: &Settled,
    own: Option<&busbar_host::tls::Trust>,
    host: &str,
) -> Result<busbar_host::tls::Client, String> {
    let mut trust = settled.outbound.trust(host);
    if let Some(own) = own {
        trust.anchors.extend(own.anchors.iter().cloned());
        trust.pins.extend(own.pins.iter().copied());
        if own.client_identity.is_some() {
            trust.client_identity.clone_from(&own.client_identity);
        }
    }
    busbar_host::tls::Client::new(&trust)
}

// Extracts mutating admin operations declaring `x-busbar-rate-class: config`; rejects invalid or loosened classes.
pub(crate) fn declared_config(
    admin: &[Route],
    fragment: Option<&str>,
) -> Result<Vec<(u32, u32)>, String> {
    use busbar_plugin_sdk::yaml::{self, prelude::*};
    let paths = fragment.and_then(|text| yaml::from_str::<Value>(text).ok());
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (pattern, item) in paths
        .as_ref()
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
    {
        let named = pattern.as_str().unwrap_or_default();
        for (op, operation) in item.pairs() {
            let Some(declared) = operation.get("x-busbar-rate-class") else {
                continue;
            };
            let refused = || {
                format!(
                    "admin path {named} declares x-busbar-rate-class where core cannot apply it: only `config`, on a \
                     mutating operation of one of the plane's admin routes"
                )
            };
            let op = op.as_str().unwrap_or_default().to_ascii_uppercase();
            let mutating = matches!(op.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            let bit = method_bit(&op).filter(|_| mutating && declared.as_str() == Some("config"));
            let route = bit.and_then(|bit| {
                admin
                    .iter()
                    .find(|r| r.pattern == named && r.methods & bit != 0)
                    .map(|r| (r.id, bit))
            });
            let Some((id, bit)) = route else {
                return Err(refused());
            };
            match out.iter_mut().find(|(at, _)| *at == id) {
                Some((_, methods)) => *methods |= bit,
                None => out.push((id, bit)),
            }
        }
    }
    Ok(out)
}

impl Snapshot {
    impl_one! {
        /// The longest member `at` may take to its response headers in `walk`: its set entry's cap, else its set's, else its own.
        pub fn attempt_timeout(&self, walk: Walk<'_>, at: usize) -> Option<Duration> { let of_set = match walk { Walk::Set(set) => set.members.iter().position(|&m| m == at).and_then(|p| set.labels.get(p)?.attempt_timeout_ms).map(Duration::from_millis), Walk::Member(_) => None }; of_set.or_else(|| self.members.get(at)?.attempt_timeout) }
    }

    /// Whether the plane holds its admin verb `method` on `path` to the config budget.
    pub fn holds_to_config(&self, method: &str, path: &str) -> bool {
        let (Some(route), Some(bit)) = (self.admin_route(method, path), method_bit(method)) else {
            return false;
        };
        self.admin_config
            .iter()
            .any(|(id, methods)| *id == route.id && methods & bit != 0)
    }
}

/// The route of `routes` `method` and `path` match with the most literal segments (the first on a tie), and how many.
fn best<'r>(routes: &'r [Route], method: &str, path: &str) -> Option<(usize, &'r Route)> {
    let bit = method_bit(method)?;
    let mut best: Option<(usize, &Route)> = None;
    for route in routes.iter().filter(|r| r.methods & bit != 0) {
        let Some(literal) = matches(&route.pattern, path) else {
            continue;
        };
        if best.is_none_or(|(most, _)| literal > most) {
            best = Some((literal, route));
        }
    }
    best
}

/// A method's METHOD_* bit.
fn method_bit(method: &str) -> Option<u32> {
    Some(match method {
        "POST" => 1 << 2,
        "GET" => 1 << 0,
        "PUT" => 1 << 3,
        "DELETE" => 1 << 5,
        "PATCH" => 1 << 4,
        "HEAD" => 1 << 1,
        "OPTIONS" => 1 << 6,
        "CONNECT" => 1 << 7,
        "TRACE" => 1 << 8,
        _ => return None,
    })
}

/// Whether `path` matches `pattern` (empty segments skipped on both; a literal matches exactly, `{name}` one
/// segment, a terminal `{*name}` the rest): the count of literal segments matched.
fn matches(pattern: &str, path: &str) -> Option<usize> {
    let mut want = pattern.split('/').filter(|s| !s.is_empty());
    let mut have = path.split('/').filter(|s| !s.is_empty());
    let mut literal = 0;
    loop {
        match (want.next(), have.next()) {
            (None, None) => return Some(literal),
            (Some(w), _) if w.starts_with("{*") => return want.next().is_none().then_some(literal),
            (Some(w), Some(_)) if w.starts_with('{') => {}
            (Some(w), Some(h)) if w == h => literal += 1,
            _ => return None,
        }
    }
}

/// A base URL's parts.
struct Origin {
    scheme: String,
    host: String,
    port: u16,
    authority: String,
    prefix: String,
}

impl Origin {
    fn of(url: &str) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        let default = match scheme.as_str() {
            "http" | "ws" => 80,
            "https" | "wss" => 443,
            _ => return None,
        };
        let (authority, tail) = rest
            .find(['/', '?', '#'])
            .map_or((rest, ""), |at| rest.split_at(at));
        // A URL never carries the credential: `user@` is no part of a dial host.
        if authority.contains('@') {
            return None;
        }
        let path = tail.split(['?', '#']).next().unwrap_or("");
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, port.parse().ok()?),
            _ => (authority, default),
        };
        if host.is_empty() {
            return None;
        }
        let authority = if port == default { host } else { authority }.to_owned();
        Some(Self {
            scheme,
            host: host.trim_matches(['[', ']']).to_owned(),
            port,
            authority,
            prefix: path.trim_end_matches('/').to_owned(),
        })
    }
}

/// The plane's default RFC 8707 resource audience: its block's `canonical_uri` (or an adopted
/// root block's `canonical_uri`), else `<public_url><mount>` when the plane declares `D_MOUNT` and
/// `public_url` is configured.
fn plane_audience(
    settled: &Settled,
    term: &str,
    adopts: &[String],
    mount: Option<&str>,
) -> Option<String> {
    let doc: Value = yaml::from_str(&settled.source.0).ok()?;
    let uri = doc
        .get(term)
        .and_then(|block| block.get("canonical_uri"))
        .and_then(Value::as_str)
        .or_else(|| {
            adopts.iter().find_map(|alt| {
                doc.get(alt.as_str())
                    .and_then(|block| block.get("canonical_uri"))
                    .and_then(Value::as_str)
            })
        });
    if let Some(uri) = uri {
        return Some(uri.to_owned());
    }
    let mount = mount?;
    let base = doc.str_of("public_url")?;
    Some(format!("{}{mount}", base.trim_end_matches('/')))
}

/// The plane block's `resource.authorization_servers`, else an adopted root block's, as written.
fn authorization_servers(settled: &Settled, term: &str, adopts: &[String]) -> Vec<String> {
    let doc: Option<Value> = yaml::from_str(&settled.source.0).ok();
    let block = |t: &str| doc.as_ref()?.get(t)?.get("resource");
    let of = |t: &str| block(t)?.seq_of("authorization_servers");
    let servers = of(term).or_else(|| adopts.iter().map(String::as_str).find_map(of));
    let words = servers.into_iter().flatten().filter_map(Value::as_str);
    words.map(str::to_owned).collect()
}

/// Path component of `settings.redirect_uri` (or top-level `redirect_uri`) on an authored identity-provider JSON bag.
fn callback_path_of(settings: &str) -> Option<String> {
    let doc = busbar_plugin_sdk::json::parse_value(settings.as_bytes()).ok()?;
    let uri = doc
        .get("settings")
        .and_then(|s| s.get("redirect_uri"))
        .or_else(|| doc.get("redirect_uri"))
        .and_then(|v| v.as_str())?;
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))?;
    let tail = &rest[rest.find('/')?..];
    let path = &tail[..tail.find(['?', '#']).unwrap_or(tail.len())];
    (!path.is_empty()).then(|| path.to_owned())
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod refusal_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authored_provider_redirect_uri_yields_its_callback_path() {
        assert_eq!(
            callback_path_of(r#"{"style":"caller-connection","settings":{"redirect_uri":"https://gw.example/auth/callback/tools?x=1"}}"#).as_deref(),
            Some("/auth/callback/tools")
        );
        assert_eq!(
            callback_path_of(r#"{"redirect_uri":"http://127.0.0.1:8080/auth/callback/pre#f"}"#)
                .as_deref(),
            Some("/auth/callback/pre")
        );
        assert_eq!(callback_path_of(r#"{"settings":{}}"#), None);
    }

    #[test]
    fn a_plane_is_lent_only_the_head_fields_its_head_read_names() {
        let plane = Snapshot {
            head_read: vec!["accept".to_owned(), "x-trace-*".to_owned()],
            ..Snapshot::default()
        };
        assert!(plane.lends("Accept"));
        assert!(plane.lends("x-trace-id"));
        assert!(!plane.lends("x-trace"), "a prefix needs its whole stem");
        assert!(!plane.lends("user-agent"));
        assert!(
            Snapshot::default().lends("user-agent"),
            "a plane written before D_HEAD_READ"
        );
    }

    #[test]
    fn a_route_pattern_matches_literals_params_and_a_terminal_rest() {
        assert_eq!(
            matches("/v1/chat/completions", "/v1/chat/completions"),
            Some(3)
        );
        assert_eq!(matches("/v1/chat/completions", "/v1/chat"), None);
        assert_eq!(matches("/v1/models/{model}", "/v1/models/gpt"), Some(2));
        assert_eq!(
            matches("/{provider}/v1/messages", "/x/v1/messages"),
            Some(2)
        );
        assert_eq!(
            matches("/v1beta/{*rest}", "/v1beta/models/a:generate"),
            Some(1)
        );
    }

    #[test]
    fn nonterminal_wildcard_pattern_does_not_match() {
        assert_eq!(matches("/files/{*rest}/metadata", "/files/private"), None);
    }

    #[test]
    fn origin_splits_query_and_fragment_from_authority() {
        let q = Origin::of("https://upstream.example?region=us").expect("origin");
        assert_eq!(q.host, "upstream.example");
        assert_eq!(q.authority, "upstream.example");
        assert_eq!(q.prefix, "");
        let f = Origin::of("https://upstream.example#frag").expect("origin");
        assert_eq!(f.host, "upstream.example");
        assert_eq!(f.prefix, "");
    }

    #[test]
    fn the_most_literal_route_wins_and_the_method_must_be_allowed() {
        let route = |id, methods, pattern: &str| Route {
            id,
            methods,
            flags: 0,
            caller: 1,
            scope: 2,
            issues: false,
            money: false,
            charges: None,
            audience: None,
            auth_instances: Vec::new(),
            media_listen: None,
            span: None,
            pattern: pattern.into(),
            ..Route::default()
        };
        let snapshot = Snapshot {
            routes: vec![
                route(9, 4, "/{provider}/chat/completions"),
                route(2, 4, "/v1/chat/completions"),
            ],
            ..Snapshot::default()
        };
        assert_eq!(
            snapshot.route("POST", "/v1/chat/completions").map(|r| r.id),
            Some(2)
        );
        assert_eq!(
            snapshot.route("POST", "/eu/chat/completions").map(|r| r.id),
            Some(9),
            "the pattern route matches the same shape"
        );
        assert_eq!(snapshot.route("GET", "/v1/chat/completions"), None);
        assert_eq!(method_bit("DELETE"), Some(1 << 5));
    }

    #[test]
    fn a_base_url_gives_its_dial_authority_and_path_prefix() {
        let origin = Origin::of("http://127.0.0.1:9000").expect("a URL");
        assert_eq!((origin.host.as_str(), origin.port), ("127.0.0.1", 9000));
        assert_eq!(origin.authority, "127.0.0.1:9000");
        assert_eq!(origin.prefix, "");
        let origin = Origin::of("https://api.openai.com/v1/").expect("a URL");
        assert_eq!(
            (origin.authority.as_str(), origin.port),
            ("api.openai.com", 443)
        );
        assert_eq!(origin.prefix, "/v1");
        let origin = Origin::of("http://h:80/x").expect("a URL");
        assert_eq!(origin.authority, "h");
        assert!(Origin::of("ftp://h").is_none());
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use busbar_plugin_sdk::records::{tag as g, Reply, Writer as _};

    /// A plane describing a bearer binding for `openai` only.
    fn described() -> Reply {
        let mut d = Reply::new();
        d.put_nested(pt::D_PROTOCOL_AUTH, |w| {
            w.put_text(g::TEXT, "openai")?;
            w.put_text(g::TEXT, "bearer")?;
            w.put_text(g::TEXT, "{}")
        })
        .expect("fits");
        d
    }

    fn settled(api_key: &str) -> Settled {
        let catalog =
            "weird:\n  protocol: weird\n  base_url: \"https://weird.example\"\n  error_map: {}\n";
        let text = format!(
            "config_version: 1\nproviders:\n  weird:\n{api_key}pools:\n  models:\n    m:\n      provider: weird\n"
        );
        busbar_config::load::read_with(&text, catalog, "providers.yaml".into()).expect("settles")
    }

    #[test]
    fn a_keyed_entry_whose_protocol_the_plane_binds_nothing_for_is_refused_as_rc1_refuses_it() {
        let d = described();
        let refused = Snapshot::compile(
            &settled("    api_key: { env: WEIRD_KEY }\n"),
            None,
            Records::new(d.as_bytes()),
        )
        .expect_err("a keyed entry with no binding is refused");
        assert!(
            refused.text.contains(
                "member 'm': provider 'weird' states no `auth:` and its plane states no outbound binding for the \
                 protocol 'weird'"
            ),
            "{}",
            refused.text
        );
        assert!(
            Snapshot::compile(
                &settled("    api_key: none\n"),
                None,
                Records::new(d.as_bytes())
            )
            .is_ok(),
            "a keyless entry binds nothing"
        );
        assert!(
            Snapshot::compile(
                &settled("    api_key: { env: WEIRD_KEY }\n"),
                None,
                Records::new(&[])
            )
            .is_ok(),
            "--validate's check judges no binding"
        );
    }

    /// A plane describing a `client-credentials` binding for `weird`, with its stated settings.
    fn credentialed() -> Reply {
        let mut d = Reply::new();
        d.put_nested(pt::D_PROTOCOL_AUTH, |w| {
            w.put_text(g::TEXT, "weird")?;
            w.put_text(g::TEXT, "client-credentials")?;
            w.put_text(g::TEXT, "{\"audience\":\"a\",\"scope\":\"plane\"}")
        })
        .expect("fits");
        d
    }

    fn authored(providers: &str, operator: &str) -> Settled {
        let catalog = "weird:\n  protocol: weird\n  base_url: \"https://weird.example\"\n  error_map: {}\n\
                       other:\n  protocol: weird\n  base_url: \"https://other.example\"\n  error_map: {}\n";
        let text = format!(
            "config_version: 1\nidentity-providers:\n{operator}providers:\n{providers}pools:\n  models:\n    m:\n      \
             provider: weird\n    n:\n      provider: other\n"
        );
        busbar_config::load::read_with(&text, catalog, "providers.yaml".into()).expect("settles")
    }

    #[test]
    fn an_auth_word_naming_an_authored_instance_binds_to_it_filled_as_rc1_fills_it() {
        let d = credentialed();
        let settled = authored(
            "  weird:\n    auth: corp\n  other:\n    api_key: none\n",
            "  corp:\n    module: oauth\n    settings:\n      style: client-credentials\n      settings: { scope: own }\n",
        );
        let ip = settled
            .identity_provider("corp")
            .expect("the authored instance");
        assert!(
            matches!(ip, busbar_config::Member::Provider { ref module, .. } if module == "oauth")
        );
        let snapshot =
            Snapshot::compile(&settled, None, Records::new(d.as_bytes())).expect("compiles");
        assert_eq!(snapshot.authored.len(), 1);
        let member = snapshot
            .members
            .iter()
            .find(|m| m.provider == "weird")
            .expect("m");
        let provider = settled.provider("weird").expect("weird");
        let style = member
            .mints
            .as_deref()
            .expect("binds the authored instance");
        let bound = Bound::of(&snapshot, member, provider, style);
        assert_eq!(bound.name, "corp");
        assert_eq!(bound.style, "client-credentials");
        assert_eq!(bound.module, Some("oauth"));
        let config = bound.config.expect("its own config");
        assert!(
            config.contains("\"scope\":\"own\""),
            "its own keys win: {config}"
        );
        assert!(
            config.contains("\"audience\":\"a\""),
            "core fills the stated rest: {config}"
        );
        assert_eq!(bound.fill.as_deref(), Some("{\"audience\":\"a\"}"));
        // An unlinked module refuses in boot's words, naming the instance.
        let refused = judge_bindings(&[], &settled, &snapshot);
        assert_eq!(
            refused,
            vec![format!(
                "identity-providers.corp (module 'oauth') require(s) the plugin subsystem, but plugins.enabled is \
                 false (the default). With plugins off, a provider's `module:` must be one of the built-ins: keys. \
                 Set plugins.enabled: true and place the signed `kind: auth` plugin tarball(s) in the plugins \
                 directory ('{}'), or name a built-in.",
                settled.plugins.dir
            )]
        );
        let mut on = settled.clone();
        on.plugins.enabled = true;
        on.plugins.dir = "/nonexistent/busbar-plugins".to_owned();
        assert_eq!(
            judge_bindings(&[], &on, &snapshot),
            vec!["configured auth image is not admitted".to_owned()]
        );
    }

    #[test]
    fn an_authored_instance_two_providers_fill_differently_is_refused_as_rc1_refuses_it() {
        let d = credentialed();
        let settled = authored(
            "  weird:\n    auth: corp\n  other:\n    auth: corp\n",
            "  corp:\n    module: oauth\n    settings:\n      style: client-credentials\n",
        );
        let snapshot =
            Snapshot::compile(&settled, None, Records::new(d.as_bytes())).expect("compiles");
        let refused = judge_bindings(&[], &settled, &snapshot);
        assert!(
            refused.contains(
                &"`auth.corp`: its core settings differ between the providers, wire formats or serving planes that \
                  reach it; write `settings` explicitly"
                    .to_owned()
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn an_authored_instance_squatting_an_implicit_name_is_refused_as_rc1_refuses_it() {
        let d = credentialed();
        let settled = authored(
            "  weird:\n    api_key: { env: WEIRD_KEY }\n  other:\n    api_key: none\n",
            "  weird-weird-outbound:\n    module: oauth\n    settings:\n      style: client-credentials\n",
        );
        let snapshot =
            Snapshot::compile(&settled, None, Records::new(d.as_bytes())).expect("compiles");
        assert_eq!(
            judge_bindings(&[], &settled, &snapshot),
            vec![
                "`auth.weird-weird-outbound` is the name core gives an implicit outbound binding; name it in \
                 `providers.weird.auth`"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn validate_judges_only_styled_bindings_as_rc1_validate_does() {
        let settled = authored(
            "  weird:\n    auth: client-credentials\n",
            "  corp: { module: oidc }\n",
        );
        assert!(judge_styled(&[], &settled).is_empty());
        let settled = authored(
            "  weird:\n    api_key: { env: WEIRD_KEY }\n",
            "  corp: { module: oidc }\n",
        );
        assert!(judge_styled(&[], &settled).is_empty());
    }

    #[test]
    fn a_fill_never_overrides_the_instance_own_keys() {
        let (config, fill) = filled(
            "{\"style\":\"s\",\"settings\":{\"scope\":\"own\"}}",
            "{\"scope\":\"plane\",\"audience\":\"a\"}",
        );
        assert!(
            config.contains("\"scope\":\"own\"") && config.contains("\"audience\":\"a\""),
            "{config}"
        );
        assert_eq!(fill.as_deref(), Some("{\"audience\":\"a\"}"));
        let (config, fill) = filled("{\"style\":\"s\"}", "{\"scope\":\"plane\"}");
        assert!(
            config.contains("\"settings\":{\"scope\":\"plane\"}"),
            "{config}"
        );
        assert_eq!(fill.as_deref(), Some("{\"scope\":\"plane\"}"));
        let (config, fill) = filled(
            "{\"style\":\"s\",\"settings\":{\"scope\":\"own\"}}",
            "{\"scope\":\"plane\"}",
        );
        assert_eq!(config, "{\"style\":\"s\",\"settings\":{\"scope\":\"own\"}}");
        assert!(fill.is_none());
    }

    #[test]
    fn a_credential_reference_is_named_as_rc1_names_it() {
        assert_eq!(
            reference_of(&busbar_config::Key::Env("SA_JSON".into())),
            "env:SA_JSON"
        );
        assert_eq!(
            reference_of(&busbar_config::Key::File("/run/secrets/sa.json".into())),
            "file:/run/secrets/sa.json"
        );
        assert_eq!(reference_of(&busbar_config::Key::None), "none");
    }

    #[test]
    fn plaintext_acceptance_lifts_cleartext_member_to_loopback_only() {
        let member = |scheme: &str, accepts_plaintext: bool, private_reach: bool| Member {
            name: "m".into(),
            provider: "p".into(),
            provider_backed: true,
            protocol: "p".into(),
            upstream: "catalog-0".into(),
            scheme: scheme.into(),
            host: "127.0.0.1".into(),
            port: 8080,
            is_loopback: Some(true),
            authority: "127.0.0.1:8080".into(),
            prefix: String::new(),
            credential: None,
            bearer_lease: None,
            mints: None,
            connection: None,
            caller: None,
            connect_callback: None,
            probe: None,
            probe_timeout: None,
            max_requests: None,
            max_concurrent: None,
            attempt_timeout: None,
            tls: None,
            accepts_plaintext,
            upstream_name: None,
            private_reach,
            provider_json: "{}".into(),
            command: None,
            params: Vec::new(),
            hooks: Vec::new(),
        };
        use busbar_host::egress::Reach;
        assert_eq!(member("http", true, false).egress_reach(), Reach::Loopback);
        assert_eq!(member("ws", true, false).egress_reach(), Reach::Loopback);
        assert_eq!(member("https", true, false).egress_reach(), Reach::Public);
        assert_eq!(member("http", false, false).egress_reach(), Reach::Public);
        assert_eq!(member("https", false, true).egress_reach(), Reach::Private);
    }

    #[test]
    fn undescribed_snapshot_check_defers_byok_carrier_assembly() {
        let cfg = "\
config_version: 1
auth:
  chain: [keys]
providers:
  byok:
    protocol: alpha
    base_url: http://127.0.0.1:9
    api_key: none
    insecure_transport: { accept: plaintext, reason: test }
pools:
  models:
    m: { provider: byok }
  fast:
    upstream_credentials: passthrough
    members: [{ model: m }]
";
        let settled = busbar_config::load::read(cfg).expect("settles");
        assert!(
            Snapshot::check(&settled).is_ok(),
            "undescribed Snapshot::check should not run byok::assemble without plane carriers"
        );
    }

    fn leased(key: CfgKey, ttl: Duration, cached: &str) -> Arc<BearerLease> {
        let cached = Some(Secret(cached.to_owned()));
        Arc::new(BearerLease::new(key, None, ttl, cached))
    }

    async fn served(lease: &Arc<BearerLease>) -> Option<String> {
        match lease.resolve_async("m").await {
            Lease::Value(value) => Some(value.0.clone()),
            Lease::Revoked => None,
        }
    }

    #[tokio::test]
    async fn bearer_lease_fast_path_serves_cached_and_refreshes_after_ttl() {
        let key = || CfgKey::Text("secret-v2".into());
        let lease = leased(key(), Duration::from_secs(60), "Bearer secret-v1");
        assert_eq!(served(&lease).await.as_deref(), Some("Bearer secret-v1"));
        let expired = leased(key(), Duration::ZERO, "Bearer secret-v1");
        assert_eq!(served(&expired).await.as_deref(), Some("Bearer secret-v2"));
    }

    #[tokio::test]
    async fn bearer_lease_first_miss_grants_full_ttl_grace_before_revoking() {
        let missing = CfgKey::File("/nonexistent/busbar-lease-grace-test-secret".into());
        // Far longer than the test: only `lapse` ends a lease, never a slow runner.
        let ttl = Duration::from_secs(10);
        let lease = leased(missing, ttl, "Bearer cached");
        let lapse = || {
            let past = std::time::Instant::now().checked_sub(ttl);
            crate::lock_of(&lease.state).1 = past.expect("the host is up longer than a lease");
            lease.fast.store(None);
        };
        // The first renewal misses: the cached secret is served for one full lease more.
        lapse();
        for _ in 0..3 {
            assert_eq!(served(&lease).await.as_deref(), Some("Bearer cached"));
        }
        assert_eq!(crate::lock_of(&lease.state).2, 1, "one scheduled miss");
        // The second scheduled miss revokes the credential.
        lapse();
        assert_eq!(served(&lease).await, None);
        // Stale-while-revalidate: while a refresh is held, concurrent callers receive stale cached value.
        let swr = leased(
            CfgKey::Text("new-secret".into()),
            Duration::ZERO,
            "Bearer stale",
        );
        let hold = swr.refresh.lock().await;
        assert_eq!(served(&swr).await.as_deref(), Some("Bearer stale"));
        drop(hold);
        assert_eq!(served(&swr).await.as_deref(), Some("Bearer new-secret"));
    }

    #[test]
    fn issuer_path_reserved_rejects_non_canonical_empty_segment_patterns() {
        let cfg = busbar_config::load::read("config_version: 1\n").expect("settles");
        for pat in [
            "/token/",
            "//token",
            "/jwks.json/",
            "/.well-known//openid-configuration",
            "/auth//delegate",
            "/auth/delegate/",
            "/auth//delegate/foo",
        ] {
            let mut d = Reply::new();
            d.put_pod_tail(
                pt::D_ROUTE,
                &RouteRec {
                    route: 1,
                    methods: 1,
                    flags: 0,
                    auth: 0,
                },
                pat.as_bytes(),
            )
            .expect("fits");
            let err = Snapshot::compile(&cfg, None, Records::new(d.as_bytes())).expect_err(
                &format!("non-canonical reserved pattern `{pat}` must be refused"),
            );
            assert!(
                err.text.contains("reserves"),
                "unexpected refusal for `{pat}`: {}",
                err.text
            );
        }
    }

    #[test]
    fn unbound_signed_route_gate_drops_admin_and_line_routes_too() {
        let cfg = busbar_config::load::read("config_version: 1\n").expect("settles");
        let mut d = Reply::new();
        d.put_pod_tail(
            pt::D_ROUTE,
            &RouteRec {
                route: 1,
                methods: 1,
                flags: ROUTE_ADMIN,
                auth: 0,
            },
            b"/admin-hook",
        )
        .expect("admin route");
        d.put_pod(
            pt::D_ROUTE_CALLER,
            &RouteCallerRec {
                route: 1,
                class: CALLER_SIGNED,
            },
        )
        .expect("admin caller");
        d.put_pod_tail(
            pt::D_ROUTE,
            &RouteRec {
                route: 2,
                methods: 1,
                flags: ROUTE_LINE,
                auth: 0,
            },
            b"/line",
        )
        .expect("line route");
        d.put_pod(
            pt::D_ROUTE_CALLER,
            &RouteCallerRec {
                route: 2,
                class: CALLER_SIGNED,
            },
        )
        .expect("line caller");
        let snap = Snapshot::compile(&cfg, None, Records::new(d.as_bytes())).expect("compiles");
        assert!(
            snap.admin.is_empty(),
            "unbound CALLER_SIGNED admin route must not be mounted"
        );
        assert!(
            snap.line_route.is_none(),
            "unbound CALLER_SIGNED line route must not be mounted"
        );
        assert_eq!(
            snap.said.len(),
            2,
            "both unbound signed routes must emit diagnostics: {:?}",
            snap.said
        );
    }

    #[test]
    fn malformed_route_charges_records_are_refused_atomically() {
        let cfg = busbar_config::load::read("config_version: 1\n").expect("settles");
        let build_with = |charges_body: &[u8]| {
            let mut d = Reply::new();
            d.put_pod_tail(
                pt::D_ROUTE,
                &RouteRec {
                    route: 1,
                    methods: 1,
                    flags: 0,
                    auth: 0,
                },
                b"/v1/chat",
            )
            .expect("route");
            d.put_pod(
                pt::D_ROUTE_ADMISSION,
                &RouteAdmissionRec {
                    route: 1,
                    scope: 0,
                    money: MONEY_UNIT,
                    callers: 0,
                },
            )
            .expect("admission");
            d.put(pt::D_ROUTE_CHARGES, charges_body).expect("charges");
            Snapshot::compile(&cfg, None, Records::new(d.as_bytes()))
        };
        // Short header (< 4 bytes) must fail.
        assert!(build_with(&[1, 0]).is_err(), "short header must be refused");
        // Truncated class name (len = 5, only 2 bytes follow) must fail.
        let mut trunc = 1u32.to_le_bytes().to_vec();
        trunc.extend_from_slice(&[5, b'a', b'b']);
        assert!(
            build_with(&trunc).is_err(),
            "truncated class name must be refused"
        );
        // Invalid UTF-8 class name must fail.
        let mut bad_utf8 = 1u32.to_le_bytes().to_vec();
        bad_utf8.extend_from_slice(&[2, 0xff, 0xfe]);
        assert!(
            build_with(&bad_utf8).is_err(),
            "invalid UTF-8 class name must be refused"
        );
        // Valid empty D_ROUTE_CHARGES (4-byte route id only) still clears money cleanly.
        let ok_empty = build_with(&1u32.to_le_bytes()).expect("valid empty charges");
        assert!(!ok_empty.routes[0].money);
        assert_eq!(ok_empty.routes[0].charges.as_deref(), Some(&[][..]));
        // Valid class list succeeds.
        let mut valid = 1u32.to_le_bytes().to_vec();
        valid.extend_from_slice(&[5, b'i', b'n', b'p', b'u', b't']);
        let ok_valid = build_with(&valid).expect("valid charges");
        assert!(ok_valid.routes[0].money);
        assert_eq!(
            ok_valid.routes[0].charges.as_deref(),
            Some(&["input".to_owned()][..])
        );
    }
}

#[cfg(test)]
mod minter_tests {
    use super::*;
    use busbar_plugin_sdk::auth;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Reply, Writer as _};

    const HEADER: &str = "x-fixture-binding";

    /// An outbound auth whose minted header names the binding it was opened with (its config's `settings.scope`).
    struct MintingAuth(String);

    impl Open for MintingAuth {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let scope = config.with(|bytes| {
                let doc = json::parse_value(bytes).ok()?;
                let scope = doc.get("settings").and_then(|s| s.get("scope"))?;
                scope.as_str().map(str::to_owned)
            });
            Ok(Self(scope.unwrap_or_default()))
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.methods(auth::M_OUTBOUND);
            d.item_text(OUTBOUND_STYLE, "fixture-mint");
            d.item_text(OUTBOUND_STYLE, "caller-connection");
        }
    }

    impl busbar_plugin_sdk::Auth for MintingAuth {
        async fn outbound(&self, _h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            reply
                .put_pair(auth::tag::SET_HEADER, HEADER, self.0.as_bytes())
                .map_err(Fail::from)?;
            reply.put_fact(auth::F_CACHE_S, 600).map_err(Fail::from)?;
            Ok(reply)
        }
    }

    mod minting_fx {
        use super::*;
        busbar_plugin_sdk::plugin!(Auth, MintingAuth, name: "engine-fixture-minting");
    }

    struct IdleTransport;

    impl Open for IdleTransport {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    impl busbar_plugin_sdk::Transport for IdleTransport {
        type Session = IdleTransport;
        fn begin(
            &self,
            _h: &Host,
            _conn: &busbar_plugin_sdk::transport::ConnInfo<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Self::Session, Fail> {
            Ok(IdleTransport)
        }
    }

    mod transport_fx {
        use super::*;
        busbar_plugin_sdk::plugin!(Transport, IdleTransport, name: "engine-fixture-idle-transport");
    }

    /// A compiled non-catalog plane's members, each with the minter `minters_with` opened for it.
    struct Opened(Vec<(Member, Option<Arc<Minter>>)>);

    impl Opened {
        /// Opens `members` (the `fixtures:` block's lines) beside provider `provider` and authored instance `corp`.
        fn of(provider: &str, members: &str) -> Self {
            let settled = busbar_config::load::read(&format!(
                "config_version: 1\nidentity-providers:\n  corp:\n    module: engine-fixture-minting\n    settings:\n      \
                 style: fixture-mint\n      settings: {{ scope: authored }}\nproviders:\n  {provider}:\n    \
                 protocol: alpha\n    base_url: \"https://provider.example\"\n    auth: fixture-mint\n    \
                 scope: provider\nfixtures:\n{members}"
            ))
            .expect("settles");
            let plane = busbar_config::Plane {
                term: "fixtures".to_owned(),
                members: vec!["/*".to_owned()],
                ..busbar_config::Plane::default()
            };
            let snapshot =
                Snapshot::compile(&settled, Some(&plane), Records::new(&[])).expect("compiles");
            let auth = busbar_host::admit(
                busbar_host::Linked {
                    alias: "engine-fixture-minting",
                    plugin: &minting_fx::PLUGIN,
                },
                0,
            )
            .expect("auth fixture admitted");
            let transport = busbar_host::admit(
                busbar_host::Linked {
                    alias: "engine-fixture-idle-transport",
                    plugin: &transport_fx::PLUGIN,
                },
                1,
            )
            .expect("transport fixture admitted");
            let transport = Arc::new(
                busbar_host::kinds::Transport::open(&transport, "listen").expect("transport opens"),
            );
            let minters = minters_with(&[auth], &settled, &snapshot, &transport, None, None, None)
                .expect("the bindings open");
            Self(snapshot.members.into_iter().zip(minters).collect())
        }

        fn at(&self, name: &str) -> (&Member, &Arc<Minter>) {
            let (member, minter) = self
                .0
                .iter()
                .find(|(member, _)| member.name == name)
                .expect("a compiled member");
            (member, minter.as_ref().expect("a minting member"))
        }

        /// The binding `name`'s minted header names.
        fn minted(&self, name: &str) -> String {
            let (_, minter) = self.at(name);
            let target = ("POST", "https://upstream.example");
            let lines =
                busbar_host::carriers::complete(minter.lines(target, "fixtures", name, name))
                    .expect("a runtime")
                    .expect("mints");
            let (_, value) = lines
                .iter()
                .find(|(field, _)| &**field == HEADER)
                .expect("the fixture header");
            String::from_utf8_lossy(value.as_slice()).into_owned()
        }
    }

    #[test]
    fn a_registration_named_as_a_provider_keeps_its_own_binding() {
        for (auth, own) in [
            ("{ connection: { scope: connection } }", "connection"),
            ("corp", "authored"),
        ] {
            // The provider's minter is opened before the registration's, then not at all.
            for backed in ["  backed: { provider: shared }\n", ""] {
                let opened = Opened::of(
                    "shared",
                    &format!(
                        "{backed}  shared: {{ url: \"https://registration.example\", auth: {auth} }}\n"
                    ),
                );
                assert_eq!(opened.at("shared").0.host, "registration.example");
                assert_eq!(opened.minted("shared"), own, "after `{backed}`");
                if !backed.is_empty() {
                    assert_eq!(opened.at("backed").0.host, "provider.example");
                    assert_eq!(opened.minted("backed"), "provider");
                }
            }
        }
    }

    #[test]
    fn a_provider_and_an_authored_instance_of_one_name_never_share_a_minter() {
        let backed = "  backed: { provider: corp }\n  backed-too: { provider: corp }\n";
        let inline = "  inline: { url: \"https://a.example\", auth: corp }\n  \
                      inline-too: { url: \"https://b.example\", auth: corp }\n";
        for members in [format!("{backed}{inline}"), format!("{inline}{backed}")] {
            let opened = Opened::of("corp", &members);
            for (name, own) in [
                ("backed", "provider"),
                ("backed-too", "provider"),
                ("inline", "authored"),
                ("inline-too", "authored"),
            ] {
                assert_eq!(opened.minted(name), own, "`{name}` of\n{members}");
            }
            let same = |a: &str, b: &str| Arc::ptr_eq(opened.at(a).1, opened.at(b).1);
            assert!(!same("backed", "inline"), "two bindings, one minter");
            assert!(same("backed", "backed-too"), "one provider, one minter");
            assert!(same("inline", "inline-too"), "one instance, one minter");
        }
    }
}
