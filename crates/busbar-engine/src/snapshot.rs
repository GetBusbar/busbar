// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The snapshot (RC3-DESIGN §1.4): what the request path reads of one plane, compiled once at boot from the settled
//! config and the plane's describe items, and read-only after: the plane's root term (its grant is
//! `allowed_<term>`), its data routes (D_ROUTE with its D_ROUTE_CALLER class and its D_ROUTE_ADMISSION scope), its
//! outbound binding per protocol word (D_PROTOCOL_AUTH), its members (each with its provider entry's protocol,
//! origin and credential, or its own registration URL) and its member sets.

use busbar_config::Settled;
use busbar_errors::Refusal;
use busbar_host::mint::declares;
use busbar_plugin_sdk::auth::tag::D_OUTBOUND_STYLE as OUTBOUND_STYLE;
use busbar_plugin_sdk::plane::{
    tag as pt, HeadRouteRec, RouteAdmissionRec, RouteCallerRec, RouteHeaderRec, RouteMediaRec,
    RouteRec, CALLER_SIGNED, MONEY_UNIT, ROUTE_ADMIN, ROUTE_LINE, ROUTE_RECOVERY, SCOPE_WALK,
};
use busbar_plugin_sdk::records::{Records, U32Rec};
use busbar_plugin_sdk::yaml::{self, prelude::*};

/// rc1's BOOT_FATAL_ERROR.
const BOOT_FATAL: u16 = 9007;
/// The legacy default catalog plane root term.
pub const LEGACY_TERM: &str = crate::frozen_customer_text::LEGACY_TERM;

/// One of the plane's routes: its id, method bits (METHOD_*), class (ROUTE_*), caller class, admission scope
/// (SCOPE_*; 0 when the describe states none) and path pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// `D_ROUTE_MEDIA` flags (`MS_REMOTE | MS_MIRROR_ONLY`), plus bit 31 when `accepts > 0`.
    pub media_flags: u32,
    /// Declared entry span name (`D_ROUTE_SPAN`), when present.
    pub span: Option<String>,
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The member's wire name (the name the request addresses).
    pub name: String,
    /// The provider entry it is served by (a registration: its own name).
    pub provider: String,
    /// The provider entry's protocol word.
    pub protocol: String,
    /// The configured upstream name the plane sees (`catalog-<n>`, as rc1 names a catalog destination; a
    /// registration's own name).
    pub upstream: String,
    /// `http` or `https`.
    pub scheme: String,
    /// The dial host and port.
    pub host: String,
    pub port: u16,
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
    /// The active health probe's interval, when the provider entry states `health: {mode: active}` and is not
    /// keyless (`api_key: none` is never probed, docs/configuration.md "Health probing").
    pub probe: Option<std::time::Duration>,
    /// Its lifetime request budget (`max_requests`), when it states a non-negative one.
    pub max_requests: Option<u64>,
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
}

impl Member {
    pub(crate) fn egress_reach(&self) -> busbar_host::egress::Reach {
        use busbar_host::egress::Reach as R;
        match (self.private_reach, self.accepts_plaintext) {
            (true, _) => R::Private,
            (false, true) if matches!(&*self.scheme, "http" | "ws") => R::Loopback,
            _ => R::Public,
        }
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
    /// Optional routing strategy word (e.g. `cheapest`, `fastest`, `least_busy`, `usage`).
    pub strategy: Option<String>,
    /// Whether a dispatched attempt that failed may be repeated on another member (default: `true` for catalog planes, `false` for section sets).
    pub repeatable: bool,
    /// Optional fallback member-set name (`on_exhausted.fallback`).
    pub fallback: Option<String>,
    /// Whether `weights:` or any member `weight:` was explicitly written (false = strict config order).
    pub explicit_weights: bool,
    /// Optional `(consecutive_n, base_cooldown_secs)` circuit breaker configuration.
    pub breaker: Option<(u64, u64)>,
    /// The carrier its callers present their own upstream key on, for a set whose members are
    /// `upstream_credentials: passthrough` (fixed at assembly; `None` for every other set).
    pub caller: Option<Caller>,
    /// Hook names attached directly to this member set (`hooks: [...]`).
    pub hooks: Vec<String>,
}

/// The one head field a passthrough set reads the caller's own upstream key from (rc1's `CallerCarrier`), and
/// whether its value is `Bearer <key>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub field: String,
    pub bearer: bool,
}

/// A credential: never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

/// A registration bearer with `auth.cache_max_s`: re-read from its source once the lease elapses, and dropped
/// (logging BUSBAR-8027 without naming any path or secret) once two consecutive renewals fail to resolve.
pub struct BearerLease {
    key: busbar_config::Key,
    ttl: std::time::Duration,
    state: std::sync::Mutex<(Option<Secret>, std::time::Instant, u8)>,
}

/// Outcome of resolving a leased registration bearer (`BearerLease::resolve`).
pub enum Lease {
    Value(String),
    Absent,
    Revoked,
}

impl BearerLease {
    fn new(key: busbar_config::Key, ttl: std::time::Duration, initial: Option<Secret>) -> Self {
        Self {
            key,
            ttl,
            state: std::sync::Mutex::new((initial, std::time::Instant::now(), 0)),
        }
    }

    /// Current `Bearer <secret>` header value, or [`Lease::Revoked`] once the source lapsed and was dropped.
    pub fn resolve(&self, member: &str) -> Lease {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (cached, checked, misses) = &mut *guard;
        if cached.is_some() && checked.elapsed() < self.ttl {
            return cached
                .as_ref()
                .map_or(Lease::Absent, |s| Lease::Value(s.0.clone()));
        }
        match self.key.value() {
            Some(val) => {
                let header = format!("Bearer {val}");
                *cached = Some(Secret(header.clone()));
                *checked = std::time::Instant::now();
                *misses = 0;
                Lease::Value(header)
            }
            None => {
                *misses = misses.saturating_add(1);
                if *misses >= 2 || cached.is_none() {
                    if cached.take().is_some() {
                        eprintln!(
                            " WARN busbar: BUSBAR-8027: member '{member}' upstream credential revoked at source; dropping cached credential"
                        );
                    }
                    *checked = std::time::Instant::now();
                    Lease::Revoked
                } else {
                    cached
                        .as_ref()
                        .map_or(Lease::Absent, |s| Lease::Value(s.0.clone()))
                }
            }
        }
    }
}

impl std::fmt::Debug for BearerLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerLease(..)")
    }
}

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
    /// Whether the plane declared `D_LEGACY_CLASS` (1.5.5's legacy rate-sheet plane).
    pub legacy: bool,
    /// Configured top-level `public_url` when the plane declared `D_PUBLIC_URL_PATH` (for RFC 9728 PRM).
    pub public_url: Option<String>,
    /// Scrubbed plane-visible settings JSON (no connection URLs, credentials, or TLS keys).
    pub plane_bag: String,
    pub routes: Vec<Route>,
    pub members: Vec<Member>,
    pub sets: Vec<Set>,
    /// Hook names attached at the plane section level (`<term>.hooks`).
    pub section_hooks: Vec<String>,
    /// The walk routes not mounted (their path patterns): the plane states wire formats and its block configures
    /// no member, so they have nothing to reach (rc1's empty-walk mount rule; D_ROUTE_EMPTY_WALK keeps one).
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
    /// Declared head-field entry-span rules (`D_HEAD_SPAN`), in describe order.
    pub head_spans: Vec<HeadSpan>,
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
    /// Compiles the plane `spec` declares (the legacy catalog plane when `None`) against its `describe` items.
    pub fn compile(
        settled: &Settled,
        spec: Option<&busbar_config::Plane>,
        describe: Records<'_>,
    ) -> Result<Self, Refusal> {
        Self::compile_with(settled, spec, describe, None)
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
        let mut media_routes: Vec<RouteMediaRec> = Vec::new();
        let mut route_spans: Vec<(u32, String)> = Vec::new();
        let mut head_spans: Vec<HeadSpan> = Vec::new();
        let mut enveloped = Vec::new();
        let mut kinds = Vec::new();
        let mut carriers: Vec<(String, String, Option<String>)> = Vec::new();
        let mut openapi: Option<String> = None;
        let mut schema_keys: Vec<(String, bool)> = Vec::new();
        // Whether the plane described itself (`--validate`'s check compiles with no describe: no binding is judged).
        let mut described = false;
        for rec in describe.flatten() {
            described = true;
            match rec.tag {
                pt::D_ADMIN_OPENAPI => openapi = rec.text().ok().map(str::to_owned),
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
                            caller: 0,
                            scope: 0,
                            issues: false,
                            money: false,
                            charges: None,
                            audience: None,
                            auth_instances: Vec::new(),
                            media_listen: None,
                            media_flags: 0,
                            span: None,
                            pattern: String::from_utf8_lossy(pattern).into_owned(),
                        });
                    }
                }
                pt::D_ROUTE_CALLER => callers.extend(rec.pod::<RouteCallerRec>()),
                pt::D_ROUTE_EMPTY_WALK => empty_walk.extend(rec.pod::<U32Rec>().map(|r| r.value)),
                pt::D_ROUTE_ISSUES => issuing.extend(rec.pod::<U32Rec>().map(|r| r.value)),
                pt::D_ROUTE_MEDIA => media_routes.extend(rec.pod::<RouteMediaRec>()),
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
                    if let Some(field) = field {
                        if !rts.is_empty() {
                            head_spans.push(HeadSpan {
                                field,
                                prefix,
                                span,
                                routes: rts,
                            });
                        }
                    }
                }
                pt::D_REFUSAL_ENVELOPE => {
                    enveloped.extend(rec.pod::<RouteHeaderRec>().map(|r| r.route))
                }
                pt::D_CHECKED_KIND => {
                    if let Ok(kind) = rec.text() {
                        if !kind.is_empty() {
                            kinds.push((0, kind.to_owned()));
                        }
                    }
                }
                pt::D_ROUTE_ADMISSION => {
                    if let Ok((admission, kind)) = rec.pod_tail::<RouteAdmissionRec>() {
                        if let Ok(kind) = std::str::from_utf8(kind) {
                            if !kind.is_empty() {
                                kinds.push((admission.route, kind.to_owned()));
                            }
                        }
                        admissions.push(admission);
                    }
                }
                pt::D_ROUTE_CHARGES => {
                    if let Some((head, mut tail)) = rec.body.split_at_checked(4) {
                        let id = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
                        let mut names = Vec::new();
                        while let Some((&len, rest)) = tail.split_first() {
                            let Some((name, after)) = rest.split_at_checked(usize::from(len))
                            else {
                                break;
                            };
                            if let Ok(text) = std::str::from_utf8(name) {
                                names.push(text.to_owned());
                            }
                            tail = after;
                        }
                        charges.push((id, names));
                    }
                }
                pt::D_MOUNT => {
                    if let Ok(text) = rec.text() {
                        mount = Some(text.to_owned());
                    }
                }
                pt::D_PUBLIC_URL_PATH => {
                    has_public_url = true;
                }
                pt::D_PROTOCOL_CALLER_CARRIER => {
                    if let Ok((head, tail)) = rec.pod_tail::<busbar_plugin_sdk::auth::CarrierRec>()
                    {
                        let mut word = None;
                        let mut field = None;
                        let mut scheme = None;
                        for item in Records::new(tail).flatten() {
                            let text = item.text().ok().map(str::to_owned);
                            match item.tag {
                                busbar_plugin_sdk::records::tag::TEXT => word = text,
                                busbar_plugin_sdk::auth::tag::DC_FIELD => field = text,
                                busbar_plugin_sdk::auth::tag::DC_SCHEME => scheme = text,
                                _ => {}
                            }
                        }
                        if let (busbar_plugin_sdk::auth::CF_HEADER, Some(word), Some(field)) =
                            (head.place, word, field)
                        {
                            carriers.push((word, field.to_ascii_lowercase(), scheme));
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
        for route in &mut routes {
            route.audience =
                route_audience(settled, term, route.id).or_else(|| default_aud.clone());
            route.auth_instances = settled.route_auth_instances(term, route.id);
            route.media_listen = settled
                .route_media_listen(term, route.id)
                .and_then(|s| s.parse::<std::net::IpAddr>().ok());
            if let Some(mr) = media_routes.iter().find(|m| m.route == route.id) {
                route.media_flags = mr.flags | if mr.accepts > 0 { 1 << 31 } else { 0 };
            }
            if let Some((_, name)) = route_spans.iter().find(|(id, _)| *id == route.id) {
                route.span = Some(name.clone());
            }
        }
        // The admin verbs (ROUTE_ADMIN) are served on the admin listener, below its mount; a line route
        // (ROUTE_LINE) is served on `--stdio`; neither is mounted on the HTTP data listener.
        let admin: Vec<Route> = routes
            .iter()
            .filter(|r| r.flags & ROUTE_ADMIN != 0)
            .cloned()
            .collect();
        let line_route: Option<Route> = routes.iter().find(|r| r.flags & ROUTE_LINE != 0).cloned();
        routes.retain(|r| r.flags & (ROUTE_ADMIN | ROUTE_LINE) == 0);
        // Core reserves its issuer and delegated-credential paths on the data listener: any plane route claiming one
        // refuses boot, naming the plane and the path (`issuer_path_reserved`).
        let plane = crate::audit::instance_of(term);
        for route in &routes {
            if route.pattern == "/auth/delegate" || route.pattern.starts_with("/auth/delegate/") {
                return Err(Refusal::new(
                    BOOT_FATAL,
                    format!(
                        "plane `{plane}` route declaration refused: route {} claims {}, a path core reserves for delegated credentials",
                        route.id, route.pattern
                    ),
                ));
            }
            let issuer_reserved = route.pattern
                == crate::frozen_customer_text::WELL_KNOWN_AUTH_SERVER
                || matches!(
                    route.pattern.as_str(),
                    "/token"
                        | "/authorize"
                        | "/register"
                        | "/revoke"
                        | "/jwks.json"
                        | "/.well-known/openid-configuration"
                );
            if issuer_reserved {
                return Err(Refusal::new(
                    BOOT_FATAL,
                    format!(
                        "plane `{plane}` route declaration refused: route {} claims {}, a path core reserves for its issuer",
                        route.id, route.pattern
                    ),
                ));
            }
        }
        // A signed route no opened auth instance judges is not mounted, and boot says so (rc1's
        // `signed_unbound_line`): the operator binds it by `routes.<id>.auth_instances` in the plane's block.
        let mut said = Vec::new();
        routes.retain(|route| {
            let unbound = route.caller == CALLER_SIGNED && !settled.binds_route(term, route.id);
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
        let mut clients: Vec<(&str, busbar_host::tls::Client)> = Vec::new();
        let section = if legacy {
            crate::frozen_customer_text::LEGACY_ADOPT_ROOT
        } else {
            term
        };
        for entry in entries {
            let refuse =
                |why: &str| Refusal::new(BOOT_FATAL, format!("{section}.{}: {why}", entry.name));
            let at = names.iter().position(|n| *n == entry.name).unwrap_or(0);
            let max_requests = entry.max_requests.and_then(|max| u64::try_from(max).ok());
            let (provider, url) = (entry.provider.as_deref(), entry.url.as_deref());
            if let (None, Some(url)) = (provider, url) {
                // A registration: its own URL, in the plane's own protocol, with no provider credential.
                let Some(origin) = Origin::of(url) else {
                    if legacy {
                        return Err(refuse(&format!("`{url}` is no http(s) URL")));
                    }
                    continue;
                };
                // Its client config: the outbound store's trust for its host, its own `tls:` on top.
                let tls = if origin.scheme == "https" || origin.scheme == "wss" {
                    match client_for(settled, entry.tls.as_ref(), &origin.host) {
                        Ok(client) => Some(client),
                        Err(why) if legacy => {
                            return Err(refuse(&format!("the TLS trust: {why}")));
                        }
                        Err(_) => continue,
                    }
                } else {
                    None
                };
                let plane_plaintext = settled.accept(&[term]) & 1 != 0;
                let initial_bearer = entry
                    .bearer
                    .as_ref()
                    .and_then(|key| resolve_text(key, custody))
                    .map(|key| Secret(format!("Bearer {key}")));
                let bearer_lease = match (entry.bearer.as_ref(), entry.bearer_cache_max_s) {
                    (Some(key), Some(secs)) => Some(std::sync::Arc::new(BearerLease::new(
                        key.clone(),
                        std::time::Duration::from_secs(secs.max(1)),
                        initial_bearer.clone(),
                    ))),
                    _ => None,
                };
                let credential = if bearer_lease.is_some() {
                    None
                } else {
                    initial_bearer
                };
                members.push(Member {
                    name: entry.name.clone(),
                    provider: entry.name.clone(),
                    protocol: entry
                        .protocol
                        .clone()
                        .or_else(|| spec.and_then(|spec| spec.protocols.first()).cloned())
                        .unwrap_or_default(),
                    upstream: entry.name.clone(),
                    scheme: origin.scheme,
                    host: origin.host,
                    port: origin.port,
                    authority: origin.authority,
                    prefix: origin.prefix,
                    credential,
                    bearer_lease,
                    mints: entry.style.clone().filter(|s| s != "bearer"),
                    connection: entry.connection.clone(),
                    connect_callback: entry.connect_callback.clone(),
                    probe: None,
                    max_requests,
                    tls,
                    accepts_plaintext: entry.accepts_plaintext
                        || plane_plaintext
                        || settled.upgraded,
                    upstream_name: entry.upstream_name.clone(),
                    private_reach: true,
                    provider_json: "{}".to_owned(),
                    command: None,
                    params: entry.params.clone(),
                    hooks: entry.hooks.clone(),
                });
                continue;
            }
            if let (None, None, Some(command)) = (provider, url, entry.command.as_ref()) {
                members.push(Member {
                    name: entry.name.clone(),
                    provider: entry.name.clone(),
                    protocol: entry
                        .protocol
                        .clone()
                        .or_else(|| spec.and_then(|spec| spec.protocols.first()).cloned())
                        .unwrap_or_default(),
                    upstream: entry.name.clone(),
                    scheme: String::new(),
                    host: String::new(),
                    port: 0,
                    authority: String::new(),
                    prefix: String::new(),
                    credential: None,
                    bearer_lease: None,
                    mints: None,
                    connection: None,
                    connect_callback: None,
                    probe: None,
                    max_requests,
                    tls: None,
                    accepts_plaintext: true,
                    upstream_name: entry.upstream_name.clone(),
                    private_reach: true,
                    provider_json: "{}".to_owned(),
                    command: Some(command.clone()),
                    params: entry.params.clone(),
                    hooks: entry.hooks.clone(),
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
            let Some(origin) = Origin::of(&provider.base_url) else {
                if legacy {
                    return Err(refuse(&format!(
                        "`{}` is no http(s) URL",
                        provider.base_url
                    )));
                }
                continue;
            };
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
                        Err(why) if legacy => {
                            let why = format!("the TLS trust of `{}`: {why}", provider.name);
                            return Err(refuse(&why));
                        }
                        Err(_) => continue,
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
            // rc1's `bind_providers`: a declared `auth:` style binds the auth image owning it (`<p>-outbound`, keyed or
            // not); a KEYED entry stating none binds its protocol's own binding (D_PROTOCOL_AUTH, `<p>-<d>-outbound`),
            // and one whose protocol the plane states no binding for is refused; a keyless one binds nothing.
            let keyed = provider
                .api_key
                .as_ref()
                .is_some_and(|key| *key != busbar_config::Key::None);
            let mints = match provider.style.as_deref() {
                Some("bearer") => None,
                Some(style) => Some(style.to_owned()),
                None if !keyed || bearer.contains(&provider.protocol) => None,
                None => match protocol_auth.iter().find(|(word, _, _)| *word == provider.protocol) {
                    Some((_, style, _)) => Some(style.clone()),
                    None if described => {
                        return Err(Refusal::new(
                            BOOT_FATAL,
                            format!(
                                "member '{}': provider '{}' states no `auth:` and its plane states no outbound \
                                 binding for the protocol '{}'",
                                entry.name, provider.name, provider.protocol
                            ),
                        ))
                    }
                    None => None,
                },
            };
            members.push(Member {
                name: entry.name.clone(),
                provider: provider.name.clone(),
                protocol: provider.protocol.clone(),
                // A registration naming a library entry is still the registration (its own name); only the catalog
                // serves `catalog-<n>` destinations.
                upstream: if catalog {
                    format!("catalog-{at}")
                } else {
                    entry.name.clone()
                },
                scheme: origin.scheme,
                host: origin.host,
                port: origin.port,
                authority: origin.authority,
                prefix: origin.prefix,
                credential: provider
                    .api_key
                    .as_ref()
                    .filter(|_| binds)
                    .and_then(|key| resolve_text(key, custody))
                    .map(|key| Secret(format!("Bearer {key}"))),
                bearer_lease: None,
                mints,
                connection: entry.connection.clone(),
                connect_callback: entry.connect_callback.clone(),
                probe: provider
                    .probe_secs
                    .filter(|_| provider.api_key != Some(busbar_config::Key::None))
                    .map(std::time::Duration::from_secs),
                max_requests,
                tls,
                accepts_plaintext: provider.accepts_plaintext
                    || (settled.accept(&[term]) & 1 != 0)
                    || settled.upgraded,
                upstream_name: entry.upstream_name.clone(),
                private_reach: provider.private_reach
                    || settled.upgraded
                    || settled.outbound.allow_private,
                provider_json: project_provider(&provider.extra, &schema_keys),
                command: None,
                params: entry.params.clone(),
                hooks: entry.hooks.clone(),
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
                for (m_idx, n) in listed.iter().enumerate() {
                    if let Some(pos) = members.iter().position(|m: &Member| m.name == *n) {
                        idx_list.push(pos);
                        let (w, caps) = raw_params
                            .and_then(|p| p.get(m_idx))
                            .cloned()
                            .unwrap_or((1, Vec::new()));
                        weights.push(w);
                        capacities.push(caps);
                    }
                }
                Set {
                    name: name.clone(),
                    members: idx_list,
                    weights,
                    capacities,
                    strategy: walks.set_strategies.get(set_idx).cloned().flatten(),
                    repeatable: walks
                        .set_repeatable
                        .get(set_idx)
                        .copied()
                        .flatten()
                        .unwrap_or(legacy),
                    fallback: walks.set_fallback.get(set_idx).cloned().flatten(),
                    explicit_weights: walks
                        .set_explicit_weights
                        .get(set_idx)
                        .copied()
                        .unwrap_or(false),
                    breaker: walks.set_breaker.get(set_idx).copied().flatten(),
                    caller: None,
                    hooks: walks.set_hooks.get(set_idx).cloned().unwrap_or_default(),
                }
            })
            .collect::<Vec<Set>>();
        // Passthrough sets (BYOK): each fixed to the one carrier its callers present their own key on.
        let sets = if spec.is_some() {
            crate::byok::assemble(settled, term, sets, &members, &carriers)?
        } else {
            sets
        };
        // The trust book's counterparties: each registration of a plane the catalog does not serve, with its
        // `trust.<term>` approval (none: nothing approved).
        let parties = if catalog {
            Vec::new()
        } else {
            let approvals = settled.approvals(term);
            members
                .iter()
                .map(|m| {
                    let approval = approvals.iter().find(|(name, _)| *name == m.name);
                    (
                        m.name.clone(),
                        approval.map(|(_, a)| a.clone()).unwrap_or_default(),
                    )
                })
                .collect()
        };
        // A plane that states wire formats walks the members its block configures: with none, its walk routes
        // have nothing to reach and are not mounted, but for one that states it serves an empty walk.
        // rc1's `ProviderAuth::Instance`: an entry's `auth:` naming an authored `identity-providers` instance (with
        // settings) binds to that instance, opened with its own settings, in place of a style's.
        let mut authored: Vec<(String, String, String, Option<String>)> = Vec::new();
        for member in &members {
            let Some(word) = settled
                .provider(&member.provider)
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
                    use busbar_plugin_sdk::json::JsonValueTrait as _;
                    busbar_plugin_sdk::json::parse_value(settings.as_bytes())
                        .ok()
                        .and_then(|doc| {
                            doc.get("style").and_then(|v| v.as_str()).map(str::to_owned)
                        })
                };
                authored.push((name, module, settings.into_string(), style));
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
        // rc1 refuses the plane at open when its admin fragment declares a rate class core cannot apply.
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
                    .and_then(|d| {
                        d.get("public_url")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
            })
            .flatten();
        let plane_bag = settled.bag(plane_spec);
        Ok(Self {
            term: term.to_owned(),
            catalog,
            legacy: spec.is_some_and(|s| s.legacy),
            public_url,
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
            head_spans,
        })
    }

    /// Resolves the entry span name for `route` and incoming request head records (`D_HEAD_SPAN` first,
    /// then `D_ROUTE_SPAN`).
    #[must_use]
    pub fn entry_span<'a>(&'a self, route: &'a Route, head: Records<'_>) -> Option<&'a str> {
        for rule in &self.head_spans {
            let Some(&(_, own)) = rule.routes.iter().find(|(id, _)| *id == route.id) else {
                continue;
            };
            let matched = head.flatten().any(|rec| {
                if rec.tag != busbar_plugin_sdk::records::tag::PAIR {
                    return false;
                }
                let Ok((name, val)) = rec.pair() else {
                    return false;
                };
                if !name.eq_ignore_ascii_case(&rule.field) {
                    return false;
                }
                rule.prefix
                    .as_deref()
                    .is_none_or(|p| val.starts_with(p.as_bytes()))
            });
            if matched {
                return if own {
                    route.span.as_deref()
                } else {
                    rule.span.as_deref()
                };
            }
        }
        route.span.as_deref()
    }

    /// Resolves every member of `settled` (its provider entry and origin) with no plane: `--validate`'s check.
    pub fn check(settled: &Settled) -> Result<Self, Refusal> {
        Self::compile(settled, None, Records::new(&[]))
    }

    /// The route `method` and `path` (no query) match: the one with the most literal segments, and how many.
    pub fn route(&self, method: &str, path: &str) -> Option<&Route> {
        self.matched(method, path).map(|(_, route)| route)
    }

    /// The admin verb `method` and `path` (below the admin mount) match.
    pub fn admin_route(&self, method: &str, path: &str) -> Option<&Route> {
        best(&self.admin, method, path).map(|(_, route)| route)
    }

    /// [`Snapshot::route`] with its count of literal segments (the node picks the plane whose route is the most
    /// literal).
    pub fn matched(&self, method: &str, path: &str) -> Option<(usize, &Route)> {
        best(&self.routes, method, path)
    }

    /// The METHOD_* bits of every route whose pattern `path` matches, whatever its method.
    pub fn allowed(&self, path: &str) -> u32 {
        self.routes
            .iter()
            .filter(|r| matches(&r.pattern, path).is_some())
            .fold(0, |bits, r| bits | r.methods)
    }

    /// The member named `name`.
    pub fn member(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.name == name)
    }

    /// The walk `name` names: a member set first (the group the operator named wins), else one member.
    pub fn walk(&self, name: &str) -> Option<Walk<'_>> {
        if let Some(set) = self.sets.iter().find(|s| s.name == name) {
            return Some(Walk::Set(set));
        }
        self.members
            .iter()
            .position(|m| m.name == name)
            .map(Walk::Member)
    }

    /// The walk kind route `id`'s admission names, falling back to any plane-wide `D_CHECKED_KIND`.
    pub fn kind(&self, id: u32) -> Option<&str> {
        self.kinds
            .iter()
            .find(|(route, _)| *route == id)
            .or_else(|| self.kinds.iter().find(|(route, _)| *route == 0))
            .map(|(_, kind)| kind.as_str())
    }

    /// Every name a caller may be granted here (each set and each member), sorted, once each.
    pub fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .sets
            .iter()
            .map(|s| s.name.as_str())
            .chain(self.members.iter().map(|m| m.name.as_str()))
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

/// Extracts plane-owned member keys, whether unknown section member keys are refused, and the upstream name key.
pub fn plane_member_keys(
    image: &busbar_host::Image,
    is_section: bool,
    members: &[String],
) -> (Vec<String>, bool, Option<String>) {
    use busbar_plugin_sdk::json::{JsonContainerTrait as _, JsonValueTrait as _};
    use busbar_plugin_sdk::plane::tag as pt;
    use busbar_plugin_sdk::records::tag as g;
    let Ok(items) = image.describe() else {
        return (Vec::new(), false, None);
    };
    let mut keys = Vec::new();
    let mut strict = false;
    let mut upstream_name = None;
    for rec in Records::new(&items).flatten() {
        match rec.tag {
            pt::D_WANT_KEY => {
                if let Ok(k) = rec.text() {
                    if !k.is_empty() && !keys.iter().any(|e| e == k) {
                        keys.push(k.to_owned());
                    }
                }
            }
            pt::D_PROVIDER_SCHEMA => {
                if let Ok(text) = rec.text() {
                    if let Ok(doc) = busbar_plugin_sdk::json::parse_value(text.as_bytes()) {
                        if is_section
                            && doc.get("additionalProperties").and_then(|v| v.as_bool())
                                == Some(false)
                        {
                            strict = true;
                        }
                        if let Some(props) = doc.get("properties").and_then(|v| v.as_object()) {
                            for (k, _) in props.iter() {
                                if !keys.iter().any(|e| e == k) {
                                    keys.push(k.to_owned());
                                }
                            }
                        }
                    }
                }
            }
            g::D_SCHEMA if upstream_name.is_none() => {
                if let Ok(doc) = busbar_plugin_sdk::json::parse_value(rec.body) {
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
    root: &busbar_plugin_sdk::json::Value,
    node: &busbar_plugin_sdk::json::Value,
    parts: &[&str],
    depth: u8,
) -> Option<String> {
    use busbar_plugin_sdk::json::{JsonContainerTrait as _, JsonValueTrait as _};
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
    use busbar_plugin_sdk::json::{JsonContainerTrait as _, JsonValueTrait as _};
    let Ok(doc) = busbar_plugin_sdk::json::parse_value(text.as_bytes()) else {
        return (Vec::new(), false);
    };
    let deny = doc.get("additionalProperties").and_then(|v| v.as_bool()) == Some(false);
    let mut keys: Vec<(String, bool)> = doc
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

fn key_matches(allowed: &[(String, bool)], key: &str) -> bool {
    allowed.iter().any(|(p, ci)| {
        if *ci {
            p.eq_ignore_ascii_case(key)
        } else {
            p == key
        }
    })
}

/// Validates non-core provider keys (`providers.<name>`) against the owning plane's `D_PROVIDER_SCHEMA`.
#[must_use]
pub fn judge_providers(images: &[busbar_host::Image], settled: &Settled) -> Vec<String> {
    use busbar_plugin_sdk::json::{JsonContainerTrait as _, JsonValueTrait as _};
    use busbar_plugin_sdk::records::tag as g;
    let mut style_keys: Vec<String> = vec!["command".into(), "resource".into()];
    for img in images
        .iter()
        .filter(|i| i.kind == busbar_plugin_sdk::ffi::KindCode::Auth)
    {
        if let Ok(items) = img.describe() {
            for rec in Records::new(&items)
                .flatten()
                .filter(|r| r.tag == g::D_SCHEMA)
            {
                if let Ok(doc) = busbar_plugin_sdk::json::parse_value(rec.body) {
                    if let Some(props) = doc.get("properties") {
                        if let Some(obj) = props.as_object() {
                            style_keys.extend(obj.iter().map(|(k, _)| k.to_owned()));
                        }
                        if let Some(sp) = props
                            .get("settings")
                            .and_then(|s| s.get("properties"))
                            .and_then(|v| v.as_object())
                        {
                            style_keys.extend(sp.iter().map(|(k, _)| k.to_owned()));
                        }
                    }
                }
            }
        }
    }
    let mut refusals = Vec::new();
    if settled.upgraded {
        return refusals;
    }
    for p in &settled.providers {
        if p.extra.is_empty() || p.protocol.is_empty() {
            continue;
        }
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
        for k in p.extra.keys() {
            if !style_keys.iter().any(|s| s == k) && !key_matches(&allowed, k) {
                refusals.push(format!("providers.{}: unknown field `{k}`, expected one of {expected} for protocol `{}`", p.name, p.protocol));
            }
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
    if schema_keys.is_empty() || extra.is_empty() {
        return "{}".to_owned();
    }
    let mut out = String::from("{");
    let mut first = true;
    for (k, v) in extra {
        if !key_matches(schema_keys, k) {
            continue;
        }
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&busbar_errors::quote(k));
        out.push(':');
        out.push_str(v);
    }
    out.push('}');
    out
}

/// A minting credential's value, read straight into a buffer wiped on drop (its variable's or file's bytes adopted,
/// never copied into a plain `String`), a file's trailing whitespace dropped; `None` when it is unset, unreadable, empty or
/// `none`.
fn secret_of(key: &busbar_config::Key) -> Option<busbar_plugin_sdk::secure::SecureVec> {
    use busbar_plugin_sdk::secure::SecureVec;
    let mut value = match key {
        busbar_config::Key::Env(name) => SecureVec::from(std::env::var(name).ok()?.into_bytes()),
        busbar_config::Key::File(path) => SecureVec::from(std::fs::read(path).ok()?),
        busbar_config::Key::Text(text) => SecureVec::from(text.as_bytes()),
        busbar_config::Key::Module { .. } | busbar_config::Key::None => return None,
    };
    let kept = value
        .as_slice()
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |at| at + 1);
    if kept == 0 {
        return None;
    }
    // A file's trailing newline is not part of its key (rc1's `Key::value`).
    if matches!(key, busbar_config::Key::File(_)) {
        value.truncate(kept);
    }
    Some(value)
}

fn resolve_secret(
    key: &busbar_config::Key,
    custody: Option<&crate::secrets::SecretCustody>,
) -> Option<busbar_plugin_sdk::secure::SecureVec> {
    if let Some(custody) = custody {
        if let Ok(Some(mut value)) = custody.resolve_key_sync(key) {
            let kept = value
                .as_slice()
                .iter()
                .rposition(|b| !b.is_ascii_whitespace())
                .map_or(0, |at| at + 1);
            if kept == 0 {
                return None;
            }
            if matches!(key, busbar_config::Key::File(_)) {
                value.truncate(kept);
            }
            return Some(value);
        }
    }
    secret_of(key)
}

fn resolve_text(
    key: &busbar_config::Key,
    custody: Option<&crate::secrets::SecretCustody>,
) -> Option<String> {
    if let Some(sec) = resolve_secret(key, custody) {
        return std::str::from_utf8(sec.as_slice()).ok().map(str::to_owned);
    }
    key.value()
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

/// Each member's minting binding (by member index; `None` for a member that mints nothing), opened over `images` on
/// `transport` with the outbound store's trust: a binding that does not open refuses the generation.
pub fn minters(
    images: &[busbar_host::Image],
    settled: &Settled,
    snapshot: &Snapshot,
    transport: &std::sync::Arc<busbar_host::kinds::Transport>,
    records: Option<&std::sync::Arc<dyn busbar_host::needs::Records>>,
    audit: Option<&busbar_host::needs::Opening>,
) -> Result<Vec<Option<std::sync::Arc<busbar_host::mint::Minter>>>, Refusal> {
    minters_with(images, settled, snapshot, transport, records, audit, None)
}

/// [`minters`] with an optional [`crate::secrets::SecretCustody`] for resolving `Key::Module` credentials.
pub fn minters_with(
    images: &[busbar_host::Image],
    settled: &Settled,
    snapshot: &Snapshot,
    transport: &std::sync::Arc<busbar_host::kinds::Transport>,
    records: Option<&std::sync::Arc<dyn busbar_host::needs::Records>>,
    audit: Option<&busbar_host::needs::Opening>,
    custody: Option<&crate::secrets::SecretCustody>,
) -> Result<Vec<Option<std::sync::Arc<busbar_host::mint::Minter>>>, Refusal> {
    // rc1's `bind_providers` before anything opens: every refusal, joined as rc1's boot joins them.
    let refused = judge_bindings(images, settled, snapshot);
    if !refused.is_empty() {
        return Err(Refusal::new(BOOT_FATAL, refused.join("; ")));
    }
    let outbound = std::sync::Arc::new(settled.outbound.clone());
    let mut opened: Vec<(&str, std::sync::Arc<busbar_host::mint::Minter>)> = Vec::new();
    let mut out = Vec::with_capacity(snapshot.members.len());
    for member in &snapshot.members {
        let Some(style) = &member.mints else {
            out.push(None);
            continue;
        };
        let Some(provider) = settled.provider(&member.provider) else {
            // Inline registration referencing an operator-authored identity-providers instance.
            if let Some((name, module, config, word)) = snapshot
                .authored
                .iter()
                .find(|(name, _, _, _)| name == style)
            {
                if let Some((_, minter)) = opened.iter().find(|(p, _)| *p == name.as_str()) {
                    out.push(Some(std::sync::Arc::clone(minter)));
                    continue;
                }
                let (bound_cfg, bound_secret) = if let Some(c) = custody {
                    match busbar_host::mint::owner(
                        images,
                        name.as_str(),
                        word.as_deref().unwrap_or_default(),
                        Some(module.as_str()),
                    ) {
                        Ok(image) => {
                            let (rewritten, secrets, _) = c.bind_config(image, config)?;
                            (Some(rewritten), secrets.into_iter().next())
                        }
                        Err(_) => (None, None),
                    }
                } else {
                    (None, None)
                };
                let spec = busbar_host::mint::Spec {
                    provider: &member.name,
                    style: word.as_deref().unwrap_or_default(),
                    credential: bound_secret,
                    token_url: None,
                    scope: None,
                    records: records.cloned(),
                    settings: None,
                    name: Some(name.as_str()),
                    module: Some(module.as_str()),
                    config: Some(bound_cfg.as_deref().unwrap_or(config.as_str())),
                    accept: busbar_host::egress::Accept(
                        settled.accept(&["identity-providers", name.as_str()]),
                    ),
                };
                let minter = busbar_host::mint::Minter::open(
                    images,
                    spec,
                    std::sync::Arc::clone(transport),
                    std::sync::Arc::clone(&outbound),
                    audit,
                )?;
                let minter = std::sync::Arc::new(minter);
                opened.push((name.as_str(), std::sync::Arc::clone(&minter)));
                out.push(Some(minter));
            } else if let Some(connection) = member.connection.as_deref() {
                let inst_name = format!("{}-{}-connection", snapshot.term, member.name);
                let spec = busbar_host::mint::Spec {
                    provider: &member.name,
                    style,
                    credential: None,
                    token_url: None,
                    scope: None,
                    records: records.cloned(),
                    settings: Some(connection),
                    name: Some(&inst_name),
                    module: None,
                    config: None,
                    accept: busbar_host::egress::Accept(u8::from(member.accepts_plaintext)),
                };
                let minter = busbar_host::mint::Minter::open(
                    images,
                    spec,
                    std::sync::Arc::clone(transport),
                    std::sync::Arc::clone(&outbound),
                    audit,
                )?;
                out.push(Some(std::sync::Arc::new(minter)));
            } else {
                out.push(None);
            }
            continue;
        };
        if let Some((_, minter)) = opened.iter().find(|(p, _)| *p == provider.name) {
            out.push(Some(std::sync::Arc::clone(minter)));
            continue;
        }
        let mut legacy_keyfile_defer = false;
        let credential = match provider.api_key.as_ref() {
            None => None,
            Some(busbar_config::Key::None) => None,
            Some(key) => {
                // 1.5.5 jwt-bearer key-file migration (A-M2): an env var holding a filename rather than
                // inline JSON is validated as an existing regular file before write-back converts it.
                if settled.upgraded && style == "jwt-bearer" {
                    if let busbar_config::Key::Env(var) = key {
                        if let Ok(val) = std::env::var(var) {
                            if !val.trim_start().starts_with('{') {
                                let regular = !val.is_empty()
                                    && !val.chars().any(char::is_control)
                                    && std::fs::metadata(&val).is_ok_and(|m| m.is_file());
                                if !regular {
                                    return Err(Refusal::new(
                                        BOOT_FATAL,
                                        format!(
                                            "CONFIG: `auth.{}-outbound`: `/credential` was not converted to an existing key file",
                                            provider.name
                                        ),
                                    ));
                                }
                                let file_key =
                                    busbar_config::Key::File(std::path::PathBuf::from(&val));
                                match custody.map(|c| c.resolve_key_coded_sync(&file_key)) {
                                    Some(Ok(bytes)) => bytes,
                                    Some(Err(_)) => {
                                        // Over-bound regular file: let write_back convert it to `{ file: }`
                                        // first; boot.rs refuses it immediately after write_back with BUSBAR-8020.
                                        legacy_keyfile_defer = true;
                                        None
                                    }
                                    None => resolve_secret(&file_key, None),
                                }
                            } else {
                                resolve_secret(key, custody)
                            }
                        } else {
                            resolve_secret(key, custody)
                        }
                    } else {
                        resolve_secret(key, custody)
                    }
                } else if let Some(c) = custody {
                    match c.resolve_key_coded_sync(key) {
                        Ok(bytes) => bytes,
                        Err((code, _))
                            if matches!(
                                key,
                                busbar_config::Key::File(_) | busbar_config::Key::Module { .. }
                            ) =>
                        {
                            let module = match key {
                                busbar_config::Key::File(_) => "file",
                                busbar_config::Key::Module { module, .. } => module.as_str(),
                                _ => "env",
                            };
                            let class = crate::secrets::SecretCustody::class_text(code);
                            return Err(Refusal::new(
                                8020,
                                format!(
                                    "provider '{}' api_key (secret module '{module}') did not resolve: {class}",
                                    provider.name
                                ),
                            ));
                        }
                        Err(_) => None,
                    }
                } else {
                    resolve_secret(key, None)
                }
            }
        };
        if legacy_keyfile_defer {
            out.push(None);
            continue;
        }
        let mut bound = Bound::of(snapshot, member, provider, style);
        let mut authored_secret: Option<busbar_plugin_sdk::secure::SecureVec> = None;
        if bound.module.is_some() {
            if let (Some(c), Some(cfg)) = (custody, bound.config.as_deref()) {
                if let Ok(image) =
                    busbar_host::mint::owner(images, &bound.name, &bound.style, bound.module)
                {
                    let (rewritten, secrets, _) = c.bind_config(image, cfg)?;
                    bound.config = Some(rewritten);
                    authored_secret = secrets.into_iter().next();
                }
            }
        }
        let spec = busbar_host::mint::Spec {
            provider: &provider.name,
            style: &bound.style,
            // An authored instance holds its own credential in its own settings (bound to `$secret`);
            // core's implicit binding carries the entry's key.
            credential: if bound.module.is_some() {
                authored_secret
            } else {
                credential
            },
            token_url: provider.token_url.as_deref(),
            scope: provider.scope.as_deref(),
            records: records.cloned(),
            settings: bound.settings,
            name: Some(bound.name.as_str()),
            module: bound.module,
            config: bound.config.as_deref(),
            // An authored instance is judged by its own block's acceptance; core's binding by the provider's.
            accept: busbar_host::egress::Accept(match bound.module {
                Some(_) => settled.accept(&["identity-providers", bound.name.as_str()]),
                None => provider.accept,
            }),
        };
        let minter = busbar_host::mint::Minter::open(
            images,
            spec,
            std::sync::Arc::clone(transport),
            std::sync::Arc::clone(&outbound),
            audit,
        )?;
        let minter = std::sync::Arc::new(minter);
        opened.push((provider.name.as_str(), std::sync::Arc::clone(&minter)));
        out.push(Some(minter));
    }
    Ok(out)
}

/// One member's outbound binding as rc1's `bind_providers` resolves it: its instance name (`auth.<name>`), the style
/// it binds, and for an operator-authored instance (`auth:` naming an `identity-providers` entry, rc1's
/// `ProviderAuth::Instance`) its module and its own config, filled with the plane's stated settings for the
/// protocol when the instance states that binding's style (its own keys win); for the protocol's own binding, the
/// plane's settings.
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
            // rc1's instance names: a declared style's `<p>-outbound`, the protocol's own binding's `<p>-<d>-outbound`.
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
    use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueMutTrait as _};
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
    if root.get(&"settings").is_none() {
        root.insert(&"settings", json::Value::new_object());
    }
    let Some(own) = root.get_mut(&"settings").and_then(|v| v.as_object_mut()) else {
        return (config.to_owned(), None);
    };
    let mut fill = json::Map::new();
    for (key, value) in stated.iter() {
        if own.get(&key).is_none() {
            own.insert(&key, value.clone());
            fill.insert(&key, value.clone());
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

/// rc1's `--validate` judgement of provider outbound bindings (`outbound_refusals`): each provider whose `auth:` names
/// an outbound style some linked auth image declares, and names no `identity-providers` entry, binds `<p>-outbound`
/// as boot binds it. Its owner is judged (several owners refuse, in rc1's words); its settings by the owner's DRY_RUN
/// check, the credential a `$secret` handle (rc1's `check_endpoints_with_refs`); and, when the owner states
/// D_JUDGE_CREDENTIAL for the style and the credential resolves offline here (a set variable, a readable file), the
/// resolved credential by a second DRY_RUN check (rc1's `judge_credential`). Nothing is opened. rc1's `--validate`
/// judges no protocol-own binding (the no-row refusal) and no authored instance here: boot does.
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
        let config = busbar_host::mint::implicit_config(
            word,
            key.is_some(),
            provider.token_url.as_deref(),
            provider.scope.as_deref(),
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
        // rc1: a credential that does not resolve offline here (an unset variable; no credential) is the boot's to
        // judge, and its binding is neither judged nor opened.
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
        // rc1's bind of a reference that does not resolve (`resolve_refs`): a plan error at the credential's position.
        let unresolved =
            |why: &str| format!("{name}: /credential: the secret reference at /credential {why}");
        let value = secret_of(key);
        // 1.5.5 jwt-bearer key-file env var under `--validate` (upgrade_corpus 1.5.5/jwt_bearer):
        // an env var naming a file path rather than inline JSON is converted at first boot, not refused at validate.
        if settled.upgraded && word == "jwt-bearer" {
            if let busbar_config::Key::Env(_) = key {
                let is_json = value
                    .as_ref()
                    .and_then(|v| std::str::from_utf8(v.as_slice()).ok())
                    .is_some_and(|s| s.trim_start().starts_with('{'));
                if !is_json {
                    continue;
                }
            }
        }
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
        // rc1 then opens the binding as boot opens it (its NEEDs answered over the client transport, the credential
        // held) and closes it at once; a refusal of its credential is the provider's credential refusal.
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

/// The NEED answers `--validate`'s opens use (rc1's bootstrap NEEDs): the data listener's client transport, the
/// outbound store's trust, no records. `None` when the transport does not open (boot refuses that itself).
fn validate_opening(
    images: &[busbar_host::Image],
    settled: &Settled,
) -> Option<busbar_host::needs::Opening> {
    let image = busbar_host::carriers::supplier(images, "listen").ok()?;
    let transport = busbar_host::kinds::Transport::open(image, "listen").ok()?;
    Some(busbar_host::needs::Opening::new(
        std::sync::Arc::new(transport),
        std::sync::Arc::new(settled.outbound.clone()),
        None,
    ))
}

/// A credential reference as rc1 renders it (`shorthand_of`): the operator's `env:<NAME>` or `file:<path>`, `none`.
fn reference_of(key: &busbar_config::Key) -> String {
    match key {
        busbar_config::Key::Env(name) => format!("env:{name}"),
        busbar_config::Key::File(path) => format!("file:{}", path.display()),
        busbar_config::Key::Module { module, .. } => format!("module:{module}"),
        busbar_config::Key::None => "none".to_owned(),
        // An inline literal is refused at load (INLINE_LITERAL); it is never named.
        busbar_config::Key::Text(_) => "inline".to_owned(),
    }
}

/// rc1's CONFIG_PROVIDER_CREDENTIAL_INVALID.
const CREDENTIAL_INVALID: u16 = 3125;

/// rc1's `bind_providers` judgement of the provider outbound bindings `snapshot`'s members bind, over the linked
/// `images` (pure; boot runs it before opening them, `--validate` alone): each binding's owner, an authored instance
/// squatting an implicit binding's name, one fill per authored instance, and each bound authored instance's style
/// declared by its module, in rc1's words.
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
        let (Some(style), Some(provider)) = (&member.mints, settled.provider(&member.provider))
        else {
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
            // An authored instance whose module no admitted auth image answers refuses in rc1's words.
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
    }
    busbar_host::tls::Client::new(&trust)
}

/// rc1's `declared_rates`: each mutating operation of one of the `admin` routes that states `x-busbar-rate-class:
/// config` in the plane's D_ADMIN_OPENAPI `fragment` (keys the routes' patterns, values their operations), as
/// `(route id, METHOD_* bits)`. A plane may hold its own verb to the tighter config budget, never loosen one: a
/// declaration core cannot apply (another value, a non-mutating operation, no such admin route) refuses the plane,
/// in rc1's words naming the path. A fragment that does not read declares nothing.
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
        for (op, operation) in item.as_mapping().into_iter().flatten() {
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

/// A method's METHOD_* bit.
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

fn method_bit(method: &str) -> Option<u32> {
    let at = [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
    ]
    .iter()
    .position(|m| *m == method)?;
    Some(1 << at)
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
        let default = match scheme {
            "http" | "ws" => 80,
            "https" | "wss" => 443,
            _ => return None,
        };
        let (authority, tail) = rest
            .find(['/', '?', '#'])
            .map_or((rest, ""), |at| rest.split_at(at));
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
            scheme: scheme.to_owned(),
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
    let base = doc.get("public_url").and_then(Value::as_str)?;
    Some(format!("{}{mount}", base.trim_end_matches('/')))
}

/// An explicit per-route audience (`<term>.routes.<id>.audience`), when written.
fn route_audience(settled: &Settled, term: &str, id: u32) -> Option<String> {
    let doc: Value = yaml::from_str(&settled.source.0).ok()?;
    let routes = doc
        .get(term)
        .and_then(|block| block.get("routes"))
        .and_then(Value::as_mapping)?;
    for (key, value) in routes {
        let matched = key
            .as_str()
            .and_then(|s| s.parse::<u32>().ok())
            .or_else(|| key.as_u64().and_then(|n| u32::try_from(n).ok()));
        if matched == Some(id) {
            return value
                .get("audience")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
            media_flags: 0,
            span: None,
            pattern: pattern.into(),
        };
        let snapshot = Snapshot {
            routes: vec![
                route(9, 4, "/{provider}/v1/chat/completions"),
                route(2, 4, "/v1/chat/completions"),
            ],
            ..Snapshot::default()
        };
        assert_eq!(
            snapshot.route("POST", "/v1/chat/completions").map(|r| r.id),
            Some(2)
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
        // With plugins on and no skipped archive answering the module: rc1's bare line.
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
        // No linked image declares `client-credentials`: rc1's `--validate` judges nothing (boot refuses it).
        let settled = authored(
            "  weird:\n    auth: client-credentials\n",
            "  corp: { module: oidc }\n",
        );
        assert!(judge_styled(&[], &settled).is_empty());
        // A keyed entry stating no `auth:` is not judged at `--validate`, as in rc1.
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
            protocol: "p".into(),
            upstream: "catalog-0".into(),
            scheme: scheme.into(),
            host: "127.0.0.1".into(),
            port: 8080,
            authority: "127.0.0.1:8080".into(),
            prefix: String::new(),
            credential: None,
            bearer_lease: None,
            mints: None,
            connection: None,
            connect_callback: None,
            probe: None,
            max_requests: None,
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
}
