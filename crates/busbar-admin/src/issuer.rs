// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Built-in OAuth 2.1 authorization server over `oauth-as`.
//!
//! Serves only when `public_url`, a backing store, and at least one route with an audience are
//! configured; otherwise remains dormant without generating a signing key. Serves RFC 8414
//! metadata, JWKS, `/authorize` (with consent on the admin listener), `/token`, `/register`,
//! `/revoke`, device authorization, and PAR (under FAPI 2.0).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_config::{Key, Settled};
use busbar_engine::atrest::Sealer;
use busbar_engine::pipeline::{Door, Opened};
use busbar_engine::{Node, Serving};
use busbar_host::carriers::Request;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::records::{tag as g, Records};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::yaml::{self, prelude::*};
use oauth_as::server::{
    AssertionAudience, AuthorizationServer, RefreshRotation, ServerConfig, SystemClock,
};
use tokio::sync::OnceCell;

#[cfg(test)]
mod boot_tests;
mod cimd;
mod consent;
#[cfg(test)]
mod guard_tests;
#[cfg(test)]
mod judge_tests;
mod keep;
#[cfg(test)]
mod page_tests;
mod policy;
mod sender;
mod shared;
#[cfg(test)]
#[path = "issuer/shared_tests.rs"]
pub(crate) mod shared_tests;
mod sign;
#[cfg(test)]
mod store_tests;
mod throttle;
#[cfg(test)]
mod unit_tests;

pub use consent::CONSENT_PATH;
pub use sender::door;

/// Whether `path` belongs to the authorization-server mount (`/oauth/`).
pub(crate) fn owns_path(path: &str) -> bool {
    path.starts_with("/oauth/")
}
use sign::{Es256Key, Es256Verifier, Facade, Ps256Verifier};

type Server = AuthorizationServer<shared::Kept, SystemClock>;
type Service = oauth_as::http::AuthorizationService<shared::Kept, SystemClock>;

/// RFC 8414 section 3 metadata document path.
pub const METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
/// RFC 8414 `jwks_uri` path.
pub const JWKS_PATH: &str = "/jwks";
/// RFC 8628 device verification page path on the admin listener.
pub const OPERATOR_DEVICE_PATH: &str = "/oauth/device";
const METADATA_KIND: &[u8] = b"application/json;charset=UTF-8";

const FIELDS: [&str; 8] = [
    "issuer",
    "signing_key",
    "key_id",
    "default_grant",
    "access_token_ttl_secs",
    "refresh_token_ttl_secs",
    "fapi2",
    "clients",
];
const DEFAULT_ACCESS_TTL: u64 = 600;
const MAX_ACCESS_TTL: u64 = 24 * 60 * 60;
const DEFAULT_REFRESH_TTL: u64 = 30 * 24 * 60 * 60;
const MAX_REFRESH_TTL: u64 = 365 * 24 * 60 * 60;
const NO_RESOURCE: &str =
    "no route admits core-issued credentials, so no token it issued would be admitted";
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const NO_CUSTODY: &str = "core holds no at-rest key (it is derived from auth.signing_key) to seal \
     issuer credentials and tokens at rest, and issuer state is never kept in the store in the clear. \
     Set auth.signing_key (a secret reference).";

#[derive(Default)]
struct Settings {
    /// Legacy alias for `public_url`; must match `public_url` when set.
    issuer: Option<String>,
    signing_key: Option<Key>,
    key_id: String,
    default_grant: Vec<String>,
    access_ttl: Duration,
    refresh_ttl: Duration,
    fapi2: bool,
    clients: Vec<policy::Provisioned>,
}

/// RFC 6749 s3.3 scope token: printable ASCII excluding space, `"`, and `\`.
fn is_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
}

fn ttl(block: &Value, field: &str, default: u64, max: u64) -> Result<Duration, String> {
    let Some(value) = block.get(field).filter(|v| !v.is_null()) else {
        return Ok(Duration::from_secs(default));
    };
    match value.as_u64() {
        Some(secs) if (1..=max).contains(&secs) => Ok(Duration::from_secs(secs)),
        Some(secs) => Err(format!(
            "issuer.{field} `{secs}` is out of range: a lifetime is at least 1 second and at most {max} seconds"
        )),
        None => Err(format!(
            "issuer.{field}: invalid type, expected an unsigned integer"
        )),
    }
}

busbar_engine::impl_one! {
    /// `field` of the block as text: `None` when it is absent or null, any other type refused.
    fn text<'b>(block: &'b Value, field: &str) -> Result<Option<&'b str>, String> { let stated = block.get(field).filter(|v| !v.is_null()); stated.map(|v| { v.as_str().ok_or_else(|| format!("issuer.{field}: invalid type, expected a string")) }).transpose() }
}

fn settings(block: Option<&Value>) -> Result<Settings, String> {
    let mut out = Settings {
        key_id: "busbar-as-1".to_owned(),
        access_ttl: Duration::from_secs(DEFAULT_ACCESS_TTL),
        refresh_ttl: Duration::from_secs(DEFAULT_REFRESH_TTL),
        ..Settings::default()
    };
    let Some(block) = block.filter(|b| !b.is_null()) else {
        return Ok(out);
    };
    if !block.is_mapping() {
        return Err("issuer: invalid type, expected a mapping".to_owned());
    }
    if let Some(name) = crate::control::unknown_field(block, &FIELDS) {
        let expected = FIELDS
            .iter()
            .map(|f| format!("`{f}`"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "issuer: unknown field `{name}`, expected one of {expected}"
        ));
    }
    out.issuer = text(block, "issuer")?.map(str::to_owned);
    if let Some(kid) = text(block, "key_id")? {
        kid.clone_into(&mut out.key_id);
    }
    if let Some(v) = block.get("signing_key").filter(|v| !v.is_null()) {
        out.signing_key = Some(match (v.get("env").and_then(Value::as_str), v.get("file").and_then(Value::as_str), v.as_str()) {
            (Some(env), _, _) => Key::Env(env.to_owned()),
            (None, Some(file), _) => Key::File(file.into()),
            (None, None, Some(text)) => Key::Text(text.to_owned()),
            (None, None, None) => return Err("issuer.signing_key: a secret reference is inline text, {env: NAME} or {file: PATH}".to_owned()),
        });
    }
    if let Some(grant) = block.get("default_grant").filter(|v| !v.is_null()) {
        let Some(items) = grant.as_sequence() else {
            return Err("issuer.default_grant: invalid type, expected a sequence".to_owned());
        };
        for scope in items {
            let scope = scope.as_str().unwrap_or_default();
            if !is_scope_token(scope) {
                return Err(format!("issuer.default_grant entry `{scope}` is not a scope token. RFC 6749 section 3.3 allows printable ASCII except space, double quote and backslash."));
            }
            out.default_grant.push(scope.to_owned());
        }
    }
    out.access_ttl = ttl(
        block,
        "access_token_ttl_secs",
        DEFAULT_ACCESS_TTL,
        MAX_ACCESS_TTL,
    )?;
    out.refresh_ttl = ttl(
        block,
        "refresh_token_ttl_secs",
        DEFAULT_REFRESH_TTL,
        MAX_REFRESH_TTL,
    )?;
    out.clients = policy::clients(block.get("clients"))?;
    out.fapi2 = block
        .get("fapi2")
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_bool()
                .ok_or_else(|| "issuer.fapi2: invalid type, expected a boolean".to_owned())
        })
        .transpose()?
        .unwrap_or(false);
    Ok(out)
}

/// The written `issuer:` block: a bare or null one is no block.
fn written(doc: &Value) -> Option<&Value> {
    doc.get("issuer").filter(|v| !v.is_null())
}

fn names_store(doc: &Value) -> bool {
    doc.get("store").is_some_and(|v| !v.is_null())
}

/// What the document settles the issuer to be.
struct Identity {
    /// `public_url`, when one is written: with none, nothing is served.
    issuer: Option<String>,
    /// The PKCS#8 DER of `issuer.signing_key`, when one is written.
    key: Option<SecureVec>,
    admin_origin: Option<String>,
}

busbar_engine::impl_one! {
    /// The issuer's identity, signing key and approval-page address, or every reason they cannot stand. `--validate`,
    /// reload and boot all judge them here.
    fn identity(doc: &Value, cfg: &Settings, settled: &Settled) -> Result<Identity, Vec<String>> { let mut refusals = Vec::new(); let public_url = settled.public_url(); match (cfg.issuer.as_deref(), public_url.as_deref()) { (Some(legacy), None) => refusals.push(format!("issuer.issuer `{legacy}` is written and public_url is not. The issuer's identity is public_url, so nothing is issued: set `public_url: {legacy}`.")), (Some(legacy), Some(issuer)) if legacy.trim().trim_end_matches('/') != issuer => { refusals.push(format!("issuer.issuer `{legacy}` differs from public_url `{issuer}`. The issuer's identity is public_url; serving under it would change the identity clients discovered and void every token issued under `{legacy}`, so nothing is issued. Set public_url to `{legacy}`, or remove issuer.issuer to adopt public_url.")); } _ => {} } let key = match cfg.signing_key.as_ref().map(|key| key_material(key, cfg)) { None => None, Some(Ok(der)) => Some(der), Some(Err(why)) => { refusals.push(why); None } }; let admin_origin = admin_origin(doc, settled); if written(doc).is_some() && admin_origin.is_none() { refusals.push(format!("BUSBAR-3129: issuer: its approval pages are served on the admin listener and are reached only on a loopback address, and admin_listen is `{}`. Set `admin_listen: \"127.0.0.1:8081\"` (reach it through a tunnel), or remove `issuer:`.", settled.admin_listen.as_deref().unwrap_or("none"))); }; if refusals.is_empty() { Ok(Identity { issuer: public_url, key, admin_origin, }) } else { Err(refusals) } }
    /// `issuer.signing_key` resolved and checked: base64 of a PKCS#8 P-256 key.
    fn key_material(key: &Key, cfg: &Settings) -> Result<SecureVec, String> { let Some(b64) = key.value() else { return Err("issuer.signing_key: the reference was not resolved".to_owned()); }; let der = codec::base64_decode(b64.trim().as_bytes()).ok_or_else(|| { "the authorization server's signing key material is not base64".to_owned() })?; Es256Key::from_pkcs8_der(&cfg.key_id, &der)?; Ok(der) }
    /// Validates the `issuer:` config block for `--validate`, reload and boot before runtime preconditions are checked.
    pub fn judge(settled: &Settled) -> Vec<String> { let doc = yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null); let Some(block) = written(&doc) else { return Vec::new(); }; let cfg = match settings(Some(block)) { Ok(cfg) => cfg, Err(why) => return vec![why], }; let mut refusals = Vec::new(); if !names_store(&doc) { refusals.push("BUSBAR-3120: `issuer:` requires a configured `store:` to keep clients, codes and tokens".to_owned()); }; if settled.signing_key().is_none() { refusals.push(NO_CUSTODY.to_owned()); } refusals.extend(identity(&doc, &cfg, settled).err().unwrap_or_default()); refusals }
}

busbar_engine::impl_one! { fn say(level: &str, line: &str) { busbar_host::say!(if level == "INFO" { 3 } else { 2 }, "{level:>5} busbar: core issuer: {line}"); } }

/// Active OAuth 2.1 authorization server instance.
pub struct Issuer {
    origin: String,
    /// Admin listener origin hosting consent pages (`None` disables interactive flows).
    admin_origin: Option<String>,
    consent_url: Option<String>,
    server: Arc<Server>,
    service: Service,
    /// Plain-posture RFC 8414 metadata (`None` under FAPI 2.0, where `oauth-as` serves its own).
    metadata: Option<String>,
    sessions: Arc<consent::Sessions>,
    provisioned: Vec<oauth_as::client::Client>,
    /// Set once the store holds exactly the `issuer.clients` of `provisioned`.
    seeded: OnceCell<()>,
    registrations: Arc<throttle::Registrations>,
    ceiling: oauth_as::scope::ScopeSet,
    egress: Option<(
        Arc<busbar_host::kinds::Transport>,
        Arc<busbar_host::tls::Outbound>,
    )>,
    debug: bool,
}

impl std::fmt::Debug for Issuer {
    busbar_engine::impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Issuer") } }
}

busbar_engine::impl_one! {
    /// The unique audiences the served routes are bound to (each route's own, its plane's `canonical_uri` or its mount
    /// below `public_url`), in plane and route order.
    fn resources(servings: &[Serving]) -> Vec<String> { let mut out: Vec<String> = Vec::new(); let routes = servings.iter().flat_map(|s| &s.snapshot.routes); for audience in routes.filter_map(|r| r.audience.as_ref()) { if !out.contains(audience) { out.push(audience.clone()); } } out }
}

/// Returns the admin listener origin for loopback `admin_listen` addresses.
fn admin_origin(doc: &Value, settled: &Settled) -> Option<String> {
    let addr: std::net::SocketAddr = settled.admin_listen.as_deref()?.parse().ok()?;
    let scheme = if doc.get("admin_tls").is_some_and(|t| !t.is_null()) {
        "https"
    } else {
        "http"
    };
    addr.ip()
        .is_loopback()
        .then(|| format!("{scheme}://{addr}"))
}

/// The `public_url` this process would serve the issuer under had its signing state opened. A restart meets the same
/// failure, so [`restart_reason`] asks for none on its account.
static UNOPENED: Mutex<Option<String>> = Mutex::new(None);

busbar_engine::impl_one! {
    /// Why the generation `settled` compiles to (`servings`) needs a restart to be issued for: the issuer is built once,
    /// at boot, for the `public_url` and the route audiences of that time.
    pub(crate) fn restart_reason(running: Option<&Issuer>, settled: &Settled, servings: &[Serving]) -> Option<String> { let public_url = settled.public_url(); let audiences = resources(servings); let Some(issuer) = running else { let doc = yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null); let identity = public_url.filter(|_| { names_store(&doc) && settled.signing_key().is_some() && !audiences.is_empty() })?; let unopened = crate::lock_of(&UNOPENED).as_deref() == Some(identity.as_str()); return (!unopened).then(|| { "the core issuer serves this configuration, and it starts only at boot: restart to apply it".to_owned() }); }; if public_url.as_deref() != Some(issuer.origin.as_str()) { return Some(format!("public_url changes require a restart while the core issuer serves: it signs tokens as `{}`", issuer.origin)); } let config = issuer.server.config(); let served = config.protected_resources.as_deref().unwrap_or_default(); let same = served.len() == audiences.len() && audiences.iter().all(|a| served.contains(a)); (!same).then(|| { "route audience changes require a restart while the core issuer serves: it issues only for the audiences it started with".to_owned() }) }
}

/// The at-rest key derived from the secret `key` names.
fn sealer_of(
    key: &Key,
    field: &str,
    custody: Option<&busbar_engine::secrets::SecretCustody>,
) -> Result<Sealer, String> {
    let mut seed = busbar_engine::tokens::secret_of_with(key, field, custody)?;
    let sealer = Sealer::of_material(&seed);
    busbar_plugin_sdk::secure::wipe_bytes(&mut seed);
    sealer.map_err(|e| format!("issuer: the at-rest key: {e}"))
}

busbar_engine::impl_one! {
    /// Builds the issuer for `settled` over `node`; returns `Ok(None)` when dormant. `debug`: whether the process logs
    /// at debug level.
    pub fn build(settled: &Settled, node: &Node, debug: bool) -> Result<Option<Arc<Issuer>>, String> { build_with(settled, node, debug, None) }
    /// Like [`build`], resolving `{ module: ... }` `auth.signing_key` references through `custody` when provided.
    pub fn build_with(settled: &Settled, node: &Node, debug: bool, custody: Option<&busbar_engine::secrets::SecretCustody>) -> Result<Option<Arc<Issuer>>, String> { let doc = yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null); let block = written(&doc); let cfg = settings(block)?;
    // A configuration that cannot be served refuses boot when the block is written; else it is said and dormant.
    let refused = |why: String| -> Result<Option<Arc<Issuer>>, String> { if block.is_some() { Err(why) } else { say("WARN", &format!("serving nothing: {why}")); Ok(None) } }; let identity = match identity(&doc, &cfg, settled) { Ok(identity) => identity, Err(why) => return refused(why.join("; ")), }; let Some(public_url) = identity.issuer else { say("INFO", "serving nothing: public_url is not set, so it has no identity"); return Ok(None); }; let kept = match node.store() { Some(store) if names_store(&doc) => Arc::clone(store), _ => { return refused("BUSBAR-3120: no core store is open to keep issuer clients, codes and tokens".to_owned()); } }; let servings = node.servings(); let resources = resources(&servings); if resources.is_empty() { say("INFO", &format!("serving nothing: {NO_RESOURCE}")); return Ok(None); } let Some(signing) = settled.signing_key() else { return refused(NO_CUSTODY.to_owned()); }; let open = || -> Result<Issuer, String> { let current = sealer_of(&signing, "auth.signing_key", custody)?; let earlier = settled.signing_keys_verify_only(); let earlier = earlier.iter().enumerate().map(|(n, key)| { let field = format!("auth.signing_keys_verify_only[{n}]"); sealer_of(key, &field, custody) }); let ring = shared::Ring::new(current, earlier.collect::<Result<_, _>>()?); let der = match &identity.key { Some(der) => der.to_vec(), None => { let kept_key = keep::signing_key(&kept, &ring)?; say("WARN", "no issuer.signing_key configured; signing with the key generated once for the deployment and kept in the core store sealed under core's at-rest key. Set `issuer.signing_key` (a secret reference) to hold it in your own secret store."); kept_key } }; let key = Es256Key::from_pkcs8_der(&cfg.key_id, &der)?; let origin = identity.admin_origin.clone(); let store = Arc::clone(&kept); Issuer::over(&public_url, &cfg, key, resources, origin, store, ring) }; let mut issuer = match open() { Ok(issuer) => issuer, Err(why) => { *crate::lock_of(&UNOPENED) = Some(public_url); return refused(why); } }; issuer.egress = servings.first().map(|serving| { let outbound = Arc::new(settled.outbound.clone()); (Arc::clone(&serving.transport), outbound) }); issuer.debug = debug; Ok(Some(Arc::new(issuer))) }
}

impl Issuer {
    fn over(
        issuer: &str,
        cfg: &Settings,
        key: Es256Key,
        resources: Vec<String>,
        admin_origin: Option<String>,
        store: Arc<busbar_engine::store::CoreStore>,
        ring: impl Into<shared::Ring>,
    ) -> Result<Self, String> {
        let verification = admin_origin
            .as_deref()
            .map(|origin| format!("{origin}{OPERATOR_DEVICE_PATH}"))
            .unwrap_or_default();
        let jwks_uri = format!("{issuer}{JWKS_PATH}");
        let mut config = ServerConfig::new(issuer, verification);
        config.authorization_endpoint = Some(format!("{issuer}/authorize"));
        config.token_endpoint = Some(format!("{issuer}/token"));
        config.device_authorization_endpoint = Some(format!("{issuer}/device_authorization"));
        config.revocation_endpoint = Some(format!("{issuer}/revoke"));
        config.jwks_uri = Some(jwks_uri.clone());
        let ceiling = oauth_as::scope::ScopeSet::from_tokens(cfg.default_grant.iter().cloned())
            .map_err(|e| format!("issuer.default_grant: {e}"))?;
        let mut registration = oauth_as::registration::RegistrationConfig::new();
        registration.registration_endpoint = Some(format!("{issuer}/register"));
        registration.allowed_scopes.clone_from(&ceiling);
        registration.allowed_grant_types = vec![
            oauth_as::grant::GrantType::AuthorizationCode,
            oauth_as::grant::GrantType::RefreshToken,
        ];
        registration.management_enabled = false;
        config.registration = Some(Box::new(registration));
        config.access_token_ttl = cfg.access_ttl;
        config.refresh_token_ttl = Some(cfg.refresh_ttl);
        config.scopes_supported =
            (!cfg.default_grant.is_empty()).then(|| cfg.default_grant.clone());
        config.allowed_resources = Some(
            resources
                .iter()
                .map(|r| Box::<str>::from(r.as_str()))
                .collect(),
        );
        // The audience of a token whose grant names no resource: the one resource, else the issuer itself.
        let audience = match resources.as_slice() {
            [only] => only.clone(),
            _ => issuer.to_owned(),
        };
        config.protected_resources = Some(resources);
        config.access_token_format = oauth_as::jwt::AccessTokenFormat::Jwt(Box::new(
            oauth_as::jwt::JwtConfig::new(key, audience).with_jwks_uri(jwks_uri),
        ));
        if cfg.fapi2 {
            let mut par = oauth_as::par::ParConfig::new();
            par.pushed_authorization_request_endpoint = Some(format!("{issuer}/par"));
            par.require_pushed_authorization_requests = true;
            par.require_redirect_uri = true;
            config.par = Some(Box::new(par));
            config.require_dpop = true;
            config = config
                .with_refresh_rotation(RefreshRotation::Reuse)
                .with_assertion_audience(AssertionAudience::IssuerOnly)
                .with_jws_alg_allow_list(oauth_as::jwt::AlgAllowList::fapi());
        }
        let registrations = Arc::new(throttle::Registrations::default());
        let server: Server = AuthorizationServer::new_with_crypto(
            config,
            shared::Kept::sealed(store, ring)?,
            Arc::new(Facade),
        )
        .map_err(|e| format!("the issuer's crypto: {e}"))?
        .with_jws_verifier(Arc::new(Es256Verifier))
        .with_jws_verifier(Arc::new(Ps256Verifier))
        .with_registration_policy(Box::new(policy::OpenRegistration))
        .with_rate_limiter(Box::new(throttle::Throttle {
            limiter: oauth_as::FixedWindowRateLimiter::new(),
            registrations: Arc::clone(&registrations),
        }));
        let server = Arc::new(server);
        sweep_on_clock(&server);
        let provisioned = policy::provisioned(&cfg.clients, &ceiling);
        let metadata = (!cfg.fapi2)
            .then(|| plain_metadata(&server, !provisioned.is_empty()))
            .transpose()?;
        let sessions = Arc::new(consent::Sessions::default());
        let consent_url = admin_origin
            .as_deref()
            .map(|origin| format!("{origin}{}", consent::CONSENT_PATH));
        let service = oauth_as::http::ServiceBuilder::new(Arc::clone(&server))
            .with_subject_resolver(consent::subject(Arc::clone(&sessions)))
            .with_approval_resolver(consent::approval(
                Arc::clone(&sessions),
                consent_url.clone().unwrap_or_default(),
            ))
            .build()
            .map_err(|e| format!("the issuer's service: {e}"))?;
        Ok(Self {
            origin: issuer.to_owned(),
            admin_origin,
            consent_url,
            server,
            service,
            metadata,
            sessions,
            provisioned,
            seeded: OnceCell::new(),
            registrations,
            ceiling,
            egress: None,
            debug: false,
        })
    }

    busbar_engine::impl_one! {
        /// Drops the clients taken out of `issuer.clients`, with their tokens, and keeps the listed ones, once per
        /// process; `true` when this call did it, or waited for it, so anything read before is stale.
        async fn seed(&self) -> bool { if self.seeded.initialized() { return false; } let seeding = self.seeded.get_or_try_init(|| async { let mut kept = Ok(()); let pruned = self.server.store().prune_provisioned(&self.provisioned); if let Err(e) = Box::pin(pruned).await { kept = Err(()); say("WARN", &format!("removed clients were not dropped: {e}")); } for client in &self.provisioned { if let Err(e) = self.server.register_client(client.clone()).await { kept = Err(()); say("WARN", &format!("a provisioned client was not kept: {e}")); } } kept });
        // A failure was said above and is tried again by the next request.
        let _ = Box::pin(seeding).await; true }
        /// Makes the client `id` readable from the store when its id is a metadata document's URL. A first fetch is
        /// counted against `source`, when one is given.
        async fn find_client(&self, id: &str, source: Option<throttle::Source>) -> cimd::Found { if self.provisioned.iter().any(|c| c.client_id.as_str() == id) { return cimd::Found::Known; } let documents = &self.server.store().documents; let admitted = || source.is_none_or(|source| self.registrations.charge(source)); let egress = self.egress.as_ref(); Box::pin(cimd::resolve(documents, egress, &self.ceiling, id, admitted, self.debug)).await }
    }

    /// Dispatches a request through `oauth-as`, stripping caller consent headers and injecting `browser`.
    async fn through(
        &self,
        method: &str,
        target: &str,
        request: &Request,
        browser: Option<(&str, Option<&str>)>,
    ) -> Opened {
        Box::pin(self.seed()).await;
        let source = || {
            let head = Records::new(&request.head);
            let forwarded = crate::header(head, "forwarded").is_some()
                || crate::header(head, "x-forwarded-for").is_some();
            throttle::Source::of(request.peer, forwarded)
        };
        // A client named by its metadata document is fetched and judged before the library looks it up.
        let path = target.split_once('?').map_or(target, |(path, _)| path);
        if matches!(
            path,
            "/authorize" | "/token" | "/revoke" | "/device_authorization" | "/par"
        ) {
            let form = || {
                let body = String::from_utf8_lossy(&request.body);
                let mut pairs = consent::pairs(&body);
                pairs
                    .find(|(name, _)| name == "client_id")
                    .map(|(_, value)| value)
            };
            // Both places are judged: the library reads one of them, and the other must not hide it.
            let queried = consent::query_value(target, "client_id");
            let named = [queried, (method == "POST").then(form).flatten()];
            for id in named.into_iter().flatten() {
                match self.find_client(&id, Some(source())).await {
                    cimd::Found::Known => {}
                    cimd::Found::Unknown => {
                        let status = if path == "/authorize" { 400 } else { 401 };
                        return json_opened(status, r#"{"error":"invalid_client"}"#);
                    }
                    // The client may well be known: a client told `invalid_client` would give up for good.
                    cimd::Found::Busy => {
                        let mut busy = json_opened(503, BUSY);
                        busy.fields.push(("retry-after".to_owned(), b"5".to_vec()));
                        return busy;
                    }
                }
            }
        }
        let mut builder = http::Request::builder().method(method).uri(target);
        for rec in Records::new(&request.head).flatten() {
            let Some((name, value)) = (rec.tag == g::PAIR).then(|| rec.pair().ok()).flatten()
            else {
                continue;
            };
            let lent = [consent::SESSION_FIELD, consent::HANDLE_FIELD];
            if !lent.iter().any(|field| name.eq_ignore_ascii_case(field)) {
                builder = builder.header(name, value);
            }
        }
        if let Some((session, handle)) = browser {
            builder = builder.header(consent::SESSION_FIELD, session);
            if let Some(handle) = handle {
                builder = builder.header(consent::HANDLE_FIELD, handle);
            }
        }
        let Ok(built) = builder.body(oauth_as::http::Body::from(request.body.clone())) else {
            return json_opened(400, r#"{"error":"invalid_request"}"#);
        };
        let registering = method == "POST" && path == "/register";
        let answered = if registering {
            let answer = self.service.handle(built);
            throttle::registering(&self.registrations, source(), answer).await
        } else {
            self.service.handle(built).await
        };
        let (parts, body) = answered.into_parts();
        let mut opened = json_opened(
            parts.status.as_u16(),
            &String::from_utf8_lossy(&body.into_bytes()),
        );
        for (name, value) in &parts.headers {
            if *name == http::header::CONTENT_TYPE {
                opened.kind = value.as_bytes().to_vec();
            } else if *name != http::header::CONTENT_LENGTH {
                opened
                    .fields
                    .push((name.as_str().to_owned(), value.as_bytes().to_vec()));
            }
        }
        if path == METADATA_PATH {
            opened.body = self.advertised(opened.body);
        }
        opened
    }

    /// The RFC 8414 `metadata`, saying that a `client_id` may be a metadata document's URL while one can be fetched.
    fn advertised(&self, metadata: String) -> String {
        match metadata.strip_suffix('}') {
            Some(members) if self.egress.is_some() => {
                format!(r#"{members},"client_id_metadata_document_supported":true}}"#)
            }
            _ => metadata,
        }
    }
}

const BUSY: &str = r#"{"error":"temporarily_unavailable","error_description":"the client metadata document was not fetched; retry later"}"#;

fn json_opened(status: u16, body: &str) -> Opened {
    Opened {
        status,
        kind: b"application/json".to_vec(),
        fields: Vec::new(),
        body: body.to_owned(),
    }
}

/// Builds plain-posture RFC 8414 metadata, stripping `client_secret_jwt`, DPoP fields,
/// and `private_key_jwt` (unless static provisioned clients use it).
fn plain_metadata(server: &Server, provisioned: bool) -> Result<String, String> {
    let mut meta = server.metadata();
    meta.token_endpoint_auth_methods_supported.retain(|m| {
        m != oauth_as::client_assertion::CLIENT_SECRET_JWT
            && (provisioned || m != oauth_as::client_assertion::PRIVATE_KEY_JWT)
    });
    let algs = meta.token_endpoint_auth_signing_alg_values_supported.take();
    meta.token_endpoint_auth_signing_alg_values_supported = provisioned
        .then(|| {
            let mut algs = algs.unwrap_or_default();
            algs.retain(|alg| alg != "HS256");
            algs
        })
        .filter(|algs| !algs.is_empty());
    meta.dpop_signing_alg_values_supported = None;
    busbar_plugin_sdk::json::to_string(&meta).map_err(|e| format!("the issuer's metadata: {e}"))
}

/// Public issuer paths on the data listener (including RFC 8628 device authorization and RFC 9126 PAR).
const PATHS: [&str; 8] = [
    METADATA_PATH,
    JWKS_PATH,
    "/authorize",
    "/token",
    "/register",
    "/revoke",
    "/device_authorization",
    "/par",
];

impl Door for Issuer {
    fn answer<'a>(
        &'a self,
        method: &'a str,
        target: &'a str,
        request: &'a Request,
    ) -> Option<Pin<Box<dyn Future<Output = Opened> + 'a>>> {
        let path = target.split_once('?').map_or(target, |(path, _)| path);
        if !PATHS.contains(&path) {
            return None;
        }
        // PAR is mounted only when FAPI 2.0 posture is enabled (`self.metadata.is_none()`).
        if path == "/par" && self.metadata.is_some() {
            return None;
        }
        if let (METADATA_PATH, "GET", Some(document)) = (path, method, &self.metadata) {
            return Some(Box::pin(async move {
                let mut o = json_opened(200, &self.advertised(document.clone()));
                o.kind = METADATA_KIND.to_vec();
                o
            }));
        }
        if path == "/authorize" {
            return Some(Box::pin(self.authorize(method, target, request)));
        }
        Some(Box::pin(self.through(method, target, request, None)))
    }

    busbar_engine::impl_one! {
        fn issues_for(&self, audience: &str) -> Option<&str> { self.server.config().protected_resources.as_deref()?.iter().any(|r| r == audience).then_some(self.origin.as_str()) }
        fn claims(&self, path: &str) -> bool { PATHS.contains(&path) && !(path == "/par" && self.metadata.is_some()) }
        fn unbound(&self, head: Records<'_>) -> bool { sender::is_unbound(head) }
    }

    fn verify<'a>(
        &'a self,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<busbar_engine::pipeline::VerifiedToken>> + 'a>> {
        Box::pin(async move {
            // A key-bound token is never admitted as a bearer (RFC 9449 s7.2), only proven (`sender`).
            let mut held = self.server.introspect(token).await.ok().flatten();
            if held.is_some() && Box::pin(self.seed()).await {
                held = self.server.introspect(token).await.ok().flatten();
            }
            let issued = held.filter(|issued| issued.jkt.is_none())?;
            Some(self.verified(&issued, token, false))
        })
    }
}

busbar_engine::impl_one! { pub fn not_found() -> Opened { json_opened(404, r#"{"error":"not_found"}"#) } }

busbar_engine::impl_one! {
    /// What `make` gives, asked again after each `wait` while it fails; `None` once `wait` says to stop.
    fn made_in_time<R>(mut make: impl FnMut() -> std::io::Result<R>, mut wait: impl FnMut() -> bool) -> Option<R> { let mut warned = false; loop { match make() { Ok(made) => return Some(made), Err(e) if !warned => { warned = true; say("WARN", &format!("the store's sweep has no runtime; retrying at the next scheduled sweep: {e}")); } Err(_) => {} } if !wait() { return None; } } }
}

/// Spawns a background thread sweeping expired store records every [`SWEEP_EVERY`] until `server` is dropped.
fn sweep_on_clock(server: &Arc<Server>) {
    use oauth_as::store::Storage as _;
    let server = Arc::downgrade(server);
    let started = std::thread::Builder::new()
        .name("busbar-issuer-sweep".into())
        .spawn(move || {
            let next_tick = || {
                std::thread::sleep(SWEEP_EVERY);
                server.strong_count() > 0
            };
            let Some(runtime) = made_in_time(busbar_host::rt::current_thread, next_tick) else {
                return;
            };
            let mut warned = false;
            loop {
                std::thread::sleep(SWEEP_EVERY);
                let Some(server) = server.upgrade() else {
                    return;
                };
                // Judge expiry against the store's clock for cross-node consistency.
                let store = server.store();
                let swept = runtime.block_on(Box::pin(async {
                    let now = store.clock().await?;
                    store.sweep_expired(now).await
                }));
                match swept {
                    Ok(_) => warned = false,
                    Err(e) if !warned => {
                        warned = true;
                        say(
                            "WARN",
                            &format!(
                                "sweeping expired records failed; retrying at the next scheduled sweep: {e}"
                            ),
                        );
                    }
                    Err(_) => {}
                }
            }
        });
    if let Err(e) = started {
        say("WARN", &format!("the store's sweep did not start: {e}"));
    }
}
