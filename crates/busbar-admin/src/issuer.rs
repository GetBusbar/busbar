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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_config::{Key, Settled};
use busbar_engine::pipeline::{Door, Opened};
use busbar_engine::Node;
use busbar_host::carriers::Request;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::records::{tag as g, Records};
use busbar_plugin_sdk::yaml::{self, prelude::*};
use oauth_as::server::{
    AssertionAudience, AuthorizationServer, RefreshRotation, ServerConfig, SystemClock,
};

mod cimd;
mod consent;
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
    let text = |field: &str| block.get(field).and_then(Value::as_str);
    out.issuer = text("issuer").map(str::to_owned);
    if let Some(kid) = text("key_id") {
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

/// Validates the `issuer:` config block for `--validate` and boot before runtime preconditions are checked.
pub fn judge(settled: &Settled) -> Vec<String> {
    let doc = yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null);
    let block = doc.get("issuer");
    if let Err(why) = settings(block) {
        return vec![why];
    }
    let mut refusals = Vec::new();
    if block.is_some_and(|v| !v.is_null()) {
        if doc.get("store").is_none_or(Value::is_null) {
            refusals.push(
                "BUSBAR-3120: `issuer:` requires a configured `store:` to keep clients, codes and tokens"
                    .to_owned(),
            );
        }
        if !doc
            .get("auth")
            .and_then(|a| a.get("signing_key"))
            .is_some_and(|k| !k.is_null())
        {
            refusals.push(NO_CUSTODY.to_owned());
        }
    }
    refusals
}

busbar_engine::impl_one! { fn say(level: &str, line: &str) { eprintln!("{level:>5} busbar: core issuer: {line}"); } }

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
    seeded: AtomicBool,
    registrations: Arc<throttle::Registrations>,
    ceiling: oauth_as::scope::ScopeSet,
    documents: cimd::Documents,
    egress: Option<(
        Arc<busbar_host::kinds::Transport>,
        Arc<busbar_host::tls::Outbound>,
    )>,
    debug: bool,
}

impl std::fmt::Debug for Issuer {
    busbar_engine::impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Issuer") } }
}

/// Collects unique route audiences from served routes in plane and document order.
fn resources(doc: &Value, node: &Node) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let servings = node.servings();
    for serving in servings.iter() {
        let snapshot = &serving.snapshot;
        let routes = doc
            .get(snapshot.term.as_str())
            .and_then(|block| block.get("routes"))
            .and_then(Value::as_mapping);
        for (id, route) in routes.into_iter().flatten() {
            let id = id
                .as_str()
                .and_then(|id| id.parse::<u32>().ok())
                .or_else(|| id.as_u64().and_then(|id| u32::try_from(id).ok()));
            let audience = route.get("audience").and_then(Value::as_str);
            if let (Some(id), Some(audience)) = (id, audience) {
                let served = snapshot.routes.iter().any(|r| r.id == id);
                if served && !out.iter().any(|a| a == audience) {
                    out.push(audience.to_owned());
                }
            }
        }
    }
    out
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

/// Builds the issuer for `settled` over `node`; returns `Ok(None)` when dormant.
pub fn build(settled: &Settled, node: &Node) -> Result<Option<Arc<Issuer>>, String> {
    let doc = yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null);
    let block = doc.get("issuer");
    let written = block.is_some();
    let cfg = settings(block)?;
    // A configuration that cannot be served refuses boot when the block is written; else it is said and dormant.
    let refused = |why: String| -> Result<Option<Arc<Issuer>>, String> {
        if written {
            Err(why)
        } else {
            say("WARN", &format!("serving nothing: {why}"));
            Ok(None)
        }
    };
    let Some(public_url) = doc.get("public_url").and_then(Value::as_str) else {
        if let Some(issuer) = &cfg.issuer {
            return refused(format!(
                "issuer.issuer `{issuer}` is written and public_url is not. The issuer's identity is public_url, \
                 so nothing is issued: set `public_url: {issuer}`."
            ));
        }
        say(
            "INFO",
            "serving nothing: public_url is not set, so it has no identity",
        );
        return Ok(None);
    };
    let issuer = public_url.trim().trim_end_matches('/');
    if let Some(legacy) = cfg.issuer.as_deref() {
        if legacy.trim().trim_end_matches('/') != issuer {
            return refused(format!(
                "issuer.issuer `{legacy}` differs from public_url `{issuer}`. The issuer's identity is public_url; \
                 serving under it would change the identity clients discovered and void every token issued \
                 under `{legacy}`, so nothing is issued. Set public_url to `{legacy}`, or remove issuer.issuer to \
                 adopt public_url."
            ));
        }
    }
    let key_material = match &cfg.signing_key {
        None => None,
        Some(key) => {
            let Some(b64) = key.value() else {
                return Err("issuer.signing_key: the reference was not resolved".to_owned());
            };
            let der = codec::base64_decode(b64.trim().as_bytes()).ok_or_else(|| {
                "the authorization server's signing key material is not base64".to_owned()
            })?;
            Es256Key::from_pkcs8_der(&cfg.key_id, &der)?;
            Some(der)
        }
    };
    let kept = match node.store() {
        Some(store) if !doc.get("store").is_none_or(Value::is_null) => Arc::clone(store),
        _ => {
            return refused(
                "BUSBAR-3120: no core store is open to keep issuer clients, codes and tokens"
                    .to_owned(),
            );
        }
    };
    let resources = resources(&doc, node);
    if resources.is_empty() {
        say("INFO", &format!("serving nothing: {NO_RESOURCE}"));
        return Ok(None);
    }
    let custody = doc
        .get("auth")
        .and_then(|auth| auth.get("signing_key"))
        .is_some_and(|key| !key.is_null());
    let Some(signing) = settled.signing_key().filter(|_| custody) else {
        return refused(NO_CUSTODY.to_owned());
    };
    let mut seed = busbar_engine::tokens::secret_of(&signing, "auth.signing_key")?;
    let sealer = busbar_engine::atrest::Sealer::of_material(&seed);
    seed.fill(0);
    let sealer = sealer.map_err(|e| format!("issuer: the at-rest key: {e}"))?;
    let der = match key_material {
        Some(der) => der.to_vec(),
        None => {
            let kept_key = keep::signing_key(&kept, &sealer)?;
            say(
                "WARN",
                "no issuer.signing_key configured; signing with the key generated once for the deployment and \
                 kept in the core store sealed under core's at-rest key. Set `issuer.signing_key` (a secret \
                 reference) to hold it in your own secret store.",
            );
            kept_key
        }
    };
    let key = Es256Key::from_pkcs8_der(&cfg.key_id, &der)?;
    let origin = admin_origin(&doc, settled);
    let mut issuer = Issuer::over(issuer, &cfg, key, resources, origin, kept, sealer)?;
    issuer.egress = node.servings().first().map(|serving| {
        let outbound = Arc::new(settled.outbound.clone());
        (Arc::clone(&serving.transport), outbound)
    });
    let level = doc.get("log").and_then(Value::as_str).unwrap_or_default();
    let env = std::env::var("RUST_LOG").unwrap_or_default();
    issuer.debug = [level, env.as_str()]
        .iter()
        .any(|l| l.contains("debug") || l.contains("trace"));
    Ok(Some(Arc::new(issuer)))
}

impl Issuer {
    fn over(
        issuer: &str,
        cfg: &Settings,
        key: Es256Key,
        resources: Vec<String>,
        admin_origin: Option<String>,
        store: Arc<busbar_engine::store::CoreStore>,
        sealer: busbar_engine::atrest::Sealer,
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
            shared::Kept::sealed(store, sealer)?,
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
            seeded: AtomicBool::new(false),
            registrations,
            ceiling,
            documents: cimd::Documents::default(),
            egress: None,
            debug: false,
        })
    }

    /// Dispatches a request through `oauth-as`, stripping caller consent headers and injecting `browser`.
    async fn through(
        &self,
        method: &str,
        target: &str,
        request: &Request,
        browser: Option<(&str, Option<&str>)>,
    ) -> Opened {
        if !self.seeded.load(Ordering::Acquire) {
            let mut all_ok = true;
            // A client taken out of `issuer.clients` is taken out of the store before the listed ones are kept.
            let pruned = self.server.store().prune_provisioned(&self.provisioned);
            if let Err(e) = Box::pin(pruned).await {
                all_ok = false;
                say("WARN", &format!("removed clients were not dropped: {e}"));
            }
            for client in &self.provisioned {
                if let Err(e) = self.server.register_client(client.clone()).await {
                    all_ok = false;
                    say("WARN", &format!("a provisioned client was not kept: {e}"));
                }
            }
            if all_ok {
                self.seeded.store(true, Ordering::Release);
            }
        }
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
            let listed = |id: &String| self.provisioned.iter().any(|c| c.client_id.as_str() == id);
            for id in named.into_iter().flatten().filter(|id| !listed(id)) {
                let egress = self.egress.as_ref();
                let (server, ceiling) = (&*self.server, &self.ceiling);
                if !cimd::resolve(&self.documents, egress, server, ceiling, &id, self.debug).await {
                    let status = if path == "/authorize" { 400 } else { 401 };
                    return json_opened(status, r#"{"error":"invalid_client"}"#);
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
            let head = Records::new(&request.head);
            let forwarded = crate::header(head, "forwarded").is_some()
                || crate::header(head, "x-forwarded-for").is_some();
            let source = throttle::Source::of(request.peer, forwarded);
            throttle::registering(&self.registrations, source, self.service.handle(built)).await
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
        opened
    }
}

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
                let mut o = json_opened(200, document);
                o.kind = METADATA_KIND.to_vec();
                o
            }));
        }
        if path == "/authorize" {
            return Some(Box::pin(self.authorize(method, target, request)));
        }
        Some(Box::pin(self.through(method, target, request, None)))
    }

    busbar_engine::impl_one! { fn issues_for(&self, audience: &str) -> Option<&str> { self.server.config().protected_resources.as_deref()?.iter().any(|r| r == audience).then_some(self.origin.as_str()) } }

    fn verify<'a>(
        &'a self,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<busbar_engine::pipeline::VerifiedToken>> + 'a>> {
        Box::pin(async move {
            // A key-bound token is never admitted as a bearer (RFC 9449 s7.2), only proven (`sender`).
            let held = self.server.introspect(token).await.ok().flatten();
            let issued = held.filter(|issued| issued.jkt.is_none())?;
            Some(self.verified(&issued, token, false))
        })
    }
}

busbar_engine::impl_one! { pub fn not_found() -> Opened { json_opened(404, r#"{"error":"not_found"}"#) } }

/// Spawns a background thread sweeping expired store records every [`SWEEP_EVERY`] until `server` is dropped.
fn sweep_on_clock(server: &Arc<Server>) {
    use oauth_as::store::Storage as _;
    let server = Arc::downgrade(server);
    let started = std::thread::Builder::new()
        .name("busbar-issuer-sweep".into())
        .spawn(move || {
            let Ok(runtime) = busbar_host::rt::current_thread() else {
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
