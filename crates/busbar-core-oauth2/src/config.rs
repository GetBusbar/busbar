// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

use busbar_contract::SecretRef;

/// `oauth_as:` — the OPTIONAL settings of core's issuer of OAuth grants. Every field is optional
/// and has a safe default, so a deployment that writes no block at all gets the issuer with every
/// default.
///
/// The issuer is always linked and always built; it does work only while its preconditions hold
/// (`public_url`, the core store, a route that admits core-issued credentials). Its identity is the
/// deployment's own `public_url`, never a value read from this block or from a request's `Host`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OauthAsCfg {
    /// The 1.6-dev spelling of the issuer identity, accepted so a block written then loads
    /// unchanged. The identity is `public_url`: a value here that names anything else (or is
    /// written with no `public_url`) refuses boot and the apply, naming this key, rather than
    /// changing an identity clients already discovered.
    #[serde(default)]
    pub issuer: Option<String>,

    /// The ES256 signing key, as a base64 PKCS#8 v1 DER document.
    ///
    /// ABSENT: the issuer generates one key, once, for the whole deployment, and keeps it in the
    /// core store SEALED under core's at-rest key, so every node on that store signs with it and a
    /// restart or a reload voids no token. With no at-rest key in core custody it generates none,
    /// and a written block is refused, naming this key. There is never a DEFAULT key: that would be
    /// a published private key that signs valid tokens for every deployment that never set this
    /// field.
    #[serde(default)]
    pub signing_key: Option<SecretRef>,

    /// The `kid` published in the JWKS and carried in every token header. Advisory; it exists so an
    /// operator rotating keys can tell two of them apart in a log.
    #[serde(default)]
    pub key_id: Option<String>,

    /// THE CEILING. What a client that registered itself — by any mechanism — is allowed to ask
    /// for, and it is the whole of what it gets.
    ///
    /// EMPTY BY DEFAULT, which means a self-registered client may request no scope at all and any
    /// `scope` member on its registration is refused `invalid_client_metadata`. An operator widens
    /// this deliberately; nothing widens it on their behalf, and no request widens it at runtime.
    #[serde(default)]
    pub default_grant: Vec<String>,

    /// Access token lifetime in seconds. Short on purpose (RFC 9728 section 7 asks for it); a
    /// client that wants continuity refreshes.
    #[serde(default)]
    pub access_token_ttl_secs: Option<u64>,

    /// Refresh chain lifetime in seconds: an ABSOLUTE ceiling on a chain (rotation keeps the
    /// chain's first expiry), so a refresh token taken once is not a credential forever (RFC 9700
    /// section 4.14.2; OAuth 2.1 section 6.1). Thirty days when absent.
    #[serde(default)]
    pub refresh_token_ttl_secs: Option<u64>,

    /// The FAPI 2.0 Security Profile posture (`openid=plain_oauth`, `private_key_jwt`, DPoP). OFF
    /// BY DEFAULT: a block that does not name it is the plain OAuth 2.1 server.
    ///
    /// `true` turns on the whole posture at once, because the profile is one contract and a
    /// half-applied one passes nobody's suite: RFC 9126 PAR routed, advertised and MANDATORY (FAPI
    /// 2.0 s5.3.2.2-3) with `redirect_uri` required in the push (s5.3.2.2-6); RFC 9449 DPoP required
    /// on every token request (s5.3.4-2); refresh tokens reused rather than rotated (s5.3.2.1-9,
    /// sound only because every token is sender-constrained); a client assertion's `aud` must be
    /// the issuer as a string (s5.3.2.1-8, s5.3.3.1-5); and every JWS this server verifies limited
    /// to ES256/PS256 (s5.4.1). The authorization code lifetime is already the profile's 60-second
    /// ceiling (s5.3.2.1-11) in both postures.
    #[serde(default)]
    pub fapi2: bool,

    /// OPERATOR-PROVISIONED CLIENTS: confidential `private_key_jwt` (RFC 7523) clients declared
    /// here rather than registered over the wire. EMPTY BY DEFAULT. RFC 7591 registration cannot
    /// carry a key (`oauth-as` has no `jwks` field there), so this is how a `private_key_jwt` client —
    /// the FAPI 2.0 profile's client — gets a `client_id`. Each holds only the PUBLIC half of its
    /// key, and may ask for no more than [`OauthAsCfg::default_grant`].
    #[serde(default)]
    pub clients: Vec<StaticClientCfg>,
}
impl OauthAsCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize> {
            #[serde(skip_serializing_if = "Option::is_none")]
            issuer: &'a Option<String>,
            signing_key: F0,
            key_id: &'a Option<String>,
            default_grant: &'a Vec<String>,
            access_token_ttl_secs: &'a Option<u64>,
            refresh_token_ttl_secs: &'a Option<u64>,
            fapi2: &'a bool,
            clients: &'a Vec<StaticClientCfg>,
        }
        View {
            issuer: &self.issuer,
            signing_key: self.signing_key.as_ref().map(|value| value.authoring(seal)),
            key_id: &self.key_id,
            default_grant: &self.default_grant,
            access_token_ttl_secs: &self.access_token_ttl_secs,
            refresh_token_ttl_secs: &self.refresh_token_ttl_secs,
            fapi2: &self.fapi2,
            clients: &self.clients,
        }
    }
}

/// One `oauth_as.clients:` entry.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StaticClientCfg {
    /// The `client_id` the client authenticates as (its assertion's `iss` and `sub`).
    pub client_id: String,
    /// Redirect URIs, matched exactly at authorization. May be empty only for an explicitly
    /// device-enabled client; without a redirect URI that client receives no authorization-code
    /// grant permission.
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Permit RFC 8628 device authorization for this operator-provisioned client. Off by
    /// default; public registration and metadata documents cannot enable this grant.
    #[serde(default)]
    pub device_authorization: bool,
    /// The client's public keys, as RFC 7591 s2 `jwks` spells them.
    pub jwks: StaticClientJwks,
}

/// An RFC 7517 JWK Set: `{"keys": [...]}`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StaticClientJwks {
    pub keys: Vec<StaticClientJwk>,
}

/// One PUBLIC key: EC P-256 for ES256 (`crv`, `x`, `y`) or RSA for PS256 (`n`, `e`, RFC 7518
/// s6.3.1), the two algorithms FAPI 2.0 s5.4.1 admits. Not `deny_unknown_fields`: RFC 7517 s4 has a
/// reader ignore members it does not understand (`use`, `key_ops`, `x5c`, ...), and a JWK pasted
/// from a client's own tooling carries them. `d` is named so it can be REFUSED: every private JWK
/// carries it (RFC 7518 s6.2.2.1, s6.3.2.1), and a private key has no business in a config file.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct StaticClientJwk {
    pub kty: String,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub d: Option<String>,
}

/// Why the issuer's identity or its `oauth_as:` block was refused. Every arm names the field and
/// what a correct value looks like, because an operator reading "invalid oauth_as config" cannot
/// act on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AsCfgError {
    /// `public_url` is not an absolute `http(s)` origin with no path, query or fragment. Every
    /// issuer path is fixed under that origin, and RFC 8414 section 2 compares the issuer for
    /// exact equality, so nothing is normalised away.
    PublicUrlNotAnOrigin(String),
    /// The 1.6-dev `oauth_as.issuer` names another identity than `public_url`: `(issuer,
    /// public_url)`. Serving under `public_url` would change an identity clients already
    /// discovered, so nothing is served until the two agree.
    IssuerDiffers(String, String),
    /// `oauth_as.issuer` is written and `public_url` is not: the identity it names has no origin
    /// this deployment serves.
    IssuerWithoutPublicUrl(String),
    /// `default_grant` names a scope that is not a legal RFC 6749 §3.3 scope token.
    ScopeNotAToken(String),
    /// A token lifetime is zero or past its ceiling: `field`, the value, and the ceiling.
    TtlOutOfRange {
        field: &'static str,
        secs: u64,
        max: u64,
    },
    /// An `oauth_as.clients:` entry is malformed; `why` says how.
    StaticClient {
        client_id: String,
        why: &'static str,
    },
}

impl std::fmt::Display for AsCfgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AsCfgError::PublicUrlNotAnOrigin(v) => write!(
                f,
                "public_url `{v}` is not an absolute http(s) origin with no path, query or \
                 fragment. It is the issuer's identity and every issuer path is fixed under it. \
                 Example: `public_url: https://gw.example.com`"
            ),
            AsCfgError::IssuerDiffers(issuer, public_url) => write!(
                f,
                "oauth_as.issuer `{issuer}` differs from public_url `{public_url}`. The issuer's \
                 identity is public_url; serving under it would change the identity clients \
                 discovered and void every token issued under `{issuer}`, so nothing is issued. \
                 Set public_url to `{issuer}`, or remove oauth_as.issuer to adopt public_url."
            ),
            AsCfgError::IssuerWithoutPublicUrl(issuer) => write!(
                f,
                "oauth_as.issuer `{issuer}` is written and public_url is not. The issuer's \
                 identity is public_url, so nothing is issued: set `public_url: {issuer}`."
            ),
            AsCfgError::StaticClient { client_id, why } => {
                write!(f, "oauth_as.clients entry `{client_id}`: {why}")
            }
            AsCfgError::TtlOutOfRange { field, secs, max } => write!(
                f,
                "oauth_as.{field} `{secs}` is out of range: a lifetime is at least 1 second and \
                 at most {max} seconds"
            ),
            AsCfgError::ScopeNotAToken(v) => write!(
                f,
                "oauth_as.default_grant entry `{v}` is not a scope token. RFC 6749 section 3.3 \
                 allows printable ASCII except space, double quote and backslash."
            ),
        }
    }
}

/// The VALIDATED issuer: its identity and every refusal already taken.
///
/// Holds no key and no server object — those are runtime state and live on
/// `crate::issuer::Issuer`. This is the config half, so it can be compared, logged and swapped
/// without touching a secret.
///
/// The fields are named, not hidden behind accessors, because this crate's `config::secret_refs`
/// (the walk the kernel's `--validate` and boot are handed through the seam's `check`; the kernel
/// itself treats the block as opaque) DESTRUCTURES it exhaustively: a newly added secret-bearing
/// field is then a COMPILE error rather than an oversight, which a walk through an accessor cannot
/// deliver (`identity.signing_key()` keeps compiling the day somebody adds a second `SecretRef`
/// here, and the new secret is then one `--validate` reports as fine and the process fails on at
/// runtime).
///
/// Every path is FIXED ([`METADATA_PATH`] and its siblings): the identity is `public_url`, which
/// has no path, so nothing is derived from it but the origin.
#[derive(Clone, Debug, PartialEq)]
pub struct AsIdentity {
    /// The deployment's `public_url`: the RFC 8414 `issuer`, and the origin of every endpoint.
    pub issuer: String,
    /// The FAPI 2.0 Security Profile posture, resolved from `oauth_as.fapi2`. See
    /// [`OauthAsCfg::fapi2`] for everything it turns on.
    pub fapi2: bool,
    /// The validated `oauth_as.clients:`. Public keys only: nothing here is a secret.
    pub clients: Vec<StaticClientCfg>,
    pub default_grant: Vec<String>,
    pub access_token_ttl: std::time::Duration,
    /// The refresh chain lifetime ([`OauthAsCfg::refresh_token_ttl_secs`]).
    pub refresh_token_ttl: std::time::Duration,
    pub key_id: String,
    /// The operator's `signing_key:` reference, carried VERBATIM and unresolved.
    ///
    /// It lives on the validated identity rather than being consumed at `resolve` time because
    /// `config::secret_refs` walks the identity and must be able to SEE it, so the kernel can
    /// resolve it at `--validate` and at boot: a secret the walker cannot reach is a secret nothing
    /// checks, and that walker's whole design is that omission is a compile error rather than an
    /// oversight.
    pub signing_key: Option<SecretRef>,
}

/// RFC 8414 section 3: the metadata document of an issuer with no path.
pub const METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
/// The authorization endpoint (RFC 6749 section 3.1).
pub const AUTHORIZE_PATH: &str = "/authorize";
/// The token endpoint (RFC 6749 section 3.2).
pub const TOKEN_PATH: &str = "/token";
/// The device authorization endpoint (RFC 8628 section 3.1).
pub const DEVICE_AUTHORIZATION_PATH: &str = "/device_authorization";
/// The revocation endpoint (RFC 7009 section 2).
pub const REVOCATION_PATH: &str = "/revoke";
/// The registration endpoint (RFC 7591 section 3): one of the three always-on ways a client
/// obtains a `client_id`.
pub const REGISTER_PATH: &str = "/register";
/// The issuer's public keys (RFC 8414 `jwks_uri`).
pub const JWKS_PATH: &str = "/jwks";
/// The pushed authorization request endpoint (RFC 9126 section 2). Mounted always; it answers as
/// no route unless the FAPI 2.0 posture ([`AsIdentity::fapi2`]) is on.
pub const PAR_PATH: &str = "/par";

/// The RFC 8628 device verification page, on the ADMIN listener (#140). FIXED rather than derived
/// from the issuer: the admin router is built once at boot, and a path a reload could move would
/// strand it. Published as `verification_uri` under the admin origin.
pub const OPERATOR_DEVICE_PATH: &str = "/oauth/device";

/// The consent page, on the ADMIN listener (#140). Fixed for the reason
/// [`OPERATOR_DEVICE_PATH`] is.
pub const OPERATOR_CONSENT_PATH: &str = "/oauth/consent";

const DEFAULT_ACCESS_TOKEN_TTL: std::time::Duration = std::time::Duration::from_secs(600);

pub(crate) const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;

const DEFAULT_REFRESH_TOKEN_TTL: std::time::Duration =
    std::time::Duration::from_secs(30 * 24 * 60 * 60);

pub(crate) const MAX_REFRESH_TOKEN_TTL_SECS: u64 = 365 * 24 * 60 * 60;

fn ttl(
    field: &'static str,
    secs: Option<u64>,
    max: u64,
    default: std::time::Duration,
) -> Result<std::time::Duration, AsCfgError> {
    match secs {
        None => Ok(default),
        Some(secs) if (1..=max).contains(&secs) => Ok(std::time::Duration::from_secs(secs)),
        Some(secs) => Err(AsCfgError::TtlOutOfRange { field, secs, max }),
    }
}

/// The settings of a block, judged without an identity: what the seam's `check` can refuse before
/// any `public_url` is known. Returns the two resolved lifetimes.
fn judged_settings(
    cfg: &OauthAsCfg,
) -> Result<(std::time::Duration, std::time::Duration), AsCfgError> {
    for scope in &cfg.default_grant {
        if !is_scope_token(scope) {
            return Err(AsCfgError::ScopeNotAToken(scope.clone()));
        }
    }
    validate_clients(&cfg.clients)?;
    let access_token_ttl = ttl(
        "access_token_ttl_secs",
        cfg.access_token_ttl_secs,
        MAX_ACCESS_TOKEN_TTL_SECS,
        DEFAULT_ACCESS_TOKEN_TTL,
    )?;
    let refresh_token_ttl = ttl(
        "refresh_token_ttl_secs",
        cfg.refresh_token_ttl_secs,
        MAX_REFRESH_TOKEN_TTL_SECS,
        DEFAULT_REFRESH_TOKEN_TTL,
    )?;
    Ok((access_token_ttl, refresh_token_ttl))
}

/// The issuer identity `public_url` names: the origin as written, without a trailing `/`. Refused
/// when it is not an absolute `http(s)` origin (a path, a query or a fragment would make the fixed
/// paths lie about where the endpoints are).
fn identity_of_public_url(public_url: &str) -> Result<String, AsCfgError> {
    let refused = || AsCfgError::PublicUrlNotAnOrigin(public_url.to_string());
    let issuer = public_url.trim().trim_end_matches('/');
    if issuer.contains(['?', '#']) {
        return Err(refused());
    }
    let (_origin, path) = split_absolute(issuer).ok_or_else(refused)?;
    if !path.is_empty() {
        return Err(refused());
    }
    Ok(issuer.to_string())
}

impl AsIdentity {
    /// The validated issuer for `cfg` under the deployment's `public_url`, its only identity.
    pub fn from_cfg(cfg: &OauthAsCfg, public_url: &str) -> Result<Self, AsCfgError> {
        let issuer = identity_of_public_url(public_url)?;
        if let Some(legacy) = &cfg.issuer {
            if legacy.trim().trim_end_matches('/') != issuer {
                return Err(AsCfgError::IssuerDiffers(legacy.clone(), issuer));
            }
        }
        let (access_token_ttl, refresh_token_ttl) = judged_settings(cfg)?;
        Ok(Self {
            issuer,
            fapi2: cfg.fapi2,
            clients: cfg.clients.clone(),
            default_grant: cfg.default_grant.clone(),
            access_token_ttl,
            refresh_token_ttl,
            key_id: cfg.key_id.clone().unwrap_or_else(|| "busbar-as-1".into()),
            signing_key: cfg.signing_key.clone(),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn metadata_path(&self) -> &str {
        METADATA_PATH
    }
    pub fn authorize_path(&self) -> &str {
        AUTHORIZE_PATH
    }
    pub fn token_path(&self) -> &str {
        TOKEN_PATH
    }
    pub fn device_authorization_path(&self) -> &str {
        DEVICE_AUTHORIZATION_PATH
    }
    pub fn revocation_path(&self) -> &str {
        REVOCATION_PATH
    }
    pub fn register_path(&self) -> &str {
        REGISTER_PATH
    }
    pub fn jwks_path(&self) -> &str {
        JWKS_PATH
    }
    pub fn par_path(&self) -> &str {
        PAR_PATH
    }

    pub fn par_endpoint(&self) -> String {
        format!("{}{PAR_PATH}", self.origin())
    }

    pub fn fapi2(&self) -> bool {
        self.fapi2
    }

    pub fn jwks_uri(&self) -> String {
        format!("{}{JWKS_PATH}", self.origin())
    }

    /// The issuer's origin: the issuer itself, which has no path.
    pub fn origin(&self) -> &str {
        &self.issuer
    }
    pub fn default_grant(&self) -> &[String] {
        &self.default_grant
    }
    pub fn access_token_ttl(&self) -> std::time::Duration {
        self.access_token_ttl
    }
    pub fn refresh_token_ttl(&self) -> std::time::Duration {
        self.refresh_token_ttl
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn signing_key(&self) -> Option<&SecretRef> {
        self.signing_key.as_ref()
    }
}

fn validate_clients(clients: &[StaticClientCfg]) -> Result<(), AsCfgError> {
    let mut seen = std::collections::HashSet::new();
    for client in clients {
        let refuse = |why| AsCfgError::StaticClient {
            client_id: client.client_id.clone(),
            why,
        };
        if client.client_id.is_empty() {
            return Err(refuse("client_id is empty"));
        }
        if !seen.insert(client.client_id.as_str()) {
            return Err(refuse("the client_id is declared twice"));
        }
        if client.redirect_uris.is_empty() && !client.device_authorization {
            return Err(refuse(
                "redirect_uris is empty; the authorization code has nowhere to go",
            ));
        }

        if client
            .redirect_uris
            .iter()
            .any(|u| split_absolute(u).is_none() || u.contains('#'))
        {
            return Err(refuse(
                "every redirect_uri must be an absolute http(s) URL with no fragment",
            ));
        }
        if client.jwks.keys.is_empty() {
            return Err(refuse(
                "jwks.keys is empty; a private_key_jwt client needs a key",
            ));
        }
        let kty = &client.jwks.keys[0].kty;
        if client.jwks.keys.iter().any(|k| &k.kty != kty) {
            return Err(refuse(
                "a client's keys must share one algorithm: all EC (ES256) or all RSA (PS256)",
            ));
        }
        for key in &client.jwks.keys {
            if key.d.is_some() {
                return Err(refuse(
                    "a jwks key carries `d`, a PRIVATE key. Configure the public half only; the \
                     private key stays with the client",
                ));
            }
            validate_public_jwk(key).map_err(refuse)?;
        }
    }
    Ok(())
}

fn validate_public_jwk(key: &StaticClientJwk) -> Result<(), &'static str> {
    let decoded = |v: &Option<String>| {
        v.as_deref().and_then(|v| {
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, v).ok()
        })
    };
    match key.kty.as_str() {
        "EC" => {
            if key.crv.as_deref() != Some("P-256") {
                return Err("an EC key must be P-256 (ES256)");
            }
            if key.alg.as_deref().is_some_and(|alg| alg != "ES256") {
                return Err("an EC key's `alg`, when given, must be ES256");
            }
            let coordinate = |c: &Option<String>| decoded(c).is_some_and(|b| b.len() == 32);
            if !coordinate(&key.x) || !coordinate(&key.y) {
                return Err("a P-256 coordinate (`x`, `y`) is 32 bytes of unpadded base64url");
            }
        }
        "RSA" => {
            if key.alg.as_deref().is_some_and(|alg| alg != "PS256") {
                return Err("an RSA key's `alg`, when given, must be PS256");
            }
            let modulus = decoded(&key.n).unwrap_or_default();
            let significant = modulus.iter().skip_while(|b| **b == 0).collect::<Vec<_>>();
            let bits = significant.first().map_or(0, |top| {
                significant.len() * 8 - top.leading_zeros() as usize
            });
            if bits < 2048 {
                return Err(
                    "an RSA modulus (`n`) must be at least 2048 bits of unpadded base64url",
                );
            }
            if decoded(&key.e).is_none_or(|e| e.iter().all(|b| *b == 0)) {
                return Err("an RSA key carries its public exponent (`e`)");
            }
        }
        _ => return Err("only EC P-256 (ES256) and RSA (PS256) keys are accepted"),
    }
    Ok(())
}

fn split_absolute(uri: &str) -> Option<(&str, &str)> {
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))?;
    let parts = busbar_contract::net::url_authority(uri);
    if parts.host_port.is_empty() || uri.contains('\\') {
        return None;
    }
    let authority_len = rest.len() - parts.tail.len();
    let split = uri.len() - rest.len() + authority_len;
    Some((&uri[..split], &uri[split..]))
}

fn is_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
}

pub(crate) fn seam_check(
    block: &busbar_contract::yaml::Value,
) -> Result<Vec<(String, SecretRef)>, String> {
    let cfg = settings_of(Some(block))?;
    judged_settings(&cfg).map_err(|e| e.to_string())?;
    Ok(secret_refs(&cfg)
        .into_iter()
        .map(|(path, key)| (path, key.clone()))
        .collect())
}

/// The settings an optional `oauth_as:` block states: every default when there is none.
pub(crate) fn settings_of(
    block: Option<&busbar_contract::yaml::Value>,
) -> Result<OauthAsCfg, String> {
    match block {
        None => Ok(OauthAsCfg::default()),
        Some(block) => {
            busbar_contract::yaml::from_value(block.clone()).map_err(|e| format!("oauth_as: {e}"))
        }
    }
}

pub(crate) fn secret_refs(cfg: &OauthAsCfg) -> Vec<(String, &SecretRef)> {
    let OauthAsCfg {
        signing_key,

        issuer: _,
        key_id: _,
        default_grant: _,
        access_token_ttl_secs: _,
        refresh_token_ttl_secs: _,
        fapi2: _,
        clients: _,
    } = cfg;
    signing_key
        .iter()
        .map(|key| (SIGNING_KEY_PATH.to_string(), key))
        .collect()
}

pub(crate) const SIGNING_KEY_PATH: &str = "oauth_as.signing_key";

#[path = "config_schema.rs"]
mod authoring_schema;

/// The raw optional `oauth_as:` grammar, authored by the same owner that validates and resolves it.
pub fn input_schema() -> busbar_contract::json::Value {
    busbar_contract::json::to_value(&authoring_schema::schema())
        .expect("the authored schema is a JSON document")
}
