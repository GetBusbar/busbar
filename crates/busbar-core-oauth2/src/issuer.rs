// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's issuer of OAuth grants: its build, its generation hand-over and its sweep. Its request
//! path is the marked `issuer::serve`.
//!
//! ALWAYS BUILT, AWAKE ONLY WHEN IT CAN BE. Every boot and every reload builds one generation. It
//! serves only while its three preconditions hold: an identity (`public_url`), a place to keep
//! clients, codes and tokens (the core store), and a route that admits core-issued credentials (a
//! resource it may name). Missing any of them it is DORMANT: every public path answers exactly as
//! no route, no key is generated, no store row is written, the sweep does nothing, and one boot
//! line names what is missing.

use std::sync::Arc;

use oauth_as::server::{
    AssertionAudience, AuthorizationServer, RefreshRotation, ServerConfig, SystemClock,
};

use crate::config::AsIdentity;
use busbar_contract::secure::SecureString;
use busbar_kernel::diagnostics::{
    diag_debug, diag_warn, ISSUER_EPHEMERAL_SIGNING_KEY, ISSUER_SWEEP_FAILED,
};
use busbar_kernel::issuer::seam::{IssuerBuild, IssuerHandle};

use super::signer::{Es256Key, Es256Verifier, Ps256Verifier};

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod serve;
pub(crate) use serve::{granted_for, peer_of, Granted};
#[cfg(test)]
pub(crate) use serve::{ProofAt, ProofRefused, ProofVerdict};

pub(crate) use serve::seam_judge;

pub(crate) type AsStore = super::cimd::CimdStore;

pub(crate) type AsServer = AuthorizationServer<AsStore, SystemClock>;

pub(crate) type AsService = oauth_as::http::AuthorizationService<AsStore, SystemClock>;

/// One generation of the issuer, as core carries it (the opaque [`IssuerHandle`]): serving, or
/// dormant with the state a later generation that wakes takes over.
pub(crate) struct Generation {
    serving: Option<Issuer>,
    /// The state the next generation takes over: this one's, or the dormant one's predecessor's.
    carried: Option<Arc<Carried>>,
    /// The admin listener's origin as it was bound at boot, or why busbar cannot know it. The
    /// listener is bound once, so every later generation keeps the boot one.
    admin_origin: Result<String, String>,
}

/// One generation as core holds it (the [`IssuerHandle`]). It is built from what the operator
/// wrote, every refusal judged before any plane opens ([`seam_build`]), and settled exactly once
/// with its protected resources: the route audiences written and settled by the plane instances
/// that serve HTTP routes, known only once those planes have opened ([`seam_settle`]).
///
/// Until it is settled it FAILS CLOSED: it issues nothing and admits no credential. It publishes
/// only its identity and key set (its metadata and JWKS), which a token verifier opened before the
/// planes reads; the settled generation signs with that same key, held in the state they share.
pub(crate) struct Settling {
    /// What the generation is settled from, taken by the one settlement.
    pending: std::sync::Mutex<Option<Pending>>,
    /// Before it is settled, the issuer that answers its metadata and JWKS paths and nothing else:
    /// built over no resource, so it can name none. `None` when nothing can be served.
    publication: Option<Issuer>,
    /// The resources it was settled with and the generation built over them.
    settled: std::sync::OnceLock<(Box<[String]>, Generation)>,
}

/// What a built generation is settled from.
enum Pending {
    /// It serves nothing whatever its resources: settled as this dormant generation.
    Dormant(Generation),
    /// It cannot serve for `why`, which counts only once it is settled with a resource (with none,
    /// no route admits it and that is why it serves nothing): a refusal when `written`.
    Unservable {
        why: String,
        written: bool,
        generation: Generation,
    },
    /// Every precondition but a protected resource holds.
    Ready(Ready),
}

/// A generation that serves once it is settled with a resource.
struct Ready {
    identity: AsIdentity,
    admin_origin: Result<String, String>,
    key_material: Option<SecureString>,
    custody: Option<Arc<KeyCustody>>,
    carried: Arc<Carried>,
    written: bool,
    /// The signing key is the one generated for the deployment, not one the operator configured.
    generated_key: bool,
}

impl Settling {
    /// The generation built over the settled resources: `None` until it is settled.
    pub(crate) fn generation(&self) -> Option<&Generation> {
        self.settled.get().map(|(_, generation)| generation)
    }

    async fn settle<C: crate::Connections>(&self, resources: Vec<String>) -> Result<(), String> {
        let taken = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(pending) = taken else {
            return match self.settled.get() {
                Some((settled, _)) if **settled == *resources => Ok(()),
                Some((settled, _)) => Err(format!(
                    "core issuer: settled with the protected resources {settled:?} and again with \
                     {resources:?}; a generation is settled exactly once"
                )),
                None => Err(
                    "core issuer: this generation's settlement was refused or is under way; it \
                     serves nothing"
                        .to_owned(),
                ),
            };
        };
        let settled = resources.clone().into_boxed_slice();
        let generation = match pending {
            Pending::Dormant(generation) => generation,
            Pending::Unservable { generation, .. } if resources.is_empty() => {
                tracing::info!("core issuer: serving nothing: {NO_RESOURCE}");
                generation
            }
            Pending::Unservable {
                why,
                written,
                generation,
            } => dormant(Dormant::Refused(why), written, generation)?,
            Pending::Ready(ready) => serve_over::<C>(ready, resources).await?,
        };
        self.settled
            .set((settled, generation))
            .map_err(|_| "core issuer: this generation was settled twice at once".to_owned())
    }
}

/// The settled generation of `handle`: `None` while it is unsettled (or the handle is not this
/// owner's).
pub(crate) fn generation_of(handle: &IssuerHandle) -> Option<&Generation> {
    handle.downcast_ref::<Settling>()?.generation()
}

/// Whether `audience` is one of the protected resources `handle`'s generation was settled with:
/// the delegate surface admits a token bound to one of them (`AudienceRule::Protected`). Unsettled,
/// or a handle that is not this owner's: none is (fail closed).
pub(crate) fn seam_protects(handle: Option<&IssuerHandle>, audience: &str) -> bool {
    handle
        .and_then(|handle| handle.downcast_ref::<Settling>())
        .and_then(|settling| settling.settled.get())
        .is_some_and(|(resources, _)| resources.iter().any(|resource| **resource == *audience))
}

/// The issuer of a settled, serving generation. Returns `None` for a dormant or unsettled
/// generation, or for another owner’s handle. Use [`answering`] to look up a public route,
/// including metadata and JWKS published before settlement.
pub(crate) fn serving(handle: &IssuerHandle) -> Option<&Issuer> {
    generation_of(handle)?.serving.as_ref()
}

/// The seam's `serves`: whether `handle`'s generation is settled and issuing ([`serving`]).
pub(crate) fn seam_serves(handle: &IssuerHandle) -> bool {
    serving(handle).is_some()
}

/// The seam's `rewrap`: this owner's step of core's at-rest re-wrap pass over `store` under
/// `custody` (Designer 2A-sec-A 16:17 B1).
pub(crate) fn seam_rewrap(
    store: Arc<busbar_kernel::persistence::facade::CoreStore>,
    custody: Arc<KeyCustody>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send>> {
    Box::pin(async move {
        let carried = Carried::over(store)?;
        carried.store().rewrap_signing_key(&custody).await
    })
}

/// The issuer of `handle` that answers the public `path`: the serving one, or, while the
/// generation is not yet settled, its publication at the metadata and JWKS paths only. `None`: the
/// path is no route.
pub(crate) fn answering<'h>(handle: &'h IssuerHandle, path: &str) -> Option<&'h Issuer> {
    let settling = handle.downcast_ref::<Settling>()?;
    match settling.generation() {
        Some(generation) => generation.serving.as_ref(),
        None if path == crate::config::METADATA_PATH || path == crate::config::JWKS_PATH => {
            settling.publication.as_ref()
        }
        None => None,
    }
}

pub(crate) struct Issuer {
    identity: AsIdentity,
    /// The admin listener's origin (`busbar_kernel::issuer::seam::admin_origin`): where the operator
    /// approval pages live, and the address published for them. `None` when busbar cannot know it
    /// (a non-loopback `admin_listen`): every flow that needs an approval page is refused.
    admin_origin: Option<String>,
    service: AsService,
    server: Arc<AsServer>,

    sessions: Arc<super::consent::Sessions>,

    plain_metadata: Option<bytes::Bytes>,

    dpop_verifiers: oauth_as::jwt::JwsVerifiers,

    sweeper: Option<Sweeper>,

    carried: Arc<Carried>,
}

/// WHAT A GENERATION HANDS THE NEXT: everything the server holds rather than reads from config.
pub(crate) struct Carried {
    records: Arc<super::cimd::Records>,
    sessions: Arc<super::consent::Sessions>,
    /// The store-kept signing key (PKCS#8 DER), read by the first generation that ran without
    /// `signing_key` and signed with by every later one that runs without it: a reload does not
    /// void the tokens it signed.
    kept_key: std::sync::OnceLock<Vec<u8>>,
    /// The throttle every generation's server asks ([`serve::Throttle`]): one budget across reloads.
    limiter: Arc<oauth_as::FixedWindowRateLimiter>,
    /// The node's registration budget ([`Registrations`]): one across reloads, as the limiter is.
    registrations: Arc<Registrations>,
}

/// Registrations a window admits from the callers busbar cannot tell apart
/// ([`RegistrationSource::Unattributed`]), together: the library's global default.
const REGISTRATIONS_PER_WINDOW: u64 = oauth_as::rate_limit::DEFAULT_CLIENT_REGISTRATION_CAPACITY;

/// Registrations a window admits from one source (an IPv4 address, an IPv6 /48). A real client
/// registers once per install; ten a minute from one network is far above that and far below
/// what a script spends.
const REGISTRATIONS_PER_SOURCE: u64 = 10;

/// The sources one window tracks. A source not yet tracked is refused once this many are, until
/// the window turns: what bounds the budget's own memory against a caller with many addresses.
const REGISTRATION_SOURCES_TRACKED: usize = 4096;

const REGISTRATION_WINDOW: std::time::Duration = oauth_as::rate_limit::DEFAULT_WINDOW;

/// The node's registration budget (#359 SEC-L7): per source, so one anonymous caller spending its
/// share cannot close registration for every other caller.
#[derive(Default)]
pub(crate) struct Registrations {
    state: std::sync::Mutex<RegistrationWindow>,
}

#[derive(Default)]
struct RegistrationWindow {
    /// Which window `admitted` belongs to.
    index: u64,
    /// Registrations admitted in that window, by source.
    admitted: std::collections::BTreeMap<RegistrationSource, u64>,
    /// Registrations being answered now, by source (an entry leaves when its count is zero).
    in_flight: std::collections::BTreeMap<RegistrationSource, u64>,
}

/// Who a registration is charged to: the request's client address
/// (`busbar_kernel::auth::login_limits::ClientSource`), an IPv6 address by its /48 (one site's
/// allocation, so one caller cannot take a fresh budget per address), or the one shared budget of
/// every caller busbar cannot tell (no peer, or a proxy forwarding for others while
/// `client_address.trusted_proxies` is not set).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RegistrationSource {
    Unattributed,
    V4([u8; 4]),
    V6([u8; 6]),
}

impl RegistrationSource {
    pub(crate) fn of(source: busbar_kernel::auth::login_limits::ClientSource) -> Self {
        use busbar_kernel::auth::login_limits::ClientSource;
        match source {
            ClientSource::Known(std::net::IpAddr::V4(v4)) => Self::V4(v4.octets()),
            ClientSource::Known(std::net::IpAddr::V6(v6)) => {
                let o = v6.octets();
                Self::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
            ClientSource::Unknown(_) => Self::Unattributed,
        }
    }

    fn ceiling(self) -> u64 {
        match self {
            Self::Unattributed => REGISTRATIONS_PER_WINDOW,
            Self::V4(_) | Self::V6(_) => REGISTRATIONS_PER_SOURCE,
        }
    }
}

impl super::shared::Shared {
    /// Every schema the issuer's store scope holds: named once, when the scope is opened.
    pub(crate) fn schemas() -> Vec<&'static str> {
        [
            "bucket", "family", "uc", "key", "ix.tok", "ix.rt", "ix.code", "ix.par", "ix.dev",
            "ix.cons", "ix.fam", "ix.subj", "session", "stake", "replay",
        ]
        .into_iter()
        .map(Self::schema)
        .collect()
    }
}

impl Carried {
    pub(crate) fn over(
        store: Arc<busbar_kernel::persistence::facade::CoreStore>,
    ) -> Result<Self, String> {
        let scoped = busbar_kernel::persistence::scoped::ScopedStore::host_private(
            store,
            "oauth-as",
            super::shared::Shared::schemas(),
        )
        .map_err(|e| format!("oauth_as store: {e:?}"))?;
        Ok(Self {
            records: Arc::new(super::cimd::Records::shared(Arc::new(
                super::shared::Shared::new(Arc::new(scoped)),
            ))),
            sessions: Arc::default(),
            kept_key: std::sync::OnceLock::new(),
            limiter: Arc::default(),
            registrations: Arc::default(),
        })
    }

    pub(crate) fn store(&self) -> &Arc<super::shared::Shared> {
        self.records.store()
    }

    #[cfg(test)]
    pub(crate) fn records(&self) -> Arc<super::cimd::Records> {
        Arc::clone(&self.records)
    }
}

/// Core's custody of a secret at rest: what seals the issuer's generated signing key before it is
/// kept in the store, and opens it again on any node holding the same at-rest key.
pub(crate) use busbar_kernel::governance::at_rest::AtRestKeys as KeyCustody;

/// The associated data the signing key is sealed under: names this one row, so an envelope moved
/// to another row does not open.
fn signing_key_meta() -> busbar_contract::records::CredentialMeta {
    busbar_contract::records::CredentialMeta {
        id: "oauth-as".to_string(),
        key_id: "signing".to_string(),
        kind: "issuer-signing-key".to_string(),
        slot: 0,
        public_id: String::new(),
        secret_form: busbar_contract::records::SecretForm::Recoverable,
        created_at: 0,
        updated_at: 0,
        expires_at: None,
        revoked_at: None,
        revoke_reason: None,
        revision: 0,
    }
}

/// The sealed envelope of the signing key `plain`, as it is stored.
pub(crate) fn seal_signing_key(custody: &KeyCustody, plain: &[u8]) -> Result<String, String> {
    custody.seal(&signing_key_meta(), plain)
}

/// The plaintext of an envelope [`seal_signing_key`] wrote, or `None` when this custody did not
/// seal it (another at-rest key, or not an envelope at all).
pub(crate) fn open_signing_key(custody: &KeyCustody, sealed: &str) -> Option<SecureString> {
    busbar_kernel::governance::at_rest::sealed_kid(sealed)?;
    busbar_kernel::governance::at_rest::open(Some(custody), &signing_key_meta(), sealed)
}

/// The kept signing key's reading and keeping. Off the request path: only
/// [`Issuer::build_carrying`] calls [`super::shared::Shared::signing_key`], once per generation
/// (boot and reload), and the key it returns is held by the generation's carried state.
impl super::shared::Shared {
    /// The kept signing key (PKCS#8 DER), opened from its row. A row written before the key was
    /// sealed (plain base64) is read once and sealed in place.
    async fn stored_key(&self, custody: &KeyCustody) -> Result<Option<Vec<u8>>, String> {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let Some(body) = self.get_body("key", "signing").await.map_err(|e| e.0)? else {
            return Ok(None);
        };
        let text =
            std::str::from_utf8(&body).map_err(|_| super::cold::signing_key_undecodable())?;
        if let Some(opened) = open_signing_key(custody, text) {
            return b64
                .decode(opened.as_str())
                .map(Some)
                .map_err(|_| super::cold::signing_key_undecodable());
        }
        if busbar_kernel::governance::at_rest::sealed_kid(text).is_some() {
            return Err(super::cold::signing_key_sealed_elsewhere());
        }
        // Once core's boot re-seal pass decided (SA-16, F3 SECAUDIT U1), a key in the clear was
        // written by someone else: sealing it would sign tokens with a key a store writer chose.
        if custody.refuses_plain() {
            busbar_kernel::governance::at_rest::plain_refused(&signing_key_meta());
            return Err(super::cold::signing_key_plain_refused());
        }
        // Written in the clear by an earlier build: seal it where it lies. Whoever wins the swap,
        // the row ends sealed and holds this same key.
        let der = b64
            .decode(&body)
            .map_err(|_| super::cold::signing_key_undecodable())?;
        let sealed = seal_signing_key(custody, text.as_bytes())?;
        self.submit(Self::candidate(
            super::shared::atomic_schema("key"),
            "signing",
            Some(body),
            sealed.into_bytes(),
        ))
        .await
        .map_err(|e| e.0)?;
        Ok(Some(der))
    }

    /// This owner's step of core's at-rest re-wrap pass (Designer 2A-sec-A 16:17 B1): the kept
    /// signing key, when it opens only under `custody`'s previous key, is re-sealed under its current
    /// key. `true` when this call re-wrote the row. A row kept in the clear by an earlier build is
    /// sealed by this pass, before the boot decides the plain refusal (F3 SECAUDIT U1); once decided,
    /// it is refused. A row already under the current key needs nothing.
    /// `Err` (the pass is then not complete, so the previous key stays required): the row opens
    /// under neither key, it is plain and refused, or it changed under the swap.
    pub(crate) async fn rewrap_signing_key(&self, custody: &KeyCustody) -> Result<bool, String> {
        use busbar_contract::host_records::conditional::Decision;
        use busbar_kernel::governance::at_rest;
        let Some(body) = self.get_body("key", "signing").await.map_err(|e| e.0)? else {
            return Ok(false);
        };
        let text =
            std::str::from_utf8(&body).map_err(|_| super::cold::signing_key_undecodable())?;
        if at_rest::sealed_kid(text).is_none() {
            return self.stored_key(custody).await.map(|_| true);
        }
        let plain = match at_rest::stale(custody, &signing_key_meta(), text) {
            Some(plain) => plain,
            None if open_signing_key(custody, text).is_some() => return Ok(false),
            None => return Err(super::cold::signing_key_sealed_elsewhere()),
        };
        let sealed = seal_signing_key(custody, plain.as_str().as_bytes())?;
        match self
            .submit(Self::candidate(
                super::shared::atomic_schema("key"),
                "signing",
                Some(body),
                sealed.into_bytes(),
            ))
            .await
            .map_err(|e| e.0)?
        {
            Decision::Applied => Ok(true),
            Decision::ConditionConflict => {
                Err("oauth_as store: the kept signing key changed under its re-seal".to_string())
            }
        }
    }

    /// The deployment's one generated signing key: read from the store when a node already
    /// generated it, else minted by `mint` and kept, SEALED by `custody`, never in the clear. Two
    /// nodes minting at once keep one: the loser reads the winner's.
    pub(crate) async fn signing_key(
        &self,
        mint: impl FnOnce() -> Result<Vec<u8>, String>,
        custody: &KeyCustody,
    ) -> Result<Vec<u8>, String> {
        use busbar_contract::host_records::conditional::Decision;
        if let Some(held) = self.stored_key(custody).await? {
            return Ok(held);
        }
        let der = mint()?;
        use base64::Engine as _;
        let sealed = {
            let plain = busbar_contract::secure::SecureString::from(
                base64::engine::general_purpose::STANDARD.encode(&der),
            );
            seal_signing_key(custody, plain.as_str().as_bytes())?
        };

        match self
            .submit(Self::candidate(
                super::shared::atomic_schema("key"),
                "signing",
                None,
                sealed.into_bytes(),
            ))
            .await
            .map_err(|e| e.0)?
        {
            Decision::Applied => Ok(der),
            Decision::ConditionConflict => self
                .stored_key(custody)
                .await?
                .ok_or_else(super::cold::signing_key_not_kept),
        }
    }
}

/// Why the issuer could not be built. Distinct from [`super::config::AsCfgError`] because these are
/// failures of the RUNTIME (a key that will not load, an endpoint the library refuses to route)
/// rather than of the grammar, and an operator needs to be able to tell the two apart.
#[derive(Debug)]
pub(crate) enum AsBuildError {
    /// The configured signing key could not be loaded.
    SigningKey(super::signer::KeyError),
    /// The signing key secret reference did not resolve, or did not decode as base64.
    SigningKeyMaterial(String),
    /// No `signing_key` is configured and core holds no at-rest key to seal a generated one: no
    /// private key is ever kept in the store in the clear.
    NoCustody,
    /// `oauth-as` refused to build its service. In practice this is an advertised endpoint that is
    /// not under the issuer, which cannot happen with endpoints this module derives — it is carried
    /// rather than unwrapped because "cannot happen" is not a thing a boot path should assert.
    Service(oauth_as::http::ServiceError),
    /// The crypto backend refused what the server needs (an algorithm, or its self-test).
    Crypto(oauth_as::crypto::CryptoError),
}

impl std::fmt::Display for AsBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AsBuildError::SigningKey(e) => write!(f, "issuer.signing_key: {e}"),
            AsBuildError::SigningKeyMaterial(e) => write!(
                f,
                "issuer.signing_key: {e}. It must be a base64-encoded PKCS#8 v1 DER P-256 private \
                 key — what `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
                 -outform DER | base64` produces."
            ),
            AsBuildError::NoCustody => f.write_str(
                "no issuer.signing_key is configured and core holds no at-rest key (it is \
                 derived from auth.signing_key) to seal a generated one, and a private key is \
                 never kept in the store in the clear. Set auth.signing_key, or set \
                 issuer.signing_key (a secret reference).",
            ),
            AsBuildError::Service(e) => write!(f, "issuer: {e}"),
            AsBuildError::Crypto(e) => write!(f, "oauth_as.crypto: {e}"),
        }
    }
}

impl Issuer {
    /// A serving issuer over a fresh in-memory store, with a test at-rest key in custody.
    #[cfg(test)]
    pub(crate) async fn build(
        identity: AsIdentity,
        key_material: Option<&str>,
        resources: Vec<String>,
        fetch: Arc<dyn super::cimd::CimdFetch>,
    ) -> Result<Self, AsBuildError> {
        let carried = Carried::over(crate::testkit::memory_store().await)
            .expect("the in-memory store opens the oauth-as scope");
        let custody = crate::testkit::custody();
        Self::build_carrying(
            identity,
            Some(crate::testkit::ADMIN_ORIGIN.to_string()),
            key_material,
            Some(&custody),
            resources,
            fetch,
            Arc::new(carried),
        )
        .await
    }

    pub(crate) async fn build_carrying(
        identity: AsIdentity,
        admin_origin: Option<String>,
        key_material: Option<&str>,
        custody: Option<&KeyCustody>,
        resources: Vec<String>,
        fetch: Arc<dyn super::cimd::CimdFetch>,
        carried: Arc<Carried>,
    ) -> Result<Self, AsBuildError> {
        let key = match key_material {
            Some(b64) => {
                use base64::Engine as _;
                let der = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|e| AsBuildError::SigningKeyMaterial(e.to_string()))?;
                Es256Key::from_pkcs8_der(identity.key_id(), &der)
                    .map_err(AsBuildError::SigningKey)?
            }
            None => {
                let der = match carried.kept_key.get() {
                    Some(der) => der,
                    None => {
                        let custody = custody.ok_or(AsBuildError::NoCustody)?;
                        let kept = carried
                            .store()
                            .signing_key(
                                || Es256Key::generate_pkcs8().map_err(|e| e.to_string()),
                                custody,
                            )
                            .await
                            .map_err(AsBuildError::SigningKeyMaterial)?;
                        carried.kept_key.get_or_init(|| kept)
                    }
                };
                Es256Key::from_pkcs8_der(identity.key_id(), der)
                    .map_err(AsBuildError::SigningKey)?
            }
        };

        // No approval page an operator can reach: the device endpoint is refused before the library
        // answers it (`serve::handle`), so this address is never published.
        let verification_uri = admin_origin
            .as_deref()
            .map(|origin| format!("{origin}{}", crate::config::OPERATOR_DEVICE_PATH))
            .unwrap_or_default();
        let mut config = ServerConfig::new(identity.issuer(), verification_uri);
        let origin = identity.origin();
        config.authorization_endpoint = Some(format!("{origin}{}", identity.authorize_path()));
        config.token_endpoint = Some(format!("{origin}{}", identity.token_path()));
        config.device_authorization_endpoint =
            Some(format!("{origin}{}", identity.device_authorization_path()));
        config.revocation_endpoint = Some(format!("{origin}{}", identity.revocation_path()));
        config.jwks_uri = Some(identity.jwks_uri());
        config.registration = Some(super::policy::registration_config(&identity));
        config.access_token_ttl = identity.access_token_ttl();

        config.refresh_token_ttl = Some(identity.refresh_token_ttl());
        let scopes =
            (!identity.default_grant().is_empty()).then(|| identity.default_grant().to_vec());
        config.scopes_supported = scopes;

        let allowed: Box<[Box<str>]> = resources
            .iter()
            .map(|r| r.as_str().into())
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        config.allowed_resources = Some(allowed);
        let audience = default_audience(&resources, identity.issuer()).to_string();
        config.protected_resources = (!resources.is_empty()).then_some(resources);
        config.access_token_format = oauth_as::jwt::AccessTokenFormat::Jwt(Box::new(
            oauth_as::jwt::JwtConfig::new(key, audience).with_jwks_uri(identity.jwks_uri()),
        ));

        if identity.fapi2() {
            config = fapi2_posture(config, &identity);
        }

        let store = super::cimd::CimdStore::over(
            Arc::clone(&carried.records),
            super::policy::default_grant_scopes(&identity),
            fetch,
            provisioned_clients(&identity),
        );
        let server = Arc::new(
            AuthorizationServer::new_with_crypto(
                config,
                store,
                Arc::new(super::crypto_provider::FacadeCrypto),
            )
            .map_err(AsBuildError::Crypto)?
            .with_jws_verifier(Arc::new(Es256Verifier))
            .with_jws_verifier(Arc::new(Ps256Verifier))
            .with_registration_policy(Box::new(super::policy::OpenRegistration))
            .with_rate_limiter(Box::new(serve::Throttle {
                limiter: Arc::clone(&carried.limiter),
                registrations: Arc::clone(&carried.registrations),
            })),
        );

        let sessions = Arc::clone(&carried.sessions);
        // The library's own device verification page is never reached: `verification_uri` is on the
        // admin origin, which busbar serves itself (`operator::device_page`), so no CSRF seam is wired.
        let consent_url = admin_origin
            .as_deref()
            .map(|origin| format!("{origin}{}", crate::config::OPERATOR_CONSENT_PATH))
            .unwrap_or_default();
        let service = oauth_as::http::ServiceBuilder::new(Arc::clone(&server))
            .with_subject_resolver(super::consent::subject_resolver(Arc::clone(&sessions)))
            .with_approval_resolver(super::consent::approval_resolver(
                Arc::clone(&sessions),
                consent_url,
            ))
            .build()
            .map_err(AsBuildError::Service)?;
        let plain_metadata =
            (!identity.fapi2()).then(|| plain_metadata(&server, !identity.clients.is_empty()));
        let mut dpop_verifiers = oauth_as::jwt::JwsVerifiers::new();
        dpop_verifiers.install(Arc::new(Es256Verifier));
        dpop_verifiers.install(Arc::new(Ps256Verifier));

        Ok(Self {
            identity,
            admin_origin,
            service,
            server,
            sessions,
            plain_metadata,
            dpop_verifiers,
            sweeper: None,
            carried,
        })
    }

    pub(crate) fn identity(&self) -> &AsIdentity {
        &self.identity
    }

    /// The admin listener's origin, where the operator approval pages live: `None` when busbar
    /// cannot know it, and then no approval flow is served.
    pub(crate) fn admin_origin(&self) -> Option<&str> {
        self.admin_origin.as_deref()
    }

    /// The consent page's absolute URL, on the admin origin, when that origin is known.
    pub(crate) fn consent_url(&self) -> Option<String> {
        self.admin_origin
            .as_deref()
            .map(|origin| format!("{origin}{}", crate::config::OPERATOR_CONSENT_PATH))
    }

    pub(crate) fn server(&self) -> &Arc<AsServer> {
        &self.server
    }

    #[cfg(test)]
    pub(crate) fn sessions(&self) -> &Arc<super::consent::Sessions> {
        &self.sessions
    }
}

/// The audience of a token whose grant names no resource (RFC 8707). With exactly one resource it
/// is that resource; with two or more no single one is meant, so it is the issuer itself, which no
/// audience-bound route admits. Never the first of several.
pub(crate) fn default_audience<'a>(resources: &'a [String], issuer: &'a str) -> &'a str {
    match resources {
        [only] => only,
        _ => issuer,
    }
}

fn provisioned_clients(identity: &AsIdentity) -> Vec<oauth_as::client::Client> {
    let ceiling = super::policy::default_grant_scopes(identity);
    let clients = identity
        .clients
        .iter()
        .map(|c| oauth_as::client::Client {
            client_id: oauth_as::client::ClientId::new(&c.client_id),
            auth: oauth_as::client::ClientAuth::ConfidentialAssertion {
                keys: oauth_as::client_assertion::AssertionKeys::PublicKeys {
                    alg: if c.jwks.keys.first().is_some_and(|k| k.kty == "RSA") {
                        oauth_as::jwt::JwsAlg::Ps256
                    } else {
                        oauth_as::jwt::JwsAlg::Es256
                    },
                    keys: c.jwks.keys.iter().map(public_jwk).collect(),
                },
            },
            grant_types: {
                let mut grants = vec![oauth_as::grant::GrantType::RefreshToken];
                if !c.redirect_uris.is_empty() {
                    grants.push(oauth_as::grant::GrantType::AuthorizationCode);
                }
                if c.device_authorization {
                    grants.push(oauth_as::grant::GrantType::DeviceCode);
                }
                grants
            },
            redirect_uris: c.redirect_uris.clone(),
            allowed_scopes: ceiling.clone(),
            default_scopes: ceiling.clone(),
            name: Some(c.client_id.clone()),
            registration: None,
        })
        .collect();
    clients
}

fn public_jwk(k: &crate::config::StaticClientJwk) -> oauth_as::jwt::Jwk {
    let member = |v: &Option<String>| v.clone().unwrap_or_default();
    if k.kty == "RSA" {
        oauth_as::jwt::Jwk::Rsa {
            n: member(&k.n),
            e: member(&k.e),
            kid: k.kid.clone(),
        }
    } else {
        oauth_as::jwt::Jwk::Ec {
            crv: oauth_as::jwt::EcCurve::P256,
            x: member(&k.x),
            y: member(&k.y),
            kid: k.kid.clone(),
        }
    }
}

fn fapi2_posture(mut config: ServerConfig, identity: &AsIdentity) -> ServerConfig {
    let mut par = oauth_as::par::ParConfig::new();
    par.pushed_authorization_request_endpoint = Some(identity.par_endpoint());
    par.require_pushed_authorization_requests = true;
    par.require_redirect_uri = true;
    config.par = Some(Box::new(par));

    config.require_dpop = true;
    config
        .with_refresh_rotation(RefreshRotation::Reuse)
        .with_assertion_audience(AssertionAudience::IssuerOnly)
        .with_jws_alg_allow_list(oauth_as::jwt::AlgAllowList::fapi())
}

/// The plain posture's RFC 8414 document. RFC 8414 s2 lists what the token endpoint ACCEPTS, so
/// `private_key_jwt` and the asymmetric algorithms its assertions are verified under are listed
/// exactly when `issuer.clients:` declares a client that authenticates that way (registration
/// carries no key, so no other client can). `client_secret_jwt`, HS256 and the DPoP members are
/// never listed here.
fn plain_metadata(server: &AsServer, provisioned: bool) -> bytes::Bytes {
    let mut meta = server.metadata();
    meta.token_endpoint_auth_methods_supported.retain(|m| {
        m != oauth_as::client_assertion::CLIENT_SECRET_JWT
            && (provisioned || m != oauth_as::client_assertion::PRIVATE_KEY_JWT)
    });
    let algs = meta.token_endpoint_auth_signing_alg_values_supported.take();
    meta.token_endpoint_auth_signing_alg_values_supported = provisioned
        .then(|| {
            algs.unwrap_or_default()
                .into_iter()
                .filter(|alg| alg != "HS256")
                .collect::<Vec<_>>()
        })
        .filter(|algs| !algs.is_empty());
    meta.dpop_signing_alg_values_supported = None;
    let document = busbar_contract::json::to_vec(&meta)
        .expect("the RFC 8414 document is plain JSON and serializes");
    bytes::Bytes::from(document)
}

type BuildFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<IssuerHandle, String>> + Send>>;

/// The seam's `build`: one generation, or why what the operator wrote cannot be served, naming the
/// key ([`build_generation`]). A generated signing key is sealed under the at-rest keys core hands
/// over ([`IssuerBuild::custody`]); with none and no `signing_key`, no private key is kept in the
/// clear. It serves once it is settled ([`seam_settle`]).
pub(crate) fn seam_build<C: crate::Connections>(build: IssuerBuild) -> BuildFuture {
    Box::pin(async move {
        build_generation::<C>(build)
            .await
            .map(|settling| Arc::new(settling) as IssuerHandle)
    })
}

type SettleFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>;

/// The seam's `settle`: settle the generation of `handle` over `resources`, exactly once
/// ([`Settling`]). A refusal refuses boot or the apply.
pub(crate) fn seam_settle<C: crate::Connections>(
    handle: &IssuerHandle,
    resources: Vec<String>,
) -> SettleFuture {
    let handle = Arc::clone(handle);
    Box::pin(async move {
        let settling = handle
            .downcast_ref::<Settling>()
            .ok_or("core issuer: the handle to settle is not this owner's")?;
        settling.settle::<C>(resources).await
    })
}

/// The resolved `issuer.signing_key`, or why it is missing.
fn signing_key_of(secrets: Vec<(String, SecureString)>) -> Result<SecureString, String> {
    secrets
        .into_iter()
        .find(|(path, _)| path == crate::config::SIGNING_KEY_PATH)
        .map(|(_, value)| value)
        .ok_or_else(|| {
            format!(
                "{}: the reference was not resolved",
                crate::config::SIGNING_KEY_PATH
            )
        })
}

/// Why a generation serves nothing. Named in its one boot line.
enum Dormant {
    /// A precondition is not met: info, it is a deployment that does not issue.
    Unmet(&'static str),
    /// The configuration cannot be served as it stands. With an `issuer:` block written this is
    /// the operator's ask refused: the build fails, naming the key. With none it is a deployment
    /// that never asked: warn, and serve nothing.
    Refused(String),
}

/// `issuer.signing_key` as written is a base64 PKCS#8 v1 DER P-256 private key, or why not.
/// Judged before any precondition, so a deployment that does not issue yet learns it too.
fn judge_key_material(b64: &str) -> Result<(), AsBuildError> {
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| AsBuildError::SigningKeyMaterial(e.to_string()))?;
    Es256Key::from_pkcs8_der(String::new(), &der).map_err(AsBuildError::SigningKey)?;
    Ok(())
}

/// The refusal of an apply that moves the admin origin away from the one bound at boot.
fn admin_moved(bound: &Result<String, String>, candidate: &Result<String, String>) -> String {
    let named = |origin: &Result<String, String>| match origin {
        Ok(origin) => format!("`{origin}`"),
        Err(_) => "no address busbar can know (admin_listen is not loopback)".to_string(),
    };
    format!(
        "admin_listen or admin_tls changed: the admin listener was bound once at boot at {} and \
         the issuer of core credentials publishes its operator approval pages there; this \
         configuration names {}. An apply cannot move a bound listener or what was published \
         for it. Restart busbar to apply it.",
        named(bound),
        named(candidate)
    )
}

/// Why a generation with every precondition but a protected resource serves nothing.
const NO_RESOURCE: &str =
    "no route admits core-issued credentials, so no token it issued would be admitted";

/// `generation`, serving nothing for `why`, in its one boot line. With an `issuer:` block written
/// a refusal is the operator's ask refused: the build fails, naming the key.
fn dormant(why: Dormant, written: bool, generation: Generation) -> Result<Generation, String> {
    match why {
        Dormant::Unmet(what) => {
            tracing::info!("core issuer: serving nothing: {what}");
        }
        Dormant::Refused(why) if written => return Err(why),
        Dormant::Refused(why) => {
            tracing::warn!("core issuer: serving nothing: {why}");
        }
    }
    Ok(generation)
}

/// A generation that serves nothing, carrying `carried` on to the next.
fn unserved(carried: Option<Arc<Carried>>, admin_origin: &Result<String, String>) -> Generation {
    Generation {
        serving: None,
        carried,
        admin_origin: admin_origin.clone(),
    }
}

/// A built generation, not yet settled.
fn unsettled(pending: Pending, publication: Option<Issuer>) -> Settling {
    Settling {
        pending: std::sync::Mutex::new(Some(pending)),
        publication,
        settled: std::sync::OnceLock::new(),
    }
}

/// Build one generation from `build`, to be settled with its protected resources ([`Settling`]).
/// `build.custody` seals a generated signing key; with none, only a configured `signing_key` (or a
/// key a predecessor already holds) can sign.
///
/// A missing precondition (no `public_url`, no core store, no route that admits what it issues)
/// is a dormant generation. What the operator wrote and this owner cannot serve is an `Err` naming
/// the key, so boot and the apply are refused before any plane opens: an `issuer:` block that
/// cannot be built (its settings, its `signing_key`, an `issuer` other than `public_url`, nothing
/// to sign with), and a reload that moves the admin origin of an issuer that publishes approval
/// pages (a block is written, or the running generation serves). What matters only to a generation
/// that has a protected resource (something to sign with, the store's scope, the server's build)
/// is judged here when the operator wrote a route audience, and as the generation is settled when
/// every resource is one a plane settles.
pub(crate) async fn build_generation<C: crate::Connections>(
    build: IssuerBuild,
) -> Result<Settling, String> {
    let IssuerBuild {
        block,
        secrets,
        public_url,
        resources: written_resources,
        prior,
        store,
        admin_origin,
        custody,
    } = build;
    let written = block.is_some();
    // The previous generation is the published one, so it was settled.
    let prior = prior.and_then(|p| p.downcast::<Settling>().ok());
    let prior = prior.as_deref().and_then(Settling::generation);

    let cfg = crate::config::settings_of(block.as_ref())?;
    let key_material = match &cfg.signing_key {
        None => None,
        Some(_) => {
            let value = signing_key_of(secrets)?;
            judge_key_material(value.as_str()).map_err(|why| why.to_string())?;
            Some(value)
        }
    };

    // The admin listener is bound once, at boot, and every pending login was sent to the address
    // it published: an apply cannot move it, a restart can. An issuer that publishes approval
    // pages refuses the apply; one that issues nothing keeps the boot address.
    let admin_origin = match prior {
        Some(prior) if prior.admin_origin != admin_origin => {
            if written || prior.serving.is_some() {
                return Err(admin_moved(&prior.admin_origin, &admin_origin));
            }
            tracing::warn!(
                "core issuer: admin_listen or admin_tls changed; the admin listener is bound \
                 once at boot and its operator approval pages keep the address published \
                 then. Restart busbar to apply it."
            );
            prior.admin_origin.clone()
        }
        Some(prior) => prior.admin_origin.clone(),
        None => admin_origin,
    };
    let carried_before = prior.and_then(|p| p.carried.clone());
    let dormant_now = |why: Dormant, carried: Option<Arc<Carried>>| {
        dormant(why, written, unserved(carried, &admin_origin))
            .map(|generation| unsettled(Pending::Dormant(generation), None))
    };
    // Judged now when the operator wrote a route audience; else as it is settled, where with no
    // resource it is no route that admits it.
    let unservable = |why: String, carried: Option<Arc<Carried>>| {
        if written_resources.is_empty() {
            Ok(unsettled(
                Pending::Unservable {
                    why,
                    written,
                    generation: unserved(carried, &admin_origin),
                },
                None,
            ))
        } else {
            dormant_now(Dormant::Refused(why), carried)
        }
    };

    let Some(public_url) = public_url else {
        return dormant_now(
            match &cfg.issuer {
                Some(issuer) => Dormant::Refused(
                    crate::config::AsCfgError::IssuerWithoutPublicUrl(issuer.clone()).to_string(),
                ),
                None => Dormant::Unmet("public_url is not set, so it has no identity"),
            },
            carried_before,
        );
    };
    let identity = match AsIdentity::from_cfg(&cfg, &public_url) {
        Ok(identity) => identity,
        Err(why) => return dormant_now(Dormant::Refused(why.to_string()), carried_before),
    };
    let Some(store) = store else {
        return dormant_now(
            Dormant::Unmet("no core store is open to keep its clients, codes and tokens"),
            carried_before,
        );
    };
    let carried = match carried_before.clone() {
        Some(carried) => carried,
        None if key_material.is_none() && custody.is_none() => {
            return unservable(AsBuildError::NoCustody.to_string(), carried_before);
        }
        None => match Carried::over(store) {
            Ok(carried) => Arc::new(carried),
            Err(why) => return unservable(why, carried_before),
        },
    };
    let generated_key = key_material.is_none() && carried.kept_key.get().is_none();

    // Its publication: over no resource, it answers its metadata and key set only. Building it
    // fixes the signing key in the state the settled generation shares.
    let fetch = Arc::new(super::cimd::ConnectorFetch { table: C::table });
    let publication = Issuer::build_carrying(
        identity.clone(),
        admin_origin.as_ref().ok().cloned(),
        key_material.as_ref().map(SecureString::as_str),
        custody.as_deref(),
        Vec::new(),
        fetch,
        Arc::clone(&carried),
    )
    .await;
    let publication = match publication {
        Ok(publication) => publication,
        Err(why) => return unservable(why.to_string(), Some(carried)),
    };
    Ok(unsettled(
        Pending::Ready(Ready {
            identity,
            admin_origin,
            key_material,
            custody,
            carried,
            written,
            generated_key,
        }),
        Some(publication),
    ))
}

/// The generation `ready` settles as over `resources`: serving them, or with none, nothing.
async fn serve_over<C: crate::Connections>(
    ready: Ready,
    resources: Vec<String>,
) -> Result<Generation, String> {
    let Ready {
        identity,
        admin_origin,
        key_material,
        custody,
        carried,
        written,
        generated_key,
    } = ready;
    if resources.is_empty() {
        return dormant(
            Dormant::Unmet(NO_RESOURCE),
            written,
            unserved(Some(carried), &admin_origin),
        );
    }
    if generated_key {
        diag_warn!(
            ISSUER_EPHEMERAL_SIGNING_KEY,
            "core issuer: no issuer.signing_key configured; signing with the key generated once \
             for the deployment and kept in the core store sealed under core's at-rest key. Set \
             `issuer.signing_key` (a secret reference) to hold it in your own secret store."
        );
    }

    let fetch = Arc::new(super::cimd::ConnectorFetch { table: C::table });
    let built = Issuer::build_carrying(
        identity,
        admin_origin.as_ref().ok().cloned(),
        key_material.as_ref().map(SecureString::as_str),
        custody.as_deref(),
        resources,
        fetch,
        Arc::clone(&carried),
    )
    .await;
    let mut issuer = match built {
        Ok(issuer) => issuer,
        Err(why) => {
            return dormant(
                Dormant::Refused(why.to_string()),
                written,
                unserved(Some(carried), &admin_origin),
            )
        }
    };
    if let Err(why) = &admin_origin {
        tracing::info!(
            "core issuer: authorization-code and device flows are refused, because they need an \
             operator approval page and busbar cannot know the admin listener's address: {why}"
        );
    }
    issuer.sweeper = Some(sweep_on_clock(
        issuer.server(),
        std::time::Duration::from_secs(60),
    ));
    Ok(Generation {
        serving: Some(issuer),
        carried: Some(carried),
        admin_origin,
    })
}

/// Holds the sweep's work alive; the clock task ends when it drops.
pub(crate) struct Sweeper {
    _work: Arc<SweepWork>,
}

impl Sweeper {
    #[cfg(test)]
    pub(crate) fn probe(&self) -> std::sync::Weak<SweepWork> {
        Arc::downgrade(&self._work)
    }
}

impl Issuer {
    #[cfg(test)]
    pub(crate) fn sweeper(&self) -> Option<&Sweeper> {
        self.sweeper.as_ref()
    }
}

pub(crate) fn sweep_on_clock(server: &Arc<AsServer>, every: std::time::Duration) -> Sweeper {
    let work = Arc::new(SweepWork {
        server: Arc::downgrade(server),
        every,
        due: std::sync::Mutex::new(std::time::Instant::now() + every),
        sweeping: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    });
    let on_clock: Arc<dyn busbar_kernel::tick::ClockWork> = Arc::<SweepWork>::clone(&work);
    busbar_kernel::tick::on_clock(Arc::downgrade(&on_clock));
    Sweeper { _work: work }
}

pub(crate) struct SweepWork {
    server: std::sync::Weak<AsServer>,
    every: std::time::Duration,

    due: std::sync::Mutex<std::time::Instant>,

    sweeping: Arc<std::sync::atomic::AtomicBool>,
}

impl busbar_kernel::tick::ClockWork for SweepWork {
    fn beat(&self, now: std::time::SystemTime) -> Option<busbar_kernel::tick::ClockJob> {
        use std::sync::atomic::Ordering;
        let server = self.server.upgrade()?;
        {
            let mut due = self
                .due
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let at = std::time::Instant::now();
            if at < *due || self.sweeping.swap(true, Ordering::AcqRel) {
                return None;
            }
            *due = at + self.every;
        }
        let sweeping = Arc::clone(&self.sweeping);
        Some(Box::pin(async move {
            sweep_once(&server, now).await;
            sweeping.store(false, Ordering::Release);
        }))
    }
}

async fn sweep_once(server: &AsServer, now: std::time::SystemTime) {
    use oauth_as::store::Storage as _;

    static SWEEP_FAILED_WARNED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    match server.store().sweep_expired(now).await {
        Ok(0) => {
            SWEEP_FAILED_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(n) => {
            SWEEP_FAILED_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
            tracing::debug!(reclaimed = n, "core issuer: swept expired records");
        }
        Err(e) => {
            if !SWEEP_FAILED_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                diag_warn!(
                    ISSUER_SWEEP_FAILED,
                    error = %e,
                    "core issuer: sweeping expired records failed; retrying at the next scheduled sweep"
                );
            } else {
                diag_debug!(
                    ISSUER_SWEEP_FAILED,
                    error = %e,
                    "core issuer: sweeping expired records failed; retrying at the next scheduled sweep"
                );
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/sweeper_tests.rs"]
mod sweeper_tests;

#[cfg(test)]
#[path = "tests/access_standing_tests.rs"]
mod access_standing_tests;

#[cfg(test)]
#[path = "tests/native_dpop_tests.rs"]
mod native_dpop_tests;

#[cfg(test)]
#[path = "tests/native_oauth_as_tests.rs"]
mod native_oauth_as_tests;
