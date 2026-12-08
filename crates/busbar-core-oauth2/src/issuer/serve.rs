// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer's request path: what a request to it runs, and the one question core asks it about
//! a presented credential ([`Issuer::judge`]). Its build, its generation hand-over and its sweep
//! run off the request path, in [`super`].

use std::sync::Arc;

use busbar_contract::mono_instant::*;
use busbar_kernel::issuer::seam::{Issued, IssuerHandle, IssuerVerdict, Presentation};

use super::{
    Issuer, RegistrationSource, RegistrationWindow, Registrations, REGISTRATION_SOURCES_TRACKED,
    REGISTRATION_WINDOW,
};

pub(super) struct Throttle {
    pub(super) limiter: Arc<oauth_as::FixedWindowRateLimiter>,
    pub(super) registrations: Arc<Registrations>,
}

impl oauth_as::RateLimiter for Throttle {
    fn check(&self, attempt: oauth_as::Attempt<'_>) -> oauth_as::RateLimitDecision {
        if let oauth_as::Attempt::ClientRegistration = attempt {
            return self.registrations.check();
        }
        oauth_as::RateLimiter::check(&*self.limiter, attempt)
    }

    fn record(&self, attempt: oauth_as::Attempt<'_>, outcome: oauth_as::AttemptOutcome) {
        if let oauth_as::Attempt::ClientRegistration = attempt {
            if outcome == oauth_as::AttemptOutcome::Succeeded {
                self.registrations.admitted();
            }
            return;
        }
        oauth_as::RateLimiter::record(&*self.limiter, attempt, outcome);
    }
}

/// The registration budget's clock under test (it shadows `mono_instant::monotonic_ns`): the reading a
/// test set on this thread (`native_oauth_as_tests::REGISTRATION_NOW_NS`), else the node's monotonic
/// clock (the time since its origin, `instant_at(0)`).
#[cfg(test)]
fn monotonic_ns() -> u64 {
    super::native_oauth_as_tests::REGISTRATION_NOW_NS
        .with(std::cell::Cell::get)
        .unwrap_or_else(|| u64::try_from(instant_at(0).elapsed().as_nanos()).unwrap_or(u64::MAX))
}

tokio::task_local! {
    /// The registration request this task is answering ([`Issuer::handle`]): who it is charged to,
    /// and whether it holds a share of that source's budget.
    static REGISTERING: Answering;
}

struct Answering {
    budget: Arc<Registrations>,
    source: RegistrationSource,
    held: std::cell::Cell<bool>,
}

impl Drop for Answering {
    fn drop(&mut self) {
        if self.held.get() {
            self.budget.release(self.source);
        }
    }
}

impl Registrations {
    fn window(&self) -> std::sync::MutexGuard<'_, RegistrationWindow> {
        let mut w = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let index = monotonic_ns() / 1_000_000_000 / REGISTRATION_WINDOW.as_secs();
        if w.index != index {
            w.index = index;
            w.admitted.clear();
        }
        w
    }

    /// A registration outside [`Issuer::handle`] (a direct call of the library) names no request,
    /// so it is charged to the shared budget of callers busbar cannot tell apart.
    fn check(&self) -> oauth_as::RateLimitDecision {
        let answering = REGISTERING.try_with(|answering| answering.source);
        let source = answering.unwrap_or(RegistrationSource::Unattributed);
        let mut w = self.window();
        let admitted = w.admitted.get(&source).copied().unwrap_or(0);
        let in_flight = w.in_flight.get(&source).copied().unwrap_or(0);
        if admitted + in_flight >= source.ceiling() {
            return oauth_as::RateLimitDecision::Deny;
        }
        let untracked = admitted == 0 && in_flight == 0;
        if untracked && w.admitted.len() + w.in_flight.len() >= REGISTRATION_SOURCES_TRACKED {
            return oauth_as::RateLimitDecision::Deny;
        }
        match REGISTERING.try_with(|answering| answering.held.replace(true)) {
            Ok(false) => *w.in_flight.entry(source).or_insert(0) += 1,

            Ok(true) => {}
            Err(_) => *w.admitted.entry(source).or_insert(0) += 1,
        }
        oauth_as::RateLimitDecision::Allow
    }

    fn admitted(&self) {
        if let Ok(source) = REGISTERING.try_with(|answering| answering.source) {
            *self.window().admitted.entry(source).or_insert(0) += 1;
        }
    }

    fn release(&self, source: RegistrationSource) {
        let mut w = self.window();
        if let Some(count) = w.in_flight.get_mut(&source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                w.in_flight.remove(&source);
            }
        }
    }
}

/// The socket peer of a request: the listener's [`busbar_kernel::auth::login_limits::ClientAddr`],
/// else the peer the native listener captured with the request.
pub(crate) fn peer_of<B>(request: &http::Request<B>) -> Option<std::net::IpAddr> {
    use busbar_kernel::auth::login_limits::ClientAddr;
    use busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot;
    if let Some(addr) = request.extensions().get::<ClientAddr>() {
        return Some(addr.0.ip());
    }
    let peer = request
        .extensions()
        .get::<Arc<ChargedRequestSnapshot>>()?
        .peer();
    peer.parse::<std::net::SocketAddr>()
        .map(|addr| addr.ip())
        .or_else(|_| peer.parse::<std::net::IpAddr>())
        .ok()
}

/// Who a registration request is charged to: the client address the mounted route resolved under
/// `client_address` (`routes::forward`), else the socket peer with no proxy trusted.
fn registration_source<B>(request: &http::Request<B>) -> RegistrationSource {
    use busbar_kernel::auth::login_limits::{client_source, ClientSource, TrustedProxies};
    let source = match request.extensions().get::<ClientSource>() {
        Some(source) => *source,
        None => client_source(
            peer_of(request),
            request.headers(),
            &TrustedProxies::default(),
        ),
    };
    RegistrationSource::of(source)
}

/// One RFC 9449 proof presented with an access token at a URL this deployment serves: the
/// request's method, the URL it was received at (public origin and path, no query, no fragment),
/// and the token and proof it carried, all lent for the length of the judgement.
#[derive(Clone, Copy)]
pub(crate) struct ProofAt<'a> {
    pub(crate) method: &'a str,
    pub(crate) htu: &'a str,
    pub(crate) token: &'a str,
    pub(crate) proof: &'a str,
}

/// Why a proof was not proven. For the log only: every one of them is the same refusal (the
/// credential is dead) to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofRefused {
    /// Not a compact JWS this server will read (malformed, over the size it reads, a `crit` it
    /// does not implement, or a `jti` longer than it will remember).
    Malformed,
    /// The proof's `typ` is not `dpop+jwt`.
    NotAProof,
    /// The proof's `alg` is not an asymmetric algorithm this server verifies.
    Algorithm,
    /// The proof's `jwk` is absent, not a public key, or not a key of its `alg`.
    ProofKey,
    /// The signature does not verify under the proof's own key.
    Signature,
    /// `htm` is not the request's method.
    Method,
    /// `htu` is not the request's URL.
    Uri,
    /// `iat` is absent or outside the window.
    Stale,
    /// `jti` is absent or empty.
    Jti,
    /// `ath` is absent or is not the hash of the presented access token.
    AccessTokenHash,
    /// The proof key's thumbprint is not the key the token is bound to (or it is bound to none).
    KeyBinding,
    /// This server does not hold the token: revoked, expired, or never issued here. Only the
    /// whole-proof judgement (`Issuer::prove`, tests) names it; `judge` answers `Dead`.
    #[cfg(test)]
    NotHeld,
    /// This `jti` was already proven under this key.
    Replayed,
}

impl ProofRefused {
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "proof_malformed",
            Self::NotAProof => "proof_typ",
            Self::Algorithm => "proof_alg",
            Self::ProofKey => "proof_jwk",
            Self::Signature => "proof_signature",
            Self::Method => "proof_htm",
            Self::Uri => "proof_htu",
            Self::Stale => "proof_iat",
            Self::Jti => "proof_jti",
            Self::AccessTokenHash => "proof_ath",
            Self::KeyBinding => "proof_key_not_cnf_jkt",
            #[cfg(test)]
            Self::NotHeld => "token_not_held",
            Self::Replayed => "proof_replayed",
        }
    }
}

/// What this server answers about one [`ProofAt`]. Only `Proven` is possession proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofVerdict {
    /// A whole RFC 9449 s4.3 proof for this method and URL, inside the `iat` window, its `ath` the
    /// hash of this token, its key the one this token is bound to, the token held here, and its
    /// `jti` claimed just now for the first time.
    Proven,
    Refused(ProofRefused),
    /// The store could not answer (the token record, or the single-use claim).
    Unavailable,
}

impl Issuer {
    /// The one question core asks ([`busbar_kernel::issuer::seam::judge`]): whose is the credential
    /// in `presented`, and is it live. One answer, the store's standing included:
    ///
    /// 1. `NotMine` unless the `authorization` field carries a `Bearer` or `DPoP` token that names
    ///    this issuer (`iss`, read off the unverified payload: a forged token naming this issuer is
    ///    not in the store, so it is dead, never admitted);
    /// 2. the store's record of it: `Unavailable` when the store cannot answer, `Dead` when it does
    ///    not hold it (revoked, never issued here) or it has expired;
    /// 3. its sender constraint: a token bound to a key is live only under the `DPoP` scheme with a
    ///    whole proof for this method and URL ([`Self::proof_checks`]) whose `jti` is claimed once
    ///    and last, so a presentation refused above spends nothing; an unbound token presented
    ///    under `DPoP`, is dead;
    /// 4. `Live` with the token's own facts: subject, client, scopes, audience and expiry.
    ///
    /// No server nonce is issued or expected (RFC 9449 s8): this server has never issued one.
    pub(crate) async fn judge(&self, presented: Presentation<'_>) -> IssuerVerdict {
        use oauth_as::store::Storage as _;
        let field = |name: &str| {
            presented
                .fields
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| *v)
        };
        let Some((scheme, token)) = field("authorization").and_then(|a| a.split_once(' ')) else {
            return IssuerVerdict::NotMine;
        };
        let token = token.trim();
        let dpop_scheme = scheme.eq_ignore_ascii_case("DPoP");
        if !dpop_scheme && !scheme.eq_ignore_ascii_case("Bearer") {
            return IssuerVerdict::NotMine;
        }
        let Ok(jws) = oauth_as::jwt::CompactJws::parse(token) else {
            return IssuerVerdict::NotMine;
        };
        if jws.claim_str("iss") != Some(self.identity.issuer()) {
            return IssuerVerdict::NotMine;
        }
        let issued = match self.server.store().get_token(token).await {
            Ok(Some(issued)) => issued,
            Ok(None) => return IssuerVerdict::Dead,
            Err(_) => return IssuerVerdict::Unavailable,
        };
        let now = crate::shared::now_time();
        if now >= issued.expires_at {
            return IssuerVerdict::Dead;
        }
        let bound = match (&issued.jkt, dpop_scheme) {
            (None, false) => false,
            (Some(jkt), true) => {
                let Some(proof) = field("dpop") else {
                    return IssuerVerdict::Dead;
                };
                let at = ProofAt {
                    method: presented.method,
                    htu: presented.url,
                    token,
                    proof,
                };
                let checked = self.proof_checks(at, now).and_then(|proof| {
                    if proof.jkt == **jkt {
                        Ok(proof)
                    } else {
                        Err(ProofRefused::KeyBinding)
                    }
                });
                let verdict = match checked {
                    Ok(proof) => self.claim(&proof).await,
                    Err(refused) => ProofVerdict::Refused(refused),
                };
                match verdict {
                    ProofVerdict::Proven => true,
                    ProofVerdict::Refused(refused) => {
                        tracing::debug!(
                            reason = refused.as_str(),
                            "core issuer: a bound token's proof was refused"
                        );
                        return IssuerVerdict::Dead;
                    }
                    ProofVerdict::Unavailable => return IssuerVerdict::Unavailable,
                }
            }
            // Bound and presented as a bearer, or unbound and presented under DPoP: RFC 9449 s7.1
            // has the resource refuse both.
            (Some(_), false) | (None, true) => return IssuerVerdict::Dead,
        };
        let Some(audience) = audience_at(
            &issued.resource,
            &jws,
            presented.url,
            self.identity.issuer(),
        ) else {
            return IssuerVerdict::Dead;
        };
        let mut scopes: Vec<String> = Vec::with_capacity(issued.scope.len());
        scopes.extend(
            issued
                .scope
                .iter()
                .map(|scope| String::from(scope.as_str())),
        );
        IssuerVerdict::Live(Issued {
            // A client-only grant keeps `None`: it acts for the client itself (`Issued::subject`).
            subject: issued.subject.clone(),
            // This is the original owning verdict allocation; later audit custody shares it.
            client: busbar_contract::kept::Text::Shared(Arc::from(issued.client_id.as_str())),
            scopes,
            audience: String::from(audience),
            bound,
            live_until_s: issued
                .expires_at
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        })
    }

    /// One proof judged on its own, in RFC 9449 s4.3's order, by the library this server judges
    /// its own token endpoint's proofs with: one compact JWS of at most
    /// `oauth_as::dpop::MAX_PROOF_BYTES`, `typ` `dpop+jwt`, an asymmetric `alg` this server
    /// verifies (ES256, PS256: `dpop_verifiers`), a public `jwk` of that algorithm, the signature
    /// under that key, `htm` the method, `htu` the URL (query and fragment ignored, scheme and host
    /// without case), `iat` no older than `oauth_as::dpop::MAX_PROOF_AGE` and no further ahead
    /// than `oauth_as::dpop::CLOCK_SKEW_LEEWAY`, and a `jti`; then `ath`, the hash of the access
    /// token presented with it. Spends nothing.
    fn proof_checks(
        &self,
        at: ProofAt<'_>,
        now: std::time::SystemTime,
    ) -> Result<oauth_as::dpop::VerifiedProof, ProofRefused> {
        use base64::Engine as _;
        use oauth_as::dpop::DpopFailure;
        let proof = oauth_as::dpop::verify_proof_with_crypto(
            &crate::crypto_provider::FacadeCrypto,
            &self.dpop_verifiers,
            at.proof,
            at.method,
            at.htu,
            now,
        )
        .map_err(|failure| match failure {
            DpopFailure::NotAProof => ProofRefused::NotAProof,
            DpopFailure::UnsupportedAlgorithm => ProofRefused::Algorithm,
            DpopFailure::BadProofKey => ProofRefused::ProofKey,
            DpopFailure::BadSignature => ProofRefused::Signature,
            DpopFailure::WrongMethod => ProofRefused::Method,
            DpopFailure::WrongUri => ProofRefused::Uri,
            DpopFailure::StaleProof => ProofRefused::Stale,
            DpopFailure::MissingJti => ProofRefused::Jti,
            DpopFailure::Replayed => ProofRefused::Replayed,
            // `Malformed`, `NotAcceptedHere`, and any failure a later library names: a string
            // this server did not read as a proof.
            _ => ProofRefused::Malformed,
        })?;
        let ath = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(busbar_contract::crypto::sha256(at.token.as_bytes()));
        let ath_matches = oauth_as::jwt::CompactJws::parse(at.proof)
            .is_ok_and(|jws| jws.claim_str("ath") == Some(ath.as_str()));
        if !ath_matches {
            return Err(ProofRefused::AccessTokenHash);
        }
        Ok(proof)
    }

    /// The proof's `jti`, claimed in this server's store once under the proof's key, until the
    /// proof's `iat` leaves the window.
    async fn claim(&self, proof: &oauth_as::dpop::VerifiedProof) -> ProofVerdict {
        use oauth_as::store::Storage as _;
        let (jkt, jti): (&str, &str) = (&proof.jkt, &proof.jti);
        let mut replay_id = String::with_capacity(REPLAY_PREFIX.len() + jkt.len() + 1 + jti.len());
        replay_id.push_str(REPLAY_PREFIX);
        replay_id.push_str(jkt);
        replay_id.push(':');
        replay_id.push_str(jti);
        match self
            .server
            .store()
            .claim_replay_id(&replay_id, proof.replay_until)
            .await
        {
            Ok(true) => ProofVerdict::Proven,
            Ok(false) => ProofVerdict::Refused(ProofRefused::Replayed),
            Err(_) => ProofVerdict::Unavailable,
        }
    }

    /// One proof at `at` judged whole, each refusal for its own reason: [`Self::proof_checks`], the
    /// token's own `cnf.jkt` against the proof key, the token held here, then the single-use claim.
    #[cfg(test)]
    pub(crate) async fn prove(&self, at: ProofAt<'_>) -> ProofVerdict {
        use oauth_as::store::Storage as _;
        let proof = match self.proof_checks(at, crate::shared::now_time()) {
            Ok(proof) => proof,
            Err(refused) => return ProofVerdict::Refused(refused),
        };
        let bound_to_proof_key = oauth_as::jwt::CompactJws::parse(at.token).is_ok_and(|jws| {
            jws.payload
                .get("cnf")
                .and_then(|cnf| cnf.get("jkt"))
                .and_then(|jkt| jkt.as_str())
                == Some(proof.jkt.as_str())
        });
        if !bound_to_proof_key {
            return ProofVerdict::Refused(ProofRefused::KeyBinding);
        }
        match self.server.store().get_token(at.token).await {
            Ok(Some(_)) => {}
            Ok(None) => return ProofVerdict::Refused(ProofRefused::NotHeld),
            Err(_) => return ProofVerdict::Unavailable,
        }
        self.claim(&proof).await
    }

    pub(crate) async fn handle<B>(&self, request: http::Request<B>) -> oauth_as::http::Response
    where
        B: axum::body::HttpBody,
    {
        if let Some(document) = &self.plain_metadata {
            if request.method() == http::Method::GET
                && request.uri().path() == self.identity.metadata_path()
            {
                let mut response =
                    http::Response::new(oauth_as::http::Body::from(document.clone()));
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json;charset=UTF-8"),
                );
                return response;
            }
        }
        let registering = (request.method() == http::Method::POST
            && request.uri().path() == self.identity.register_path())
        .then(|| registration_source(&request));

        let answer = Box::pin(self.service.handle(request));
        let Some(source) = registering else {
            return answer.await;
        };

        let answering = Answering {
            budget: Arc::clone(&self.carried.registrations),
            source,
            held: std::cell::Cell::new(false),
        };
        REGISTERING.scope(answering, answer).await
    }

    /// The authorization endpoint, for the browser `/authorize` resolved: its consent session is
    /// read from the store, any answer staked for this request WITH the browser's T is spent into
    /// the hooks' cache, and the library answers with `browser` lent to its hooks.
    pub(crate) async fn authorize<B>(
        &self,
        request: http::Request<B>,
        browser: crate::consent::Browser,
    ) -> oauth_as::http::Response
    where
        B: axum::body::HttpBody,
    {
        // The staked key is read before the first await: the request body is not Sync, so no borrow
        // of the request may live across a suspension point.
        let staked = staked_key(&request);
        self.prepare(staked, &browser).await;
        crate::consent::as_browser(browser, self.handle(request)).await
    }

    #[cfg(test)]
    pub(crate) async fn granted_scope<'r>(
        &self,
        client_id: &str,
        requested: Option<std::borrow::Cow<'r, str>>,
    ) -> Result<Granted<'r>, oauth_as::store::StorageError> {
        if requested.is_some() {
            return granted_for(None, requested);
        }
        let client = self.registered(client_id).await?;
        granted_for(client.as_deref(), None)
    }

    /// The client `client_id` names, as this server resolves it (stored, provisioned, or a client
    /// ID metadata document); `None` when it names none.
    pub(crate) async fn registered(
        &self,
        client_id: &str,
    ) -> Result<Option<Arc<oauth_as::client::Client>>, oauth_as::store::StorageError> {
        use oauth_as::store::Storage as _;
        self.server
            .store()
            .get_client(&oauth_as::client::ClientId::new(client_id))
            .await
    }

    pub(crate) async fn pushed(&self, request_uri: &str) -> Option<crate::cimd::Pushed> {
        self.server.store().pushed(request_uri).await
    }

    pub(crate) async fn mark_pushed_shown(&self, request_uri: &str) -> bool {
        self.server.store().mark_pushed_shown(request_uri).await
    }

    /// Open a consent session: kept in the store first, cached here only once the store took it.
    pub(crate) async fn open_session(
        &self,
        subject: &str,
        id: String,
    ) -> Result<String, oauth_as::store::StorageError> {
        self.carried
            .store()
            .open_session(&id, subject, crate::consent::SESSION_TTL)
            .await?;
        Ok(self.sessions.open(subject, id))
    }

    /// Record a consent answer in the store. An answer the store did not keep is an error, never a
    /// silent success.
    pub(crate) async fn stake(
        &self,
        id: &str,
        key: crate::consent::Key,
        approve: bool,
    ) -> Result<(), oauth_as::store::StorageError> {
        self.carried
            .store()
            .stake(id, &key, approve, crate::consent::SESSION_TTL)
            .await
    }

    pub(crate) async fn is_staked(&self, id: &str, key: &crate::consent::Key) -> bool {
        self.carried
            .store()
            .is_staked(id, key)
            .await
            .unwrap_or(false)
    }

    /// Keep an operator form's CSRF token in the store, bound to form session `id` (the page's own
    /// cookie), to `subject`, and to `key`, which names WHAT the form answers (the consent request
    /// and the starting browser, or the device user code). Store-kept, so any node takes it back.
    pub(crate) async fn issue_form(
        &self,
        id: &str,
        key: &str,
        subject: &str,
    ) -> Result<(), oauth_as::store::StorageError> {
        let store = self.carried.store();
        store
            .open_session(id, subject, crate::consent::SESSION_TTL)
            .await?;
        store
            .stake(
                id,
                &crate::consent::Key::of(key),
                true,
                crate::consent::SESSION_TTL,
            )
            .await?;
        Ok(())
    }

    /// Take back an operator form's CSRF token: `true` once, for the session, subject and key it was
    /// issued with, and never again.
    pub(crate) async fn consume_form(
        &self,
        id: &str,
        key: &str,
        subject: &str,
    ) -> Result<bool, oauth_as::store::StorageError> {
        let store = self.carried.store();
        if store.session_subject(id).await?.as_deref() != Some(subject) {
            return Ok(false);
        }
        Ok(store.spend(id, &crate::consent::Key::of(key)).await? == Some(true))
    }

    /// The PENDING device grant an operator typed the user code of, for the confirm page: looked up
    /// under the same RFC 8628 s5.1 throttle as an approval, and refused exactly as an approval of it
    /// would be (unknown, expired, already decided).
    pub(crate) async fn pending_device(
        &self,
        entered_user_code: &str,
    ) -> Result<oauth_as::DeviceGrant, oauth_as::DeviceApprovalError> {
        use oauth_as::store::Storage as _;
        let attempt = oauth_as::Attempt::DeviceUserCodeEntry;
        let limiter: &dyn oauth_as::RateLimiter = &*self.carried.limiter;
        if limiter.check(attempt) == oauth_as::RateLimitDecision::Deny {
            return Err(oauth_as::DeviceApprovalError::RateLimited);
        }
        let normalized = oauth_as::device::normalize_user_code(entered_user_code);
        let outcome = match self
            .server
            .store()
            .find_device_grant_by_user_code(&normalized)
            .await
        {
            Err(e) => Err(oauth_as::DeviceApprovalError::Storage(e)),
            Ok(None) => Err(oauth_as::DeviceApprovalError::UnknownUserCode),
            Ok(Some(grant)) if crate::shared::now_time() >= grant.expires_at => {
                Err(oauth_as::DeviceApprovalError::Expired)
            }
            Ok(Some(grant)) if grant.state != oauth_as::DeviceGrantState::Pending => {
                Err(oauth_as::DeviceApprovalError::NotPending)
            }
            Ok(Some(grant)) => Ok(grant),
        };
        limiter.record(
            attempt,
            if outcome.is_ok() {
                oauth_as::AttemptOutcome::Succeeded
            } else {
                oauth_as::AttemptOutcome::Failed
            },
        );
        outcome
    }

    async fn prepare(
        &self,
        staked: Option<crate::consent::KeyText>,
        browser: &crate::consent::Browser,
    ) {
        let store = self.carried.store();
        let id = &browser.session;
        let Ok(Some(subject)) = store.session_subject(id).await else {
            return;
        };
        self.sessions.hydrate(id, &subject);
        let (Some(key), Some(handle)) = (
            staked,
            browser.handle.as_ref().map(crate::consent::Handle::as_str),
        ) else {
            return;
        };
        let key = crate::consent::handled_key(key, handle);
        match store.spend(id, &key).await {
            Ok(Some(approve)) => self.sessions.plant(id, key, approve),
            Ok(None) => {}
            Err(e) => tracing::debug!(error = %e, "oauth_as: the consent answer could not be read"),
        }
    }
}

/// The key an answer to this authorization request was staked under (before its T is bound in):
/// [`crate::consent::pushed_key`] for a pushed request, else [`crate::consent::request_key`] over the
/// request's exact bytes.
fn staked_key<B>(request: &http::Request<B>) -> Option<crate::consent::KeyText> {
    // One pass over the query, each value borrowed unless it had to be decoded.
    let (mut client_id, mut request_uri) = (None, None);
    for (name, value) in request
        .uri()
        .query()
        .into_iter()
        .flat_map(crate::routes::form_urlencoded_pairs)
    {
        let slot = match &*name {
            "client_id" => &mut client_id,
            "request_uri" => &mut request_uri,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(value);
        }
    }
    let client_id = client_id?;
    Some(match request_uri {
        Some(handle) => crate::consent::pushed_key(&client_id, &handle),
        None => crate::consent::request_key(
            &client_id,
            request.uri().path_and_query().map_or("", |p| p.as_str()),
        ),
    })
}

/// The scope a consent names: the requested scope as its canonical set, as the request wrote it
/// when it does not parse, or the client's default grant. Shown through `Display` (the canonical
/// text) where the page is written, so no text is made for it beforehand.
pub(crate) enum Granted<'r> {
    /// A parsed set (requested, or the client's default grant).
    Parsed(oauth_as::scope::ScopeSet),
    /// The requested scope as written, which does not parse as a set.
    Raw(std::borrow::Cow<'r, str>),
}

impl std::fmt::Display for Granted<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parsed(set) => set.fmt(f),
            Self::Raw(raw) => f.write_str(raw),
        }
    }
}

/// The scope a consent names ([`Granted`]): the requested scope, else the default grant of
/// `client` (the client already resolved); an error when neither is there to name.
pub(crate) fn granted_for<'r>(
    client: Option<&oauth_as::client::Client>,
    requested: Option<std::borrow::Cow<'r, str>>,
) -> Result<Granted<'r>, oauth_as::store::StorageError> {
    if let Some(raw) = requested {
        return Ok(match oauth_as::scope::ScopeSet::parse(&raw) {
            Ok(set) => Granted::Parsed(set),
            Err(_) => Granted::Raw(raw),
        });
    }
    let client = client
        .ok_or_else(|| oauth_as::store::StorageError::new("the client could not be resolved"))?;
    Ok(Granted::Parsed(granted_default(client)))
}

fn granted_default(client: &oauth_as::client::Client) -> oauth_as::scope::ScopeSet {
    oauth_as::scope::ScopeSet::from_tokens(
        client
            .default_scopes
            .iter()
            .map(|s| s.as_str())
            .filter(|s| client.allowed_scopes.contains(s)),
    )
    .unwrap_or_default()
}

/// The prefix of a resource proof's single-use claim: `dpop-resource:<jkt>:<jti>`.
const REPLAY_PREFIX: &str = "dpop-resource:";

/// The audience a live token is admitted for at `url`. A grant that named no resource stands on
/// the audience it was signed with; one resource is that resource; of several, the one `url` is
/// at or under, and the issuer itself (admitted on no audience-bound route) when it is under none.
fn audience_at<'a>(
    resource: &'a [String],
    jws: &'a oauth_as::jwt::CompactJws<'_>,
    url: &str,
    issuer: &'a str,
) -> Option<&'a str> {
    match resource {
        [] => jws.claim_str("aud"),
        [one] => Some(one),
        many => Some(
            many.iter()
                .find(|named| at_or_under(url, named))
                .map_or(issuer, String::as_str),
        ),
    }
}

/// Whether `url` is `resource` or a path below it.
fn at_or_under(url: &str, resource: &str) -> bool {
    url.strip_prefix(resource)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || resource.ends_with('/'))
}

/// The seam's `judge`: [`Issuer::judge`] on the generation's serving issuer. A dormant generation
/// issued nothing, so every credential is `NotMine`; a handle that is not this owner's cannot be
/// answered for, and nothing is admitted on that.
pub(crate) fn seam_judge<'a>(
    handle: &'a IssuerHandle,
    presented: Presentation<'a>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = IssuerVerdict> + Send + 'a>> {
    Box::pin(async move {
        // Not this owner's, or not yet settled with its protected resources: it fails closed.
        match super::generation_of(handle) {
            None => IssuerVerdict::Unavailable,
            Some(generation) => match &generation.serving {
                None => IssuerVerdict::NotMine,
                Some(issuer) => issuer.judge(presented).await,
            },
        }
    })
}
