// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer's request path: what a request to it runs, and the one question core asks it about
//! a presented credential ([`Issuer::judge`]). Its build, its generation hand-over and its sweep
//! run off the request path, in [`super`].

use std::sync::Arc;

use busbar_kernel::issuer::seam::{Issued, IssuerHandle, IssuerVerdict, Presentation};

use super::{
    Issuer, RegistrationWindow, Registrations, REGISTRATIONS_PER_WINDOW, REGISTRATION_WINDOW,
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

tokio::task_local! {
    /// The registration request this task is answering ([`AsPlane::handle`]), and whether it holds
    /// a share of the budget.
    static REGISTERING: Answering;
}

struct Answering {
    budget: Arc<Registrations>,
    held: std::cell::Cell<bool>,
}

impl Drop for Answering {
    fn drop(&mut self) {
        if self.held.get() {
            self.budget.release();
        }
    }
}

impl Registrations {
    fn window(&self) -> std::sync::MutexGuard<'_, RegistrationWindow> {
        let mut w = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let index =
            busbar_kernel::store::monotonic_ns() / 1_000_000_000 / REGISTRATION_WINDOW.as_secs();
        if w.index != index {
            w.index = index;
            w.admitted = 0;
        }
        w
    }

    fn check(&self) -> oauth_as::RateLimitDecision {
        let mut w = self.window();
        if w.admitted + w.in_flight >= REGISTRATIONS_PER_WINDOW {
            return oauth_as::RateLimitDecision::Deny;
        }
        match REGISTERING.try_with(|answering| answering.held.replace(true)) {
            Ok(false) => w.in_flight += 1,

            Ok(true) => {}
            Err(_) => w.admitted += 1,
        }
        oauth_as::RateLimitDecision::Allow
    }

    fn admitted(&self) {
        if REGISTERING.try_with(|_| ()).is_ok() {
            self.window().admitted += 1;
        }
    }

    fn release(&self) {
        let mut w = self.window();
        w.in_flight = w.in_flight.saturating_sub(1);
    }
}

impl AsPlane {
    /// The door's judgement of a DPoP presentation: [`Self::prove_dpop`] for this server's own
    /// origin and the request's path.
    pub(crate) async fn verify_dpop(
        &self,
        presented: busbar_kernel::oauth_as::seam::DpopPresentation<'_>,
    ) -> bool {
        use busbar_kernel::oauth_as::seam::{DpopAtResource, DpopVerdict};
        let htu = format!("{}{}", self.identity.origin(), presented.path);
        self.prove_dpop(DpopAtResource {
            method: presented.method,
            htu: &htu,
            token: presented.token,
            proof: presented.proof,
        })
        .await
            == DpopVerdict::Proven
    }

    /// One DPoP presentation at a protected resource of this deployment, judged for the URL the
    /// resource states (`busbar_kernel::oauth_as::seam::DpopVerdict`), in RFC 9449 s4.3's order:
    ///
    /// 1. the proof itself, by the library this server judges its own token endpoint's proofs
    ///    with: one compact JWS of at most `oauth_as::dpop::MAX_PROOF_BYTES`, `typ` `dpop+jwt`,
    ///    an asymmetric `alg` this server verifies (ES256, PS256: `dpop_verifiers`), a public
    ///    `jwk` of that algorithm, the signature under that key, `htm` the method, `htu` the URL
    ///    (query and fragment ignored, scheme and host without case), `iat` no older than
    ///    `oauth_as::dpop::MAX_PROOF_AGE` and no further ahead than
    ///    `oauth_as::dpop::CLOCK_SKEW_LEEWAY`, and a `jti`;
    /// 2. `ath`: the hash of the access token presented with it;
    /// 3. the proof key's thumbprint: the token's `cnf.jkt`;
    /// 4. the token: one this server's store still holds;
    /// 5. the `jti`: claimed in this server's store, once, under the proof's key, until the
    ///    proof's `iat` leaves the window. Last, so a presentation refused above spends nothing.
    ///
    /// No server nonce is issued or expected (RFC 9449 s8): this server has never issued one.
    pub(crate) async fn prove_dpop(
        &self,
        presented: busbar_kernel::oauth_as::seam::DpopAtResource<'_>,
    ) -> busbar_kernel::oauth_as::seam::DpopVerdict {
        use base64::Engine as _;
        use busbar_kernel::oauth_as::seam::{DpopRefused, DpopVerdict};
        use oauth_as::dpop::DpopFailure;
        use oauth_as::store::Storage as _;
        let proof = match oauth_as::dpop::verify_proof_with_crypto(
            &crate::crypto_provider::FacadeCrypto,
            &self.dpop_verifiers,
            presented.proof,
            presented.method,
            presented.htu,
            crate::shared::now_time(),
        ) {
            Ok(proof) => proof,
            Err(failure) => {
                return DpopVerdict::Refused(match failure {
                    DpopFailure::NotAProof => DpopRefused::NotAProof,
                    DpopFailure::UnsupportedAlgorithm => DpopRefused::Algorithm,
                    DpopFailure::BadProofKey => DpopRefused::ProofKey,
                    DpopFailure::BadSignature => DpopRefused::Signature,
                    DpopFailure::WrongMethod => DpopRefused::Method,
                    DpopFailure::WrongUri => DpopRefused::Uri,
                    DpopFailure::StaleProof => DpopRefused::Stale,
                    DpopFailure::MissingJti => DpopRefused::Jti,
                    DpopFailure::Replayed => DpopRefused::Replayed,
                    // `Malformed`, `NotAcceptedHere`, and any failure a later library names:
                    // a string this server did not read as a proof.
                    _ => DpopRefused::Malformed,
                });
            }
        };
        let ath = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(busbar_contract::crypto::sha256(presented.token.as_bytes()));
        let ath_matches = oauth_as::jwt::CompactJws::parse(presented.proof)
            .is_ok_and(|jws| jws.claim_str("ath") == Some(ath.as_str()));
        if !ath_matches {
            return DpopVerdict::Refused(DpopRefused::AccessTokenHash);
        }
        let bound_to_proof_key =
            oauth_as::jwt::CompactJws::parse(presented.token).is_ok_and(|jws| {
                jws.payload
                    .get("cnf")
                    .and_then(|cnf| cnf.get("jkt"))
                    .and_then(|jkt| jkt.as_str())
                    == Some(proof.jkt.as_str())
            });
        if !bound_to_proof_key {
            return DpopVerdict::Refused(DpopRefused::KeyBinding);
        }

        match self.server.store().get_token(presented.token).await {
            Ok(Some(_)) => {}
            Ok(None) => return DpopVerdict::Refused(DpopRefused::NotHeld),
            Err(_) => return DpopVerdict::Unavailable,
        }

        let replay_id = format!("dpop-resource:{}:{}", proof.jkt, proof.jti);
        match self
            .server
            .store()
            .claim_replay_id(&replay_id, proof.replay_until)
            .await
        {
            Ok(true) => DpopVerdict::Proven,
            Ok(false) => DpopVerdict::Refused(DpopRefused::Replayed),
            Err(_) => DpopVerdict::Unavailable,
        }
    }

    /// The standing of `token` at `resource`, a protected resource of this same deployment
    /// (`busbar_kernel::oauth_as::seam::AccessStanding`), read from this server's own store.
    ///
    /// A token that does not name this server as its issuer is not judged here. One that does is
    /// live only while the store holds its record (this server wrote it, and revocation removes
    /// it), the record is unexpired, and the grant's resource indicators name `resource` exactly;
    /// a grant that named none stands on its signed audience, which the resource judges. The
    /// `iss` is read off an unverified payload, which is sound because the answer only ever
    /// refuses: a forged token naming this issuer is not in the store, and the resource's chain
    /// still verifies every token's signature.
    pub(crate) async fn access_standing(
        &self,
        token: &str,
        resource: &str,
    ) -> busbar_kernel::oauth_as::seam::AccessStanding {
        use busbar_kernel::oauth_as::seam::AccessStanding;
        use oauth_as::store::Storage as _;
        let ours = oauth_as::jwt::CompactJws::parse(token)
            .is_ok_and(|jws| jws.claim_str("iss") == Some(self.identity.issuer()));
        if !ours {
            return AccessStanding::NotMine;
        }
        match self.server.store().get_token(token).await {
            Err(_) => AccessStanding::Unavailable,
            Ok(None) => AccessStanding::Dead,
            Ok(Some(issued)) => {
                let unexpired = crate::shared::now_time() < issued.expires_at;
                let granted = issued.resource.is_empty()
                    || issued.resource.iter().any(|named| named == resource);
                if unexpired && granted {
                    AccessStanding::Live
                } else {
                    AccessStanding::Dead
                }
            }
        }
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
        let registering = request.method() == http::Method::POST
            && request.uri().path() == self.identity.register_path();

        let answer = Box::pin(self.service.handle(request));
        if !registering {
            return answer.await;
        }

        let answering = Answering {
            budget: Arc::clone(&self.carried.registrations),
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

    pub(crate) async fn granted_scope<'r>(
        &self,
        client_id: &str,
        requested: Option<std::borrow::Cow<'r, str>>,
    ) -> Result<Granted<'r>, oauth_as::store::StorageError> {
        use oauth_as::store::Storage as _;
        if let Some(raw) = requested {
            return Ok(match oauth_as::scope::ScopeSet::parse(&raw) {
                Ok(set) => Granted::Parsed(set),
                Err(_) => Granted::Raw(raw),
            });
        }
        let client = self
            .server
            .store()
            .get_client(&oauth_as::client::ClientId::new(client_id))
            .await?
            .ok_or_else(|| {
                oauth_as::store::StorageError::new("the client could not be resolved")
            })?;
        Ok(Granted::Parsed(granted_default(&client)))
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
        key: String,
        approve: bool,
    ) -> Result<(), oauth_as::store::StorageError> {
        self.carried
            .store()
            .stake(id, &key, approve, crate::consent::SESSION_TTL)
            .await
    }

    pub(crate) async fn is_staked(&self, id: &str, key: &str) -> bool {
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
            .stake(id, key, true, crate::consent::SESSION_TTL)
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
        Ok(store.spend(id, key).await? == Some(true))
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

    async fn prepare(&self, staked: Option<String>, browser: &crate::consent::Browser) {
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
fn staked_key<B>(request: &http::Request<B>) -> Option<String> {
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

pub(crate) fn seam_access_standing<'a>(
    plane: &'a Arc<dyn std::any::Any + Send + Sync>,
    token: &'a str,
    resource: &'a str,
) -> std::pin::Pin<
    Box<
        dyn std::future::Future<Output = busbar_kernel::oauth_as::seam::AccessStanding> + Send + 'a,
    >,
> {
    let plane = Arc::clone(plane).downcast::<AsPlane>().ok();
    Box::pin(async move {
        match plane {
            // The handle is not this owner's plane: nothing can be said for the token, and
            // nothing is admitted on that.
            None => busbar_kernel::oauth_as::seam::AccessStanding::Unavailable,
            Some(plane) => plane.access_standing(token, resource).await,
        }
    })
}

pub(crate) fn seam_prove_dpop<'a>(
    plane: &'a Arc<dyn std::any::Any + Send + Sync>,
    presented: busbar_kernel::oauth_as::seam::DpopAtResource<'a>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = busbar_kernel::oauth_as::seam::DpopVerdict> + Send + 'a>,
> {
    let plane = Arc::clone(plane).downcast::<AsPlane>().ok();
    Box::pin(async move {
        match plane {
            Some(plane) => plane.prove_dpop(presented).await,
            // The handle is not this owner's plane: nothing can be said for the proof, and
            // nothing is admitted on that.
            None => busbar_kernel::oauth_as::seam::DpopVerdict::Unavailable,
        }
    })
}

pub(crate) fn seam_verify_dpop<'a>(
    plane: &'a Arc<dyn std::any::Any + Send + Sync>,
    presented: busbar_kernel::oauth_as::seam::DpopPresentation<'a>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
    let plane = Arc::clone(plane).downcast::<AsPlane>().ok();
    Box::pin(async move {
        match plane {
            Some(plane) => plane.verify_dpop(presented).await,
            None => false,
        }
    })
}
