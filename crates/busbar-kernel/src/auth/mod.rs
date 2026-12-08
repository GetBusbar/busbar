// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::fmt;

use axum::{
    body::Body,
    http::{header::AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::diagnostics::{
    diag_debug, diag_error, diag_warn, ADMIN_AUTH_CHAIN_EMPTY, ADMIN_CHAIN_STALLED,
    ADMIN_FORBIDDEN_SUPPRESSED, ADMIN_MODULE_UNRESOLVED, ADMIN_OFFLOAD_SATURATED,
};
use crate::state::App;
use busbar_contract::auth_calls::{
    AuthCalls, Replay, Strip, StripPlace, Verified, VerifyAnswer, VerifyRequest,
};
use busbar_kernel_identity::operator::Judgement;

mod admin_sender_constraint;
mod admitted;
pub mod effect;
pub mod native_admin;
pub mod native_chain;
pub mod native_data;
pub mod native_keys;
pub mod native_policy;
pub(crate) mod native_sender;
pub mod native_signed;
pub mod native_signed_route;
pub mod native_ticket;
pub mod native_upgrade;
pub mod resource_metadata;
pub mod verdict_facts;
pub mod verdicts;
#[cfg(test)]
use crate::off_path::auth::chain::admin_head;
use crate::off_path::auth::chain::{
    admin_door_from_bindings, admin_head_with, admin_keys_arm, module_scope_cap,
};

pub(crate) const AUTH_SCHEME_BEARER: &str = "bearer";

pub const HEALTHZ_PATH: &str = "/healthz";
pub const LIVEZ_PATH: &str = "/livez";
pub const READYZ_PATH: &str = "/readyz";

pub const ADMIN_PATH: &str = "/api";

const ADMIN_PATH_PREFIX: &str = "/api/";

pub use busbar_contract::config::UpstreamCreds;

pub use busbar_contract::auth::{AuthVerdict, Principal};

mod signed_request;
pub use signed_request::SignedRequestAuthority;

/// The whole CHAIN's verdict for one request: admitted-with-identity, admitted-anonymously (the
/// empty-chain open front door), or denied. Distinct from the per-module [`AuthVerdict`] so the
/// middleware can attach the principal (or its absence) to the request.
///
/// NOT `Eq`: the engine-only `resolved` `VirtualKey` is `PartialEq` but not `Eq` (its `Debug` is a
/// hand-written, credential-redacting impl in `busbar-api`).
#[derive(Debug, Clone, PartialEq)]
pub enum ChainVerdict {
    /// Admitted with identity: the IDENTITY PROVIDER that identified + the principal.
    ///
    /// 1.5.3: `module` carries the PROVIDER NAME (the `identity-providers:` key), not the backing
    /// plugin's own reported name. That is the identity `role_bindings.<name>` binds and
    /// `auth_scope_caps` keys off — so two NAMED providers sharing one plugin module (the whole point
    /// of the named-definition pattern) get INDEPENDENT bindings and ceilings instead of
    /// silently collapsing onto the plugin's single self-reported name.
    Identified {
        module: busbar_contract::kept::Text,
        principal: Principal,
        /// ENGINE-ONLY resolved governance key. Populated ONLY by engine arms (the built-in `keys`
        /// verifier, and an engine arm that verifies a busbar-issued credential), which authenticate
        /// a busbar-MINTED credential
        /// and can therefore hand back the enforced [`VirtualKey`]. ALWAYS `None` for a plugin
        /// module: the plugin ABI ([`AuthVerdict`]) can only `Identify(Principal)` — it can never
        /// construct a `VirtualKey`. When `Some`, enforcement rides it directly and the role-binding
        /// synth is skipped (`resolved.or_else(synth)`). This field is never plugin-facing.
        resolved: Option<std::sync::Arc<crate::governance::VirtualKey>>,
        /// Only the real signed keys arm can mint this take-once request occurrence.
        signed_authority: Option<SignedRequestAuthority>,
    },
    Open,
    Denied,
}

pub struct AuthMiddleware {
    pub keys_in_chain: bool,

    /// The data chain names a position a native (MIN-3) auth image answers. Only the native data
    /// chain (`App.native_data`) judges it; this chain holds no verifier for it, so it is never
    /// open and admits nothing on its own.
    pub(crate) native: bool,

    pub(crate) chain: Vec<ChainEntry>,

    pub(crate) carriers: Vec<HeaderName>,

    /// The shapes core mints issued credentials with, per issued kind an admitted auth image declares (IF §12.8),
    /// loaded once per build from the root ([`crate::preflight::native_issued_shapes`]).
    pub(crate) issued: crate::issued::IssuedShapes,
}

pub(crate) struct ChainEntry {
    pub(crate) provider: busbar_contract::kept::Text,

    pub(crate) calls: std::sync::Arc<dyn AuthCalls>,

    pub(crate) name: String,
}

fn chain_verdict_of(answer: VerifyAnswer) -> Judgement {
    Judgement::answered(answer)
}

/// An admin chain position's name as the verdict holds it. The admin chain is a list of plain
/// names in the configuration, so an identifying admin position makes its one name here, as it
/// did before; a data line's names are shared from its table and never come through this.
fn admin_module(name: &str) -> busbar_contract::kept::Text {
    busbar_contract::kept::Text::from(std::sync::Arc::<str>::from(name))
}

/// A chain position's verdict under the provider name `module`: the name is shared, never copied.
fn chain_position_verdict(
    module: &busbar_contract::kept::Text,
    verdict: AuthVerdict,
) -> Option<ChainVerdict> {
    match verdict {
        AuthVerdict::Identify(principal) => Some(ChainVerdict::Identified {
            module: module.clone(),
            principal,
            resolved: None,
            signed_authority: None,
        }),
        AuthVerdict::Reject => Some(ChainVerdict::Denied),
        AuthVerdict::Pass => None,
    }
}

fn complete_chain(verdict: Option<ChainVerdict>) -> ChainVerdict {
    verdict.unwrap_or(ChainVerdict::Denied)
}

fn refused_keeping_strips(answer: VerifyAnswer) -> Judgement {
    Judgement {
        strips: answer.strips,
        ..Judgement::of(AuthVerdict::Reject)
    }
}

fn verify_without_verdict(plane: &'static str, provider: &str, kind: &'static str) {
    if tripped(&NO_VERDICT_WARNED) {
        tracing::warn!(
            plane,
            provider,
            kind,
            "auth verify answered no verdict (a module failure); refusing the request 503 with \
             Retry-After (fail-closed), not 401: the caller's credential was not judged"
        );
    } else {
        tracing::debug!(
            plane,
            provider,
            kind,
            "auth verify answered no verdict (a module failure); refusing the request 503 with \
             Retry-After (fail-closed), not 401: the caller's credential was not judged"
        );
    }
}

pub(crate) const AUTH_REPLAY_OWNER: &str = "busbar.auth-replay";
pub(crate) const AUTH_REPLAY: &str = "auth-replay";

pub(crate) async fn replay_claimed(
    gov: Option<&crate::governance::GovState>,
    provider: &str,
    replay: &Replay,
    now: u64,
) -> bool {
    if replay.key.is_empty() {
        return true;
    }
    let Some(gov) = gov else {
        return false;
    };
    let Ok(core) = gov.core_store() else {
        return false;
    };
    // `provider/key`, built on the stack (a heap block only for an unusually long key).
    let mut token: smallvec::SmallVec<[u8; 256]> = smallvec::SmallVec::new();
    token.extend_from_slice(provider.as_bytes());
    token.push(b'/');
    token.extend_from_slice(replay.key.as_bytes());
    let Ok(token) = std::str::from_utf8(&token) else {
        return false;
    };
    let Some(expires_at) = now
        .checked_add(replay.ttl_secs)
        .filter(|expiry| *expiry < u64::MAX)
    else {
        return false;
    };
    // A spend of the same key binds this request when it fell inside the window before `now`, so
    // after a detected Store restore a request whose window reaches back before it is refused.
    if !matches!(
        crate::persistence::claims::Claims::authorized(core, AUTH_REPLAY_OWNER, AUTH_REPLAY)
            .redeem_since(token, now.saturating_sub(replay.ttl_secs), expires_at)
            .await,
        Ok(crate::persistence::claims::Outcome::Claimed)
    ) {
        return false;
    }
    // Custody resolution may report an original Applied receipt after expiry.
    // A fresh auth invocation can receive that win only inside its original
    // native deadline, never by extending the retained candidate's expiry.
    core.backend()
        .clock(core.info().dataset)
        .await
        .is_ok_and(|clock| {
            clock.authority == core.info().clock_authority && clock.unix_seconds <= expires_at
        })
}

/// A REPLAY CLAIM NOT YET WON: the claim a verified identity asked `provider` for, at the instant
/// `now` its request was judged. Won ([`replay_claimed`]) only as the LAST step of admission — after
/// every decision that could still refuse the request (role binding, key synth, admin scope), before
/// the request proceeds to anything with a side effect (budget and rate admission, the handler) —
/// so a refused request never burns its key and the store holds a claim only for an admitted one.
/// A request refused by a budget or rate gate downstream of the auth gate has already won its claim:
/// it was admitted by auth, and its sender's retry is a replay, as the spec's "a sender's retry
/// inside the window is a replay" says.
#[derive(Debug, Clone)]
struct ReplayClaim {
    /// The provider's name, shared with the table it came from: a claim copies no name.
    provider: busbar_contract::kept::Text,
    replay: Box<Replay>,
    now: u64,
}

impl ReplayClaim {
    fn of(
        provider: &busbar_contract::kept::Text,
        replay: Option<Box<Replay>>,
        now: u64,
    ) -> Option<Self> {
        replay.map(|replay| ReplayClaim {
            provider: provider.clone(),
            replay,
            now,
        })
    }

    async fn win(&self, gov: Option<&crate::governance::GovState>) -> bool {
        replay_claimed(gov, &self.provider, &self.replay, self.now).await
    }
}

pub struct PendingClaim(PendingKind);

enum PendingKind {
    Legacy {
        claim: ReplayClaim,
        gov: Option<std::sync::Arc<crate::governance::GovState>>,
    },
    Native(native_admin::Pending),
}

impl std::fmt::Debug for PendingClaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingClaim").finish_non_exhaustive()
    }
}

impl PendingClaim {
    #[cfg(test)]
    pub(crate) fn for_identity(
        provider: &busbar_contract::kept::Text,
        identity: &busbar_contract::auth_calls::VerifiedIdentity,
        gov: Option<std::sync::Arc<crate::governance::GovState>>,
        now: u64,
    ) -> Option<Self> {
        Self::of(ReplayClaim::of(provider, identity.replay.clone(), now), gov)
    }
    fn of(
        claim: Option<ReplayClaim>,
        gov: Option<std::sync::Arc<crate::governance::GovState>>,
    ) -> Option<Self> {
        claim.map(|claim| PendingClaim(PendingKind::Legacy { claim, gov }))
    }

    pub async fn win(&self) -> bool {
        match &self.0 {
            PendingKind::Legacy { claim, gov } => claim.win(gov.as_deref()).await,
            PendingKind::Native(_) => false,
        }
    }

    fn native(
        invocation: native_admin::Invocation,
        prepared: std::sync::Arc<native_admin::PreparedIdentity>,
    ) -> Self {
        Self(PendingKind::Native(native_admin::Pending::new(
            invocation, prepared,
        )))
    }

    pub async fn complete_admin(
        &self,
    ) -> Result<native_admin::ExecutionAdmission, native_admin::AdmissionRefused> {
        match &self.0 {
            PendingKind::Native(pending) => pending.complete().await,
            PendingKind::Legacy { claim, gov } => claim
                .win(gov.as_deref())
                .await
                .then(native_admin::ExecutionAdmission::legacy)
                .ok_or(native_admin::AdmissionRefused),
        }
    }

    pub async fn complete_admin_classified(
        &self,
    ) -> Result<native_admin::ExecutionAdmission, native_admin::AdminCompletionRefused> {
        match &self.0 {
            PendingKind::Native(pending) => pending.complete_classified().await,
            PendingKind::Legacy { claim, gov } => claim
                .win(gov.as_deref())
                .await
                .then(native_admin::ExecutionAdmission::legacy)
                .ok_or(native_admin::AdminCompletionRefused::Unavailable),
        }
    }

    #[must_use]
    pub(crate) fn win_now(&self) -> bool {
        futures::executor::block_on(self.win())
    }
}

async fn claim_won(pending: Option<&PendingClaim>) -> bool {
    match pending {
        None => true,
        Some(pending) => pending.win().await,
    }
}

#[cfg(test)]
async fn signed_replay_claimed(
    gov: Option<&crate::governance::GovState>,
    reader: &str,
    id: &busbar_contract::auth_calls::VerifiedIdentity,
    now: u64,
) -> bool {
    match ReplayClaim::of(&admin_module(reader), id.replay.clone(), now) {
        None => true,
        Some(claim) => claim.win(gov).await,
    }
}

/// Strike the lines `strips` names (each read lazily, as often as needed): the field lines are
/// carried for the transport to strip, the query keys are taken out of the request's URI.
fn strike_named<'s, I: Iterator<Item = (&'s str, StripPlace)>>(
    req: &mut Request<Body>,
    consumed: &mut ConsumedCredentials,
    strips: impl Fn() -> I,
) {
    consumed.carry_iter(
        strips()
            .filter(|(_, place)| *place == StripPlace::Field)
            .filter_map(|(name, _)| HeaderName::from_bytes(name.as_bytes()).ok()),
    );
    if !strips().any(|(_, place)| place == StripPlace::Query) {
        return;
    }
    let named = |key: &str| strips().any(|(name, place)| place == StripPlace::Query && name == key);
    if let Some(uri) = without_query_where(req.uri(), &named) {
        *req.uri_mut() = uri;
    }
    if let Some(original) = req.extensions_mut().get_mut::<axum::extract::OriginalUri>() {
        if let Some(uri) = without_query_where(&original.0, &named) {
            original.0 = uri;
        }
    }
}

/// `uri` without the query pairs whose key (raw or form-decoded) `named` picks.
fn without_query_where(
    uri: &axum::http::Uri,
    named: &dyn Fn(&str) -> bool,
) -> Option<axum::http::Uri> {
    let query = uri.query()?;
    let mut kept = without_query_text_where(query, named)?;
    // With no pair kept the path is parsed in place; only a kept query needs the joined text,
    // written in front of the kept pairs in their own buffer.
    let path_and_query = if kept.is_empty() {
        uri.path().parse().ok()?
    } else {
        kept.insert(0, '?');
        kept.insert_str(0, uri.path());
        kept.parse().ok()?
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(path_and_query);
    axum::http::Uri::from_parts(parts).ok()
}

/// `query` without the pairs whose key (raw or form-decoded) `is_key` picks, written once into the
/// one owned text; `None` when no pair is picked. It needs no enclosing HTTP URI.
pub(crate) fn without_query_text_where(
    query: &str,
    is_key: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let named = |pair: &&str| {
        let key = pair.split_once('=').map_or(*pair, |(k, _)| k);
        is_key(key)
            || url::form_urlencoded::parse(key.as_bytes())
                .next()
                .is_some_and(|(decoded, _)| is_key(&decoded))
    };
    if !query.split('&').any(|p| named(&p)) {
        return None;
    }
    let mut pairs = query.split('&').filter(|p| !named(p));
    let mut kept = String::with_capacity(query.len());
    if let Some(first) = pairs.next() {
        kept.push_str(first);
    }
    for pair in pairs {
        kept.push('&');
        kept.push_str(pair);
    }
    Some(kept)
}

const AUTH_ADMISSION_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The call context of a data-path admission (session or token exchange) read at `mono_ns`, the
/// operation's one monotonic reading: its deadline is `AUTH_ADMISSION_WAIT` past it.
fn data_call_context(mono_ns: u64) -> busbar_ports::CallCx {
    busbar_ports::CallCx {
        deadline: busbar_contract::mono_instant::instant_at(mono_ns) + AUTH_ADMISSION_WAIT,
        request_id: 0,
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

const ADMIN_ADMISSION_MAX_INFLIGHT: usize = 16;

const ADMIN_ADMISSION_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

pub fn admin_call_context(id: crate::state::InvocationId) -> busbar_ports::CallCx {
    // The operation's one reading of the node's monotonic clock: the deadline is set from it and
    // the plane is handed it.
    let mono_ns = crate::store::monotonic_ns();
    busbar_ports::CallCx {
        deadline: busbar_contract::mono_instant::instant_at(mono_ns) + ADMIN_ADMISSION_WAIT,
        request_id: id.request_id().get(),
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

static ADMIN_ADMISSION_PERMITS: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(ADMIN_ADMISSION_MAX_INFLIGHT));

static ADMIN_SATURATED_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static ADMIN_STALLED_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static NO_VERDICT_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn tripped(latch: &std::sync::atomic::AtomicBool) -> bool {
    !latch.swap(true, std::sync::atomic::Ordering::Relaxed)
}

fn cleared(latch: &std::sync::atomic::AtomicBool) {
    latch.store(false, std::sync::atomic::Ordering::Relaxed);
}

fn admin_saturated() {
    admin_saturated_on(&ADMIN_SATURATED_WARNED);
}

fn admin_saturated_on(latch: &std::sync::atomic::AtomicBool) {
    if tripped(latch) {
        diag_warn!(
            ADMIN_OFFLOAD_SATURATED,
            "admin auth chain offload could not be started within {ADMIN_ADMISSION_WAIT:?} \
             ({ADMIN_ADMISSION_MAX_INFLIGHT} already in flight); an admin auth plugin is not \
             returning. Denying (fail-closed) rather than admitting unverified."
        );
    } else {
        diag_debug!(
            ADMIN_OFFLOAD_SATURATED,
            "admin auth chain offload could not be started within {ADMIN_ADMISSION_WAIT:?} \
             ({ADMIN_ADMISSION_MAX_INFLIGHT} already in flight); an admin auth plugin is not \
             returning. Denying (fail-closed) rather than admitting unverified."
        );
    }
}

fn admin_stalled() {
    admin_stalled_on(&ADMIN_STALLED_WARNED);
}

fn admin_stalled_on(latch: &std::sync::atomic::AtomicBool) {
    if tripped(latch) {
        diag_warn!(
            ADMIN_CHAIN_STALLED,
            "admin auth chain did not complete within {ADMIN_ADMISSION_WAIT:?} (or panicked); \
         denying (fail-closed)."
        );
    } else {
        diag_debug!(
            ADMIN_CHAIN_STALLED,
            "admin auth chain did not complete within {ADMIN_ADMISSION_WAIT:?} (or panicked); \
         denying (fail-closed)."
        );
    }
}

fn admin_verdict_of(answer: VerifyAnswer, faulted: bool) -> Judgement {
    if faulted {
        admin_stalled();
        return Judgement::without_verdict(answer.strips);
    }
    cleared(&ADMIN_STALLED_WARNED);
    if matches!(answer.verified, Verified::Overloaded) {
        admin_saturated();
        return refused_keeping_strips(answer);
    }
    cleared(&ADMIN_SATURATED_WARNED);
    chain_verdict_of(answer)
}

/// A chain position whose `verify` judged nothing. The chain stops there, the request is refused
/// (fail-closed), and it is answered 503 with `Retry-After` rather than 1.5.5's 401: the caller's
/// credential was never judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierUnavailable {
    /// Its instance's `max_inflight` was full and the call was not queued.
    /// HTTP callers report 503 for this overload.
    Overloaded,
    /// It answered NO VERDICT: FAILED (a module failure, e.g. an identity provider plugin whose key set is
    /// unavailable), a FAULT, or a timeout. HTTP callers report 503 for this module failure,
    /// never 401.
    NoVerdict,
}

pub struct AdminAuthChain {
    pub modules: foldhash::HashMap<String, AdminModule>,

    pub operator: Operator,
}

pub struct AdminModule {
    pub calls: std::sync::Arc<dyn AuthCalls>,
}

pub use busbar_kernel_identity::{
    caller_ref::CallerRefKey,
    operator::{Operator, OperatorCredential},
};

impl fmt::Debug for AdminAuthChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminAuthChain")
            .field("modules", &self.modules.keys())
            .finish()
    }
}

impl fmt::Debug for AuthMiddleware {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthMiddleware")
            .field("keys_in_chain", &self.keys_in_chain)
            .field("chain_len", &self.chain.len())
            .finish()
    }
}

impl AuthMiddleware {
    pub fn is_open(&self) -> bool {
        self.chain.is_empty() && !self.keys_in_chain && !self.native
    }

    pub fn constant_time_eq(a: &str, b: &str) -> bool {
        busbar_contract::redacted::constant_time_eq(a, b)
    }

    pub fn extract_bearer_token(auth_header: &str) -> Option<&str> {
        let (scheme, token) = auth_header.split_once(' ')?;
        let token = token.trim_start_matches(' ');
        if scheme.eq_ignore_ascii_case(AUTH_SCHEME_BEARER) && !token.is_empty() {
            Some(token)
        } else {
            None
        }
    }

    pub fn extract_client_token(&self, headers: &HeaderMap) -> Option<String> {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::CredentialExtract);
        carried_credential(&self.carriers, headers)
    }

    /// The issued kinds this build mints and the shape of each (IF §12.8).
    #[must_use]
    pub fn issued_shapes(&self) -> &crate::issued::IssuedShapes {
        &self.issued
    }

    pub(crate) fn carriers(&self) -> &[HeaderName] {
        &self.carriers
    }
}

async fn admin_admission_permit() -> Result<tokio::sync::SemaphorePermit<'static>, Box<Judgement>> {
    match tokio::time::timeout(ADMIN_ADMISSION_WAIT, ADMIN_ADMISSION_PERMITS.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => {
            admin_saturated();
            Err(Box::new(Judgement::of(AuthVerdict::Reject)))
        }
    }
}

fn admin_verification_timed_out(_: tokio::time::error::Elapsed) -> Judgement {
    admin_stalled();
    Judgement::without_verdict(Vec::new())
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "TODO(lint-debt): used only by tests; cfg(test) would orphan its callees"
    )
)]
pub(crate) fn keys_arm_verdict(
    gov: Option<&crate::governance::GovState>,
    candidate: Option<&str>,
    now: u64,
    expected_aud: Option<&str>,
) -> ChainVerdict {
    let Some(token) = candidate.filter(|t| !t.is_empty()) else {
        return ChainVerdict::Denied;
    };
    let Some(gov) = gov else {
        return ChainVerdict::Denied;
    };

    match gov.verify_token_authority(token, now, expected_aud) {
        Some(authority) => ChainVerdict::Identified {
            module: busbar_contract::kept::Text::fixed(crate::config::KEYS_MODULE),
            principal: principal_from_vkey(authority.original_key()),
            resolved: Some(authority.original_key().clone()),
            signed_authority: Some(SignedRequestAuthority::verified(authority)),
        },
        None => ChainVerdict::Denied,
    }
}

pub(crate) fn principal_from_vkey(key: &crate::governance::VirtualKey) -> Principal {
    Principal {
        id: key.id.clone(),
        name: Some(key.name.clone()),
        roles: Vec::new(),
        ttl_secs: None,
    }
}

/// The principal a verified identity is: its subject, its roles (the identity's groups) and the
/// cache life it states. The one place an identity's names are copied into the principal the
/// request carries on (`Principal` owns them).
pub(crate) fn principal_of_identity(identity: &busbar_ports::auth::Identity) -> Principal {
    Principal {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "x2 (2A A3): the subject and group copies are made out of the identity record block the request already holds, so together they are at most that block: a verifier answer is written into the host out buffer capped per call at the auth instance max_out (plugin-loader instance.rs Ceilings::DEFAULT.max_out, 1 MiB; enforced by busbar-plugin-sdk host_side/out_bufs.rs HostOut::room); a core-built identity (Identity::of_subject / from_ticket) holds only the one subject it was built from. Once per verified request. An explicit groups-count and subject-length cap is owed for PT2 (lander SECURITY-OWED list)"
            )
        )]
        id: identity.subject().to_owned(),
        name: None,
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "x2 (2A A3): the subject and group copies are made out of the identity record block the request already holds, so together they are at most that block: a verifier answer is written into the host out buffer capped per call at the auth instance max_out (plugin-loader instance.rs Ceilings::DEFAULT.max_out, 1 MiB; enforced by busbar-plugin-sdk host_side/out_bufs.rs HostOut::room); a core-built identity (Identity::of_subject / from_ticket) holds only the one subject it was built from. Once per verified request. An explicit groups-count and subject-length cap is owed for PT2 (lander SECURITY-OWED list)"
            )
        )]
        roles: identity.groups().map(str::to_owned).collect(),
        ttl_secs: identity.cache_s().map(u64::from),
    }
}

fn ingress_for_path(app: &crate::state::App, path: &str) -> crate::plane_driver::dispatch::Ingress {
    if crate::router::is_private_listener() {
        crate::plane_driver::dispatch::Ingress::Fallback(None)
    } else {
        app.planes.ingress_of(path)
    }
}

pub fn auth_failure_status_and_kind(proto: &str) -> (StatusCode, &'static str) {
    let (status, kind) = crate::ingress::protocols::auth_failure_status_and_kind(proto);
    StatusCode::from_u16(status)
        .map(|status| (status, kind))
        .unwrap_or((
            StatusCode::UNAUTHORIZED,
            busbar_contract::protocol::KIND_AUTHENTICATION,
        ))
}

pub(crate) type RefusalDoor = (
    busbar_kernel::plane_routes::PlaneRefuseFn,
    busbar_contract::secure::SecureString,
);

fn refuse_door((refuse, target): &RefusalDoor) -> Response {
    refuse(busbar_contract::caps::ReasonCode::Unauthenticated, target)
}

fn unauthorized_response(door: Option<&RefusalDoor>) -> Response {
    if let Some(door) = door {
        return refuse_door(door);
    }
    unverified_response()
}

/// The one rendering of a sender-constraint refusal for the door and plane admission: the RFC 9728
/// challenge where the resource declares metadata, the plane's own refusal where it renders
/// authentication refusals itself, and otherwise the endpoint's native error carrying the reason.
fn sender_constraint_response(
    app: &std::sync::Arc<crate::state::App>,
    path: &str,
    door: Option<&RefusalDoor>,
    resource_metadata: Option<&str>,
    reason: sender::Refusal,
) -> Response {
    let ingress = ingress_for_path(app, path);
    let description = reason.description(!crate::issuer::seam::serves(app.issuer()));
    if let Some(resource_metadata) = resource_metadata {
        return challenge::refuse(
            challenge::ChallengeError::InvalidToken,
            resource_metadata,
            description,
            None,
        );
    }
    if let Some(door) = door {
        return refuse_door(door);
    }
    sender_constraint_native(ingress, description)
}

fn sender_constraint_native(
    ingress: crate::plane_driver::dispatch::Ingress,
    description: &str,
) -> Response {
    crate::ingress::native::native_error(
        ingress,
        StatusCode::UNAUTHORIZED,
        busbar_contract::protocol::KIND_AUTHENTICATION,
        description,
    )
}

/// The one 401 of a caller that is not verified (D157, R06): core's answer, the same status, head
/// fields and body bytes on every route and on none (`core_answer::unverified`).
fn unverified_response() -> Response {
    exchange::unverified(false)
}

/// The inbound candidate credential: the first credential on a configured carrier, the same
/// whichever auth plugins are linked (KA-F5). Read once per unit, by its `Derived` record, which
/// counts the read; a refusal with no unit reads it through a record of its own.
pub(crate) fn candidate_of(
    app: &crate::state::App,
    headers: &HeaderMap,
) -> Option<busbar_contract::redacted::Secret<String>> {
    candidate_from_metadata(app.auth.carriers(), headers)
}

fn candidate_from_metadata(
    carriers: &[HeaderName],
    headers: &HeaderMap,
) -> Option<busbar_contract::redacted::Secret<String>> {
    carried_credential(carriers, headers).map(busbar_contract::redacted::Secret::new)
}

pub fn carried_credential(carriers: &[HeaderName], headers: &HeaderMap) -> Option<String> {
    let token = carriers
        .iter()
        .find_map(|carrier| carried_token(headers.get(carrier)?, *carrier == AUTHORIZATION))?;
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "x2 (2A A4): one copy of one carried header value, so at most the request's head bytes: every head reaches core through busbar/src/root/listener_native.rs decode_head, which refuses a head over MAX_HEAD_BYTES (64 KiB) before any copy, for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server; each transport's output is also capped at plugin-loader instance.rs Ceilings::DEFAULT.max_out, 1 MiB). Both callers (candidate_from_metadata, AuthMiddleware::extract_client_token -> auth_middleware_held) move it at once into busbar_contract::redacted::Secret, whose Drop zeroizes the value"
        )
    )]
    Some(token.to_owned())
}

/// The first credential carried under one of `carriers` (header names as configured), borrowed.
pub(crate) fn carried_named<'h, 'c>(
    carriers: impl IntoIterator<Item = &'c str>,
    headers: &'h HeaderMap,
) -> Option<&'h str> {
    carriers.into_iter().find_map(|carrier| {
        let authorization = carrier.eq_ignore_ascii_case(AUTHORIZATION.as_str());
        carried_token(headers.get(carrier)?, authorization)
    })
}

/// The credential one carrier line holds: the bearer token on `authorization`, else the value.
fn carried_token(value: &HeaderValue, authorization: bool) -> Option<&str> {
    carried_line(value.as_bytes(), authorization)
}

/// The credential one line of carrier `field` holds (its value bytes as held): [`carried_line`] with the bearer
/// grammar on `authorization`, as [`carried_named`] reads a head.
pub(crate) fn carried_field<'v>(field: &str, value: &'v [u8]) -> Option<&'v str> {
    carried_line(value, field.eq_ignore_ascii_case(AUTHORIZATION.as_str()))
}

/// THE ONE test of whether `value` is a header line (designer 2A-sec-B RC6): the bytes a header map holds as one
/// field value (`http::HeaderValue`'s rule: tab or any byte from 0x20 but DEL), so what a Caller-source walk captures
/// (`caller_source::AdmittedHead::capture`) is the line the gate's header map holds; whether that line is then READ
/// as a credential is [`carried_line`]'s (visible ASCII only), the same reading for both.
pub(crate) fn header_line(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| (b >= 0x20 && b != 0x7f) || b == b'\t')
}

/// [`carried_token`] over a line's value bytes as held (a header line's value): the ONE grammar, also read in
/// place over a Caller-source walk's wiped carrier line (`caller_source::AdmittedHead::presented`). Visible
/// ASCII only, as `HeaderValue::to_str` reads it.
pub(crate) fn carried_line(value: &[u8], authorization: bool) -> Option<&str> {
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return None;
    }
    let value = std::str::from_utf8(value).ok()?;
    if authorization {
        AuthMiddleware::extract_bearer_token(value)
    } else {
        Some(value).filter(|t| !t.is_empty())
    }
}

pub use busbar_contract::auth::AuthPrincipal;

type AdminChainAnswer = (ChainVerdict, Option<busbar_contract::authz::Scope>);

/// What an admin chain walk carries beside its answer: the lines every module it called named for
/// the transport to strip, whatever its verdict (THE DESIGN §6.4), the identifying module's
/// replay claim — the provider and the claim — which the admin door claims before admitting, and
/// whether the walk was denied because a module answered NO VERDICT (the admin door then answers
/// 503 with `Retry-After`, SIGN-auth-kind 2026-10-30).
/// The lines an admin judgement names for the transport to strip: those the chain's positions
/// named, then the identifying native position's own, read from its identity where it keeps them
/// (never copied out).
#[derive(Debug, Default)]
pub(crate) struct AdminStrips {
    named: Vec<Strip>,
    identity: Option<busbar_ports::auth::Identity>,
}

impl AdminStrips {
    /// A native identity's own lines alone.
    fn of_identity(identity: &busbar_ports::auth::Identity) -> Self {
        Self {
            named: Vec::new(),
            identity: Some(identity.clone()),
        }
    }

    /// Every line, in order: name and place.
    fn lines(&self) -> impl Iterator<Item = (&str, StripPlace)> {
        let own = self
            .identity
            .iter()
            .flat_map(busbar_ports::auth::Identity::strip)
            .map(|name| (name, StripPlace::Field));
        self.named
            .iter()
            .map(|strip| (&*strip.name, strip.place))
            .chain(own)
    }
}

#[derive(Debug, Default)]
pub(crate) struct AdminCarried {
    native: Option<std::sync::Arc<native_admin::PreparedIdentity>>,
    strips: AdminStrips,
    replay: Option<(String, Box<Replay>)>,
    no_verdict: bool,
    /// The closed 401 reason a presented `keys` admin credential was refused for.
    denial: Option<&'static str>,
}

fn carry_admin_outcome(
    carried: &mut AdminCarried,
    name: &str,
    outcome: Judgement,
) -> (AuthVerdict, Option<Box<Replay>>) {
    carried.strips.named.extend(outcome.strips);
    if outcome.no_verdict {
        verify_without_verdict("admin", name, "no verdict");
        carried.no_verdict = true;
    }
    (outcome.verdict, outcome.replay)
}

fn unresolved_admin_module(name: &str) -> Judgement {
    diag_error!(
        ADMIN_MODULE_UNRESOLVED,
        module = name,
        "admin_auth names a module with no resolved plugin; skipping (boot resolves \
         every non-builtin admin module, fail-closed)"
    );
    Judgement::of(AuthVerdict::Pass)
}

async fn run_admin_chain(
    app: &crate::state::App,
    method: &str,
    target: &str,
    headers: &HeaderMap,
    probe: bool,
    carried: &mut AdminCarried,
    invocation: Option<&native_admin::Invocation>,
) -> AdminChainAnswer {
    // No anonymous admin posture (admin API 1.6 spec §8.1): an empty chain identifies no one,
    // so it falls through to the closed verdict below. Boot refuses `admin_auth: []` (§8.1.1).
    let candidate = carried_named(
        app.admin_modules
            .operator
            .carriers()
            .iter()
            .map(String::as_str),
        headers,
    );
    let now = busbar_kernel::store::now();
    // The built-in `keys` position. A busbar-signed key credential is told by its prefix, so it is
    // judged before the operator arm, which would otherwise refuse a credential it does not own.
    if app
        .admin_chain
        .iter()
        .any(|name| name == crate::config::KEYS_MODULE)
    {
        match admin_keys_arm(app, headers, now) {
            KeysAdmin::Absent => {}
            KeysAdmin::Refused(reason) => {
                carried.denial = Some(reason);
                return (ChainVerdict::Denied, None);
            }
            KeysAdmin::Identified(identified) => {
                let (verdict, core) = *identified;
                if admin_sender_constraint::downgraded(app, crate::config::KEYS_MODULE, headers) {
                    return (ChainVerdict::Denied, None);
                }
                // A native admin request is executed only under a prepared native identity: the
                // key's, verified by core alone (no instance is ever handed a core-signed token).
                if let (Some(native), Some(invocation)) = (app.native_admin.as_ref(), invocation) {
                    let request = std::sync::Arc::clone(&invocation.request);
                    match native.keys_identity(invocation.cx, request, core) {
                        Some(prepared) => carried.native = Some(prepared),
                        None => {
                            carried.no_verdict = true;
                            return (ChainVerdict::Denied, None);
                        }
                    }
                }
                return (verdict, None);
            }
        }
    }
    // A credential core's own issuer issued is core's alone to judge and confers no admin authority:
    // refused before any position is asked, so no operator instance is ever handed one.
    if let Some(issuer) = app.issuer.as_ref() {
        let judged = native_admin::issued_presented(issuer, method, headers);
        let answer = if probe {
            let mut judged = std::pin::pin!(judged);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match std::future::Future::poll(judged.as_mut(), &mut cx) {
                std::task::Poll::Ready(answer) => Some(answer),
                std::task::Poll::Pending => None,
            }
        } else {
            tokio::time::timeout(ADMIN_ADMISSION_WAIT, judged)
                .await
                .ok()
        };
        match answer {
            Some(native_admin::IssuedAtAdmin::NotIssued) => {}
            Some(native_admin::IssuedAtAdmin::Issued) => return (ChainVerdict::Denied, None),
            Some(native_admin::IssuedAtAdmin::Unavailable) | None => {
                carried.no_verdict = true;
                return (ChainVerdict::Denied, None);
            }
        }
    }
    for name in &app.admin_chain {
        if name == crate::config::KEYS_MODULE {
            // Judged first, above the loop: a busbar-signed key is told by its prefix.
            continue;
        }
        let operator = app.admin_modules.operator.is(name);
        if let Some(native) = app.native_admin.as_ref() {
            let cx = invocation.map_or_else(
                || {
                    // One reading of the node's monotonic clock for this call.
                    let mono_ns = crate::store::monotonic_ns();
                    busbar_ports::CallCx {
                        deadline: busbar_contract::mono_instant::instant_at(mono_ns)
                            + ADMIN_ADMISSION_WAIT,
                        request_id: app.next_request_id(),
                        stack: Default::default(),
                        mono_ns,
                        ledger: busbar_ports::ledger::LedgerKey::NONE,
                    }
                },
                |invocation| invocation.cx,
            );
            let Some(invocation) = invocation else {
                // A diagnostic header-only call owns no original admission to charge. It may
                // not fabricate a native request or spend the physical request's custody.
                carried.no_verdict = true;
                return (ChainVerdict::Denied, None);
            };
            let request = std::sync::Arc::clone(&invocation.request);
            let answer = if probe {
                let mut future = native.prepare(name, cx, request);
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                match std::future::Future::poll(future.as_mut(), &mut cx) {
                    std::task::Poll::Ready(answer) => Some(answer),
                    std::task::Poll::Pending => None,
                }
            } else {
                let Ok(permit) = admin_admission_permit().await else {
                    carried.no_verdict = true;
                    return (ChainVerdict::Denied, None);
                };
                let answer =
                    tokio::time::timeout(ADMIN_ADMISSION_WAIT, native.prepare(name, cx, request))
                        .await
                        .ok();
                drop(permit);
                answer
            };
            match answer {
                Some(Ok(native_admin::PreparedAnswer::NotMine)) => continue,
                Some(Ok(native_admin::PreparedAnswer::Identity(prepared))) => {
                    if admin_sender_constraint::downgraded(app, name, headers)
                        || admin_sender_constraint::downgraded_in(
                            headers,
                            prepared.credential_headers(),
                        )
                    {
                        return (ChainVerdict::Denied, None);
                    }
                    let identity = prepared.identity();
                    // The identity's own lines are read from it when they are struck.
                    carried.strips.identity = Some(identity.clone());
                    let verdict = ChainVerdict::Identified {
                        module: admin_module(name),
                        principal: principal_of_identity(identity),
                        resolved: None,
                        signed_authority: None,
                    };
                    carried.native = Some(prepared);
                    return (verdict, module_admin_scope_cap(app, name));
                }
                Some(Ok(
                    native_admin::PreparedAnswer::Rejected | native_admin::PreparedAnswer::Held,
                )) => return (ChainVerdict::Denied, None),
                Some(Err(_)) | None => {
                    carried.no_verdict = true;
                    return (ChainVerdict::Denied, None);
                }
            }
        }
        let outcome = match name.as_str() {
            // The operator arm stays first. A backed provider with an opened instance is judged
            // through the same bounded admission call as every admin module; an unset one passes.
            _ if operator => {
                let operator = &app.admin_modules.operator;
                match operator.instance(name) {
                    Some(calls) => {
                        let head = admin_head_with(method, target, headers, now, candidate);
                        Some(judge_admin_calls(calls, head, probe).await)
                    }
                    None if operator.unset(name) => Some(Judgement::of(AuthVerdict::Pass)),
                    None => None,
                }
            }

            other => {
                let request = admin_head_with(method, target, headers, now, candidate);
                external_admin_module(app, other, request, probe).await
            }
        }
        .unwrap_or_else(|| unresolved_admin_module(name));
        let (verdict, replay) = carry_admin_outcome(carried, name, outcome);
        // Only an identifying position names its module: a pass or a refusal makes no name.
        let position = match verdict {
            AuthVerdict::Identify(_) => chain_position_verdict(&admin_module(name), verdict),
            AuthVerdict::Reject => Some(ChainVerdict::Denied),
            AuthVerdict::Pass => None,
        };
        if let Some(verdict) = position {
            if matches!(verdict, ChainVerdict::Identified { .. }) {
                if admin_sender_constraint::downgraded(app, name, headers) {
                    return (ChainVerdict::Denied, None);
                }
                carried.replay = replay.map(|r| (name.clone(), r));
                let cap = module_admin_scope_cap(app, name);
                return (complete_chain(Some(verdict)), cap);
            }
            return (complete_chain(Some(verdict)), None);
        }
    }
    (complete_chain(None), None)
}

/// What the built-in `keys` position of an admin chain made of one request.
pub(crate) enum KeysAdmin {
    /// No busbar-signed key credential is carried: the chain goes on to the next position.
    Absent,
    /// A key credential is carried and refused, for this closed 401 reason.
    Refused(&'static str),
    /// A live key holding an `admin` grant: identified as `key:<id>`, the key riding along, with
    /// the verified token's evidence a native admin request is prepared from.
    Identified(Box<(ChainVerdict, native_keys::CoreKey)>),
}

async fn external_admin_module(
    app: &crate::state::App,
    name: &str,
    request: VerifyRequest,
    probe: bool,
) -> Option<Judgement> {
    let module = app.admin_modules.modules.get(name)?;
    Some(judge_admin_calls(&module.calls, request, probe).await)
}

/// One admin-chain position judged by its opened instance `calls`: the synchronous probe, or the
/// bounded call that takes an admission permit and waits at most `ADMIN_ADMISSION_WAIT`. Every
/// admin module and the operator credential share this one budget and this one timeout.
pub(crate) async fn judge_admin_calls(
    calls: &std::sync::Arc<dyn AuthCalls>,
    request: VerifyRequest,
    probe: bool,
) -> Judgement {
    if probe {
        return calls.verify_now(&request).map_or_else(
            || Judgement::without_verdict(Vec::new()),
            |answer| admin_verdict_of(answer, false),
        );
    }

    let permit = match admin_admission_permit().await {
        Ok(permit) => permit,
        Err(refusal) => return *refusal,
    };
    let mut call = calls.verify(request);
    let answered = tokio::time::timeout(ADMIN_ADMISSION_WAIT, &mut call).await;
    drop(permit);
    match answered {
        Ok(answer) => admin_verdict_of(answer, call.faulted()),
        Err(elapsed) => admin_verification_timed_out(elapsed),
    }
}

fn module_admin_scope_cap(
    app: &crate::state::App,
    module: &str,
) -> Option<busbar_contract::authz::Scope> {
    module_scope_cap(&app.auth_scope_caps, &app.admin_modules.operator, module)
}

pub fn dry_run_admin_scope(
    app: &crate::state::App,
    headers: &HeaderMap,
) -> busbar_contract::authz::Grants {
    if app.admin_chain.is_empty() {
        diag_warn!(
            ADMIN_AUTH_CHAIN_EMPTY,
            "admin-scope dry-run evaluated an EMPTY admin_auth chain: it identifies no one, so \
             THIS caller earns no scope (1.6.0 has no open admin posture)"
        );
        return busbar_contract::authz::Grants::default();
    }

    admin_scope_from_door(&probe_admin_door(app, "GET", "/", headers, false))
}

/// The scope THIS request's caller would earn under `next` (a candidate configuration): the
/// candidate's chain judged over the request's own credential. A native admin request is judged
/// on the invocation its execution was admitted for, by the same verifiers that admitted it (no
/// replay is claimed and nothing is executed); a native node cannot judge a header-only call, so
/// any other request is judged as [`dry_run_admin_scope`] judges it.
pub async fn dry_run_admin_scope_for(
    next: &crate::state::App,
    headers: &HeaderMap,
    execution: Option<&native_admin::ExecutionAdmission>,
) -> busbar_contract::authz::Grants {
    let invocation = execution.and_then(native_admin::ExecutionAdmission::invocation);
    let Some(invocation) = invocation.filter(|_| !next.admin_chain.is_empty()) else {
        return dry_run_admin_scope(next, headers);
    };
    let mut carried = AdminCarried::default();
    let (verdict, cap) = run_admin_chain(
        next,
        invocation.request.method(),
        invocation.request.target(),
        headers,
        false,
        &mut carried,
        Some(invocation),
    )
    .await;
    match admin_chain_outcome(verdict, carried.no_verdict) {
        Ok(verdict) => {
            let (door, _) = admin_door_claim_of(next, verdict, cap, None, carried.denial);
            admin_scope_from_door(&door)
        }
        Err(_) => busbar_contract::authz::Grants::default(),
    }
}

fn admin_scope_from_door(door: &AdminDoor) -> busbar_contract::authz::Grants {
    match door {
        AdminDoor::Identified(_, grants) | AdminDoor::Listed(_, grants, _) => *grants,

        AdminDoor::Denied | AdminDoor::Rejected(_) | AdminDoor::Unavailable(_) => {
            busbar_contract::authz::Grants::default()
        }
    }
}

/// THE ADMIN DOOR'S VERDICT for one request, on the snapshot it is handed: the chain (1.5.5
/// `auth/mod.rs:847-948`), then the scope its principal earns (`:1061-1100`), capped by the
/// identifying module's ceiling. What every admin door answers from — this middleware, the
/// dry-run, and the root's admin loop — so there is one admin chain, read live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminDoor {
    /// Identified: who the chain identified, and the grants it earns (empty = authenticated, not
    /// authorized).
    Identified(Principal, busbar_contract::authz::Grants),
    /// Identified, and holding admin verbs BY NAME (`role_bindings.<provider>.<role>.verbs: [ … ]`,
    /// #77(9) l.2279): the grants are every rung the principal reaches — the two-rung matrix the
    /// gate compares first — and the allow-list is what the verb itself must then be on. A
    /// principal whose bindings name no verb is [`AdminDoor::Identified`], the 1.5.5 grant.
    Listed(Principal, busbar_contract::authz::Grants, VerbAllowList),
    /// A verifier answered no verdict: fail closed, but retain why for the caller's 503 answer.
    Unavailable(VerifierUnavailable),
    /// Refused: invalid credentials or the unchanged admin overload policy.
    Denied,
    /// Refused as [`AdminDoor::Denied`] is, for a presented `keys` admin credential, naming the
    /// closed 401 reason (`credential_expired`, `credential_revoked`, `credential_invalid`).
    Rejected(&'static str),
}

fn admin_chain_outcome(
    verdict: ChainVerdict,
    no_verdict: bool,
) -> Result<ChainVerdict, VerifierUnavailable> {
    if no_verdict && verdict == ChainVerdict::Denied {
        Err(VerifierUnavailable::NoVerdict)
    } else {
        Ok(verdict)
    }
}

fn admin_probe_projection(
    verdict: Result<ChainVerdict, VerifierUnavailable>,
    project: impl FnOnce(ChainVerdict) -> (AdminDoor, Option<PendingClaim>),
) -> (AdminDoor, Option<PendingClaim>) {
    match verdict {
        Ok(verdict) => project(verdict),
        Err(error) => (AdminDoor::Unavailable(error), None),
    }
}

fn unclaimed_admin_replay(
    identified: bool,
    replay: Option<(String, Box<Replay>)>,
    now: u64,
) -> Option<ReplayClaim> {
    replay
        .filter(|_| identified)
        .and_then(|(provider, replay)| ReplayClaim::of(&admin_module(&provider), Some(replay), now))
}

async fn judge_admin_door(
    app: &App,
    method: &str,
    target: &str,
    headers: &HeaderMap,
    probe: bool,
    claim: bool,
) -> Result<(AdminDoor, AdminStrips), VerifierUnavailable> {
    let (verdict, cap, replay, no_verdict, strips, denial) =
        judge_admin_chain(app, method, target, headers, probe).await;
    let verdict = admin_chain_outcome(verdict, no_verdict)?;
    let (door, pending) = admin_door_claim_of(app, verdict, cap, replay, denial);

    Ok((
        claimed_admin_door(door, pending.as_ref(), method, target, claim).await,
        strips,
    ))
}

async fn claimed_admin_door(
    door: AdminDoor,
    pending: Option<&PendingClaim>,
    method: &str,
    target: &str,
    claim: bool,
) -> AdminDoor {
    if claim && admin_door_admits(&door, method, target) && !claim_won(pending).await {
        return AdminDoor::Denied;
    }
    door
}

/// THE ADMIN DOOR'S VERDICT with its identity's replay claim UNWON ([`PendingClaim`]), for an admin
/// surface that decides more after the door (the root's admin units: revocation, then approve) and
/// wins the claim as the last step of its own admission.
#[derive(Debug)]
pub struct AdminVerdict {
    /// The door's verdict.
    pub door: AdminDoor,
    /// The replay claim the identified principal asks for, unwon; `None` when it asks for none.
    pub claim: Option<PendingClaim>,
}

impl From<AdminDoor> for AdminVerdict {
    fn from(door: AdminDoor) -> Self {
        AdminVerdict { door, claim: None }
    }
}

fn admin_door_claim_of(
    app: &App,
    verdict: ChainVerdict,
    cap: Option<busbar_contract::authz::Scope>,
    replay: Option<(String, Box<Replay>)>,
    denial: Option<&'static str>,
) -> (AdminDoor, Option<PendingClaim>) {
    let identified = matches!(verdict, ChainVerdict::Identified { .. });
    // The claim's time is read here, after the chain's waits, and only when there is a claim to
    // make: an admin request whose identity asked for no replay claim reads no clock.
    let claim = match replay {
        Some(replay) if identified => {
            unclaimed_admin_replay(identified, Some(replay), busbar_kernel::store::now())
        }
        _ => None,
    };
    (
        match (admin_door_of(app, verdict, cap), denial) {
            (AdminDoor::Denied, Some(reason)) => AdminDoor::Rejected(reason),
            (door, _) => door,
        },
        PendingClaim::of(claim, app.governance.clone()),
    )
}

pub fn admin_door_admits(door: &AdminDoor, method: &str, target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let required = crate::admin::scope::admin_required_scope(method, path);
    match door {
        AdminDoor::Denied | AdminDoor::Rejected(_) | AdminDoor::Unavailable(_) => false,
        AdminDoor::Identified(_, grants) => grants.allows(required),
        AdminDoor::Listed(_, grants, list) => {
            grants.allows(required)
                && list.admits(crate::admin::seam::admin_verb_at(method, path), required)
        }
    }
}

async fn judge_admin_chain(
    app: &App,
    method: &str,
    target: &str,
    headers: &HeaderMap,
    probe: bool,
) -> (
    ChainVerdict,
    Option<busbar_contract::authz::Scope>,
    Option<(String, Box<Replay>)>,
    bool,
    AdminStrips,
    Option<&'static str>,
) {
    let mut carried = AdminCarried::default();
    let (verdict, cap) =
        run_admin_chain(app, method, target, headers, probe, &mut carried, None).await;
    (
        verdict,
        cap,
        carried.replay,
        carried.no_verdict,
        carried.strips,
        carried.denial,
    )
}

pub(crate) fn cap_admin_scope(
    grants: busbar_contract::authz::Grants,
    cap: Option<busbar_contract::authz::Scope>,
) -> busbar_contract::authz::Grants {
    cap.map_or(grants, |cap| grants.capped_by(cap))
}

fn admin_door_of(
    app: &App,
    verdict: ChainVerdict,
    cap: Option<busbar_contract::authz::Scope>,
) -> AdminDoor {
    admin_door_from_bindings(
        app.role_bindings(),
        &app.admin_modules.operator,
        crate::config::operator_principal_id(),
        verdict,
        cap,
        crate::admin::seam::admin_verb_rung,
    )
}

/// Who the admin chain says a request is, for `GET /whoami` (ADMIN-API r5 section 2.2): the door
/// the request holds, and what stands behind it.
#[derive(Debug, Clone)]
pub struct AdminWho {
    /// The door the credential opens: the grants and verbs `/whoami` reports.
    pub door: AdminDoor,
    /// `operator`, `key` or `identity_provider`.
    pub kind: &'static str,
    /// The credential's id: the key id for `key`, the principal id for `identity_provider`.
    pub id: Option<String>,
    /// The identity provider (or operator provider) that identified the principal: the verdict's
    /// own shared name.
    pub provider: Option<busbar_contract::kept::Text>,
    /// The credential's expiry, Unix seconds, when one is stated.
    pub expires_at: Option<u64>,
}

/// The request extension `GET /whoami` reads: [`admin_who`] taken at the gate, before the credential
/// lines are struck from the request.
#[derive(Debug, Clone)]
pub struct AdminWhoSlot(pub Option<AdminWho>);

/// The identity of an admitted admin request: the chain read again for `headers`, on the same path
/// the gate read it. `None` when the chain refuses the credential (the gate answered first, so a
/// handler never sees that).
pub async fn admin_who(app: &App, headers: &HeaderMap) -> Option<AdminWho> {
    let mut carried = AdminCarried::default();
    let (verdict, cap) = run_admin_chain(
        app,
        "GET",
        "/api/v1/admin/whoami",
        headers,
        false,
        &mut carried,
        None,
    )
    .await;
    if carried.no_verdict {
        return None;
    }
    admin_who_of(
        app,
        verdict,
        cap,
        carried
            .native
            .as_ref()
            .and_then(|p| p.identity().expires_at_s()),
    )
}

fn admin_who_of(
    app: &App,
    verdict: ChainVerdict,
    cap: Option<busbar_contract::authz::Scope>,
    native_expiry: Option<u64>,
) -> Option<AdminWho> {
    let (kind, id, provider, expires_at) = match &verdict {
        ChainVerdict::Open | ChainVerdict::Denied => return None,
        ChainVerdict::Identified {
            module, resolved, ..
        } if module == crate::config::KEYS_MODULE => (
            "key",
            resolved.as_ref().map(|key| key.id.clone()),
            None,
            resolved.as_ref().and_then(|key| key.expires_at),
        ),
        ChainVerdict::Identified {
            module, principal, ..
        } if app.admin_modules.operator.mints(
            Some(module.as_str()),
            &principal.id,
            crate::config::operator_principal_id(),
        ) =>
        {
            ("operator", None, Some(module.clone()), None)
        }
        ChainVerdict::Identified {
            module, principal, ..
        } => (
            "identity_provider",
            Some(principal.id.clone()),
            Some(module.clone()),
            None,
        ),
    };
    Some(AdminWho {
        door: admin_door_of(app, verdict, cap),
        kind,
        id,
        provider,
        expires_at: expires_at.or(native_expiry),
    })
}

/// Authoritative entry supplied with the exact selected generation and original request. The
/// returned pending object is completed only after the caller's revocation/approval checks.
pub async fn admin_verdict_for(
    invocation: native_admin::Invocation,
    headers: &HeaderMap,
) -> AdminVerdict {
    match judge_admin_invocation(&invocation, headers).await {
        Ok((verdict, _, _)) => verdict,
        Err(why) => AdminDoor::Unavailable(why).into(),
    }
}

async fn judge_admin_invocation(
    invocation: &native_admin::Invocation,
    headers: &HeaderMap,
) -> Result<(AdminVerdict, AdminStrips, Option<AdminWho>), VerifierUnavailable> {
    let app = &invocation.selected;
    let method = invocation.request.method();
    let target = invocation.request.target();
    if !native_admin::snapshot_matches_http(
        &invocation.request,
        method,
        target,
        headers,
        invocation.request.body(),
    ) {
        return Ok((AdminDoor::Denied.into(), AdminStrips::default(), None));
    }
    let mut carried = AdminCarried::default();
    let (verdict, cap) = run_admin_chain(
        app,
        method,
        target,
        headers,
        false,
        &mut carried,
        Some(invocation),
    )
    .await;
    let verdict = admin_chain_outcome(verdict, carried.no_verdict)?;
    let who = admin_who_of(
        app,
        verdict.clone(),
        cap,
        carried
            .native
            .as_ref()
            .and_then(|p| p.identity().expires_at_s()),
    );
    let (door, mut claim) = admin_door_claim_of(app, verdict, cap, carried.replay, carried.denial);
    if let Some(prepared) = carried.native {
        claim = Some(PendingClaim::native(invocation.clone(), prepared));
    }
    Ok((AdminVerdict { door, claim }, carried.strips, who))
}

pub fn admin_verdict(app: &App, method: &str, target: &str, headers: &HeaderMap) -> AdminVerdict {
    let (door, claim) = probe_admin_verdict(app, method, target, headers);
    AdminVerdict { door, claim }
}

/// Await authoritative credential verification before projecting the admin verdict.
/// Replay custody is returned to the same admission owner as the synchronous probe.
pub async fn admin_verdict_async(
    app: &App,
    method: &str,
    target: &str,
    headers: &HeaderMap,
) -> AdminVerdict {
    let (door, claim) = probe_admin_verdict_async(app, method, target, headers, false).await;
    AdminVerdict { door, claim }
}

fn probe_admin_door(
    app: &App,
    method: &str,
    target: &str,
    headers: &HeaderMap,
    claim: bool,
) -> AdminDoor {
    let (door, pending) = probe_admin_verdict(app, method, target, headers);

    probed_admin_claim(door, pending.as_ref(), method, target, claim)
}

fn probed_admin_claim(
    door: AdminDoor,
    pending: Option<&PendingClaim>,
    method: &str,
    target: &str,
    claim: bool,
) -> AdminDoor {
    if claim && admin_door_admits(&door, method, target) && pending.is_some_and(|p| !p.win_now()) {
        return AdminDoor::Denied;
    }
    door
}

fn probe_admin_verdict(
    app: &App,
    method: &str,
    target: &str,
    headers: &HeaderMap,
) -> (AdminDoor, Option<PendingClaim>) {
    let judged = std::pin::pin!(probe_admin_verdict_async(
        app, method, target, headers, true
    ));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::future::Future::poll(judged, &mut cx) {
        std::task::Poll::Ready(verdict) => verdict,
        std::task::Poll::Pending => (AdminDoor::Unavailable(VerifierUnavailable::NoVerdict), None),
    }
}

async fn probe_admin_verdict_async(
    app: &App,
    method: &str,
    target: &str,
    headers: &HeaderMap,
    probe: bool,
) -> (AdminDoor, Option<PendingClaim>) {
    // A probe judges only; the lines the chain named for stripping are dropped with it.
    let (verdict, cap, replay, no_verdict, _, denial) =
        judge_admin_chain(app, method, target, headers, probe).await;
    admin_probe_projection(admin_chain_outcome(verdict, no_verdict), |verdict| {
        admin_door_claim_of(app, verdict, cap, replay, denial)
    })
}

pub(crate) fn admin_scope_from_bindings(
    role_bindings: &crate::config::RoleBindings,
    operator: &Operator,
    operator_principal: &str,
    module: Option<&str>,
    principal: Option<&Principal>,
) -> busbar_contract::authz::Grants {
    use busbar_contract::authz::{Grants, Scope};
    let Some(p) = principal else {
        return Grants::of(Scope::Full);
    };

    if p.roles.is_empty() {
        if operator.mints(module, &p.id, operator_principal) {
            return Grants::of(Scope::Full);
        }
        return Grants::default();
    }
    let Some(table) = module.and_then(|m| role_bindings.get(m)) else {
        return Grants::default();
    };

    let all = |b: &crate::config::RoleBindingCfg| {
        matches!(b.verb_grant(), Some(Ok(crate::config::VerbGrant::All))).then_some(Scope::Full)
    };
    p.roles
        .iter()
        .filter_map(|role| table.get(role))
        .flat_map(|b| [b.admin_scope.as_deref().and_then(Scope::parse), all(b)])
        .flatten()
        .fold(Grants::default(), Grants::with)
}

/// The per-verb allow-list an identified admin principal holds beside its rung grants.
/// Each verb is authorized by the per-verb allow-list on the admin credential
/// (`verbs: [ … ]` or `verbs: "*"`; `read-only` and
/// `full` stay the 1.5.5 shorthands). Built only for a principal some bound role grants verbs BY
/// NAME; every other principal is judged on its rungs alone, as 1.5.5 judged it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerbAllowList {
    /// The rungs held WHOLE — `admin_scope:` (the 1.5.5 shorthands) or `verbs: "*"`, capped by the
    /// identifying provider's `max_admin_scope:`: every verb such a rung reaches is admitted.
    pub rungs: busbar_contract::authz::Grants,
    /// The verbs held BY NAME (`verbs: [ … ]`), each admitted whatever rung it needs; a name above
    /// the provider's ceiling, or one the closed table does not declare, is never here.
    pub named: std::collections::BTreeSet<String>,
}

/// The verb every identified admin principal holds whatever it names: reading its own identity.
pub const WHOAMI_VERB: &str = "get_whoami";

impl VerbAllowList {
    #[must_use]
    pub fn admits(&self, verb: Option<&str>, needed: busbar_contract::authz::Scope) -> bool {
        self.rungs.allows(needed)
            || verb.is_some_and(|v| v == WHOAMI_VERB || self.named.contains(v))
    }
}

fn admin_unauthorized_response() -> Response {
    let mut response = crate::admin::gate::err_json(&crate::admin::gate::ApiError::Unauthorized);
    response.headers_mut().insert(
        axum::http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer"),
    );
    response
}

/// The admin 401 for a presented `keys` credential refused for the closed `reason`.
fn admin_rejected_response(reason: &str) -> Response {
    let mut response = crate::admin::gate::unauthorized_for(reason);
    response.headers_mut().insert(
        axum::http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer"),
    );
    response
}

/// The admin door's 429: `rate_limited` (BUSBAR-8108) with the ACTUAL time until the source's oldest
/// refused credential leaves its window.
fn rate_limited_after(retry_after_secs: u64) -> Response {
    let mut response = rate_limited_response();
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from(retry_after_secs.max(1)),
    );
    response
}

fn rate_limited_response() -> Response {
    let mut response = crate::admin::gate::err_json(&crate::admin::gate::ApiError::RateLimited);
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from(crate::ratelimit::MUTATION_RATE_WINDOW_SECS),
    );
    response
}

pub(crate) fn unauthorized_with_completion_taps(door: Option<&RefusalDoor>) -> Response {
    scoped_unauthorized_with_completion_taps(door, None, false)
}

pub(crate) fn scoped_unauthorized_with_completion_taps(
    door: Option<&RefusalDoor>,
    admission: Option<&crate::plane_driver::dispatch::PlaneAdmission>,
    client_token_present: bool,
) -> Response {
    identity_refusal_response(
        IdentityRefusal::Denied,
        admission,
        client_token_present,
        || unauthorized_response(door),
    )
}

fn identity_refusal_response(
    refusal: IdentityRefusal,
    admission: Option<&crate::plane_driver::dispatch::PlaneAdmission>,
    client_token_present: bool,
    legacy: impl FnOnce() -> Response,
) -> Response {
    if let Some(admission) = admission {
        return match refusal {
            IdentityRefusal::Denied => challenge::refuse(
                if client_token_present {
                    challenge::ChallengeError::InvalidToken
                } else {
                    challenge::ChallengeError::Absent
                },
                &admission.resource_metadata,
                "Authentication is required for this resource.",
                None,
            ),
            IdentityRefusal::NoGrant => challenge::refuse(
                challenge::ChallengeError::InsufficientScope,
                &admission.resource_metadata,
                "The authenticated principal carries no grant on this resource.",
                None,
            ),
        };
    }
    legacy()
}

pub const ADMIN_AUTH_UNAVAILABLE_MESSAGE: &str =
    "admin authentication is unavailable (the auth module answered no verdict); retry shortly";

pub const ADMIN_AUTH_RETRY_AFTER: &str = crate::limits::admission::OVERLOADED_RETRY_AFTER;

fn admin_principal_or_response(door: AdminDoor) -> Result<Principal, Box<Response>> {
    match door {
        AdminDoor::Identified(principal, _) | AdminDoor::Listed(principal, _, _) => Ok(principal),
        AdminDoor::Denied => Err(Box::new(admin_unauthorized_response())),
        AdminDoor::Rejected(reason) => Err(Box::new(admin_rejected_response(reason))),
        AdminDoor::Unavailable(_) => Err(Box::new(admin_no_verdict_response())),
    }
}

/// Marks the 503 the admin middleware answers because its admin chain yielded no verdict
/// ([`AdminDoor::Unavailable`]). On a native request that answer is the request's own refusal:
/// root records it as the request's admin unit and delivers it, as it does the middleware's 401.
/// Every other 503 of the middleware carries no mark.
#[derive(Clone, Copy, Debug)]
pub struct AdminNoVerdict;

/// [`admin_unavailable_response`] for an admin chain that yielded no verdict, with its
/// [`AdminNoVerdict`] mark.
fn admin_no_verdict_response() -> Response {
    let mut resp = admin_unavailable_response_with(admin_auth_retry_after());
    resp.extensions_mut().insert(AdminNoVerdict);
    resp
}

/// PLUGIN-FAULT-POLICY v3: where the remaining cooldown of an open auth provider comes from (whole seconds; None
/// = no auth provider is open). The root installs it from the plugin breakers before any instance opens; a
/// second installation is ignored. Read only when a no-verdict 503 is built, never on an admitted request.
static OPEN_AUTH_COOLDOWN: std::sync::OnceLock<fn() -> Option<u64>> = std::sync::OnceLock::new();

/// Install where an open auth provider's remaining cooldown is read.
pub fn set_open_auth_cooldown(source: fn() -> Option<u64>) {
    let _ = OPEN_AUTH_COOLDOWN.set(source);
}

/// The remaining cooldown of an open auth provider (None: none is open, or no source is installed): one load.
pub(crate) fn open_auth_cooldown() -> Option<u64> {
    OPEN_AUTH_COOLDOWN.get().and_then(|source| source())
}

/// Row 2a's `Retry-After` (designer 2A-sec-A ruling 16:09, one computation with the admin door's): the data
/// plane's 503 while an auth provider is open states its remaining `cooldown`.
/// At least 1 s (a cooldown that just passed), never above the configured ceiling, whole seconds. None while no
/// provider is open: a stopped one does not recover by itself, so no wait is stated (K2).
pub(crate) fn data_auth_wait(cooldown: Option<u64>) -> Option<u32> {
    cooldown.map(|left| u32::try_from(open_wait_secs(left)).unwrap_or(u32::MAX))
}

/// The one bound on a stated wait for an open provider: at least 1 s, at most the plugin cooldown ceiling (a
/// backward wall-clock step cannot inflate it).
fn open_wait_secs(cooldown: u64) -> u64 {
    cooldown.clamp(1, busbar_kernel_breaker::cfg::PLUGIN_COOLDOWN_CEILING_SECS)
}

/// The `Retry-After` seconds of a no-verdict 503 for an open provider's remaining `cooldown`: at least 1 (a
/// cooldown that just passed, or none open, retries in a second), never above the ceiling.
fn retry_after_of_cooldown(cooldown: Option<u64>) -> u64 {
    open_wait_secs(cooldown.unwrap_or(0))
}

/// Designer 2A-sec-B K2: where the admin door reads whether an auth provider is STOPPED (integrity evidence: it does
/// not recover by itself). The root installs it from the plugin breakers (one load, no lock); a second installation
/// is ignored. Read only when a no-verdict 503 is built.
static STOPPED_AUTH: std::sync::OnceLock<fn() -> bool> = std::sync::OnceLock::new();

/// Install where a stopped auth provider is read.
pub fn set_stopped_auth(source: fn() -> bool) {
    let _ = STOPPED_AUTH.set(source);
}

/// The admin door's no-verdict 503 wait (designer 2A-sec-B K2): an open provider's remaining `cooldown` (bounded as
/// [`open_wait_secs`]); none while a provider is `stopped` and none is open (a client would retry every second at
/// something only a new lease clears); else the fixed second (a module failure, a deadline).
pub(crate) fn admin_no_verdict_wait(cooldown: Option<u64>, stopped: bool) -> Option<u64> {
    if cooldown.is_none() && stopped {
        return None;
    }
    Some(retry_after_of_cooldown(cooldown))
}

/// The `Retry-After` of the admin door's no-verdict 503 ([`admin_no_verdict_wait`] over the installed readings):
/// the remaining cooldown of an open auth provider; none for a stopped one; else [`ADMIN_AUTH_RETRY_AFTER`]'s one
/// second.
#[must_use]
pub fn admin_auth_retry_after() -> Option<u64> {
    admin_no_verdict_wait(
        open_auth_cooldown(),
        STOPPED_AUTH.get().is_some_and(|source| source()),
    )
}

fn admin_unavailable_response() -> Response {
    admin_unavailable_response_after(retry_after_of_cooldown(open_auth_cooldown()))
}

fn admin_unavailable_response_after(retry_after_secs: u64) -> Response {
    admin_unavailable_response_with(Some(retry_after_secs))
}

/// The admin door's 503 with its `Retry-After` decided (`None`: no field).
fn admin_unavailable_response_with(retry_after_secs: Option<u64>) -> Response {
    let unavailable = crate::admin::gate::ApiError::Unavailable(String::new());
    let mut resp = crate::admin::gate::admin_error_envelope(
        unavailable.http_status(),
        unavailable.code(),
        ADMIN_AUTH_UNAVAILABLE_MESSAGE,
    );
    if let Some(retry_after_secs) = retry_after_secs {
        resp.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from(retry_after_secs),
        );
    }
    resp
}

pub(crate) fn gate_consumed(app: &App, is_admin: bool, proof_proven: bool) -> ConsumedCredentials {
    consumed_from_carriers(
        app.auth.carriers(),
        (!app.admin_chain.is_empty()).then(|| app.admin_modules.operator.carriers()),
        is_admin,
        proof_proven,
    )
}

fn consumed_from_carriers(
    carriers: &[HeaderName],
    operator_carriers: Option<&[String]>,
    is_admin: bool,
    proof_proven: bool,
) -> ConsumedCredentials {
    let mut consumed = ConsumedCredentials::carrying(carriers);
    if let Some(operator_carriers) = operator_carriers {
        consumed.carry_iter(
            operator_carriers
                .iter()
                .filter_map(|w| HeaderName::from_bytes(w.as_bytes()).ok()),
        );
    }
    // A judged proof is spent: no chain member and no plane is handed the owner's proof field.
    if proof_proven || is_admin {
        consumed.carry_iter(sender::proof_field());
    }
    consumed
}

#[cfg(test)]
async fn ticket_verdict(
    signed: bool,
    keys_in_chain: bool,
    prefix: Option<&str>,
    token: Option<&str>,
    gov: Option<&std::sync::Arc<crate::governance::GovState>>,
    now: u64,
) -> Result<Option<(ChainVerdict, Vec<u8>)>, ()> {
    claimed_ticket_verdict(
        PresentedTicket {
            signed,
            keys_in_chain,
            prefix,
            carried: None,
        },
        token,
        gov,
        now,
        &crate::appbuild::AcceptAll,
    )
    .await
    .map(|admitted| admitted.map(|(verdict, record, _)| (verdict, record)))
}

type ClaimedTicketVerdict = (
    ChainVerdict,
    Vec<u8>,
    Option<crate::host_services::HostTicketAdmission>,
);

/// What one request presents for door-ticket redemption, besides its token: whether it arrived
/// signed, whether keys are in the chain, the door's ticket prefix, and the ticket its auth point
/// already verified (SINGLE-PATH SP-AU3). The presented token is lent to the redemption as its own
/// argument: this value is copied and holds no credential.
#[derive(Clone, Copy)]
struct PresentedTicket<'a> {
    signed: bool,
    keys_in_chain: bool,
    prefix: Option<&'a str>,
    carried: Option<&'a crate::governance::VerifiedTicket>,
}

async fn claimed_ticket_verdict(
    presented: PresentedTicket<'_>,
    token: Option<&str>,
    gov: Option<&std::sync::Arc<crate::governance::GovState>>,
    now: u64,
    rules: &dyn crate::appbuild::RootRules,
) -> Result<Option<ClaimedTicketVerdict>, ()> {
    use crate::host_services::{HostTicketAdmission, TicketClaimDisposition};
    let PresentedTicket {
        signed,
        keys_in_chain,
        prefix,
        carried,
    } = presented;
    match (!signed, prefix, token) {
        (true, Some(prefix), Some(token)) if keys_in_chain && token.starts_with(prefix) => {
            let gov = gov.ok_or(())?;
            // The auth point verified this ticket and read its record (SP-AU3); a request whose
            // auth point verified none, or another credential, verifies it here, once.
            let verified;
            let ticket = match carried.filter(|ticket| ticket.presented_as(prefix, token)) {
                Some(ticket) => ticket,
                None => {
                    verified = gov.verify_ticket(prefix, token, now).ok_or(())?.0;
                    &verified
                }
            };
            let identity = gov.prepare_verified_ticket(ticket, now).await.ok_or(())?;

            let reservation = match rules.claim_ticket_admission(&identity) {
                TicketClaimDisposition::Ordinary => None,
                TicketClaimDisposition::Reserved(reservation) => {
                    if !reservation.matches(&identity) {
                        return Err(());
                    }
                    Some(reservation)
                }
                TicketClaimDisposition::Refused => return Err(()),
            };
            let (key, record) = gov
                .redeem_prepared_ticket(identity, ticket, now)
                .await
                .ok_or(())?;
            let admission = match reservation {
                Some(reservation) => {
                    let spent = crate::plane_driver::SpentTicketReservation::after_redemption(
                        reservation,
                        &key,
                    )
                    .map_err(|returned| {
                        drop(returned);
                    })?;
                    Some(HostTicketAdmission::new(spent))
                }
                None => None,
            };
            Ok(Some((
                ChainVerdict::Identified {
                    module: busbar_contract::kept::Text::fixed(crate::config::KEYS_MODULE),
                    principal: principal_from_vkey(&key),
                    resolved: Some(key),
                    signed_authority: None,
                },
                record,
                admission,
            )))
        }
        _ => Ok(None),
    }
}

#[expect(
    clippy::result_large_err,
    reason = "axum middleware answers a response on either side"
)]
pub(crate) async fn auth_middleware(
    current: crate::state::CurrentApp,
    handle: std::sync::Arc<crate::state::AppHandle>,
    body_limit: usize,
    core_routes: &crate::core_routes::CoreRouteTable,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    // Remove the one-shot capability before any body, auth or handler suspension.
    let carrier = req
        .extensions_mut()
        .remove::<crate::inbound::native::AdminPhysicalRequest>();
    let (physical_pending, returned) = crate::inbound::native::HeldAdminPending::take_from(carrier)
        .map_err(|_| admin_unauthorized_response())?;
    let mut answered = auth_middleware_held(
        current,
        handle,
        body_limit,
        core_routes,
        req,
        next,
        physical_pending,
    )
    .await;
    // A native request refused here still holds its pending physical owner: it rides the refusing
    // answer back to root, which records the refusal and only then makes it the answer's output
    // authority. Without it the native listener holds an answer with no authority and writes
    // nothing to the caller. Only a native admin request has a return cell.
    if let Some(returned) = &returned {
        match &mut answered {
            Ok(response) | Err(response) => returned.ride(response),
        }
    }
    answered
}

#[expect(
    clippy::result_large_err,
    reason = "axum middleware answers a response on either side"
)]
async fn auth_middleware_held(
    crate::state::CurrentApp(app): crate::state::CurrentApp,
    handle: std::sync::Arc<crate::state::AppHandle>,
    body_limit: usize,
    core_routes: &crate::core_routes::CoreRouteTable,
    mut req: Request<Body>,
    next: Next,
    mut physical_pending: crate::inbound::native::HeldAdminPending,
) -> Result<Response, Response> {
    let mut physical_execution = req
        .extensions()
        .get::<std::sync::Arc<crate::inbound::native::PhysicalAdminExecution>>()
        .cloned();
    if physical_pending.is_some() && physical_execution.is_some() {
        return Err(admin_unauthorized_response());
    }
    let physical_binding = physical_pending
        .as_ref()
        .map(|p| p.binding().clone())
        .or_else(|| physical_execution.as_ref().map(|p| p.binding().clone()));
    let app = if let Some(binding) = &physical_binding {
        if !std::sync::Arc::ptr_eq(binding.handle(), &handle)
            || binding.check_live().is_err()
            || req
                .extensions()
                .get::<crate::inbound::RequestAdmission>()
                .is_some()
        {
            return Err(admin_unauthorized_response());
        }
        let app = binding.app().clone();
        req.extensions_mut().insert(app.clone());
        app
    } else {
        app
    };
    let inbound = req
        .extensions()
        .get::<crate::inbound::RequestAdmission>()
        .cloned();
    // BA-F-9: a plane line is authenticated by the native listener's data chain alone
    // (`NativeChain`), before its plane sees a byte. A plane line reaching this router was admitted
    // by nobody, so it is refused: this router never runs a second Authenticate for it.
    if let Some(inbound) = inbound.as_ref().filter(|request| {
        matches!(
            request.selected_line().claimant,
            crate::guest::Claimant::Plane(_)
        )
    }) {
        inbound.refuse(
            busbar_contract::caps::StepName::Authenticate,
            busbar_contract::caps::ReasonCode::Unauthenticated,
        );
        return Err(unauthorized_response(None));
    }
    let inbound_headers = inbound
        .as_ref()
        .map(crate::inbound::RequestAdmission::original_headers);

    // A handle on the received target (shared bytes, no copy): `req` is rewritten below.
    let uri = req.uri().clone();
    let path = uri.path();
    let admission = inbound.as_ref().map_or_else(
        || {
            (!crate::router::is_private_listener())
                .then(|| app.planes.admission_for(path).cloned())
                .flatten()
        },
        |inbound| inbound.plane_admission().cloned(),
    );

    // The refusal door and its target are read only when this request is refused.
    let door = |method: &axum::http::Method| -> Option<RefusalDoor> {
        crate::cold::auth::chain::refusal_door(
            core_routes,
            path,
            method,
            uri.path_and_query().map_or(path, |t| t.as_str()),
        )
    };

    let mut declared_admin = false;
    let mut declared_core_admin = false;

    let mut claimed_at_key = false;
    if let Some(auth) = core_routes.declared_auth(path, req.method()) {
        match auth {
            busbar_contract::route::RouteAuth::None => {
                if physical_binding.is_some() {
                    return Err(admin_unauthorized_response());
                }
                // An issuer path this generation serves nothing at is no route at all: it takes
                // the normal bar, as an unknown path does, instead of the declared bypass.
                if !crate::issuer::seam::no_route(app.issuer(), path) {
                    return Ok(next.run(req).await);
                }
            }
            busbar_contract::route::RouteAuth::Admin => {
                declared_admin = true;
                declared_core_admin = true;
            }
            busbar_contract::route::RouteAuth::Key => claimed_at_key = true,
        }
    }

    if let Some(auth) = (!claimed_at_key && !declared_admin)
        .then(|| app.plugin_routes.declared_auth(path, req.method()))
        .flatten()
    {
        match auth {
            busbar_contract::route::RouteAuth::None => {
                if physical_binding.is_some() {
                    return Err(admin_unauthorized_response());
                }
                return Ok(next.run(req).await);
            }
            busbar_contract::route::RouteAuth::Admin => declared_admin = true,
            busbar_contract::route::RouteAuth::Key => {}
        }
    }

    let is_admin = declared_admin
        || (!claimed_at_key && (path == ADMIN_PATH || path.starts_with(ADMIN_PATH_PREFIX)));
    if !is_admin && physical_binding.is_some() {
        return Err(admin_unauthorized_response());
    }
    // The request's one wall reading: every limiter, ticket and credential check below uses it.
    let now = busbar_kernel::store::now();

    // The caller's credential, held once: a unit's is lent from the unit's own custody (wiped
    // there); a plain request's is moved, once, into the wiping type and lent from it. Every read
    // below borrows; nothing copies it.
    let carried = inbound
        .as_ref()
        .and_then(crate::inbound::RequestAdmission::client_token);
    let mut held = match inbound.as_ref() {
        Some(_) => None,
        None => app
            .auth
            .extract_client_token(req.headers())
            .map(busbar_contract::redacted::Secret::new),
    };

    let mut proof_proven = false;

    let mut read = None;
    if !is_admin {
        match sender::judge(
            &app,
            req.method(),
            path,
            inbound_headers.unwrap_or_else(|| req.headers()),
            sender::Surface::Door,
        )
        .await
        {
            sender::SenderConstraint::Unconstrained => {}
            sender::SenderConstraint::Proven(token) => {
                proof_proven = true;
                // A unit's proven token is lent from the unit below. A plain request's is lent
                // from `req`, which is rewritten below: its one copy, into the wiping type.
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "x2 (2A A4): the one copy of a proven token (a plain request's, borrowed from its authorization header) into busbar_contract::redacted::Secret, whose Drop zeroizes it; at most the request's head bytes: every head reaches core through busbar/src/root/listener_native.rs decode_head, which refuses a head over MAX_HEAD_BYTES (64 KiB) before any copy, for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server; each transport's output is also capped at plugin-loader instance.rs Ceilings::DEFAULT.max_out, 1 MiB). Once per request"
                    )
                )]
                let held_token = inbound
                    .is_none()
                    .then(|| busbar_contract::redacted::Secret::new(token.to_owned()));
                held = held_token;
            }
            sender::SenderConstraint::Refused(reason) => {
                if let Some(inbound) = inbound.as_ref() {
                    inbound.refuse(
                        busbar_contract::caps::StepName::Authenticate,
                        busbar_contract::caps::ReasonCode::Unauthenticated,
                    );
                }
                return Err(sender_constraint_response(
                    &app,
                    path,
                    door(req.method()).as_ref(),
                    admission.as_ref().map(|a| a.resource_metadata.as_str()),
                    reason,
                ));
            }
        }
    }
    let client_token: Option<&str> = match inbound.as_ref() {
        Some(inbound) if proof_proven => sender::proof_token(inbound.original_headers()),
        Some(_) => carried,
        None => held
            .as_ref()
            .map(|token| token.expose(&crate::seal::lend()).as_str()),
    };

    let mut consumed = gate_consumed(&app, is_admin, proof_proven);

    if is_admin {
        // THE ADMIN DOOR'S FAILURE BUDGET: a source that has presented too many refused admin
        // credentials is answered 429 before any credential is judged.
        let admin_source = app.login_guard.source_of(
            req.extensions()
                .get::<login_limits::ClientAddr>()
                .map(|a| a.0.ip()),
            inbound_headers.unwrap_or_else(|| req.headers()),
        );
        let presented = carried_named(
            app.admin_modules
                .operator
                .carriers()
                .iter()
                .map(String::as_str),
            inbound_headers.unwrap_or_else(|| req.headers()),
        )
        .is_some();
        if let Some(retry_after) = app.login_guard.admin_throttled(admin_source, now) {
            if let Some(admission) = &inbound {
                admission.refuse(
                    busbar_contract::caps::StepName::Admit,
                    busbar_contract::caps::ReasonCode::RateLimited,
                );
            }
            return Err(rate_limited_after(retry_after));
        }
        let target = uri.path_and_query().map_or("/", |t| t.as_str());
        // The root deliberately defers core Admin routes to this verifier, independent
        // of the data chain. Their unverified open guest verdict is not an admin grant.
        let deferred_core_admin = declared_core_admin
            && inbound.as_ref().is_some_and(|admission| {
                matches!(&admission.selected_line().claimant,
                crate::guest::Claimant::Clean(name) if name == "core")
                    && matches!(admission.selected_line().auth, crate::guest::LineAuth::None)
            });
        let completed = req
            .extensions()
            .get::<std::sync::Arc<native_admin::ExecutionAdmission>>()
            .filter(|e| e.native().is_some())
            .cloned();
        let (door, strips, who) = if let Some(execution) = completed {
            let physical = physical_execution
                .as_ref()
                .ok_or_else(admin_unauthorized_response)?;
            if !std::sync::Arc::ptr_eq(physical.admission(), &execution)
                || physical.check_executing().is_err()
            {
                return Err(admin_unauthorized_response());
            }
            let original = req
                .extensions()
                .get::<std::sync::Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>>()
                .cloned()
                .ok_or_else(admin_unavailable_response)?;
            let request_lease = req
                .extensions()
                .get::<crate::limits::process_admission::RequestLease>()
                .cloned()
                .ok_or_else(admin_unavailable_response)?;
            let (lease, prepared) = execution.native().ok_or_else(admin_unauthorized_response)?;
            if !std::sync::Arc::ptr_eq(lease.generation(), &app)
                || !std::sync::Arc::ptr_eq(prepared.request(), &original)
                || !original.request().same_request(&request_lease)
            {
                return Err(admin_unauthorized_response());
            }
            let body = std::mem::replace(req.body_mut(), Body::empty());
            let bytes = crate::limits::input_body::gather(body, &request_lease, body_limit)
                .await
                .map_err(|error| match error {
                    crate::limits::input_body::GatherError::Capacity(_) => {
                        admin_unavailable_response()
                    }
                    crate::limits::input_body::GatherError::Body(_)
                    | crate::limits::input_body::GatherError::TooLarge => (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "request body exceeds configured limit",
                    )
                        .into_response(),
                })?;
            if !execution.matches_http(
                req.method().as_str(),
                target,
                inbound_headers.unwrap_or_else(|| req.headers()),
                &bytes,
            ) {
                return Err(admin_unauthorized_response());
            }
            *req.body_mut() = Body::from(original.body_bytes());
            let door = execution
                .door_for(lease.generation())
                .ok_or_else(admin_unauthorized_response)?;
            // The identity's own lines, read from it when they are struck.
            let strips = AdminStrips::of_identity(prepared.identity());
            (door, strips, execution.who())
        } else if let Some(admission) = inbound.as_ref().filter(|_| !deferred_core_admin) {
            let verdict = admission.admin_verdict();
            if admin_door_admits(&verdict.door, req.method().as_str(), target)
                && !admission.claim_admin_replay().await
            {
                admission.refuse(
                    busbar_contract::caps::StepName::Authenticate,
                    busbar_contract::caps::ReasonCode::Unauthenticated,
                );
                return Err(admin_unauthorized_response());
            }
            if let Some(execution) = admission.admin_execution() {
                req.extensions_mut().insert(execution);
            }
            (verdict.door, AdminStrips::default(), admission.admin_who())
        } else if app.native_admin.is_none() && physical_pending.is_none() {
            let headers = inbound_headers.unwrap_or_else(|| req.headers());
            let (verdict, cap, replay, no_verdict, strips, denial) =
                judge_admin_chain(&app, req.method().as_str(), target, headers, false).await;
            let verdict = admin_chain_outcome(verdict, no_verdict)
                .map_err(|_| admin_unavailable_response())?;
            let who = admin_who_of(&app, verdict.clone(), cap, None);
            let (door, pending) = admin_door_claim_of(&app, verdict, cap, replay, denial);
            let door =
                claimed_admin_door(door, pending.as_ref(), req.method().as_str(), target, true)
                    .await;
            (door, strips, who)
        } else {
            let binding = physical_pending
                .as_ref()
                .ok_or_else(admin_unavailable_response)?
                .binding()
                .clone();
            let original = req
                .extensions()
                .get::<std::sync::Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>>()
                .cloned()
                .ok_or_else(admin_unavailable_response)?;
            let request_lease = req
                .extensions()
                .get::<crate::limits::process_admission::RequestLease>()
                .cloned()
                .ok_or_else(admin_unavailable_response)?;
            if !original.request().same_request(&request_lease)
                || !binding.request().same_request(&request_lease)
                || !binding
                    .snapshot()
                    .is_ok_and(|snapshot| std::sync::Arc::ptr_eq(&snapshot, &original))
            {
                return Err(admin_unauthorized_response());
            }
            let body = std::mem::replace(req.body_mut(), Body::empty());
            let bytes = crate::limits::input_body::gather(body, &request_lease, body_limit)
                .await
                .map_err(|error| match error {
                    crate::limits::input_body::GatherError::Capacity(_) => {
                        admin_unavailable_response()
                    }
                    crate::limits::input_body::GatherError::Body(_)
                    | crate::limits::input_body::GatherError::TooLarge => (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "request body exceeds configured limit",
                    )
                        .into_response(),
                })?;
            let headers = inbound_headers.unwrap_or_else(|| req.headers());
            if !native_admin::snapshot_matches_http(
                &original,
                req.method().as_str(),
                target,
                headers,
                &bytes,
            ) {
                return Err(admin_unauthorized_response());
            }
            drop(bytes);
            let id = binding.invocation();
            let mut cx = admin_call_context(id);
            if let Some(deadline) = binding.deadline() {
                cx.deadline = cx.deadline.min(deadline);
            }
            let invocation = native_admin::Invocation {
                handle: binding.handle().clone(),
                selected: binding.app().clone(),
                id,
                cx,
                request: original.clone(),
            };
            let Ok((verdict, strips, projected)) =
                judge_admin_invocation(&invocation, headers).await
            else {
                return Err(admin_no_verdict_response());
            };
            *req.body_mut() = Body::from(original.body_bytes());
            if admin_door_admits(&verdict.door, req.method().as_str(), target) {
                if let Some(pending) = verdict.claim {
                    let execution =
                        pending
                            .complete_admin_classified()
                            .await
                            .map_err(|error| match error {
                                native_admin::AdminCompletionRefused::ReplayDenied(_) => {
                                    admin_unauthorized_response()
                                }
                                native_admin::AdminCompletionRefused::ReplayUnknown(_)
                                | native_admin::AdminCompletionRefused::Unavailable => {
                                    admin_unavailable_response()
                                }
                            })?;
                    let execution = std::sync::Arc::new(execution);
                    let physical = std::sync::Arc::new(
                        physical_pending
                            .take()
                            .ok_or_else(admin_unauthorized_response)?
                            .complete_admin(execution.clone())
                            .map_err(|_| admin_unauthorized_response())?,
                    );
                    req.extensions_mut().insert(execution);
                    req.extensions_mut().insert(physical.clone());
                    physical_execution = Some(physical);
                }
            }
            (verdict.door, strips, projected)
        };
        let effect_context = if let Some(physical) = &physical_execution {
            effect::Context::from_physical(physical.clone())
                .map_err(|_| admin_unauthorized_response())?
        } else {
            if req
                .extensions()
                .get::<std::sync::Arc<native_admin::ExecutionAdmission>>()
                .is_some_and(|execution| execution.native().is_some())
            {
                return Err(admin_unauthorized_response());
            }
            effect::Context::new(
                req.method().as_str(),
                target,
                inbound_headers
                    .cloned()
                    .unwrap_or_else(|| req.headers().clone()),
                &door,
            )
        };
        let authorized = admin_door_admits(&door, req.method().as_str(), path);
        // A request the door admitted must have completed its claim by now; one the door refuses is
        // answered below as the refusal it is (403 for an identified principal), never as a 401.
        if authorized && physical_pending.is_some() {
            return Err(admin_unauthorized_response());
        }
        if path == crate::admin::gate::WHOAMI_PATH
            || (req.method() == axum::http::Method::POST && path == crate::admin::gate::KEYS_PATH)
        {
            req.extensions_mut().insert(AdminWhoSlot(who));
        }
        strike_named(&mut req, &mut consumed, || strips.lines());
        req.extensions_mut().insert(consumed);

        if (presented && matches!(door, AdminDoor::Denied))
            || matches!(door, AdminDoor::Rejected(_))
        {
            app.login_guard.admin_refused(admin_source, now);
        }
        let principal = match admin_principal_or_response(door) {
            Ok(principal) => principal,
            Err(response) => {
                if let Some(admission) = &inbound {
                    admission.refuse(
                        busbar_contract::caps::StepName::Authenticate,
                        busbar_contract::caps::ReasonCode::Unauthenticated,
                    );
                }
                return Err(*response);
            }
        };
        let required = crate::admin::gate::required_scope(req.method(), path);

        if !authorized {
            if let Some(admission) = &inbound {
                admission.refuse(
                    busbar_contract::caps::StepName::Approve,
                    busbar_contract::caps::ReasonCode::ScopeDenied,
                );
            }
            let actor = principal.id.as_str();
            if let crate::ratelimit::RateCheck::Denied {
                first_in_window: true,
            } =
                app.mutation_limiter
                    .check(actor, crate::ratelimit::MutationClass::Forbidden, now)
            {
                crate::audit_ring::AUDIT.record_by(
                    "admin.forbidden",
                    path,
                    crate::audit_ring::OUTCOME_REJECTED,
                    actor,
                );
            } else {
                diag_debug!(ADMIN_FORBIDDEN_SUPPRESSED, principal = %actor, path = %path, required = %required.as_str(),
                    "admin request forbidden (audit suppressed: already recorded this window)");
            }
            return Err(crate::cold::auth::chain::admin_forbidden(
                required,
                crate::admin::seam::admin_verb_at(req.method().as_str(), path),
            ));
        }

        let method = req.method();
        if crate::ratelimit::admin_request_spends_budget(&app.port_seats, method.as_str(), path) {
            let class =
                crate::ratelimit::classify_admin_mutation(&app.port_seats, method.as_str(), path);
            let actor = principal.id.as_str();
            if let crate::ratelimit::RateCheck::Denied { first_in_window } =
                app.mutation_limiter.check(actor, class, now)
            {
                if first_in_window {
                    crate::cold::auth::chain::record_admin_rate_limited(class.label(), path, actor);
                }
                if let Some(admission) = &inbound {
                    admission.refuse(
                        busbar_contract::caps::StepName::Admit,
                        busbar_contract::caps::ReasonCode::RateLimited,
                    );
                }
                // A native request's claim was completed above (its pending owner is spent, so
                // no denial return rides this answer): the 429 is answered under that physical
                // execution, as an admitted request's answer is. Dropped here, the execution
                // would leave the 429 with no output authority and the native listener would
                // close the request with nothing written.
                return Err(match physical_execution {
                    Some(physical) => {
                        native_admin::retain_physical_response(rate_limited_response(), physical)
                    }
                    None => rate_limited_response(),
                });
            }
        }
        req.extensions_mut().insert(AuthPrincipal(Some(principal)));

        req.extensions_mut()
            .insert(crate::governance::GovCtx::default());
        if physical_execution
            .as_ref()
            .is_some_and(|physical| physical.check_executing().is_err())
        {
            return Err(admin_unauthorized_response());
        }
        let response = effect::scope(Some(effect_context), next.run(req)).await;
        return Ok(match physical_execution {
            Some(physical) => native_admin::retain_physical_response(response, physical),
            None => response,
        });
    }

    // BA-F-9: a request that is not an admin request is admitted by the native data chain
    // (`NativeChain`) alone, before this router sees it. One reaching this layer with no native
    // admission was admitted by nobody: it is refused, and no chain runs here for it.
    let Some(inbound) = inbound.as_ref() else {
        return Err(unauthorized_response(door(req.method()).as_ref()));
    };

    let signed = inbound.inner.signed.then(|| inbound.verdict());
    let ticketed = match claimed_ticket_verdict(
        PresentedTicket {
            signed: signed.is_some(),
            keys_in_chain: app.auth.keys_in_chain,
            prefix: core_routes.door_ticket(path, req.method()),
            carried: inbound.carried_ticket(),
        },
        client_token,
        app.governance.as_ref(),
        now,
        app.root_rules.as_ref(),
    )
    .await
    {
        Ok(Some((verdict, record, admission))) => {
            consumed.ticket = Some(record);
            consumed.host_ticket_admission = admission;
            Some(verdict)
        }
        Ok(None) => None,
        Err(()) => return Err(unauthorized_response(door(req.method()).as_ref())),
    };
    let verdict = if let Some(verdict) = signed {
        verdict
    } else if let Some(verdict) = ticketed {
        verdict
    } else {
        if let (Some(adm), Some(tok)) = (admission.as_ref(), client_token) {
            let read = read.get_or_insert_with(|| audience::Bearer::read(tok));
            match read.binding(&adm.audience) {
                audience::Binding::Deferred | audience::Binding::Bound => {}
                audience::Binding::Mismatch => {
                    return Err(challenge::refuse(
                        challenge::ChallengeError::InvalidToken,
                        &adm.resource_metadata,
                        audience::MISMATCH_DESCRIPTION,
                        None,
                    ));
                }
                audience::Binding::Opaque => {
                    return Err(challenge::refuse(
                        challenge::ChallengeError::InvalidToken,
                        &adm.resource_metadata,
                        audience::OPAQUE_DESCRIPTION,
                        None,
                    ));
                }
            }
        }
        inbound.verdict()
    };

    let signed_authority = match &verdict {
        ChainVerdict::Identified {
            signed_authority, ..
        } => signed_authority.clone(),
        _ => None,
    };
    let resolved = match resolve_identity_from_bindings(app.role_bindings(), verdict) {
        Ok(admitted) if inbound.claim_replay().await => Ok(admitted),
        Ok(_) => Err(IdentityRefusal::Denied),
        Err(refused) => Err(refused),
    };
    match resolved {
        Ok((principal, gov)) => {
            req.extensions_mut().insert(principal);
            req.extensions_mut().insert(gov);
            if let Some(authority) = signed_authority {
                req.extensions_mut().insert(authority);
            }
            // The lines to strip are the admission's: the native chain named them.
            strike_named(&mut req, &mut consumed, || {
                inbound
                    .inner
                    .strips
                    .iter()
                    .map(|strip| (&*strip.name, strip.place))
            });
            req.extensions_mut().insert(consumed);
        }
        Err(refusal) => {
            return Err(identity_refusal_response(
                refusal,
                admission.as_ref(),
                client_token.is_some(),
                || unauthorized_with_completion_taps(door(req.method()).as_ref()),
            ));
        }
    }

    Ok(next.run(req).await)
}

pub use busbar_contract::auth::IdentityRefusal;

fn resolve_identity_from_bindings(
    role_bindings: &crate::config::RoleBindings,
    verdict: ChainVerdict,
) -> Result<(AuthPrincipal, crate::governance::GovCtx), IdentityRefusal> {
    match verdict {
        ChainVerdict::Open => Ok((AuthPrincipal(None), crate::governance::GovCtx::default())),
        ChainVerdict::Denied => Err(IdentityRefusal::Denied),
        ChainVerdict::Identified {
            module,
            principal,
            resolved,
            ..
        } => {
            let gov_key = resolved.or_else(|| {
                crate::governance::synthesize_bound_key(&module, &principal, role_bindings)
            });
            let Some(key) = gov_key else {
                if admits_ungoverned(&module, &principal, role_bindings) {
                    return Ok((
                        AuthPrincipal(Some(principal)),
                        crate::governance::GovCtx { key: None },
                    ));
                }
                return Err(IdentityRefusal::NoGrant);
            };
            Ok((
                AuthPrincipal(Some(principal)),
                crate::governance::GovCtx { key: Some(key) },
            ))
        }
    }
}

pub(crate) const REFUSE_EVERY_UNGOVERNED_PRINCIPAL: bool = true;

fn admits_ungoverned(
    module: &str,
    principal: &busbar_contract::auth::Principal,
    role_bindings: &crate::config::RoleBindings,
) -> bool {
    admits_ungoverned_under(
        REFUSE_EVERY_UNGOVERNED_PRINCIPAL,
        module,
        principal,
        role_bindings,
    )
}

fn admits_ungoverned_under(
    refuse_every: bool,
    module: &str,
    principal: &busbar_contract::auth::Principal,
    role_bindings: &crate::config::RoleBindings,
) -> bool {
    !refuse_every && (principal.roles.is_empty() || !role_bindings.contains_key(module))
}

pub mod admit;

pub mod caller_credential;
pub use caller_credential::ConsumedCredentials;

pub mod audience;

pub mod sender;

pub mod challenge;

pub mod self_keys;

pub mod exchange;

pub mod delegate;

pub mod login;
pub mod login_seal;

pub mod instances;
pub mod login_limits;

pub mod chain_run;
pub mod login_facts;
pub mod route_auth_facts;
pub mod route_chain;
pub mod upstream_binding;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/signed_instance.rs"]
pub(crate) mod signed_instance;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/open_provider_tests.rs"]
mod open_provider_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/plugin_chain_tests.rs"]
mod plugin_chain_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/chain_walk_tests.rs"]
mod chain_walk_tests;

/// A4: a data chain's responders run apart from its verifiers and stamp the answer.
#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/responder_chain_tests.rs"]
mod responder_chain_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/no_axis_tests.rs"]
mod no_axis_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/acceptance_1_5_5_tests.rs"]
mod acceptance_1_5_5_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/native_admin_permit_tests.rs"]
mod native_admin_permit_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")] // shard b: it pauses a ticket through governance's ticket_offload_tests helper
#[path = "tests/ticket_admission_policy.rs"]
mod ticket_admission_policy;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/ticket_single_path.rs"]
mod ticket_single_path;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/verified_caller_policy.rs"]
mod verified_caller_policy;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/caller_custody_tests.rs"]
mod caller_custody_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/one_authn_tests.rs"]
mod one_authn_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/admin_grant_tests.rs"]
mod admin_grant_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/sender_constraint_by_verdict.rs"]
mod sender_constraint_by_verdict;

pub mod admission_table;
pub mod core_answer;
#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
pub mod reference_plane;
pub mod route_record;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/inbound_table.rs"]
mod inbound_table;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/counted_unit_tests.rs"]
mod counted_unit_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/public_metadata_tests.rs"]
mod public_metadata_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;
    use std::time::Duration;

    fn paused() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime")
    }

    #[test]
    fn admin_admission_wait_fires_at_its_published_value() {
        assert_eq!(ADMIN_ADMISSION_WAIT, Duration::from_secs(5));
        // An admin operation's deadline is set exactly 5 s past its one monotonic reading.
        let id = crate::state::InvocationId::from_request_id(
            std::num::NonZeroU64::new(7).expect("non-zero"),
        );
        let cx = admin_call_context(id);
        assert_eq!(
            cx.deadline
                .duration_since(busbar_contract::mono_instant::instant_at(cx.mono_ns)),
            Duration::from_secs(5)
        );
        let ms = Duration::from_millis(1);
        paused().block_on(async {
            let mut held = ADMIN_ADMISSION_PERMITS
                .acquire_many(ADMIN_ADMISSION_MAX_INFLIGHT as u32)
                .await
                .expect("the admin admission budget");
            // With every permit held, a waiter is still waiting 1 ms before the 5 s pass, and is
            // refused at exactly 5 s.
            let start = tokio::time::Instant::now();
            let mut waiting = Box::pin(admin_admission_permit());
            assert!(
                tokio::time::timeout(ADMIN_ADMISSION_WAIT - ms, &mut waiting)
                    .await
                    .is_err(),
                "still waiting before 5 s"
            );
            assert!(waiting.await.is_err(), "refused once the wait passes");
            assert_eq!(start.elapsed(), Duration::from_secs(5));
            // A permit freed 1 ms before the 5 s pass admits the waiter.
            let start = tokio::time::Instant::now();
            let mut waiting = Box::pin(admin_admission_permit());
            assert!(
                tokio::time::timeout(ADMIN_ADMISSION_WAIT - ms, &mut waiting)
                    .await
                    .is_err(),
                "still waiting before 5 s"
            );
            drop(held.split(1).expect("one of the held permits"));
            let Ok(permit) = waiting.await else {
                panic!("a permit freed inside the wait admits the waiter");
            };
            assert_eq!(start.elapsed(), ADMIN_ADMISSION_WAIT - ms);
            drop(permit);
            drop(held);
        });
    }

    #[test]
    fn auth_admission_wait_fires_at_its_published_value() {
        // The data path's session and token-exchange deadline: set inline in `admit::session` and
        // `exchange` from the operation's one monotonic reading. Its value, and that it is the
        // admin door's own wait.
        assert_eq!(AUTH_ADMISSION_WAIT, Duration::from_secs(5));
        assert_eq!(AUTH_ADMISSION_WAIT, ADMIN_ADMISSION_WAIT);
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/auth_admission_wait_tests.rs"]
mod auth_admission_wait_tests;
