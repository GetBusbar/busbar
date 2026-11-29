// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native verification is preparation. Only final admin completion obtains execution custody.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::{CallCx, PortError};

use super::native_chain::NativeChain;
use crate::inbound::request_snapshot::ChargedRequestSnapshot;
use crate::off_path::auth::chain::admitted_verdict;
use crate::state::{AdmissionLease, App, AppHandle, InvocationId};

/// The configured native admin positions: one verification chain per name, and the names left unset.
pub struct NativeAdmin {
    chains: BTreeMap<String, Arc<NativeChain>>,
    unset: BTreeSet<String>,
    /// The chain an admin key's identity is prepared on: no instance and no instance policy, since
    /// the built-in `keys` position is judged by core alone (`admin_keys_arm`). `None`: no admin
    /// key is ever executed natively.
    keys: Option<Arc<NativeChain>>,
}

impl NativeAdmin {
    pub fn new(chains: BTreeMap<String, Arc<NativeChain>>, unset: BTreeSet<String>) -> Self {
        Self {
            chains,
            unset,
            keys: None,
        }
    }

    /// The chain the built-in `keys` position's identities are prepared on (see [`Self::keys`]).
    #[must_use]
    pub fn with_keys(mut self, chain: Arc<NativeChain>) -> Self {
        self.keys = Some(chain);
        self
    }

    /// Whether this authority can identify anyone at position `name`: a configured verification
    /// chain, or the built-in `keys` position when admin keys are prepared natively. An unset
    /// position answers "not mine" and identifies no one.
    pub(crate) fn identifies_at(&self, name: &str) -> bool {
        if name == crate::config::KEYS_MODULE {
            self.keys.is_some()
        } else {
            self.chains.contains_key(name)
        }
    }

    /// The prepared identity of an admin key whose token core verified for `request`. `None`
    /// when this node prepares no admin key natively.
    pub(crate) fn keys_identity(
        &self,
        cx: CallCx,
        request: Arc<ChargedRequestSnapshot>,
        core: super::native_keys::CoreKey,
    ) -> Option<Arc<PreparedIdentity>> {
        (self.keys.as_ref()).map(|chain| chain.core_identity(cx, request, core))
    }

    pub fn prepare<'a>(
        &'a self,
        name: &'a str,
        cx: CallCx,
        request: Arc<ChargedRequestSnapshot>,
    ) -> BoxFut<'a, Result<PreparedAnswer, PortError>> {
        Box::pin(async move {
            if self.unset.contains(name) {
                return Ok(PreparedAnswer::NotMine);
            }
            let chain = self.chains.get(name).ok_or(PortError::Call(
                busbar_plugin_sdk::fail::CallError::NotDeclared,
            ))?;
            chain.prepare(cx, request).await
        })
    }
}

/// What core's issuer answers for the `Authorization` credentials an admin request presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IssuedAtAdmin {
    /// The issuer issued none of them: the admin chain judges the request.
    NotIssued,
    /// One is a credential core's issuer issued, live or dead: the one 401. No admin position is
    /// asked, so no operator instance is ever handed it.
    Issued,
    /// The issuer could not answer for one: no verdict (503), never handed on instead.
    Unavailable,
}

/// The admin listener's judgement of credentials core's own issuer issued (the core-issuer design S3, as
/// `native_data::judge_by_core` judges them on data routes): such a credential is core's alone to
/// judge, and it confers no admin authority (`role_bindings.<issuer>` may hold no `admin_scope` or
/// `verbs`), so the admin chain refuses it before any of its positions, built-in or operator, is
/// asked. Each `Authorization` value is presented on its own and without any proof field, so a
/// sender-constrained grant's proof is never spent here (presented without it, it is dead, and
/// refused all the same). No proof is presented, so nothing is proven against a URL.
pub(crate) async fn issued_presented(
    issuer: &crate::issuer::seam::IssuerHandle,
    method: &str,
    headers: &axum::http::HeaderMap,
) -> IssuedAtAdmin {
    use crate::issuer::seam::{judge, IssuerVerdict, Presentation};
    for value in headers.get_all(axum::http::header::AUTHORIZATION) {
        // A value that is not text names no credential the issuer issued.
        let Ok(value) = value.to_str() else {
            continue;
        };
        let fields = [("authorization", value)];
        let presented = Presentation {
            method,
            url: "",
            fields: &fields,
        };
        match judge(issuer, presented).await {
            IssuerVerdict::NotMine => {}
            IssuerVerdict::Live(_) | IssuerVerdict::Dead => return IssuedAtAdmin::Issued,
            IssuerVerdict::Unavailable => return IssuedAtAdmin::Unavailable,
        }
    }
    IssuedAtAdmin::NotIssued
}

pub enum PreparedAnswer {
    Identity(Arc<PreparedIdentity>),
    NotMine,
    Rejected,
    Held,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionRefused;

/// The actual single replay call result; only Duplicate is a confirmed rejection.
pub enum NativeReplayClaim {
    Claimed,
    Duplicate,
    Unknown(crate::plugin_records::RecordsDenied),
    Inconsistent,
}

pub struct AdminReplayDenial {
    _lease: AdmissionLease,
    invocation: Invocation,
    _prepared: Arc<PreparedIdentity>,
}

impl AdminReplayDenial {
    pub fn matches(&self, binding: &crate::inbound::native::RequestBinding) -> bool {
        Arc::ptr_eq(binding.handle(), &self.invocation.handle)
            && Arc::ptr_eq(binding.app(), &self.invocation.selected)
            && binding.invocation() == self.invocation.id
            && binding
                .snapshot()
                .is_ok_and(|snapshot| Arc::ptr_eq(&snapshot, &self.invocation.request))
    }
}

/// Retains original preparation/operation custody without manufacturing a duplicate refusal.
pub struct AdminReplayUnknown {
    _lease: AdmissionLease,
    _invocation: Invocation,
    _prepared: Arc<PreparedIdentity>,
    _error: crate::plugin_records::RecordsDenied,
}

pub enum AdminCompletionRefused {
    Unavailable,
    ReplayDenied(Box<AdminReplayDenial>),
    ReplayUnknown(Box<AdminReplayUnknown>),
}

impl std::fmt::Debug for AdminCompletionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "AdminCompletionRefused::Unavailable",
            Self::ReplayDenied(_) => "AdminCompletionRefused::ReplayDenied",
            Self::ReplayUnknown(_) => "AdminCompletionRefused::ReplayUnknown",
        })
    }
}

/// Host-only immutable verification state: the one prepared native identity (arch lints section 3.1).
/// Neither identity projection nor STRIP certifies that every declared credential field was verified;
/// field provenance needs its own attestation.
pub use super::native_chain::PreparedNativeIdentity as PreparedIdentity;

/// Actual selected generation and host invocation, supplied at the request entry point. It is
/// never captured by the App-installed callback, which would create a generation ownership cycle.
#[derive(Clone)]
pub struct Invocation {
    pub handle: Arc<AppHandle>,
    pub selected: Arc<App>,
    pub id: InvocationId,
    pub cx: CallCx,
    pub request: Arc<ChargedRequestSnapshot>,
}

pub(super) struct Pending {
    invocation: Invocation,
    prepared: Arc<PreparedIdentity>,
    spent: AtomicBool,
}

impl Pending {
    pub(super) fn new(invocation: Invocation, prepared: Arc<PreparedIdentity>) -> Self {
        Self {
            invocation,
            prepared,
            spent: AtomicBool::new(false),
        }
    }

    pub(super) async fn complete(&self) -> Result<ExecutionAdmission, AdmissionRefused> {
        self.complete_classified()
            .await
            .map_err(|_| AdmissionRefused)
    }

    pub(super) async fn complete_classified(
        &self,
    ) -> Result<ExecutionAdmission, AdminCompletionRefused> {
        // Consume before the first await. A cancelled or failed store call cannot retry this right.
        let spent = self.spent.swap(true, Ordering::AcqRel);
        let foreign = !Arc::ptr_eq(&self.invocation.request, self.prepared.request());
        let other_id = self.invocation.cx.request_id != self.invocation.id.request_id().get();
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "one monotonic clock read per admin completion (spent once per admission), against the request deadline fixed at admission; no allocation"
            )
        )]
        let late = std::time::Instant::now() >= self.invocation.cx.deadline;
        if spent || foreign || other_id || late {
            // Diagnostic: which guard refused the native admin completion.
            tracing::warn!(
                spent,
                foreign,
                other_id,
                late,
                "native admin completion refused before admission"
            );
            return Err(AdminCompletionRefused::Unavailable);
        }
        let lease = self
            .invocation
            .handle
            .admit_current(&self.invocation.selected, self.invocation.id, |app| {
                let now = crate::store::now();
                self.prepared.authorize(now)?;
                // An admin key is re-judged as it stands now: revoked, held, expired, rotated,
                // deleted or stripped of its `admin` grant since its token verified, it is refused.
                match self.prepared.core_key() {
                    None => Ok(()),
                    Some(core) => match core.standing_in(app, now) {
                        Ok(key) if key.admin.is_some() => Ok(()),
                        _ => Err(busbar_plugin_sdk::fail::refused::R_POLICY),
                    },
                }
            })
            .map_err(|refusal| {
                // Diagnostic: a stale generation or a policy refusal of the admission.
                tracing::warn!(
                    stale = matches!(refusal, crate::state::AdmissionRefusal::StaleGeneration),
                    "native admin completion refused at admission"
                );
                AdminCompletionRefused::Unavailable
            })?;
        match self.prepared.claim_classified().await {
            NativeReplayClaim::Claimed => {}
            NativeReplayClaim::Duplicate => {
                return Err(AdminCompletionRefused::ReplayDenied(Box::new(
                    AdminReplayDenial {
                        _lease: lease,
                        invocation: self.invocation.clone(),
                        _prepared: Arc::clone(&self.prepared),
                    },
                )))
            }
            NativeReplayClaim::Unknown(error) => {
                return Err(AdminCompletionRefused::ReplayUnknown(Box::new(
                    AdminReplayUnknown {
                        _lease: lease,
                        _invocation: self.invocation.clone(),
                        _prepared: Arc::clone(&self.prepared),
                        _error: error,
                    },
                )))
            }
            NativeReplayClaim::Inconsistent => {
                // Diagnostic: the identity's replay facts are inconsistent.
                tracing::warn!("native admin completion refused: inconsistent replay claim");
                return Err(AdminCompletionRefused::Unavailable);
            }
        }
        // Publication after the lease is not cancellation of this already-admitted operation.
        Ok(ExecutionAdmission {
            native: Some((lease, Arc::clone(&self.prepared))),
            origin: Some(self.invocation.clone()),
        })
    }
}

/// Whether two definitions of one provider differ in nothing but their admin ceiling.
fn only_ceiling_moved(
    before: &crate::config::IdentityProviderCfg,
    after: &crate::config::IdentityProviderCfg,
) -> bool {
    let mut moved = before.clone();
    moved.max_admin_scope.clone_from(&after.max_admin_scope);
    moved == *after
}

/// Why an admitted native effect no longer stands when it is re-judged before its effect: the
/// reason class its refusal is audited with. It names a kind of revocation, never a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Revoked {
    /// The verifying position is no longer in `admin_chain`, no longer identifiable there, or its
    /// identity-provider definition is gone.
    ProviderRemoved,
    /// The provider's verifier is configured otherwise than when it verified (a rotated, retired or
    /// re-pointed credential).
    CredentialRotated,
    /// The admin key no longer stands with its `admin` grant: revoked, disabled, expired, rotated,
    /// deleted, stripped of the grant, or no governance state to judge it in.
    KeyNotStanding,
    /// The provider's ceiling changed (lowered or raised), or the bindings or ceiling no longer admit
    /// the original method and target.
    BindingOrCeilingChanged,
}

impl Revoked {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ProviderRemoved => "provider_removed",
            Self::CredentialRotated => "credential_rotated",
            Self::KeyNotStanding => "key_not_standing",
            Self::BindingOrCeilingChanged => "binding_or_ceiling_changed",
        }
    }
}

/// Retained by the actual execution owner through terminal effects. There is no public constructor
/// or conversion back to pending, and cloning an Arc to this value does not mint execution rights.
pub struct ExecutionAdmission {
    native: Option<(AdmissionLease, Arc<PreparedIdentity>)>,
    origin: Option<Invocation>,
}

impl ExecutionAdmission {
    pub(super) fn legacy() -> Self {
        Self {
            native: None,
            origin: None,
        }
    }
    pub fn native(&self) -> Option<(&AdmissionLease, &PreparedIdentity)> {
        self.native
            .as_ref()
            .map(|(lease, prepared)| (lease, prepared.as_ref()))
    }

    /// Lend the actual origin for the physical request's final join. Equal generation pointers
    /// cannot substitute for the originating publication owner, request id or call deadline.
    pub fn native_origin(&self) -> Option<(&Arc<AppHandle>, CallCx)> {
        self.origin
            .as_ref()
            .map(|origin| (&origin.handle, origin.cx))
    }

    pub(super) fn door_for(&self, app: &App) -> Option<super::AdminDoor> {
        let (_, prepared) = self.native()?;
        let (verdict, cap) = admitted_verdict(app, prepared);
        Some(super::admin_door_of(app, verdict, cap))
    }

    /// This admission's door re-judged under `current`, a generation published after the one it
    /// was admitted on (`admitted`). The identity verified at admission stands only while
    /// `current` still names the position that verified it, still has a chain that can identify
    /// there, and configures that provider exactly as `admitted` did (a rotated, retired or
    /// re-pointed verifier cannot vouch for an identity it did not verify); an admin key must
    /// still stand with its `admin` grant. The door is then derived from `current`'s bindings and
    /// ceilings and must still admit the original request's method and target. `Err`: refused,
    /// with the class of revocation that refused it (audited, never a credential).
    pub(super) fn current_door(
        &self,
        admitted: &App,
        current: &App,
    ) -> Result<super::AdminDoor, Revoked> {
        // A legacy admission carries no native identity to stand on; `Context` never re-judges one.
        let (_, prepared) = self.native().ok_or(Revoked::ProviderRemoved)?;
        let provider = prepared.provider();
        if !current.admin_chain.iter().any(|name| name == provider)
            || !current
                .native_admin
                .as_ref()
                .is_some_and(|native| native.identifies_at(provider))
        {
            return Err(Revoked::ProviderRemoved);
        }
        match (
            admitted.identity_providers.get(provider),
            current.identity_providers.get(provider),
        ) {
            (before, after) if before == after => {}
            (Some(_), None) => return Err(Revoked::ProviderRemoved),
            // Only the ceiling differs: the verifier is the one that verified, its cap moved.
            (Some(before), Some(after)) if only_ceiling_moved(before, after) => {
                return Err(Revoked::BindingOrCeilingChanged)
            }
            _ => return Err(Revoked::CredentialRotated),
        }
        self.key_stands(current)?;
        self.admitting_door(current)
    }

    /// This admission's door on the generation it was admitted on, once it has waited (a config
    /// effect queued behind a Store-only revocation publishes no generation): an admin key must
    /// still stand with its `admin` grant, exactly as completion required. Anything else on that
    /// generation is as admitted.
    pub(super) fn retained_door(&self, admitted: &App) -> Result<super::AdminDoor, Revoked> {
        self.key_stands(admitted)?;
        self.door_for(admitted).ok_or(Revoked::ProviderRemoved)
    }

    /// An admin key admission's key, judged as it stands now under `app`: revoked, disabled,
    /// expired, rotated, deleted or stripped of its `admin` grant refuses it.
    fn key_stands(&self, app: &App) -> Result<(), Revoked> {
        let Some((_, prepared)) = self.native() else {
            return Ok(());
        };
        match prepared.core_key() {
            None => Ok(()),
            Some(core) => match core.standing_in(app, crate::store::now()) {
                Ok(key) if key.admin.is_some() => Ok(()),
                _ => Err(Revoked::KeyNotStanding),
            },
        }
    }

    /// The door `app`'s bindings and ceilings give this admission, if it still admits the original
    /// request's method and target.
    fn admitting_door(&self, app: &App) -> Result<super::AdminDoor, Revoked> {
        let (_, prepared) = self.native().ok_or(Revoked::ProviderRemoved)?;
        let door = self.door_for(app).ok_or(Revoked::BindingOrCeilingChanged)?;
        if super::admin_door_admits(
            &door,
            prepared.request().method(),
            prepared.request().target(),
        ) {
            Ok(door)
        } else {
            Err(Revoked::BindingOrCeilingChanged)
        }
    }

    /// The original invocation this admission was completed for: its generation, request and
    /// call context. `None` for a legacy admission.
    pub(super) fn invocation(&self) -> Option<&Invocation> {
        self.origin.as_ref()
    }

    pub(super) fn who(&self) -> Option<super::AdminWho> {
        let (lease, prepared) = self.native()?;
        let (verdict, cap) = admitted_verdict(lease.generation(), prepared);
        super::admin_who_of(
            lease.generation(),
            verdict,
            cap,
            prepared.identity().expires_at_s(),
        )
    }

    pub(super) fn matches_http(
        &self,
        method: &str,
        target: &str,
        headers: &axum::http::HeaderMap,
        body: &[u8],
    ) -> bool {
        let Some((_, prepared)) = self.native() else {
            return false;
        };
        snapshot_matches_http(prepared.request(), method, target, headers, body)
    }
}

/// Validate an HTTP projection without allocating an ABI Pair view or losing empty-query presence.
/// This compares content only; execution additionally requires the exact snapshot Arc identity.
pub fn snapshot_matches_http(
    original: &ChargedRequestSnapshot,
    method: &str,
    target: &str,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> bool {
    original.method() == method
        && original.target() == target
        && original.body() == body
        && original.headers().len() == headers.len()
        && original.headers().all(|(name, _)| {
            original
                .headers()
                .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value)
                .eq(headers
                    .get_all(name)
                    .iter()
                    .map(axum::http::HeaderValue::as_bytes))
        })
}

/// Keep the exact physical owner both in the transport handoff and in the body lifetime.
/// The native bridge moves the extension into delivery custody alongside its StreamOwner.
pub fn retain_physical_response(
    mut response: axum::response::Response,
    physical: Arc<crate::inbound::native::PhysicalAdminExecution>,
) -> axum::response::Response {
    use http_body_util::BodyExt;
    response.extensions_mut().insert(physical.clone());
    let body = std::mem::replace(response.body_mut(), axum::body::Body::empty());
    *response.body_mut() = axum::body::Body::new(body.map_frame(move |frame| {
        let _retain_until_body_drop = &physical;
        frame
    }));
    response
}
