// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-owned authority carried to effect admission, including across detached tasks.
//! A replay claim is spent once at request admission, never again by this recheck.

use super::AdminDoor;
use crate::config::transaction::TxnError;
use crate::state::{App, AppHandle};
use axum::http::HeaderMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

// A host-admin effect may change a provider's Store without publishing a new App. Fence
// verification answers obtained before such an effect completed, including pending answers.
static COMPLETED_EFFECTS: AtomicU64 = AtomicU64::new(0);

/// Own until an admitted Store mutation finishes, including an uncertain outcome. Dropping
/// this token invalidates concurrent verification answers; it holds no mutex or permit.
#[must_use = "retain the completion token until the admitted Store mutation finishes"]
pub struct Completion(());

impl Completion {
    pub(crate) fn new() -> Self {
        Self(())
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        COMPLETED_EFFECTS.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct Context {
    pub(crate) native: Option<Arc<super::native_admin::ExecutionAdmission>>,
    pub(crate) physical: Option<Arc<crate::inbound::native::PhysicalAdminExecution>>,
    legacy: Option<Arc<LegacyContext>>,
}

struct LegacyContext {
    method: String,
    target: String,
    headers: HeaderMap,
    actor: Option<String>,
    roles: std::collections::BTreeSet<String>,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectContext").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Authority {
    pub full_operator: bool,
}

pub fn actor(door: &AdminDoor) -> Option<&str> {
    match door {
        AdminDoor::Identified(p, _) | AdminDoor::Listed(p, _, _) => Some(&p.id),
        _ => None,
    }
}

/// Named mutation verbs contribute a Full *required rung*, not full operator authority.
/// Only a whole-rung grant qualifies.
pub fn full_operator(door: &AdminDoor) -> bool {
    use busbar_contract::authz::Scope;
    match door {
        AdminDoor::Identified(_, grants) => grants.allows(Scope::Full),
        AdminDoor::Listed(_, _, list) => list.rungs.allows(Scope::Full),
        AdminDoor::Denied | AdminDoor::Rejected(_) | AdminDoor::Unavailable(_) => false,
    }
}

impl Context {
    /// Built once per admitted admin verb, off the request path
    /// (`crate::off_path::auth::keys::effect`).
    pub fn new(method: &str, target: &str, headers: HeaderMap, admitted: &AdminDoor) -> Self {
        crate::off_path::auth::keys::effect::context(method, target, headers, admitted)
    }

    pub(crate) fn legacy(
        method: &str,
        target: &str,
        headers: HeaderMap,
        admitted: &AdminDoor,
    ) -> Self {
        Self {
            native: None,
            physical: None,
            legacy: Some(Arc::new(LegacyContext {
                method: method.into(),
                target: target.into(),
                headers,
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "x2 (2A A3): one copy of the admitted door's principal id per admitted admin verb (built once per admin effect, off_path/auth/keys.rs context); the id is the admitted subject (principal_of_identity: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB) or a configured key's name"
                    )
                )]
                actor: actor(admitted).map(str::to_owned),
                roles: crate::off_path::auth::keys::effect::roles(admitted),
            })),
        }
    }

    /// Retain the already-admitted request; native effects never reconstruct its HTTP metadata.
    pub fn from_physical(
        physical: Arc<crate::inbound::native::PhysicalAdminExecution>,
    ) -> Result<Self, TxnError> {
        physical
            .check_executing()
            .map_err(|_| TxnError::Forbidden)?;
        let execution = physical.admission();
        let (lease, prepared) = execution.native().ok_or(TxnError::Forbidden)?;
        let door = execution
            .door_for(lease.generation())
            .ok_or(TxnError::Forbidden)?;
        if !super::admin_door_admits(
            &door,
            prepared.request().method(),
            prepared.request().target(),
        ) {
            return Err(TxnError::Forbidden);
        }
        Ok(Self {
            native: Some(execution.clone()),
            physical: Some(physical),
            legacy: None,
        })
    }

    pub fn request_snapshot(
        &self,
    ) -> Option<&Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>> {
        Some(self.native.as_ref()?.native()?.1.request())
    }

    pub fn attach_physical(
        &mut self,
        physical: Arc<crate::inbound::native::PhysicalAdminExecution>,
    ) -> Result<(), TxnError> {
        physical
            .check_executing()
            .map_err(|_| TxnError::Forbidden)?;
        if self
            .native
            .as_ref()
            .is_some_and(|native| !Arc::ptr_eq(native, physical.admission()))
        {
            return Err(TxnError::Forbidden);
        }
        self.attach_execution(physical.admission().clone())?;
        self.physical = Some(physical);
        Ok(())
    }

    /// Bind successful native custody to this same method, target and projected principal. A
    /// context cannot borrow another invocation's authority merely because it knows its subject.
    pub fn attach_execution(
        &mut self,
        execution: Arc<super::native_admin::ExecutionAdmission>,
    ) -> Result<(), TxnError> {
        let Some((lease, prepared)) = execution.native() else {
            return Ok(());
        };
        if let Some(prior) = &self.native {
            return if Arc::ptr_eq(prior, &execution) {
                Ok(())
            } else {
                Err(TxnError::Forbidden)
            };
        }
        let legacy = self.legacy.as_ref().ok_or(TxnError::Forbidden)?;
        if prepared.request().method() != legacy.method
            || prepared.request().target() != legacy.target
        {
            return Err(TxnError::Forbidden);
        }
        let door = execution
            .door_for(lease.generation())
            .ok_or(TxnError::Forbidden)?;
        if actor(&door) != legacy.actor.as_deref()
            || crate::off_path::auth::keys::effect::roles(&door) != legacy.roles
            || !super::admin_door_admits(&door, &legacy.method, &legacy.target)
        {
            return Err(TxnError::Forbidden);
        }
        self.native = Some(execution);
        self.legacy = None;
        Ok(())
    }

    /// The principal this admitted admin effect acts for (who asked for it), `None` when its door
    /// names none. Read off the request path, by a refusal that must say who tried (Designer 2A
    /// 15:08 binding 5).
    #[must_use]
    pub fn principal(&self) -> Option<String> {
        if let Some(execution) = &self.native {
            let door = execution.door_for(self.retained_generation()?)?;
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "x2 (2A A3): the owned answer, one copy of the admitted door's principal id, read only by a refusal that names who tried (cold); the id is the admitted subject (principal_of_identity: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB) or a configured key's name"
                )
            )]
            return actor(&door).map(str::to_owned);
        }
        self.legacy.as_ref()?.actor.clone()
    }

    fn retained_generation(&self) -> Option<&Arc<App>> {
        self.native
            .as_ref()?
            .native()
            .map(|(lease, _)| lease.generation())
    }

    pub async fn revalidate(&self, app: &App) -> Result<Authority, TxnError> {
        if let Some(physical) = &self.physical {
            physical
                .check_executing()
                .map_err(|_| TxnError::Forbidden)?;
        }
        if let Some(execution) = &self.native {
            let generation = self.retained_generation().ok_or(TxnError::Forbidden)?;
            // On the generation it was admitted on, the admission stands as admitted. Once a
            // later generation serves (a config effect queued behind a publication), it is
            // re-judged against that generation's authority: a revoked provider, credential,
            // binding or ceiling denies it before its effect, never after a committed receipt.
            // On the admitted generation itself an admin key must still stand: its revocation is a
            // Store write that publishes no generation.
            let judged = if std::ptr::eq(generation.as_ref(), app) {
                execution.retained_door(generation)
            } else {
                execution.current_door(generation, app)
            };
            let door = judged.map_err(|reason| {
                record_refused(execution, generation, reason);
                TxnError::Forbidden
            })?;
            return Ok(Authority {
                full_operator: full_operator(&door),
            });
        }
        let legacy = self.legacy.as_ref().ok_or(TxnError::Forbidden)?;
        let completed = COMPLETED_EFFECTS.load(Ordering::SeqCst);
        let (door, _) = super::judge_admin_door(
            app,
            &legacy.method,
            &legacy.target,
            &legacy.headers,
            false,
            false,
        )
        .await
        .map_err(|_| TxnError::Forbidden)?;
        if COMPLETED_EFFECTS.load(Ordering::SeqCst) != completed
            || actor(&door) != legacy.actor.as_deref()
            || crate::off_path::auth::keys::effect::roles(&door) != legacy.roles
            || !super::admin_door_admits(&door, &legacy.method, &legacy.target)
        {
            return Err(TxnError::Forbidden);
        }
        Ok(Authority {
            full_operator: full_operator(&door),
        })
    }

    pub(crate) fn survives(&self, app: &App) -> bool {
        if self
            .physical
            .as_ref()
            .is_some_and(|physical| physical.check_executing().is_err())
        {
            return false;
        }
        if let Some(execution) = &self.native {
            let Some(prior) = self.retained_generation() else {
                return false;
            };
            // Lockout checking is about the candidate's future authority, not the admitted
            // operation. Changed verifier configuration cannot reuse an old verified identity.
            let Some((_, prepared)) = execution.native() else {
                return false;
            };
            return prior.identity_providers == app.identity_providers
                && execution.door_for(app).is_some_and(|door| {
                    actor(&door) == Some(prepared.identity().subject()) && full_operator(&door)
                });
        }
        let Some(legacy) = &self.legacy else {
            return false;
        };
        let door =
            super::probe_admin_door(app, &legacy.method, &legacy.target, &legacy.headers, false);
        actor(&door) == legacy.actor.as_deref() && full_operator(&door)
    }
}

/// A native admission refused when it was re-judged before its effect is a security event: one
/// `admin.forbidden` row, outcome `rejected`, naming the principal it was admitted as, the route
/// (no query) and the reason class. No credential, header or token is written; the caller's 403
/// is the generic forbidden answer.
fn record_refused(
    execution: &super::native_admin::ExecutionAdmission,
    admitted: &App,
    reason: super::native_admin::Revoked,
) {
    let Some((_, prepared)) = execution.native() else {
        return;
    };
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "x2 (2A A5): one audit row per re-judge refusal (cold, at most once per admitted native admin effect); the resource is the received target without its query, capped before it ever reached core, so before this write: every head enters through busbar/src/root/listener_native.rs decode_head, which refuses a request target over MAX_REQUEST_TARGET_BYTES (16 KiB) for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server), so a refused oversize target is never written; the principal is the admitted subject (2A A3: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB) or the door's configured actor; the message and data name a fixed reason word"
        )
    )]
    let principal = execution
        .door_for(admitted)
        .as_ref()
        .and_then(actor)
        .map_or_else(|| prepared.identity().subject().to_owned(), str::to_owned);
    let target = prepared.request().target();
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "x2 (2A A5): one audit row per re-judge refusal (cold, at most once per admitted native admin effect); the resource is the received target without its query, capped before it ever reached core, so before this write: every head enters through busbar/src/root/listener_native.rs decode_head, which refuses a request target over MAX_REQUEST_TARGET_BYTES (16 KiB) for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server), so a refused oversize target is never written; the principal is the admitted subject (2A A3: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB) or the door's configured actor; the message and data name a fixed reason word"
        )
    )]
    let resource = target.split('?').next().unwrap_or(target).to_owned();
    let reason = reason.as_str();
    crate::audit_ring::AUDIT.record_row(crate::audit::auditlog::AuditRowInput {
        action: "admin.forbidden".into(),
        resource,
        outcome: crate::audit_ring::OUTCOME_REJECTED.into(),
        principal,
        severity: "warning".into(),
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "x2 (2A A5): one audit row per re-judge refusal (cold, at most once per admitted native admin effect); the resource is the received target without its query, capped before it ever reached core, so before this write: every head enters through busbar/src/root/listener_native.rs decode_head, which refuses a request target over MAX_REQUEST_TARGET_BYTES (16 KiB) for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server), so a refused oversize target is never written; the principal is the admitted subject (2A A3: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB) or the door's configured actor; the message and data name a fixed reason word"
            )
        )]
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_macros,
                reason = "x2 (2A A5): one audit row per re-judge refusal (cold, at most once per admitted native admin effect); the resource is the received target without its query, capped before it ever reached core, so before this write: every head enters through busbar/src/root/listener_native.rs decode_head, which refuses a request target over MAX_REQUEST_TARGET_BYTES (16 KiB) for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server), so a refused oversize target is never written; the principal is the admitted subject (2A A3: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB) or the door's configured actor; the message and data name a fixed reason word"
            )
        )]
        message: format!("admitted effect refused on re-judge: {reason}"),
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "x2 (2A A5): one audit row per re-judge refusal (cold, at most once per admitted native admin effect); the resource is the received target without its query, capped before it ever reached core, so before this write: every head enters through busbar/src/root/listener_native.rs decode_head, which refuses a request target over MAX_REQUEST_TARGET_BYTES (16 KiB) for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server), so a refused oversize target is never written; the principal is the admitted subject (2A A3: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB) or the door's configured actor; the message and data name a fixed reason word"
            )
        )]
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_macros,
                reason = "x2 (2A A5): one audit row per re-judge refusal (cold, at most once per admitted native admin effect); the resource is the received target without its query, capped before it ever reached core, so before this write: every head enters through busbar/src/root/listener_native.rs decode_head, which refuses a request target over MAX_REQUEST_TARGET_BYTES (16 KiB) for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server), so a refused oversize target is never written; the principal is the admitted subject (2A A3: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB) or the door's configured actor; the message and data name a fixed reason word"
            )
        )]
        data: crate::audit_ring::AuditData::from_json(&format!(r#"{{"reason":"{reason}"}}"#))
            .unwrap_or_default(),
        ..Default::default()
    });
}

/// Admission for a Store-only effect that cannot publish configuration. The snapshot pins
/// its Store and policy together; it does not take the config mutation lock. Call `revalidate`
/// again after any per-resource or worker queue, immediately before the first effect.
/// `start` returns the completion token that must remain owned through that effect.
///
/// Final App and completion-epoch checks fence config publication and completed host effects.
/// Earlier publication or host-effect completion refuses a stale plan/verification answer;
/// a later revocation cannot undo an admitted write. Providers are queried afresh after waits.
/// Revocation outside host effects still depends on the provider's verification consistency.
/// No host mutex is held while that provider answers.
pub struct PinnedEffect {
    app: Arc<App>,
    context: Option<Context>,
}

impl PinnedEffect {
    pub async fn admit(
        handle: &Arc<AppHandle>,
        context: Option<Context>,
    ) -> Result<Self, TxnError> {
        let effect = Self {
            app: context
                .as_ref()
                .and_then(Context::retained_generation)
                .cloned()
                .unwrap_or_else(|| handle.load()),
            context,
        };
        effect.revalidate(handle).await?;
        Ok(effect)
    }

    pub fn app(&self) -> &Arc<App> {
        &self.app
    }

    pub async fn start(&self, handle: &Arc<AppHandle>) -> Result<Completion, TxnError> {
        self.revalidate(handle).await?;
        Ok(Completion::new())
    }

    pub async fn revalidate(&self, handle: &Arc<AppHandle>) -> Result<(), TxnError> {
        if let Some(context) = self.context.as_ref().filter(|ctx| ctx.native.is_some()) {
            context.revalidate(&self.app).await?;
            return Ok(());
        }
        let completed = COMPLETED_EFFECTS.load(Ordering::SeqCst);
        if !Arc::ptr_eq(&self.app, &handle.load()) {
            return Err(TxnError::Forbidden);
        }
        if let Some(context) = &self.context {
            context.revalidate(&self.app).await?;
        }
        if !Arc::ptr_eq(&self.app, &handle.load())
            || COMPLETED_EFFECTS.load(Ordering::SeqCst) != completed
        {
            return Err(TxnError::Forbidden);
        }
        Ok(())
    }
}

tokio::task_local! { static EFFECT: Option<Context>; }

pub fn current() -> Option<Context> {
    EFFECT.try_with(Clone::clone).ok().flatten()
}

pub async fn scope<F: Future>(context: Option<Context>, future: F) -> F::Output {
    EFFECT.scope(context, future).await
}
