// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use busbar_contract::records::VirtualKey;

impl GovResolve for crate::governance::GovState {
    fn resolve_by_sub(&self, sub: &str) -> Option<Arc<VirtualKey>> {
        self.lookup_by_sub(sub)
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/validate_tests.rs"]
mod validate_tests;

use std::sync::atomic::{AtomicU64, Ordering};

use super::TrustState;

static GENERATION: AtomicU64 = AtomicU64::new(1);

pub fn next_generation() -> u64 {
    GENERATION.fetch_add(1, Ordering::Relaxed)
}

/// The last trust registry generation [`next_generation`] issued (0 before the first): the
/// `core/trust` state members `generation` and `standing.snapshot_generation` (r3 §3.4). A read,
/// never an issue.
#[must_use]
pub fn live_generation() -> u64 {
    GENERATION.load(Ordering::Relaxed).saturating_sub(1)
}

pub mod reason {
    pub use crate::audit::vocab::{
        REASON_ARTIFACT_DRIFTED as ARTIFACT_DRIFTED, REASON_EGRESS_DENIED as EGRESS_DENIED,
        REASON_GENERATION_MOVED as GENERATION_MOVED, REASON_IDENTITY_NOT_LIVE as IDENTITY_NOT_LIVE,
        REASON_NOT_GRANTED as NOT_GRANTED, REASON_NOT_SERVING as NOT_SERVING,
    };
}

/// WHY A REQUEST MAY NOT PROCEED. One arm per step, in step order.
///
/// Every arm names something an operator can act on, and the arms are kept apart rather than
/// collapsed because the actions differ — see the module header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// STEP 1. The principal is not live.
    IdentityNotLive { principal: String },
    /// STEP 2. The caller's grant does not reach `kind:name`.
    NotGranted { kind: String, name: String },
    /// STEP 2. The target's standing list does not name this caller.
    EgressDenied { from: String },
    /// STEP 3. The registration is not `Approved`, so it serves nothing whatever else is true.
    NotServing {
        state: TrustState,
        reason: Option<String>,
    },
    /// STEP 3. The named capability is offered at a fingerprint nobody approved.
    ArtifactDrifted {
        capability: String,
        observed: String,
    },
    /// STEP 3. The reader could produce NO fingerprint that could match, and said why. A separate
    /// arm from [`Refusal::ArtifactDrifted`] under the same word, because the two are the same
    /// refusal to an operator and two different facts to a protocol rendering it: one has a value to
    /// show and one has a sentence.
    Unobservable {
        capability: String,
        why: &'static str,
    },
    /// STEP 4. The snapshot moved between admission and dispatch.
    GenerationMoved { admitted: u64, live: u64 },
}

impl Refusal {
    pub fn reason(&self) -> &'static str {
        match self {
            Refusal::IdentityNotLive { .. } => reason::IDENTITY_NOT_LIVE,
            Refusal::NotGranted { .. } => reason::NOT_GRANTED,
            Refusal::EgressDenied { .. } => reason::EGRESS_DENIED,
            Refusal::NotServing { .. } => reason::NOT_SERVING,
            Refusal::ArtifactDrifted { .. } | Refusal::Unobservable { .. } => {
                reason::ARTIFACT_DRIFTED
            }
            Refusal::GenerationMoved { .. } => reason::GENERATION_MOVED,
        }
    }

    pub fn step(&self) -> u8 {
        match self {
            Refusal::IdentityNotLive { .. } => 1,
            Refusal::NotGranted { .. } | Refusal::EgressDenied { .. } => 2,
            Refusal::NotServing { .. }
            | Refusal::ArtifactDrifted { .. }
            | Refusal::Unobservable { .. } => 3,
            Refusal::GenerationMoved { .. } => 4,
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::IdentityNotLive { principal } => write!(
                f,
                "`{principal}` is no longer live, so the standing decision it was admitted under no \
                 longer applies"
            ),
            Refusal::NotGranted { kind, name } => {
                write!(f, "this caller is not granted `{kind}:{name}`")
            }
            Refusal::EgressDenied { from } => write!(
                f,
                "`{from}` is not on this registration's standing egress list, so it may not reach it"
            ),
            Refusal::NotServing {
                state,
                reason: why,
            } => match why {
                Some(r) => write!(f, "the registration is {state:?} and serves nothing: {r}"),
                None => write!(
                    f,
                    "the registration is {state:?} and serves nothing; work its changes queue and \
                     re-approve it"
                ),
            },
            Refusal::ArtifactDrifted {
                capability,
                observed,
            } => write!(
                f,
                "`{capability}` is offered at {observed}, which is not what the operator approved; \
                 the call is refused until an operator re-approves it"
            ),
            Refusal::Unobservable { capability, why } => write!(
                f,
                "`{capability}` cannot be dispatched against: {why}. The call is refused until an \
                 operator works the change."
            ),
            Refusal::GenerationMoved { admitted, live } => write!(
                f,
                "the registry moved from generation {admitted} to {live} between admission and \
                 dispatch; the call is refused rather than sent against a snapshot the operator has \
                 already replaced. Retry."
            ),
        }
    }
}

/// ONE GRANT THE ASK NEEDS. Every one listed must be held; the list is conjunctive.
///
/// Two arms, because they are two different facts with two different remedies — see
/// [`reason::EGRESS_DENIED`].
#[derive(Clone, Copy, Debug)]
pub enum Grant<'a> {
    /// The CALLER's own grant over a named thing, asked of its key.
    Scope { kind: &'a str, name: &'a str },
    /// The TARGET's standing list of who may reach it. `from` must appear in `allowed`; an empty
    /// `allowed` is NOBODY, never everybody.
    Egress {
        from: &'a str,
        allowed: &'a [String],
    },
}

pub fn validate_visibility(
    principal: Option<&VirtualKey>,
    now: u64,
    grants: &[Grant<'_>],
) -> Result<(), Refusal> {
    if let Some(p) = principal {
        if !p.is_live() || !p.enabled || p.expires_at.is_some_and(|exp| now >= exp) {
            return Err(Refusal::IdentityNotLive {
                principal: p.id.clone(),
            });
        }
    }

    for grant in grants {
        match grant {
            Grant::Scope { kind, name } => {
                // The one Approve judgement ([`crate::plane_grants::grant::Grants::permits`]).
                let held = principal
                    .is_none_or(|p| crate::plane_grants::grant::Grants::of(p).permits(kind, name));
                if !held {
                    return Err(Refusal::NotGranted {
                        kind: (*kind).to_string(),
                        name: (*name).to_string(),
                    });
                }
            }
            Grant::Egress { from, allowed } => {
                if !allowed.iter().any(|s| s == from) {
                    return Err(Refusal::EgressDenied {
                        from: (*from).to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

pub trait GovResolve {
    fn resolve_by_sub(&self, sub: &str) -> Option<std::sync::Arc<VirtualKey>>;

    fn resolve_bound(
        &self,
        _module: &str,
        _principal: &busbar_contract::auth::Principal,
    ) -> Option<std::sync::Arc<VirtualKey>> {
        None
    }
}

/// A principal's standing that no longer stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lapsed {
    /// The principal is gone, disabled or expired — re-resolved, not remembered.
    Identity(Refusal),
}

/// THE RE-RESOLUTION'S VERDICT: `resolved` is what the live registry (or the live bindings)
/// answered for the principal `id`. It stands only if it is there, live, enabled and unexpired at
/// `now`; anything else is the identity lapsing, named by its id.
fn live_now(
    id: &str,
    resolved: Option<std::sync::Arc<VirtualKey>>,
    now: u64,
) -> Result<std::sync::Arc<VirtualKey>, Lapsed> {
    match resolved {
        Some(key)
            if key.is_live() && key.enabled && !key.expires_at.is_some_and(|exp| now >= exp) =>
        {
            Ok(key)
        }
        _ => Err(Lapsed::Identity(Refusal::IdentityNotLive {
            principal: id.to_string(),
        })),
    }
}

/// ONE PRINCIPAL'S STANDING NOW, asked once and held open by nobody: the re-resolution a caller
/// runs on every ask, keeping nothing between its asks. There is no lifetime to bound and no
/// snapshot to pin, so it reads no clock: `now` is the caller's own reading. A registry key is
/// re-resolved by the id it already holds (nothing is copied; the id is only spelled when it
/// lapsed); a bound key is re-run through the live bindings from its own marker.
pub fn standing_now(
    principal: &VirtualKey,
    governance: Option<&dyn GovResolve>,
    now: u64,
) -> Result<std::sync::Arc<VirtualKey>, Lapsed> {
    match crate::governance::bound_admission(principal) {
        Some((module, bound)) => live_now(
            &bound.id,
            governance.and_then(|g| g.resolve_bound(&module, &bound)),
            now,
        ),
        None => live_now(
            &principal.id,
            governance.and_then(|g| g.resolve_by_sub(&principal.id)),
            now,
        ),
    }
}
