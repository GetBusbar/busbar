// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host-only grant and restrictions a nested child route runs under. Targets and limits
//! originate in host configuration.
//!
//! DESIGN-REFINE section 23: a hook definition's `hooks.<name>.child_dispatch` is core's key (never
//! part of the hook's settings) and parses into a [`Grant`]. [`check_grant`] judges it against what
//! the serving planes declare. A hook asks for its one child with the generic `need::op::CHILD`
//! step; core answers it from the [`ChildParent`] it bound to that hook call ([`serving`]): the
//! parent unit, its verified principal, the grant, the parent's cancellation and the unit's
//! [`UnitChildren`], so a second ask in the same unit answers the first child's outcome and the
//! child runs once.
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use busbar_plugin_sdk::host_side::needs::NeedErr;

use crate::host_services::{NestReply, NEST_FULL};

/// A single immutable operation binding. Payload bytes cannot change any of these fields.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub revision: u64,
    pub plane: String,
    pub operation: String,
    pub target: String,
    pub target_binding: String,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub max_children: u32,
    pub timeout_ms: u64,
    pub max_budget_micros: u64,
}
impl Grant {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.revision == 0
            || self.plane.is_empty()
            || self.operation.is_empty()
            || self.target_binding.is_empty()
            || !self.target.starts_with('/')
            || self.target.contains(['\r', '\n', '#'])
            || self.operation.contains(char::is_whitespace)
            || self.max_input_bytes == 0
            || self.max_input_bytes > 1024 * 1024
            || self.max_output_bytes == 0
            || self.max_output_bytes > 1024 * 1024
            || self.max_children != 1
            || self.timeout_ms == 0
            || self.timeout_ms > 60_000
            || self.max_budget_micros == 0
        {
            return Err("invalid hook child dispatch grant");
        }
        Ok(())
    }
}

/// What the serving planes declare for one [`Grant`], as [`check_grant`] reads it; the generation
/// that serves the planes fills it from its own tables. Core names no plane: a plane is its
/// declared root term, a route is what that plane declares, a member is what the route's walk
/// reaches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServedGrant {
    /// Whether a serving plane declared the grant's `plane` as its root term.
    pub declares_term: bool,
    /// One entry per route the plane of the grant's `plane` term declares that serves the grant's
    /// `operation` at its `target`: whether that route's walk can reach the grant's
    /// `target_binding`.
    pub routes: Vec<bool>,
}

/// THE GRANT CHECK (DESIGN-REFINE section 23): `plane` is the root term of a serving plane,
/// `operation` and `target` select exactly one route that plane declares, and `target_binding` is
/// one member that route's walk can reach. Anything else is refused, naming the hook. The hook's
/// own settings are never read.
pub fn check_grant(hook: &str, grant: &Grant, served: &ServedGrant) -> Result<(), String> {
    let at = format!("hooks.{hook}.child_dispatch");
    grant.validate().map_err(|why| format!("{at}: {why}"))?;
    if !served.declares_term {
        return Err(format!(
            "{at}.plane `{}` is the root term of no serving plane",
            grant.plane
        ));
    }
    let routes = &served.routes;
    let [reaches] = routes.as_slice() else {
        return Err(format!(
            "{at}: `{} {}` selects {} routes of plane `{}`; exactly one is required",
            grant.operation,
            grant.target,
            routes.len(),
            grant.plane
        ));
    };
    if !reaches {
        return Err(format!(
            "{at}.target_binding `{}` is no member the route `{} {}` can reach",
            grant.target_binding, grant.operation, grant.target
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct Cancellation {
    cancelled: std::sync::atomic::AtomicBool,
    wake: tokio::sync::Notify,
}
impl Cancellation {
    pub fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Release);
        self.wake.notify_waiters();
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::Acquire)
    }
    pub async fn cancelled(&self) {
        loop {
            let wake = self.wake.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            wake.await;
        }
    }
}

/// Host-only restrictions handed to the ordinary nested route.
#[derive(Debug, Clone)]
pub struct Constraints {
    pub grant: Arc<Grant>,
    pub deadline: Instant,
    pub cancellation: Arc<Cancellation>,
}

/// A child's answer: the child route's status and its whole body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildReply {
    pub status: u32,
    pub body: Arc<[u8]>,
}

/// A child's outcome: its answer, or the `need_status` its CHILD step answers.
pub type ChildOutcome = Result<ChildReply, NeedErr>;

/// The reason of a host-bound child that ran and was cut at its grant's spend cap
/// (`max_budget_micros`): it is billed what it used, and its CHILD step answers LIMIT.
pub const CHILD_OVER_CAP: &str = "native child was cut at its grant's spend cap";

/// The reason of a host-bound child that ran to its grant's deadline and was ended there: it is billed what it used, and
/// its CHILD step answers TIMEOUT.
pub const CHILD_TIMED_OUT: &str = "native child was ended at its grant's deadline";

/// The reason of a host-bound child its caller's admission could not take because of an outage or a drain: nothing was
/// opened, and its CHILD step answers UNAVAILABLE.
pub const CHILD_UNAVAILABLE: &str = "native child cannot be admitted during an outage or a drain";

/// How long before its hook's own deadline a child is ended at the latest, so that it has normally settled (its
/// concurrency slot and budget hold given back) before the request that asked goes on to ask for its own. A plane
/// session still running on a blocking worker past that keeps them until it returns.
pub const CHILD_SETTLES: std::time::Duration = std::time::Duration::from_millis(50);

/// A nested reply as a CHILD step answers it. An answer over the grant's `max_output_bytes`, or a
/// child cut at its spend cap ([`CHILD_OVER_CAP`]), is LIMIT; a child nothing served is DENIED,
/// unless the node held no room for it (UNAVAILABLE); a child that ran and whose reply could not
/// be read is UNAVAILABLE.
pub fn outcome(reply: NestReply, max_output_bytes: usize) -> ChildOutcome {
    match reply {
        NestReply::Answered { status, body, .. } => {
            if body.len() > max_output_bytes {
                Err(NeedErr::Limit)
            } else {
                Ok(ChildReply {
                    status,
                    body: body.into(),
                })
            }
        }
        NestReply::Unserved(why) if why == NEST_FULL || why == CHILD_UNAVAILABLE => {
            Err(NeedErr::Unavailable)
        }
        NestReply::Unserved(_) => Err(NeedErr::Denied),
        NestReply::Failed(why) if why == CHILD_OVER_CAP => Err(NeedErr::Limit),
        NestReply::Failed(why) if why == CHILD_TIMED_OUT => Err(NeedErr::Timeout),
        NestReply::Failed(_) => Err(NeedErr::Unavailable),
    }
}

#[derive(Debug, Default)]
enum SlotState {
    #[default]
    Idle,
    Running(Instant),
    Done(ChildOutcome),
}

/// One hook's child in one parent unit: run once, its first outcome kept for every later ask
/// (retries and failover included).
#[derive(Debug, Default)]
pub struct ChildSlot {
    state: Mutex<SlotState>,
    settled: tokio::sync::Notify,
}

/// What an ask finds in its [`ChildSlot`].
#[derive(Debug)]
pub enum Turn {
    /// This ask runs the child, under this deadline.
    Run(Instant),
    /// The child is running under this deadline: wait for its outcome.
    Wait(Instant),
    /// The child's outcome.
    Done(ChildOutcome),
}

impl ChildSlot {
    fn lock(&self) -> std::sync::MutexGuard<'_, SlotState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The first ask finds the slot idle and runs the child; `deadline` (the one clock reading of
    /// the child) is taken for it alone.
    pub fn turn(&self, deadline: impl FnOnce() -> Instant) -> Turn {
        let mut state = self.lock();
        match &*state {
            SlotState::Idle => {
                let at = deadline();
                *state = SlotState::Running(at);
                Turn::Run(at)
            }
            SlotState::Running(at) => Turn::Wait(*at),
            SlotState::Done(outcome) => Turn::Done(outcome.clone()),
        }
    }

    /// Settle the child: the first outcome stands and is returned to every caller.
    pub fn settle(&self, outcome: ChildOutcome) -> ChildOutcome {
        let kept = {
            let mut state = self.lock();
            if let SlotState::Done(kept) = &*state {
                kept.clone()
            } else {
                *state = SlotState::Done(outcome.clone());
                outcome
            }
        };
        self.settled.notify_waiters();
        kept
    }

    /// The child's outcome, once it is settled.
    pub async fn outcome(&self) -> ChildOutcome {
        loop {
            let settled = self.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            let done = match &*self.lock() {
                SlotState::Done(outcome) => Some(outcome.clone()),
                SlotState::Idle | SlotState::Running(_) => None,
            };
            if let Some(outcome) = done {
                return outcome;
            }
            settled.await;
        }
    }
}

/// The children of one parent unit, one slot per hook instance: a grant is one hook's, so one
/// hook's child answer is never handed to another hook.
#[derive(Debug, Default)]
pub struct UnitChildren {
    slots: Mutex<Vec<(Arc<str>, Arc<ChildSlot>)>>,
}

impl UnitChildren {
    /// The slot of `hook` in this unit.
    pub fn slot(&self, hook: &str) -> Arc<ChildSlot> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, slot)) = slots.iter().find(|(name, _)| **name == *hook) {
            return Arc::clone(slot);
        }
        let slot = Arc::new(ChildSlot::default());
        slots.push((Arc::from(hook), Arc::clone(&slot)));
        slot
    }
}

/// What core binds to one hook call so its CHILD step can be answered: nothing in it comes from
/// the plugin.
pub struct ChildParent {
    /// The hook instance (its configured name) the call is made to.
    pub hook: Arc<str>,
    /// The instance's `child_dispatch`; `None` = this hook may ask for no child.
    pub grant: Option<Arc<Grant>>,
    /// The parent unit.
    pub unit: u64,
    /// The parent unit's depth.
    pub depth: u32,
    /// The parent's verified principal, as core recorded it; `None` = anonymous, never served.
    pub principal: Option<Arc<busbar_contract::records::VirtualKey>>,
    /// The hooks that initiated the parent unit's ancestors.
    pub ancestry: Vec<Arc<str>>,
    /// The parent's cancellation.
    pub cancellation: Arc<Cancellation>,
    /// The parent unit's children.
    pub children: Arc<UnitChildren>,
    /// The parent unit itself: its child is run as the unit's own nested unit (its nesting cap,
    /// its money admission), [`crate::host_services::InvocationContext::nest_child`].
    pub route: crate::host_services::InvocationContext,
}

tokio::task_local! { static PARENT: Option<Arc<ChildParent>>; }

/// The parent bound to the hook call this task serves; `None` outside one.
pub fn parent() -> Option<Arc<ChildParent>> {
    PARENT.try_with(Clone::clone).ok().flatten()
}

/// Run one hook call's `future` with `parent` bound (`None`: the call serves no unit).
pub async fn serving<F: Future>(parent: Option<Arc<ChildParent>>, future: F) -> F::Output {
    PARENT.scope(parent, future).await
}
