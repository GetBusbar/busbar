// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use super::super::hooks::{Constraint, HooksRan, Restrict};
use super::super::port_serve::Drive;
use super::super::port_session::{Answer, Calls, ClientSink, Effects, Owned, SessionError, Task};
use super::super::port_upstream::{Members, UpSend};
use super::{
    call, CandidateView, Candidates, Invocation, Projection, RouteCounters, Selected, Selection,
};
use crate::host_services::{HookGrant, InvocationContext};
use busbar_plugin_sdk::kinds::hook::hook as abi;
use busbar_ports::{
    plane::{PlaneIn, UsageClass},
    FactVal, PortError,
};

pub(crate) use super::super::port_session::Buffered;

/// One request's hook stage. What a hook call or a tap may keep after the request has moved on
/// (the selection, the scope, the identity, the candidates, the quantities) is held shared, so a
/// call's worker and a tap's copy of the stage take a count of each and copy none of it.
#[derive(Clone)]
pub(crate) struct Stage {
    selected: Arc<Selected>,
    projection: Projection,
    candidates: Candidates,
    quantities: Arc<super::Quantities>,
    scope: Arc<super::super::RoutedScope>,
    protocol: Arc<str>,
    principal: Option<super::super::port_auth::Subject>,
    request_id: u64,
    context: InvocationContext,
    journal: Option<Arc<dyn super::HookJournal>>,
    unit: busbar_contract::UnitKey,
    /// The hook records of a stage that ran before its request's unit was open ([`Early`]);
    /// `None` for a stage whose unit was open before it ran, and for a request nobody keeps
    /// records for.
    early: Option<Arc<Early>>,
    /// Where this request's records go when no open unit holds them ([`Invocation::records`]).
    held: Option<Arc<super::HookRecords>>,
    /// The request opens no unit ([`InvocationContext::opens_no_unit`]): every record of its
    /// hooks goes to `held`, and none to a journal.
    no_unit: bool,
}

/// Where a hook stage stands to its request's unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum When {
    /// The request's walk is resolved and its money has not been asked
    /// (`port_admission::Pending::resolve_walk`): a hook that refuses here has spoken before any
    /// unit is opened and before anything is charged.
    BeforeMoney,
    /// The request already runs as an open unit.
    UnitOpen,
}

/// The hook records made before the request's unit is open. The journal seals a hook's record
/// under its OPEN unit and has nowhere to put one for a unit it does not hold, and a stage that
/// runs before the request's money has no open unit yet: its records wait here
/// ([`Waiting::Unit`]) and are handed to the journal, in the order they were made, when the unit
/// opens ([`Stage::unit_opened`]). A request refused before its unit opened has no unit to seal
/// them under: they are handed to the refusal's own custody instead ([`Stage::refused_unpaid`]),
/// which is what the refusal's audit record names its hook from.
struct Early(std::sync::Mutex<Waiting>);

/// Where a record of a stage that ran before its unit opened goes now.
enum Waiting {
    /// The unit is not open yet: the records wait, in the order they were made.
    Unit(Vec<busbar_kernel_audit::record::HookApplied>),
    /// The unit is open: a record goes straight to the journal.
    Open,
    /// The request was refused before its unit opened: a record goes to the refusal's custody.
    Refused,
}

impl Early {
    fn lock(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Where the records of the stage's own calls (its rewrites', its gates' and its policy's) go as
/// each call's frame is done: straight into the place [`Stage::report`] gives a record, so no list
/// of the stage's own is gathered and moved there at the end, and none is made for a request
/// nobody keeps records for. An open unit's journal is the one destination that is handed them in
/// one batch, when the stage ends ([`Ran::close`]).
struct Ran<'i> {
    invocation: &'i Invocation,
    /// The request opens no unit: every record goes to its custody ([`Invocation::records`]).
    no_unit: bool,
    /// The stage's records that wait for its unit ([`Early`]), shared with the stage.
    early: Option<Arc<Early>>,
    /// The open unit's journal's one batch: written only when the journal is where the records go.
    batch: Vec<busbar_kernel_audit::record::HookApplied>,
}

impl Extend<busbar_kernel_audit::record::HookApplied> for Ran<'_> {
    fn extend<T: IntoIterator<Item = busbar_kernel_audit::record::HookApplied>>(
        &mut self,
        records: T,
    ) {
        let held = self.invocation.records.as_deref();
        if self.no_unit {
            if let Some(held) = held {
                held.lock().extend(records);
            }
            return;
        }
        if let Some(early) = &self.early {
            match &mut *early.lock() {
                Waiting::Unit(waiting) => {
                    waiting.extend(records);
                    return;
                }
                Waiting::Refused => {
                    if let Some(held) = held {
                        held.lock().extend(records);
                    }
                    return;
                }
                Waiting::Open => {}
            }
        }
        if self.invocation.journal.is_some() {
            self.batch.extend(records);
        }
    }
}

impl Ran<'_> {
    /// The stage has ended: the journal is handed its batch, if it has one.
    fn close(self) {
        if let (Some(journal), false) = (&self.invocation.journal, self.batch.is_empty()) {
            journal.hooks_ran(&HooksRan {
                unit: self.invocation.unit,
                hooks: &self.batch,
            });
        }
    }
}

impl Stage {
    /// The stage as one hook call is shown it; `stage` is a tap's facts, absent on a request call.
    /// `grant`: a tap's authority, taken when it was fired.
    fn input<'a>(
        &'a self,
        stage: Option<&'a Arc<call::StageFacts>>,
        grant: Option<&'a HookGrant>,
    ) -> call::Input<'a> {
        call::Input {
            projection: &self.projection,
            selected: &self.selected,
            scope: &self.scope,
            protocol: &self.protocol,
            principal: self.principal.as_ref(),
            request_id: self.request_id,
            grant,
            candidates: &self.candidates,
            quantities: &self.quantities,
            stage,
            context: &self.context,
            output: None,
        }
    }
    /// The response stage, as v1.5.5 gave it: the status the client was answered and the outcome
    /// (`ok`, `failed`, or `rejected_by_gate` for a refusal a hook itself made).
    fn response_tap(&self, status: u16, gate: bool, granted: Option<&HookGrant>) {
        // No response tap is configured: no facts are made.
        if self.selected.taps.response.is_empty() {
            return;
        }
        let outcome = if gate {
            "rejected_by_gate"
        } else if (200..300).contains(&status) {
            "ok"
        } else {
            "failed"
        };
        let mut facts = call::StageFacts::new();
        facts.push((abi::S_STAGE, FactVal::U(abi::STAGE_RESPONSE)));
        facts.push((abi::S_STATUS, FactVal::U(status.into())));
        facts.push((abi::S_OUTCOME, FactVal::Text(outcome.into())));
        self.taps(&self.selected.taps.response, facts, granted);
    }
    /// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md sections 2.3, 3, 4): the unit's output gates, all at once at
    /// POINT_ROUTE with `S_STAGE = STAGE_OUTPUT`, on the output document its plane stated with the answered
    /// attempt's END (lent as CONTENT of its declared type only to a call granted `prompt: ro`). A REJECT wins,
    /// at the rejecting gate's own status (the first in priority order); only ABSTAIN allows, so a restrict, an
    /// order, a rewrite or an unknown verb refuses as a failed gate does (fail closed). A gate that fails, times out or cannot be lent the document
    /// it was granted refuses: `on_error: reject` is the only terminal an output gate may state. The response
    /// taps are told `rejected_by_gate`, and the calls' records reach the unit's journal.
    async fn screen_output(
        &self,
        output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
        route: u32,
        refusals: &dyn crate::refusal::RefusalMap,
    ) -> Result<(), SessionError> {
        let output = output.map(|(content_type, document)| call::Output {
            document: Arc::new(document),
            content_type,
        });
        let mut facts = call::StageFacts::new();
        facts.push((abi::S_STAGE, FactVal::U(abi::STAGE_OUTPUT)));
        let facts = Arc::new(facts);
        let mut input = self.input(Some(&facts), None);
        input.output = output.as_ref();
        let results = futures::future::join_all(self.selected.output.iter().map(|gate| {
            let input = &input;
            async move {
                let mut records =
                    smallvec::SmallVec::<[busbar_kernel_audit::record::HookApplied; 2]>::new();
                let result = call::chain(gate, abi::POINT_ROUTE, input, &mut records).await;
                (result, records)
            }
        }))
        .await;
        let mut ran = Vec::with_capacity(results.len());
        let mut verdict = if output.is_some() {
            Ok(())
        } else {
            Err(unavailable())
        };
        let mut rejecting = false;
        for (outcome, records) in results {
            ran.extend(records);
            if rejecting {
                continue;
            }
            match outcome {
                Ok((called, answer)) if answer.verb == abi::VERB_REJECT => {
                    crate::diag_debug!(
                        crate::diagnostics::DECISION_GATE_REJECTED,
                        hook = &*called.name,
                        member_set = &*self.scope.member_set,
                        "an output gate rejected what the upstream answered"
                    );
                    rejecting = true;
                    verdict = Err(rejected(
                        &called,
                        &answer,
                        route,
                        refusals,
                        self.selected.counters.as_deref(),
                    ));
                }
                Ok((_, answer)) if answer.verb == abi::VERB_ABSTAIN => {}
                // A restrict, an order, a rewrite or a verb this core does not know has no meaning on
                // what was already answered: the gate did not allow it, so it refuses (fail closed).
                // That is a failed gate, not a rejection: its line carries no BUSBAR-5019.
                Ok((called, answer)) => {
                    tracing::debug!(
                        hook = &*called.name,
                        verb = answer.verb,
                        "an output gate answered a verb other than reject or abstain: refused"
                    );
                    verdict = Err(unavailable());
                }
                Err(_) => verdict = Err(unavailable()),
            }
        }
        self.report(&ran);
        if let Err(SessionError::HookRefused(refusal)) = &verdict {
            self.response_tap(refusal.status, true, None);
        }
        verdict
    }
    /// The authority to tell the response taps how the request ended if its money refuses it.
    /// Taken while the request still allows its hooks, before the money is asked: a money
    /// refusal ends the request's admission, and nothing can be taken after it. `None` when no
    /// response tap is configured: nothing is taken for a stage nobody listens to.
    pub(crate) fn completion(&self) -> Option<HookGrant> {
        if self.selected.taps.response.is_empty() {
            return None;
        }
        self.context.hook_grant()
    }
    /// The request's hooks allowed it and its money then refused it at `status`: the response
    /// taps, which saw the request, are told how it ended (`failed`). v1.5.5 asked the money
    /// first and so never showed a hook such a request; now that a hook is heard before the
    /// money, a tap that saw the request stage is not left without its completion. The records
    /// of the hooks that ran go to the refusal's custody: no unit opened to hold them.
    pub(crate) fn money_refused(&self, status: u16, completion: Option<&HookGrant>) {
        self.refused_unpaid();
        if completion.is_some() {
            self.response_tap(status, false, completion);
        }
    }
    fn report(&self, hooks: &[busbar_kernel_audit::record::HookApplied]) {
        if self.no_unit {
            // No unit will ever hold them: the request's own custody does.
            if let Some(held) = &self.held {
                held.keep(hooks);
            }
            return;
        }
        if let Some(early) = &self.early {
            let mut waiting = early.lock();
            match &mut *waiting {
                Waiting::Unit(records) => {
                    records.extend_from_slice(hooks);
                    return;
                }
                Waiting::Refused => {
                    // Kept under the lock: after the records handed over at the refusal.
                    if let Some(held) = &self.held {
                        held.keep(hooks);
                    }
                    return;
                }
                Waiting::Open => {}
            }
        }
        if let Some(journal) = &self.journal {
            journal.hooks_ran(&HooksRan {
                unit: self.unit,
                hooks,
            });
        }
    }
    /// The request's unit is open: the records its hooks made before that are handed to the
    /// journal, in the order they were made, and every later one goes straight to it. The
    /// records are handed over under their lock, so a tap that finishes meanwhile is recorded
    /// after them, never before and never twice.
    pub(crate) fn unit_opened(&self) {
        let Some(early) = &self.early else {
            return;
        };
        let mut waiting = early.lock();
        let records = match std::mem::replace(&mut *waiting, Waiting::Open) {
            Waiting::Unit(records) => records,
            Waiting::Open => return,
            Waiting::Refused => {
                // A refused request opens no unit, and stays refused.
                *waiting = Waiting::Refused;
                return;
            }
        };
        if let (Some(journal), false) = (&self.journal, records.is_empty()) {
            journal.hooks_ran(&HooksRan {
                unit: self.unit,
                hooks: &records,
            });
        }
    }
    /// The request was refused before its unit opened (by one of its hooks, or by its money
    /// after its hooks ran): the records its hooks made are handed to the refusal's custody
    /// ([`Invocation::records`]), in the order they were made, and every later one (a response
    /// tap's) follows them there. They are handed over under their lock: never twice, and never
    /// to a journal that holds no unit for them. Nothing is done for a stage whose unit was
    /// open before it ran (its records are already with its journal), or once the unit opened.
    pub(crate) fn refused_unpaid(&self) {
        let Some(early) = &self.early else {
            return;
        };
        let mut waiting = early.lock();
        match std::mem::replace(&mut *waiting, Waiting::Refused) {
            Waiting::Unit(records) => {
                if let Some(held) = &self.held {
                    held.keep(&records);
                }
            }
            Waiting::Open => *waiting = Waiting::Open,
            Waiting::Refused => {}
        }
    }
    /// Every tap of one stage event shares the event's one list of facts and its one authority:
    /// `granted` when it was taken earlier, else the request's own, taken now, while the request
    /// allows its hooks. The notifications themselves run detached and may start after the
    /// request has ended. A request that allows no hook fires none, and says so in its record.
    fn taps(
        &self,
        calls: &[Arc<super::Call>],
        facts: call::StageFacts,
        granted: Option<&HookGrant>,
    ) {
        if calls.is_empty() {
            return;
        }
        let Some(grant) = granted.cloned().or_else(|| self.context.hook_grant()) else {
            for call in calls {
                self.report(&[call::record(call, None)]);
            }
            return;
        };
        let shared = (!facts.is_empty()).then(|| Arc::new(facts));
        for call in calls {
            self.tap(call, shared.clone(), grant.clone());
        }
    }
    fn tap(&self, call: &Arc<super::Call>, facts: Option<Arc<call::StageFacts>>, grant: HookGrant) {
        let mut held = self.clone();
        if facts.is_some() {
            held.projection.shape();
        }
        let call = Arc::clone(call);
        crate::hooks::taps::spawn_bounded_tap(async move {
            let input = held.input(facts.as_ref(), Some(&grant));
            let result = call::one(&call, abi::POINT_NOTIFY, &input).await;
            held.report(&[call::record(
                &call,
                result.as_ref().ok().map(|reply| &**reply),
            )]);
        });
    }
}

/// Hooks for outcomes after request enforcement. No later-stage tap receives conversation bytes.
pub(crate) struct Observed<'a> {
    pub(crate) inner: &'a dyn Effects,
    pub(crate) stage: Stage,
    responded: Owned<bool>,
    /// The request's route and the refusals it is refused with: what an output gate's REJECT is served as.
    route: u32,
    refusals: &'a dyn crate::refusal::RefusalMap,
}
impl<'a> Observed<'a> {
    pub(crate) fn new(
        inner: &'a dyn Effects,
        stage: Stage,
        route: u32,
        refusals: &'a dyn crate::refusal::RefusalMap,
    ) -> Self {
        Self {
            inner,
            stage,
            responded: Owned::new(false),
            route,
            refusals,
        }
    }
}
impl Effects for Observed<'_> {
    fn admission_owner(&self) -> Option<&Arc<super::super::port_admission::Pending>> {
        self.inner.admission_owner()
    }
    fn data(&self) -> Option<&Arc<crate::auth::native_data::NativeDataPending>> {
        self.inner.data()
    }
    fn admission(&self) -> Option<&super::super::port_admission::Pending> {
        self.inner.admission()
    }
    fn render_request(&self) -> Option<&crate::limits::process_admission::RequestLease> {
        self.inner.render_request()
    }
    fn issued_member(&self) -> Option<&str> {
        self.inner.issued_member()
    }
    fn invocation(&self) -> Option<&InvocationContext> {
        self.inner.invocation()
    }
    fn emit(&self, carrier: u64, bytes: &[u8]) {
        self.inner.emit(carrier, bytes);
    }
    fn client(&self) -> Option<&dyn ClientSink> {
        self.inner.client()
    }
    fn routing(&self, attempt: u32, member: &str, remaining: Option<usize>, failed: Option<&str>) {
        // The facts (and their copies of the member and the failure) are made only for a
        // configured routing tap.
        if !self.stage.selected.taps.routing.is_empty() {
            let mut facts = call::StageFacts::new();
            facts.push((abi::S_STAGE, FactVal::U(abi::STAGE_ROUTING)));
            facts.push((abi::S_ATTEMPT, FactVal::U(attempt.into())));
            // The attempt's member, as the generic view's fact S_STAGE_MEMBER.
            facts.push((abi::S_STAGE_MEMBER, FactVal::Text(member.into())));
            if let Some(remaining) = remaining {
                facts.push((abi::S_REMAINING_CANDIDATES, FactVal::U(remaining as u64)));
            }
            if let Some(failed) = failed {
                facts.push((abi::S_PREVIOUS_FAILURE, FactVal::Text(failed.into())));
            }
            self.stage
                .taps(&self.stage.selected.taps.routing, facts, None);
        }
        self.inner.routing(attempt, member, remaining, failed);
    }
    // Hook 3.0 retired the response stage's output-token fact (no shipped hook read it and
    // v1.5.5's response stage carried the outcome and the status only), so the stage keeps no
    // count of the usage it is shown.
    fn observed_usage(&self, usage: &super::super::usage::SessionUsage) {
        self.inner.observed_usage(usage);
    }
    fn response(&self, status: u16) {
        if !self.responded.replace(true) {
            self.stage.response_tap(status, false, None);
        }
        self.inner.response(status);
    }
    fn screens_output(&self) -> bool {
        !self.stage.selected.output.is_empty()
    }
    fn allow_unread_output(&self) -> bool {
        self.stage.selected.allow_unread_output
    }
    fn output_window(&self) -> u64 {
        self.stage
            .selected
            .output
            .iter()
            .map(|gate| gate.output_window)
            .min()
            .unwrap_or(crate::config::DEFAULT_OUTPUT_WINDOW_BYTES)
    }
    fn screen_output<'s>(
        &'s self,
        output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>>
    {
        Box::pin(async move {
            let verdict = self
                .stage
                .screen_output(output, self.route, self.refusals)
                .await;
            if verdict.is_err() {
                // The refusal's own completion was told to the response taps: the held answer is not one.
                self.responded.set(true);
            }
            verdict
        })
    }
}

/// One request's hook stage, in v1.5.5's order: each rewrite in turn (a rewrite the operator
/// granted `rw` is applied to the plane's request), the request taps, the gates at once and
/// judged in their priority order (a reject first, then every restriction, then an order), the
/// member set's routing policy when no gate ordered, the candidate taps. A hook that refuses ends the
/// stage as the caller's refusal at the hook's own status; one that fails or times out is
/// answered by its fallbacks and then by the operator's `on_error` (`weighted`: the request goes
/// on as if the hook had no opinion; `reject`: 503-class refusal; `first`: the candidates in
/// their configured order), exactly as v1.5.5 did.
///
/// `when` says where the request's unit stands. [`When::BeforeMoney`]: nothing is opened or
/// charged yet, and a refusal here leaves it so.
pub(crate) async fn enforce<K: Calls + ?Sized, M: Members, S: UpSend>(
    invocation: &Invocation,
    task: &mut Task<'_, K>,
    answers: &mut Vec<Answer>,
    req: &PlaneIn<'_>,
    drive: &mut Drive<'_, M, S>,
    effects: &dyn Effects,
    when: When,
) -> Result<Stage, SessionError> {
    let context = effects
        .invocation()
        .ok_or(SessionError::HookPrerequisite)?
        .clone();
    let mut projection = Projection::default();
    for answer in answers.iter_mut() {
        projection.absorb(answer);
    }
    // A FORWARD's walk only: an answer-first walk (wants beside an RV_ACCEPT, INTERFACE-MOVE row 25) never reaches a
    // hook stage. Validation refuses a media route that hooks reach (BUSBAR-3174) and `run_pending_session` refuses
    // one that reaches a session anyway (port_serve_money_hooks
    // `an_answer_first_walk_on_a_hooked_route_is_refused_before_any_hook_or_money`).
    let wants = answers
        .iter()
        .find_map(|answer| answer.forward.as_ref())
        .map(|forward| forward.walk().clone());
    let mut scope = super::super::RoutedScope::default();
    // Written straight into the holder the stage shares (no list is gathered and moved there).
    let mut candidates = Candidates::default();
    if let Some(wants) = &wants {
        let members = drive
            .members
            .as_deref_mut()
            .ok_or(SessionError::HookPrerequisite)?;
        scope = members
            .hook_scope(wants)
            .ok_or(SessionError::HookPrerequisite)?;
    }
    let selection = Selection {
        route: req.route,
        member_set: &scope.member_set,
        container: &scope.container,
        protocol: drive.protocol,
        principal: invocation
            .principal
            .as_ref()
            .map(super::super::port_auth::Subject::as_str),
        key: context.principal().map(AsRef::as_ref),
        request_id: req.request_id,
        now_s: invocation.now_s,
    };
    let selected = invocation
        .binder
        .select(&selection)
        .map_err(|_| SessionError::HookPrerequisite)?;
    if let Some(wants) = &wants {
        let members = drive
            .members
            .as_deref_mut()
            .ok_or(SessionError::HookPrerequisite)?;
        // Each candidate comes with its pricing lane, shared: none is looked up again. Only the
        // opt-in signals a call of this selection declares are read of it (§E, #459).
        let found =
            members.hook_candidates(wants, selected.declared_signals(), &mut |facts, lane| {
                candidates.add(CandidateView {
                    facts,
                    lane: lane.clone(),
                });
            });
        if !found {
            return Err(SessionError::HookPrerequisite);
        }
    }
    // A verified request on a route that opens no unit: its hooks run under the request itself.
    let no_unit = context.opens_no_unit();
    let mut stage = Stage {
        selected: Arc::new(selected),
        projection,
        candidates,
        quantities: Arc::default(),
        scope: Arc::new(scope),
        protocol: drive.protocol.into(),
        principal: invocation.principal.clone(),
        request_id: req.request_id,
        context,
        journal: invocation.journal.clone(),
        unit: invocation.unit,
        // Only a journal or a refusal's custody has records to keep, and only a unit that is
        // not open yet makes them wait. A request that opens no unit waits for none.
        early: (when == When::BeforeMoney
            && !no_unit
            && (invocation.journal.is_some() || invocation.records.is_some()))
        .then(|| Arc::new(Early(std::sync::Mutex::new(Waiting::Unit(Vec::new()))))),
        held: invocation.records.clone(),
        no_unit,
    };
    let mut ran = Ran {
        invocation,
        no_unit,
        early: stage.early.clone(),
        batch: Vec::new(),
    };
    // The plane-qualified lane a sum of the request's plane is judged on: the request's plane
    // instance, as its admission qualifies the member set it judges the same estimates on. No
    // admission: an unqualified lane.
    let mut lane = String::new();
    if let Some(pending) = effects.admission() {
        lane.push_str(&pending.routes().instance);
        lane.push(busbar_kernel_ledger::cost::PLANE_LANE_SEP);
    }
    let result = async {
        // A rewrite is shown the unit facts the request's own answers state; every call after
        // the rewrites is shown them again with what the rewrites restated.
        if !stage.selected.rewrites.is_empty() {
            lend_units(&mut stage, &invocation.classes, &lane);
        }
        // The stage is rewritten inside the loop, so each rewrite call is held by its own Arc.
        for at in 0..stage.selected.rewrites.len() {
            let rewrite = Arc::clone(&stage.selected.rewrites[at]);
            // One rewrite's records: its own and its fallbacks', in this rewrite's frame, where
            // what the plane made of its answer is marked before they go on to `ran`.
            let mut records =
                smallvec::SmallVec::<[busbar_kernel_audit::record::HookApplied; 2]>::new();
            let step = async {
                let input = stage.input(None, None);
                // Where in the rewrite's chain (the hook, then its fallbacks, then `on_error`)
                // the next call is asked from.
                let mut from = 0;
                // Set once a call's rewrite was one the plane could not apply (R_INVALID): a
                // later answer that neither rewrites nor refuses then falls to this rewrite's
                // `on_error`, as a failed call's chain does, rather than keeping the original.
                let mut invalid = false;
                let kept = |invalid: bool| {
                    if invalid && matches!(rewrite.on_error, crate::config::PolicyOnError::Reject) {
                        Err(unavailable())
                    } else {
                        Ok(())
                    }
                };
                loop {
                    let (called, mut answer, next) =
                        call::chain_from(&rewrite, from, abi::POINT_REWRITE, &input, &mut records)
                            .await
                            .map_err(|_| unavailable())?;
                    if answer.verb == abi::VERB_REJECT {
                        return Err(rejected(
                            &called,
                            &answer,
                            req.route,
                            drive.refusals,
                            stage.selected.counters.as_deref(),
                        ));
                    }
                    if answer.verb != abi::VERB_REWRITE || !called.prompt.can_rewrite() {
                        return kept(invalid);
                    }
                    let Some(bytes) = answer.rewrite.take() else {
                        return kept(invalid);
                    };
                    let bytes = busbar_contract::secure::SecureVec::from(bytes);
                    // F13G (Z2-35 old-key bypass): a REWRITE that is not one object of keys the plane
                    // declared rewritable never reaches the plane. It is this call's failure, as a
                    // rewrite the plane cannot apply is (below): its fallbacks, then `on_error`.
                    if !rewrite_keys_declared(&bytes, task.rewrite_keys()) {
                        rewrite_refused(&called);
                        if let Some(row) = records.last_mut() {
                            row.failed = true;
                        }
                        invalid = true;
                        from = next;
                        continue;
                    }
                    REWRITE_REFUSALS.close(&called.name, "");
                    // `chain_from` recorded the answering call last; the plane's answer decides
                    // what that record says, never the hook's request alone.
                    match task.rewrite(&bytes, effects) {
                        Ok(mut answer) => {
                            if let Some(row) = records.last_mut() {
                                row.head = busbar_kernel_audit::record::HookHead::Modify;
                            }
                            // Before the money, the request's walk is already resolved and the
                            // key's grant of it judged: a rewrite cannot restate the FORWARD
                            // onto another walk. (With the unit open the task checks the same
                            // against the admitted request.)
                            if when == When::BeforeMoney {
                                if let Some(forward) = &answer.forward {
                                    let stated = forward.walk();
                                    if !wants.as_ref().is_some_and(|resolved| {
                                        resolved.member == stated.member
                                            && resolved.upstream == stated.upstream
                                    }) {
                                        return Err(SessionError::NotDriven);
                                    }
                                }
                            }
                            stage.projection.rewritten(bytes, &mut answer);
                            answers.push(answer);
                            return Ok::<(), SessionError>(());
                        }
                        // IF 8.6: the rewrite does not fit this request and the plane kept the
                        // original. That is the answering call's failure, handled as its error
                        // or timeout is (issue #460, Aikido 1074606944): the calls after it in
                        // the chain are heard (a fallback that refuses refuses, one that
                        // abstains keeps the original), then `on_error` decides: `reject`
                        // refuses the request, so content the hook was granted to change never
                        // goes on unchanged; any other keeps the original.
                        Err(SessionError::Port(PortError::Refused {
                            code: busbar_plugin_sdk::fail::refused::R_INVALID,
                            ..
                        })) => {
                            if let Some(row) = records.last_mut() {
                                row.failed = true;
                            }
                            invalid = true;
                            from = next;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            .await;
            // The frame's records go on whatever the rewrite came to: a refusing or failing
            // rewrite's records are the refusal's own.
            ran.extend(records);
            step?;
        }
        // The quantities are worked out once, here, written into the stage's own holder (a
        // rewrite's timed-out worker that still holds the empty one keeps it: the stage then
        // takes an empty one of its own, which holds no allocation until it is written).
        let held = Arc::make_mut(&mut stage.quantities);
        super::quantities(&invocation.classes, &mut held.0);
        lend_units(&mut stage, &invocation.classes, &lane);
        stage.taps(&stage.selected.taps.request, call::StageFacts::new(), None);
        let input = stage.input(None, None);
        let gate_results = futures::future::join_all(stage.selected.gates.iter().map(|gate| {
            let input = &input;
            async move {
                // One gate's records: its own and its fallbacks', in this gate's frame.
                let mut records =
                    smallvec::SmallVec::<[busbar_kernel_audit::record::HookApplied; 2]>::new();
                let result = call::chain(gate, abi::POINT_ROUTE, input, &mut records).await;
                (result, records)
            }
        }))
        .await;
        let mut outcomes = smallvec::SmallVec::<[_; 8]>::new();
        for (outcome, records) in gate_results {
            ran.extend(records);
            outcomes.push(outcome);
        }
        let mut judged = smallvec::SmallVec::<[_; 8]>::new();
        for outcome in outcomes {
            let (called, mut answer) = outcome.map_err(|_| unavailable())?;
            normalize(&mut answer, &stage.candidates);
            if answer.verb == abi::VERB_REJECT {
                crate::diag_debug!(
                    crate::diagnostics::DECISION_GATE_REJECTED,
                    hook = &*called.name,
                    member_set = &*stage.scope.member_set,
                    "a decision gate rejected the request"
                );
                return Err(rejected(
                    &called,
                    &answer,
                    req.route,
                    drive.refusals,
                    stage.selected.counters.as_deref(),
                ));
            }
            judged.push((called, answer));
        }
        let mut constraint = Constraint::default();
        // Restrictions are reconciled before any order.
        for (called, answer) in &mut judged {
            if answer.verb == abi::VERB_RESTRICT {
                apply(
                    &mut constraint,
                    called,
                    answer,
                    req.route,
                    drive.refusals,
                    &stage.candidates,
                    stage.selected.counters.as_deref(),
                    false,
                )?;
            }
        }
        let tagged = stage
            .candidates
            .iter()
            .map(|c| (c.facts.idx, &c.facts.tags[..]));
        let narrowing = constraint
            .enforce_from(0, &tagged)
            .map_err(|_| unavailable())?;
        stage
            .candidates
            .keep_only(|c| narrowing.admits(&c.facts.tags));
        drop(narrowing);
        // The gates' restricts are judged: after the policy only the restricts decided since narrow.
        let gates_judged = constraint.restricts.len();
        for (called, answer) in &mut judged {
            if matches!(answer.verb, abi::VERB_PREFER | abi::VERB_PRIORITIZE) {
                apply(
                    &mut constraint,
                    called,
                    answer,
                    req.route,
                    drive.refusals,
                    &stage.candidates,
                    stage.selected.counters.as_deref(),
                    false,
                )?;
            }
        }
        let input = stage.input(None, None);
        if constraint.order.is_none() {
            if let Some(policy) = &stage.selected.policy {
                let (called, mut answer) = call::chain(policy, abi::POINT_ROUTE, &input, &mut ran)
                    .await
                    .map_err(|_| unavailable())?;
                normalize(&mut answer, &stage.candidates);
                unpriced(policy, answer.verb, &stage);
                apply(
                    &mut constraint,
                    &called,
                    &mut answer,
                    req.route,
                    drive.refusals,
                    &stage.candidates,
                    stage.selected.counters.as_deref(),
                    true,
                )?;
            }
        }
        let tagged = stage
            .candidates
            .iter()
            .map(|c| (c.facts.idx, &c.facts.tags[..]));
        let narrowing = constraint
            .enforce_from(gates_judged, &tagged)
            .map_err(|_| unavailable())?;
        if !constraint.restricts.is_empty() {
            stage
                .candidates
                .keep_only(|c| narrowing.admits(&c.facts.tags));
        }
        drop(narrowing);
        if !constraint.restricts.is_empty() {
            // The members the walk may pick from: the candidates the restricts left, by their
            // index in the member set, written straight into the constraint the walk is handed.
            constraint
                .keep
                .get_or_insert_with(Vec::new)
                .extend(stage.candidates.iter().map(|c| c.facts.idx));
        }
        let ordered = constraint.order.is_some() || constraint.prioritize.is_some();
        let decided = constraint.policy.clone().filter(|_| ordered);
        if let Some(wants) = &wants {
            if !drive
                .members
                .as_deref_mut()
                .is_some_and(|members| members.hook_constrain(wants, constraint))
            {
                return Err(SessionError::HookPrerequisite);
            }
        }
        if let (Some(counters), Some(decider)) = (stage.selected.counters.as_deref(), &decided) {
            counters.selected(decider);
        }
        // The facts are made only for a configured candidate tap.
        if !stage.selected.taps.candidate.is_empty() {
            let mut facts = call::StageFacts::new();
            facts.push((abi::S_STAGE, FactVal::U(abi::STAGE_CANDIDATE)));
            facts.push((
                abi::S_REMAINING_CANDIDATES,
                FactVal::U(stage.candidates.len() as u64),
            ));
            stage.taps(&stage.selected.taps.candidate, facts, None);
        }
        Ok(())
    }
    .await;
    ran.close();
    if result.is_err() {
        // Refused (or failed) before any unit opened: the records of the hooks that ran, the
        // refusing hook's among them, go to the refusal's custody. With the unit already open
        // they are with its journal and nothing is moved.
        stage.refused_unpaid();
    }
    if let Err(SessionError::HookRefused(refusal)) = &result {
        // The synthetic completion that lets an audit tap see a denial. Its authority is taken
        // here, while the refused request still allows its hooks: the caller ends the request's
        // admission as soon as this returns.
        stage.response_tap(refusal.status, true, None);
    }
    result?;
    // Request content is no longer needed by the synchronous runtime after its request taps own it. A
    // unit with an output gate keeps the end user for it (lent only to a call granted `user`).
    if stage.selected.output.is_empty() {
        stage.projection.shape();
    } else {
        stage.projection.unlend();
    }
    Ok(stage)
}

/// Lend the stage's calls the request's unit facts ([`super::lend_unit_facts`]): the unit of
/// work's estimates, the operator's expectation of each declared thing (SDK rc.2), exactly as its
/// admission reserves them (`port_serve`), the sums judged on `lane`; and what is left of each unit's
/// budgets on the selected chain.
fn lend_units(stage: &mut Stage, classes: &Arc<[UsageClass]>, lane: &str) {
    let estimates = super::super::usage::UnitEstimates::of(classes);
    super::lend_unit_facts(
        &mut stage.projection,
        &estimates,
        lane,
        &stage.selected.budget,
    );
}

/// A restricting hook's own tags, as its restrict keeps them: moved out of the answer, each
/// without surrounding space, the empty ones dropped. A tag is copied only when it has space to
/// trim off.
fn restrict_tags(mut tags: Vec<Box<str>>) -> Vec<Box<str>> {
    let mut held = 0;
    for at in 0..tags.len() {
        let tag = &mut tags[at];
        let kept = tag.trim();
        if kept.len() != tag.len() {
            *tag = Box::from(kept);
        }
        if !tag.is_empty() {
            tags.swap(held, at);
            held += 1;
        }
    }
    tags.truncate(held);
    tags
}

/// The member set policies (by `policy@member_set`) that made no choice while no member had a known routing
/// cost (BUSBAR-5050): warned once, until the policy ranks that member set again.
static UNPRICED: call::Windows = call::Windows::new();

/// The member set's policy answered `verb`. An abstention over members none of which has a known
/// routing cost opens its window (the walk is weighted round-robin); an ordering closes it.
fn unpriced(policy: &super::Call, verb: u32, stage: &Stage) {
    match verb {
        abi::VERB_ABSTAIN => {
            let priced = stage.candidates.iter().any(|candidate| {
                stage.quantities.0.iter().any(|(class, _)| {
                    stage
                        .selected
                        .cost
                        .routing_price(&candidate.lane, class)
                        .is_some()
                })
            });
            if priced {
                return;
            }
            if UNPRICED.open(policy.decider(), &stage.scope.member_set) {
                crate::diag_warn!(
                    crate::diagnostics::ROUTING_POLICY_ABSTAINED_UNPRICED,
                    policy = &**policy.decider(),
                    member_set = &*stage.scope.member_set,
                    "the member set's routing policy made no choice and no member has a known routing cost; the member set uses weighted round-robin"
                );
            }
        }
        abi::VERB_PREFER | abi::VERB_PRIORITIZE => {
            UNPRICED.close(policy.decider(), &stage.scope.member_set);
        }
        _ => {}
    }
}

fn apply(
    constraint: &mut Constraint,
    call: &super::Call,
    answer: &mut busbar_ports::hook::HookAnswer,
    route: u32,
    refusals: &dyn crate::refusal::RefusalMap,
    candidates: &[CandidateView],
    counters: Option<&RouteCounters>,
    by_policy: bool,
) -> Result<(), SessionError> {
    match answer.verb {
        abi::VERB_REJECT => {
            // Gates' rejections end the stage before any apply: this is the member set policy's.
            crate::diag_debug!(
                crate::diagnostics::ROUTING_POLICY_REJECTED,
                hook = &*call.name,
                "the member set's routing policy rejected the request"
            );
            return Err(rejected(call, answer, route, refusals, counters));
        }
        abi::VERB_RESTRICT => {
            constraint.restricts.push(Restrict {
                tags_any: restrict_tags(std::mem::take(&mut answer.restrict)),
                on_empty: call.on_empty.clone(),
                name: call.name.clone(),
                by_policy,
            });
        }
        abi::VERB_PREFER | abi::VERB_PRIORITIZE => {
            // The hook's own list, moved out of its answer and narrowed in place to the
            // candidates still held.
            let mut order = std::mem::take(&mut answer.order);
            let mut kept = 0;
            for at in 0..order.len() {
                let index = order[at];
                if candidates
                    .iter()
                    .any(|candidate| candidate.facts.idx == index as usize)
                {
                    order.swap(kept, at);
                    kept += 1;
                }
            }
            order.truncate(kept);
            if !order.is_empty() {
                if answer.verb == abi::VERB_PREFER {
                    constraint.order = Some(order);
                } else {
                    constraint.prioritize = Some(order);
                }
                constraint.policy = Some(call.decider().clone());
            } else if answer.verb == abi::VERB_PREFER {
                constraint.order = None;
            }
        }
        _ => {}
    }
    Ok(())
}

/// A VERB_REJECT: the client refusal, counted under the rejecting call's deciding name at the
/// refusal's status.
fn rejected(
    call: &super::Call,
    answer: &busbar_ports::hook::HookAnswer,
    route: u32,
    refusals: &dyn crate::refusal::RefusalMap,
    counters: Option<&RouteCounters>,
) -> SessionError {
    let refusal = refusals.for_hook(
        route,
        &call.name,
        answer.reject_status,
        answer.message.as_deref(),
    );
    if let Some(counters) = counters {
        counters.rejected(call.decider(), refusal.status);
    }
    SessionError::HookRefused(refusal)
}

fn normalize(answer: &mut busbar_ports::hook::HookAnswer, candidates: &[CandidateView]) {
    if matches!(answer.verb, abi::VERB_PREFER | abi::VERB_PRIORITIZE) {
        let mut seen = smallvec::SmallVec::<[_; 16]>::new();
        let order = &mut answer.order;
        let mut kept = 0;
        for at in 0..order.len() {
            let index = order[at];
            let valid = candidates
                .iter()
                .any(|candidate| candidate.facts.idx == index as usize)
                && !seen.contains(&index);
            if valid {
                seen.push(index);
                order.swap(kept, at);
                kept += 1;
            }
        }
        order.truncate(kept);
        if answer.order.is_empty() {
            answer.verb = abi::VERB_ABSTAIN;
        }
    }
}

/// A hook the operator made required (`on_error: reject`, or a restriction whose `on_empty` is
/// `reject`) could not decide: v1.5.5's answer, a 503 with its own words. It is core's refusal,
/// never the hook's: nothing the hook said reaches the caller. (The port map's reading of an
/// unavailable backend is 502, which is an upstream's failure and not this.)
fn unavailable() -> SessionError {
    SessionError::HookRefused(crate::refusal::ClientRefusal {
        status: 503,
        code: busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
        text: std::borrow::Cow::Borrowed(
            "A required gate could not complete. Please retry shortly.",
        ),
    })
}

/// The rewriting hooks whose REWRITE core refused for a key their plane did not declare (BUSBAR-6021):
/// warned once per hook until one of its REWRITEs passes again, at debug in between.
static REWRITE_REFUSALS: call::Windows = call::Windows::new();

/// F13G (SECURITY, Z2-35 old-key bypass): whether a hook's REWRITE `body` is one JSON object (only
/// whitespace around it) whose every top-level key is one the plane declared rewritable (D_REWRITE_KEY,
/// decided at load). Core reads no word of a key: it compares each with the plane's own list. A key
/// written without escapes is compared in place, so a well-formed REWRITE costs no allocation. A plane
/// that declared none takes no REWRITE (fail closed).
pub(super) fn rewrite_keys_declared(body: &[u8], declared: &[Box<str>]) -> bool {
    if declared.is_empty() {
        return false;
    }
    let mut all = true;
    let Some((_, close)) = busbar_contract::spans::scan(body, 0, |member| {
        all = all && declared.iter().any(|key| member.is(key));
    }) else {
        return false;
    };
    all && body.get(close + 1..).is_some_and(|rest| {
        rest.iter()
            .all(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    })
}

/// A REWRITE core refused before the plane (BUSBAR-6021): counted every time, logged with the hook's
/// name (never the body) once per hook's fault window, at debug after that.
fn rewrite_refused(hook: &super::Call) {
    use crate::diagnostics::HOOK_REWRITE_UNDECLARED_KEY;
    metrics::counter!(crate::snapshot::HOOK_REWRITE_REFUSED_TOTAL).increment(1);
    let hook = &*hook.name;
    if REWRITE_REFUSALS.open(hook, "") {
        crate::diag_warn!(
            HOOK_REWRITE_UNDECLARED_KEY,
            hook,
            "a hook's REWRITE names a key its plane did not declare: refused before the plane; the hook's fallbacks and on_error decide"
        );
    } else {
        crate::diag_debug!(
            HOOK_REWRITE_UNDECLARED_KEY,
            hook,
            "a hook's REWRITE names a key its plane did not declare: refused before the plane; the hook's fallbacks and on_error decide"
        );
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod tests {
    use super::restrict_tags;

    /// A hook's record is sealed under its request's OPEN unit. A stage that runs before the
    /// request's money has no open unit yet: its records wait and reach the journal, in the
    /// order they were made, when the unit opens, once; a tap's copy of the stage shares the
    /// wait. A stage whose unit was open before it ran records at once, as it always did.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn records_made_before_the_unit_opens_reach_the_journal_when_it_opens_and_not_before() {
        use super::{Early, Stage, Waiting};
        use crate::plane_driver::hooks::{HookJournal, HooksRan};
        use crate::plane_driver::port_hooks::tests::Fixture;
        use crate::plane_driver::port_hooks::HookRecords;
        use crate::plane_driver::port_hooks::{Candidates, Projection};
        use busbar_kernel_audit::record::{HookApplied, HookHead};
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Kept(Mutex<Vec<(u64, String)>>);
        impl HookJournal for Kept {
            fn hooks_ran(&self, record: &HooksRan<'_>) {
                self.0.lock().unwrap().extend(
                    record
                        .hooks
                        .iter()
                        .map(|hook| (record.unit.get(), hook.hook.as_str().to_owned())),
                );
            }
        }
        let fixture = Fixture::new();
        let row = |name: &str| HookApplied {
            hook: busbar_contract::kept::Text::from(Arc::<str>::from(name)),
            head: HookHead::Pass,
            failed: false,
        };
        let held = Arc::new(HookRecords::default());
        let stage = |journal: &Arc<Kept>, before_money: bool| Stage {
            selected: Arc::new(fixture.selected.clone()),
            projection: Projection::default(),
            candidates: Candidates::new(Vec::new()),
            quantities: Arc::default(),
            scope: Arc::default(),
            protocol: Arc::from("test"),
            principal: None,
            request_id: 7,
            context: fixture.context.clone(),
            journal: Some(journal.clone()),
            unit: busbar_contract::UnitKey::new(7),
            early: before_money.then(|| Arc::new(Early(Mutex::new(Waiting::Unit(Vec::new()))))),
            held: Some(held.clone()),
            no_unit: false,
        };
        let seen = |journal: &Kept| {
            journal
                .0
                .lock()
                .unwrap()
                .iter()
                .map(|(unit, name)| format!("{unit}:{name}"))
                .collect::<Vec<_>>()
        };

        let journal = Arc::new(Kept::default());
        let early = stage(&journal, true);
        let tap = early.clone();
        early.report(&[row("gate")]);
        tap.report(&[row("request-tap")]);
        assert!(
            seen(&journal).is_empty(),
            "no unit is open: nothing is sealed under one"
        );
        early.unit_opened();
        assert_eq!(seen(&journal), ["7:gate", "7:request-tap"]);
        tap.report(&[row("response-tap")]);
        early.unit_opened();
        assert_eq!(
            seen(&journal),
            ["7:gate", "7:request-tap", "7:response-tap"],
            "after the unit opens a record goes straight to the journal, once"
        );

        let journal = Arc::new(Kept::default());
        let open = stage(&journal, false);
        open.report(&[row("gate")]);
        assert_eq!(seen(&journal), ["7:gate"]);
        open.unit_opened();
        assert_eq!(seen(&journal), ["7:gate"]);
        // A refusal after the unit opened moves nothing: its records are with its journal.
        open.refused_unpaid();
        assert!(held.rows().is_empty());

        // Refused before its unit opened: the records go to the refusal's custody, in the order
        // they were made, once; a later tap's record follows them there, and no journal is
        // handed a record for a unit it never held, even if the unit were then called open.
        let journal = Arc::new(Kept::default());
        let refused = stage(&journal, true);
        let tap = refused.clone();
        refused.report(&[row("first"), row("gate")]);
        refused.refused_unpaid();
        refused.refused_unpaid();
        tap.report(&[row("response-tap")]);
        refused.unit_opened();
        tap.report(&[row("late")]);
        assert!(seen(&journal).is_empty(), "no unit held these records");
        let names: Vec<String> = held
            .take()
            .iter()
            .map(|row| row.hook.as_str().to_owned())
            .collect();
        assert_eq!(names, ["first", "gate", "response-tap", "late"]);
        assert!(held.take().is_empty(), "taken once");

        // A request that opens no unit: every record goes to its custody, none to a journal.
        let journal = Arc::new(Kept::default());
        let mut unbilled = stage(&journal, false);
        unbilled.no_unit = true;
        unbilled.report(&[row("gate")]);
        unbilled.unit_opened();
        assert!(seen(&journal).is_empty());
        assert_eq!(held.rows().len(), 1);
    }

    /// ARCH-E13 (the generic hook view, docs/plugin-interface-1.6-growth.md "Hook (kind 4)"): a
    /// routing tap is told the attempt's member as S_STAGE_MEMBER, the fact the shipped hooks read
    /// (hook-webrequest's `stage.member`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_routing_tap_is_told_the_attempts_member() {
        use super::{Observed, Stage};
        use crate::config::{PromptAccess, UserAccess};
        use crate::plane_driver::port_hooks::tests::{configured, Fixture};
        use crate::plane_driver::port_hooks::{Candidates, Projection};
        use crate::plane_driver::port_session::Effects;
        use busbar_plugin_sdk::kinds::hook::hook as abi;
        use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
        use busbar_ports::{CallCx, FactRef, FactVal};
        use std::sync::Arc;

        struct Tap(tokio::sync::mpsc::UnboundedSender<Vec<(u32, FactVal)>>);
        impl HookPort for Tap {
            fn points(&self) -> u32 {
                1 << abi::POINT_NOTIFY
            }
            fn facts(&self) -> u64 {
                0
            }
            fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
                let _ = self.0.send(
                    view.signals
                        .iter()
                        .map(|(key, value)| {
                            let value = match value {
                                FactRef::U(n) => FactVal::U(*n),
                                FactRef::Text(text) => FactVal::Text((*text).into()),
                            };
                            (*key, value)
                        })
                        .collect(),
                );
                HookCall::Done(Ok(HookAnswer {
                    verb: abi::VERB_ABSTAIN,
                    reject_status: None,
                    order: Vec::new(),
                    restrict: Vec::new(),
                    message: None,
                    rewrite: None,
                }))
            }
        }
        struct Quiet;
        impl Effects for Quiet {
            fn emit(&self, _: u64, _: &[u8]) {}
        }

        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        let fixture = Fixture::new();
        let mut selected = fixture.selected.clone();
        selected.taps.routing = Arc::from([configured(
            Arc::new(Tap(sent)),
            PromptAccess::No,
            UserAccess::No,
        )]);
        let stage = Stage {
            selected: Arc::new(selected),
            projection: Projection::default(),
            candidates: Candidates::new(Vec::new()),
            quantities: Arc::default(),
            scope: Arc::default(),
            protocol: Arc::from("test"),
            principal: None,
            request_id: 7,
            context: fixture.context.clone(),
            journal: None,
            unit: busbar_contract::UnitKey::new(7),
            early: None,
            held: None,
            no_unit: false,
        };
        let quiet = Quiet;
        let refusals = crate::refusal::CoreRefusals::new();
        Observed::new(&quiet, stage, 7, &refusals).routing(
            1,
            "member-a",
            Some(2),
            Some("upstream_5xx"),
        );
        let signals = tokio::time::timeout(std::time::Duration::from_secs(1), received.recv())
            .await
            .expect("the routing tap fires")
            .unwrap();
        assert!(signals.contains(&(abi::S_STAGE, FactVal::U(abi::STAGE_ROUTING))));
        assert!(
            signals.contains(&(abi::S_STAGE_MEMBER, FactVal::Text("member-a".into()))),
            "the routing tap names the attempt's member: {signals:?}"
        );
    }

    /// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md sections 2.3, 3, 4, 5): a unit whose selection holds output gates
    /// holds its answer and runs them all at POINT_ROUTE with `S_STAGE = STAGE_OUTPUT` on the output document its
    /// plane stated, lent as CONTENT of its declared type only to a call granted `prompt: ro`. A REJECT wins at
    /// the gate's status; a gate granted the content that cannot be lent it (the plane stated none) refuses. A
    /// unit without an output gate holds nothing and calls no gate.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn output_gates_screen_the_answered_output_and_a_reject_wins() {
        use super::{Observed, Stage};
        use crate::config::{PromptAccess, UserAccess};
        use crate::plane_driver::port_hooks::tests::{configured, Fixture};
        use crate::plane_driver::port_hooks::{Candidates, Projection};
        use crate::plane_driver::port_session::{Effects, SessionError};
        use busbar_plugin_sdk::kinds::hook::hook as abi;
        use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
        use busbar_ports::{CallCx, FactRef};
        use std::sync::{Arc, Mutex};

        type Seen = Mutex<Vec<(Option<u64>, Option<Vec<u8>>, Option<String>)>>;
        /// A gate that keeps what it was shown (S_STAGE, the content and its type) and answers `verb`.
        struct Gate(u32, Arc<Seen>);
        impl HookPort for Gate {
            fn points(&self) -> u32 {
                1 << abi::POINT_ROUTE
            }
            fn facts(&self) -> u64 {
                abi::FB_WANTS_CONTENT
            }
            fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
                let stage = view.signals.iter().find_map(|(key, value)| match value {
                    FactRef::U(n) if *key == abi::S_STAGE => Some(*n),
                    _ => None,
                });
                self.1.lock().unwrap().push((
                    stage,
                    view.conversation.map(<[u8]>::to_vec),
                    view.content_type.map(str::to_owned),
                ));
                HookCall::Done(Ok(HookAnswer {
                    verb: self.0,
                    reject_status: Some(451),
                    order: Vec::new(),
                    restrict: Vec::new(),
                    message: None,
                    rewrite: None,
                }))
            }
        }
        struct Quiet;
        impl Effects for Quiet {
            fn emit(&self, _: u64, _: &[u8]) {}
        }
        let fixture = Fixture::new();
        let stage = |output: Vec<Arc<super::super::Call>>| {
            let mut selected = fixture.selected.clone();
            selected.output = output.into();
            Stage {
                selected: Arc::new(selected),
                projection: Projection::default(),
                candidates: Candidates::new(Vec::new()),
                quantities: Arc::default(),
                scope: Arc::default(),
                protocol: Arc::from("test"),
                principal: None,
                request_id: 7,
                context: fixture.context.clone(),
                journal: None,
                unit: busbar_contract::UnitKey::new(7),
                early: None,
                held: None,
                no_unit: false,
            }
        };
        let document = || {
            Some((
                Arc::<str>::from("chat1.out"),
                busbar_contract::secure::SecureVec::from(&b"{\"text\":\"hi\"}"[..]),
            ))
        };
        let quiet = Quiet;
        let refusals = crate::refusal::CoreRefusals::new();

        // Zero cost: no output gate, nothing held, nothing called.
        let bare = Observed::new(&quiet, stage(Vec::new()), 7, &refusals);
        assert!(!bare.screens_output());

        let allowed = Arc::new(Seen::default());
        let rejected = Arc::new(Seen::default());
        let allow = configured(
            Arc::new(Gate(abi::VERB_ABSTAIN, allowed.clone())),
            PromptAccess::Ro,
            UserAccess::No,
        );
        let reject = configured(
            Arc::new(Gate(abi::VERB_REJECT, rejected.clone())),
            PromptAccess::No,
            UserAccess::No,
        );
        let screening = Observed::new(&quiet, stage(vec![allow.clone()]), 7, &refusals);
        assert!(
            screening.screens_output(),
            "an output gate holds the answer"
        );
        screening
            .screen_output(document())
            .await
            .expect("every output gate allowed");
        let output = Some(abi::STAGE_OUTPUT);
        assert_eq!(
            *allowed.lock().unwrap(),
            [(
                output,
                Some(b"{\"text\":\"hi\"}".to_vec()),
                Some("chat1.out".to_owned())
            )],
            "a gate granted the content is lent the output document, typed"
        );

        allowed.lock().unwrap().clear();
        let both = Observed::new(&quiet, stage(vec![allow.clone(), reject]), 7, &refusals);
        let Err(SessionError::HookRefused(refusal)) = both.screen_output(document()).await else {
            panic!("a REJECT refuses the held answer");
        };
        assert_eq!(refusal.status, 451);
        assert_eq!(allowed.lock().unwrap().len(), 1, "every gate ran");
        assert_eq!(
            *rejected.lock().unwrap(),
            [(output, None, None)],
            "a gate not granted the content sees the shape only"
        );

        // The plane stated no output document: a gate granted it cannot decide, and refuses.
        allowed.lock().unwrap().clear();
        let unstated = Observed::new(&quiet, stage(vec![allow]), 7, &refusals);
        assert!(matches!(
            unstated.screen_output(None).await,
            Err(SessionError::HookRefused(refusal)) if refusal.status == 503
        ));
        assert!(
            allowed.lock().unwrap().is_empty(),
            "nothing reached the hook"
        );
        let shape_only = configured(
            Arc::new(Gate(abi::VERB_ABSTAIN, allowed.clone())),
            PromptAccess::No,
            UserAccess::No,
        );
        let missing = Observed::new(&quiet, stage(vec![shape_only]), 7, &refusals);
        assert!(matches!(
            missing.screen_output(None).await,
            Err(SessionError::HookRefused(refusal)) if refusal.status == 503
        ));
    }

    /// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md sections 2.3, 4): on what was already answered only ABSTAIN allows.
    /// A restrict, a prefer, a prioritize, a rewrite or a verb this core does not know has no meaning there: the
    /// gate did not allow the output, so it refuses as a failed gate does (fail closed, 503).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_output_gate_answering_any_verb_but_abstain_or_reject_refuses() {
        use super::{Observed, Stage};
        use crate::config::{PromptAccess, UserAccess};
        use crate::plane_driver::port_hooks::tests::{configured, Fixture};
        use crate::plane_driver::port_hooks::{Candidates, Projection};
        use crate::plane_driver::port_session::{Effects, SessionError};
        use busbar_plugin_sdk::kinds::hook::hook as abi;
        use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
        use busbar_ports::CallCx;
        use std::sync::Arc;

        /// A gate that answers `verb` with nothing else stated.
        struct Gate(u32);
        impl HookPort for Gate {
            fn points(&self) -> u32 {
                1 << abi::POINT_ROUTE
            }
            fn facts(&self) -> u64 {
                abi::FB_WANTS_CONTENT
            }
            fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
                HookCall::Done(Ok(HookAnswer {
                    verb: self.0,
                    reject_status: None,
                    order: Vec::new(),
                    restrict: Vec::new(),
                    message: None,
                    rewrite: None,
                }))
            }
        }
        struct Quiet;
        impl Effects for Quiet {
            fn emit(&self, _: u64, _: &[u8]) {}
        }
        let fixture = Fixture::new();
        let quiet = Quiet;
        let refusals = crate::refusal::CoreRefusals::new();
        for verb in [
            abi::VERB_PREFER,
            abi::VERB_PRIORITIZE,
            abi::VERB_RESTRICT,
            abi::VERB_REWRITE,
            99,
        ] {
            let mut selected = fixture.selected.clone();
            selected.output = vec![configured(
                Arc::new(Gate(verb)),
                PromptAccess::Ro,
                UserAccess::No,
            )]
            .into();
            let stage = Stage {
                selected: Arc::new(selected),
                projection: Projection::default(),
                candidates: Candidates::new(Vec::new()),
                quantities: Arc::default(),
                scope: Arc::default(),
                protocol: Arc::from("test"),
                principal: None,
                request_id: 7,
                context: fixture.context.clone(),
                journal: None,
                unit: busbar_contract::UnitKey::new(7),
                early: None,
                held: None,
                no_unit: false,
            };
            let screening = Observed::new(&quiet, stage, 7, &refusals);
            let screened = screening
                .screen_output(Some((
                    Arc::<str>::from("chat1.out"),
                    busbar_contract::secure::SecureVec::from(&b"{\"text\":\"hi\"}"[..]),
                )))
                .await;
            assert!(
                matches!(
                    &screened,
                    Err(SessionError::HookRefused(refusal)) if refusal.status == 503
                ),
                "verb {verb}: only ABSTAIN allows an answered output: {screened:?}"
            );
        }
    }

    /// BUSBAR-5019 is "a decision gate rejected the request". An output gate answering a verb other than
    /// reject or abstain did not reject: its answer is refused as a failed gate (503), and its line never
    /// carries 5019. The gate that does reject still logs 5019.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_an_output_gates_reject_logs_busbar_5019() {
        use super::{Observed, Stage};
        use crate::config::{PromptAccess, UserAccess};
        use crate::plane_driver::port_hooks::tests::{configured, Fixture};
        use crate::plane_driver::port_hooks::{Candidates, Projection};
        use crate::plane_driver::port_session::Effects;
        use busbar_plugin_sdk::kinds::hook::hook as abi;
        use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
        use busbar_ports::CallCx;
        use std::sync::{Arc, Mutex};
        use tracing::instrument::WithSubscriber as _;

        struct Gate(u32);
        impl HookPort for Gate {
            fn points(&self) -> u32 {
                1 << abi::POINT_ROUTE
            }
            fn facts(&self) -> u64 {
                abi::FB_WANTS_CONTENT
            }
            fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
                HookCall::Done(Ok(HookAnswer {
                    verb: self.0,
                    reject_status: Some(451),
                    order: Vec::new(),
                    restrict: Vec::new(),
                    message: None,
                    rewrite: None,
                }))
            }
        }
        struct Quiet;
        impl Effects for Quiet {
            fn emit(&self, _: u64, _: &[u8]) {}
        }
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let fixture = Fixture::new();
        let quiet = Quiet;
        let refusals = crate::refusal::CoreRefusals::new();
        let code = crate::diagnostics::DECISION_GATE_REJECTED
            .banner()
            .to_string();
        for (verb, rejects) in [
            (abi::VERB_REJECT, true),
            (abi::VERB_PREFER, false),
            (abi::VERB_RESTRICT, false),
            (abi::VERB_REWRITE, false),
            (99, false),
        ] {
            let mut selected = fixture.selected.clone();
            selected.output = vec![configured(
                Arc::new(Gate(verb)),
                PromptAccess::Ro,
                UserAccess::No,
            )]
            .into();
            let stage = Stage {
                selected: Arc::new(selected),
                projection: Projection::default(),
                candidates: Candidates::new(Vec::new()),
                quantities: Arc::default(),
                scope: Arc::default(),
                protocol: Arc::from("test"),
                principal: None,
                request_id: 7,
                context: fixture.context.clone(),
                journal: None,
                unit: busbar_contract::UnitKey::new(7),
                early: None,
                held: None,
                no_unit: false,
            };
            let lines = Lines::default();
            let writer = lines.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .without_time()
                .finish();
            let screening = Observed::new(&quiet, stage, 7, &refusals);
            let screened = screening
                .screen_output(Some((
                    Arc::<str>::from("chat1.out"),
                    busbar_contract::secure::SecureVec::from(&b"{\"text\":\"hi\"}"[..]),
                )))
                .with_subscriber(subscriber)
                .await;
            assert!(screened.is_err(), "verb {verb}: the output is refused");
            let logged = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
            assert_eq!(
                logged.contains(&code),
                rejects,
                "verb {verb}: {code} is logged only for a gate that rejected; got:\n{logged}"
            );
        }
    }

    #[test]
    fn a_restricts_tags_are_the_hooks_own_trimmed_with_the_empty_ones_dropped() {
        let tags: Vec<Box<str>> = vec![
            " baa ".into(),
            "".into(),
            "gpu".into(),
            "   ".into(),
            "\teu\n".into(),
        ];
        let untouched = tags[2].as_ptr();
        let kept = restrict_tags(tags);
        assert_eq!(
            kept,
            vec![Box::<str>::from("baa"), "gpu".into(), "eu".into()]
        );
        assert_eq!(
            kept[1].as_ptr(),
            untouched,
            "a tag with nothing to trim is moved, never copied"
        );
    }

    /// ci/owed/cut-root SECURITY-OWED `a_global_gate_refuses_a_decisions_request_before_its_dial`
    /// and MONEY-OWED `a_screened_veto_through_the_node_admits_nothing`, the decision half: a
    /// gate hook's REJECT ends the stage as the caller's refusal (`SessionError::HookRefused`,
    /// which the port serves as a refusal and never as a dial: `port.rs`, `Served::Refused`). The
    /// refusal is core's policy refusal at the hook's own status when that is a client status,
    /// and 403 otherwise: a hook cannot make core answer success, a redirect or a server fault.
    /// Its message reaches the caller only when the operator exposed that hook by name.
    #[test]
    fn a_rejecting_gate_ends_the_stage_as_the_callers_policy_refusal() {
        use super::rejected;
        use crate::config::{PromptAccess, UserAccess};
        use crate::plane_driver::port_session::SessionError;
        use crate::refusal::CoreRefusals;
        use busbar_plugin_sdk::fail::refused::R_POLICY;
        use busbar_plugin_sdk::kinds::hook::hook as abi;
        use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
        use std::sync::Arc;

        struct Silent;
        impl HookPort for Silent {
            fn points(&self) -> u32 {
                1 << abi::POINT_ROUTE
            }
            fn facts(&self) -> u64 {
                0
            }
            fn on<'a>(
                &'a self,
                _: busbar_ports::CallCx,
                _: u32,
                _: &'a HookView<'a>,
            ) -> HookCall<'a> {
                unreachable!("the refusal is built from the answer; the hook is not called again")
            }
        }
        let call = crate::plane_driver::port_hooks::tests::configured(
            Arc::new(Silent),
            PromptAccess::No,
            UserAccess::No,
        );
        let refusals = CoreRefusals::new();
        let reject = |status: Option<u16>| HookAnswer {
            verb: abi::VERB_REJECT,
            reject_status: status,
            order: Vec::new(),
            restrict: Vec::new(),
            message: Some("the hook's own words".into()),
            rewrite: None,
        };
        for (asked, served) in [
            (Some(409), 409),
            (Some(403), 403),
            (Some(451), 451),
            (None, 403),
            (Some(200), 403),
            (Some(302), 403),
            (Some(500), 403),
            (Some(599), 403),
        ] {
            let SessionError::HookRefused(refusal) =
                rejected(&call, &reject(asked), 7, &refusals, None)
            else {
                panic!("a REJECT is the caller's refusal (asked {asked:?})");
            };
            assert_eq!(refusal.status, served, "asked {asked:?}");
            assert_eq!(refusal.code, R_POLICY, "asked {asked:?}");
            assert_eq!(
                refusal.text, "the request was refused by policy",
                "a hook the operator did not expose adds nothing to core's text (asked {asked:?})"
            );
        }
    }

    /// F13G (Z2-35 old-key bypass): a REWRITE reaches the plane only as one JSON object, whitespace around it
    /// only, whose every top-level key the plane declared (escapes read as the key they spell); a plane that
    /// declared none takes none.
    #[test]
    fn a_rewrite_reaches_the_plane_only_with_declared_top_level_keys() {
        use super::rewrite_keys_declared;
        let declared: Vec<Box<str>> = vec!["messages".into(), "system".into()];
        for ok in [
            &br#"{"messages":[]}"#[..],
            br#" {"system":"s","messages":[{"role":"user","content":"x"}]} "#,
            br#"{"messages":[{"tools":[]}]}"#,
            br#"{"\u006dessages":[]}"#,
            b"{}",
        ] {
            assert!(
                rewrite_keys_declared(ok, &declared),
                "{}",
                String::from_utf8_lossy(ok)
            );
        }
        for bad in [
            &br#"{"messages":[],"tools":[]}"#[..],
            br#"{"tools":[]}"#,
            br#"{"\u0074ools":[]}"#,
            br#"{"Messages":[]}"#,
            br#"["messages"]"#,
            br#""messages""#,
            br#"{"messages":[]} x"#,
            br#"{"messages":[]}{"tools":[]}"#,
            br#"{"messages":[]"#,
            b"",
            b"not json",
        ] {
            assert!(
                !rewrite_keys_declared(bad, &declared),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(!rewrite_keys_declared(br#"{"messages":[]}"#, &[]));
        assert!(!rewrite_keys_declared(b"{}", &[]));
    }

    /// 1.6.0 (BUSBAR-5050): a pool whose routing policy makes no choice while no member has a known
    /// routing cost logs BUSBAR-5050 once per policy and pool; a priced pool never logs it, and a
    /// policy that ranks the pool again re-arms the warning.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_abstaining_policy_over_unpriced_members_warns_5050_once_per_policy_and_pool() {
        use super::super::tests::{configured, Fixture};
        use super::super::{CandidateFacts, CandidateView, Candidates, Projection, Quantities};
        use super::{unpriced, Stage};
        use crate::config::{PromptAccess, UserAccess};
        use busbar_plugin_sdk::kinds::hook::hook as abi;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::layer::SubscriberExt as _;

        struct Idle;
        impl busbar_ports::hook::HookPort for Idle {
            fn points(&self) -> u32 {
                1 << abi::POINT_ROUTE
            }
            fn facts(&self) -> u64 {
                0
            }
            fn on<'a>(
                &'a self,
                _: busbar_ports::CallCx,
                _: u32,
                _: &'a busbar_ports::hook::HookView<'a>,
            ) -> busbar_ports::hook::HookCall<'a> {
                unreachable!("the warning path never calls the policy")
            }
        }
        #[derive(Clone, Default)]
        struct DiagWarns(Arc<Mutex<Vec<String>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for DiagWarns {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if *event.metadata().level() != tracing::Level::WARN {
                    return;
                }
                struct Diag(Option<String>);
                impl tracing::field::Visit for Diag {
                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        if field.name() == "diag" {
                            self.0 = Some(format!("{value:?}"));
                        }
                    }
                }
                let mut diag = Diag(None);
                event.record(&mut diag);
                if let Some(diag) = diag.0 {
                    self.0.lock().unwrap().push(diag);
                }
            }
        }

        let fixture = Fixture::new();
        let card =
            busbar_contract::json::parse_str(r#"{"plane/priced":{"units":{"units":"0.5"}}}"#)
                .unwrap();
        let cost = Arc::new(crate::cost::CostBasis::resolve_parts(
            Some(&card),
            0,
            &Default::default(),
        ));
        let stage = |pool: &str, lane: &str| {
            let mut selected = fixture.selected.clone();
            selected.cost = cost.clone();
            Stage {
                selected: Arc::new(selected),
                projection: Projection::default(),
                candidates: Candidates::new(vec![CandidateView {
                    facts: CandidateFacts {
                        idx: 0,
                        ..Default::default()
                    },
                    lane: busbar_contract::kept::Text::from(Arc::<str>::from(lane)),
                }]),
                quantities: Arc::new(Quantities(vec![("units".into(), 3.0)])),
                scope: Arc::new(crate::plane_driver::RoutedScope {
                    member_set: busbar_contract::kept::Text::from(Arc::<str>::from(pool)),
                    ..Default::default()
                }),
                protocol: Arc::from("test"),
                principal: None,
                request_id: 5050,
                context: fixture.context.clone(),
                journal: None,
                unit: busbar_contract::UnitKey::new(5050),
                early: None,
                held: None,
                no_unit: false,
            }
        };
        let mut word = configured(Arc::new(Idle), PromptAccess::No, UserAccess::No);
        Arc::get_mut(&mut word).unwrap().strategy = Some(Arc::from("cheapest-5050-test"));
        let mut other = configured(Arc::new(Idle), PromptAccess::No, UserAccess::No);
        Arc::get_mut(&mut other).unwrap().strategy = Some(Arc::from("other-5050-test"));

        let warns = DiagWarns::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(warns.clone()));
        let count = || {
            warns
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|d| d.contains("BUSBAR-5050"))
                .count()
        };
        let bare = stage("pool-5050-a", "plane/unpriced");
        unpriced(&word, abi::VERB_ABSTAIN, &bare);
        assert_eq!(
            count(),
            1,
            "the first abstention over unpriced members warns"
        );
        unpriced(&word, abi::VERB_ABSTAIN, &bare);
        assert_eq!(count(), 1, "once per policy and pool");
        unpriced(&other, abi::VERB_ABSTAIN, &bare);
        assert_eq!(count(), 2, "another policy over the same pool warns once");
        unpriced(
            &word,
            abi::VERB_ABSTAIN,
            &stage("pool-5050-b", "plane/unpriced"),
        );
        assert_eq!(count(), 3, "the same policy over another pool warns once");
        unpriced(
            &word,
            abi::VERB_ABSTAIN,
            &stage("pool-5050-c", "plane/priced"),
        );
        assert_eq!(count(), 3, "a pool with a known routing cost never warns");
        unpriced(&word, abi::VERB_PREFER, &bare);
        unpriced(&word, abi::VERB_ABSTAIN, &bare);
        assert_eq!(
            count(),
            4,
            "a policy that ranked the pool again re-arms the warning"
        );
    }

    /// 1.6.0 (BUSBAR-6021): a REWRITE core refuses before the plane logs BUSBAR-6021 with the
    /// hook's name once per hook (a warning), the repeats at debug, and a REWRITE that passes again
    /// re-arms the warning.
    #[test]
    fn a_refused_rewrite_logs_busbar_6021_with_the_hook_name_once_until_one_passes() {
        use super::super::tests::configured;
        use crate::config::{PromptAccess, UserAccess};
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::layer::SubscriberExt as _;

        struct Idle;
        impl busbar_ports::hook::HookPort for Idle {
            fn points(&self) -> u32 {
                0
            }
            fn facts(&self) -> u64 {
                0
            }
            fn on<'a>(
                &'a self,
                _: busbar_ports::CallCx,
                _: u32,
                _: &'a busbar_ports::hook::HookView<'a>,
            ) -> busbar_ports::hook::HookCall<'a> {
                unreachable!("a refusal never calls the hook")
            }
        }
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<(tracing::Level, String)>>>);
        struct Text<'a>(&'a mut String);
        impl tracing::field::Visit for Text<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write as _;
                let _ = write!(self.0, " {}={:?}", field.name(), value);
            }
        }
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let mut text = String::new();
                event.record(&mut Text(&mut text));
                self.0
                    .lock()
                    .unwrap()
                    .push((*event.metadata().level(), text));
            }
        }

        let mut hook = configured(Arc::new(Idle), PromptAccess::Rw, UserAccess::No);
        Arc::get_mut(&mut hook).unwrap().name = Arc::from("hook-6021-test");
        let lines = Lines::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
        let seen = |level: tracing::Level| {
            lines
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|(l, t)| *l == level && t.contains("BUSBAR-6021"))
                .count()
        };

        super::rewrite_refused(&hook);
        assert_eq!(seen(tracing::Level::WARN), 1, "the first refusal warns");
        assert!(
            lines
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|(_, t)| t.contains("diag=BUSBAR-6021") && t.contains("hook-6021-test")),
            "the warning names the hook: {:?}",
            lines.0.lock().unwrap()
        );
        super::rewrite_refused(&hook);
        assert_eq!(seen(tracing::Level::WARN), 1, "once per hook");
        assert_eq!(seen(tracing::Level::DEBUG), 1, "the repeat is at debug");
        super::REWRITE_REFUSALS.close(&hook.name, "");
        super::rewrite_refused(&hook);
        assert_eq!(
            seen(tracing::Level::WARN),
            2,
            "an accepted rewrite re-arms the warning"
        );
    }
}
