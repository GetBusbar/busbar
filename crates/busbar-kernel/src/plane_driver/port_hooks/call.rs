// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;
use std::time::Instant;

use busbar_kernel_audit::record::{HookApplied, HookHead};
use busbar_plugin_sdk::kinds::hook::hook as abi;
use busbar_ports::hook::{BudgetIn, CandidateIn, CostTermIn, HookAnswer, HookCall, HookView};
use busbar_ports::{CallCx, FactRef, FactVal};

use super::super::port_auth::Subject;
use super::super::RoutedScope;
use super::{Call, Candidates, Projection, Selected};

/// One stage event's facts (a tap's): at most six today, held without a list of their own.
pub(super) type StageFacts = smallvec::SmallVec<[(u32, FactVal); 6]>;

/// What one hook call is shown. Everything that can outlive the caller (a timed-out hook keeps
/// running) is held shared by its owner, so the call's worker takes a count of each and copies
/// none of it.
pub(super) struct Input<'a> {
    pub projection: &'a Projection,
    pub selected: &'a Arc<Selected>,
    pub scope: &'a Arc<RoutedScope>,
    pub protocol: &'a Arc<str>,
    pub principal: Option<&'a Subject>,
    pub request_id: u64,
    /// The authority of a notification fired earlier ([`crate::host_services::HookGrant`]); `None`
    /// for a call made while the request itself allows its hooks.
    pub grant: Option<&'a crate::host_services::HookGrant>,
    pub candidates: &'a Candidates,
    pub quantities: &'a Arc<super::Quantities>,
    /// A stage tap's facts; `None` on a request-stage call. An output gate's call states `S_STAGE =
    /// STAGE_OUTPUT` here ([`screens`]).
    pub stage: Option<&'a Arc<StageFacts>>,
    pub context: &'a crate::host_services::InvocationContext,
    /// OUTPUT-GATE: the output document an output gate's call screens (`None` on every other call, and on an
    /// output gate's when the plane stated none). It is the only CONTENT such a call is lent.
    pub output: Option<&'a Output>,
}

/// OUTPUT-GATE: the plane's output document of the answered attempt (OUTPUT), of its declared type
/// (D_OUTPUT_CONTENT_TYPE), in one wiping buffer shared with the call's worker.
pub(super) struct Output {
    pub document: Arc<busbar_contract::secure::SecureVec>,
    pub content_type: Arc<str>,
}

/// Whether a call's stage facts are an output gate's (`S_STAGE = STAGE_OUTPUT`): the one decide call that
/// states S_STAGE.
fn screens(stage: Option<&Arc<StageFacts>>) -> bool {
    stage.is_some_and(|facts| {
        facts.iter().any(|(key, value)| {
            *key == abi::S_STAGE && matches!(value, FactVal::U(abi::STAGE_OUTPUT))
        })
    })
}

/// Whether one call is lent the content: the operator granted it `prompt` and its image asked for it, on a
/// request-stage call or an output gate's; a tap is never lent it.
fn lends_content(call: &Call, stage: Option<&Arc<StageFacts>>) -> bool {
    (stage.is_none() || screens(stage))
        && call.prompt.sends_prompt()
        && call.port.facts() & abi::FB_WANTS_CONTENT != 0
}

impl<'a> Input<'a> {
    fn stage(&self) -> &'a [(u32, FactVal)] {
        self.stage.map_or(&[], |facts| facts.as_slice())
    }
}

/// How many candidates, tags and cost terms per candidate, and budget buckets one hook view lays
/// out in the call's own frame; a larger member set spills to the heap.
const CANDIDATES_INLINE: usize = 8;
const TAGS_INLINE: usize = 4;
const TERMS_INLINE: usize = 4;
const BUDGETS_INLINE: usize = 4;
type Tags<'a> = smallvec::SmallVec<[&'a str; TAGS_INLINE]>;
/// One candidate's stated capacities (name, amount), lent to the view in the member's name order.
type Capacities<'a> = smallvec::SmallVec<[(&'a str, u64); TAGS_INLINE]>;
type Terms<'a> = smallvec::SmallVec<[CostTermIn<'a>; TERMS_INLINE]>;

/// Plugin rewrite bytes remain wiping-owned even when an abandoned worker or a gate drops its reply.
pub(super) struct Reply(HookAnswer);
impl std::ops::Deref for Reply {
    type Target = HookAnswer;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for Reply {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for Reply {
    fn drop(&mut self) {
        if let Some(bytes) = self.0.rewrite.take() {
            drop(busbar_contract::secure::SecureVec::from(bytes));
        }
    }
}

pub(super) enum Failed {
    Unconfirmed,
    Unprojected,
    Port,
}

/// The breaker word a member's standing carries, as `CandidateRec.breaker` (BREAKER_*); `None` for
/// a word the hook ABI does not name.
fn breaker_code(state: &str) -> Option<u32> {
    match state {
        "closed" => Some(abi::BREAKER_CLOSED),
        "open" => Some(abi::BREAKER_OPEN),
        "half_open" => Some(abi::BREAKER_HALF_OPEN),
        _ => None,
    }
}

fn ppm(value: f64) -> u32 {
    if !value.is_finite() {
        return 0;
    }
    (value.clamp(0.0, 1.0) * 1_000_000.0).round() as u32
}

/// Whether one call is shown the caller (the subject, the key's id and name, the end user the
/// plane projected): the operator's `user` grant for that hook, and nothing else. This is
/// v1.5.5's rule. Hook 3.0 has no fact bit by which an image asks for the caller
/// (`FB_WANTS_IDENTITY` is retired: no shipped hook declared it, and the outbound-fetch hook, which
/// forwards the caller, never did), so an image's declaration can neither widen nor narrow the
/// operator's grant.
pub(super) fn lends_caller(call: &Call) -> bool {
    call.user.sends_user()
}

/// Each actual call has its own grants and confirmed content read, including fallbacks. Every call is
/// counted and timed here (`busbar_hook_call*`), by the hook's configured name and the call point.
pub(super) async fn one(call: &Arc<Call>, point: u32, input: &Input<'_>) -> Result<Reply, Failed> {
    let meter = call.meter.at(&call.name, point);
    let started = meter.map(|meter| {
        meter.began();
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "no allocation: one clock read at each end of a hook call, only when the hook call meter is on"
            )
        )]
        Instant::now()
    });
    let result = prepare(call, point, input).await;
    if let (Some(meter), Some(started)) = (meter, started) {
        let failed = match &result {
            Ok(_) => None,
            Err(Failed::Unconfirmed) => Some(0),
            Err(Failed::Unprojected) => Some(1),
            Err(Failed::Port) => Some(2),
        };
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "no allocation: one clock read at each end of a hook call, only when the hook call meter is on"
            )
        )]
        meter.ended(&call.name, started.elapsed(), failed);
    }
    result
}

async fn prepare(call: &Arc<Call>, point: u32, input: &Input<'_>) -> Result<Reply, Failed> {
    // The node's monotonic clock, read once for this call: the deadline is set from it and the
    // hook is handed it.
    let mono_ns = crate::store::monotonic_ns();
    let deadline = busbar_contract::mono_instant::instant_at(mono_ns) + call.timeout;
    if call.port.points() & (1 << point) == 0 {
        return Err(Failed::Port);
    }
    let content = lends_content(call, input.stage);
    let identity = lends_caller(call);
    // An output gate's call is lent the answered output document, never the request's content.
    let (conversation, content_type) = if screens(input.stage) {
        (
            input.output.map(|output| &output.document),
            input.output.map(|output| &output.content_type),
        )
    } else {
        (
            input.projection.conversation.as_ref(),
            input.projection.content_type.as_ref(),
        )
    };
    if content && conversation.is_none() {
        return Err(Failed::Unprojected);
    }
    if content || identity {
        // The record names what crosses, each on its own: a call shown the caller and not lent
        // the conversation is recorded as having read the identity only.
        tokio::time::timeout_at(
            deadline.into(),
            (input.selected.reads)(
                &[&call.name],
                input.principal.map(Subject::as_str),
                input.protocol,
                crate::audit::amend::HookAccess { content, identity },
            ),
        )
        .await
        .map_err(|_| Failed::Unconfirmed)?
        .map_err(|_| Failed::Unconfirmed)?;
    }
    // Both synchronous and I/O hooks run off the calling executor. The worker's input shares
    // what the request holds (a count of each, no copy) and retains it, with its wiping content
    // and its exact generation, until a timed-out worker actually returns. A call is lent the
    // conversation and the caller only when it is granted them.
    let projection = Projection {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per granted hook call: the lent copies are bounded by the plane's declared projection fact keys and PROJECT_FIELD names (each name kept once)"
            )
        )]
        facts: input
            .projection
            .facts
            .iter()
            .filter(|(key, _)| identity || *key != busbar_plugin_sdk::fail::fact::PJ_END_USER)
            .cloned()
            .collect(),
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per granted hook call: the lent copies are bounded by the plane's declared projection fact keys and PROJECT_FIELD names (each name kept once)"
            )
        )]
        fields: input
            .projection
            .fields
            .iter()
            .filter(|(name, _)| super::view::lends_field(name, identity, content))
            .cloned()
            .collect(),
        conversation: if content {
            conversation.map(Arc::clone)
        } else {
            None
        },
        content_type: if content {
            content_type.map(Arc::clone)
        } else {
            None
        },
    };
    let selected = Arc::clone(input.selected);
    let scope = Arc::clone(input.scope);
    let protocol = Arc::clone(input.protocol);
    let principal = input.principal.cloned();
    let request_id = input.request_id;
    let candidates = input.candidates.clone();
    let quantities = Arc::clone(input.quantities);
    let stage = input.stage.cloned();
    let context = input.context.clone();
    let call = Arc::clone(call);
    let handle = tokio::runtime::Handle::current();
    let (sent, worker) = tokio::sync::oneshot::channel();
    let owner = context.clone();
    let job: Box<dyn FnOnce() + Send> = Box::new(move || {
        let result = {
            let input = Input {
                projection: &projection,
                selected: &selected,
                scope: &scope,
                protocol: &protocol,
                principal: principal.as_ref(),
                request_id,
                // The worker hands nothing over: it is the handed-over work.
                grant: None,
                candidates: &candidates,
                quantities: &quantities,
                stage: stage.as_ref(),
                context: &context,
                // The worker's projection already holds what this call is lent.
                output: None,
            };
            handle.block_on(async {
                tokio::time::timeout_at(
                    deadline.into(),
                    invoke(&call, point, &input, deadline, mono_ns),
                )
                .await
                .map_err(|_| Failed::Port)?
            })
        };
        // What the worker shared is let go before its answer is handed back, so a caller
        // still waiting for the answer is again the only holder of what it lent.
        drop((
            projection, selected, scope, protocol, principal, candidates, quantities, stage,
            context, call,
        ));
        let _ = sent.send(result);
    });
    // A notification fired earlier is handed over under the authority taken when it was fired;
    // any other call is handed over only while the request itself allows its hooks.
    let handed_over = match input.grant {
        Some(grant) => owner.offload_granted_hook(grant, job),
        None => owner.offload_hook(job),
    };
    handed_over.map_err(|_| Failed::Port)?;
    tokio::time::timeout_at(deadline.into(), worker)
        .await
        .map_err(|_| Failed::Port)?
        .map_err(|_| Failed::Port)?
}

async fn invoke(
    call: &Call,
    point: u32,
    input: &Input<'_>,
    deadline: Instant,
    mono_ns: u64,
) -> Result<Reply, Failed> {
    let content = lends_content(call, input.stage);
    let identity = lends_caller(call);
    let mut signals = super::view::signals(&input.projection.facts, call, content);
    // The request's fields by name (P_FIELD), from exactly the facts this call was lent and the
    // plane-named fields its grant lends.
    let fields = super::view::fields(
        &signals,
        &input.projection.fields,
        identity,
        content,
        input.protocol,
    );
    signals.push((abi::S_SET, FactRef::Text(&input.scope.member_set)));
    // The member group the request walks, as the generic view names it.
    signals.push((abi::S_GROUP, FactRef::Text(&input.scope.member_set)));
    signals.push((abi::S_INGRESS_PROTOCOL, FactRef::Text(input.protocol)));
    if let Some(strategy) = &call.strategy {
        signals.push((abi::S_ROUTING_POLICY, FactRef::Text(strategy)));
    }
    if identity {
        if let Some(principal) = input.principal {
            signals.push((abi::S_USER_SUBJECT, FactRef::Text(principal.as_str())));
        }
        if let Some(key) = &input.selected.key {
            signals.push((abi::S_KEY_ID, FactRef::Text(&key.id)));
            signals.push((abi::S_KEY_NAME, FactRef::Text(&key.name)));
        }
    }
    for (key, value) in input.stage() {
        signals.push((
            *key,
            match value {
                busbar_ports::FactVal::U(n) => FactRef::U(*n),
                busbar_ports::FactVal::Text(text) => FactRef::Text(text),
            },
        ));
    }
    // The slices the view lends are laid out in this call's own frame: each candidate's tags and
    // cost terms, then the candidates and the budgets over them.
    let priced = call
        .signals
        .wants(busbar_contract::signal::Signal::CandidateRouteCost);
    // The three opt-in candidate signals are encoded only for a call that requested them (§E,
    // #459): omission grants no additional signal.
    let error_rate_wanted = call
        .signals
        .wants(busbar_contract::signal::Signal::CandidateErrorRate);
    let breaker_wanted = call
        .signals
        .wants(busbar_contract::signal::Signal::CandidateBreakerState);
    let p95_wanted = call
        .signals
        .wants(busbar_contract::signal::Signal::CandidateLatencyP95Ms);
    let mut tags = smallvec::SmallVec::<[Tags<'_>; CANDIDATES_INLINE]>::new();
    let mut capacities = smallvec::SmallVec::<[Capacities<'_>; CANDIDATES_INLINE]>::new();
    let mut costs = smallvec::SmallVec::<[Terms<'_>; CANDIDATES_INLINE]>::new();
    for candidate in input.candidates.iter() {
        let mut own = Tags::new();
        own.extend(candidate.facts.tags.iter().map(String::as_str));
        tags.push(own);
        let mut stated = Capacities::new();
        stated.extend(
            candidate
                .facts
                .capacity
                .iter()
                .map(|(name, amount)| (&**name, *amount)),
        );
        capacities.push(stated);
        // No term at all for a call that did not ask for the route cost.
        let mut terms = Terms::new();
        terms.extend(input.quantities.0.iter().filter(|_| priced).map(
            |(class, expected_units)| CostTermIn {
                class,
                expected_units: *expected_units,
                price_per_unit: input.selected.cost.routing_price(&candidate.lane, class),
            },
        ));
        costs.push(terms);
    }
    let mut candidates = smallvec::SmallVec::<[CandidateIn<'_>; CANDIDATES_INLINE]>::new();
    candidates.extend(
        input
            .candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                let facts = &candidate.facts;
                let mut rec = abi::CandidateRec {
                    index: u32::try_from(facts.idx).unwrap_or(u32::MAX),
                    flags: 0,
                    latency_ms: 0,
                    budget_remaining_micros: 0,
                    error_rate_ppm: 0,
                    breaker: 0,
                    rate_headroom_ppm: 0,
                    latency_p95_ms: 0,
                    weight: facts.weight,
                    available_concurrency: u32::try_from(facts.available_concurrency)
                        .unwrap_or(u32::MAX),
                };
                if let Some(value) = facts.latency_ms {
                    rec.flags |= abi::C_HAS_LATENCY;
                    rec.latency_ms = value.max(0.0).round() as u64;
                }
                if let Some(value) = facts.budget_remaining {
                    rec.flags |= abi::C_HAS_BUDGET;
                    rec.budget_remaining_micros = value;
                }
                // The error rate core's breaker holds for this member (the one reading the candidate
                // list took), only for a hook that asked for it; no outcome yet = no sample.
                if error_rate_wanted {
                    if let Some(value) = facts.error_rate {
                        rec.flags |= abi::C_HAS_ERROR_RATE;
                        rec.error_rate_ppm = ppm(value);
                    }
                }
                // The member's breaker in the member set, whenever the lane has one.
                if breaker_wanted {
                    if let Some(code) = facts.breaker_state.and_then(breaker_code) {
                        rec.flags |= abi::C_HAS_BREAKER;
                        rec.breaker = code;
                    }
                }
                // The p95 in whole milliseconds, saturating; no sample held = no bit.
                if p95_wanted {
                    if let Some(value) = facts.latency_p95_ms {
                        rec.flags |= abi::C_HAS_LATENCY_P95;
                        rec.latency_p95_ms = u32::try_from(value).unwrap_or(u32::MAX);
                    }
                }
                if let Some(value) = input.selected.rate_headroom {
                    rec.flags |= abi::C_HAS_RATE_HEADROOM;
                    rec.rate_headroom_ppm = ppm(value);
                }
                CandidateIn {
                    rec,
                    member: &facts.wire_name,
                    provider: &facts.provider,
                    tier: facts.tier.as_deref(),
                    tags: &tags[index],
                    capacity: &capacities[index],
                    cost_terms: &costs[index],
                }
            }),
    );
    // An uncapped bucket has no finite remaining balance; never turn absence into zero.
    let mut budgets = smallvec::SmallVec::<[BudgetIn<'_>; BUDGETS_INLINE]>::new();
    budgets.extend(input.selected.budget.iter().filter_map(|bucket| {
        Some(BudgetIn {
            id: &bucket.bucket_id,
            period: &bucket.budget_period,
            group: bucket.budget_group.as_deref(),
            remaining_micros: bucket.remaining_micros?,
            spend_micros_at_current_rate: Some(bucket.spend_micros_at_current_rate),
            window_start_s: bucket.window_start,
        })
    }));
    let view = HookView {
        signals: &signals,
        fields: &fields,
        candidates: &candidates,
        budgets: &budgets,
        conversation: if content {
            input
                .projection
                .conversation
                .as_deref()
                .map(|bytes| &**bytes)
        } else {
            None
        },
        content_type: input.projection.content_type.as_deref(),
        // Hook 3.0: neither the client's raw body nor the verified identity records are part of
        // the view. A hook granted `user` is shown the caller as S_USER_SUBJECT, S_KEY_ID and
        // S_KEY_NAME above, as v1.5.5 showed it.
        body: None,
        identity: None,
    };
    let cx = CallCx {
        deadline,
        request_id: input.request_id,
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::unit(input.context.unit()),
    };
    let answer = match call.port.on(cx, point, &view) {
        HookCall::Done(result) => result,
        // A hook holding a `child_dispatch` grant asks for its child while its call is out: the
        // call is bound to the unit it was made for (DESIGN-REFINE section 23), and to nothing
        // when it holds no grant or the request opens no unit.
        HookCall::Io(future) => {
            let parent = call
                .child_dispatch
                .as_ref()
                .and_then(|grant| input.context.hook_child_parent(&call.name, grant));
            crate::hook_child::serving(parent, future).await
        }
    }
    .map(Reply)
    .map_err(|_| Failed::Port);
    answer
}

/// The record of one call's answer. A REWRITE is only a request until the plane applies it, so it
/// is recorded `pass` here; `stage::enforce` marks it `modify` once the plane has applied it, and
/// failed when the plane could not.
pub(super) fn record(call: &Call, answer: Option<&HookAnswer>) -> HookApplied {
    let head = match answer.map(|answer| answer.verb) {
        Some(abi::VERB_REJECT) => HookHead::Veto,
        Some(abi::VERB_PREFER | abi::VERB_PRIORITIZE | abi::VERB_RESTRICT) => HookHead::Modify,
        _ => HookHead::Pass,
    };
    // The row shares the call's own configured key: a refcount, never a copy.
    HookApplied {
        hook: busbar_contract::kept::Text::from(Arc::clone(&call.name)),
        head,
        failed: answer.is_none(),
    }
}

/// The keys inside a fault window: the first fault of a window warns, the rest log at debug, and
/// the key's next good answer closes it. A key is two configured names (a hook and `""`, or a
/// policy and its member set), so the windows stay as small as the config and no key is built per
/// request; each is found by its names, never by a walk of the open ones. `any` keeps the good
/// path to one relaxed load while no window is open.
pub(super) struct Windows {
    any: std::sync::atomic::AtomicBool,
    /// The open windows: each name, with the scopes it is open in. Made at the first fault.
    open: std::sync::Mutex<Option<OpenWindows>>,
}

type OpenWindows = foldhash::HashMap<Box<str>, foldhash::HashSet<Box<str>>>;

impl Windows {
    pub(super) const fn new() -> Self {
        Self {
            any: std::sync::atomic::AtomicBool::new(false),
            open: std::sync::Mutex::new(None),
        }
    }

    /// Opens the window of (`name`, `scope`): `true` when it was closed, so this fault is the one
    /// that warns.
    pub(super) fn open(&self, name: &str, scope: &str) -> bool {
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let open = open.get_or_insert_with(OpenWindows::default);
        match open.get_mut(name) {
            Some(scopes) if scopes.contains(scope) => return false,
            Some(scopes) => {
                scopes.insert(scope.into());
            }
            None => {
                let mut scopes = foldhash::HashSet::default();
                scopes.insert(scope.into());
                open.insert(name.into(), scopes);
            }
        }
        self.any.store(true, std::sync::atomic::Ordering::Relaxed);
        true
    }

    /// Closes the window of (`name`, `scope`), if one is open.
    pub(super) fn close(&self, name: &str, scope: &str) {
        if !self.any.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(open) = open.as_mut() else {
            return;
        };
        if let Some(scopes) = open.get_mut(name) {
            scopes.remove(scope);
            if scopes.is_empty() {
                open.remove(name);
            }
        }
        if open.is_empty() {
            self.any.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// The routing hooks (gates and member set policies, and their fallbacks) inside a fault window.
static ROUTE_FAULTS: Windows = Windows::new();

/// A routing hook that failed or timed out (BUSBAR-5005/5006 for the hook itself, 5008/5009 for
/// one of its fallbacks): warned once per fault window, at debug after that.
fn route_hook_failed(primary: &Call, attempted: &Call, timed_out: bool) {
    use crate::diagnostics::{
        ON_ERROR_FALLBACK_DEADLINE_EXCEEDED, ON_ERROR_FALLBACK_HOOK_FAILED,
        ROUTING_POLICY_DEADLINE_EXCEEDED, ROUTING_POLICY_FAILED_ON_ERROR_FALLBACK,
    };
    let fallback = !std::ptr::eq(primary, attempted);
    let diagnostic = match (fallback, timed_out) {
        (false, false) => &ROUTING_POLICY_FAILED_ON_ERROR_FALLBACK,
        (false, true) => &ROUTING_POLICY_DEADLINE_EXCEEDED,
        (true, false) => &ON_ERROR_FALLBACK_HOOK_FAILED,
        (true, true) => &ON_ERROR_FALLBACK_DEADLINE_EXCEEDED,
    };
    let hook = &*attempted.name;
    let gate = &*primary.name;
    if ROUTE_FAULTS.open(hook, "") {
        crate::diag_warn!(
            diagnostic,
            hook,
            gate,
            timed_out,
            "a routing hook failed; its fallbacks and then on_error decide the request"
        );
    } else {
        crate::diag_debug!(
            diagnostic,
            hook,
            gate,
            timed_out,
            "a routing hook failed; its fallbacks and then on_error decide the request"
        );
    }
}

/// `ran` takes one record per call attempted: the stage's own list, or a gate's few in its frame.
pub(super) async fn chain(
    call: &Arc<Call>,
    point: u32,
    input: &Input<'_>,
    ran: &mut impl Extend<HookApplied>,
) -> Result<(Arc<Call>, Reply), Failed> {
    chain_from(call, 0, point, input, ran)
        .await
        .map(|(called, answer, _)| (called, answer))
}

/// [`chain`], starting at position `from` of `call` and its fallbacks (0: `call` itself), so a
/// stage can hand an answer it could not apply on to the calls after the one that gave it. The
/// position returned is the one after the call that answered (past the last when `on_error`
/// answered): the `from` that goes on to the next.
pub(super) async fn chain_from(
    call: &Arc<Call>,
    from: usize,
    point: u32,
    input: &Input<'_>,
    ran: &mut impl Extend<HookApplied>,
) -> Result<(Arc<Call>, Reply, usize), Failed> {
    let routing = point == abi::POINT_ROUTE;
    let calls = std::iter::once(call).chain(call.fallbacks.iter());
    for (at, attempted) in calls.enumerate().skip(from) {
        // Only a routing hook's failure is told apart as a timeout, so only it reads the clock.
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "one clock read at each end of a routing hook call only (the timeout is told apart for routing alone); the on_error order is bounded by the route walk's configured candidate members"
            )
        )]
        let started = routing.then(Instant::now);
        let answer = one(attempted, point, input).await;
        ran.extend(std::iter::once(record(
            attempted,
            answer.as_ref().ok().map(|reply| &**reply),
        )));
        if let Ok(answer) = answer {
            if routing {
                ROUTE_FAULTS.close(&attempted.name, "");
                if !Arc::ptr_eq(call, attempted) {
                    crate::diag_debug!(
                        crate::diagnostics::ON_ERROR_FALLBACK_ANSWERED,
                        hook = &*attempted.name,
                        gate = &*call.name,
                        "an on_error fallback hook answered for the failed routing hook"
                    );
                }
            }
            return Ok((Arc::clone(attempted), answer, at + 1));
        }
        if let Err(error @ (Failed::Unconfirmed | Failed::Unprojected)) = answer {
            return Err(error);
        }
        if let Some(started) = started {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "one clock read at each end of a routing hook call only (the timeout is told apart for routing alone); the on_error order is bounded by the route walk's configured candidate members"
                )
            )]
            route_hook_failed(call, attempted, started.elapsed() >= attempted.timeout);
        }
    }
    let (verb, order) = match call.on_error {
        crate::config::PolicyOnError::Reject => return Err(Failed::Port),
        crate::config::PolicyOnError::First if point == abi::POINT_ROUTE => (
            abi::VERB_PREFER,
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "one clock read at each end of a routing hook call only (the timeout is told apart for routing alone); the on_error order is bounded by the route walk's configured candidate members"
                )
            )]
            input
                .candidates
                .iter()
                .filter_map(|candidate| u32::try_from(candidate.facts.idx).ok())
                .collect(),
        ),
        _ => (abi::VERB_ABSTAIN, Vec::new()),
    };
    Ok((
        Arc::clone(call),
        Reply(HookAnswer {
            verb,
            reject_status: None,
            order,
            restrict: Vec::new(),
            message: None,
            rewrite: None,
        }),
        call.fallbacks.len() + 1,
    ))
}
