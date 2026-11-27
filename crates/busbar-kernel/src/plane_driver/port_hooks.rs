// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Immutable native hook inputs. The root resolves configuration once; the driver invokes
//! opened hook ports directly, without the legacy hook frames or a back-reference to App.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use busbar_contract::hooks::BudgetBucketState;
use busbar_ports::hook::HookPort;

use crate::config::{PolicyOnError, PromptAccess, UserAccess};
use crate::cost::CostBasis;
use crate::hooks::RequestedSignals;
use crate::snapshot::{
    HOOK_CALLS_TOTAL, HOOK_CALL_DURATION_SECONDS, HOOK_CALL_FAILURES_TOTAL,
    ROUTE_POLICY_REJECTIONS_TOTAL,
};

use super::hooks::{CallerKey, HookRead};

mod call;
pub(super) mod stage;
mod view;

use super::hooks::{CandidateFacts, HookJournal};
use super::port_session::{Answer, ExpectItem, SessionError};
use busbar_contract::secure::SecureVec;
use busbar_ports::{plane::UsageClass, FactVal};

/// Per-unit service inputs. Its context belongs to the selected generation, never to the bindings.
pub struct Invocation {
    pub binder: Arc<super::native_hook_bindings::Bindings>,
    /// Who the request is served as, shared by count.
    pub principal: Option<super::port_auth::Subject>,
    pub now_s: u64,
    /// The instance's declared usage classes, shared with its driver (frozen when it bound).
    pub classes: Arc<[UsageClass]>,
    pub journal: Option<Arc<dyn HookJournal>>,
    /// The request's unit; for a request that opens none, the number its invocation is
    /// registered under (no journal holds a record under it).
    pub unit: busbar_contract::UnitKey,
    /// Where the records of this request's hooks go when no open unit holds them: every record
    /// of a request that opens no unit, and the records of a request refused before its unit
    /// opened (by a hook, or by its money after its hooks ran). `None`: such records are dropped.
    pub records: Option<Arc<HookRecords>>,
}

/// The records of the hooks that ran for one request, held with no unit: the custody a
/// refusal's audit record is written from. A hook is named by the key the operator configured
/// it under; the hook that refused has the head `veto`.
#[derive(Default)]
pub struct HookRecords(std::sync::Mutex<Vec<busbar_kernel_audit::record::HookApplied>>);

impl HookRecords {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<busbar_kernel_audit::record::HookApplied>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keep `rows` after the ones already held, in the order given.
    pub(crate) fn keep(&self, rows: &[busbar_kernel_audit::record::HookApplied]) {
        if !rows.is_empty() {
            self.lock().extend_from_slice(rows);
        }
    }

    /// The records held, in the order the hooks ran.
    #[must_use]
    pub fn rows(&self) -> Vec<busbar_kernel_audit::record::HookApplied> {
        self.lock().clone()
    }

    /// The records held, taken: a second taker finds none.
    #[must_use]
    pub fn take(&self) -> Vec<busbar_kernel_audit::record::HookApplied> {
        std::mem::take(&mut *self.lock())
    }

    /// The hook that refused the request, by its configured name; `None` when no hook did.
    #[must_use]
    pub fn refused_by(&self) -> Option<busbar_contract::kept::Text> {
        self.lock()
            .iter()
            .find(|row| row.head == busbar_kernel_audit::record::HookHead::Veto)
            .map(|row| row.hook.clone())
    }
}

impl std::fmt::Debug for HookRecords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.lock().iter()).finish()
    }
}

#[derive(Clone, Default)]
struct Projection {
    facts: Vec<(u32, FactVal)>,
    /// The fields the plane stated by its declared names (PROJECT_FIELD), and the unit facts core
    /// lends beside them ([`lend_unit_facts`]), name → value, each name once (a later statement
    /// replaces an earlier one).
    fields: Vec<(Box<str>, Box<str>)>,
    /// The content document (the plane's CONTENT, or its 1.5.5 CONVERSATION), one wiping buffer
    /// shared by every holder (the stage, a granted call's worker, a request tap): wiped when its
    /// last holder lets go, never copied between them.
    conversation: Option<Arc<SecureVec>>,
    /// The type the plane declared for its CONTENT (D_CONTENT_TYPE); `None` = the document is a
    /// CONVERSATION (`conversation1`).
    content_type: Option<Arc<str>>,
    expects: Vec<ExpectItem>,
}

impl Drop for Projection {
    fn drop(&mut self) {
        for (_, value) in &mut self.facts {
            if let FactVal::Text(value) = value {
                wipe_text(value);
            }
        }
        for (_, value) in &mut self.fields {
            wipe_text(value);
        }
    }
}

/// The field name a plane states its end user under (`records.user`): lent to a hook only under
/// `user: ro`, as PJ_END_USER is.
pub(super) const FIELD_END_USER: &str = "end_user";

/// The field name a plane states whether the request's text was read whole under: lent to a hook
/// only beside the content, as PJ_TEXT_COMPLETE is.
pub(super) const FIELD_TEXT_COMPLETE: &str = "request_text_complete";

/// Wipe a projected text fact's whole allocation through the counted secure wipe; the fact is
/// left empty. A `Box<str>` becomes its `String` without a copy.
fn wipe_text(text: &mut Box<str>) {
    let mut owned = std::mem::take(text).into_string();
    busbar_contract::secure::wipe_string(&mut owned);
}

/// Takes the one entry `held` picks out of `list`, the others keeping their order. Every key of a
/// projection is held at most once (each statement replaces the one before it), so the first
/// entry the key picks is its only one.
fn take_one<T>(list: &mut Vec<T>, held: impl FnMut(&T) -> bool) -> Option<T> {
    let at = list.iter().position(held)?;
    list[at..].rotate_left(1);
    list.pop()
}

/// A projected fact taken out of its projection: its text is wiped.
fn wipe_fact(fact: Option<(u32, FactVal)>) {
    if let Some((_, FactVal::Text(mut text))) = fact {
        wipe_text(&mut text);
    }
}

/// A projected field taken out of its projection: its value is wiped.
fn wipe_field(field: Option<(Box<str>, Box<str>)>) {
    if let Some((_, mut value)) = field {
        wipe_text(&mut value);
    }
}

impl Projection {
    /// The answer's projection, its document taken by MOVE (MET-05): the answer is left without it, so a
    /// request holds the document once here (the one wiping buffer every holder shares) beside the plugin's
    /// answer buffer, wiped at its release. A document this replaces is wiped when its last holder lets go.
    fn absorb(&mut self, answer: &mut Answer) {
        for (key, value) in &answer.facts {
            if (busbar_plugin_sdk::fail::fact::PJ_MEMBER
                ..=busbar_plugin_sdk::fail::fact::PJ_TEXT_COMPLETE)
                .contains(key)
                && !busbar_plugin_sdk::fail::fact::RETIRED_VALUES
                    .iter()
                    .any(|(_, retired)| retired == key)
            {
                wipe_fact(take_one(&mut self.facts, |(held, _)| held == key));
                self.facts.push((*key, value.clone()));
            }
        }
        for (name, value) in &answer.fields {
            wipe_field(take_one(&mut self.fields, |(held, _)| held == name));
            self.fields.push((name.clone(), value.clone()));
        }
        if let Some(conversation) = answer.conversation.take() {
            self.conversation = Some(Arc::new(conversation));
            self.content_type = None;
        }
        if let Some((content_type, content)) = answer.content.take() {
            self.conversation = Some(Arc::new(content));
            self.content_type = Some(content_type);
        }
        for expected in &answer.expects {
            let _ = take_one(&mut self.expects, |held| held.class == expected.class);
            self.expects.push(expected.clone());
        }
    }

    fn rewritten(&mut self, bytes: SecureVec, answer: &mut Answer) {
        use busbar_plugin_sdk::fail::fact::*;
        self.conversation = Some(Arc::new(bytes));
        // The kind-level facts of the content the rewrite replaced: each held at most once.
        for stale in [PJ_TOTAL_CHARS, PJ_TEXT_COMPLETE] {
            let _ = take_one(&mut self.facts, |(key, _)| *key == stale);
        }
        // Every field the plane stated by its own name (PROJECT_FIELD): core cannot tell which were
        // derived from the replaced content, so none survives the rewrite unless the plane's rewrite
        // answer states it again (absorbed below).
        for field in self.fields.drain(..) {
            wipe_field(Some(field));
        }
        self.absorb(answer);
    }

    fn shape(&mut self) {
        wipe_fact(take_one(&mut self.facts, |(key, _)| {
            *key == busbar_plugin_sdk::fail::fact::PJ_END_USER
        }));
        wipe_field(take_one(&mut self.fields, |(name, _)| {
            &**name == FIELD_END_USER
        }));
        self.unlend();
    }

    /// The request's content is let go and its shape kept, the end user with it: what a unit's output gates
    /// are shown of the request beside the answered output (OUTPUT-GATE, as the request decide showed it).
    fn unlend(&mut self) {
        self.conversation = None;
        self.content_type = None;
        self.expects.clear();
    }
}

#[derive(Clone)]
struct CandidateView {
    facts: CandidateFacts,
    /// The member's pricing lane: its name in the member set, shared.
    lane: busbar_contract::kept::Text,
}

/// The stage's candidate list: made when the stage is built and shared by count with every hook
/// call's worker and every tap that holds it; released with its last holder. `live` is how many
/// of its members are still candidates (the front of the list). The stage writes its members
/// straight into the shared holder ([`Candidates::add`]) before anything else holds it.
#[derive(Clone, Default)]
struct Candidates {
    all: Arc<CandidateList>,
    live: usize,
}

/// The list a [`Candidates`] shares: written in place (no member is gathered elsewhere and
/// copied or moved into the shared holder).
#[derive(Clone, Default)]
struct CandidateList(Vec<CandidateView>);

/// The stage's expected quantity per declared class ([`quantities`]): worked out once and shared
/// by count with every hook call's worker, written in place (no entry is copied into the shared
/// holder). Cloned only when the stage writes its quantities while a timed-out worker still holds the empty
/// holder ([`std::sync::Arc::make_mut`]): an empty list, which copies nothing.
#[derive(Default, Clone)]
struct Quantities(Vec<(Box<str>, f64)>);

impl Candidates {
    /// The stage's list, moved into its shared holder.
    fn new(list: Vec<CandidateView>) -> Self {
        let live = list.len();
        Self {
            all: Arc::new(CandidateList(list)),
            live,
        }
    }

    /// One more candidate, written straight into the shared holder after the live ones. The stage
    /// adds its members while it builds the list, as the list's only holder, so nothing is copied;
    /// a list some hook call or tap already holds would first be copied into one of the stage's
    /// own ([`Arc::make_mut`]), and that holder keeps the old one.
    fn add(&mut self, candidate: CandidateView) {
        let CandidateList(list) = Arc::make_mut(&mut self.all);
        list.truncate(self.live);
        list.push(candidate);
        self.live = list.len();
    }

    /// Keep only the candidates `keeps` holds to, in their order. Nothing is done when every member
    /// is kept. While the stage is the only holder, the kept members are moved to the front of the
    /// list in place (the ones passed over stay in the allocation until it is released); with a
    /// hook call or a tap still holding the list, the kept members are copied into a list of the
    /// stage's own and the holder keeps the old one.
    fn keep_only(&mut self, keeps: impl Fn(&CandidateView) -> bool) {
        if self.iter().all(&keeps) {
            return;
        }
        let live = self.live;
        if let Some(CandidateList(list)) = Arc::get_mut(&mut self.all) {
            let mut front = 0;
            for at in 0..live {
                if keeps(&list[at]) {
                    list.swap(front, at);
                    front += 1;
                }
            }
            self.live = front;
            return;
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "copied only while a hook call or tap still holds the list, bounded by the route walk's configured candidate members"
            )
        )]
        let kept = Self::new(
            self.iter()
                .filter(|candidate| keeps(candidate))
                .cloned()
                .collect(),
        );
        *self = kept;
    }
}

impl std::ops::Deref for Candidates {
    type Target = [CandidateView];
    fn deref(&self) -> &[CandidateView] {
        &self.all.0[..self.live]
    }
}

/// The stage's expected quantity per declared class, written into the stage's own `out` (cleared first).
fn quantities(
    classes: &[UsageClass],
    expected: &[ExpectItem],
    out: &mut Vec<(Box<str>, f64)>,
) -> Result<(), SessionError> {
    if expected.iter().any(|item| {
        item.scale > super::usage::MAX_SCALE
            || !classes.iter().any(|class| class.class == item.class)
    }) {
        return Err(SessionError::Encode);
    }
    out.clear();
    out.reserve(classes.len());
    out.extend(classes.iter().filter_map(|class| {
        let quantity = expected
            .iter()
            .find(|item| item.class == class.class)
            .map(|item| item.amount as f64 / 10_f64.powi(item.scale as i32))
            .or(class.expected_units)?;
        (quantity.is_finite() && quantity >= 0.0).then(|| (class.class.clone(), quantity))
    }));
    Ok(())
}

/// The head of the field a hook call is shown the unit of work's estimate of a unit under:
/// `expected.<unit>`, the unit named as its plane declared it.
const EXPECTED_FIELD: &str = "expected.";

/// The field a hook call is shown what is left of a unit's budgets under, as head and tail:
/// `budget.<unit>.remaining`.
const BUDGET_FIELD: (&str, &str) = ("budget.", ".remaining");

/// Lend the request's unit facts to its hook calls as ordinary projection fields, each value the
/// count's decimal text: `expected.<class>` for every class `estimates` holds, and
/// `expected.<sum>` for every sum of the request's plane (`lane`, plane-qualified, as the
/// admission judges the same estimates) that adds at least one estimated class, its count
/// `units::total_of` over them. A field is lent to a call as any field the plane stated is
/// ([`view::lends_field`]). Core's statement replaces a field of the same name the plane stated,
/// so no plane states a hook its own budget.
///
/// Beside them, `budget.<unit>.remaining` for every unit a budget on the request's chain caps
/// (`budget`: the chain's states, one per (bucket, unit) for a budget of a unit): the least count
/// left under them.
fn lend_unit_facts(
    projection: &mut Projection,
    estimates: &super::usage::UnitEstimates,
    lane: &str,
    budget: &[BudgetBucketState],
) {
    let mut text = String::new();
    for (class, count) in estimates.each() {
        lend_count(projection, &mut text, (EXPECTED_FIELD, class, ""), count);
    }
    for sum in crate::governance::units::declared_sums() {
        if !sum.owns(lane) || !estimates.each().any(|(class, _)| sum.adds(class)) {
            continue;
        }
        // A total past the count range states no estimate.
        if let Ok(total) = crate::governance::units::total_of(&sum.name, lane, estimates.each()) {
            lend_count(
                projection,
                &mut text,
                (EXPECTED_FIELD, &*sum.name, ""),
                total,
            );
        }
    }
    for (at, state) in budget.iter().enumerate() {
        let Some(unit) = state.unit.as_deref() else {
            continue;
        };
        if budget[..at]
            .iter()
            .any(|earlier| earlier.unit.as_deref() == Some(unit))
        {
            continue;
        }
        let least = budget[at..]
            .iter()
            .filter(|same| same.unit.as_deref() == Some(unit))
            .filter_map(|same| same.remaining)
            .min();
        if let Some(least) = least {
            lend_count(
                projection,
                &mut text,
                (BUDGET_FIELD.0, unit, BUDGET_FIELD.1),
                least,
            );
        }
    }
}

/// One unit fact as a projection field: the name `head unit tail` and the count's decimal text,
/// both written into the caller's `text` and replacing any field of that name.
fn lend_count(
    projection: &mut Projection,
    text: &mut String,
    (head, unit, tail): (&str, &str, &str),
    count: busbar_contract::Count,
) {
    use std::fmt::Write as _;
    text.clear();
    text.push_str(head);
    text.push_str(unit);
    text.push_str(tail);
    let named = text.len();
    // Writing into a String cannot fail.
    let _ = write!(text, "{count}");
    let (name, value) = text.split_at(named);
    wipe_field(take_one(&mut projection.fields, |(held, _)| {
        **held == *name
    }));
    projection.fields.push((Box::from(name), Box::from(value)));
}

/// One configured call, including its finite, boot-validated fallback chain.
pub struct Call {
    pub name: Arc<str>,
    pub port: Arc<dyn HookPort>,
    pub timeout: Duration,
    /// OUTPUT-GATE: the streamed hold-back window in client bytes when this call is an output gate
    /// (its definition's `output_window_bytes`, validated at load); a unit holds its gates' smallest.
    pub output_window: u64,
    pub prompt: PromptAccess,
    pub user: UserAccess,
    pub signals: RequestedSignals,
    pub on_error: PolicyOnError,
    pub on_empty: PolicyOnError,
    pub fallbacks: Vec<Arc<Call>>,
    /// The admitted D_WORD selected by a base-policy binding; absent for ordinary gates.
    pub strategy: Option<Arc<str>>,
    /// The hook definition's `child_dispatch` grant (DESIGN-REFINE section 23): a call made for a
    /// unit is bound to that unit as its child's parent. `None` = the hook's CHILD step is DENIED.
    pub child_dispatch: Option<Arc<crate::hook_child::Grant>>,
    /// The call's `busbar_hook_call*` series, resolved the first time each call point is made.
    pub meter: CallMeter,
}

/// The call points a hook is made at, by `POINT_*` number minus one (route, rewrite, notify).
const POINT_NAMES: [&str; 3] = ["route", "rewrite", "notify"];

/// Why a call produced no answer: the `reason` label of `busbar_hook_call_failures_total`.
pub(crate) const FAILURE_REASONS: [&str; 3] = ["unconfirmed", "unprojected", "port"];

/// One call point's series for one hook, resolved once so a call hashes and allocates nothing.
pub(crate) struct PointMeter {
    point: &'static str,
    calls: metrics::Counter,
    duration: metrics::Histogram,
    /// By [`FAILURE_REASONS`]. A reason registers its series on its first failure, so a reason
    /// that never happened never shows as a zero series.
    failures: [OnceLock<metrics::Counter>; 3],
}

/// `busbar_hook_calls_total`, `busbar_hook_call_failures_total` and
/// `busbar_hook_call_duration_seconds` for one configured call: a slot per call point, resolved
/// when that point is first called. Every later call is a load and an increment.
#[derive(Default)]
pub struct CallMeter([OnceLock<PointMeter>; 3]);

impl CallMeter {
    /// The series of `hook` at `point`; `None` for a point the meter does not name.
    pub(crate) fn at(&self, hook: &Arc<str>, point: u32) -> Option<&PointMeter> {
        let at = usize::try_from(point.checked_sub(1)?).ok()?;
        let slot = self.0.get(at)?;
        Some(slot.get_or_init(|| {
            let point = POINT_NAMES[at];
            PointMeter {
                point,
                calls: metrics::counter!(
                    HOOK_CALLS_TOTAL,
                    "hook" => Arc::clone(hook),
                    "point" => point,
                ),
                duration: metrics::histogram!(
                    HOOK_CALL_DURATION_SECONDS,
                    "hook" => Arc::clone(hook),
                    "point" => point,
                ),
                failures: Default::default(),
            }
        }))
    }
}

impl PointMeter {
    /// One call began.
    pub(crate) fn began(&self) {
        self.calls.increment(1);
    }

    /// One call ended after `elapsed`; `failed` indexes [`FAILURE_REASONS`] when it produced no
    /// answer.
    pub(crate) fn ended(&self, hook: &Arc<str>, elapsed: Duration, failed: Option<usize>) {
        self.duration.record(elapsed.as_secs_f64());
        let Some(slot) = failed.and_then(|reason| Some((reason, self.failures.get(reason)?)))
        else {
            return;
        };
        let (reason, slot) = slot;
        slot.get_or_init(|| {
            metrics::counter!(
                HOOK_CALL_FAILURES_TOTAL,
                "hook" => Arc::clone(hook),
                "point" => self.point,
                "reason" => FAILURE_REASONS[reason],
            )
        })
        .increment(1);
    }
}

impl Call {
    /// The name a decision by this call is known by: its strategy word when it is a bound
    /// strategy, otherwise its configured hook name.
    pub fn decider(&self) -> &Arc<str> {
        self.strategy.as_ref().unwrap_or(&self.name)
    }
}

/// The 4xx statuses a hook refusal can carry (`RefusalMap::for_hook` clamps to 400..=499).
pub(crate) const REJECT_STATUSES: usize = 100;

/// `busbar_route_policy_{selections,rejections}_total` for one bound walk member set: a handle per name
/// that can decide the walk (every rewrite, gate and base policy of the member set's scope and their
/// fallbacks, by [`Call::decider`]), resolved once when the walk is bound.
pub struct RouteCounters {
    pub(crate) member_set: Arc<str>,
    pub(crate) deciders: BTreeMap<Arc<str>, Decider>,
}

pub(crate) struct Decider {
    pub(crate) selections: metrics::Counter,
    /// Rejections by status, slot `status - 400`. A slot registers its series on the first
    /// rejection at that status, so an unused status never shows as a zero series.
    pub(crate) rejections: Box<[OnceLock<metrics::Counter>; REJECT_STATUSES]>,
}

impl RouteCounters {
    /// The reconcile installed an order or a preferred set decided by `decider`.
    pub(crate) fn selected(&self, decider: &str) {
        if let Some(decider) = self.deciders.get(decider) {
            decider.selections.increment(1);
        }
    }

    /// `decider` rejected the request with the client refusal `status`.
    pub(crate) fn rejected(&self, decider: &str, status: u16) {
        let Some((policy, held)) = self.deciders.get_key_value(decider) else {
            return;
        };
        let Some(slot) = status
            .checked_sub(400)
            .and_then(|slot| held.rejections.get(usize::from(slot)))
        else {
            return;
        };
        slot.get_or_init(|| {
            metrics::counter!(
                ROUTE_POLICY_REJECTIONS_TOTAL,
                "policy" => Arc::clone(policy),
                "pool" => Arc::clone(&self.member_set),
                "status" => crate::cold::route_policy_status_label(status),
            )
        })
        .increment(1);
    }
}

#[derive(Clone, Default)]
pub struct Taps {
    pub request: Arc<[Arc<Call>]>,
    pub candidate: Arc<[Arc<Call>]>,
    pub routing: Arc<[Arc<Call>]>,
    pub response: Arc<[Arc<Call>]>,
}

/// One invocation's selection. Every service is already constructed and generation-bound.
#[derive(Clone)]
pub struct Selected {
    /// Shared with the seat's frozen selection: a request clones the Arc, never the list.
    pub rewrites: Arc<[Arc<Call>]>,
    /// Stable priority order; concurrent results are reconciled in this order.
    pub gates: Arc<[Arc<Call>]>,
    pub policy: Option<Arc<Call>>,
    pub taps: Taps,
    pub key: Option<CallerKey>,
    pub budget: Vec<BudgetBucketState>,
    pub rate_headroom: Option<f64>,
    pub cost: Arc<CostBasis>,
    pub reads: HookRead,
    /// The route-policy counters of the selected walk member set; `None` outside a member set walk.
    pub counters: Option<Arc<RouteCounters>>,
    /// OUTPUT-GATE: the output gates this unit runs on what its upstream answered, in priority order; empty =
    /// nothing is held and no output is read (shared with the seat's frozen selection).
    pub output: Arc<[Arc<Call>]>,
    /// Explicit permission on this selected plane route; absent configuration denies unread content.
    pub allow_unread_output: bool,
}

impl Selected {
    /// The signals any call this selection may make declares, its fallbacks' included: what the
    /// walk reads of each candidate for them, and nothing more (§E, #459).
    #[must_use]
    pub fn declared_signals(&self) -> RequestedSignals {
        fn of(calls: &[Arc<Call>], into: &mut RequestedSignals) {
            for call in calls {
                *into = into.with(call.signals);
                of(&call.fallbacks, into);
            }
        }
        let mut all = RequestedSignals::default();
        for calls in [
            &self.rewrites,
            &self.gates,
            &self.taps.request,
            &self.taps.candidate,
            &self.taps.routing,
            &self.taps.response,
            &self.output,
        ] {
            of(calls, &mut all);
        }
        of(self.policy.as_slice(), &mut all);
        all
    }
}

/// Selection uses the same configured scope as the native egress walk, never a body field.
pub struct Selection<'a> {
    pub route: u32,
    pub member_set: &'a str,
    pub container: &'a str,
    pub protocol: &'a str,
    pub principal: Option<&'a str>,
    /// The exact admitted billing key retained by InvocationContext, including external keys.
    pub key: Option<&'a busbar_contract::records::VirtualKey>,
    pub request_id: u64,
    pub now_s: u64,
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
pub(crate) mod tests;
