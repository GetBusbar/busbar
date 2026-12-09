// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The retained request's one monetary callback, after read-only route resolution.

use std::sync::{Arc, Mutex, OnceLock};

use super::port::Unit;
use super::port_serve::{Books, UnitBooks};
use super::port_session::{RequestDeclaration, SessionError};
use super::port_upstream::{Members, Wants};
use super::request_admission::{
    AdmittedRequest, RequestAllocation, RequestMemberSetReceipt, RequestRoutes,
};
use crate::host_services::InvocationContext;
use crate::refusal::ClientRefusal;

/// The refusal of a key that does not hold a grant of the resource the plane named (the member or
/// member group of the route's walk): v1.5.5's 403 and its vendor-neutral text, which names neither
/// the key nor the resource. Decided before any money, so nothing is charged.
pub(crate) fn scope_refusal() -> ClientRefusal {
    ClientRefusal {
        status: 403,
        code: busbar_plugin_sdk::fail::refused::R_DENIED,
        text: "Your API key does not have permission to access this resource.".into(),
    }
}

/// The head of a rendered admission refusal, given core's challenge when it is [`scope_refusal`]
/// (owner rule 42, RFC 6750 §3.1): `WWW-Authenticate: Bearer error="insufficient_scope"`, the same
/// bytes core's row 10 answers with, whatever wire format the plane wrote the body in. The listener
/// writes the route's declared challenge parameters into it where the route declares one.
pub(crate) fn challenge_scope_refusal(
    refusal: &ClientRefusal,
    items: &mut [super::port_session::ToClient],
) {
    if *refusal != scope_refusal() {
        return;
    }
    let Some(value) = crate::auth::core_answer::challenge_field(
        crate::auth::admission_table::Refusal::ScopeDenied,
        None,
    ) else {
        return;
    };
    if let Some(super::port_session::ToClient::Head { fields, .. }) = items.first_mut() {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold refusal: once per insufficient-scope refusal; the sweep runs over the refusal head the plane wrote, and the pushed field is a fixed 16-byte name"
            )
        )]
        fields.retain(|(name, _)| !name.eq_ignore_ascii_case(b"www-authenticate"));
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold refusal: once per insufficient-scope refusal; the sweep runs over the refusal head the plane wrote, and the pushed field is a fixed 16-byte name"
            )
        )]
        fields.push((b"www-authenticate".to_vec(), value));
    }
}

/// The refusal of a forwarded name no route of the seat serves (no catalog walk, section member set,
/// member or registration holds it, or no name and no configured default): v1.5.5's 404 for an
/// unknown member, reason `no_destination` (class NotFound). Decided before any money and before
/// any upstream is dialled, so nothing is charged. `R_NOT_FOUND` lets the plane answer in its own
/// wire format's not-found words; core's text names nothing.
pub(crate) fn no_destination_refusal() -> ClientRefusal {
    ClientRefusal {
        status: 404,
        code: busbar_plugin_sdk::fail::refused::R_NOT_FOUND,
        text: crate::auth::admission_table::TEXT_NO_ROUTE.into(),
    }
}

/// The refusal of a name no route holds, asked for under a rate card that prices nothing by it
/// ([`super::request_admission::AdmissionError::NoRate`]): v1.5.5's 400 `invalid_request_error`
/// "no configured rate for <member> '<name>'", the member named in the seat's plane's own words
/// (its declared `noun.member`). Decided before any money and before any upstream is dialled, so
/// nothing is charged and nothing is served unpriced.
pub(crate) fn no_rate_refusal(instance: &str, name: &str) -> ClientRefusal {
    let words = super::registry::words_of(instance);
    let refusal = crate::door::VerifyRefusal::NoRate {
        name,
        noun: words.member,
    };
    ClientRefusal {
        status: refusal.status(),
        code: busbar_plugin_sdk::fail::refused::R_INVALID,
        text: refusal.message().into(),
    }
}

/// A walk the key may not take is answered (403, before money); a name no route serves is
/// answered not found (404 `no_destination`, before money); any other failure to resolve the walk
/// (a stale or out-of-phase request) is not the caller's to see.
pub(crate) fn forward_refused(error: super::request_admission::AdmissionError) -> SessionError {
    match error {
        super::request_admission::AdmissionError::Scope => {
            SessionError::AdmissionRefused(scope_refusal())
        }
        super::request_admission::AdmissionError::Route => {
            SessionError::AdmissionRefused(no_destination_refusal())
        }
        _ => SessionError::NotDriven,
    }
}

/// [`forward_refused`] for a FORWARD that named `selector`: a name refused `NoRate` is answered
/// [`no_rate_refusal`] naming it; every other refusal as [`forward_refused`] answers it.
fn walk_refused(
    routes: &RequestRoutes,
    selector: Option<&str>,
    error: super::request_admission::AdmissionError,
) -> SessionError {
    use super::request_admission::AdmissionError;
    match (error, selector) {
        (AdmissionError::NoRate, Some(name)) => {
            SessionError::AdmissionRefused(no_rate_refusal(&routes.instance, name))
        }
        (error, _) => {
            if !matches!(error, AdmissionError::Scope) {
                tracing::warn!(?error, "a request's walk could not be resolved");
            }
            forward_refused(error)
        }
    }
}

pub struct AdmittedUnit {
    pub request: AdmittedRequest,
    pub unit: Unit,
    rollback: Mutex<Option<super::AdmissionRollback>>,
}

impl AdmittedUnit {
    /// Keep exact money rollback armed until the same Task has accepted all admission proofs.
    pub fn ordinary(
        request: AdmittedRequest,
        unit: Unit,
        rollback: super::AdmissionRollback,
    ) -> Result<Self, super::NativeAdmissionError> {
        if unit.ctx.key != request.unit() || !rollback.accepts(&request) {
            return Err(super::NativeAdmissionError::Declaration);
        }
        Ok(Self {
            request,
            unit,
            rollback: Mutex::new(Some(rollback)),
        })
    }
}

/// The request's one monetary callback, unrun.
type Commit =
    Box<dyn FnOnce(RequestMemberSetReceipt) -> Result<AdmittedUnit, ClientRefusal> + Send>;

/// A request whose walk is resolved and whose money has not been asked
/// ([`Pending::resolve_walk`]): the resolved walk's receipt and the monetary callback, unrun.
/// Only [`Pending::admit_money`] consumes it; dropped, the callback never runs and the receipt
/// ends the request's admission.
pub(crate) struct ResolvedWalk {
    commit: Commit,
    receipt: RequestMemberSetReceipt,
    declaration: RequestDeclaration,
}

impl ResolvedWalk {
    /// The unit of work's estimates, known before its money is asked: the money holds them on
    /// every budget of a unit they reach and, priced at [`Self::held_at`], on every spend budget.
    pub(crate) fn estimated(mut self, estimates: super::usage::UnitEstimates) -> Self {
        self.receipt.estimate(estimates);
        self
    }
    /// The member the walk chose before the money is asked: the admission holds at its price.
    pub(crate) fn held_at(mut self, hold: super::port_upstream::RoutedHold) -> Self {
        self.receipt.hold(hold);
        self
    }
    /// Whether a member walk was selected (a FORWARD's or an accept's walk): only such a walk has a
    /// member to choose.
    pub(crate) fn walks(&self) -> bool {
        self.receipt.walk_key().is_some()
    }
}

/// Root owns the exact allocation and callback. Neither plugin facts nor a numeric unit can construct it.
pub struct Pending {
    context: InvocationContext,
    routes: Arc<RequestRoutes>,
    allocation: Mutex<Option<RequestAllocation>>,
    commit: Mutex<Option<Commit>>,
    admitted: OnceLock<AdmittedUnit>,
    journal: Option<Arc<dyn super::HookJournal>>,
    channel_budget: Option<crate::channels::budget::UnitBudget>,
    route: Option<super::route_identity::OriginalPlaneRoute>,
    /// A member the walk took could not be re-held at its price: the walk ended on the budget.
    rehold_refused: std::sync::atomic::AtomicBool,
}

impl Pending {
    /// A read-only hold may name only an HTTP registration of this request's retained seat.
    pub(crate) fn hold_member(&self, name: &str) -> Option<Arc<crate::upstreams::UpstreamDef>> {
        if !self.context.is_live() || self.route.is_none() {
            return None;
        }
        self.routes.hold_member(name)
    }

    pub fn new(
        allocation: RequestAllocation,
        routes: Arc<RequestRoutes>,
        journal: Option<Arc<dyn super::HookJournal>>,
        commit: impl FnOnce(RequestMemberSetReceipt) -> Result<AdmittedUnit, ClientRefusal>
            + Send
            + 'static,
    ) -> Self {
        Self {
            context: allocation.context().clone(),
            routes,
            allocation: Mutex::new(Some(allocation)),
            commit: Mutex::new(Some(Box::new(commit))),
            admitted: OnceLock::new(),
            journal,
            channel_budget: None,
            route: None,
            rehold_refused: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn context(&self) -> &InvocationContext {
        &self.context
    }
    pub fn with_channel_budget(mut self, budget: crate::channels::budget::UnitBudget) -> Self {
        self.channel_budget = Some(budget);
        self
    }
    pub fn channel_budget(&self) -> Option<&crate::channels::budget::UnitBudget> {
        self.channel_budget.as_ref()
    }
    pub fn with_route(mut self, route: super::route_identity::OriginalPlaneRoute) -> Self {
        self.route = Some(route);
        self
    }
    pub fn original_route(&self) -> Option<&super::route_identity::OriginalPlaneRoute> {
        self.route.as_ref()
    }
    pub fn journal(&self) -> Option<Arc<dyn super::HookJournal>> {
        self.journal.clone()
    }
    pub fn admitted(&self) -> Option<&AdmittedUnit> {
        self.admitted.get()
    }
    /// Whether the admitted request's rate card is present and names no price for `lane`. A
    /// member on such a lane is never dialled: a call the engine cannot price is refused before
    /// it is served, never served as free (#42, fail-closed). No admission yet reads as unpriced.
    /// A counted unit (its route charges no money unit, DESIGN-REFINE MONEY-DECLARED-UNITS) is
    /// priced at nothing whatever the rate card says, so no lane is unpriced for it.
    pub(crate) fn lane_unpriced(&self, lane: &str) -> bool {
        self.admitted.get().is_none_or(|admitted| {
            admitted.request.charges_money() && admitted.request.cost().lane_unpriced(lane)
        })
    }
    /// The walk took the member priced on `lane`: the admission's money hold follows it (a top-up or
    /// a release, [`AdmittedRequest::rehold`]). `false`: the hold does not fit its spend budget (or
    /// the member cannot be priced for a principal with one), so the member is not dialled and the
    /// walk ends on the budget ([`Self::rehold_refused`]). No admission, or one held at no member,
    /// keeps what it holds.
    pub(crate) fn rehold(&self, lane: &str) -> bool {
        let Some(admitted) = self.admitted.get() else {
            return true;
        };
        match admitted.request.rehold(lane) {
            Ok(()) => true,
            Err(blocked) => {
                tracing::warn!(
                    ?blocked,
                    "the request's money hold does not fit the member the walk took; it is not dialled"
                );
                self.rehold_refused
                    .store(true, std::sync::atomic::Ordering::Release);
                false
            }
        }
    }
    /// Whether the walk ended because a member's re-held price did not fit ([`Self::rehold`]).
    pub(crate) fn rehold_refused(&self) -> bool {
        self.rehold_refused
            .load(std::sync::atomic::Ordering::Acquire)
    }
    /// The member that served an ordinary unit: its counts are priced, ledgered and metered under
    /// `lane` with `provider`.
    pub(crate) fn served(&self, lane: &str, provider: &str) {
        if let Some(admitted) = self.admitted.get() {
            admitted
                .unit
                .money
                .served(&admitted.unit.ctx, lane, provider);
        }
    }
    pub(crate) fn accept_admission(&self) -> Result<(), SessionError> {
        let admitted = self.admitted.get().ok_or(SessionError::NotDriven)?;
        let mut held = admitted.rollback.lock().unwrap();
        let rollback = held.as_ref().ok_or(SessionError::NotDriven)?;
        if !admitted.request.is_live() || !rollback.accepts(&admitted.request) {
            return Err(SessionError::NotDriven);
        }
        held.take()
            .expect("checked original rollback owner")
            .commit();
        Ok(())
    }
    pub(crate) fn routes(&self) -> Arc<RequestRoutes> {
        self.routes.clone()
    }

    /// Both steps of the request's one admission with nothing between them: its walk resolved
    /// ([`Self::resolve_walk`]), then its money asked ([`Self::admit_money`]).
    #[cfg(test)]
    pub(crate) fn admit<M: Members>(
        &self,
        members: Option<&mut M>,
        wants: Option<&Wants>,
        declaration: RequestDeclaration,
    ) -> Result<(), SessionError> {
        let mut members = members;
        let resolved = self.resolve_walk(members.as_deref_mut(), wants, declaration, false)?;
        self.admit_money(members, resolved)
    }

    /// The first step: the walk the request names is resolved and the key's grant of it judged
    /// (a walk the key may not take is the 403 of [`scope_refusal`]), and the walk's members are
    /// selected. No unit is opened and no money is asked: the callback that does both is moved
    /// into the answer unrun. Dropping the answer ends the admission with the callback never
    /// run, which is how a route's hook refuses a request before anything is charged
    /// (`port_serve`: the hook stage runs between this step and [`Self::admit_money`]).
    pub(crate) fn resolve_walk<M: Members>(
        &self,
        members: Option<&mut M>,
        wants: Option<&Wants>,
        declaration: RequestDeclaration,
        pin_alone: bool,
    ) -> Result<ResolvedWalk, SessionError> {
        // Each way the walk cannot be resolved is said by name: the request is then answered as
        // failed (`port::drive_session`), and the log names which check it failed.
        let unresolved = |why: &'static str| {
            tracing::warn!(why, "a request's walk could not be resolved");
            SessionError::NotDriven
        };
        if !declaration.context().same_unit(&self.context) || !declaration.context().is_live() {
            return Err(unresolved("the declaration is not this live unit's"));
        }
        let commit = self
            .commit
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| unresolved("the admission was already taken"))?;
        let mut allocation = self
            .allocation
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| unresolved("the allocation was already taken"))?;
        // XC-F10: a pinned member walks its failover member set only for a request that pins it (W_UPSTREAM)
        // with no credential issued for that one member (`pin_alone`); a request naming its member
        // (W_MEMBER) walks what it named.
        if pin_alone || wants.is_some_and(|wants| wants.member.is_some()) {
            allocation.pin_alone();
        }
        let receipt = match wants {
            Some(wants)
                if wants
                    .upstream
                    .as_deref()
                    .is_some_and(|name| self.routes.command_registration(name).is_some()) =>
            {
                allocation
                    .registration(
                        &self.routes,
                        wants.member.as_deref(),
                        wants
                            .upstream
                            .as_deref()
                            .expect("classified actual command"),
                    )
                    .map_err(|_| unresolved("the command registration did not resolve"))?
            }
            Some(wants) => {
                let members =
                    members.ok_or_else(|| unresolved("a FORWARD on a seat with no walk"))?;
                let walk = members
                    .request_walk()
                    .ok_or_else(|| unresolved("the seat's members state no walk"))?;
                let selector = wants.walk_selector();
                let receipt = allocation
                    .forward(&self.routes, walk, selector)
                    .map_err(|error| walk_refused(&self.routes, selector, error))?;
                if !members.select_request(&receipt, wants) {
                    return Err(unresolved("no member could be selected for the walk"));
                }
                // A provider the request names (W_PROVIDER) that serves no member of the selected walk: known
                // here, so refused here, before any hook, money or dial, as a name no route serves (404
                // `no_destination`, audited once by the walk): nothing is billed (1A RULING (m)).
                if members.provider_unserved(wants) {
                    return Err(SessionError::AdmissionRefused(no_destination_refusal()));
                }
                receipt
            }
            None => allocation.local(&self.routes).map_err(|error| {
                tracing::warn!(?error, "a request's local admission could not be resolved");
                SessionError::NotDriven
            })?,
        };
        Ok(ResolvedWalk {
            commit,
            receipt,
            declaration,
        })
    }

    /// The second step: the request's one monetary callback, run on the walk
    /// [`Self::resolve_walk`] resolved. This is where the unit is opened and the money held.
    pub(crate) fn admit_money<M: Members>(
        &self,
        members: Option<&mut M>,
        resolved: ResolvedWalk,
    ) -> Result<(), SessionError> {
        let ResolvedWalk {
            commit,
            receipt,
            declaration,
        } = resolved;
        if !declaration.context().same_unit(&self.context) || !declaration.context().is_live() {
            return Err(SessionError::NotDriven);
        }
        let walk_selected = receipt.walk_key().is_some();
        let admitted = commit(receipt).map_err(SessionError::AdmissionRefused)?;
        if !admitted.request.context().same_unit(&self.context)
            || admitted.unit.ctx.key != admitted.request.unit()
            || !admitted.request.is_live()
        {
            return Err(SessionError::NotDriven);
        }
        self.admitted
            .set(admitted)
            .map_err(|_| SessionError::NotDriven)?;
        if let Some(members) = members.filter(|_| walk_selected) {
            if !members.admit_request(&self.admitted.get().unwrap().request) {
                return Err(SessionError::NotDriven);
            }
        }
        Ok(())
    }

    fn books(&self) -> Option<UnitBooks<'_>> {
        let admitted = self.admitted.get()?;
        Some(
            UnitBooks::new(
                &admitted.unit.money,
                &admitted.unit.ctx,
                Some(&admitted.request.key().id),
            )
            .with_journal(admitted.unit.journal.as_deref()),
        )
    }
}

impl Books for Pending {
    fn ended(&self, ending: super::usage::Ending, usage: &super::usage::SessionUsage) {
        self.closed(ending, usage, None);
    }
    fn closed(
        &self,
        ending: super::usage::Ending,
        usage: &super::usage::SessionUsage,
        taken: Option<super::Checkpoint>,
    ) {
        if let Some(books) = self.books() {
            books.closed(ending, usage, taken);
        }
        if let Some(admitted) = self.admitted.get() {
            admitted.request.context().retire();
        }
    }
    fn running(&self, usage: &super::usage::SessionUsage) -> Option<super::Checkpoint> {
        self.books()?.running(usage)
    }
    fn refused(&self, why: super::usage::UsageInvalid, usage: &super::usage::SessionUsage) {
        if let Some(books) = self.books() {
            books.refused(why, usage);
        }
    }
    fn dialled(&self) {
        if let Some(books) = self.books() {
            books.dialled();
        }
    }
    fn live(&self) {
        if let Some(books) = self.books() {
            books.live();
        }
    }
    fn far_end_failed(&self) {
        if let Some(books) = self.books() {
            books.far_end_failed();
        }
    }
    fn audit(&self, row: &super::port_money::AuditRow) {
        if let Some(books) = self.books() {
            books.audit(row);
        }
    }
    fn audit_now(&self, row: &super::port_money::AuditRow) {
        if let Some(books) = self.books() {
            books.audit_now(row);
        }
    }
    fn holds_audit(&self) -> bool {
        self.admitted.get().is_some()
    }
    fn end_user(&self, user: &str) {
        if let Some(books) = self.books() {
            books.end_user(user);
        }
    }
}
