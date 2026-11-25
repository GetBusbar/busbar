// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The retained native DATA request drives one Task and settles its original monetary owner.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use crate::root::port_mount::ClientBatch;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use busbar_contract::response_delivery::{DeliverySnapshot, DeliveryTerminal};
use busbar_contract::storage::{StorageCredit, StorageSource};
use busbar_kernel::auth::native_data::{NativeDataAllocation, NativeDataPending};
use busbar_kernel::inbound::native::{CompletingPhysicalRequest, RouteTarget, StreamOwner};
use busbar_kernel::plane_driver::port::{
    HttpHead, HttpIn, NativeServed, NativeTaskRetirement, PortSeat, ServeError, ServeIn, Served,
};
use busbar_kernel::plane_driver::port_admission::AdmittedUnit;
use busbar_kernel::plane_driver::port_auth::{Credentials, Principal};
use busbar_kernel::plane_driver::port_billing::{end_of, NativeOrdinaryTerminalSlot, PortBilling};
use busbar_kernel::plane_driver::port_session::{ClientSink, ToClient};
use busbar_kernel::plane_driver::{FeeRefund, HeadFields, NativeAdmissionError};
use bytes::Bytes;
use http_body::Frame;
use tokio::sync::{mpsc, oneshot};

use super::{InputError, RegisteredDelivery};
use crate::root::min3_physical::NativeSlot;
use crate::root::plane_node::{NativeNodeHandle, Node};
use crate::root::units_admin::records::SealedFacts;

pub(super) enum DataPrepareError {
    Input(InputError),
    HeldNode {
        error: InputError,
        handle: NativeNodeHandle,
    },
}

pub(super) enum DataAuthority {
    Executing(Arc<NativeDataPending>),
    Refused(busbar_kernel::inbound::native::PhysicalRefusal),
}

pub(super) struct DataResponse {
    pub(super) response: Response,
    pub(super) authority: DataAuthority,
    pub(super) settlement: Option<DataSettlement>,
}

pub(super) struct DataSettlement {
    authority: Arc<NativeDataPending>,
    billing: PortBilling,
    work: Option<tokio::task::JoinHandle<Result<NativeServed, ServeError>>>,
    /// The unit's cut, the one its session watches (the sink's [`ClientSink::cut`]): fired by
    /// the request's core-decided end, and here once the answer's delivery failed, so a far end
    /// that holds its reply open is let go when the client is gone, not when it next speaks.
    cut: tokio_util::sync::CancellationToken,
    retirement: Option<NativeTaskRetirement>,
    ran: bool,
    status: u16,
    /// The dials the unit's walk made, as its session reported them.
    attempts: u32,
    /// The request's one arrival reading (`store::monotonic_ns`), what the answer is timed from.
    arrived_ns: u64,
    /// The reading at the answer's first body write: 0 until one is handed over.
    first_write: Arc<std::sync::atomic::AtomicU64>,
    node: NativeNodeHandle,
    ordinary: Arc<NativeOrdinaryTerminalSlot>,
    /// The answer is a refusal decided before money: the outcome the unit's line seals.
    refused: Option<busbar_contract::caps::Outcome>,
    /// Where the unit's request-log record goes: `None` when no export sink of the generation
    /// takes `logs`, and nothing is built.
    log: Option<RequestLog>,
    /// The label facts of the unit's request answer, once its session has run.
    labels: busbar_kernel::plane_driver::port_serve::Labels,
    /// The generation the request was answered on and the plane instance that served it: what
    /// the answer's request series are recorded on and labelled with ([`Self::record_request`]).
    app: Arc<busbar_kernel::state::App>,
    plane: Arc<str>,
    /// SETTLE-ON-DROP: the unit's end is still this value's to settle. Cleared by its normal end
    /// only once that end elected the unit's terminal (an admitted unit's: once its money terminal
    /// ran); a value dropped while it is set settles its unit as the cut it is ([`Drop`]).
    armed: bool,
    /// The answer's delivery verdict, kept once its finish was handed it: the physical proof a
    /// unit dropped before its terminal retires on (its carrier is then already retired and its
    /// slot gone, so no carrier receipt follows).
    verdict: Option<DeliverySnapshot>,
    /// The request's original stream owner, the one its unit's entry holds: what the carrier receipt of
    /// an answer never handed to its connection names (SETTLE-ON-DROP-2).
    stream: Arc<StreamOwner>,
    /// The unit's node handle was handed out ([`Self::native_node_handle`]): to its connection's slot,
    /// whose supervisor then sends the carrier receipt. Never handed, only a dropped settlement's own
    /// receipt retires the carrier (`NativeCarrierRetired::never_handed`).
    handed: std::sync::atomic::AtomicBool,
}

/// The generation a unit's request-log record is delivered on, and the id it carries.
struct RequestLog {
    app: Arc<busbar_kernel::state::App>,
    /// The node-qualified unit id the answer is stamped with (`X-Request-Id`).
    unit_id: Option<String>,
}

/// The outcome the unit's line seals for a refusal decided before money, read from the ruling's
/// generic refusal code (the one vocabulary every refusal source answers in, IF §12.15): a name no
/// route serves, a key without a grant of it, a hook's veto, money, the caller's credential. A
/// decision that is not a refusal of the caller (a failure answered as one, a code no row names)
/// is sealed failed, never as a refusal the caller earned.
fn refused_outcome(
    refused: &busbar_kernel::plane_driver::port::Refused,
) -> busbar_contract::caps::Outcome {
    use busbar_contract::caps::{Outcome, ReasonCode, StepName};
    use busbar_plugin_abi::fail::refused::{
        R_AUTH_REQUIRED, R_BAD_CREDENTIAL, R_BUDGET, R_DENIED, R_EXPIRED, R_INVALID, R_NOT_FOUND,
        R_NOT_TRUSTED, R_NO_ROUTE, R_POLICY, R_RATE_LIMITED, R_REPLAYED, R_UNSUPPORTED,
    };
    if refused.failed {
        return Outcome::Failed(StepName::Admit, ReasonCode::Internal);
    }
    let decision = &refused.decision;
    let (step, reason) = match decision.code {
        R_NOT_FOUND | R_NO_ROUTE => (StepName::Route, ReasonCode::NoDestination),
        R_DENIED => (StepName::Approve, ReasonCode::ScopeDenied),
        // A hook's verdict is clamped to 4xx (`RefusalMap::for_hook`); a policy 5xx is core's own
        // custody failure, not a veto.
        R_POLICY if (400..500).contains(&decision.status) => {
            (StepName::Approve, ReasonCode::HookVeto)
        }
        R_BUDGET => (StepName::Admit, ReasonCode::OverBudget),
        R_RATE_LIMITED => (StepName::Admit, ReasonCode::RateLimited),
        R_AUTH_REQUIRED | R_BAD_CREDENTIAL | R_EXPIRED => {
            (StepName::Authenticate, ReasonCode::Unauthenticated)
        }
        R_REPLAYED => (StepName::Authenticate, ReasonCode::Replayed),
        R_NOT_TRUSTED => (StepName::Verify, ReasonCode::Untrusted),
        R_INVALID | R_UNSUPPORTED => (StepName::Decode, ReasonCode::DecodeFailed),
        _ => return Outcome::Failed(StepName::Admit, ReasonCode::Internal),
    };
    Outcome::Refused(step, reason)
}

#[cfg(test)]
impl DataSettlement {
    /// A settlement after its head, as [`prepare_for`] makes one: of the installed unit `node`
    /// (its terminal slot `ordinary`) whose executing authority is `authority`, whose session is
    /// `work` and whose unit's cut is `cut`, of the request whose stream owner is `stream`; answered
    /// 200 on its request's App, its session not yet joined, its node handle not yet handed out.
    pub(super) fn after_head(
        authority: Arc<NativeDataPending>,
        billing: PortBilling,
        work: Option<tokio::task::JoinHandle<Result<NativeServed, ServeError>>>,
        cut: tokio_util::sync::CancellationToken,
        node: NativeNodeHandle,
        ordinary: Arc<NativeOrdinaryTerminalSlot>,
        stream: Arc<StreamOwner>,
    ) -> Self {
        let app = Arc::clone(authority.binding().app());
        Self {
            authority,
            billing,
            work,
            cut,
            retirement: None,
            ran: false,
            status: 200,
            attempts: 0,
            arrived_ns: busbar_kernel::store::monotonic_ns(),
            first_write: Arc::default(),
            node,
            ordinary,
            refused: None,
            log: None,
            labels: Vec::new(),
            app,
            plane: Arc::from("plane-keyed"),
            armed: true,
            verdict: None,
            stream,
            handed: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// The end a unit cut short is billed with, the one form every cut of this owner states: answered
/// 502 by core, ran only if the plane reported a ran end (nothing is estimated), and cut. A
/// settlement dropped before its terminal bills this cut also when its answer had gone out whole.
/// The cut decides the end only, never the fee: the plane's fee-unit report is the one fee decider,
/// so a fee the plane stated with its 2xx head is kept, as in 1.5.5, and the usage the far end
/// reported is charged (designer 1, RULING DROPPED-SETTLEMENT-FEE 20:29, confirmed 21:31).
fn cut_end(ran: bool) -> busbar_kernel::plane_driver::UnitEnd {
    let mut end = end_of(502, ran);
    end.cut = true;
    end
}

/// PLACE, THE PRE-HEAD GUARD (designer 1A-reds 16:28): from the moment its unit is installed in the
/// Node's book until its [`DataSettlement`] takes it over, the unit's end is this value's. It holds
/// what that end needs as the preparation makes it: the unit's node handle and stream owner, its
/// money slot, its pending authority, its session's cut and task.
pub(super) struct PreHead {
    node: NativeNodeHandle,
    stream: Arc<StreamOwner>,
    billing: Option<PortBilling>,
    ordinary: Option<Arc<NativeOrdinaryTerminalSlot>>,
    pending: Option<Arc<NativeDataPending>>,
    cut: Option<tokio_util::sync::CancellationToken>,
    work: Option<tokio::task::JoinHandle<Result<NativeServed, ServeError>>>,
    /// Whether the unit's session ran, once its preparation joined it.
    ran: bool,
    /// The unit's node handle goes to its connection's slot (the preparation failed with it,
    /// `DataPrepareError::HeldNode`): the slot's supervisor sends the carrier receipt.
    handed: bool,
    armed: bool,
}

impl PreHead {
    /// The guard of the unit just installed as `node`, of the request whose stream owner is
    /// `stream`; its money slot `ordinary` settled through `billing` where the install made one.
    pub(super) fn new(
        node: NativeNodeHandle,
        stream: Arc<StreamOwner>,
        billing: Option<PortBilling>,
        ordinary: Option<Arc<NativeOrdinaryTerminalSlot>>,
    ) -> Self {
        Self {
            node,
            stream,
            billing,
            ordinary,
            pending: None,
            cut: None,
            work: None,
            ran: false,
            handed: false,
            armed: true,
        }
    }

    /// The unit's pending authority, once made: what names its admission, if its session made one.
    pub(super) fn holds_pending(&mut self, pending: Arc<NativeDataPending>) {
        self.pending = Some(pending);
    }

    /// The unit's cut, once made.
    pub(super) fn holds_cut(&mut self, cut: tokio_util::sync::CancellationToken) {
        self.cut = Some(cut);
    }

    /// The unit's session task, once spawned.
    pub(super) fn holds_work(
        &mut self,
        work: tokio::task::JoinHandle<Result<NativeServed, ServeError>>,
    ) {
        self.work = Some(work);
    }

    /// Join the unit's session in place: a guard dropped while it waits here still holds the
    /// session for its drop to join. What the session served, if it served.
    pub(super) async fn joined(&mut self) -> Option<NativeServed> {
        let work = self.work.as_mut()?;
        let joined = work.await;
        self.work = None;
        joined.ok().and_then(Result::ok)
    }

    /// The unit's node handle goes to its connection's slot with the preparation's failure.
    pub(super) fn handed_out(&mut self) {
        self.handed = true;
    }

    /// Whether the unit's session ran, as the preparation read it from what it joined.
    pub(super) fn session_ran(&mut self, ran: bool) {
        self.ran = ran;
    }

    /// THE HEADLESS END: no head came because the request was cut or its deadline passed. The
    /// session is joined in place (a preparation dropped while it waits here leaves the session
    /// to the guard's drop), then the unit ends here through [`end_unverdicted`], the one end of
    /// a unit with no verdict, with its node handle going to the connection's slot with the
    /// preparation's failure (`HeldNode`). The guard is disarmed only once that end returned: a
    /// panic in it leaves the end to the guard's drop, whose every step is first-wins.
    pub(super) async fn end_headless(&mut self) -> Result<(), InputError> {
        let joined = join_session(&mut self.work).await;
        let (ran, failed) = joined
            .as_ref()
            .map_or((self.ran, false), |joined| (joined.ran, joined.failed));
        self.ran = ran;
        let ended = end_unverdicted(&Unverdicted {
            node: &self.node,
            stream: &self.stream,
            handed: true,
            pending: self.pending.as_deref(),
            money: self.ordinary.as_ref().zip(self.billing.as_ref()),
            ran,
            failed,
            answered: None,
        });
        self.armed = false;
        // The session's retirement is held until the unit's end is sealed.
        drop(joined);
        ended
    }

    /// The unit's [`DataSettlement`] takes its end over, with the session still to be joined (if
    /// it is): the guard is disarmed in the same step, so the end is never nobody's.
    pub(super) fn taken_over(
        &mut self,
    ) -> Option<tokio::task::JoinHandle<Result<NativeServed, ServeError>>> {
        self.armed = false;
        self.work.take()
    }
}

/// PLACE: a guard dropped armed (the preparation's future dropped while it waits for the head or
/// its session, a panic in it, or an early error after the install) ends its unit here, once, as
/// [`DataSettlement`]'s drop does: it awaits nothing and takes no lock, fires the unit's cut and
/// moves the parts into one task on the drained detached set. The task joins the session and ends
/// the unit through [`end_unverdicted`], the one end of a unit with no verdict.
impl Drop for PreHead {
    fn drop(&mut self) {
        if !std::mem::take(&mut self.armed) {
            return;
        }
        if let Some(cut) = &self.cut {
            cut.cancel();
        }
        if tokio::runtime::Handle::try_current().is_err() {
            tracing::error!(
                "a DATA unit was dropped before its head with no runtime to settle it: its unit \
                 is left to boot recovery"
            );
            return;
        }
        let end = PreHeadEnd {
            node: self.node.clone(),
            stream: Arc::clone(&self.stream),
            billing: self.billing.take(),
            ordinary: self.ordinary.take(),
            pending: self.pending.take(),
            work: self.work.take(),
            ran: self.ran,
            handed: self.handed,
        };
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::TaskSpawn);
        drop(busbar_kernel::detached::spawn_detached(end.settle()));
    }
}

/// What a dropped [`PreHead`] settles its unit with, in its own task.
struct PreHeadEnd {
    node: NativeNodeHandle,
    stream: Arc<StreamOwner>,
    billing: Option<PortBilling>,
    ordinary: Option<Arc<NativeOrdinaryTerminalSlot>>,
    pending: Option<Arc<NativeDataPending>>,
    work: Option<tokio::task::JoinHandle<Result<NativeServed, ServeError>>>,
    ran: bool,
    handed: bool,
}

impl PreHeadEnd {
    async fn settle(mut self) {
        let joined = join_session(&mut self.work).await;
        let (ran, failed) = joined
            .as_ref()
            .map_or((self.ran, false), |joined| (joined.ran, joined.failed));
        // Its failures are logged by the end itself; nothing is left to fail here.
        if end_unverdicted(&Unverdicted {
            node: &self.node,
            stream: &self.stream,
            handed: self.handed,
            pending: self.pending.as_deref(),
            money: self.ordinary.as_ref().zip(self.billing.as_ref()),
            ran,
            failed,
            answered: None,
        })
        .is_err()
        {
            tracing::debug!("a DATA unit dropped before its head ended with a refused step");
        }
        // The session's retirement is held until the unit's end is sealed.
        drop(joined);
    }
}

/// A unit's session, joined: whether it ran (it reported a ran end) or failed (it ended in an
/// error or a panic), what it ran (its dials, its labels) and its retirement.
struct Joined {
    ran: bool,
    failed: bool,
    attempts: u32,
    labels: busbar_kernel::plane_driver::port_serve::Labels,
    retirement: Option<NativeTaskRetirement>,
}

/// Join a unit's session `work` once, in place: a caller dropped while it waits here still holds
/// the session (in `work`) for its own drop to join. `None` when there is no session to join.
/// Every join of a unit's session reads what it served through here.
async fn join_session(
    work: &mut Option<tokio::task::JoinHandle<Result<NativeServed, ServeError>>>,
) -> Option<Joined> {
    let joined = work.as_mut()?.await;
    *work = None;
    Some(match joined {
        Ok(Ok(served)) => {
            let (mut served, retirement) = served.into_parts();
            let (attempts, labels) = match &mut served {
                Served::Ran(ran) => (ran.attempts, std::mem::take(&mut ran.labels)),
                _ => (0, Vec::new()),
            };
            Joined {
                ran: matches!(served, Served::Ran(_)),
                failed: false,
                attempts,
                labels,
                retirement: Some(retirement),
            }
        }
        Ok(Err(_)) | Err(_) => Joined {
            ran: false,
            failed: true,
            attempts: 0,
            labels: Vec::new(),
            retirement: None,
        },
    })
}

/// What a unit with no delivery verdict is ended with ([`end_unverdicted`]): its node handle and
/// its request's original stream owner, whether that handle went to its connection's slot (whose
/// supervisor then sends the carrier receipt), its pending authority (what names its admission,
/// if its session made one), its money slot and billing (where its install made them), what
/// its joined session reported, and what the request was answered once its head came.
struct Unverdicted<'a> {
    node: &'a NativeNodeHandle,
    stream: &'a Arc<StreamOwner>,
    handed: bool,
    pending: Option<&'a NativeDataPending>,
    money: Option<(&'a Arc<NativeOrdinaryTerminalSlot>, &'a PortBilling)>,
    ran: bool,
    failed: bool,
    /// The answer of a unit whose head came (a [`DataSettlement`]'s: its status and timing) and
    /// the dials its walk made, sealed on its line; `None` before a head (the [`PreHead`] guard's
    /// end): nothing was answered.
    answered: Option<(crate::root::plane_node::Measured, u32)>,
}

/// PLACE B1 (designer 1A-reds 19:06): THE ONE END OF A UNIT THAT HAS NO VERDICT. Its answer never
/// reached a delivery verdict (no head came, its preparation was dropped or failed after the
/// install, its answer never registered or was dropped before its delivery's verdict): every such
/// end is this function's, with the same inputs, called by the pre-head guard's drop
/// ([`PreHead`]), the preparation's headless end ([`PreHead::end_headless`]), a dropped
/// settlement with no verdict ([`DataSettlement::settle_dropped`]) and a failed registration
/// ([`DataSettlement::registration_failed`]). Called once the unit's session is joined, so its
/// admission is read after the session can no longer admit; it awaits nothing.
///
/// 1. The end is elected unregistered (failed unless the session reported a ran end), with the
///    answer the request was given once its head came, so its line seals that answer's status.
/// 2. A node handle never handed to a slot means nothing was fed to a writer: this is the
///    carrier's one receipt.
/// 3. Money: an admitted unit (not a selected one, whose money is not the ordinary callback's)
///    closes as the 502 cut it is ([`cut_end`]), transferred and sealed together under the entry,
///    its transfer result at the one site of this end, [`SITE_LISTENER_NO_HEAD`]; a unit nothing
///    admitted bills nothing and has its line sealed only.
///
/// Every step is first-wins (the terminal, the receipt, the money intent), so a second end of the
/// same unit settles nothing twice. Each refused step is logged here; the first refusal is
/// returned (a refused stage leaves the entry its custody for the Node pulse).
///
/// [`SITE_LISTENER_NO_HEAD`]: crate::root::money_result::SITE_LISTENER_NO_HEAD
fn end_unverdicted(end: &Unverdicted<'_>) -> Result<(), InputError> {
    let elected = end.node.unregistered(end.ran, end.failed, end.answered);
    if let Err(error) = &elected {
        tracing::warn!(
            error = %error,
            "a DATA unit with no verdict found no entry to elect its end on"
        );
    }
    if !end.handed {
        if let Err(error) = end
            .node
            .carrier_retired(super::NativeCarrierRetired::never_handed(Arc::clone(
                end.stream,
            )))
        {
            tracing::warn!(
                error = %error,
                "a DATA unit with no verdict found no entry to retire its carrier on"
            );
        }
    }
    let admitted = end
        .pending
        .and_then(NativeDataPending::admitted)
        .filter(|admitted| admitted.selected.is_none());
    let settled = match (admitted, end.money) {
        // The session admitted the unit: its money closes as the cut it is (502, cut).
        (Some(admitted), Some((ordinary, billing))) => ordinary
            .request_terminal(&admitted.request, cut_end(end.ran))
            .map_err(|_| InputError::Invalid)
            .and_then(|()| match end.node.seal_ended() {
                Ok(true) => Ok(()),
                // The entry was not reachable: the money transfers alone.
                Ok(false) => {
                    crate::root::money_result::money_result(
                        &crate::root::money_result::SITE_LISTENER_NO_HEAD,
                        admitted.request.unit(),
                        ordinary.money_refusals_logged(),
                        &billing.drive_ordinary_terminal(ordinary),
                    );
                    Ok(())
                }
                Err(error) => Err(error),
            }),
        // Nothing admitted (no session, or one that admitted nothing): no bill, the line only.
        _ => end.node.seal_ended().map(drop),
    };
    if let Err(error) = &settled {
        tracing::warn!(
            error = %error,
            "a DATA unit with no verdict was not sealed: the Node pulse retries its stage"
        );
    }
    elected.and(settled)
}

/// SETTLE-ON-DROP (pm/designs/SPAWN-GEN.md): a settlement dropped before its unit's terminal was
/// elected (its finish torn down while it waits, an early error of its finish or its
/// registration's, a panic in its delivery, a prepared answer that found no feed) ends its unit
/// here, once. The drop itself awaits nothing and takes no lock: it fires the unit's cut, so its
/// session lets its far end go, and moves the settlement into one task on the worker's drained
/// detached set, which joins the session, elects the terminal and settles the money as the cut it
/// is, then seals. The first election stands, so a late or second path settles nothing twice.
impl Drop for DataSettlement {
    fn drop(&mut self) {
        if !std::mem::take(&mut self.armed) {
            return;
        }
        self.cut.cancel();
        if tokio::runtime::Handle::try_current().is_err() {
            // Nothing can run the settlement: the unit stays in the book, its money Open, for
            // the boot's recovery of what a process left open.
            tracing::error!(
                plane = %self.plane,
                "a DATA settlement was dropped before its terminal with no runtime to settle it: \
                 its unit is left to boot recovery"
            );
            return;
        }
        let dropped = Self {
            authority: Arc::clone(&self.authority),
            billing: self.billing.clone(),
            work: self.work.take(),
            cut: self.cut.clone(),
            retirement: self.retirement.take(),
            ran: self.ran,
            status: self.status,
            attempts: self.attempts,
            arrived_ns: self.arrived_ns,
            first_write: Arc::clone(&self.first_write),
            node: self.node.clone(),
            ordinary: Arc::clone(&self.ordinary),
            refused: self.refused,
            log: self.log.take(),
            labels: std::mem::take(&mut self.labels),
            app: Arc::clone(&self.app),
            plane: Arc::clone(&self.plane),
            // The task's own value settles by running, never by being dropped again.
            armed: false,
            verdict: self.verdict,
            stream: Arc::clone(&self.stream),
            handed: std::sync::atomic::AtomicBool::new(*self.handed.get_mut()),
        };
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::TaskSpawn);
        drop(busbar_kernel::detached::spawn_detached(
            dropped.settle_dropped(),
        ));
    }
}

impl DataSettlement {
    /// The unit's node handle, for its connection's slot: the supervisor sends the carrier receipt
    /// of every slot holding one, so a settlement whose handle went out never sends its own.
    pub(super) fn native_node_handle(&self) -> Option<NativeNodeHandle> {
        self.handed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Some(self.node.clone())
    }

    /// The answer's request counter and duration distribution, timed from the request's arrival
    /// reading to `ended_ns` and labelled with the serving plane instance, the wire format its
    /// plane stated (the `ingress` label fact; `unresolved` when it stated none) and `member_set`
    /// (`unresolved` for a refusal decided before a member set was).
    fn record_request(&self, member_set: Option<&str>, ended_ns: u64) {
        let ingress = self
            .labels
            .iter()
            .find_map(|(name, value)| match value {
                busbar_ports::FactVal::Text(text) if &**name == "ingress" => Some(&**text),
                _ => None,
            })
            .unwrap_or(busbar_kernel::telemetry::MEMBER_SET_LABEL_UNRESOLVED);
        let lasted = std::time::Duration::from_nanos(ended_ns.saturating_sub(self.arrived_ns));
        busbar_kernel::telemetry::native_request_finished(
            &self.app,
            &self.plane,
            ingress,
            member_set
                .filter(|set| !set.is_empty())
                .unwrap_or(busbar_kernel::telemetry::MEMBER_SET_LABEL_UNRESOLVED),
            self.status,
            lasted.as_secs_f64(),
        );
    }

    /// The unit request-log record, delivered as its line seals, with its member group,
    /// answer, labels and sealed facts (`None` where no line was staged).
    fn export_log(
        &self,
        answered: crate::root::plane_node::Measured,
        group: Option<&str>,
        sealed: Option<&SealedFacts>,
    ) {
        let Some(log) = &self.log else {
            return;
        };
        busbar_kernel::export::deliver_native_request_log(
            &log.app,
            &busbar_kernel::export::NativeRequestLog {
                correlation_id: log.unit_id.as_deref(),
                member_set: group.filter(|group| !group.is_empty()),
                status: answered.status,
                latency_ms: answered.total_us / 1_000,
                labels: &self.labels,
                sealed: sealed.map(|sealed| busbar_kernel::export::SealedLine {
                    attributes: &sealed.attributes,
                    classes: &sealed.classes,
                }),
            },
        );
    }

    /// What the line `inputs` seals states, read only where a `logs` sink takes the unit's
    /// record: its attributes, by the declarations of the planes the generation configures.
    fn sealed_facts(&self, inputs: &busbar_kernel_audit::AuditInputs) -> Option<SealedFacts> {
        let app = &self.log.as_ref()?.app;
        Some(SealedFacts::of(inputs, &|key: &str| {
            crate::root::units_admin::bound::configured_plane(app, key)
        }))
    }

    /// Elect the original terminal intent in the Node-owned slot, then attempt its one
    /// transfer and seal the unit's one audit line with it, under the Node entry, so its
    /// checkpoint is never judged before the line exists (MONEY-CKPT-SEAL). A failed transfer or
    /// stage retains the intent and Open; the Node pulse retries it. Neither step is a receipt:
    /// the Node entry stays until the checkpoint R confirms. What the staged line states, where
    /// a `logs` sink takes the unit's record.
    fn ordinary_terminal(
        &self,
        request: &busbar_kernel::plane_driver::request_admission::AdmittedRequest,
        end: busbar_kernel::plane_driver::UnitEnd,
    ) -> Result<Option<SealedFacts>, InputError> {
        self.ordinary
            .request_terminal(request, end)
            .map_err(|_| InputError::Invalid)?;
        // A refused stage fails the finish; the Node entry keeps its custody for the pulse.
        match self
            .node
            .seal_ended_reading(|inputs| self.sealed_facts(inputs))?
        {
            Some(sealed) => Ok(sealed),
            None => {
                crate::root::money_result::money_result(
                    &crate::root::money_result::SITE_LISTENER_FINISH,
                    request.unit(),
                    self.ordinary.money_refusals_logged(),
                    &self.billing.drive_ordinary_terminal(&self.ordinary),
                );
                Ok(None)
            }
        }
    }

    /// Join the unit's session once, in place: a settlement dropped while it waits here still
    /// holds the session for its drop to join. Whether the session failed; what it ran (its
    /// dials, its labels) and its retirement are kept.
    async fn join_work(&mut self) -> bool {
        let Some(joined) = join_session(&mut self.work).await else {
            return false;
        };
        self.ran = joined.ran;
        if joined.ran {
            self.attempts = joined.attempts;
            self.labels = joined.labels;
        }
        if joined.retirement.is_some() {
            self.retirement = joined.retirement;
        }
        joined.failed
    }

    /// This settlement's unit as [`end_unverdicted`] ends it: its node handle `handed` to its
    /// connection's slot or not, its session `failed` or not. A settlement exists once its head
    /// came: the request was answered its status, timed to now, as a delivered answer is.
    fn unverdicted(&self, handed: bool, failed: bool) -> Unverdicted<'_> {
        let first_write = self.first_write.load(std::sync::atomic::Ordering::Acquire);
        let answered = crate::root::plane_node::Measured::of(
            self.status,
            self.arrived_ns,
            (first_write != 0).then_some(first_write),
            busbar_kernel::store::monotonic_ns(),
        );
        Unverdicted {
            node: &self.node,
            stream: &self.stream,
            handed,
            pending: Some(&*self.authority),
            money: Some((&self.ordinary, &self.billing)),
            ran: self.ran,
            failed,
            answered: Some((answered, self.attempts)),
        }
    }

    /// The settlement of a value dropped before its unit's terminal ([`Drop`]), as its own task:
    /// its session joined (its cut already fired), its terminal elected (on its delivery's
    /// verdict when its finish was handed one; else as an answer that never reached its client,
    /// whose carrier receipt is the physical half), its money settled as the cut it is and its
    /// line sealed. The first election stands: an end already elected is not replaced, and a
    /// money terminal already requested is not requested again.
    async fn settle_dropped(mut self) {
        let failed = self.join_work().await;
        let Some(verdict) = self.verdict else {
            // No verdict: the one end of a unit with no verdict. SETTLE-ON-DROP-2: a node handle
            // that never reached its connection's slot gets no supervisor receipt and nothing of
            // the answer was fed to a writer, so that end sends its carrier's one receipt.
            let handed = self.handed.load(std::sync::atomic::Ordering::Relaxed);
            if end_unverdicted(&self.unverdicted(handed, failed)).is_err() {
                tracing::debug!(
                    plane = %self.plane,
                    "a dropped DATA settlement with no verdict ended with a refused step"
                );
            }
            return;
        };
        let first_write = self.first_write.load(std::sync::atomic::Ordering::Acquire);
        let answered = crate::root::plane_node::Measured::of(
            self.status,
            self.arrived_ns,
            (first_write != 0).then_some(first_write),
            busbar_kernel::store::monotonic_ns(),
        );
        let elected =
            self.node
                .delivered(&verdict, None, answered, self.attempts, self.ran, failed);
        if let Err(error) = elected {
            tracing::warn!(
                plane = %self.plane,
                error = %error,
                "a dropped DATA settlement found no entry to elect its unit's end on"
            );
        }
        let settled = match self.authority.admitted() {
            // A selected unit's money is not the ordinary callback's (its finish refuses it, above):
            // its line is sealed only, until the selected admission is deleted
            // (CORRECT-NOW-MONEY section 1; no production path admits one today).
            Some(admitted) if admitted.selected.is_none() => self
                .ordinary_terminal(&admitted.request, cut_end(self.ran))
                .map(drop),
            _ => self.node.seal_ended().map(drop),
        };
        if let Err(error) = settled {
            tracing::warn!(
                plane = %self.plane,
                error = %error,
                "a dropped DATA settlement's end was not sealed: the Node pulse retries its stage"
            );
        }
    }

    /// Registration never exposed a response feed. The caller first drops the unpublished
    /// body so its blocked producer can stop, then retains this join through actual retirement.
    /// Ended (not cut short), the unit's node handle is handed out with its result, for the
    /// connection's slot, whose supervisor then sends the carrier receipt: a registration end cut
    /// short (a panic, its future dropped) never handed it, so its drop retires the carrier
    /// itself, and exactly one receipt is ever sent (SETTLE-ON-DROP-2).
    pub(super) async fn registration_failed(
        mut self,
    ) -> (Result<(), InputError>, NativeNodeHandle) {
        let ended = self.end_unregistered().await;
        *self.handed.get_mut() = true;
        (ended, self.node.clone())
    }

    /// [`Self::registration_failed`]'s end of the unit: its session joined, then the one end of a
    /// unit with no verdict ([`end_unverdicted`]: elected unregistered, its money settled as the
    /// cut it is). Never registered: the node handle goes to the connection's slot with this end's
    /// result, so W04's carrier receipt is the physical half of its terminal. Fails unless the
    /// unit was billed (an ordinary admitted unit) and its session did not fail.
    async fn end_unregistered(&mut self) -> Result<(), InputError> {
        let failed = self.join_work().await;
        let ended = end_unverdicted(&self.unverdicted(true, failed));
        // The end ran: a refused stage is the Node pulse's to retry, not the drop's.
        self.armed = false;
        ended?;
        let billed = self
            .authority
            .admitted()
            .is_some_and(|admitted| admitted.selected.is_none());
        if failed || !billed {
            Err(InputError::Invalid)
        } else {
            Ok(())
        }
    }

    pub(super) async fn finish(
        mut self,
        delivery: &RegisteredDelivery,
        snapshot: &DeliverySnapshot,
    ) -> Result<(), InputError> {
        // The client is gone (the delivery's verdict is final and failed): nothing more reaches it,
        // so its session lets the far end go now rather than wait on a silent one.
        if matches!(snapshot.terminal, Some(DeliveryTerminal::Failed(_))) {
            self.cut.cancel();
        }
        // The answer was sent: its delivery's verdict is the physical proof its unit retires on,
        // should this finish end before its terminal (its slot is then gone, and no carrier
        // receipt follows).
        if snapshot.terminal.is_some() {
            self.verdict = Some(*snapshot);
        }
        let work_failed = self.join_work().await;
        // The answer's last frame is handed over once its delivery's terminal joined: the one
        // reading that ends its timing.
        let ended_ns = busbar_kernel::store::monotonic_ns();
        if snapshot.terminal.is_none() || delivery.reader().snapshot() != *snapshot {
            return Err(InputError::Invalid);
        }
        // A REFUSAL DECIDED BEFORE MONEY: no unit was admitted and nothing is billed. Its
        // registered delivery retires the unit, whose one line seals the refusal; the unit then
        // leaves the Node as a served one does, with no money to join.
        if let Some(outcome) = self.refused {
            if self.authority.admitted().is_some()
                || self.authority.execution().is_some()
                || delivery.admission().is_some()
                || delivery.reader().key() != delivery.key()
            {
                return Err(InputError::Invalid);
            }
            let sealed = delivery.reader().record().and_then(|record| {
                busbar_kernel_audit::DeliveryFacts::new(
                    record.state,
                    record.reason,
                    record.body_bytes,
                )
            });
            let first_write = self.first_write.load(std::sync::atomic::Ordering::Acquire);
            let answered = crate::root::plane_node::Measured::of(
                self.status,
                self.arrived_ns,
                (first_write != 0).then_some(first_write),
                ended_ns,
            );
            self.node
                .refused(delivery.key().unit, snapshot, sealed, answered, outcome)?;
            // The refusal is the unit's elected end: nothing is left for a drop to settle.
            self.armed = false;
            // Staged now, as an admitted unit's end is: a refused stage fails the finish, and the
            // Node pulse retries the same step. The record carries what the staged line states.
            let line = self
                .node
                .seal_ended_reading(|inputs| self.sealed_facts(inputs))?;
            let facts = line.as_ref().and_then(Option::as_ref);
            self.record_request(None, ended_ns);
            self.export_log(answered, None, facts);
            return Ok(());
        }
        let admitted = self.authority.admitted().ok_or(InputError::Invalid)?;
        let original = delivery.admission().ok_or(InputError::Invalid)?;
        if !original.same_admission(&admitted.request) {
            return Err(InputError::Invalid);
        }
        // r2: the ACK-created loan is authority only when its reader key is its stored key and
        // that key names this same original unit.
        if delivery.reader().key() != delivery.key() || delivery.key().unit != Some(original.unit())
        {
            return Err(InputError::Invalid);
        }
        let mut end = end_of(u32::from(self.status), self.ran);
        end.cut = matches!(snapshot.terminal, Some(DeliveryTerminal::Failed(_)));
        // THE DELIVERY RECORD (OPEN-3 18): the verdict is final (its terminal is checked above),
        // and the connection froze its record with it; the unit's line seals it. It never stands
        // in the way of the unit's settlement: a record the audit's tags could not state is sealed
        // as none, never guessed.
        let sealed = delivery.reader().record().and_then(|record| {
            busbar_kernel_audit::DeliveryFacts::new(record.state, record.reason, record.body_bytes)
        });
        let first_write = self.first_write.load(std::sync::atomic::Ordering::Acquire);
        let answered = crate::root::plane_node::Measured::of(
            self.status,
            self.arrived_ns,
            (first_write != 0).then_some(first_write),
            ended_ns,
        );
        // Delivered output retired at delivery: the verified snapshot is the physical proof.
        self.node.delivered(
            snapshot,
            sealed,
            answered,
            self.attempts,
            self.ran,
            work_failed,
        )?;
        self.record_request(Some(admitted.request.member_set()), ended_ns);
        let set = Some(admitted.request.member_set());
        // This first cohort uses the adopted ordinary DATA callback. Selected activation
        // requires its finite route ceiling and actual Node audit admission producer.
        if admitted.selected.is_some() {
            self.export_log(answered, set, None);
            return Err(InputError::Invalid);
        }
        // The record is delivered as the unit's line seals, carrying what that line states.
        let line = self.ordinary_terminal(original, end);
        // The money terminal ran: a refused stage is the Node pulse's to retry, not the drop's.
        self.armed = false;
        let line = line?;
        self.export_log(answered, set, line.as_ref());
        if work_failed {
            Err(InputError::Invalid)
        } else {
            Ok(())
        }
    }
}

struct ChargedBytes {
    bytes: Vec<u8>,
    _credit: StorageCredit,
}
impl AsRef<[u8]> for ChargedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct RefusalBody {
    items: std::vec::IntoIter<ToClient>,
    credit: StorageCredit,
    source: StorageSource,
    trailer_credit: Option<StorageCredit>,
    trailers: bool,
    ended: bool,
}
impl http_body::Body for RefusalBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let result = match self.items.next() {
            Some(ToClient::Body(bytes)) if !self.trailers => self
                .credit
                .split(bytes.capacity())
                .map(|credit| {
                    Frame::data(Bytes::from_owner(ChargedBytes {
                        bytes,
                        _credit: credit,
                    }))
                })
                .map_err(|_| ()),
            Some(ToClient::Trailers(values)) if !self.trailers => {
                match fields(&self.source, values) {
                    Ok((headers, credit)) => {
                        self.trailers = true;
                        self.trailer_credit = Some(credit);
                        Ok(Frame::trailers(headers))
                    }
                    Err(()) => Err(()),
                }
            }
            Some(ToClient::End) if self.items.as_slice().is_empty() => {
                self.ended = true;
                return Poll::Ready(None);
            }
            _ => Err(()),
        };
        match result {
            Ok(frame) => Poll::Ready(Some(Ok(frame))),
            Err(()) => {
                self.ended = true;
                Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "native refusal producer ended without valid END",
                ))))
            }
        }
    }
    fn is_end_stream(&self) -> bool {
        self.ended
    }
}

/// Whose a refusal is when its session handed out no head (the headless branch of a DATA answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadlessRefusal {
    /// Decided before money: no unit was admitted; `NativeTaskRetirement::refuse` takes it and it
    /// settles as a refusal.
    BeforeMoney,
    /// Decided after money (the unit is executing: a checkpoint's cut, a plane's or core's refusal
    /// after the walk): no pre-money custody can take it, so it is the executing unit's answer and
    /// settles as an admitted unit that did not run.
    Executing,
}

fn headless_refusal(executing: bool) -> HeadlessRefusal {
    if executing {
        HeadlessRefusal::Executing
    } else {
        HeadlessRefusal::BeforeMoney
    }
}

pub(super) fn refusal_response(
    items: Vec<ToClient>,
    source: &StorageSource,
) -> Result<Response, InputError> {
    let mut extent = items
        .capacity()
        .checked_mul(std::mem::size_of::<ToClient>())
        .ok_or(InputError::Capacity)?;
    for item in &items {
        let bytes = match item {
            ToClient::Head { fields, .. } | ToClient::Trailers(fields) => fields.iter().try_fold(
                fields
                    .capacity()
                    .checked_mul(std::mem::size_of::<(Vec<u8>, Vec<u8>)>())
                    .ok_or(InputError::Capacity)?,
                |sum, (name, value)| {
                    sum.checked_add(name.capacity())
                        .and_then(|sum| sum.checked_add(value.capacity()))
                        .ok_or(InputError::Capacity)
                },
            )?,
            ToClient::Body(bytes) | ToClient::Msg { bytes, .. } => bytes.capacity(),
            ToClient::End => 0,
        };
        extent = extent.checked_add(bytes).ok_or(InputError::Capacity)?;
    }
    let credit = source
        .try_reserve(extent)
        .map_err(|_| InputError::Capacity)?;
    let mut items = items.into_iter();
    let Some(ToClient::Head {
        status,
        fields: mut values,
    }) = items.next()
    else {
        return Err(InputError::Invalid);
    };
    // A refusal is a whole answer (head, body pieces, end; no trailers): state its length, so it
    // leaves under Content-Length and not chunked, unless its head already states one.
    let rest = items.as_slice();
    if !rest
        .iter()
        .any(|item| matches!(item, ToClient::Trailers(_)))
        && !values
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(b"content-length"))
    {
        let length: usize = rest
            .iter()
            .map(|item| match item {
                ToClient::Body(bytes) => bytes.len(),
                _ => 0,
            })
            .sum();
        values.push((b"content-length".to_vec(), length.to_string().into_bytes()));
    }
    let (headers, head_credit) = fields(source, values).map_err(|_| InputError::Capacity)?;
    let status = StatusCode::from_u16(status).map_err(|_| InputError::Invalid)?;
    let mut response = Response::new(Body::new(RefusalBody {
        items,
        credit,
        source: source.clone(),
        trailer_credit: None,
        trailers: false,
        ended: false,
    }));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response.extensions_mut().insert(Arc::new(head_credit));
    Ok(response)
}

struct BodyItem {
    frame: Frame<Bytes>,
    trailers: Option<StorageCredit>,
}

struct DataBody {
    receiver: mpsc::Receiver<BodyItem>,
    ended: Arc<std::sync::atomic::AtomicBool>,
    trailer_credit: Option<StorageCredit>,
    failed: bool,
    /// Where a unit's answer keeps the reading of its first body write (`None`: no unit times
    /// this answer).
    first_write: Option<Arc<std::sync::atomic::AtomicU64>>,
}
impl http_body::Body for DataBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.failed {
            return Poll::Ready(None);
        }
        match self.receiver.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(item)) => {
                if item.trailers.is_some() {
                    self.trailer_credit = item.trailers;
                }
                // The first body write: one reading, kept once (a later write never moves it).
                if let Some(first) = self
                    .first_write
                    .take_if(|_| item.frame.data_ref().is_some_and(|bytes| !bytes.is_empty()))
                {
                    first.store(
                        busbar_kernel::store::monotonic_ns(),
                        std::sync::atomic::Ordering::Release,
                    );
                }
                Poll::Ready(Some(Ok(item.frame)))
            }
            Poll::Ready(None) if self.ended.load(std::sync::atomic::Ordering::Acquire) => {
                Poll::Ready(None)
            }
            Poll::Ready(None) => {
                self.failed = true;
                Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "native DATA producer ended without END",
                ))))
            }
        }
    }
}

type Head = (u16, HeaderMap, Arc<StorageCredit>);
struct SinkState {
    head: Option<oneshot::Sender<Head>>,
    /// The bounded `mpsc(1)` to the response body, polled for room by the session's own task: at most one body
    /// item in flight, and the session waits (it is not a thread that blocks) until the body has taken it.
    body: Option<tokio_util::sync::PollSender<BodyItem>>,
    trailers: bool,
}
/// How a session's plane is charged for a breach only this HTTP projection can see (the port's one
/// `charge` entry: its instance is quarantined and `plugin_fault` audited).
pub(super) type PlaneFault = Arc<dyn Fn(busbar_plugin_abi::fail::FaultReason) + Send + Sync>;

/// The plane fault of `seat`: its port's `charge`.
pub(super) fn plane_fault(seat: &PortSeat) -> PlaneFault {
    let port = seat.driver.port();
    Arc::new(move |reason| port.charge(reason))
}

struct Sink {
    ending: Option<
        tokio::sync::watch::Receiver<
            Option<busbar_kernel::plane_driver::port_session::SessionEnding>,
        >,
    >,
    source: StorageSource,
    state: Mutex<SinkState>,
    ended: Arc<std::sync::atomic::AtomicBool>,
    /// Charges the plane whose session writes to this sink.
    fault: PlaneFault,
    /// The request's cancellation ([`ClientSink::cut`]); `None` where the sink serves no request.
    cut: Option<tokio_util::sync::CancellationToken>,
}

fn fields(source: &StorageSource, fields: HeadFields) -> Result<(HeaderMap, StorageCredit), ()> {
    use axum::http::header::{HeaderMapPlan, ProjectionError};
    let plan = HeaderMapPlan::for_values(fields.len()).map_err(|_| ())?;
    let credit = source
        .try_reserve(plan.allocation_bytes())
        .map_err(|_| ())?;
    let map = HeaderMap::try_from_plan(
        plan,
        fields.into_iter().map(|(mut name, value)| {
            let name_credit = source
                .try_reserve(name.capacity())
                .map_err(|_| ProjectionError::Capacity)?;
            let value_credit = source
                .try_reserve(value.capacity())
                .map_err(|_| ProjectionError::Capacity)?;
            name.make_ascii_lowercase();
            let name = HeaderName::from_lowercase_shared(Bytes::from_owner(ChargedBytes {
                bytes: name,
                _credit: name_credit,
            }))
            .map_err(|_| ProjectionError::InvalidField)?;
            let value = HeaderValue::from_maybe_shared(Bytes::from_owner(ChargedBytes {
                bytes: value,
                _credit: value_credit,
            }))
            .map_err(|_| ProjectionError::InvalidField)?;
            Ok((name, value))
        }),
    )
    .map_err(|_| ())?;
    Ok((map, credit))
}

/// Whether the HTTP wire can carry a head: an HTTP status, every field name a token and every
/// value a field value.
fn wire_fit(status: u16, values: &HeadFields) -> bool {
    StatusCode::from_u16(status).is_ok()
        && values.iter().all(|(name, value)| {
            HeaderName::from_bytes(name).is_ok() && HeaderValue::from_bytes(value).is_ok()
        })
}

impl Sink {
    /// One item, whose body room (if it needs any) is already reserved.
    fn put(&self, state: &mut SinkState, item: ToClient) -> Result<(), ()> {
        match item {
            ToClient::Head {
                status,
                fields: values,
            } => {
                // A head the HTTP wire cannot carry is the plane's fault: nothing of it is
                // published and its plane is charged, once.
                if !wire_fit(status, &values) {
                    (self.fault)(busbar_plugin_abi::fail::FaultReason::OnceRule);
                    return Err(());
                }
                let (headers, credit) = fields(&self.source, values)?;
                state
                    .head
                    .take()
                    .ok_or(())?
                    .send((status, headers, Arc::new(credit)))
                    .map_err(|_| ())?;
            }
            ToClient::Body(bytes) => {
                let credit = self.source.try_reserve(bytes.capacity()).map_err(|_| ())?;
                let bytes = Bytes::from_owner(ChargedBytes {
                    bytes,
                    _credit: credit,
                });
                state
                    .body
                    .as_mut()
                    .ok_or(())?
                    .send_item(BodyItem {
                        frame: Frame::data(bytes),
                        trailers: None,
                    })
                    .map_err(|_| ())?;
            }
            ToClient::Trailers(values) => {
                let (headers, credit) = fields(&self.source, values)?;
                state.trailers = true;
                state
                    .body
                    .as_mut()
                    .ok_or(())?
                    .send_item(BodyItem {
                        frame: Frame::trailers(headers),
                        trailers: Some(credit),
                    })
                    .map_err(|_| ())?;
            }
            ToClient::End => {
                self.ended.store(true, std::sync::atomic::Ordering::Release);
                state.body.take();
            }
            ToClient::Msg { .. } => return Err(()),
        }
        Ok(())
    }
}

impl ClientSink for Sink {
    fn ending(
        &self,
    ) -> Option<
        tokio::sync::watch::Receiver<
            Option<busbar_kernel::plane_driver::port_session::SessionEnding>,
        >,
    > {
        self.ending.clone()
    }

    fn poll_items(&self, cx: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut items = ClientBatch::new(items);
        while let Some(next) = items.front() {
            if matches!(next, ToClient::Body(_) | ToClient::Trailers(_)) {
                if state.head.is_some() || state.trailers {
                    state.body.take();
                    return Poll::Ready(false);
                }
                // The body's one slot: wait (this task's waker is kept) until the response body took the last item.
                let Some(body) = state.body.as_mut() else {
                    return Poll::Ready(false);
                };
                match body.poll_reserve(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => {
                        state.body.take();
                        return Poll::Ready(false);
                    }
                    Poll::Ready(Ok(())) => {}
                }
            }
            let item = items.take_front();
            if self.put(&mut state, item).is_err() {
                state.body.take();
                return Poll::Ready(false);
            }
        }
        Poll::Ready(true)
    }

    fn cut(&self) -> Option<tokio_util::sync::CancellationToken> {
        self.cut.clone()
    }
}

/// A DATA request its route's chain denied (credential, policy or replay) is answered with the
/// listener's one unauthenticated refusal under the denial's own custody. Any other failure (an
/// unavailable verifier, a deadline, a foreign input) grants no answer: the request is cancelled.
fn denied(
    request: CompletingPhysicalRequest,
    failed: busbar_kernel::auth::native_data::DataPreparationFailed,
    route: &busbar_kernel::auth::native_data::NativeDataRoute,
    seat: &PortSeat,
) -> Result<DataResponse, DataPrepareError> {
    let (response, refusal) = refuse_prepared(request, failed, route, seat)?;
    Ok(DataResponse {
        response,
        authority: DataAuthority::Refused(refusal),
        settlement: None,
    })
}

/// The answer to a preparation the route's chain or key policy refused, by the refusal table: the
/// one 401 for a caller that is not verified (with the route's declared challenge), 503 when the
/// verifier could not answer, 409 for a replay; and for a verified caller 403, rendered by the
/// route's plane in its own wire format. A failure that is no row of the table (the request ended, a
/// foreign input) has no answer: the request is cancelled.
pub(super) fn refuse_prepared(
    request: CompletingPhysicalRequest,
    failed: busbar_kernel::auth::native_data::DataPreparationFailed,
    route: &busbar_kernel::auth::native_data::NativeDataRoute,
    seat: &PortSeat,
) -> Result<(Response, busbar_kernel::inbound::native::PhysicalRefusal), InputError> {
    // A failure with no row ends the request unanswered: its reason is said here, or the close
    // names no layer at all.
    let reason = failed.reason();
    let busbar_kernel::auth::native_data::DataPreparationFailed::Denied(denial) = failed else {
        if reason == busbar_kernel::auth::native_data::DataRefused::UnpaidCredentials {
            // A request that cannot pay for its credential lines (CRED-ONCE) ends unanswered:
            // answering would cost memory it does not have. Warned at most once a window per
            // listener, naming how many were held back since the last warning.
            static UNPAID: std::sync::LazyLock<busbar_kernel::refresh::Throttle> =
                std::sync::LazyLock::new(|| {
                    busbar_kernel::refresh::Throttle::new(std::time::Duration::from_secs(60))
                });
            let listener = request.binding().slot();
            if let Some(held_back) = UNPAID.pass(listener, std::time::Instant::now()) {
                tracing::warn!(
                    listener,
                    ?reason,
                    held_back,
                    "a data preparation ended with no answer: the request could not pay for its \
                     credential lines (at most one warning a minute per listener)"
                );
            }
            // Told apart from any other failure: its connection counts it (`credential_budget`).
            return Err(InputError::UnpaidCredentials);
        }
        tracing::warn!(
            ?reason,
            "a data preparation ended with no answer (not a denial)"
        );
        return Err(InputError::Invalid);
    };
    let binding = request.binding().clone();
    let Some(refusal) = reason.refusal(super::answer::presented(&binding, route.withheld())) else {
        tracing::warn!(
            ?reason,
            "a data preparation denial has no refusal row: no answer"
        );
        return Err(InputError::Invalid);
    };
    let response = if reason.after_verification() {
        let RouteTarget::Plane(target) = binding.route().target() else {
            return Err(InputError::Invalid);
        };
        let head = binding.snapshot().map_err(|_| InputError::Capacity)?;
        super::answer::route(
            &binding,
            refusal,
            true,
            "",
            route.challenge(),
            Some(super::answer::Renderer {
                seat,
                route: target.mounted().route,
                head: &head,
                withheld: route.withheld(),
                request_id: binding.invocation().request_id().get(),
            }),
        )?
    } else if let RouteTarget::Plane(target) = binding.route().target() {
        // Before verification: core's row, in the route's wire format where its plane renders every
        // refusal there (D_REFUSAL_ENVELOPE).
        super::answer::before_verification(
            &binding,
            refusal,
            route.challenge(),
            seat,
            target.mounted().route,
        )?
    } else {
        super::answer::core(&binding, refusal, false, "", route.challenge())?
    };
    let physical = request.refuse_data(denial)?;
    Ok((response, physical))
}

/// The client side of one plane session: the sink the session writes to and what the listener
/// reads from it. The data path and the unbilled path both serve through it.
pub(super) struct ClientPipe {
    sink: Arc<Sink>,
    pub(super) head: oneshot::Receiver<Head>,
    body: mpsc::Receiver<BodyItem>,
    ended: Arc<std::sync::atomic::AtomicBool>,
}

/// The producer's end of a [`ClientPipe`], moved into the session's task.
pub(super) struct ClientProducer(Arc<Sink>);

impl ClientProducer {
    pub(super) fn sink(&self) -> Arc<dyn ClientSink> {
        self.0.clone()
    }

    /// Closing an unfinished producer reports a body error; it never manufactures END.
    pub(super) fn close(self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.head.take();
        state.body.take();
    }
}

impl ClientPipe {
    /// `fault`: how the plane whose session writes to this pipe is charged ([`plane_fault`]);
    /// `cut`: the request's cancellation, when the pipe serves one ([`ClientSink::cut`]).
    pub(super) fn open(
        source: StorageSource,
        fault: PlaneFault,
        cut: Option<tokio_util::sync::CancellationToken>,
    ) -> (Self, ClientProducer) {
        let (head_tx, head) = oneshot::channel();
        let (body_tx, body) = mpsc::channel(1);
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink = Arc::new(Sink {
            ending: None,
            source,
            state: Mutex::new(SinkState {
                head: Some(head_tx),
                body: Some(tokio_util::sync::PollSender::new(body_tx)),
                trailers: false,
            }),
            ended: ended.clone(),
            fault,
            cut,
        });
        (
            Self {
                sink: sink.clone(),
                head,
                body,
                ended,
            },
            ClientProducer(sink),
        )
    }

    /// The response of a session that wrote its head: the body is read from the session as the
    /// client takes it.
    pub(super) fn response(self, head: Head) -> Response {
        let (status, headers, credit) = head;
        let mut response = Response::new(Body::new(DataBody {
            receiver: self.body,
            ended: self.ended,
            trailer_credit: None,
            failed: false,
            first_write: None,
        }));
        *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
        *response.headers_mut() = headers;
        response.extensions_mut().insert(credit);
        drop(self.sink);
        response
    }
}

pub(super) async fn prepare(
    request: CompletingPhysicalRequest,
    slot: Arc<NativeSlot>,
    node: Arc<Node>,
    stream_owner: Arc<StreamOwner>,
) -> Result<DataResponse, DataPrepareError> {
    prepare_for(request, slot, node, stream_owner, None).await
}

/// [`prepare`], and for an upgrade request (`upgrade`, `listener_native_upgrade.rs`) the two things
/// it adds: core's own refusal before any 101, answered once the caller is verified and before the
/// request's admission completes; and the caller's side of the session, which is HTTP's until the
/// plane commits with RESPOND(101) and the session's messages after it. The admission, the unit,
/// its money and its settlement are this one path's for both.
pub(super) async fn prepare_for(
    mut request: CompletingPhysicalRequest,
    slot: Arc<NativeSlot>,
    node: Arc<Node>,
    stream_owner: Arc<StreamOwner>,
    upgrade: Option<super::upgrade::UpgradeRequest>,
) -> Result<DataResponse, DataPrepareError> {
    let binding = request.binding().clone();
    let routes = binding
        .prepared()
        .data()
        .ok_or(InputError::Invalid)?
        .downcast::<crate::root::serve::DataRoutes>()
        .map_err(|_| InputError::Invalid)?;
    let original_node = routes.post.node().ok_or(InputError::Invalid)?;
    if !Arc::ptr_eq(&original_node, &node) {
        return Err(DataPrepareError::Input(InputError::Invalid));
    }
    let RouteTarget::Plane(target) = binding.route().target() else {
        return Err(DataPrepareError::Input(InputError::Invalid));
    };
    let route = target.mounted().route;
    let seat = routes
        .served
        .ports
        .iter()
        .find(|seat| seat.driver.caller().same_incarnation(target.caller()))
        .cloned()
        .ok_or(InputError::Invalid)?;
    // The plane instance the answer's request series are labelled with.
    let serving_plane: Arc<str> = Arc::from(seat.instance.as_str());
    let billing = routes.served.billing.clone().ok_or(InputError::Invalid)?;
    let data_route = slot.data_for(&binding).map_err(|_| InputError::Invalid)?;
    let deadline = binding.deadline().ok_or(InputError::Invalid)?;
    let mono_ns = binding.mono_ns().ok_or(InputError::Invalid)?;
    let preparation = request
        .begin_data_preparation()
        .map_err(|_| InputError::Invalid)?;
    // Auth first: the route's chain verifies the credential before anything of the request is
    // lent to the plane.
    let pending = match data_route
        .prepare(
            preparation,
            busbar_ports::CallCx {
                deadline,
                request_id: binding.invocation().request_id().get(),
                stack: Default::default(),
                mono_ns,
            },
        )
        .await
    {
        Ok(pending) => pending,
        Err(failed) => return denied(request, failed, &data_route, &seat),
    };
    // An upgrade request: core's own refusal before any 101 (it does not ask to switch, or the
    // listener cannot carry it) is answered now, to a caller the chain has just verified and
    // before anything is counted against its key. Otherwise the connection's carrier is known.
    let carrier = match &upgrade {
        None => None,
        Some(asked) => {
            let head = binding.snapshot().map_err(|_| InputError::Capacity)?;
            let terms = super::upgrade::judge(
                crate::root::port_mount::asks_upgrade(head.headers(), asked.carrier.as_ref()),
                asked.carrier.as_ref(),
                binding.stream(),
            );
            if let Some(refusal) = terms.refused {
                return denied(request, pending.refuse_input(refusal), &data_route, &seat);
            }
            terms.carrier
        }
    };
    let upgrade_owner = carrier.as_ref().map(|_| stream_owner.clone());
    // Only a verified request is lent to a selecting route's plane (a direct call on this
    // request's thread, its credential carriers withheld). A route that selects nothing is
    // admitted through the plane's own `request`.
    let pending = if data_route.selects() {
        let port = seat.driver.port();
        match pending.select(|frozen, withheld| {
            busbar_kernel::resource_admission::select_resources(&*port, frozen, withheld)
        }) {
            Ok(pending) => pending,
            Err(failed) => return denied(request, failed, &data_route, &seat),
        }
    } else {
        pending
    };
    let authorization = match pending.complete().await {
        Ok(authorization) => authorization,
        Err(failed) => return denied(request, failed, &data_route, &seat),
    };
    let authorized = request
        .complete(authorization)
        .map_err(|_| InputError::Invalid)?;
    let mut allocation = NativeDataAllocation::register(authorized)
        .map_err(|_| InputError::Invalid)?
        .with_downgrades(billing.governance());
    // BUDGET-FLEET-CAP: on a shared store, top up this node's fleet credit before admission.
    allocation.prepare_fleet_caps().await;
    let classes = seat.driver.usage_classes();
    // The unit's fee units and counts are those its route charges (DESIGN-REFINE
    // MONEY-DECLARED-UNITS): a counted unit reports none, so it settles at nothing.
    let charges = data_route.record().charges.clone();
    let fee_units = seat.driver.fee_units_charged(&charges);
    let (native_node, mut unit, ordinary) = node
        .install_native(
            &mut allocation,
            Arc::clone(&stream_owner),
            routes.post.clone(),
            &billing,
            classes.clone(),
        )
        .map_err(|(error, handle)| match handle {
            Some(handle) => {
                // PLACE: the entry was made and its install refused after: its end is the guard's,
                // its handle goes to the connection's slot with the failure.
                let mut guard = PreHead::new(handle.clone(), Arc::clone(&stream_owner), None, None);
                guard.handed_out();
                drop(guard);
                DataPrepareError::HeldNode { error, handle }
            }
            None => DataPrepareError::Input(error),
        })?;
    // PLACE: from here until its settlement takes it over, the unit's end is this guard's: a
    // preparation dropped or failed in between ends its unit once, place and entry included.
    let mut guard = PreHead::new(
        native_node.clone(),
        Arc::clone(&stream_owner),
        Some(billing.clone()),
        Some(ordinary.clone()),
    );
    unit.money.bind_charges(charges);
    // The id the unit's sealed record carries: every answer of this unit is stamped with it.
    let unit_id = node.unit_id(unit.ctx.key);
    let result: Result<DataResponse, InputError> = async {
        let callback_billing = billing.clone();
        let callback_slot = ordinary.clone();
        let callback_node = node.clone();
        // The wait a windowed block states, set once by the admission callback; a block with no
        // window leaves it empty (as `port_mount` carries it).
        let retry_after = Arc::new(Mutex::new(None::<u64>));
        let callback_retry_after = Arc::clone(&retry_after);
        let journal = unit.journal.clone();
        let pending = Arc::new(
            allocation
                .into_pending_runtime(&seat, journal, move |receipt| {
                    use busbar_kernel::refusal::RefusalMap;
                    callback_node.money_gate()?;
                    let unavailable = || {
                        busbar_kernel::refusal::CoreRefusals::new()
                            .for_core(route, busbar_plugin_abi::fail::refused::R_NO_ROUTE)
                    };
                    let request = callback_billing
                        .admit_existing_ordinary(
                            receipt.begin().map_err(|_| unavailable())?,
                            &callback_slot,
                            classes,
                            FeeRefund::PlaneFeeUnits(fee_units),
                        )
                        .map_err(|error| match error {
                            NativeAdmissionError::Blocked(blocked) => {
                                let (refusal, wait) =
                                    crate::root::port_mount::blocked_client(&blocked);
                                *callback_retry_after
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) = wait;
                                refusal
                            }
                            NativeAdmissionError::StorageCapacity => {
                                crate::root::native_refusals::client(
                                    busbar_contract::caps::ReasonCode::InFlightCap,
                                    503,
                                    "request storage capacity exhausted",
                                )
                            }
                            _ => unavailable(),
                        })?;
                    let rollback = callback_billing
                        .admission_rollback(&request)
                        .map_err(|_| unavailable())?;
                    AdmittedUnit::ordinary(request, unit, rollback).map_err(|_| unavailable())
                })
                .map_err(|_| InputError::Invalid)?,
        );
        guard.holds_pending(Arc::clone(&pending));
        native_node.bind_pending(pending.clone())?;
        let snapshot = pending.snapshot();
        let header_extent = snapshot
            .headers()
            .try_fold(0usize, |sum, (name, value)| {
                sum.checked_add(std::mem::size_of::<(String, Vec<u8>)>())?
                    .checked_add(name.len())?
                    .checked_add(value.len())
            })
            .ok_or(InputError::Capacity)?;
        let header_credit = snapshot
            .request()
            .storage()
            .try_reserve(header_extent)
            .map_err(|_| InputError::Capacity)?;
        // The DATA request's head is its charged snapshot, shared, not copied.
        let http = HttpIn::new(
            HttpHead::Snapshot(Arc::clone(snapshot)),
            snapshot.body_bytes(),
            binding.invocation().request_id().get(),
        );
        let lease = snapshot.request().clone();
        let now_s = snapshot.now_s();
        let (head_tx, mut head_rx) = oneshot::channel();
        let (body_tx, body_rx) = mpsc::channel(1);
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // The unit's own cut under the request's: the request's end fires it, and so does a failed
        // delivery (`DataSettlement::finish`) without ending the request's other waiters.
        let cut = binding.cancellation().child_token();
        guard.holds_cut(cut.clone());
        let sink = Arc::new(Sink {
            ending: Some(binding.ending()),
            source: lease.storage().clone(),
            state: Mutex::new(SinkState {
                head: Some(head_tx),
                body: Some(tokio_util::sync::PollSender::new(body_tx)),
                trailers: false,
            }),
            ended: ended.clone(),
            fault: plane_fault(&seat),
            // A cut core decides (revoked, disabled, rotated or expired key, drain) lets the
            // session's far end go at once, so the unit settles at the cut.
            cut: Some(cut.clone()),
        });
        // An upgrade request's caller side: this same sink until the plane commits with a 101, the
        // session's messages after it (`listener_native_handover.rs`).
        let pipe = carrier.zip(upgrade_owner).map(|(carrier, owner)| {
            super::handover::UpgradePipe::new(
                sink.clone(),
                Some(super::handover::HandTo {
                    carrier,
                    request: Arc::clone(snapshot),
                    withheld: Arc::clone(pending.withheld()),
                    owner,
                }),
            )
        });
        let client: Arc<dyn ClientSink> = match &pipe {
            Some(pipe) => pipe.clone(),
            None => sink.clone(),
        };
        // The walk's route step, kept only when the route headers are on (UD-34).
        let seen = crate::root::port_mount::route_seen();
        let client = crate::root::port_mount::seeing(client, seen.as_ref());
        let authority = pending.clone();
        let response_source = lease.storage().clone();
        // `Server-Timing` (off: `None`), timed from the request's arrival reading; the unit's walk
        // records its upstream round trip into it.
        let timing = busbar_kernel::router::ServerTiming::for_arrival(mono_ns);
        let measured = timing.clone();
        // DIAG-XD (B5): the request's own cancellation, read when its session ends with no head.
        let request_cut = binding.cancellation();
        let work = tokio::spawn(async move {
            let _header_credit = header_credit;
            let serving = async move {
                seat.driver
                    .serve_admitted(
                        ServeIn {
                            request: lease,
                            admission: None,
                            invocation: None,
                            route,
                            http,
                            creds: Credentials {
                                bearer: None,
                                principal: Principal::Anonymous,
                                operator: false,
                                signed: None,
                            },
                            audience: seat.audience.as_deref().unwrap_or_default(),
                            now_s,
                            unit: None,
                            upstream: seat.upstream.clone(),
                            client: Some(client),
                            carrier: seat.carrier.clone(),
                            intents: seat.intents.clone(),
                            members: Vec::new(),
                            deadline: Some(deadline),
                        },
                        authority,
                    )
                    .await
            };
            let served = match &measured {
                Some(timing) => timing.measure(serving).await,
                None => serving.await,
            };
            // Closing an unfinished producer reports a body error; Drop never manufactures END.
            let mut state = sink
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // DIAG-XD (B5): a session that fails before any head is answered an empty 502
            // below, and its error is logged nowhere else; say what ended it.
            if let (Some(_), Err(error)) = (&state.head, &served) {
                tracing::warn!(
                    served = ?error,
                    unit_cut = sink
                        .cut
                        .as_ref()
                        .is_some_and(tokio_util::sync::CancellationToken::is_cancelled),
                    request_cancelled = request_cut.is_cancelled(),
                    "DIAG a native DATA session ended with no head"
                );
            }
            state.head.take();
            state.body.take();
            served
        });
        // The guard holds the session from its spawn: a preparation dropped while it waits for
        // the head or for the session leaves the session to the guard's drop to cut and join.
        guard.holds_work(work);
        // The listener retains this future until completion. On cancellation we close the
        // unpublished response receivers, then join the session's task before settling.
        // Dropping a JoinHandle cannot establish that an upstream effect stopped.
        let head = tokio::select! {
            biased;
            head = &mut head_rx => Some(head),
            () = binding.cancelled() => None,
            () = tokio::time::sleep_until(deadline.into()) => None,
        };
        let Some(head) = head else {
            drop(head_rx);
            drop(body_rx);
            // No response was published: the unit ends here, once, by the one end of a unit with
            // no verdict (its money, when admitted, closes as the 502 cut it is). The
            // preparation fails either way; a refused step of the end is the one it fails with.
            return Err(guard
                .end_headless()
                .await
                .err()
                .unwrap_or(InputError::Invalid));
        };
        let mut output_authority = None;
        let mut refused = None;
        let first_write = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut attempts = 0;
        let (mut response, status, ran, retirement) = match head {
            Ok((status, headers, credit)) => {
                let mut response = Response::new(Body::new(DataBody {
                    receiver: body_rx,
                    ended,
                    trailer_credit: None,
                    failed: false,
                    first_write: Some(Arc::clone(&first_write)),
                }));
                let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
                *response.status_mut() = status;
                *response.headers_mut() = headers;
                response.extensions_mut().insert(credit);
                // A committed upgrade: each data frame of this answer's body is a message piece,
                // and what it is of its message is stated beside it.
                if let Some(pipe) = pipe.as_ref().filter(|pipe| pipe.switched()) {
                    response.extensions_mut().insert(pipe.kinds());
                }
                (response, status.as_u16(), false, None)
            }
            Err(_) => {
                let result = guard.joined().await.map(NativeServed::into_parts);
                match result {
                    // A REFUSAL DECIDED AFTER MONEY: the unit was admitted and is executing (a
                    // checkpoint's cut, a plane's or core's refusal after the walk), and its session
                    // handed out no head. It is no pre-money refusal (`retirement.refuse` takes only
                    // those), so it is the executing unit's answer: core's rendered items go to the
                    // client and the unit settles as an admitted unit that did not run, as the
                    // headless 502 below does. Nothing is admitted that was not.
                    Some((Served::Refused(decided), retirement))
                        if headless_refusal(pending.execution().is_some())
                            == HeadlessRefusal::Executing =>
                    {
                        // Why core refused, at info: the reason is otherwise logged nowhere.
                        tracing::info!(
                            plane = %serving_plane,
                            request_id = binding.invocation().request_id().get(),
                            status = decided.decision.status,
                            code = decided.decision.code,
                            reason = %decided.decision.text,
                            "an admitted DATA unit was refused after its session opened: core's \
                             refusal is its answer"
                        );
                        let mut response = refusal_response(decided.items, &response_source)?;
                        let wait = *retry_after
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        crate::root::port_mount::retry_header(&mut response, wait);
                        super::answer::declare_scope_challenge(
                            &mut response,
                            data_route.challenge(),
                        );
                        let status = response.status().as_u16();
                        (response, status, false, Some(retirement))
                    }
                    Some((Served::Refused(decided), retirement)) => {
                        refused = Some(refused_outcome(&decided));
                        let mut response = refusal_response(decided.items, &response_source)?;
                        let wait = *retry_after
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        crate::root::port_mount::retry_header(&mut response, wait);
                        super::answer::declare_scope_challenge(
                            &mut response,
                            data_route.challenge(),
                        );
                        let status = response.status().as_u16();
                        let physical = retirement.refuse().map_err(|_| InputError::Invalid)?;
                        output_authority = Some(DataAuthority::Refused(physical));
                        (response, status, false, None)
                    }
                    result => {
                        let (ran, retirement) = match result {
                            Some((served, retirement)) => {
                                if let Served::Ran(ran) = &served {
                                    attempts = ran.attempts;
                                }
                                (matches!(served, Served::Ran(_)), Some(retirement))
                            }
                            None => (false, None),
                        };
                        guard.session_ran(ran);
                        // DIAG-XD (B5): the empty 502, logged nowhere else.
                        tracing::warn!(
                            plane = %serving_plane,
                            request_id = binding.invocation().request_id().get(),
                            ran,
                            joined = retirement.is_some(),
                            "DIAG a DATA session ended with no head: answered an empty 502"
                        );
                        let mut response = Response::new(Body::empty());
                        *response.status_mut() = StatusCode::BAD_GATEWAY;
                        (response, 502, ran, retirement)
                    }
                }
            }
        };
        // The unit's request-log record is built only for a generation with a `logs` sink.
        let log = busbar_kernel::export::wants_request_log(binding.app()).then(|| RequestLog {
            app: Arc::clone(binding.app()),
            unit_id: unit_id.as_ref().map(ToString::to_string),
        });
        // Whole, streamed or refused, the answer names its unit (an upstream's own id is replaced).
        crate::root::port_mount::stamp_request_id(response.headers_mut(), unit_id);
        crate::root::port_mount::stamp_route(response.headers_mut(), route, seen.as_deref());
        if let Some(timing) = &timing {
            timing.stamp(response.headers_mut());
        }
        if output_authority.is_none() && pending.execution().is_none() {
            return Err(InputError::Invalid);
        }
        Ok(DataResponse {
            response,
            authority: output_authority
                .unwrap_or_else(|| DataAuthority::Executing(pending.clone())),
            settlement: Some(DataSettlement {
                authority: pending,
                billing,
                work: guard.taken_over(),
                cut,
                retirement,
                ran,
                status,
                attempts,
                arrived_ns: mono_ns,
                first_write,
                node: native_node.clone(),
                ordinary: ordinary.clone(),
                refused,
                log,
                labels: Vec::new(),
                app: Arc::clone(binding.app()),
                plane: serving_plane,
                armed: true,
                verdict: None,
                stream: stream_owner,
                handed: std::sync::atomic::AtomicBool::new(false),
            }),
        })
    }
    .await;
    result.map_err(|error| {
        // An early error after the install: the handle goes to the connection's slot with the
        // failure (its supervisor sends the carrier receipt), and the guard, still armed unless the
        // preparation elected the end itself, ends the unit as it is dropped here.
        guard.handed_out();
        drop(guard);
        DataPrepareError::HeldNode {
            error,
            handle: native_node,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn source() -> StorageSource {
        busbar_kernel::limits::process_admission::ProcessAdmission::new(0)
            .connection_storage(busbar_kernel::limits::process_admission::AdmissionClass::Data)
    }

    #[tokio::test]
    async fn native_data_stream_retains_body_and_trailers_until_actual_end() {
        let (head_tx, head_rx) = oneshot::channel();
        let (body_tx, body_rx) = mpsc::channel(1);
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink = Sink {
            ending: None,
            source: source(),
            state: Mutex::new(SinkState {
                head: Some(head_tx),
                body: Some(tokio_util::sync::PollSender::new(body_tx)),
                trailers: false,
            }),
            ended: ended.clone(),
            fault: Arc::new(|reason| panic!("a valid answer charged its plane: {reason:?}")),
            cut: None,
        };
        // The producer is a task on this same runtime: it waits for the body's one slot, it does not block.
        let producer = tokio::spawn(async move {
            let mut items = vec![
                ToClient::Head {
                    status: 200,
                    fields: Vec::new(),
                },
                ToClient::Body(b"payload".to_vec()),
                ToClient::Trailers(vec![(b"x-checksum".to_vec(), b"value".to_vec())]),
                ToClient::End,
            ];
            std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await
        });
        assert_eq!(head_rx.await.unwrap().0, 200);
        let mut body = DataBody {
            receiver: body_rx,
            ended,
            trailer_credit: None,
            failed: false,
            first_write: None,
        };
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "payload"
        );
        let trailers = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(trailers["x-checksum"], "value");
        assert!(body.frame().await.is_none());
        assert!(producer.await.unwrap());
    }

    #[tokio::test]
    async fn native_data_producer_drop_is_an_error_not_eof() {
        let (sender, receiver) = mpsc::channel(1);
        let mut body = DataBody {
            receiver,
            ended: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            trailer_credit: None,
            failed: false,
            first_write: None,
        };
        drop(sender);
        assert_eq!(
            body.frame().await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    type Charged = Arc<Mutex<Vec<busbar_plugin_abi::fail::FaultReason>>>;

    /// A client pipe whose plane's charges are kept.
    fn charging() -> (Charged, ClientPipe, ClientProducer) {
        let charged = Charged::default();
        let into = Arc::clone(&charged);
        let (pipe, producer) = ClientPipe::open(
            source(),
            Arc::new(move |reason| into.lock().unwrap().push(reason)),
            None,
        );
        (charged, pipe, producer)
    }

    fn head(status: u16, fields: &[(&str, &str)]) -> ToClient {
        ToClient::Head {
            status,
            fields: fields
                .iter()
                .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
                .collect(),
        }
    }

    /// UPG-FIX-7: a whole core refusal (head, body, end) states its length and so is not chunked;
    /// a head that states one keeps it, and an answer with trailers states none.
    #[test]
    fn a_whole_refusal_states_its_content_length() {
        let length = |items: Vec<ToClient>| {
            refusal_response(items, &source())
                .unwrap()
                .headers()
                .get(axum::http::header::CONTENT_LENGTH)
                .map(|value| value.to_str().unwrap().to_owned())
        };
        let json = [("content-type", "application/json")];
        assert_eq!(
            length(vec![
                head(401, &json),
                ToClient::Body(b"{\"error\":".to_vec()),
                ToClient::Body(b"{}}".to_vec()),
                ToClient::End,
            ]),
            Some("12".to_owned())
        );
        assert_eq!(
            length(vec![
                head(403, &[("content-length", "3")]),
                ToClient::Body(b"abc".to_vec()),
                ToClient::End,
            ]),
            Some("3".to_owned())
        );
        assert_eq!(
            length(vec![
                head(401, &json),
                ToClient::Body(b"abc".to_vec()),
                ToClient::Trailers(vec![(b"x".to_vec(), b"y".to_vec())]),
                ToClient::End,
            ]),
            None
        );
    }

    /// FIX-REFUSAL-DELIVERY: an unrendered refusal after the plane opened its session (the unit is
    /// executing, so no pre-money custody can take it) answers the client with core's status and
    /// body; it is never an invalid input that closes the connection with no answer head.
    #[tokio::test]
    async fn an_unrendered_refusal_after_open_answers_the_client_with_cores_status_and_body() {
        // Once the unit executes, the refusal is the executing unit's answer; before money it is
        // the pre-money refusal it always was.
        assert_eq!(headless_refusal(true), HeadlessRefusal::Executing);
        assert_eq!(headless_refusal(false), HeadlessRefusal::BeforeMoney);
        // What core answers when the plane cannot render it is its own plain refusal.
        let refusal = busbar_kernel::refusal::ClientRefusal {
            status: 429,
            code: busbar_plugin_abi::fail::refused::R_BUDGET,
            text: "budget exhausted".into(),
        };
        let items = busbar_kernel::plane_driver::port_auth::plain_refusal(&refusal);
        let response = refusal_response(items, &source()).expect("core's answer is a whole answer");
        assert_eq!(response.status().as_u16(), 429);
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"budget exhausted");
    }

    /// PROOF-093-F:86 (cut-root/TESTS.tsv:355, owed by P095): a whole native answer is sent under the
    /// length its head states (the plane's own content-length goes out with it, its body whole), and a
    /// streamed one states none and goes out piece by piece, each piece as the plane wrote it.
    #[tokio::test]
    async fn a_whole_answer_is_sent_under_its_length_and_a_stream_piece_by_piece() {
        for (fields, length) in [
            (
                &[
                    ("content-type", "application/json"),
                    ("content-length", "11"),
                ][..],
                Some("11"),
            ),
            (&[("content-type", "text/event-stream")][..], None),
        ] {
            let (charged, mut pipe, producer) = charging();
            let sink = producer.sink();
            let mut items = vec![
                head(200, fields),
                ToClient::Body(b"hello ".to_vec()),
                ToClient::Body(b"world".to_vec()),
                ToClient::End,
            ];
            let unit = tokio::spawn(async move {
                std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await
            });
            let stated = (&mut pipe.head).await.expect("a head");
            let response = pipe.response(stated);
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::CONTENT_LENGTH)
                    .map(|value| value.to_str().unwrap()),
                length,
                "the length stated, or none"
            );
            let mut body = response.into_body();
            let mut pieces = Vec::new();
            while let Some(frame) = body.frame().await {
                pieces.push(frame.unwrap().into_data().unwrap());
            }
            assert_eq!(pieces, ["hello ", "world"], "piece by piece, as written");
            assert!(unit.await.unwrap());
            drop(producer);
            assert!(charged.lock().unwrap().is_empty());
        }
    }

    /// PROOF-093-F:87 (cut-root/TESTS.tsv:356, owed by P095): a native streamed answer takes its next
    /// piece from the session only once the client's body took the piece before it (a window of one):
    /// the session's write of the second piece waits, and the piece stays the session's, until then.
    #[tokio::test]
    async fn an_ingress_write_waits_for_the_body_to_take_the_piece_before_it() {
        let (_charged, mut pipe, producer) = charging();
        let sink = producer.sink();
        let mut first = vec![head(200, &[]), ToClient::Body(b"a".to_vec())];
        assert!(
            std::future::poll_fn(|cx| sink.poll_items(cx, &mut first)).await,
            "the head and the first piece fit the window"
        );
        let stated = (&mut pipe.head).await.expect("a head");
        let mut body = pipe.response(stated).into_body();
        let mut second = vec![ToClient::Body(b"b".to_vec())];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            sink.poll_items(&mut cx, &mut second).is_pending(),
            "the second write waits while the first piece is untaken"
        );
        assert_eq!(second.len(), 1, "and the session still holds its piece");
        let taken = body.frame().await.expect("a frame").expect("data");
        assert_eq!(taken.into_data().expect("bytes"), "a");
        assert!(
            std::future::poll_fn(|cx| sink.poll_items(cx, &mut second)).await,
            "taken: the second write resolves"
        );
        assert!(second.is_empty());
        let taken = body.frame().await.expect("a frame").expect("data");
        assert_eq!(taken.into_data().expect("bytes"), "b");
        drop(producer);
    }

    /// PROOF-093-F:88 (cut-root/TESTS.tsv:357, owed by P095): after its head, a native unit runs on
    /// whether or not its body is read: the response is published with its head while its body is
    /// unread, the unit's write past the window waits, and the unit itself is not held: its own timer
    /// ends that wait and it runs to its end.
    #[tokio::test]
    async fn after_its_head_the_unit_runs_whether_or_not_its_body_is_read() {
        let (_charged, mut pipe, producer) = charging();
        let sink = producer.sink();
        let (told, said) = oneshot::channel();
        let unit = tokio::spawn(async move {
            let mut items = vec![
                head(200, &[("content-type", "text/event-stream")]),
                ToClient::Body(b"one".to_vec()),
            ];
            assert!(
                std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await,
                "the first piece fits the window"
            );
            let mut more = vec![ToClient::Body(b"two".to_vec())];
            let stalled = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                std::future::poll_fn(|cx| sink.poll_items(cx, &mut more)),
            )
            .await;
            let _ = told.send((stalled.is_err(), more.len()));
        });
        let stated = (&mut pipe.head).await.expect("a head");
        // The response is published; its body is never read.
        let response = pipe.response(stated);
        assert_eq!(response.status(), StatusCode::OK);
        let (stalled, untaken) = tokio::time::timeout(std::time::Duration::from_secs(5), said)
            .await
            .expect("the unit ran on with its body unread")
            .expect("the unit said how its write went");
        assert!(
            stalled,
            "the second write waited on the unread body until the unit's own timer"
        );
        assert_eq!(
            untaken, 1,
            "nothing past the window was taken from the unit"
        );
        unit.await.expect("the unit ran to its end");
        drop((response, producer));
    }

    /// XD-LLM-R1 (plane ABI, piece flags: a withheld END): a session whose answer began and that ends
    /// with no END (its plane withheld it after the far end failed) cuts the caller: what was written
    /// goes out, then the body fails ("native DATA producer ended without END"), so the transfer never
    /// ends in order; and its plane is charged nothing for it.
    #[tokio::test]
    async fn a_session_that_ends_without_its_end_cuts_the_caller_and_charges_the_plane_nothing() {
        let (charged, pipe, producer) = charging();
        let sink = producer.sink();
        let ClientPipe {
            head: stated,
            body: receiver,
            ended,
            ..
        } = pipe;
        let mut items = vec![
            head(200, &[("content-type", "text/event-stream")]),
            ToClient::Body(b"half".to_vec()),
        ];
        assert!(
            std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await,
            "the head and the first piece go out"
        );
        assert_eq!(stated.await.expect("a head").0, 200);
        let mut body = DataBody {
            receiver,
            ended,
            trailer_credit: None,
            failed: false,
            first_write: None,
        };
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "half"
        );
        let mut failure = vec![ToClient::Body(b"failed".to_vec())];
        assert!(
            std::future::poll_fn(|cx| sink.poll_items(cx, &mut failure)).await,
            "the plane's in-stream failure goes out"
        );
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "failed"
        );
        // The session ends with no END: its task closes the producer, as `prepare_for`'s does.
        drop(sink);
        producer.close();
        assert_eq!(
            body.frame().await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof,
            "the caller's transfer is cut, never ended in order"
        );
        assert!(
            charged.lock().unwrap().is_empty(),
            "a withheld END charges the plane nothing"
        );
    }

    /// PROOF-093-F:91 (cut-root/TESTS.tsv:360, owed by P095): a native head the HTTP wire cannot carry
    /// (a status outside HTTP's, a field name that is no token, a field value with a line break) is the
    /// plane's fault: nothing of it is published (the request is answered as the gateway failure, with
    /// none of the plane's fields: `prepare_for`'s unpublished-head arm), the session is told its client
    /// takes nothing, and the plane is charged once.
    #[tokio::test]
    async fn an_ingress_head_the_wire_cannot_carry_is_a_plane_fault() {
        for bad in [
            head(200, &[("bad name", "v"), ("x-kept", "k")]),
            head(200, &[("x-split", "a\r\nb")]),
            head(0, &[("x-kept", "k")]),
            head(1000, &[("x-kept", "k")]),
        ] {
            let (charged, pipe, producer) = charging();
            let sink = producer.sink();
            let mut items = vec![bad, ToClient::Body(b"x".to_vec()), ToClient::End];
            assert!(
                !std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await,
                "the session is told nothing more of its answer can go out"
            );
            // The session's end closes its producer, as `prepare_for`'s task does.
            producer.close();
            let ClientPipe { head, .. } = pipe;
            assert!(
                head.await.is_err(),
                "no head is published: the answer is the gateway failure, not the plane's head"
            );
            assert_eq!(
                *charged.lock().unwrap(),
                [busbar_plugin_abi::fail::FaultReason::OnceRule],
                "the plane is charged, once"
            );
        }
    }
}
