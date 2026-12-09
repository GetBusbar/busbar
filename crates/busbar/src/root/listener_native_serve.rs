// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One supervisor retains the accepted socket, original inputs, and response owners.
//!
//! THE CONNECTION'S OWN TASK DOES ITS REQUESTS' WORK: a request's preparation, and its answer
//! while no other answer of the connection is in flight, are driven in place by the supervisor,
//! not spawned (a kept-alive connection serves request after request with no task per request).
//! Only an answer that starts while another is still going (pipelined, multiplexed) runs as its
//! own task. The connection's deadlines (the requests', an upgraded session's ceiling, the
//! admitted expiries its revocation cut waits on) are each ONE timer, held across the loop's passes
//! and moved only when the deadline itself moves.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use busbar_core_connector::framed_stream::session::{
    self, Feed, Inbound, ReadHolders, RegisterResponse, Wiring,
};
use busbar_core_connector::listen::{Admits, Admitted};
use busbar_kernel::inbound::native::StreamOwner;
use busbar_kernel::plane_driver::port_duplex::{ClientEvent, DrainNotice};
use busbar_plugin_sdk::transport::{CR_DRAIN, CR_NORMAL, CR_REVOKED, CR_TIMEOUT};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Sleep;

use super::{InputError, NativeListener, OpenedConnection, ReadyInput};
use crate::root::durability::core_audit::CoreAudit;
use crate::root::durability::response_intent::ResponseConnection;
use crate::root::listener::{ConnBalancer, ConnCountGuard};
use crate::root::plane_node::Node;

/// Only connection ownership survives between active spells; no request future is retained.
struct ParkedConnection {
    ingress: super::NativeIngress,
    first_head_due: std::time::Instant,
    session: session::Parked<busbar_core_connector::raw_progress::SessionIo>,
    heads: usize,
    /// Since when it holds no request, past its first ([`IDLE_AFTER_FIRST_REQUEST`]).
    idle_since: Option<tokio::time::Instant>,
}

/// THE IDLE CLOSE (the threat document's HTTP listener entry, HTTP/2 idle close): after its first
/// request, a connection that holds no request (no head waiting, none prepared or answered, no request or response body open)
/// for this long is closed: one goodbye try that never waits, then its transport IO is dropped.
/// Only a new head or request ends the idle spell: control frames and other bytes do not. An
/// upgraded (adopted) session is not idle.
const IDLE_AFTER_FIRST_REQUEST: std::time::Duration = std::time::Duration::from_secs(30);

/// Say an idle close (debug: it is the normal end of a kept-alive connection), with a failure the
/// connection recorded before it (an answer that failed), which then does not fail it. A counter
/// needs a catalogued metric name (snapshot::HOST_METRICS, its golden and docs): not added here.
fn idle_closed(native: &NativeListener, heads: usize, earlier: Option<InputError>) {
    tracing::debug!(
        listener = %native.slot,
        admin = native.admin.is_some(),
        requests = heads,
        earlier_failure = %earlier.map_or_else(|| "none".to_owned(), |error| error.to_string()),
        "a native connection was closed idle 30 s after its last request"
    );
}

enum ResponseFinished {
    Delivered(Box<super::delivery::CompletedResponse>),
}

/// What a request's preparation is handed: its completed input, and the connection's owners.
type Preparation = (
    ReadyInput,
    Arc<NativeListener>,
    Arc<Node>,
    Arc<ResponseConnection>,
    mpsc::Sender<RegisterResponse>,
);

/// What a request's preparation ends with: its original owner, and the prepared answer or why not.
type PrepareEnd = (
    Arc<StreamOwner>,
    Result<super::dispatch::Prepared, super::data::DataPrepareError>,
);

/// A request's preparation, as its connection's supervisor drives it (in place).
/// The result is owned only when ready: the supervisor's select must not reserve its full
/// request and settlement storage while waiting on an idle connection.
async fn prepare_one(
    (ready, native, node, connection, registrations): Preparation,
) -> Box<PrepareEnd> {
    let owner = ready.owner.clone();
    let result = super::dispatch::prepare(ready, native, node, connection, registrations).await;
    Box::new((owner, result))
}

/// A prepared request's answer, sent to the session's feeds lane.
async fn deliver(
    (prepared, feeds): (super::dispatch::Prepared, mpsc::Sender<Feed>),
) -> ResponseFinished {
    ResponseFinished::Delivered(Box::new(prepared.send(&feeds).await))
}

/// An empty in-place slot for the future `make` returns (the slot's type is named by `make`). The
/// future is boxed when its work starts and freed when it ends: a connection with no request in
/// flight holds a null slot, not the room of the largest future it could run.
fn vacant<A, F: Future>(_make: impl FnOnce(A) -> F) -> Option<Pin<Box<F>>> {
    None
}

/// Poll the work in `slot`, in place, on the supervisor's own task. Once it is done the slot is
/// empty again. A panic in it is caught as a spawned task's panic was (`JoinError`): it ends this
/// connection with a failure, never the listener that serves every other connection.
fn drive_in_place<F: Future>(
    mut slot: Pin<&mut Option<F>>,
    cx: &mut Context<'_>,
    what: &'static str,
) -> Poll<Result<F::Output, InputError>> {
    let Some(work) = slot.as_mut().as_pin_mut() else {
        return Poll::Pending;
    };
    let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work.poll(cx)));
    let ended = match polled {
        Ok(Poll::Pending) => return Poll::Pending,
        Ok(Poll::Ready(output)) => Ok(output),
        Err(payload) => Err(panicked(what, &*payload)),
    };
    slot.set(None);
    Poll::Ready(ended)
}

/// The failure a panic in work driven in place ends its connection with.
#[cold]
fn panicked(what: &'static str, payload: &(dyn std::any::Any + Send)) -> InputError {
    let said = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message");
    InputError::Io(std::io::Error::other(format!("{what} panicked: {said}")))
}

/// The next finished answer: the one driven in place, else one that runs as its own task
/// (an answer that started while another was in flight).
fn next_answer<F: Future<Output = ResponseFinished>>(
    in_place: Pin<&mut Option<F>>,
    spawned: &mut JoinSet<ResponseFinished>,
    cx: &mut Context<'_>,
) -> Poll<Result<ResponseFinished, InputError>> {
    if let Poll::Ready(finished) = drive_in_place(in_place, cx, "a response") {
        return Poll::Ready(finished);
    }
    match spawned.poll_join_next(cx) {
        Poll::Ready(Some(joined)) => {
            Poll::Ready(joined.map_err(|error| InputError::Io(std::io::Error::other(error))))
        }
        Poll::Ready(None) | Poll::Pending => Poll::Pending,
    }
}

/// Aim one of the connection's clocks at `at` (`None`: nothing to wait for). The clock is ONE
/// timer, made at its first deadline and moved only when the deadline changes: a loop pass whose
/// deadline is the one already aimed at touches no timer. Returns whether the timer was moved.
fn aim(
    mut clock: Pin<&mut Option<Sleep>>,
    due: &mut Option<tokio::time::Instant>,
    at: Option<tokio::time::Instant>,
) -> bool {
    if *due == at {
        return false;
    }
    *due = at;
    let Some(at) = at else {
        // Nothing to wait for: the timer is left as it is and not waited on.
        return false;
    };
    match clock.as_mut().as_pin_mut() {
        Some(timer) => timer.reset(at),
        None => clock.set(Some(tokio::time::sleep_until(at))),
    }
    true
}

/// Whether the clock passed its aimed deadline. Waited on only while it is aimed (`due` is set).
fn clock_passed(clock: Pin<&mut Option<Sleep>>, cx: &mut Context<'_>) -> Poll<()> {
    clock
        .as_pin_mut()
        .map_or(Poll::Pending, |timer| timer.poll(cx))
}

/// Observation of this original carrier's completed driver and retired actual writer.
/// The supervisor below constructs this for every slot holding a unit's node handle once its
/// driver is done; the two other makers are [`Self::never_handed`] (a handle never handed to a
/// slot) and [`Self::of_dropped_slot`] (a slot let go before the supervisor sent it).
pub(crate) struct NativeCarrierRetired {
    owner: Arc<StreamOwner>,
}
impl NativeCarrierRetired {
    /// SETTLE-ON-DROP-2: the carrier of an answer whose unit's node handle never reached its
    /// connection's slot (its preparation ended before the supervisor was handed it, a panic
    /// included). Nothing of that answer was fed to a writer, and the supervisor, which sends a
    /// receipt only for a slot holding a node handle, never sends one for it: this is its only
    /// receipt. Made only by the unit's settlement when it is dropped un-handed
    /// (`listener_native_data::DataSettlement`).
    pub(super) fn never_handed(owner: Arc<StreamOwner>) -> Self {
        Self { owner }
    }
    pub(crate) fn owner(&self) -> &Arc<StreamOwner> {
        &self.owner
    }

    /// PLACE: the receipt of a connection slot let go (`InputSlot`'s drop) before this supervisor
    /// sent it: the slot was retired after its writer and input lifecycle retired
    /// (`NativeIngress::retire`), or the supervisor itself was dropped (a panic outside its
    /// in-place catch, its task aborted or dropped at a runtime's end), and its driver and writer
    /// went with it. Either way nothing more of that answer reaches a writer. Made only there.
    pub(super) fn of_dropped_slot(owner: Arc<StreamOwner>) -> Self {
        Self { owner }
    }
}

pub(crate) async fn serve_admitted(
    mut admits: impl Admits,
    native: Arc<NativeListener>,
    security: Option<
        Arc<busbar_core_connector::tls::Security<busbar_core_connector::raw_progress::TcpCarrier>>,
    >,
    node: Arc<Node>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    mut balancer: Option<ConnBalancer>,
) -> std::io::Result<()> {
    // This core's audit state: made when its listener loop starts, handed to each connection on
    // it, released by the flusher's first pull after the loop and its connections let it go.
    let core = node.core_audit();
    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut task_failure = None;
    let mut shutdown = std::pin::pin!(shutdown);
    // THE HOUSEKEEPING TICK of this listener's connections, the engine's own
    // (`advanced.usage_flush_interval_ms`, read at each tick as the flusher reads it): each tick
    // takes back, wiped, the read block of every connection that read nothing since the one
    // before (`ReadHolders::walk`, the owner's keep-while-active, release-when-idle ruling), so a
    // kept-alive connection gone idle holds no request bytes.
    let holders = Arc::new(ReadHolders::default());
    let mut housekeeping = std::pin::pin!(tokio::time::sleep(housekeeping_every()));
    loop {
        let (admitted, guard) = tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = &mut housekeeping => {
                holders.walk();
                housekeeping
                    .as_mut()
                    .reset(tokio::time::Instant::now() + housekeeping_every());
                continue;
            },
            finished = connections.join_next(), if !connections.is_empty() => {
                // The connection has already retired its original owners before returning.
                if let Some(Err(error)) = finished {
                    task_failure = Some(std::io::Error::other(error));
                    break;
                }
                continue;
            },
            // The bind's cap is held by its listeners' one shared count (each connection, handed
            // to another core or not, keeps the slot it took), so this core's own bound below can
            // only be reached when it alone holds the whole cap; the listener refuses, counts and
            // says the one past it first (`busbar_listener_cap_refusals_total`).
            handed = async { balancer.as_mut().expect("guarded receiver").rx.recv().await },
                if balancer.is_some() && connections.len() < native.limits.max_connections => {
                let Some(admitted) = handed else { break };
                (admitted, balancer.as_ref().map(ConnBalancer::adopt))
            },
            admitted = admits.admit(), if connections.len() < native.limits.max_connections => match balancer.as_ref() {
                Some(balance) => match balance.try_hand_off(admitted) {
                    None => continue,
                    Some(admitted) => (admitted, Some(balance.place_local())),
                },
                None => (admitted, None),
            },
        };
        connections.spawn(accepted(
            admitted,
            guard,
            native.clone(),
            security.clone(),
            node.clone(),
            Arc::clone(&core),
            stopped.clone(),
            Arc::clone(&holders),
        ));
    }
    drop(admits);
    if let Some(mut balance) = balancer.take() {
        while let Ok(admitted) = balance.rx.try_recv() {
            connections.spawn(accepted(
                admitted,
                Some(balance.adopt()),
                native.clone(),
                security.clone(),
                node.clone(),
                Arc::clone(&core),
                stopped.clone(),
                Arc::clone(&holders),
            ));
        }
    }
    let _ = stop.send(true);
    while let Some(result) = connections.join_next().await {
        if let Err(error) = result {
            task_failure.get_or_insert_with(|| std::io::Error::other(error));
        }
    }
    match task_failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)] // wiring signature; each argument is a distinct handle or fact
async fn accepted(
    admitted: Admitted,
    _count: Option<ConnCountGuard>,
    native: Arc<NativeListener>,
    security: Option<
        Arc<busbar_core_connector::tls::Security<busbar_core_connector::raw_progress::TcpCarrier>>,
    >,
    node: Arc<Node>,
    core: Arc<CoreAudit>,
    mut stopped: watch::Receiver<bool>,
    holders: Arc<ReadHolders>,
) -> Result<(), InputError> {
    // The original connector connection permit lives through every terminal join.
    let _hold = admitted.hold;
    let listener = Arc::clone(&native);
    let ended = async {
        let stream = tokio::net::TcpStream::from_std(admitted.stream).map_err(InputError::Io)?;
        let opened = match security.as_deref() {
            // A plain connection is made at its peer's first byte, not at accept: an accepted
            // connection that has sent nothing holds its socket and this wait, nothing of its
            // session. Its opening reading is the accept's, so its first head is due as before.
            None => {
                let accepted_at = admitted.accepted_at;
                if !native
                    .first_byte(&stream, accepted_at, &mut stopped)
                    .await?
                {
                    return Ok(());
                }
                native.plain(stream, accepted_at)?
            }
            // The handshake's future (TLS state included) is boxed and let go once the connection
            // is open: the task holds the largest state of this block for the connection's whole
            // life, and an idle connection must not hold the accept's.
            Some(security) => {
                let mut accepting =
                    Box::pin(native.accepted(stream, Some(security), admitted.accepted_at));
                loop {
                    if *stopped.borrow() {
                        return Ok(());
                    }
                    tokio::select! {
                        opened = &mut accepting => break opened?,
                        changed = stopped.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                        },
                    }
                }
            }
        };
        let connection = Arc::new(
            node.response_intents()
                .ok_or(InputError::Invalid)?
                .connection(Arc::clone(&core))
                .map_err(InputError::FinalIntent)?,
        );
        let park_plain = security.is_none();
        let mut next = Some(Box::new(opened));
        let (mut past_heads, mut past_idle) = (0, None);
        let counters = Arc::default();
        loop {
            let Some(mut parked) = Box::pin(supervise(
                *next.take().expect("active connection"),
                native.clone(),
                node.clone(),
                connection.clone(),
                Arc::clone(&core),
                stopped.clone(),
                holders.clone(),
                past_heads,
                past_idle,
                park_plain,
                Arc::clone(&counters),
            )?)
            .await?
            else {
                return Ok(());
            };
            // Drop the active supervisor and driver before this wait. The physical owner and
            // response identity retain their original monotonic stream numbers.
            if !*stopped.borrow() {
                // Boxed for the parked spell only: its waits (the read, the revocation cut's timer
                // and notification, the listener's stop, the first head's or the idle close's
                // timer) are otherwise laid out inline in this task, which every connection holds
                // from its accept on.
                Box::pin(parked_wait(&mut parked, &mut stopped)).await?;
            }
            let (conn, io, delivery) = parked.session.into_parts();
            let (delivery, progress) = delivery.into_parts();
            (past_heads, past_idle) = (parked.heads, parked.idle_since);
            next = Some(Box::new(OpenedConnection {
                ingress: parked.ingress,
                first_head_due: parked.first_head_due,
                conn,
                io,
                delivery,
                progress,
            }));
        }
    }
    .await;
    if let Err(stop) = &ended {
        ended_with(&listener, stop);
    }
    ended
}

/// A parked connection's wait for its next active spell: its peer's next byte (read and ingested,
/// never replayed), a revocation cut, the listener's stop, or, before any head, its first head
/// falling due. Each of these ends the wait and the caller rebuilds the active supervisor, which
/// answers the cut, the stop or the deadline as it does for an active connection. After the first
/// head, the idle close falling due ends it the same way: the supervisor closes at it.
async fn parked_wait(
    parked: &mut ParkedConnection,
    stopped: &mut watch::Receiver<bool>,
) -> Result<(), InputError> {
    let revocation = parked.ingress.connection.revocation();
    let (heads, first_head_due, idle) = (parked.heads, parked.first_head_due, parked.idle_since);
    let mut byte = [0_u8; 1];
    tokio::select! {
        read = parked.session.first_byte(&mut byte) => {
            let read = read.map_err(InputError::Io)?;
            let now = std::time::Instant::now();
            let ingested = parked.session.conn.ingest(&byte[..read], now).map(|_| ());
            byte.fill(0);
            ingested.map_err(|_| InputError::Invalid)?;
        },
        _ = revocation.revoked() => {},
        _ = stopped.changed() => {},
        () = async {
            match idle {
                Some(since) => tokio::time::sleep_until(since + IDLE_AFTER_FIRST_REQUEST).await,
                None if heads != 0 => std::future::pending::<()>().await,
                None => tokio::time::sleep_until(first_head_due.into()).await,
            }
        } => {},
    }
    Ok(())
}

/// A connection that ends with a failure used to end in silence: the listener loop joins its task
/// and reads only a panic, so the failure itself was dropped. Say which listener it was on and
/// what stopped it, so a request closed with nothing written names its layer: an arrival refusal,
/// the transport's grammar, the response intent, or a delivery stop (`Integrity` is an answer that
/// carried no output authority). A caller that went away is not a failure of this side.
fn ended_with(native: &NativeListener, stop: &InputError) {
    use busbar_contract::response_delivery::ResponseStop;
    // An unpaid credential head (CRED-ONCE) is counted where it ended and warned at most once a
    // window there (`refuse_prepared`): its connection's end says nothing more.
    if matches!(
        stop,
        InputError::Delivery(ResponseStop::Cancelled) | InputError::UnpaidCredentials
    ) {
        return;
    }
    tracing::warn!(
        listener = %native.slot,
        admin = native.admin.is_some(),
        stop = %stop,
        "a native connection ended with a failure"
    );
}

/// The caller's side of an adopted connection, as the supervisor holds it.
struct AdoptedSide {
    /// Where the caller's events go: the plane session's side of the upgraded request.
    to_plane: mpsc::Sender<busbar_kernel::plane_driver::port_duplex::ClientEvent>,
    /// The one event read from the adopted session and not yet taken by the plane session.
    held: Option<busbar_kernel::plane_driver::port_duplex::ClientEvent>,
    /// The upgraded session's limit, its plane's stated ceiling (D_SESSION_CEILING_S), handed to
    /// this supervisor with the connection. `None`: the plane states none, or it passed.
    until: Option<tokio::time::Instant>,
    /// Where this supervisor says the limit passed, and learns the session has nothing more to
    /// write (`SessionLimit::over`).
    limit: Arc<busbar_kernel::plane_driver::port_duplex::SessionLimit>,
    /// The limit passed: the session is being ended at it, its plane's last messages written,
    /// and the connection is closed (CR_TIMEOUT) once it has nothing more to write.
    ending: bool,
}

struct Waiting {
    stream: u64,
    ready: Option<ReadyInput>,
}

/// The housekeeping tick's period now: the one effective flush interval, unclamped, as the core
/// flusher reads it (`plane_node::Node::run_core_flusher`).
fn housekeeping_every() -> std::time::Duration {
    busbar_kernel::config::limits::flush_interval()
}

/// The head whose turn it is, once its input is complete. The queue's array goes with its last
/// entry: a connection between requests holds none.
fn next_ready(waiting: &mut VecDeque<Waiting>) -> Option<ReadyInput> {
    if waiting.front().is_some_and(|entry| entry.ready.is_some()) {
        let ready = waiting.pop_front().and_then(|entry| entry.ready);
        if waiting.is_empty() {
            *waiting = VecDeque::new();
        }
        ready
    } else {
        None
    }
}

/// The CR_* reason core states when it ends the connection over `error`: CR_TIMEOUT when a
/// deadline core holds passed (transport-ws closes 1013, RFC 6455 §7.4.1), else CR_NORMAL.
fn closed_for(error: &InputError) -> u32 {
    match error {
        InputError::Delivery(busbar_contract::response_delivery::ResponseStop::Deadline)
        | InputError::Arrival(busbar_kernel::inbound::native::ArrivalRefusal::Deadline) => {
            CR_TIMEOUT
        }
        _ => CR_NORMAL,
    }
}

fn stop_connection(
    ingress: &super::NativeIngress,
    waiting: &mut VecDeque<Waiting>,
    close: &mut Option<oneshot::Sender<u32>>,
    reason: u32,
) {
    waiting.clear();
    stop_slots(ingress);
    if let Some(close) = close.take() {
        let _ = close.send(reason);
    }
}

/// The connection's stop, for its requests: each is cancelled, but a media-owned call.
pub(super) fn stop_slots(ingress: &super::NativeIngress) {
    for slot in &ingress.slots {
        // MEDIA-OWNED (r1): a call whose life is its media session's is not its
        // connection's: a stop for another request (its deadline, its failure) or for the connection
        // leaves it running. A revocation or a drain ends it explicitly ([`MediaCalls`]).
        if !slot.owner.media_owned() {
            ingress.connection.cancel(&slot.owner);
        }
    }
}

/// MEDIA-OWNED: what core decided for the connection's media-owned calls, which
/// outlive its stop ([`stop_slots`]): a revocation or a drain ends them ([`end_media_owned`]), and
/// the drain grace from that end bounds them (`due`, then [`cancel_media_owned`]).
/// r4 (2A-sec): per slot, told or cancelled, never skipped. The end is the connection's once
/// decided, so a request that becomes media-owned after it (a sibling's answer checked during the
/// drain; one checked between the revocation's end and the connection's stop) is told on the next
/// pass; and while calls are held, a revocation is waited on after a drain too.
#[derive(Default)]
pub(super) struct MediaCalls {
    /// The end core decided for the connection's media-owned calls (END_DRAINING, END_REVOKED):
    /// each is told it once, whenever it became media-owned. A revocation outranks a drain.
    ended: Option<u32>,
    /// The bound on the calls core ended: the drain grace from that end.
    due: Option<std::time::Instant>,
}

impl MediaCalls {
    /// The loop's pass: a drain ends the media-owned calls the connection holds, and a call
    /// media-owned since the end was decided is told it now. `true`: some are held and no
    /// revocation ended them, so the revocation (and, before a drain, the drain) is still waited on
    /// after the connection stopped.
    pub(super) fn pass(
        &mut self,
        ingress: &super::NativeIngress,
        draining: bool,
        grace: std::time::Duration,
    ) -> bool {
        let held = ingress.slots.iter().any(|slot| slot.owner.media_owned());
        if draining && held && self.ended.is_none() {
            self.ended = Some(busbar_plugin_sdk::plane::END_DRAINING);
        }
        if let Some(reason) = self.ended.filter(|_| held) {
            let now = std::time::Instant::now();
            // A revoked call is given no time of its own; a drained one what is left of the grace.
            let remaining = if reason == busbar_plugin_sdk::plane::END_REVOKED {
                std::time::Duration::ZERO
            } else {
                self.due
                    .map_or(grace, |due| due.saturating_duration_since(now))
            };
            if end_media_owned(ingress, reason, remaining) && self.due.is_none() {
                self.due = Some(now + grace);
            }
        }
        held && self.ended != Some(busbar_plugin_sdk::plane::END_REVOKED)
    }

    /// A credential or grant the connection's requests were admitted on no longer stands. Per slot:
    /// a media-owned call is told it is revoked, one a drain already told included (r5: a revocation
    /// outranks a drain per call, `PhysicalConnection::end_media_owned`); any other request is
    /// cancelled, so no slot is skipped by an answer checked between the two (a cancel stays: a
    /// request media-owned after it is still cut). The bound is the drain grace from now; after a
    /// drain it is now (r5): those calls' held sessions read the drain's end and are driving their
    /// last answers within its grace, and a revoked key's call keeps none of it.
    pub(super) fn revoked(&mut self, ingress: &super::NativeIngress, grace: std::time::Duration) {
        let drained = self.ended == Some(busbar_plugin_sdk::plane::END_DRAINING);
        self.ended = Some(busbar_plugin_sdk::plane::END_REVOKED);
        for slot in &ingress.slots {
            if slot.owner.media_owned() {
                ingress.connection.end_media_owned(
                    &slot.owner,
                    busbar_plugin_sdk::plane::END_REVOKED,
                    std::time::Duration::ZERO,
                );
            } else {
                ingress.connection.cancel(&slot.owner);
            }
        }
        let now = std::time::Instant::now();
        let due = if drained { now } else { now + grace };
        self.due = Some(self.due.map_or(due, |at| at.min(due)));
    }

    /// The bound on the calls core ended, while one is set.
    pub(super) fn due(&self) -> Option<std::time::Instant> {
        self.due
    }

    /// The bound passed: a call core ended and still held is cancelled now.
    pub(super) fn due_passed(&mut self, ingress: &super::NativeIngress) {
        self.due = None;
        cancel_media_owned(ingress);
    }
}

/// MEDIA-OWNED (r3): core ends the connection's media-owned calls for `reason`
/// (END_REVOKED, END_DRAINING) by each request's ending, which its held session reads first
/// (`PortCarrier::pump_held`'s core_ending arm): its media sessions close with that reason (never
/// client_gone), its plane is told why and its last answer is driven. `true`: one was told now; the
/// caller then bounds what follows ([`cancel_media_owned`] at the drain grace). Asked on every pass
/// once the end is decided: each call is told once (`PhysicalConnection::end_media_owned`).
fn end_media_owned(
    ingress: &super::NativeIngress,
    reason: u32,
    remaining: std::time::Duration,
) -> bool {
    let mut told = false;
    for slot in &ingress.slots {
        told |= ingress
            .connection
            .end_media_owned(&slot.owner, reason, remaining);
    }
    told
}

/// MEDIA-OWNED: the bound on a call core ended ([`end_media_owned`]): a media-owned request still
/// held at it is cancelled, which its held session's cut arm reads.
fn cancel_media_owned(ingress: &super::NativeIngress) {
    for slot in &ingress.slots {
        if slot.owner.media_owned() {
            ingress.connection.cancel(&slot.owner);
        }
    }
}

/// AN UPGRADED SESSION AT ITS LIMIT (its plane's stated ceiling): the engine ends it as timed out
/// (CR_TIMEOUT: transport-ws 1013, RFC 6455 §7.4.1), not as a failure (E_REFUSE: 1011). Its
/// request is cancelled as for any end core decides (as at a revocation), so its unit settles
/// once, as a cut answer billed what its plane stated.
#[cfg(test)]
fn session_limit_reached(
    ingress: &super::NativeIngress,
    waiting: &mut VecDeque<Waiting>,
    close: &mut Option<oneshot::Sender<u32>>,
) {
    stop_connection(ingress, waiting, close, CR_TIMEOUT);
}

/// The connection's supervisor. What it holds is made here, before its task, and the task takes it
/// as it is: an `async fn` keeps each argument twice for its whole life (the argument, and the local
/// the body moves it into), so an idle connection would hold its opened connection twice.
#[allow(clippy::too_many_arguments)] // wiring signature; each argument is a distinct handle or fact
fn supervise(
    opened: OpenedConnection,
    native: Arc<NativeListener>,
    node: Arc<Node>,
    connection: Arc<ResponseConnection>,
    // This connection's core audit state: where a request that ended with no answer is counted.
    core: Arc<CoreAudit>,
    mut stopped: watch::Receiver<bool>,
    holders: Arc<ReadHolders>,
    past_heads: usize,
    past_idle: Option<tokio::time::Instant>,
    park_plain: bool,
    counters: Arc<session::SessionCounters>,
) -> Result<impl Future<Output = Result<Option<Box<ParkedConnection>>, InputError>>, InputError> {
    let OpenedConnection {
        mut ingress,
        conn,
        first_head_due,
        io,
        progress,
        delivery,
    } = opened;
    // Heads waiting their turn, in order: empty until the first head (allocation ruling); each head
    // is bounded by its own admission, not by a fixed queue.
    let mut waiting = VecDeque::new();
    // The lanes to the session are made at its first stream item and let go when it goes idle
    // (`session::lanes`): an accepted connection reserves no channel block.
    let (mut lanes, session_lanes) = session::lanes();
    let (close, closed) = oneshot::channel();
    let mut close = Some(close);
    // Boxed: the driver future is large and an idle connection holds only the pointer. Started
    // through the feed-end entry (with no policy) so an adopted connection's driver, which carries
    // one, is the same future type and can replace it in place.
    let (park, mut parked_rx) = oneshot::channel();
    let mut driver = Box::pin(session::drive_parking_with_feed_end(
        conn,
        io,
        progress,
        Wiring {
            delivery,
            lanes: session_lanes,
            close: closed,
            write_timeout: native.limits.write_timeout,
            drain_grace: native.limits.drain_grace,
            counters,
            // The listener's housekeeping tick takes a read block back once the connection is
            // idle (`serve_admitted`).
            read_holders: Some(holders),
        },
        park_plain.then_some(park),
        None,
    ));
    Ok(async move {
        let mut driver_done = false;
        let mut parked_session = None;
        let mut input_open = true;
        // THE GRACEFUL STOP (SESSION-DRAIN): set when the listener drains. A held session is closed at
        // once, as a restart (CR_DRAIN); a request already on the connection is answered in full and
        // the connection is closed CR_DRAIN at its first idle moment, all inside the drain window
        // (`ShutdownDrain` joins this task under the request cut).
        let mut draining = false;
        // A held session's drain notice, once handed to its plane session: answered once the plane's last
        // messages for the drain (P_ENDING, END_DRAINING) were handed out, or let go when that session was
        // already over. The connection is closed CR_DRAIN then, so the restart's close follows them.
        let mut drain_told: Option<oneshot::Receiver<()>> = None;
        // MEDIA-OWNED: what core decided for the connection's media-owned
        // calls ([`MediaCalls`]), and the clock of their bound (r3).
        let mut media = MediaCalls::default();
        let mut media_clock = std::pin::pin!(None::<Sleep>);
        let mut media_aimed = None;
        // The request being prepared (one at a time) and the answer in flight, driven here in place;
        // an answer that starts while another is still in flight runs as its own task (`responses`).
        let mut preparing = std::pin::pin!(vacant(prepare_one));
        let mut answering = std::pin::pin!(vacant(deliver));
        let mut responses = JoinSet::new();
        let mut failure = None;
        // The connection after a committed upgrade's hand-over (`listener_native_handover.rs`): the
        // upgrade transport's session is driven in the HTTP session's place, and what it hands up is
        // the caller's side of the one upgraded session, not a new request.
        let mut adopted: Option<AdoptedSide> = None;
        // What the connection was asked and what it answered, and how its session ended: a request
        // head that was read and never answered is said (`unanswered`), whatever ended it.
        let (mut heads, mut answered) = (past_heads, past_heads);
        let mut ended = "the supervisor stopped";
        // Fired when a credential or grant a live request of this connection was admitted on is
        // revoked, or its key row is published disabled, rotated or deleted: the governance
        // publication itself wakes it, no clock is read for it. Its admitted expiry is a deadline
        // taken from the one reading made at admission.
        let revocation = ingress.connection.revocation();
        // The cut's wait, held across the passes: the earliest admitted expiry it waits on is one
        // timer, armed once, not again on every pass.
        let mut revoked = std::pin::pin!(revocation.revoked());
        // The earliest deadline of the connection's requests, and an adopted session's ceiling: one
        // clock each ([`aim`]).
        let mut request_clock = std::pin::pin!(None::<Sleep>);
        let mut request_due = None;
        // UNIT-COMPLETED-SEAL: once the caller's connection ended, the bound on what its answered
        // requests have left to do ([`busbar_kernel::inbound::native::PhysicalConnection::connection_ended`]):
        // the drain grace from that end. It rides the request clock, so passing it cuts them.
        let mut answered_due: Option<std::time::Instant> = None;
        let mut session_clock = std::pin::pin!(None::<Sleep>);
        let mut session_due = None;
        // The idle spell past the first request ([`IDLE_AFTER_FIRST_REQUEST`]), kept when parked.
        let mut idle_since = past_idle;
        if *stopped.borrow() {
            input_open = false;
            stop_connection(&ingress, &mut waiting, &mut close, CR_DRAIN);
        }
        loop {
            let idle = heads != 0
                && adopted.is_none()
                && ingress.slots.is_empty()
                && waiting.is_empty()
                && preparing.is_none()
                && answering.is_none()
                && responses.is_empty();
            idle_since = idle.then(|| idle_since.unwrap_or_else(tokio::time::Instant::now));
            if parked_session.is_some()
                && preparing.is_none()
                && answering.is_none()
                && responses.is_empty()
                && waiting.is_empty()
                && ingress.slots.is_empty()
            {
                if let Some(error) = failure.take() {
                    return Err(error);
                }
                return Ok(Some(Box::new(ParkedConnection {
                    ingress,
                    first_head_due,
                    session: parked_session.take().expect("parked session"),
                    heads,
                    idle_since,
                })));
            }
            if driver_done {
                for slot in &mut ingress.slots {
                    if !slot.carrier_reported {
                        if let Some(handle) = &slot.node {
                            if let Err(error) = handle.carrier_retired(NativeCarrierRetired {
                                owner: slot.owner.clone(),
                            }) {
                                failure.get_or_insert(error);
                            }
                            slot.carrier_reported = true;
                        }
                    }
                }
            }
            if let Some(ready) = preparing
                .is_none()
                .then(|| next_ready(&mut waiting))
                .flatten()
            {
                // A head came through the lanes, and they stay made while it is in flight.
                let Some(registrations) = lanes.registrations().cloned() else {
                    failure.get_or_insert(InputError::Invalid);
                    input_open = false;
                    stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                    continue;
                };
                preparing.set(Some(Box::pin(prepare_one((
                    ready,
                    native.clone(),
                    node.clone(),
                    connection.clone(),
                    registrations,
                )))));
            }
            // Draining: a held session (one adopted after the drain began included) is handed the
            // drain notice once, after any caller event it holds, and ends when that is answered (the
            // branch below); a connection of requests ends once every request it was given has been
            // answered.
            if draining && close.is_some() {
                if let Some(side) = adopted.as_mut() {
                    if drain_told.is_none() && side.held.is_none() {
                        let (notice, told) = DrainNotice::new();
                        side.held = Some(ClientEvent::Draining(notice));
                        drain_told = Some(told);
                        input_open = false;
                    }
                } else if waiting.is_empty()
                    && preparing.is_none()
                    && answering.is_none()
                    && responses.is_empty()
                {
                    input_open = false;
                    stop_connection(&ingress, &mut waiting, &mut close, CR_DRAIN);
                }
            }
            // MEDIA-OWNED: a call whose life is its media session's is a held
            // session too, and the drain closes it at once, whether or not its connection still
            // stands ([`MediaCalls::pass`]).
            let media_held = media.pass(&ingress, draining, native.limits.drain_grace);
            if driver_done && preparing.is_none() && answering.is_none() && responses.is_empty() {
                break;
            }
            aim(
                request_clock.as_mut(),
                &mut request_due,
                ingress
                    .slots
                    .iter()
                    .filter_map(super::InputSlot::next_deadline)
                    .chain((heads == 0 && adopted.is_none()).then_some(first_head_due))
                    .chain(answered_due)
                    .chain(idle_since.map(|since| (since + IDLE_AFTER_FIRST_REQUEST).into_std()))
                    .min()
                    .map(tokio::time::Instant::from_std),
            );
            aim(
                session_clock.as_mut(),
                &mut session_due,
                adopted.as_ref().and_then(|side| side.until),
            );
            aim(
                media_clock.as_mut(),
                &mut media_aimed,
                media.due().map(tokio::time::Instant::from_std),
            );
            tokio::select! {
                biased;
                // A credential or grant this connection's live request was admitted on no longer
                // stands: revoked, its key row published disabled, rotated or deleted, or its admitted
                // expiry passed (the cut carries that expiry as its deadline). The connection ends
                // now, as revoked (CR_REVOKED, transport-ws 1008). Its requests are cancelled as for
                // any end core decides, so each open unit settles once, as a cut answer billed what
                // its plane stated.
                // MEDIA-OWNED: also while a media-owned call outlives its stopped connection.
                (subject, why) = revoked.as_mut(), if close.is_some() || media_held => {
                    tracing::warn!(
                        listener = %native.slot,
                        admin = native.admin.is_some(),
                        key = %subject,
                        reason = why.as_str(),
                        "a native connection ended: a credential or grant its live request was \
                         admitted on no longer stands (CR_REVOKED)"
                    );
                    // MEDIA-OWNED: the connection's media-owned calls end with it (stop_connection leaves
                    // them running).
                    media.revoked(&ingress, native.limits.drain_grace);
                    input_open = false;
                    stop_connection(&ingress, &mut waiting, &mut close, CR_REVOKED);
                    // The cut fired once and stays fired: a wait made anew reads it at once, should
                    // a later close (an adopted session's) be waited on.
                    revoked.set(revocation.revoked());
                },
                // MEDIA-OWNED (r3): the calls core ended (a revocation, a drain) had the drain grace to end
                // with their reason; one still held is cancelled now, and its held session's cut arm ends it.
                () = poll_fn(|cx| clock_passed(media_clock.as_mut(), cx)), if media_aimed.is_some() => {
                    media.due_passed(&ingress);
                },
                // The adopted session reached its plane's stated ceiling: the engine cuts the caller's
                // side at it, so the relay ends the plane session as at any limit (a D_ENDING plane is
                // told why, P_ENDING END_DEADLINE, and its last messages are written). Nothing more of
                // the caller is wanted.
                () = poll_fn(|cx| clock_passed(session_clock.as_mut(), cx)),
                    if close.is_some() && session_due.is_some() => {
                    tracing::info!(
                        listener = %native.slot,
                        admin = native.admin.is_some(),
                        "an upgraded session reached its plane's stated ceiling"
                    );
                    if let Some(side) = adopted.as_mut() {
                        input_open = false;
                        side.until = None;
                        side.held = None;
                        side.ending = true;
                        side.limit.reach();
                    }
                },
                () = poll_fn(|cx| clock_passed(request_clock.as_mut(), cx)),
                    if close.is_some() && request_due.is_some()
                        // A head already in the lane at the idle deadline is taken first (the input arm).
                        && !(idle_since.is_some() && lanes.input_waiting()) => {
                    // THE IDLE CLOSE, at the idle deadline itself only: any other due on this clock (a
                    // slot's, the drain's answered_due) falls through to its own handling below.
                    // The transport is told CR_TIMEOUT and its driver polled ONCE, so a goodbye
                    // (HTTP/2 GOAWAY) that can be written without waiting is; then the driver and its
                    // transport IO are dropped directly: a peer that stopped reading holds nothing.
                    if idle_since.is_some_and(|since| tokio::time::Instant::now() >= since + IDLE_AFTER_FIRST_REQUEST) {
                        stop_connection(&ingress, &mut waiting, &mut close, CR_TIMEOUT);
                        if !driver_done && parked_session.is_none() {
                            poll_fn(|cx| {
                                let _ = driver.as_mut().poll(cx);
                                Poll::Ready(())
                            })
                            .await;
                        }
                        idle_closed(&native, heads, failure.take());
                        ended = "the idle close";
                        break;
                    }
                    // A deadline passed: the connection ends for it, whatever failed before.
                    let passed = InputError::Delivery(busbar_contract::response_delivery::ResponseStop::Deadline);
                    let reason = closed_for(&passed);
                    failure.get_or_insert(passed);
                    input_open = false;
                    stop_connection(&ingress, &mut waiting, &mut close, reason);
                },
                // The held session's plane handed out its last messages for the drain (or its session
                // was already over): the caller's side is closed as a restart (CR_DRAIN, close code 1012).
                _ = async { drain_told.as_mut().expect("guarded").await }, if close.is_some() && drain_told.is_some() => {
                    drain_told = None;
                    input_open = false;
                    stop_connection(&ingress, &mut waiting, &mut close, CR_DRAIN);
                },
                changed = stopped.changed(), if (close.is_some() || media_held) && !draining => {
                    if changed.is_err() || *stopped.borrow() {
                        // Closed at the loop's head: a held session at once, requests once answered.
                        draining = true;
                    }
                },
                // Queued stream items are taken before the session's end: a clean end of the peer's
                // writes leaves what it sent in the lane, and that is read and published, not dropped.
                input = lanes.next_input(), if input_open && adopted.as_ref().is_none_or(|side| side.held.is_none()) => {
                    let Some(input) = input else {
                        input_open = false;
                        // The lane of an adopted session that ended is read to its end (the driver's
                        // arm): the caller's side is over now, so its plane session is told the caller
                        // is gone, unless the caller's close was among what it handed up.
                        if driver_done {
                            adopted = None;
                        }
                        continue;
                    };
                    if let Some(side) = adopted.as_mut() {
                        // After the hand-over: a message of the caller, its close, or its loss. A
                        // session cut at its limit takes nothing more of the caller.
                        if !side.ending {
                            side.held = Some(super::handover::event_of(input));
                        }
                        continue;
                    }
                    if let Inbound::Head { stream, .. } = &input {
                        heads += 1;
                        waiting.push_back(Waiting { stream: *stream, ready: None });
                    }
                    let reset = match &input {
                        Inbound::Reset { stream, .. } | Inbound::Stalled(stream) => Some(*stream),
                        _ => None,
                    };
                    // The arrival's one monotonic reading: its deadline is derived from it and every
                    // call made for the request is handed it.
                    let Some(arrival) = busbar_kernel::inbound::native::Arrival::at(
                        busbar_kernel::store::monotonic_ns(),
                        native.limits.request_timeout,
                    ) else {
                        failure.get_or_insert(InputError::Capacity);
                        input_open = false;
                        stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                        continue;
                    };
                    match ingress.accept(input, Some(arrival)) {
                        Ok(Some(ready)) => {
                            let stream = ready.request.binding().stream();
                            if let Some(entry) = waiting.iter_mut().find(|entry| entry.stream == stream) {
                                entry.ready = Some(ready);
                            } else {
                                failure.get_or_insert(InputError::Invalid);
                                input_open = false;
                                stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                            }
                        },
                        Ok(None) => {},
                        Err(error) => {
                            let reason = closed_for(&error);
                            failure.get_or_insert(error);
                            input_open = false;
                            stop_connection(&ingress, &mut waiting, &mut close, reason);
                        },
                    }
                    if let Some(stream) = reset {
                        if let Some(index) = waiting.iter().position(|entry| entry.stream == stream) {
                            waiting.remove(index);
                            if let Some(owner) = ingress.slots.iter().find(|slot| slot.stream == stream).map(|slot| slot.owner.clone()) {
                                if let Err(error) = ingress.retire(&owner) {
                                    let reason = closed_for(&error);
                                    failure.get_or_insert(error);
                                    input_open = false;
                                    stop_connection(&ingress, &mut waiting, &mut close, reason);
                                }
                            }
                        }
                    }
                },
                outcome = &mut driver, if !driver_done && parked_session.is_none() => {
                    if let Ok(parked) = parked_rx.try_recv() {
                        parked_session = Some(parked);
                        input_open = false;
                        continue;
                    }

                    // §12.27 step 3: the HTTP transport answered UPGRADE to a committed upgrade's 101.
                    // The connection, its counters, its progress reader and the upgraded answer go to
                    // the upgrade transport; this supervisor goes on with them.
                    let outcome = match outcome {
                        session::Outcome::Upgraded(upgrade) => {
                            let owners: Vec<Arc<StreamOwner>> =
                                ingress.slots.iter().map(|slot| slot.owner.clone()).collect();
                            match super::handover::adopt(
                                upgrade,
                                &owners,
                                ingress.connection.facts(),
                                &native.limits,
                            ) {
                                Ok(next) => {
                                    let (park, receiver) = oneshot::channel();
                                    parked_rx = receiver;
                                    let limit = Arc::clone(&next.limit);
                                    let feed_end: session::FeedEnd = Arc::new(move |stream| {
                                        (stream == super::handover::ADOPTED_STREAM && limit.reached())
                                            .then_some(CR_TIMEOUT)
                                    });
                                    driver.set(session::drive_parking_with_feed_end(next.conn, next.io, next.progress, next.wiring, Some(park), Some(feed_end)));
                                    close = Some(next.close);
                                    lanes = session::CoreLanes::made(session::CoreEnds {
                                        registrations: next.registrations,
                                        feeds: next.feeds,
                                        inputs: next.inputs,
                                    });
                                    adopted = Some(AdoptedSide {
                                        to_plane: next.to_plane,
                                        held: None,
                                        until: next.until,
                                        limit: next.limit,
                                        ending: false,
                                    });
                                    // No further request arrives on an adopted connection.
                                    waiting.clear();
                                    continue;
                                }
                                // Not adopted: nothing was written for the 101, the writer is retired,
                                // and the request ends cancelled (its unit settles as a cut answer).
                                // The committed request's unit is told first that its hand-over
                                // failed, so its one line says so and not that its caller went.
                                Err(super::handover::NotAdopted { error, committed }) => {
                                    let handle = committed.and_then(|committed| {
                                        ingress
                                            .slots
                                            .iter()
                                            .find(|slot| Arc::ptr_eq(&slot.owner, &committed))
                                            .and_then(|slot| slot.node.as_ref())
                                    });
                                    if let Some(Err(elected)) =
                                        handle.map(|handle| handle.handoff_mismatched())
                                    {
                                        // The entry is gone or not this call's: it keeps what it
                                        // has, and the connection's failure stays the adopt's.
                                        tracing::warn!(listener = %native.slot, error = %elected,
                                            "a failed hand-over's unit could not elect its end");
                                    }
                                    failure.get_or_insert(error);
                                    None
                                }
                            }
                        }
                        outcome => Some(outcome),
                    };
                    ended = outcome.as_ref().map_or("the upgrade was not adopted", session_ended);
                    driver_done = true;
                    waiting.clear();
                    // THE END OF AN ADOPTED SESSION is the end of its caller's side, not of its
                    // request. What the session handed up before it ended (the caller's last
                    // messages, its close, its loss) is still the caller's, in order: while this
                    // supervisor reads the caller, the lane is read to its end (the input arm) and
                    // each event goes to the plane session as before. The upgraded request ends with
                    // its plane session's answer (the answer arm), so a plane told the caller closed
                    // writes its terminator (UP_END) to its far end on a live request. The session's
                    // ceiling has no caller left to cut. A session the engine cut at its limit has
                    // its request cancelled now, as before: it settles once, as a cut answer.
                    let cut = match adopted.take() {
                        Some(mut side) if input_open && !side.ending => {
                            side.until = None;
                            adopted = Some(side);
                            false
                        }
                        // Nothing more of the caller is read (its lane ended, or core ended the
                        // connection, which cancelled its request then): the plane session is told
                        // the caller is gone as the side is let go here.
                        Some(side) => side.ending,
                        // The HTTP session's end: the caller of each of its requests is gone.
                        None => true,
                    };
                    if cut {
                        input_open = false;
                        lanes.close_inputs();
                        for slot in &ingress.slots {
                            // UNIT-COMPLETED-SEAL: a request whose answer ended (its END went to
                            // the caller) is not cut by a close at its last byte: its unit finishes
                            // and seals what it served. What it has left (its plane's end, its
                            // settlement) is bounded by the drain grace from now (the request
                            // clock below), then cut as any request at its deadline is.
                            // MEDIA-OWNED: a call whose life is its media session's is not
                            // bounded by the drain grace either: its media session's own bounds end it.
                            if ingress.connection.connection_ended(&slot.owner)
                                && !slot.owner.media_owned()
                                && answered_due.is_none()
                            {
                                answered_due = Some(std::time::Instant::now() + native.limits.drain_grace);
                            }
                            // A committed upgrade whose connection ended before its hand-over is let
                            // go: its plane session is told the caller is gone.
                            super::handover::forget(&slot.owner);
                        }
                    }
                    if outcome.as_ref().is_some_and(|outcome| !matches!(outcome, session::Outcome::Closed | session::Outcome::PeerClosed | session::Outcome::CoreClosed(_))) {
                        failure.get_or_insert(InputError::Invalid);
                    }
                    if let Some(outcome) = outcome {
                        outcome.retire();
                    }
                },
                prepared = poll_fn(|cx| drive_in_place(preparing.as_mut(), cx, "a request's preparation")),
                    if preparing.is_some() => {
                    match prepared.map(|end| *end) {
                        Ok((owner, Ok(prepared))) => {
                            if let Some(slot) = ingress.slots.iter_mut().find(|slot| Arc::ptr_eq(&slot.owner, &owner)) {
                                slot.node = prepared.native_node_handle();
                            }
                            // The request is in flight: the lanes are made and stay so.
                            match lanes.feeds().cloned() {
                                // The connection's one answer in flight is driven here; one that
                                // starts while another is still going runs as its own task.
                                Some(feeds) if answering.is_none() => {
                                    answering.set(Some(Box::pin(deliver((prepared, feeds)))));
                                }
                                Some(feeds) => {
                                    busbar_contract::work_count::tally(busbar_contract::work_count::Work::TaskSpawn);
                                    responses.spawn(deliver((prepared, feeds)));
                                }
                                None => {
                                    ingress.connection.cancel(&owner);
                                    failure.get_or_insert(InputError::Invalid);
                                    input_open = false;
                                    stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                                }
                            }
                        },
                        Ok((owner, Err(error))) => {
                            ingress.connection.cancel(&owner);
                            let (error, handle) = match error {
                                super::data::DataPrepareError::Input(error) => (error, None),
                                super::data::DataPrepareError::HeldNode { error, handle } => (error, Some(handle)),
                            };
                            if matches!(error, InputError::UnpaidCredentials) {
                                // A request that could not pay for its credential lines (CRED-ONCE): no
                                // answer, one count in this core's flushed refusal counts, and the one
                                // rate-limited warning `refuse_prepared` gave, never a line per request.
                                core.count_refusal(
                                    &native.slot,
                                    busbar_contract::caps::StepName::Authenticate,
                                    busbar_contract::caps::ReasonCode::CredentialBudget,
                                    0,
                                );
                            }
                            let slot = ingress.slots.iter_mut().find(|slot| Arc::ptr_eq(&slot.owner, &owner))
                                .expect("preparing request retains its original input slot");
                            slot.node = handle;
                            let reason = closed_for(&error);
                            failure.get_or_insert(error);
                            input_open = false;
                            stop_connection(&ingress, &mut waiting, &mut close, reason);
                        },
                        // The preparation panicked.
                        Err(error) => {
                            failure.get_or_insert(error);
                            input_open = false;
                            stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                        },
                    }
                },
                completed = poll_fn(|cx| next_answer(answering.as_mut(), &mut responses, cx)),
                    if answering.is_some() || !responses.is_empty() => {
                    match completed {
                        Ok(ResponseFinished::Delivered(completed)) => {
                            let completed = *completed;
                            if let Err(error) = ingress.retire(&completed.owner) {
                                let reason = closed_for(&error);
                                failure.get_or_insert(error);
                                input_open = false;
                                stop_connection(&ingress, &mut waiting, &mut close, reason);
                            }
                            match completed.result {
                                Ok(_) => answered += 1,
                                Err(error) => { failure.get_or_insert(error); },
                            }
                        },
                        // The answer panicked.
                        Err(error) => {
                            failure.get_or_insert(error);
                            input_open = false;
                            stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                        },
                    }
                },
                // One event of the caller is held for the plane session at a time: the adopted session
                // is not read further until the plane has taken it (that is the back-pressure).
                permit = async {
                    adopted.as_ref().expect("guarded").to_plane.clone().reserve_owned().await
                }, if adopted.as_ref().is_some_and(|side| side.held.is_some()) => {
                    // The plane session being over (anything else) leaves nothing more of the caller wanted.
                    if let (Ok(permit), Some(event)) =
                        (permit, adopted.as_mut().and_then(|side| side.held.take()))
                    {
                        permit.send(event);
                    }
                },
            }
        }
        if heads > answered {
            // A request closed with nothing written used to leave no line: a cancelled preparation
            // and a session the transport closed are not failures `ended_with` reports.
            tracing::warn!(
                listener = %native.slot,
                admin = native.admin.is_some(),
                requests = heads,
                answered,
                session = ended,
                failure = %failure.as_ref().map_or_else(|| "none".to_owned(), ToString::to_string),
                "a native connection closed with a request unanswered"
            );
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(None),
        }
    })
}

/// How the connection's session ended, in words for the unanswered-request line.
fn session_ended<S>(outcome: &session::Outcome<S>) -> &'static str {
    match outcome {
        session::Outcome::Closed => "the transport closed the session",
        session::Outcome::PeerClosed => "the peer closed the connection",
        session::Outcome::CoreClosed(_) => "core closed the session",
        session::Outcome::Lost(_) => "the socket failed",
        session::Outcome::Ended(_) => "a transport call failed or broke the answer grammar",
        session::Outcome::Upgraded(_) => "the connection was upgraded",
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use busbar_contract::response_delivery::ResponseStop;
    use busbar_kernel::inbound::native::ArrivalRefusal;

    /// Run the unchanged production supervisor over a prepared transport and its original owners.
    pub(in crate::root::listener_native) async fn run(
        opened: OpenedConnection,
        native: Arc<NativeListener>,
        node: Arc<Node>,
    ) -> Result<(), InputError> {
        let (_stop, stopped) = watch::channel(false);
        let core = node.core_audit();
        let connection = Arc::new(
            node.response_intents()
                .ok_or(InputError::Invalid)?
                .connection(Arc::clone(&core))
                .map_err(InputError::FinalIntent)?,
        );
        supervise(
            opened,
            native,
            node,
            connection,
            core,
            stopped,
            Arc::default(),
            0,
            None,
            false,
            Arc::default(),
        )?
        .await
        .map(|_| ())
    }

    /// A connection core ends because a deadline passed says so (CR_TIMEOUT, transport-ws 1013);
    /// every other failure keeps CR_NORMAL.
    #[test]
    fn a_connection_ended_by_a_passed_deadline_reports_cr_timeout() {
        assert_eq!(
            closed_for(&InputError::Delivery(ResponseStop::Deadline)),
            CR_TIMEOUT
        );
        assert_eq!(
            closed_for(&InputError::Arrival(ArrivalRefusal::Deadline)),
            CR_TIMEOUT
        );
        for other in [
            InputError::Invalid,
            InputError::Capacity,
            InputError::Delivery(ResponseStop::Cancelled),
            InputError::Arrival(ArrivalRefusal::Cancelled),
        ] {
            assert_eq!(closed_for(&other), CR_NORMAL, "{other}");
        }
    }

    /// AN UPGRADED SESSION AT ITS PLANE'S STATED CEILING is ended by the engine as timed out:
    /// CR_TIMEOUT (transport-ws 1013, RFC 6455 §7.4.1), never a failure's close (E_REFUSE, 1011).
    /// Its request is cancelled as at a revocation, so its unit settles once as a cut answer
    /// billed what its plane stated.
    #[tokio::test]
    async fn an_upgraded_session_at_its_planes_ceiling_is_closed_cr_timeout() {
        let (mut ingress, source) = super::super::tests::ingress_fixture().await;
        let ready = ingress
            .accept(super::super::tests::public_head(&source, 1, true), None)
            .unwrap()
            .unwrap();
        let (close, mut closed) = oneshot::channel();
        let mut close = Some(close);
        let mut waiting = VecDeque::new();
        session_limit_reached(&ingress, &mut waiting, &mut close);
        assert_eq!(closed.try_recv(), Ok(CR_TIMEOUT));
        assert!(close.is_none(), "the session is closed once");
        let binding = ready.request.binding().clone();
        tokio::select! {
            biased;
            () = binding.cancelled() => {},
            () = std::future::ready(()) => panic!("the session's request was not cancelled"),
        }
    }

    #[tokio::test]
    async fn later_input_eof_cannot_overtake_original_head_registration() {
        let (mut ingress, source) = super::super::tests::ingress_fixture().await;
        assert!(ingress
            .accept(super::super::tests::public_head(&source, 1, false), None)
            .unwrap()
            .is_none());
        let second = ingress
            .accept(super::super::tests::public_head(&source, 2, true), None)
            .unwrap()
            .unwrap();
        let mut waiting = VecDeque::from([
            Waiting {
                stream: 1,
                ready: None,
            },
            Waiting {
                stream: 2,
                ready: Some(second),
            },
        ]);
        assert!(next_ready(&mut waiting).is_none());
        assert_eq!(waiting.len(), 2);
        waiting.front_mut().unwrap().ready = ingress.accept(Inbound::End(1), None).unwrap();
        let first = next_ready(&mut waiting).unwrap();
        assert_eq!(first.request.binding().stream(), 1);
        assert!(first.request.binding().owns_stream(&first.owner));
        let second = next_ready(&mut waiting).unwrap();
        assert_eq!(second.request.binding().stream(), 2);
        assert!(second.request.binding().owns_stream(&second.owner));
        assert!(next_ready(&mut waiting).is_none());
    }

    use std::time::Duration;
    use tokio::time::Instant;

    /// Wait until `clock` passes. The tests run on paused time: the runtime moves the clock to
    /// the next timer, so a clock that never passes fails at once, named, instead of hanging.
    async fn passes(mut clock: Pin<&mut Option<Sleep>>) {
        tokio::time::timeout(
            Duration::from_secs(24 * 3600),
            poll_fn(|cx| clock_passed(clock.as_mut(), cx)),
        )
        .await
        .expect("the clock never passed");
    }

    /// Whether `clock` passes before `until`.
    async fn passes_before(clock: Pin<&mut Option<Sleep>>, until: Instant) -> bool {
        tokio::time::timeout_at(until, passes(clock)).await.is_ok()
    }

    /// THE REQUEST DEADLINE: the connection's request clock passes at the deadline it was aimed
    /// at, and not before (the supervisor then ends the connection, CR_TIMEOUT).
    #[tokio::test(start_paused = true)]
    async fn the_request_clock_passes_at_its_deadline_and_not_before() {
        let mut clock = std::pin::pin!(None::<Sleep>);
        let mut due = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(aim(clock.as_mut(), &mut due, Some(deadline)));
        assert!(
            !passes_before(clock.as_mut(), deadline - Duration::from_millis(1)).await,
            "the request clock passed before its deadline"
        );
        passes(clock.as_mut()).await;
        assert!(Instant::now() >= deadline);
    }

    /// A KEPT-ALIVE CONNECTION'S NEXT REQUEST is held to its own deadline: the one clock, aimed
    /// at the first request's deadline and left unwatched once that request was answered, is
    /// moved to the next request's deadline, later or earlier, and passes there only.
    #[tokio::test(start_paused = true)]
    async fn a_kept_alive_connections_next_request_moves_the_one_clock_to_its_own_deadline() {
        let mut clock = std::pin::pin!(None::<Sleep>);
        let mut due = None;
        let start = Instant::now();
        let (first, second) = (
            start + Duration::from_secs(1),
            start + Duration::from_secs(3),
        );
        assert!(aim(clock.as_mut(), &mut due, Some(first)));
        // The first request is answered: the connection holds no deadline.
        assert!(!aim(clock.as_mut(), &mut due, None));
        assert_eq!(due, None);
        // The next request arrives: its own deadline, later than the first's.
        assert!(aim(clock.as_mut(), &mut due, Some(second)));
        assert!(
            !passes_before(clock.as_mut(), second - Duration::from_millis(1)).await,
            "the clock passed at the answered request's deadline, not the live one's"
        );
        passes(clock.as_mut()).await;
        assert!(Instant::now() >= second);

        // A deadline earlier than the one aimed at (a request whose body deadline comes first)
        // moves the clock back.
        let now = Instant::now();
        let (later, earlier) = (now + Duration::from_secs(10), now + Duration::from_secs(2));
        assert!(aim(clock.as_mut(), &mut due, Some(later)));
        assert!(aim(clock.as_mut(), &mut due, Some(earlier)));
        passes(clock.as_mut()).await;
        assert!(Instant::now() >= earlier && Instant::now() < later);
    }

    /// NO RE-ARM PER PASS: a loop pass whose deadline is the one already aimed at moves no timer.
    #[tokio::test(start_paused = true)]
    async fn the_same_deadline_on_every_pass_leaves_the_clock_alone() {
        let mut clock = std::pin::pin!(None::<Sleep>);
        let mut due = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(aim(clock.as_mut(), &mut due, Some(deadline)));
        for _ in 0..100 {
            assert!(!aim(clock.as_mut(), &mut due, Some(deadline)));
        }
        assert_eq!(
            clock.as_ref().get_ref().as_ref().map(Sleep::deadline),
            Some(deadline)
        );
        passes(clock.as_mut()).await;
        assert!(Instant::now() >= deadline);
    }

    /// AN UPGRADED SESSION'S CEILING: the session clock passes at the ceiling its plane stated,
    /// and not before (the supervisor then ends the session, CR_TIMEOUT).
    #[tokio::test(start_paused = true)]
    async fn the_session_clock_passes_at_its_ceiling_and_not_before() {
        let mut clock = std::pin::pin!(None::<Sleep>);
        let mut due = None;
        // No adopted session: nothing to wait for, and no timer is made.
        assert!(!aim(clock.as_mut(), &mut due, None));
        assert!(clock.is_none());
        let ceiling = Instant::now() + Duration::from_secs(30);
        assert!(aim(clock.as_mut(), &mut due, Some(ceiling)));
        assert!(
            !passes_before(clock.as_mut(), ceiling - Duration::from_millis(1)).await,
            "the session clock passed before its ceiling"
        );
        passes(clock.as_mut()).await;
        assert!(Instant::now() >= ceiling);
    }

    /// Work driven in place hands its output up and leaves its slot empty; a panic in it is a
    /// failure of its own connection (as a spawned task's `JoinError` was), not of the listener.
    #[tokio::test]
    async fn work_driven_in_place_hands_up_its_output_and_a_panic_ends_only_its_connection() {
        let mut done = std::pin::pin!(Some(async { 7_u32 }));
        let output = poll_fn(|cx| drive_in_place(done.as_mut(), cx, "a test's work")).await;
        assert!(matches!(output, Ok(7)));
        assert!(done.is_none(), "the slot is empty once its work is done");

        let mut panicking = std::pin::pin!(Some(async {
            if done_flag() {
                panic!("the work broke");
            }
        }));
        let ended = poll_fn(|cx| drive_in_place(panicking.as_mut(), cx, "a test's work")).await;
        match ended {
            Err(InputError::Io(error)) => {
                assert!(error.to_string().contains("the work broke"), "{error}");
            }
            other => panic!("a panic ends its connection with a failure: {other:?}"),
        }
        assert!(panicking.is_none(), "a panicked work is never polled again");
    }

    fn done_flag() -> bool {
        true
    }
}
