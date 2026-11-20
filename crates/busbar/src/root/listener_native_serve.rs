// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One supervisor retains the accepted socket, original inputs, and response owners.

use std::collections::VecDeque;
use std::sync::Arc;

use busbar_core_connector::framed_stream::session::{self, Inbound, ReadHolders, Wiring};
use busbar_core_connector::listen::{Admits, Admitted};
use busbar_kernel::inbound::native::StreamOwner;
use busbar_plugin_abi::transport::{CR_DRAIN, CR_NORMAL, CR_REVOKED, CR_TIMEOUT};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use super::{InputError, NativeListener, OpenedConnection, ReadyInput};
use crate::root::durability::core_audit::CoreAudit;
use crate::root::listener::{ConnBalancer, ConnCountGuard};
use crate::root::plane_node::Node;

enum ResponseFinished {
    Delivered(super::delivery::CompletedResponse),
}

/// Observation of this original carrier's completed driver and retired actual writer.
/// Only the supervisor below constructs this; a dropped waiter or stream number cannot.
pub(crate) struct NativeCarrierRetired {
    owner: Arc<StreamOwner>,
}
impl NativeCarrierRetired {
    pub(crate) fn owner(&self) -> &Arc<StreamOwner> {
        &self.owner
    }
}

pub(crate) async fn serve_admitted(
    mut admits: impl Admits,
    native: Arc<NativeListener>,
    security: Option<Arc<dyn busbar_contract::transport::wire::ConnectionSecurity>>,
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

async fn accepted(
    admitted: Admitted,
    _count: Option<ConnCountGuard>,
    native: Arc<NativeListener>,
    security: Option<Arc<dyn busbar_contract::transport::wire::ConnectionSecurity>>,
    node: Arc<Node>,
    core: Arc<CoreAudit>,
    stopped: watch::Receiver<bool>,
    holders: Arc<ReadHolders>,
) -> Result<(), InputError> {
    // The original connector connection permit lives through every terminal join.
    let _hold = admitted.hold;
    let listener = Arc::clone(&native);
    let ended = async {
        let stream = tokio::net::TcpStream::from_std(admitted.stream).map_err(InputError::Io)?;
        let opened = native.accepted(stream, security.as_deref()).await?;
        Box::pin(supervise(opened, native, node, core, stopped, holders)).await
    }
    .await;
    if let Err(stop) = &ended {
        ended_with(&listener, stop);
    }
    ended
}

/// A connection that ends with a failure used to end in silence: the listener loop joins its task
/// and reads only a panic, so the failure itself was dropped. Say which listener it was on and
/// what stopped it, so a request closed with nothing written names its layer: an arrival refusal,
/// the transport's grammar, the response intent, or a delivery stop (`Integrity` is an answer that
/// carried no output authority). A caller that went away is not a failure of this side.
fn ended_with(native: &NativeListener, stop: &InputError) {
    use busbar_contract::response_delivery::ResponseStop;
    if matches!(stop, InputError::Delivery(ResponseStop::Cancelled)) {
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
    /// this supervisor with the connection. `None`: the plane states none.
    until: Option<tokio::time::Instant>,
}

struct Waiting {
    stream: u64,
    ready: Option<ReadyInput>,
}

/// The housekeeping tick's period now: `advanced.usage_flush_interval_ms`, bounded as the core
/// flusher bounds it (`plane_node::Node::run_core_flusher`).
fn housekeeping_every() -> std::time::Duration {
    std::time::Duration::from_millis(
        busbar_kernel::limits::usage_flush_interval_ms().clamp(1, 1_000),
    )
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
    for slot in &ingress.slots {
        ingress.connection.cancel(&slot.owner);
    }
    if let Some(close) = close.take() {
        let _ = close.send(reason);
    }
}

/// AN UPGRADED SESSION AT ITS LIMIT (its plane's stated ceiling): the engine ends it as timed out
/// (CR_TIMEOUT: transport-ws 1013, RFC 6455 §7.4.1), not as a failure (E_REFUSE: 1011). Its
/// request is cancelled as for any end core decides (as at a revocation), so its unit settles
/// once, as a cut answer billed what its plane stated.
fn session_limit_reached(
    ingress: &super::NativeIngress,
    waiting: &mut VecDeque<Waiting>,
    close: &mut Option<oneshot::Sender<u32>>,
) {
    stop_connection(ingress, waiting, close, CR_TIMEOUT);
}

async fn supervise(
    opened: OpenedConnection,
    native: Arc<NativeListener>,
    node: Arc<Node>,
    core: Arc<CoreAudit>,
    mut stopped: watch::Receiver<bool>,
    holders: Arc<ReadHolders>,
) -> Result<(), InputError> {
    let OpenedConnection {
        mut ingress,
        conn,
        io,
        progress,
        delivery,
    } = opened;
    // Heads waiting their turn, in order: empty until the first head (allocation ruling); each head
    // is bounded by its own admission, not by a fixed queue.
    let mut waiting = VecDeque::new();
    let connection = Arc::new(
        node.response_intents()
            .ok_or(InputError::Invalid)?
            .connection(core)
            .map_err(InputError::FinalIntent)?,
    );
    // The lanes to the session are made at its first stream item and let go when it goes idle
    // (`session::lanes`): an accepted connection reserves no channel block.
    let (mut lanes, session_lanes) = session::lanes();
    let (close, closed) = oneshot::channel();
    let mut close = Some(close);
    let driver = session::drive(
        conn,
        io,
        progress,
        Wiring {
            delivery,
            lanes: session_lanes,
            close: closed,
            write_timeout: native.limits.write_timeout,
            drain_grace: native.limits.drain_grace,
            counters: Arc::default(),
            // The listener's housekeeping tick takes a read block back once the connection is
            // idle (`serve_admitted`).
            read_holders: Some(holders),
        },
    );
    let mut driver = std::pin::pin!(driver);
    let mut driver_done = false;
    let mut input_open = true;
    let mut preparing = JoinSet::new();
    let mut responses = JoinSet::new();
    let mut failure = None;
    // The connection after a committed upgrade's hand-over (`listener_native_handover.rs`): the
    // websocket transport's session is driven in the HTTP session's place, and what it hands up is
    // the caller's side of the one upgraded session, not a new request.
    let mut adopted: Option<AdoptedSide> = None;
    // What the connection was asked and what it answered, and how its session ended: a request
    // head that was read and never answered is said (`unanswered`), whatever ended it.
    let (mut heads, mut answered) = (0_usize, 0_usize);
    let mut ended = "the supervisor stopped";
    // Fired when a credential or grant a live request of this connection was admitted on is
    // revoked, or its key row is published disabled, rotated or deleted: the governance
    // publication itself wakes it, no clock is read for it. Its admitted expiry is a deadline
    // taken from the one reading made at admission.
    let revocation = ingress.connection.revocation();
    loop {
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
            .is_empty()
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
            let (native, node, connection) = (native.clone(), node.clone(), connection.clone());
            preparing.spawn(async move {
                let owner = ready.owner.clone();
                let result =
                    super::dispatch::prepare(ready, native, node, connection, registrations).await;
                (owner, result)
            });
        }
        if driver_done && preparing.is_empty() && responses.is_empty() {
            break;
        }
        let request_deadline = ingress
            .slots
            .iter()
            .filter_map(super::InputSlot::next_deadline)
            .min();
        let session_limit = adopted.as_ref().and_then(|side| side.until);
        tokio::select! {
            biased;
            // A credential or grant this connection's live request was admitted on no longer
            // stands: revoked, its key row published disabled, rotated or deleted, or its admitted
            // expiry passed (the cut carries that expiry as its deadline). The connection ends
            // now, as revoked (CR_REVOKED, transport-ws 1008). Its requests are cancelled as for
            // any end core decides, so each open unit settles once, as a cut answer billed what
            // its plane stated.
            (subject, why) = revocation.revoked(), if close.is_some() => {
                tracing::warn!(
                    listener = %native.slot,
                    admin = native.admin.is_some(),
                    key = %subject,
                    reason = why.as_str(),
                    "a native connection ended: a credential or grant its live request was \
                     admitted on no longer stands (CR_REVOKED)"
                );
                input_open = false;
                stop_connection(&ingress, &mut waiting, &mut close, CR_REVOKED);
            },
            // The adopted session reached its plane's stated ceiling: the engine ends it, as timed
            // out (CR_TIMEOUT), and its unit settles once as a cut answer.
            () = async {
                match session_limit {
                    Some(until) => tokio::time::sleep_until(until).await,
                    None => std::future::pending().await,
                }
            }, if close.is_some() && session_limit.is_some() => {
                tracing::info!(
                    listener = %native.slot,
                    admin = native.admin.is_some(),
                    "an upgraded session reached its plane's stated ceiling (CR_TIMEOUT)"
                );
                input_open = false;
                session_limit_reached(&ingress, &mut waiting, &mut close);
            },
            () = async {
                match request_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => std::future::pending().await,
                }
            }, if close.is_some() => {
                // A deadline passed: the connection ends for it, whatever failed before.
                let passed = InputError::Delivery(busbar_contract::response_delivery::ResponseStop::Deadline);
                let reason = closed_for(&passed);
                failure.get_or_insert(passed);
                input_open = false;
                stop_connection(&ingress, &mut waiting, &mut close, reason);
            },
            changed = stopped.changed(), if close.is_some() => {
                if changed.is_err() || *stopped.borrow() {
                    input_open = false;
                    stop_connection(&ingress, &mut waiting, &mut close, CR_DRAIN);
                }
            },
            outcome = &mut driver, if !driver_done => {
                // §12.27 step 3: the HTTP transport answered UPGRADE to a committed upgrade's 101.
                // The connection, its counters, its progress reader and the upgraded answer go to
                // the websocket transport; this supervisor goes on with them.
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
                                driver.set(session::drive(next.conn, next.io, next.progress, next.wiring));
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
                                });
                                // No further request arrives on an adopted connection.
                                waiting.clear();
                                continue;
                            }
                            // Not adopted: nothing was written for the 101, the writer is retired,
                            // and the request ends cancelled (its unit settles as a cut answer).
                            Err(error) => {
                                failure.get_or_insert(error);
                                None
                            }
                        }
                    }
                    outcome => Some(outcome),
                };
                ended = outcome.as_ref().map_or("the upgrade was not adopted", session_ended);
                // The caller's side of an adopted session is over with its connection.
                adopted = None;
                driver_done = true;
                input_open = false;
                lanes.close_inputs();
                waiting.clear();
                for slot in &ingress.slots {
                    ingress.connection.cancel(&slot.owner);
                    // A committed upgrade whose connection ended before its hand-over is let go:
                    // its plane session is told the caller is gone.
                    super::handover::forget(&slot.owner);
                }
                if outcome.as_ref().is_some_and(|outcome| !matches!(outcome, session::Outcome::Closed | session::Outcome::PeerClosed | session::Outcome::CoreClosed(_))) {
                    failure.get_or_insert(InputError::Invalid);
                }
                if let Some(outcome) = outcome {
                    outcome.retire();
                }
            },
            prepared = preparing.join_next(), if !preparing.is_empty() => {
                match prepared {
                    Some(Ok((owner, Ok(prepared)))) => {
                        if let Some(slot) = ingress.slots.iter_mut().find(|slot| Arc::ptr_eq(&slot.owner, &owner)) {
                            slot.node = prepared.native_node_handle();
                        }
                        // The request is in flight: the lanes are made and stay so.
                        match lanes.feeds().cloned() {
                            Some(feeds) => {
                                responses.spawn(async move {
                                    ResponseFinished::Delivered(prepared.send(&feeds).await)
                                });
                            }
                            None => {
                                ingress.connection.cancel(&owner);
                                failure.get_or_insert(InputError::Invalid);
                                input_open = false;
                                stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                            }
                        }
                    },
                    Some(Ok((owner, Err(error)))) => {
                        ingress.connection.cancel(&owner);
                        let (error, handle) = match error {
                            super::data::DataPrepareError::Input(error) => (error, None),
                            super::data::DataPrepareError::HeldNode { error, handle } => (error, Some(handle)),
                        };
                        let slot = ingress.slots.iter_mut().find(|slot| Arc::ptr_eq(&slot.owner, &owner))
                            .expect("preparing request retains its original input slot");
                        slot.node = handle;
                        let reason = closed_for(&error);
                        failure.get_or_insert(error);
                        input_open = false;
                        stop_connection(&ingress, &mut waiting, &mut close, reason);
                    },
                    Some(Err(error)) => {
                        failure.get_or_insert(InputError::Io(std::io::Error::other(error)));
                        input_open = false;
                        stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                    },
                    None => {},
                }
            },
            completed = responses.join_next(), if !responses.is_empty() => {
                match completed {
                    Some(Ok(ResponseFinished::Delivered(completed))) => {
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
                    Some(Err(error)) => {
                        failure.get_or_insert(InputError::Io(std::io::Error::other(error)));
                        input_open = false;
                        stop_connection(&ingress, &mut waiting, &mut close, CR_NORMAL);
                    },
                    None => {},
                }
            },
            // One event of the caller is held for the plane session at a time: the adopted session
            // is not read further until the plane has taken it (that is the back-pressure).
            permit = async {
                adopted.as_ref().expect("guarded").to_plane.clone().reserve_owned().await
            }, if adopted.as_ref().is_some_and(|side| side.held.is_some()) => {
                match (permit, adopted.as_mut().and_then(|side| side.held.take())) {
                    (Ok(permit), Some(event)) => { permit.send(event); },
                    // The plane session is over: nothing more of the caller is wanted.
                    _ => {},
                }
            },
            input = lanes.next_input(), if input_open && adopted.as_ref().is_none_or(|side| side.held.is_none()) => {
                let Some(input) = input else { input_open = false; continue };
                if let Some(side) = adopted.as_mut() {
                    // After the hand-over: a message of the caller, its close, or its loss.
                    side.held = Some(super::handover::event_of(input));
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
        None => Ok(()),
    }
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
mod tests {
    use super::*;
    use busbar_contract::response_delivery::ResponseStop;
    use busbar_kernel::inbound::native::ArrivalRefusal;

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
}
