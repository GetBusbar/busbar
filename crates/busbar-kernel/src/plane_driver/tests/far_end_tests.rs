// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use busbar_contract::auth_calls::{AuthField, Fielding, Fields, FieldsRequest, OutboundAuth};
use busbar_contract::caps::{Pass, Route};
use busbar_contract::conn::codes::{CAUSE_FRAMER, CAUSE_PROXY};
use busbar_contract::conn::{
    ConnCause, ConnError, ConnId, HeadDefaults, InstanceId, NeedId, OpenDesc, Piece, PieceKind,
};
use busbar_contract::ids::StreamId;
use busbar_contract::transport::codes::{FAULT_CALLER, FAULT_HEALTHY};
use busbar_contract::transport::codes::{FAULT_HARD, FAULT_NONE, FAULT_TRANSIENT};
use busbar_contract::transport::wire::{WireFault, WireStatusClass};
use busbar_kernel_egress::{
    ports::{
        Admit, AttemptOutcome, Breaker, Classified, DestinationId, Dispatched, Disposition,
        DurabilityUnavailable, Journal, MemberPermits, Outcome, Unavailable, UpstreamStatus,
    },
    Failover, Member, MemberSet, OnExhausted,
};

use super::*;
use crate::plane_driver::{FarEnd, OutboundRequest, Pick};

/// What a scripted far end answers: its status and body pieces, or nothing at all.
#[derive(Clone)]
enum Script {
    Answer(u32, Option<u64>, Vec<&'static [u8]>),
    /// An answer whose body is followed by the far end's trailers.
    Trailed(u32, Vec<&'static [u8]>, &'static [u8]),
    /// An answer whose connection fails after its body's pieces, before it completes.
    Broken(u32, Vec<&'static [u8]>),
    /// A far end that states its answer's status at the END (`STATUS_AT_TERMINAL`): a head with
    /// no status, its messages, then its trailers carrying the status (its number, its class and
    /// the transport's fault reading of it); a success then completes, any other status then FAILS
    /// the stream, as such a transport reports a non-success end.
    Ended(u32, WireStatusClass, Option<WireFault>, Vec<&'static [u8]>),
    /// An answer of this status, with this fault reading, whose head carries these field lines
    /// (`name: value\r\n` each) and no body.
    Headed(u32, Option<WireFault>, &'static [u8]),
    Silent,
    Refused,
    /// The open answers this error, after the dial was asked for.
    OpenFails(ConnError),
    /// The open succeeds; the first read returns `ConnError::Fault` with this cause.
    ReadFault(ConnCause),
    /// The open succeeds, then the dial's handshake is refused because the far end is not the destination
    /// configured: the read answers `ConnError::Fault` and the table names `CAUSE_SECURITY`, not trusted.
    Untrusted(busbar_contract::conn::Untrusted),
    /// The open succeeds; the first read answers this error, before any answer.
    ReadFails(ConnError),
    /// A message session answered 101, whose connection then breaks (`true`) or says nothing more.
    Upgraded(bool),
}

type Opened = (String, Vec<(String, Vec<u8>)>, Vec<u8>, u64);

type Words = (Vec<u8>, Vec<u8>);

type Facts = (Vec<u8>, String, Vec<u8>);

type Lines = Vec<(Vec<u8>, Vec<u8>)>;

/// A connection table whose far ends answer from `scripts`, by the target's host.
#[derive(Default)]
struct Table {
    secured: std::sync::atomic::AtomicBool,
    scripts: HashMap<&'static str, Script>,
    opened: Mutex<Vec<Opened>>,
    /// What each open's host sealed-fields field named (`conn::SEALED_FIELDS_FIELD`), taken out of
    /// its head as the connector takes it out.
    sealed: Mutex<Vec<Option<Vec<u8>>>>,
    /// The address set every open was pinned to (`OpenDesc::within`).
    withins: Mutex<Vec<Vec<std::net::IpAddr>>>,
    words: Mutex<Vec<Words>>,
    live: Mutex<HashMap<u64, VecDeque<Piece>>>,
    bytes: Mutex<HashMap<u64, VecDeque<Vec<u8>>>>,
    next: AtomicU64,
    closed: AtomicU64,
    on_close: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// The need every open was made on.
    needs: Mutex<Vec<u32>>,
    /// Whether each write was a text message.
    texts: Mutex<Vec<bool>>,
    /// Every write: the connection, the bytes, and whether they completed the caller's message.
    written: Mutex<Vec<(u64, Vec<u8>, bool)>>,
    /// What every write answers, where the writes fail.
    write_fails: Mutex<Option<ConnError>>,
    /// Maximum bytes accepted by each write; zero keeps the full-write default.
    write_chunk: AtomicU64,
    /// How many writes in a row answer `ConnError::Pending` before one is accepted.
    write_pending: AtomicU64,
    /// When each write was asked for, on the runtime's clock.
    write_at: Mutex<Vec<tokio::time::Instant>>,
    /// The room of the buffer every read was lent.
    rooms: Mutex<Vec<usize>>,
    /// The connections whose read fails once their scripted pieces are spent.
    broken: Mutex<std::collections::HashSet<u64>>,
    /// The connections whose stream FAILS once their scripted pieces are read.
    failing: Mutex<Vec<u64>>,
    /// The code every far end closed with, once its read failed (`PollConns::close_code`).
    close_code: Mutex<Option<u32>>,
    /// Why each failed connection failed, as `PollConns::failure_cause` names it.
    causes: Mutex<HashMap<u64, ConnCause>>,
    /// The connections whose first read answers an error ([`Script::ReadFails`]).
    read_fails: Mutex<HashMap<u64, ConnError>>,
    empty_messages: Mutex<Vec<bool>>,
    /// The head lines the framer states for every target (`PollConns::head_defaults`).
    defaults: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    budget_defaults: std::sync::atomic::AtomicBool,
    fail_defaults: std::sync::atomic::AtomicBool,
    /// Whether the framer's head states the body's length (`HeadDefaults::states_length`).
    states_length: std::sync::atomic::AtomicBool,
    /// Whether every far end's session states S_MULTIPLEX (an HTTP/2 session): only then is an open request
    /// body carried.
    multiplexes: std::sync::atomic::AtomicBool,
    /// Whether each open's request body was open (`OpenDesc::open_body`).
    open_bodies: Mutex<Vec<bool>>,
}

fn piece(kind: PieceKind, len: usize, status: Option<(u32, Option<u64>)>) -> Piece {
    Piece {
        kind,
        stream: StreamId(0),
        len,
        end: kind == PieceKind::Completion,
        status: status.map(|(c, _)| match c {
            200..=299 => WireStatusClass::Success,
            400..=499 => WireStatusClass::CallerFault,
            _ => WireStatusClass::FarEndFault,
        }),
        status_code: status.map(|(c, _)| c),
        status_namespace: status.map(|_| "test-status".into()),
        retry_after_secs: status.and_then(|(_, r)| r),

        fault: status.and_then(|(c, _)| match c {
            401 | 403 => Some(WireFault::Hard),
            408 | 500..=599 => Some(WireFault::Transient),
            // As core reads an HTTP 429 (busbar-core-connector native_dial::fault_of): a rate limit.
            429 => Some(WireFault::RateLimit),
            400..=499 => Some(WireFault::Caller),
            _ => None,
        }),
        reason: None,
        declared_len: None,
    }
}

impl Table {
    fn open_with_security(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
        require_secure: bool,
    ) -> Result<ConnId, ConnError> {
        if require_secure && !self.secured.load(Ordering::SeqCst) {
            return Err(ConnError::AuthRefused);
        }
        self.open(caller, need, desc)
    }

    fn open(&self, _: InstanceId, need: NeedId, d: &OpenDesc<'_>) -> Result<ConnId, ConnError> {
        self.needs.lock().unwrap().push(need.0);
        let host = d
            .target
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .unwrap_or_default()
            .to_string();
        self.sealed.lock().unwrap().push(
            d.fields
                .iter()
                .find(|(n, _)| busbar_contract::conn::is_sealed_fields_field(n.as_bytes()))
                .map(|(_, v)| v.to_vec()),
        );
        self.withins.lock().unwrap().push(d.within.to_vec());
        self.open_bodies.lock().unwrap().push(d.open_body);
        self.opened.lock().unwrap().push((
            d.target.to_string(),
            d.fields
                .iter()
                .filter(|(n, _)| !busbar_contract::conn::is_sealed_fields_field(n.as_bytes()))
                .map(|(n, v)| ((*n).to_string(), v.to_vec()))
                .collect(),
            d.body.to_vec(),
            d.timeout_ms,
        ));
        self.words
            .lock()
            .unwrap()
            .push((d.method.to_vec(), d.head_target.to_vec()));
        let script = self
            .scripts
            .iter()
            .find(|(h, _)| **h == host)
            .map(|(_, s)| s.clone())
            .unwrap_or(Script::Refused);
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        // An open body rides only a session that states S_MULTIPLEX: on any other the connector refuses it
        // at its first poll, before a byte of it is sent, so its first read answers the refusal.
        if d.open_body && !self.multiplexes.load(Ordering::SeqCst) {
            self.read_fails
                .lock()
                .unwrap()
                .insert(id, ConnError::Refused);
            self.live.lock().unwrap().insert(id, VecDeque::new());
            self.bytes.lock().unwrap().insert(id, VecDeque::new());
            return Ok(ConnId(id));
        }
        let (pieces, bytes) = match script {
            Script::Refused => return Err(ConnError::Refused),
            Script::OpenFails(err) => return Err(err),
            Script::ReadFails(err) => {
                self.read_fails.lock().unwrap().insert(id, err);
                (VecDeque::new(), VecDeque::new())
            }
            Script::Silent => (VecDeque::new(), VecDeque::new()),
            Script::Upgraded(breaks) => {
                if breaks {
                    self.broken.lock().unwrap().insert(id);
                }
                (
                    VecDeque::from([piece(PieceKind::Fields, 0, Some((101, None)))]),
                    VecDeque::from([Vec::new()]),
                )
            }
            Script::ReadFault(cause) => {
                self.failing.lock().unwrap().push(id);
                self.causes.lock().unwrap().insert(id, cause);
                (VecDeque::new(), VecDeque::new())
            }
            Script::Untrusted(why) => {
                self.failing.lock().unwrap().push(id);
                self.causes.lock().unwrap().insert(
                    id,
                    busbar_contract::conn::ConnCause {
                        stage: busbar_contract::conn::codes::CAUSE_SECURITY,
                        text: "the far end's key does not match the destination's pinned key"
                            .into(),
                        outbound: false,
                        untrusted: Some(why),
                    },
                );
                (VecDeque::new(), VecDeque::new())
            }
            Script::Trailed(status, chunks, trailers) => {
                let mut pieces = VecDeque::new();
                let mut bytes = VecDeque::new();
                for (k, c) in chunks.iter().enumerate() {
                    let s = (k == 0).then_some((status, None));
                    pieces.push_back(piece(PieceKind::Body, c.len(), s));
                    bytes.push_back(c.to_vec());
                }
                pieces.push_back(piece(PieceKind::Fields, trailers.len(), None));
                bytes.push_back(trailers.to_vec());
                pieces.push_back(piece(PieceKind::Completion, 0, None));
                bytes.push_back(Vec::new());
                (pieces, bytes)
            }
            Script::Ended(code, class, fault, messages) => {
                let mut pieces = VecDeque::new();
                let mut bytes = VecDeque::new();
                pieces.push_back(piece(PieceKind::Fields, 0, None));
                bytes.push_back(Vec::new());
                for m in &messages {
                    pieces.push_back(piece(PieceKind::Body, m.len(), None));
                    bytes.push_back(m.to_vec());
                }
                let trailers = b"far-detail: 1";
                pieces.push_back(Piece {
                    status: Some(class),
                    status_code: Some(code),
                    status_namespace: Some("another-test-status".into()),
                    fault,
                    ..piece(PieceKind::Fields, trailers.len(), None)
                });
                bytes.push_back(trailers.to_vec());
                if class == WireStatusClass::Success {
                    pieces.push_back(piece(PieceKind::Completion, 0, None));
                    bytes.push_back(Vec::new());
                } else {
                    self.failing.lock().unwrap().push(id);
                }
                (pieces, bytes)
            }
            Script::Headed(status, fault, fields) => (
                VecDeque::from([
                    Piece {
                        fault,
                        ..piece(PieceKind::Fields, fields.len(), Some((status, None)))
                    },
                    piece(PieceKind::Completion, 0, None),
                ]),
                VecDeque::from([fields.to_vec(), Vec::new()]),
            ),
            Script::Broken(status, chunks) => {
                self.broken.lock().unwrap().insert(id);
                let mut pieces = VecDeque::new();
                let mut bytes = VecDeque::new();
                for (k, chunk) in chunks.iter().enumerate() {
                    let s = (k == 0).then_some((status, None));
                    pieces.push_back(piece(PieceKind::Body, chunk.len(), s));
                    bytes.push_back(chunk.to_vec());
                }
                (pieces, bytes)
            }
            Script::Answer(status, retry, chunks) => {
                let mut pieces = VecDeque::new();
                let mut bytes = VecDeque::new();
                for (k, c) in chunks.iter().enumerate() {
                    let s = (k == 0).then_some((status, retry));
                    pieces.push_back(piece(PieceKind::Body, c.len(), s));
                    bytes.push_back(c.to_vec());
                }
                pieces.push_back(piece(PieceKind::Completion, 0, None));
                bytes.push_back(Vec::new());
                (pieces, bytes)
            }
        };
        self.live.lock().unwrap().insert(id, pieces);
        self.bytes.lock().unwrap().insert(id, bytes);
        Ok(ConnId(id))
    }
    fn write(
        &self,
        _: InstanceId,
        c: ConnId,
        b: &[u8],
        end: bool,
        text: bool,
    ) -> Result<usize, ConnError> {
        if let Some(err) = self.read_fails.lock().unwrap().remove(&c.0) {
            return Err(err);
        }
        if let Some(err) = *self.write_fails.lock().unwrap() {
            return Err(err);
        }
        self.write_at
            .lock()
            .unwrap()
            .push(tokio::time::Instant::now());
        if self
            .write_pending
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(ConnError::Pending);
        }
        let chunk = self.write_chunk.load(Ordering::SeqCst) as usize;
        let accepted = if chunk == 0 {
            b.len()
        } else {
            b.len().min(chunk)
        };
        self.written
            .lock()
            .unwrap()
            .push((c.0, b[..accepted].to_vec(), end));
        self.texts.lock().unwrap().push(text);
        Ok(accepted)
    }
    fn write_empty_message(
        &self,
        _: InstanceId,
        _: ConnId,
        text: bool,
    ) -> Result<usize, ConnError> {
        self.empty_messages.lock().unwrap().push(text);
        Ok(0)
    }
    fn close(&self, _: InstanceId, _: ConnId) -> Result<(), ConnError> {
        self.closed.fetch_add(1, Ordering::SeqCst);
        let callback = self.on_close.lock().unwrap().clone();
        if let Some(callback) = callback {
            callback();
        }
        Ok(())
    }

    fn failure_cause(&self, _: InstanceId, conn: ConnId) -> Option<ConnCause> {
        self.causes.lock().unwrap().get(&conn.0).cloned()
    }

    fn head_defaults(
        &self,
        _: InstanceId,
        _: NeedId,
        _: &str,
        timeout_ms: u64,
    ) -> Result<HeadDefaults, ConnError> {
        if self.fail_defaults.load(Ordering::SeqCst) {
            return Err(ConnError::Refused);
        }
        let mut lines = self.defaults.lock().unwrap().clone();
        if self.budget_defaults.load(Ordering::SeqCst) {
            assert_ne!(timeout_ms, 0);
            lines.push((
                b"grpc-timeout".to_vec(),
                format!("{timeout_ms}m").into_bytes(),
            ));
        }
        Ok(HeadDefaults {
            lines: lines.into(),
            states_length: self.states_length.load(std::sync::atomic::Ordering::SeqCst),
            owned: Default::default(),
        })
    }

    fn poll_read_fields(
        &self,
        _: InstanceId,
        conn: ConnId,
        _: &mut Context<'_>,
        buf: &mut [u8],
        fields: &mut busbar_contract::secure::SecureVec,
    ) -> Poll<Result<Piece, ConnError>> {
        self.rooms.lock().unwrap().push(buf.len());
        let Some(p) = self
            .live
            .lock()
            .unwrap()
            .get_mut(&conn.0)
            .and_then(VecDeque::pop_front)
        else {
            if let Some(err) = self.read_fails.lock().unwrap().remove(&conn.0) {
                return Poll::Ready(Err(err));
            }
            let mut failing = self.failing.lock().unwrap();
            if let Some(at) = failing.iter().position(|c| *c == conn.0) {
                failing.remove(at);
                return Poll::Ready(Err(ConnError::Fault));
            }

            if self.broken.lock().unwrap().contains(&conn.0) {
                return Poll::Ready(Err(ConnError::Refused));
            }
            return Poll::Pending;
        };
        let b = self
            .bytes
            .lock()
            .unwrap()
            .get_mut(&conn.0)
            .and_then(VecDeque::pop_front)
            .unwrap_or_default();
        if p.kind == PieceKind::Fields && b.len() > buf.len() {
            *fields = b.into();
        } else {
            buf[..b.len()].copy_from_slice(&b);
        }
        Poll::Ready(Ok(p))
    }

    /// The walk's connection calls over this table, as the root builds them over the connector.
    /// The table states no message kind, and carries no locate answer; an owned
    /// head is lent to the open as its fields, as a table that keeps none lends it.
    fn egress_conns(self: &Arc<Self>) -> Arc<crate::plane_driver::EgressConns> {
        let empty_message = Arc::clone(self);
        let (locate, open, write, read) = (
            Arc::clone(self),
            Arc::clone(self),
            Arc::clone(self),
            Arc::clone(self),
        );
        let (cause, code, close) = (Arc::clone(self), Arc::clone(self), Arc::clone(self));
        Arc::new(crate::plane_driver::EgressConns {
            locate_head: Box::new(
                move |owner: InstanceId, need: NeedId, target: &str, timeout_ms: u64, _: u32| {
                    locate
                        .head_defaults(owner, need, target, timeout_ms)
                        .map(|defaults| (defaults, None))
                },
            ),
            open_owned: Box::new(
                move |caller: InstanceId,
                      need: NeedId,
                      desc: &OpenDesc<'_>,
                      head: busbar_contract::conn::OwnedHead,
                      require_secure: bool,
                      _: Option<&Arc<busbar_contract::conn::LocatedTarget>>| {
                    let fields = head.view();
                    open.open_with_security(
                        caller,
                        need,
                        &OpenDesc {
                            fields: &fields,
                            ..desc.clone()
                        },
                        require_secure,
                    )
                },
            ),
            write: Box::new(
                move |caller: InstanceId, conn: ConnId, bytes: &[u8], end: bool, text: bool| {
                    write.write(caller, conn, bytes, end, text)
                },
            ),
            write_empty_message: Box::new(move |caller, conn, text| {
                empty_message.write_empty_message(caller, conn, text)
            }),
            poll_read_fields: Box::new(move |caller, conn, cx, buf, fields| {
                read.poll_read_fields(caller, conn, cx, buf, fields)
            }),
            failed_before_send: Box::new(|_, _| false),
            failure_cause: Box::new(move |caller: InstanceId, conn: ConnId| {
                cause.failure_cause(caller, conn)
            }),
            message_text: Box::new(|_: InstanceId, _: ConnId| None),
            close_code: Box::new(move |_: InstanceId, _: ConnId| *code.close_code.lock().unwrap()),
            close: Box::new(move |caller: InstanceId, conn: ConnId| close.close(caller, conn)),
        })
    }
}

type Observed = Vec<(DestinationId, Outcome)>;

/// A breaker that classifies by the transport's fault reading and records every outcome it is told.
#[derive(Default)]
struct Book {
    /// The members whose caller-fault answer the plane read as a request too large for the
    /// window: the fixture's stand-in for the plane's context-length verdict.
    too_long: Mutex<Vec<DestinationId>>,
    observed: Mutex<Vec<(DestinationId, Outcome)>>,
    next_probe: Mutex<Option<u64>>,
    observed_probes: Mutex<Vec<Option<u64>>>,
    /// The reason each recorded attempt stated, in the order recorded.
    observed_reasons: Mutex<Vec<Option<String>>>,
    /// Every health probe's answer, as the far end told it; a success ends a cooldown.
    probed: Mutex<Vec<(DestinationId, Outcome)>>,
    cooldown: Mutex<HashMap<DestinationId, u64>>,
    /// The members put on their not-trusted hold, in order (`Breaker::hold_untrusted`); each held one is
    /// also in `cooldown`, so the walk passes it over until the hold is lifted.
    held: Mutex<Vec<DestinationId>>,
    /// The member set each hold was put under, with its member: the breaker's cells are per member set
    /// and destination, so `held_untrusted` answers for the member set it is asked about only.
    held_in: Mutex<Vec<(String, DestinationId)>>,
    spent: AtomicU64,
    refunded: AtomicU64,
    on_refund: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Each destination's head time, as the production breaker keeps it.
    heads: Mutex<HashMap<DestinationId, Arc<busbar_kernel_egress::ports::HeadTime>>>,
}

impl Breaker for Book {
    fn try_admit(&self, _: &str, d: DestinationId, _: u64) -> Result<Admit, Unavailable> {
        match self.cooldown.lock().unwrap().get(&d) {
            Some(until) => Err(Unavailable::BreakerOpen { until: *until }),
            None => Ok(Admit {
                probe_epoch: self.next_probe.lock().unwrap().take(),
            }),
        }
    }
    fn unavailable(
        &self,
        pool: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> Option<Unavailable> {
        let _ = (pool, now, token);
        self.cooldown
            .lock()
            .unwrap()
            .get(&destination)
            .copied()
            .map(|until| Unavailable::BreakerOpen { until })
    }

    fn ready(&self, _: &str, _: DestinationId, _: u64, _: &Pass<Route>) -> bool {
        true
    }
    fn admissible(&self, _: DestinationId) -> bool {
        true
    }
    fn cooldown_remaining(&self, _: &str, d: DestinationId, _: u64, _: &Pass<Route>) -> u64 {
        self.cooldown.lock().unwrap().get(&d).copied().unwrap_or(0)
    }
    fn classify(&self, d: DestinationId, s: UpstreamStatus) -> Classified {
        let too_long = self.too_long.lock().unwrap().contains(&d);
        let (disposition, outcome, label) = match s.fault {
            Some(WireFault::Hard) => (Disposition::HardDown, Outcome::HardDown, "hard_down"),
            Some(WireFault::Caller) if too_long => (
                Disposition::ContextLength,
                Outcome::RecordNothing,
                "context_length",
            ),
            Some(WireFault::Transient | WireFault::RateLimit) => (
                Disposition::TransientUpstream,
                Outcome::Transient {
                    retry_after: s.retry_after,
                },
                "transient",
            ),
            Some(WireFault::Caller) | None => (
                Disposition::ClientFault,
                Outcome::RecordNothing,
                "client_fault",
            ),
            Some(WireFault::Healthy) => (Disposition::ClientFault, Outcome::Success, "healthy"),
        };
        Classified {
            disposition,
            outcome,
            label,
        }
    }
    fn observe(&self, _: &str, d: DestinationId, o: Outcome, _: u64, _: &Pass<Route>) -> bool {
        self.observed.lock().unwrap().push((d, o));
        false
    }
    fn observe_attempt(
        &self,
        pool: &str,
        destination: DestinationId,
        attempt: AttemptOutcome<'_>,
        now: u64,
        token: &Pass<Route>,
    ) -> bool {
        self.observed_probes
            .lock()
            .unwrap()
            .push(attempt.probe_epoch);
        self.observed_reasons
            .lock()
            .unwrap()
            .push(attempt.reason.map(str::to_owned));
        self.observe(pool, destination, attempt.outcome, now, token)
    }
    fn suppressed_since(&self, d: DestinationId, _: u64) -> Option<u64> {
        self.cooldown.lock().unwrap().contains_key(&d).then_some(0)
    }
    fn probed(&self, d: DestinationId, o: Outcome, _: u64, _: &Pass<Route>) {
        if o == Outcome::Success {
            self.cooldown.lock().unwrap().remove(&d);
        }
        self.probed.lock().unwrap().push((d, o));
    }
    fn hold_untrusted(&self, set: &str, d: DestinationId, now: u64) {
        self.held.lock().unwrap().push(d);
        self.held_in.lock().unwrap().push((set.to_owned(), d));
        self.cooldown
            .lock()
            .unwrap()
            .insert(d, now.saturating_add(15));
    }
    fn held_untrusted(&self, set: &str, d: DestinationId) -> bool {
        self.held_in
            .lock()
            .unwrap()
            .iter()
            .any(|(held, at)| held == set && *at == d)
    }
    fn release_probe(&self, _: &str, _: DestinationId, _: u64, _: u64) {}
    fn spend_budget(&self, _: DestinationId) -> bool {
        self.spent.fetch_add(1, Ordering::SeqCst);
        true
    }
    fn refund_budget(&self, _: DestinationId) {
        self.refunded.fetch_add(1, Ordering::SeqCst);
        let callback = self.on_refund.lock().unwrap().clone();
        if let Some(callback) = callback {
            callback();
        }
    }
    fn record_head_time(&self, d: DestinationId, micros: u64) {
        let head = Arc::clone(self.heads.lock().unwrap().entry(d).or_default());
        head.record(micros, true);
    }
    fn head_time_ms(&self, d: DestinationId) -> Option<f64> {
        self.heads.lock().unwrap().get(&d)?.average_ms()
    }
    fn head_time_p95_ms(&self, d: DestinationId) -> Option<u64> {
        self.heads.lock().unwrap().get(&d)?.p95_ms()
    }
    /// Open while its cooldown stands, closed otherwise; the error rate over every outcome it was
    /// told of for the member.
    fn member_reading(
        &self,
        _: &str,
        d: DestinationId,
        _: u64,
        state: bool,
        error_rate: bool,
    ) -> busbar_kernel_egress::ports::MemberReading {
        let open = self.cooldown.lock().unwrap().contains_key(&d);
        let (count, errors) = self
            .observed
            .lock()
            .unwrap()
            .iter()
            .filter(|(at, o)| *at == d && *o != Outcome::RecordNothing)
            .fold((0u32, 0u32), |(count, errors), (_, o)| {
                (count + 1, errors + u32::from(*o != Outcome::Success))
            });
        busbar_kernel_egress::ports::MemberReading {
            state: state.then_some(if open { "open" } else { "closed" }),
            error_rate: (error_rate && count > 0).then(|| f64::from(errors) / f64::from(count)),
        }
    }
}

#[path = "retirement_tests.rs"]
mod retirement_tests;

/// The runtime's timer, as the host clock sleeps on it.
pub(super) fn tokio_sleep(at: std::time::Instant) -> busbar_contract::clock::Sleep {
    Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(at)))
}

/// The write-ahead records the walk made, in order.
#[derive(Default)]
struct Kept(Mutex<Vec<Dispatched>>);
impl Journal for Kept {
    fn dispatched(&self, record: &Dispatched) -> Result<(), DurabilityUnavailable> {
        self.0.lock().unwrap().push(record.clone());
        Ok(())
    }
    fn abandoned(&self, _: &Dispatched) {}
}
/// An auth binding answering `authorization: Bearer <credential>`, counting its calls.
#[derive(Default)]
struct Bearer {
    calls: AtomicU64,
    /// Never answers on the spot, and its submitted call never answers at all.
    stall: std::sync::atomic::AtomicBool,
    require_secure: std::sync::atomic::AtomicBool,
    query: std::sync::atomic::AtomicBool,
    /// Refuses to field the attempt.
    refuse: std::sync::atomic::AtomicBool,
    facts: Mutex<Vec<Facts>>,
    /// The point each call was made at and the body it lent.
    points: Mutex<Vec<(AuthPoint, Option<Vec<u8>>)>>,
    /// The extensions blob each call lent.
    extensions: Mutex<Vec<Vec<u8>>>,
    /// The head each call was handed to sign (`FieldsRequest::headers`).
    heads: Mutex<Vec<Lines>>,
    extra_fields: Mutex<Vec<AuthField>>,
}
struct Done(Fields);

struct Never;
impl std::future::Future for Never {
    type Output = Fields;
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Fields> {
        Poll::Pending
    }
}
impl Fielding for Never {
    fn settled(&mut self) -> Option<Fields> {
        None
    }
}
impl std::future::Future for Done {
    type Output = Fields;
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Fields> {
        Poll::Ready(self.0.clone())
    }
}
impl Fielding for Done {
    fn settled(&mut self) -> Option<Fields> {
        Some(self.0.clone())
    }
}
impl OutboundAuth for Bearer {
    fn fields_now(&self, _: u64, r: &FieldsRequest<'_>) -> Option<Fields> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.stall.load(Ordering::SeqCst) {
            return None;
        }
        if self.refuse.load(Ordering::SeqCst) {
            return Some(Fields::Refused);
        }
        self.facts.lock().unwrap().push((
            r.method.to_vec(),
            r.authority.to_owned(),
            r.path.to_vec(),
        ));
        self.points
            .lock()
            .unwrap()
            .push((r.point, r.body.map(<[u8]>::to_vec)));
        self.extensions.lock().unwrap().push(r.extensions.to_vec());
        self.heads.lock().unwrap().push(r.head().cloned().collect());
        let mut fields = vec![AuthField {
            name: b"authorization".to_vec(),
            value: b"Bearer sk-test".to_vec().into(),
            sensitive: true,
            query: self.query.load(Ordering::SeqCst),
            require_secure: self.require_secure.load(Ordering::SeqCst),
        }];
        fields.extend(self.extra_fields.lock().unwrap().iter().cloned());
        Some(Fields::Ready(fields))
    }
    fn fields(&self, h: u64, r: &FieldsRequest<'_>, _: u64) -> Box<dyn Fielding> {
        if self.stall.load(Ordering::SeqCst) {
            return Box::new(Never);
        }
        Box::new(Done(self.fields_now(h, r).unwrap_or(Fields::Failed)))
    }
}

const POOL: &str = "p";

/// The candidates `far` shows the hooks, in pool order; `None` when it has none to show.
fn shown(far: &impl FarEnd, t: &Pass<Route>) -> Option<Vec<crate::plane_driver::CandidateFacts>> {
    shown_for(far, t, crate::hooks::RequestedSignals::default())
}

/// [`shown`], for hooks that declared the opt-in `signals`.
fn shown_for(
    far: &impl FarEnd,
    t: &Pass<Route>,
    signals: crate::hooks::RequestedSignals,
) -> Option<Vec<crate::plane_driver::CandidateFacts>> {
    let mut list = Vec::new();
    let shows = far.candidates(t, signals, &mut |facts, _| list.push(facts));
    shows.then_some(list)
}

struct Rig {
    table: Arc<Table>,
    book: Arc<Book>,
    auth: Arc<Bearer>,
    journal: Arc<Kept>,
    egress: Egress,
}

fn rig(
    hosts: &[(&'static str, Script)],
    on_exhausted: OnExhausted,
    attempt_ms: Option<u64>,
) -> Rig {
    let table = Arc::new(Table {
        scripts: hosts.iter().cloned().collect(),
        ..Table::default()
    });
    let book = Arc::new(Book::default());
    let auth = Arc::new(Bearer::default());
    let journal = Arc::new(Kept::default());
    let members: Vec<Member> = hosts
        .iter()
        .enumerate()
        .map(|(k, _)| Member {
            attempt_timeout_ms: attempt_ms,

            ..Member::new(
                DestinationId::new(k as u64 + 1),
                format!("m{k}"),
                (hosts.len() - k) as u32,
            )
        })
        .collect();
    let routes = hosts
        .iter()
        .enumerate()
        .map(|(k, (host, _))| {
            (
                DestinationId::new(k as u64 + 1),
                MemberRoute {
                    ride_anchors: std::collections::BTreeMap::new(),
                    connection_required: false,
                    need: NeedId(0),
                    base_url: format!("https://{host}/v1/"),
                    provider: format!("p{k}").as_str().into(),
                    keep: super::ResponseKeep::default(),
                    rides: std::collections::BTreeMap::new(),
                    spelled: std::collections::BTreeMap::new(),
                    framed_ride: None,
                    accept: None,
                    anchors: Default::default(),
                    auth: Some(AuthBinding::Configured(
                        crate::plane_driver::ConfiguredAuthBinding {
                            auth: auth.clone() as Arc<dyn OutboundAuth>,
                            handle: 1,

                            style_flags: busbar_contract::auth_calls::codes::STYLE_NEEDS_HEADERS,

                            points: if k == 1 {
                                AuthPoints::HEAD_BODY
                            } else {
                                AuthPoints::HEAD
                            },
                            per_request: None,
                        },
                    )),
                },
            )
        })
        .collect();
    let mut pool = MemberSet::new(POOL, members);
    pool.set_failover(Failover {
        timeout_secs: 30,
        max_hops: 3,
        exclusions: Vec::new(),
    });
    pool.on_exhausted = on_exhausted;
    let egress = Egress {
        caller: InstanceId(9),
        conns: table.egress_conns(),
        breaker: crate::plane_driver::fixed_breaker(book.clone()),
        capacity: Arc::new(MemberPermits::default()),
        clock: busbar_contract::clock::HostClock::system(tokio_sleep),
        journal: Arc::clone(&journal) as Arc<dyn Journal>,
        telemetry: Arc::new(WalkTelemetry::default()),
        member_sets: [(POOL.into(), pool)].into_iter().collect(),
        routes,
        stream_ceiling_secs: 600,
        stated_ceiling_secs: 0,
        error_body_max: DEFAULT_ERROR_BODY_MAX,
        request_body_max: crate::config::limits::default_request_body_max_bytes(),
        caller_fields: None,
        described: Default::default(),
    };
    Rig {
        table,
        book,
        auth,
        journal,
        egress,
    }
}

/// What ends a message session after its 101 ([`message_session`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ends {
    /// Its connection breaks, met by a read.
    Breaks,
    /// Its connection breaks, met by a write.
    WriteBreaks,
    /// It says nothing until core's own limit on the read passes.
    Silent,
    /// It takes no message until core's own limit on the write passes.
    WriteStalls,
    /// Core's transport refuses the message core sends.
    MessageRefused,
    /// Core's signing of the message is refused.
    SigningRefused,
    /// Core's signing of the message never answers.
    SigningStalls,
}

/// One member of pool `p` whose message session is answered 101 and then ends as `ends` says, core's own limit
/// on it one second.
pub(crate) fn message_session(ends: Ends) -> Egress {
    let mut r = rig(
        &[("a.test", Script::Upgraded(ends == Ends::Breaks))],
        OnExhausted::Status503,
        None,
    );
    let route = r.egress.routes.get_mut(&DestinationId::new(1));
    route.expect("the rig's route").framed_ride = Some(NeedId(0));
    r.egress.stream_ceiling_secs = 1;
    *r.table.write_fails.lock().unwrap() = match ends {
        Ends::WriteBreaks | Ends::MessageRefused => Some(ConnError::Fault),
        Ends::WriteStalls => Some(ConnError::Pending),
        _ => None,
    };
    if ends == Ends::MessageRefused {
        let cause = ConnCause {
            stage: CAUSE_FRAMER,
            text: "the message was refused".into(),
            outbound: true,
            untrusted: None,
        };
        r.table.causes.lock().unwrap().insert(1, cause);
    }
    if matches!(ends, Ends::SigningRefused | Ends::SigningStalls) {
        frame_auth_tests::signing_fails(&mut r, ends == Ends::SigningStalls);
    }
    r.egress
}

/// The write-ahead journal's two writes, counted.
#[derive(Default)]
struct Counted {
    dispatched: AtomicU64,
    abandoned: AtomicU64,
}
impl Journal for Counted {
    fn dispatched(&self, _: &Dispatched) -> Result<(), DurabilityUnavailable> {
        self.dispatched.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn abandoned(&self, _: &Dispatched) {
        self.abandoned.fetch_add(1, Ordering::SeqCst);
    }
}

/// The rig's walk for a probe round driven from outside this module (`port_probes_tests`
/// `a_probe_writes_no_dispatch_record`): pool `p`, its member `m0` (destination 1) at `a.test`,
/// which answers a 200 when `served`, else refuses the open. Its journal counts both writes.
pub(crate) struct ProbeEgress {
    pub(crate) egress: Arc<Egress>,
    table: Arc<Table>,
    book: Arc<Book>,
    journal: Arc<Counted>,
}

impl ProbeEgress {
    pub(crate) fn new(served: bool) -> Self {
        Self::of(if served {
            Script::Answer(200, None, vec![b""])
        } else {
            Script::Refused
        })
    }

    /// The same walk, its member answering `status` with a short body; the transport reads the status
    /// as the rig's table does (401/403 hard, 429 a rate limit, 408/5xx transient, any other 4xx the caller's).
    pub(crate) fn answering(status: u32) -> Self {
        Self::of(Script::Answer(status, None, vec![b"probe answer"]))
    }

    /// The same walk with a proxy fault before the member's answer.
    pub(crate) fn proxy_fault() -> Self {
        Self::of(Script::ReadFault(ConnCause {
            stage: CAUSE_PROXY,
            text: "proxy unavailable".into(),
            outbound: false,
            untrusted: None,
        }))
    }

    /// Two members of pool `p`, each answering 200 (`port_egress_tests` operator egress): `m0` at
    /// `a.test` and `m1` at `b.test`, each presenting its own configured credential.
    pub(crate) fn pair() -> Self {
        Self::over(&[
            ("a.test", Script::Answer(200, None, vec![b"a"])),
            ("b.test", Script::Answer(200, None, vec![b"b"])),
        ])
    }

    /// One member whose message session is answered 101 and then closes with `code` (`None` = its connection
    /// breaks), or, `silent`, says nothing until core's own one-second limit on it passes.
    pub(crate) fn closing_with(code: Option<u32>, silent: bool) -> Self {
        let mut rig = Self::of(Script::Upgraded(!silent));
        *rig.table.close_code.lock().unwrap() = code;
        let egress = Arc::get_mut(&mut rig.egress).expect("the rig alone holds its egress");
        let route = egress.routes.get_mut(&DestinationId::new(1));
        route.expect("the rig's route").framed_ride = Some(NeedId(0));
        egress.stream_ceiling_secs = 1;
        rig
    }

    /// The URL of every connection the far end was asked to open, in order.
    pub(crate) fn opened_urls(&self) -> Vec<String> {
        self.table
            .opened
            .lock()
            .unwrap()
            .iter()
            .map(|row| row.0.clone())
            .collect()
    }

    fn of(script: Script) -> Self {
        Self::over(&[("a.test", script)])
    }

    fn over(hosts: &[(&'static str, Script)]) -> Self {
        let mut r = rig(hosts, OnExhausted::Status503, None);
        let journal = Arc::new(Counted::default());
        r.egress.journal = Arc::clone(&journal) as Arc<dyn Journal>;
        Self {
            egress: Arc::new(r.egress),
            table: r.table,
            book: r.book,
            journal,
        }
    }

    /// The connector reports every connection secured (what a native credential is sent on).
    pub(crate) fn secure(&self) {
        self.table.secured.store(true, Ordering::SeqCst);
    }

    /// How many connections the far end was asked to open.
    pub(crate) fn opened(&self) -> usize {
        self.table.opened.lock().unwrap().len()
    }

    /// The write-ahead journal's (dispatch, abandon) records.
    pub(crate) fn journal(&self) -> (u64, u64) {
        (
            self.journal.dispatched.load(Ordering::SeqCst),
            self.journal.abandoned.load(Ordering::SeqCst),
        )
    }

    /// The member budget the walk spent and refunded.
    pub(crate) fn budget(&self) -> (u64, u64) {
        (
            self.book.spent.load(Ordering::SeqCst),
            self.book.refunded.load(Ordering::SeqCst),
        )
    }

    /// The outcomes the breaker was told as organic traffic, and as probe findings.
    pub(crate) fn outcomes(&self) -> (Observed, Observed) {
        (
            self.book.observed.lock().unwrap().clone(),
            self.book.probed.lock().unwrap().clone(),
        )
    }
}

/// A probe plane that asks `GET /health` and states F_PROBE_OK at `end`: 1 when `well`, else 0.
struct OneProbePlane {
    well: bool,
}

struct OneProbeSession;

fn one_probe_unasked() -> busbar_ports::PortError {
    busbar_ports::PortError::Refused {
        code: 1,
        text: "not a probe call".into(),
        error: None,
    }
}

impl crate::plane_driver::port_session::Calls for OneProbePlane {
    type Session = OneProbeSession;

    fn request(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<OneProbeSession, busbar_ports::PortError> {
        Err(one_probe_unasked())
    }

    fn piece(
        &self,
        _: &mut OneProbeSession,
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut OneProbeSession,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Ok(())
    }

    fn end(
        &self,
        _: OneProbeSession,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        sink(busbar_ports::plane::PlaneOut::Fact(
            busbar_plugin_sdk::plane::F_PROBE_OK,
            busbar_ports::FactRef::U(u64::from(self.well)),
        ));
        Ok(())
    }

    fn probe(
        &self,
        _: &busbar_ports::plane::TargetIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<OneProbeSession, busbar_ports::PortError> {
        sink(busbar_ports::plane::PlaneOut::UpMethod("GET"));
        sink(busbar_ports::plane::PlaneOut::UpPath("/health"));
        sink(busbar_ports::plane::PlaneOut::UpEnd);
        Ok(OneProbeSession)
    }

    fn render(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Err(one_probe_unasked())
    }

    fn upstream(
        &self,
        _: &mut OneProbeSession,
        _: &busbar_ports::plane::TargetIn<'_>,
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Err(one_probe_unasked())
    }
}

struct OneProbeEffects;

impl crate::plane_driver::port_session::Effects for OneProbeEffects {
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// PROBE-ONCE (NEEDS 214; v1.5.5 `a_probe_recovers_a_tripped_member`: `probed == [(TRIPPED, Success)]`): one
/// probe round over the production walk ([`EgressProbes`](crate::plane_driver::port_egress::EgressProbes) driven
/// by [`PortProbes`](crate::plane_driver::port_probes::PortProbes)) tells the breaker exactly ONE finding, the
/// plane's, whether the member served the probe, served it and the plane read it unwell, or refused the dial. The
/// far end's own transport reading is not a second finding, so a member recovers or trips in exactly the number
/// of probes its setting states.
#[tokio::test]
async fn one_probe_round_reports_one_finding() {
    let transient = Outcome::Transient { retry_after: None };
    for (case, served, well, finding) in [
        ("served", true, true, Outcome::Success),
        ("refused by the plane", true, false, transient),
        ("refused dial", false, true, transient),
    ] {
        let rig = ProbeEgress::new(served);
        let targets: crate::plane_driver::port_egress::Targets = Arc::new(|_: &str, _: &str| {
            Some(crate::plane_driver::port_egress::MemberTarget {
                base_path: "/v1".into(),
                ..crate::plane_driver::port_egress::MemberTarget::bare()
            })
        });
        let walk = crate::plane_driver::port_egress::PortEgress::new(
            Arc::clone(&rig.egress),
            Arc::new(crate::teller::Kernel::new()),
            POOL.into(),
            busbar_plugin_sdk::host_side::caller::Accept::default(),
            targets,
            crate::plane_driver::verify_step::SeatVerify::new(None, POOL),
        );
        let far = walk.probes(vec![crate::plane_driver::port_egress::ProbeTarget {
            destination: DestinationId::new(1),
            member_set: POOL.into(),
            qualified_member: "m0".into(),
        }]);
        let probes = crate::plane_driver::port_probes::PortProbes::new(
            Arc::new(OneProbePlane { well }),
            Arc::new(far),
            "openai".into(),
            "probe-model".into(),
            Arc::new(OneProbeEffects),
        );

        probes.probe(0, Duration::from_secs(1)).await;

        assert_eq!(rig.opened(), 1, "{case}: the probe was dialled once");
        let (observed, probed) = rig.outcomes();
        assert!(
            observed.is_empty(),
            "{case}: a probe is no organic traffic: {observed:?}"
        );
        assert_eq!(
            probed,
            vec![(DestinationId::new(1), finding)],
            "{case}: one probe round, one finding"
        );
    }
}

fn token() -> Pass<Route> {
    let kernel = crate::teller::Kernel::new();
    Pass::mint(kernel.seal())
}

#[tokio::test]
async fn selected_registration_probes_retain_the_exact_pool_and_member() {
    let mut rig = rig(&[("a.test", Script::Silent)], OnExhausted::Status503, None);
    let destination = DestinationId::new(1);
    rig.egress.routes.get_mut(&destination).unwrap().auth = None;
    let mut other = rig.egress.member_sets.get(POOL).unwrap().clone();
    other.name = "other".into();
    other.edit_members(|members| members[0].name = "other\u{1f}m0".into());
    rig.egress.member_sets.insert("other".into(), other);
    let far = rig
        .egress
        .probe_selected(
            "other",
            "other\u{1f}m0",
            destination,
            Duration::from_secs(1),
        )
        .expect("an explicitly unauthenticated registration is probeable");
    let token = token();
    let Pick::Member {
        name, member_set, ..
    } = far.member(&token, 1).await
    else {
        panic!("selected member")
    };
    assert_eq!(name, "other\u{1f}m0");
    assert_eq!(member_set, "other");
    assert!(rig
        .egress
        .probe_selected("other", "m0", destination, Duration::from_secs(1))
        .is_none());
    assert!(rig.table.opened.lock().unwrap().is_empty());
}

/// OWED-095 G:38 (cut-root/TESTS.tsv:493; docs/configuration.md "A provider declaring
/// `api_key: none` ... is not probed regardless of the `health` block"): a member whose selected
/// native row takes no credential (a keyless provider: `SelectedCredential::None`) is never probed,
/// while the pool's keyed member (a required native credential) is; nothing is dialled.
#[tokio::test]
async fn a_keyless_lane_is_not_probed() {
    use crate::auth_bindings::native::{NativeRouteBindings, SelectedCredential};
    use crate::auth_bindings::native_tests::{native_binding, NativePort};
    let second = Duration::from_secs(1);
    let mut r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let keyed = native_binding(Arc::new(NativePort::default()), 0, 1);
    r.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .unwrap()
        .auth = Some(AuthBinding::Native(
        NativeRouteBindings::new([(
            POOL.into(),
            "m0".into(),
            DestinationId::new(1),
            SelectedCredential::Required(keyed),
        )])
        .unwrap(),
    ));
    r.egress
        .routes
        .get_mut(&DestinationId::new(2))
        .unwrap()
        .auth = Some(AuthBinding::Native(
        NativeRouteBindings::new([(
            POOL.into(),
            "m1".into(),
            DestinationId::new(2),
            SelectedCredential::None,
        )])
        .unwrap(),
    ));
    assert!(
        r.egress
            .probe_selected(POOL, "m0", DestinationId::new(1), second)
            .is_some(),
        "the keyed member is probed"
    );
    assert!(
        r.egress
            .probe_selected(POOL, "m1", DestinationId::new(2), second)
            .is_none(),
        "the keyless member is never probed"
    );
    assert!(
        r.table.opened.lock().unwrap().is_empty(),
        "nothing is dialled"
    );
}

fn request() -> OutboundRequest {
    OutboundRequest {
        text: false,
        member: busbar_contract::kept::Text::EMPTY,
        member_set: busbar_contract::kept::Text::EMPTY,
        attempt_no: 1,
        verb: b"POST".to_vec(),
        target: b"/chat".to_vec(),
        fields: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
        body: b"{}".to_vec(),
        need: 0,
        scope: None,
        no_member_auth: false,
        open_body: false,
        origin_path: false,
    }
}

async fn drain(far: &EgressFarEnd<'_>, t: &Pass<Route>) -> Vec<FarPiece> {
    let mut out = Vec::new();
    while let Some(p) = far.next(t).await {
        far.judged(t, FAULT_NONE);
        let last = p.last;
        out.push(p);
        if last {
            break;
        }
    }
    out
}

fn route() -> UnitRoute {
    UnitRoute {
        member_set: POOL.into(),
        ..UnitRoute::default()
    }
}

async fn read_out(far: &EgressFarEnd<'_>, t: &Pass<Route>) {
    loop {
        let p = far.next(t).await.expect("a piece through the last");
        far.judged(t, FAULT_NONE);
        if p.last {
            return;
        }
    }
}

#[tokio::test]
async fn port_walk_readmits_each_exchange_after_the_look_completes() {
    use crate::plane_driver::port_egress::{EgressWalk, MemberTarget};
    use crate::plane_driver::port_session::UpExchange;
    use crate::plane_driver::port_upstream::{Chunk, Members, UpChunks, UpSend, Wants};
    use crate::plane_driver::request_admission::RequestMemberSetReceipt;
    use crate::plane_driver::verify_step::SeatVerify;

    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let make = |_: &Wants, _: Option<&RequestMemberSetReceipt>| r.egress.unit(route());
    let targets = |_: &str, _: &str| Some(MemberTarget::bare());
    let verify = SeatVerify::new(None, POOL);
    let walk = EgressWalk::new(&make, &t, &targets, &verify);
    let member = walk.members().next(&Wants::default()).await.unwrap();
    let mut sender = walk.sender();
    // Exchange zero is the verification look. Each later exchange is opened by UP_NEW on the
    // same target, after the previous reply's END, without another member pick in between.
    for (id, path, body) in [
        (0, "/look", b"look".as_slice()),
        (1, "/call", b"call".as_slice()),
        (2, "/close", b"close".as_slice()),
    ] {
        let mut reply = sender
            .open(
                &member,
                UpExchange {
                    id,
                    method: Some("POST".into()),
                    path: Some(path.into()),
                    body: body.to_vec(),
                    end: true,
                    ..UpExchange::default()
                },
            )
            .await
            .expect("every exchange must read its own head, rather than the ended look's state");
        assert_eq!(reply.status, 200);
        assert_eq!(
            reply.rest.next().await.unwrap(),
            Some(Chunk::Body(b"ok".to_vec()))
        );
        assert_eq!(reply.rest.next().await.unwrap(), None);
    }
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened.len(), 3);
    for (opened, (path, body)) in opened.iter().zip([
        ("https://a.test/v1/look", b"look".as_slice()),
        ("https://a.test/v1/call", b"call".as_slice()),
        ("https://a.test/v1/close", b"close".as_slice()),
    ]) {
        assert_eq!(opened.0, path);
        assert_eq!(opened.2, body);
    }
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 3);
    assert_eq!(r.book.spent.load(Ordering::SeqCst), 3);
    assert_eq!(
        r.journal
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|record| record.attempt)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

#[tokio::test]
async fn followup_readmits_and_records_each_exchange_without_replaying_the_request() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let mut next = request();
    next.member = "m0".into();
    next.member_set = POOL.into();
    next.target = b"/next".to_vec();
    next.body = b"second".to_vec();
    assert!(
        !far.followup(&t, next.clone()).await,
        "an unfinished response cannot continue"
    );
    assert!(far.send(&t, request()).await);
    drain(&far, &t).await;
    assert!(far.followup(&t, next).await);
    drain(&far, &t).await;
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened.len(), 2);
    assert_eq!(opened[1].0, "https://a.test/v1/next");
    assert_eq!(opened[1].2, b"second");
    assert_eq!(
        r.auth.calls.load(Ordering::SeqCst),
        2,
        "credentials are re-derived"
    );
    assert_eq!(
        r.book.spent.load(Ordering::SeqCst),
        2,
        "each exchange spends admission budget"
    );
    let records = r.journal.0.lock().unwrap();
    assert_eq!(
        records.iter().map(|r| r.attempt).collect::<Vec<_>>(),
        vec![1, 2]
    );
}

#[tokio::test]
async fn followup_refuses_a_changed_member_or_newly_open_breaker() {
    for changed_member in [true, false] {
        let r = rig(
            &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
            OnExhausted::Status503,
            None,
        );
        let t = token();
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        drain(&far, &t).await;
        let mut next = request();
        next.member = if changed_member { "other" } else { "m0" }.into();
        next.member_set = POOL.into();
        if !changed_member {
            r.book
                .cooldown
                .lock()
                .unwrap()
                .insert(DestinationId::new(1), u64::MAX);
        }
        assert!(!far.followup(&t, next).await);
        assert_eq!(r.table.opened.lock().unwrap().len(), 1);
        assert_eq!(r.journal.0.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn followup_rechecks_authorization_before_opening_another_exchange() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    drain(&far, &t).await;
    r.auth.refuse.store(true, Ordering::SeqCst);
    let mut next = request();
    next.member = "m0".into();
    next.member_set = POOL.into();
    assert!(!far.followup(&t, next).await);
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 2);
    assert_eq!(r.table.opened.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn host_member_binding_confines_candidates_dispatch_and_followup() {
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"other"])),
            ("b.test", Script::Answer(200, None, vec![b"allowed"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(UnitRoute {
        allowed_member: Some("m1".into()),
        ..route()
    });
    let candidates = shown(&far, &t).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0].idx, 1,
        "hook indices retain original pool positions"
    );
    assert!(matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m1"));
    assert!(far.send(&t, request()).await);
    drain(&far, &t).await;
    let mut next = request();
    next.member_set = POOL.into();
    next.member = "m1".into();
    assert!(far.followup(&t, next).await);
    drain(&far, &t).await;
    assert!(matches!(far.member(&t, 3).await, Pick::Exhausted { .. }));
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened.len(), 2);
    assert!(opened
        .iter()
        .all(|row| row.0.starts_with("https://b.test/")));
}

#[tokio::test]
async fn member_grants_confine_candidates_and_dispatch_per_pool() {
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"denied"])),
            ("b.test", Script::Answer(200, None, vec![b"allowed"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(UnitRoute {
        member_grants: Some(std::collections::BTreeMap::from([
            (POOL.into(), vec!["m1".into()]),
            ("another-pool".into(), vec!["m0".into()]),
        ])),
        ..route()
    });
    let candidates = shown(&far, &t).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].idx, 1);
    assert!(matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m1"));
    assert!(far.send(&t, request()).await);
    drain(&far, &t).await;
    assert!(matches!(far.member(&t, 2).await, Pick::Exhausted { .. }));
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened.len(), 1);
    assert!(opened[0].0.starts_with("https://b.test/"));
}

#[tokio::test]
async fn native_member_grants_match_qualified_identity_and_deny_absent_pools() {
    let mut r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"denied"])),
            ("b.test", Script::Answer(200, None, vec![b"allowed"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let pool = r.egress.member_sets.get_mut(POOL).unwrap();
    pool.edit_members(|members| members[0].name = "other\u{1f}m1".into());
    pool.edit_members(|members| members[1].name = "plane\u{1f}m1".into());
    let t = token();
    let far = r.egress.unit(UnitRoute {
        native_member_grants: Some(Arc::new(std::collections::BTreeMap::from([(
            POOL.into(),
            ["plane\u{1f}m1".into()].into(),
        )]))),
        ..route()
    });
    let candidates = shown(&far, &t).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].idx, 1);
    assert!(
        matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "plane\u{1f}m1")
    );
    assert!(far.send(&t, request()).await);
    drain(&far, &t).await;
    assert!(matches!(far.member(&t, 2).await, Pick::Exhausted { .. }));
    assert_eq!(r.table.opened.lock().unwrap().len(), 1);
    let denied = r.egress.unit(UnitRoute {
        native_member_grants: Some(Arc::new(std::collections::BTreeMap::from([(
            "absent".into(),
            ["plane\u{1f}m1".into()].into(),
        )]))),
        ..route()
    });
    assert!(shown(&denied, &t).unwrap().is_empty());
    assert!(matches!(denied.member(&t, 1).await, Pick::Exhausted { .. }));
}

/// The want of plane revision 3 that names the configured provider a request's walk is confined to (W_PROVIDER,
/// FACT_TEXT, 2A-sec RULING S-LLM-PROVIDER-MISMATCH 25 Nov, PT1 item 35), by number: the FORWARD's wants as
/// core reads them.
fn provider_wants(word: Option<&str>) -> crate::plane_driver::port_upstream::Wants {
    let mut facts = vec![(0x106, busbar_ports::FactVal::Text("model".into()))];
    if let Some(word) = word {
        facts.push((0x10A, busbar_ports::FactVal::Text(word.into())));
    }
    crate::plane_driver::port_upstream::Wants::from_facts(&facts)
}

/// The route a session walks under for `wants` (`port_egress::route_of`, as the seat's far end builds it).
fn wanted_route(wants: &crate::plane_driver::port_upstream::Wants) -> UnitRoute {
    crate::plane_driver::port_egress::route_of(
        POOL.into(),
        busbar_contract::UnitKey::new(35),
        busbar_plugin_sdk::host_side::caller::Accept::default(),
        wants,
    )
}

/// S-LLM-PROVIDER-MISMATCH (PT1 item 35, 2A-sec RULING 25 Nov 03:05): a FORWARD that states the configured
/// provider its request names (W_PROVIDER) is a MEMBER-SELECTION CONSTRAINT. The walk's candidates, its picks
/// and its dials are only the members whose configured provider (the member's route's `provider`: `p0` for
/// `m0`, `p1` for `m1` here) is that word, exactly; the hooks are shown only those, at their own positions.
#[tokio::test]
async fn a_provider_constraint_confines_candidates_and_dispatch_to_that_providers_members() {
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"p0"])),
            ("b.test", Script::Answer(200, None, vec![b"p1"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(wanted_route(&provider_wants(Some("p1"))));
    let candidates = shown(&far, &t).unwrap();
    assert_eq!(
        candidates
            .iter()
            .map(|c| (c.idx, c.provider.as_str()))
            .collect::<Vec<_>>(),
        [(1, "p1")],
        "only the member served by the named provider is a candidate"
    );
    let Pick::Member { name, provider, .. } = far.member(&t, 1).await else {
        panic!("the member served by the named provider is picked");
    };
    assert_eq!((name.as_str(), provider.as_str()), ("m1", "p1"));
    assert!(far.send(&t, request()).await);
    drain(&far, &t).await;
    assert!(
        matches!(far.member(&t, 2).await, Pick::Exhausted { .. }),
        "no member of another provider is walked after it"
    );
    {
        let opened = r.table.opened.lock().unwrap();
        assert_eq!(opened.len(), 1);
        assert!(opened[0].0.starts_with("https://b.test/"), "{opened:?}");
    }

    // A word is matched exactly: no prefix, no case folding.
    for word in ["p", "P1", "p1 ", ""] {
        let far = r.egress.unit(wanted_route(&provider_wants(Some(word))));
        assert!(shown(&far, &t).unwrap().is_empty(), "{word:?}");
    }
}

/// S-LLM-PROVIDER-MISMATCH: a provider no member of the walk is served by is refused before any member is
/// picked or dialled: the walk hands out nothing, states the not-found refusal (`R_NOT_FOUND`, which the plane
/// renders in its own words), and audits it exactly once (`provider_unserved`), however often it is asked.
#[tokio::test]
async fn a_provider_no_member_is_served_by_is_refused_before_any_dial_and_audited_once() {
    use crate::plane_driver::port_upstream::Members as _;
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"p0"])),
            ("b.test", Script::Answer(200, None, vec![b"p1"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let audit = Arc::new(crate::trust::plane_book::TrustAudit::recording());
    let verify = crate::plane_driver::verify_step::SeatVerify {
        book: None,
        audit: Arc::clone(&audit),
        plane: Arc::from(POOL),
    };
    let make =
        |wants: &crate::plane_driver::port_upstream::Wants,
         _: Option<&crate::plane_driver::request_admission::RequestMemberSetReceipt>| {
            r.egress.unit(wanted_route(wants))
        };
    let targets = |_: &str, _: &str| Some(crate::plane_driver::port_egress::MemberTarget::bare());
    let walk = crate::plane_driver::port_egress::EgressWalk::new(&make, &t, &targets, &verify);
    let mut members = walk.members();
    let wants = provider_wants(Some("elsewhere"));
    assert!(
        members.next(&wants).await.is_none(),
        "no member is handed out for a provider none is served by"
    );
    assert!(members.next(&wants).await.is_none(), "nor when asked again");
    assert_eq!(
        members.refusal(),
        Some(busbar_plugin_sdk::fail::refused::R_NOT_FOUND)
    );
    assert_eq!(audit.actions(), ["provider_unserved".to_owned()]);
    assert!(
        r.table.opened.lock().unwrap().is_empty(),
        "nothing was dialled"
    );
    assert!(
        r.journal.0.lock().unwrap().is_empty(),
        "nothing was dispatched"
    );
}

/// S-LLM-PROVIDER-MISMATCH: with no provider stated the walk is today's: every member is a candidate, the
/// first is picked and nothing is refused or audited; a stated provider that serves a member walks it as any
/// other walk does.
#[tokio::test]
async fn with_no_provider_stated_the_walk_is_unchanged() {
    use crate::plane_driver::port_upstream::Members as _;
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"p0"])),
            ("b.test", Script::Answer(200, None, vec![b"p1"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(wanted_route(&provider_wants(None)));
    assert_eq!(
        shown(&far, &t)
            .unwrap()
            .iter()
            .map(|c| c.provider.as_str())
            .collect::<Vec<_>>(),
        ["p0", "p1"]
    );
    let audit = Arc::new(crate::trust::plane_book::TrustAudit::recording());
    let verify = crate::plane_driver::verify_step::SeatVerify {
        book: None,
        audit: Arc::clone(&audit),
        plane: Arc::from(POOL),
    };
    let make =
        |wants: &crate::plane_driver::port_upstream::Wants,
         _: Option<&crate::plane_driver::request_admission::RequestMemberSetReceipt>| {
            r.egress.unit(wanted_route(wants))
        };
    let targets = |_: &str, _: &str| Some(crate::plane_driver::port_egress::MemberTarget::bare());
    for (wants, first) in [
        (provider_wants(None), "m0"),
        (provider_wants(Some("p0")), "m0"),
    ] {
        let walk = crate::plane_driver::port_egress::EgressWalk::new(&make, &t, &targets, &verify);
        let mut members = walk.members();
        let picked = members.next(&wants).await.expect("a member is handed out");
        assert_eq!(&*picked.qualified_member, first);
        assert_eq!(members.refusal(), None);
    }
    assert!(audit.actions().is_empty(), "{:?}", audit.actions());
}

#[tokio::test]
async fn one_attempt_end_to_end() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"hel", b"lo"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert_eq!(
        far.member(&t, 1).await,
        Pick::Member {
            name: "m0".into(),
            member_set: POOL.into(),
            caller_owned: false,
            provider: "p0".into(),
        }
    );
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert_eq!(pieces[0].status, Some((200, 1)));
    assert!(!pieces[0].fail_over);
    let body: Vec<u8> = pieces.iter().flat_map(|p| p.bytes.clone()).collect();
    assert_eq!(body, b"hello");
    assert!(pieces.last().unwrap().last);
    let opened = r.table.opened.lock().unwrap().clone();
    assert_eq!(opened.len(), 1);
    let (target, head, body, _) = &opened[0];
    assert_eq!(
        target, "https://a.test/v1/chat",
        "base_url joined with the plane's path"
    );
    let names: Vec<&str> = head.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["authorization", "content-type", "accept-encoding"],
        "1.5.5's egress order: the auth fields before the plane's"
    );
    assert_eq!(head[0].1, b"Bearer sk-test");
    assert_eq!(
        r.table.words.lock().unwrap()[0],
        (b"POST".to_vec(), b"/v1/chat".to_vec()),
        "the method and the path ride as the head words"
    );
    assert_eq!(body, b"{}");
    assert_eq!(
        r.auth.calls.load(Ordering::SeqCst),
        1,
        "ONE auth call per attempt"
    );
    assert_eq!(
        r.auth.facts.lock().unwrap()[0],
        (b"POST".to_vec(), "a.test".to_string(), b"/v1/chat".to_vec())
    );
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::Success)]
    );
    assert_eq!(r.book.spent.load(Ordering::SeqCst), 1);
    assert_eq!(
        r.book.refunded.load(Ordering::SeqCst),
        0,
        "a clean end keeps the charge"
    );
    drop(far);
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn every_read_is_lent_the_units_one_buffer() {
    let r = rig(
        &[(
            "a.test",
            Script::Answer(200, None, vec![b"hel", b"lo", b"!"]),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(
        far.scratch.lock().unwrap().is_empty(),
        "no buffer before the first read"
    );
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let mut held: Option<*const u8> = None;
    let mut body = Vec::new();
    loop {
        let p = far.next(&t).await.expect("a piece through the last");
        far.judged(&t, FAULT_NONE);
        let at = {
            let buf = far.scratch.lock().unwrap();
            assert_eq!(
                buf.len(),
                READ_BYTES,
                "the buffer is back with the far end after the read"
            );
            buf.as_ptr()
        };
        assert_eq!(
            *held.get_or_insert(at),
            at,
            "the same buffer, read after read"
        );
        assert_eq!(
            p.bytes.capacity(),
            p.bytes.len(),
            "a piece is a copy of its own length, never the read buffer"
        );
        body.extend_from_slice(&p.bytes);
        if p.last {
            break;
        }
    }
    assert_eq!(body, b"hello!");
}

/// One far-end read's worth of body: READ_BYTES (16 KiB).
static FULL_READ: [u8; 16 * 1024] = [b'r'; 16 * 1024];

/// LIM-READ_BYTES: every read is lent a buffer of exactly 16 KiB, so one far-end body piece is at
/// most 16384 bytes: a piece of exactly 16384 bytes arrives whole, and a body one byte longer
/// arrives as that piece and a 1-byte piece.
#[tokio::test]
async fn a_read_is_lent_read_bytes_and_a_piece_of_that_size_arrives_whole() {
    let r = rig(
        &[(
            "a.test",
            Script::Answer(200, None, vec![&FULL_READ[..], b"!"]),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    let sizes: Vec<usize> = pieces
        .iter()
        .map(|p| p.bytes.len())
        .filter(|n| *n > 0)
        .collect();
    assert_eq!(sizes, [16_384, 1]);
    let body: Vec<u8> = pieces
        .iter()
        .flat_map(|p| p.bytes.iter().copied())
        .collect();
    assert_eq!(body.len(), 16_385);
    assert_eq!(&body[..16_384], &FULL_READ[..]);
    let rooms = r.table.rooms.lock().unwrap().clone();
    assert!(!rooms.is_empty());
    assert!(
        rooms.iter().all(|room| *room == 16_384),
        "every read is lent exactly 16 KiB: {rooms:?}"
    );
}

#[tokio::test]
async fn a_529_fails_over_with_its_retry_after() {
    let r = rig(
        &[
            ("a.test", Script::Answer(529, Some(7), vec![b"overloaded"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let Pick::Member { name: first, .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(p.fail_over && p.last, "{p:?}");
    assert!(p.bytes.is_empty(), "the 529's bytes never reach the plane");
    let Pick::Member { name: second, .. } = far.member(&t, 2).await else {
        panic!("a second member")
    };
    assert_ne!(first, second, "a tried member is never offered again");
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert_eq!(pieces[0].status, Some((200, 1)));
    let observed = r.book.observed.lock().unwrap().clone();
    assert!(observed.contains(&(
        DestinationId::new(if first == "m0" { 1 } else { 2 }),
        Outcome::Transient {
            retry_after: Some(7)
        }
    )));
    assert_eq!(
        r.auth.calls.load(Ordering::SeqCst),
        2,
        "one auth call per attempt"
    );
}

#[tokio::test]
async fn a_proxy_fault_only_releases_a_registration_walk_with_proven_unsent_evidence() {
    for proven_unsent in [false, true] {
        let proxy = Script::ReadFault(ConnCause {
            stage: CAUSE_PROXY,
            outbound: false,
            untrusted: None,
            text: "proxy unavailable".into(),
        });
        let mut r = rig(
            &[("a.test", proxy.clone()), ("b.test", proxy)],
            OnExhausted::Status503,
            None,
        );
        Arc::get_mut(&mut r.egress.conns)
            .unwrap()
            .failed_before_send = Box::new(move |_, _| proven_unsent);
        let t = token();
        let far = r.egress.unit(UnitRoute {
            once: true,
            ..route()
        });
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        assert!(far.next(&t).await.unwrap().fail_over);
        assert_eq!(
            matches!(far.member(&t, 2).await, Pick::Member { .. }),
            proven_unsent
        );
    }
}

#[tokio::test]
async fn an_answered_failure_of_an_at_most_once_operation_is_not_retried_elsewhere() {
    let r = rig(
        &[
            ("a.test", Script::Answer(529, Some(7), vec![b"overloaded"])),
            ("b.test", Script::Answer(529, Some(7), vec![b"overloaded"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(UnitRoute {
        once: true,
        ..route()
    });
    let Pick::Member { .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert!(
        pieces.iter().all(|p| !p.fail_over),
        "an at-most-once operation is not failed over once answered: {pieces:?}"
    );
    assert_eq!(pieces[0].status.map(|s| s.0), Some(529), "{pieces:?}");
    assert!(matches!(far.member(&t, 2).await, Pick::Exhausted { .. }));
    let observed = r.book.observed.lock().unwrap().clone();
    assert!(
        observed
            .iter()
            .any(|(_, o)| matches!(o, Outcome::Transient { .. })),
        "the breaker still records the answered failure: {observed:?}"
    );
}

/// C31 (docs/security.md:288-290): a redirect's target never reaches the plane. An at-most-once
/// operation's answered failure is relayed as it came, but a failing answer's `location` names a
/// destination the guard never judged and is never kept; a success's `location` (a created resource)
/// is kept as the plane's keep rule says, and the rule's other fields reach the plane either way.
#[tokio::test]
async fn a_failing_answers_location_never_reaches_the_plane() {
    const HEAD: &[u8] = b"location: http://elsewhere.test/v1/chat\r\nx-request-id: r1\r\nx-local: one\r\nConnection: keep-alive, X-Local\r\n";
    for (status, fault, location_kept) in
        [(302, Some(WireFault::Transient), false), (201, None, true)]
    {
        let mut r = rig(
            &[("a.test", Script::Headed(status, fault, HEAD))],
            OnExhausted::Status503,
            None,
        );
        for route in r.egress.routes.values_mut() {
            route.keep = super::ResponseKeep {
                mode: busbar_contract::conn::codes::KEEP_ALL_EXCEPT_DENIED,
                ..super::ResponseKeep::default()
            };
        }
        let t = token();
        let far = r.egress.unit(UnitRoute {
            once: true,
            ..route()
        });
        let Pick::Member { .. } = far.member(&t, 1).await else {
            panic!("a member")
        };
        assert!(far.send(&t, request()).await);
        let head = far.next(&t).await.expect("a piece");
        assert!(!head.fail_over, "{status}: {head:?}");
        assert_eq!(head.status.map(|s| s.0), Some(status));
        let names: Vec<&[u8]> = head.head.iter().map(|(n, _)| n.as_slice()).collect();
        assert!(!names.contains(&b"x-local".as_slice()));
        assert!(
            names.contains(&b"x-request-id".as_slice()),
            "{status}: the plane's keep rule still holds: {names:?}"
        );
        assert_eq!(
            names.contains(&b"location".as_slice()),
            location_kept,
            "{status}: {names:?}"
        );
        assert_eq!(
            r.table.opened.lock().unwrap().len(),
            1,
            "{status}: one dial, the location's target is never dialled"
        );
    }
}

#[tokio::test]
async fn a_401_takes_the_member_down_and_is_relayed_to_the_plane() {
    let r = rig(
        &[
            ("a.test", Script::Answer(401, None, vec![b"no"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert_eq!(
        far.member(&t, 1).await,
        Pick::Member {
            name: "m0".into(),
            member_set: POOL.into(),
            caller_owned: false,
            provider: "p0".into(),
        }
    );
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(!p.fail_over, "a hard-down is the plane's to render: {p:?}");
    assert_eq!(p.status, Some((401, 2)));
    assert_eq!(p.bytes, b"no", "the answer reaches the plane as it came");

    far.judged(&t, FAULT_NONE);
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "the plane's reading is awaited"
    );
    read_out(&far, &t).await;
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::HardDown)]
    );
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        1,
        "one egress: the next member is never dialled"
    );
}

fn need(name: &str, at_least: u64) -> crate::plane_driver::port_upstream::Need {
    crate::plane_driver::port_upstream::Need {
        name: name.into(),
        at_least,
    }
}

/// 1.6 growth (plane.rs W_NEEDS): the walk takes only a member whose `capacity.<name>` meets every need, the
/// hooks are shown only those, and a raised need narrows the walk from the next pick on. A member that
/// carries no capacity of the name never meets a need of it.
#[tokio::test]
async fn a_need_walks_only_the_members_whose_capacity_meets_it() {
    let mut r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"small"])),
            ("b.test", Script::Answer(200, None, vec![b"large"])),
        ],
        OnExhausted::Status503,
        None,
    );
    r.egress
        .member_sets
        .get_mut(POOL)
        .unwrap()
        .edit_members(|members| {
            members[0].capacity = Arc::new(std::collections::BTreeMap::from([(
                Box::from("window"),
                1000,
            )]));
            members[1].capacity = Arc::new(std::collections::BTreeMap::from([
                (Box::from("window"), 4000),
                (Box::from("depth"), 1),
            ]));
        });
    let t = token();

    let far = r.egress.unit(route());
    far.need(&t, &[need("window", 1000)].into());
    assert_eq!(shown(&far, &t).unwrap().len(), 2, "at the need is enough");
    far.need(&t, &[need("window", 2000)].into());
    let candidates = shown(&far, &t).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].idx, 1);
    assert!(matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m1"));

    let far = r.egress.unit(route());
    far.need(&t, &[need("window", 500), need("depth", 1)].into());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m1"));

    let far = r.egress.unit(route());
    far.need(&t, &[need("window", 8000)].into());
    assert!(shown(&far, &t).unwrap().is_empty());
    assert!(!matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        r.table.opened.lock().unwrap().is_empty(),
        "nothing was dialled"
    );
}

/// PT2b F5 (red before): the hooks are shown each member's capacities as the member states them,
/// shared with the walk (no copy), and an empty set for a member that states none. Core shows no
/// window or price of its own: a context window reaches a hook only as a capacity the plane named.
#[tokio::test]
async fn the_hooks_are_shown_each_members_capacities() {
    let mut r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"a"])),
            ("b.test", Script::Answer(200, None, vec![b"b"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let stated = Arc::new(std::collections::BTreeMap::from([
        (Box::<str>::from("window"), 4000),
        (Box::<str>::from("depth"), 1),
    ]));
    let held = Arc::clone(&stated);
    r.egress
        .member_sets
        .get_mut(POOL)
        .unwrap()
        .edit_members(|members| members[1].capacity = held);
    let t = token();
    let far = r.egress.unit(route());
    let candidates = shown(&far, &t).unwrap();
    assert_eq!(candidates.len(), 2);
    assert!(candidates[0].capacity.is_empty());
    assert_eq!(*candidates[1].capacity, *stated);
    assert!(Arc::ptr_eq(&candidates[1].capacity, &stated));
}

#[tokio::test]
async fn the_least_bad_terminals_answer_is_relayed_and_an_ordinary_attempts_is_not() {
    let r = rig(
        &[("a.test", Script::Answer(503, None, vec![b"down"]))],
        OnExhausted::LeastBad,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let first = far.next(&t).await.expect("a piece");
    assert!(
        first.fail_over,
        "the walk's own attempt fails over: {first:?}"
    );
    assert!(!first.relayed);
    assert!(
        matches!(far.member(&t, 2).await, Pick::Member { .. }),
        "the least-bad terminal takes the member again"
    );
    assert!(far.send(&t, request()).await);
    let relayed = far.next(&t).await.expect("a piece");
    assert!(!relayed.fail_over, "{relayed:?}");
    assert!(
        relayed.relayed,
        "the terminal's answer is the unit's: {relayed:?}"
    );
    assert_eq!(relayed.status.map(|(s, _)| s), Some(503));
    assert_eq!(relayed.bytes, b"down");
}

/// CHANGELOG 1.6.0 (a degraded hop is accounted like a primary hop): the least-bad terminal's
/// non-2xx answer records its breaker outcome by status class, honouring the upstream's
/// `Retry-After`, exactly as the walk's own attempt on the same member did.
#[tokio::test]
async fn the_least_bad_terminals_answer_is_recorded_as_a_primary_attempts_is() {
    let r = rig(
        &[("a.test", Script::Answer(529, Some(7), vec![b"overloaded"]))],
        OnExhausted::LeastBad,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    assert!(far.next(&t).await.expect("a piece").fail_over);
    let primary = r.book.observed.lock().unwrap().clone();
    assert_eq!(
        primary,
        vec![(
            DestinationId::new(1),
            Outcome::Transient {
                retry_after: Some(7)
            }
        )],
        "the walk's own attempt"
    );
    assert!(
        matches!(far.member(&t, 2).await, Pick::Member { .. }),
        "the least-bad terminal takes the member again"
    );
    assert!(far.send(&t, request()).await);
    let relayed = far.next(&t).await.expect("a piece");
    assert!(relayed.relayed && !relayed.fail_over, "{relayed:?}");
    assert_eq!(relayed.status.map(|(s, _)| s), Some(529));
    far.judged(&t, FAULT_NONE);
    read_out(&far, &t).await;
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![
            (
                DestinationId::new(1),
                Outcome::Transient {
                    retry_after: Some(7)
                }
            ),
            (
                DestinationId::new(1),
                Outcome::Transient {
                    retry_after: Some(7)
                }
            ),
        ],
        "the degraded hop records the same outcome, its Retry-After the cooldown floor"
    );
}

#[tokio::test]
async fn a_caller_fault_is_relayed_as_it_came() {
    let r = rig(
        &[("a.test", Script::Answer(400, None, vec![b"bad request"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(!p.fail_over);
    assert_eq!(p.status, Some((400, 2)));
    assert_eq!(p.bytes, b"bad request");

    far.judged(&t, FAULT_NONE);
    read_out(&far, &t).await;
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::RecordNothing)]
    );
}

#[tokio::test]
async fn exhaustion_sheds_with_the_retry_after_floor() {
    let r = rig(
        &[("a.test", Script::Answer(503, None, vec![b"x"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    assert!(far.next(&t).await.unwrap().fail_over);
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Exhausted {
            status: 503,
            retry_after: Some(2),
            detail: busbar_kernel_egress::wire::DETAIL_OVERLOADED,
        }
    );

    r.book
        .cooldown
        .lock()
        .unwrap()
        .insert(DestinationId::new(1), 9);
    let far = r.egress.unit(route());
    assert_eq!(
        far.member(&t, 1).await,
        Pick::Exhausted {
            status: 503,
            retry_after: Some(9),
            detail: busbar_kernel_egress::wire::DETAIL_OVERLOADED,
        }
    );
}

#[tokio::test]
async fn the_attempt_cap_and_a_refused_dial_fail_over() {
    let r = rig(
        &[("a.test", Script::Silent), ("b.test", Script::Refused)],
        OnExhausted::Status503,
        Some(50),
    );
    let t = token();
    let far = r.egress.unit(route());
    let mut members = Vec::new();
    for n in 1..=2 {
        let Pick::Member { name, .. } = far.member(&t, n).await else {
            panic!("a member")
        };
        let sent = far.send(&t, request()).await;
        match name.as_str() {
            "m0" => {
                assert!(
                    sent,
                    "the silent connection opens before its answer times out"
                );
                let p = tokio::time::timeout(std::time::Duration::from_millis(500), far.next(&t))
                    .await
                    .expect("the 50ms attempt cap must beat the walk deadline")
                    .expect("the attempt-cap refusal");
                assert!(p.fail_over, "{p:?}");
            }
            "m1" => assert!(!sent, "the refused dial sends nothing"),
            _ => panic!("unexpected member {name}"),
        }
        members.push(name);
    }
    members.sort();
    assert_eq!(members, ["m0", "m1"]);
    let observed = r.book.observed.lock().unwrap().clone();
    assert_eq!(observed.len(), 2, "{observed:?}");
    assert!(observed
        .iter()
        .all(|(_, o)| *o == Outcome::Transient { retry_after: None }));
    let opened = r.table.opened.lock().unwrap().clone();
    let mut targets: Vec<_> = opened.iter().map(|open| open.0.as_str()).collect();
    targets.sort_unstable();
    assert_eq!(
        targets,
        ["https://a.test/v1/chat", "https://b.test/v1/chat"]
    );
    assert!(
        opened.iter().all(|o| o.3 <= 50),
        "the open is bounded by the attempt cap: {:?}",
        opened.iter().map(|o| o.3).collect::<Vec<_>>()
    );
}

#[test]
fn the_unit_deadline_is_the_planes_stated_stream_ceiling_alone() {
    let mut r = rig(&[("a.test", Script::Silent)], OnExhausted::Status503, None);
    let now = 5_000_000_000;
    let streamed = UnitRoute {
        wants_stream: true,
        ..route()
    };
    assert_eq!(r.egress.deadline_ns(&route(), now), 0, "a buffered answer");
    assert_eq!(
        r.egress.deadline_ns(&streamed, now),
        0,
        "a plane that states no ceiling: no deadline, as the previous release"
    );
    r.egress.stated_ceiling_secs = 600;
    assert_eq!(
        r.egress.deadline_ns(&route(), now),
        0,
        "still none unbuffered"
    );
    assert_eq!(
        r.egress.deadline_ns(&streamed, now),
        now + 600 * 1_000_000_000
    );
    assert_eq!(
        FarEnd::deadline_ns(&r.egress.unit(streamed), now),
        now + 600 * 1_000_000_000,
        "the far end states it to the driver"
    );
    assert_eq!(FarEnd::deadline_ns(&r.egress.unit(route()), now), 0);
}

#[tokio::test]
async fn the_method_and_path_arrive_as_the_upstream_requests_head_words() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let mut req = request();
    req.verb = b"GET".to_vec();
    req.target = b"/models?limit=2&after=m%201".to_vec();
    assert!(far.send(&t, req).await);
    let _ = drain(&far, &t).await;
    assert_eq!(
        *r.table.words.lock().unwrap(),
        vec![(b"GET".to_vec(), b"/v1/models?limit=2&after=m%201".to_vec())]
    );
    let opened = r.table.opened.lock().unwrap().clone();
    assert_eq!(opened[0].0, "https://a.test/v1/models?limit=2&after=m%201");
    let names: Vec<&str> = opened[0].1.iter().map(|(n, _)| n.as_str()).collect();
    assert!(
        names
            .iter()
            .all(|n| *n != "method" && *n != "path" && !n.starts_with(':')),
        "no head word rides as a field: {names:?}"
    );
}

#[tokio::test]
async fn the_planes_fields_go_out_but_the_per_connection_mechanics() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let mut req = request();
    for (n, v) in [
        ("x-client-trace", "abc"),
        ("Connection", "keep-alive, x-nominated"),
        ("x-nominated", "1"),
        ("keep-alive", "timeout=5"),
        ("transfer-encoding", "chunked"),
        ("Host", "client.example"),
        ("content-length", "9999"),
        ("Authorization", "Bearer caller"),
        ("X-Busbar-Made-Up", "busbar's own"),
    ] {
        req.fields
            .push((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    assert!(far.send(&t, req).await);
    let _ = drain(&far, &t).await;
    let opened = r.table.opened.lock().unwrap().clone();
    let head: Vec<(&str, &[u8])> = opened[0]
        .1
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_slice()))
        .collect();
    assert_eq!(
        head,
        [
            ("authorization", b"Bearer sk-test".as_slice()),
            ("content-type", b"application/json".as_slice()),
            ("x-client-trace", b"abc".as_slice()),
            ("accept-encoding", b"identity".as_slice()),
        ]
    );
}

#[tokio::test]
async fn hop_by_hop_host_length_and_accept_encoding_are_re_derived() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    *r.table.defaults.lock().unwrap() = vec![(b"ACCEPT-ENCODING".to_vec(), b"deflate".to_vec())];
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let mut req = request();
    for (n, v) in [
        ("connection", "keep-alive, x-nominated, accept-encoding"),
        ("x-nominated", "1"),
        ("keep-alive", "timeout=5"),
        ("te", "trailers"),
        ("upgrade", "websocket"),
        ("proxy-authorization", "Basic Zm9v"),
        ("host", "client.example"),
        ("content-length", "9999"),
        ("Accept-Encoding", "gzip"),
        ("accept-encoding", "br"),
        ("grpc-accept-encoding", "gzip"),
        ("x-client-trace", "abc"),
    ] {
        req.fields
            .push((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    assert!(far.send(&t, req).await);
    let _ = drain(&far, &t).await;
    let opened = r.table.opened.lock().unwrap().clone();
    assert_eq!(opened.len(), 1);
    let (target, fields, _, _) = &opened[0];
    for gone in [
        "connection",
        "x-nominated",
        "keep-alive",
        "te",
        "upgrade",
        "proxy-authorization",
        "host",
        "content-length",
    ] {
        assert!(
            !fields.iter().any(|(n, _)| n.eq_ignore_ascii_case(gone)),
            "{gone} is per-connection: {fields:?}"
        );
    }
    assert!(
        !fields
            .iter()
            .any(|(_, v)| v.as_slice() == b"client.example"),
        "the caller's host never goes upstream"
    );
    assert!(
        !fields.iter().any(|(_, v)| v.as_slice() == b"9999"),
        "the caller's length never goes upstream"
    );
    assert_eq!(
        target, "https://a.test/v1/chat",
        "the connection dials the member's own host"
    );
    let head: Vec<(&str, &[u8])> = fields
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_slice()))
        .collect();
    assert_eq!(
        head,
        [
            ("authorization", b"Bearer sk-test".as_slice()),
            ("content-type", b"application/json".as_slice()),
            ("grpc-accept-encoding", b"gzip".as_slice()),
            ("x-client-trace", b"abc".as_slice()),
            ("accept-encoding", b"identity".as_slice()),
        ]
    );
    let signed = r.auth.heads.lock().unwrap();
    assert_eq!(
        signed[0]
            .iter()
            .map(|(name, value)| (name.as_slice(), value.as_slice()))
            .collect::<Vec<_>>(),
        [
            (b"content-type".as_slice(), b"application/json".as_slice()),
            (b"grpc-accept-encoding".as_slice(), b"gzip".as_slice()),
            (b"x-client-trace".as_slice(), b"abc".as_slice()),
            (b"accept-encoding".as_slice(), b"identity".as_slice()),
        ]
    );
}

#[tokio::test]
async fn auth_can_echo_the_http_encoding_offer_but_cannot_change_or_duplicate_it() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    for (values, accepted) in [
        (vec![b"identity".as_slice()], true),
        (vec![b"gzip".as_slice()], false),
        (vec![b"identity".as_slice(); 2], false),
    ] {
        *r.auth.extra_fields.lock().unwrap() = values
            .into_iter()
            .map(|value| AuthField {
                name: b"Accept-Encoding".to_vec(),
                value: value.to_vec().into(),
                sensitive: false,
                query: false,
                require_secure: false,
            })
            .collect();
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert_eq!(far.send(&t, request()).await, accepted);
        if accepted {
            drain(&far, &t).await;
        } else {
            assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentAuthFailed));
        }
    }
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!(
        opened[0]
            .1
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, value)| value.as_slice())
            .collect::<Vec<_>>(),
        [b"identity".as_slice()]
    );
    assert_eq!(
        *r.table.sealed.lock().unwrap(),
        [Some(b"authorization,accept-encoding".to_vec())]
    );
}

#[tokio::test]
async fn test_metric_pool_label_resolves_model_for_default_cell() {
    crate::test_hooks::bind_metric_words_plane();
    let mut r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    r.egress.telemetry = Arc::new(WalkTelemetry::new([
        (DestinationId::new(1), "m1".to_string()),
        (DestinationId::new(2), "m2".to_string()),
    ]));
    let t = token();
    let direct = || UnitRoute {
        member_set: busbar_contract::kept::Text::EMPTY,
        ..UnitRoute::default()
    };

    r.egress.member_sets.insert(
        busbar_contract::kept::Text::EMPTY,
        MemberSet::new(
            String::new(),
            vec![Member::new(DestinationId::new(1), "claude-sonnet", 1)],
        ),
    );
    {
        let far = r.egress.unit(direct());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        let _ = drain(&far, &t).await;
    }

    r.egress.member_sets.insert(
        busbar_contract::kept::Text::EMPTY,
        MemberSet::new(
            String::new(),
            vec![Member::new(DestinationId::new(2), "gpt-4o", 1)],
        ),
    );
    {
        let far = r.egress.unit(direct());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        let _ = drain(&far, &t).await;
    }

    r.egress.member_sets.insert(
        "prod-pool".into(),
        MemberSet::new(
            "prod-pool",
            vec![Member::new(DestinationId::new(1), "claude-sonnet", 1)],
        ),
    );
    {
        let far = r.egress.unit(UnitRoute {
            member_set: "prod-pool".into(),
            ..UnitRoute::default()
        });
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        let _ = drain(&far, &t).await;
    }
    use crate::plane_driver::walk_telemetry::tests::scraped;
    let attempts = crate::telemetry::UPSTREAM_ATTEMPTS_TOTAL;
    let counted = |pool: &str, lane: &str| scraped(attempts, &[("pool", pool), ("lane", lane)]);
    assert_eq!(counted("claude-sonnet", "m1"), 1.0);
    assert_eq!(counted("gpt-4o", "m2"), 1.0);
    assert_eq!(counted("prod-pool", "m1"), 1.0);
    assert_eq!(scraped(attempts, &[]), 3.0, "one attempt each, no other");
}

#[tokio::test]
async fn a_target_that_is_not_a_path_is_refused_before_the_dial() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    for target in [&b"@evil.test/x"[..], b"evil.test/x", b""] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        let request = OutboundRequest {
            target: target.to_vec(),
            ..request()
        };
        assert!(!far.send(&t, request).await, "{target:?}");
    }
    assert!(r.table.opened.lock().unwrap().is_empty());
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 0);
    assert!(r.book.observed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_plane_field_name_that_is_not_a_token_is_refused_before_the_dial() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    for name in ["authorization:x", "a b", ""] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        let mut req = request();
        req.fields.push((name.as_bytes().to_vec(), b"v".to_vec()));
        assert!(!far.send(&t, req).await, "{name:?}");
    }
    assert!(
        r.table.opened.lock().unwrap().is_empty(),
        "no head with a second authorization reached the wire"
    );
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 0);
    assert!(r.book.observed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_host_from_base_backslash_authority_matches_wire_host() {
    for (base, script_host, authority, host, port, head_path) in [
        (
            "https://evil.example.com\\@victim.example/path",
            "evil.example.com",
            "evil.example.com",
            "evil.example.com",
            None,
            "/@victim.example/path/chat",
        ),
        (
            "https://host.example.com\\some\\path",
            "host.example.com",
            "host.example.com",
            "host.example.com",
            None,
            "/some/path/chat",
        ),
        (
            "https://host.example.com:8443\\v1\\foo",
            "host.example.com:8443",
            "host.example.com:8443",
            "host.example.com",
            Some(8443),
            "/v1/foo/chat",
        ),
    ] {
        let mut r = rig(
            &[(script_host, Script::Answer(200, None, vec![b"ok"]))],
            OnExhausted::Status503,
            None,
        );
        r.egress
            .routes
            .get_mut(&DestinationId::new(1))
            .expect("m0's route")
            .base_url = base.to_string();
        let t = token();
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await, "{base}");
        let pieces = drain(&far, &t).await;
        assert_eq!(pieces[0].status, Some((200, 1)), "{base}");
        drop(far);

        let signed = r.auth.facts.lock().unwrap()[0].1.clone();
        assert_eq!(signed, authority, "{base}: the signed host");
        let opened = r.table.opened.lock().unwrap().clone();
        assert_eq!(opened.len(), 1, "{base}");
        let dialled =
            busbar_contract::net::parse_url(&opened[0].0).unwrap_or_else(|e| panic!("{base}: {e}"));
        assert_eq!(
            (dialled.host.as_str(), dialled.port),
            (host, port),
            "{base}: the dialled host"
        );
        let dialled_authority = match dialled.port {
            Some(p) => format!("{}:{p}", dialled.host),
            None => dialled.host.clone(),
        };
        assert_eq!(
            signed, dialled_authority,
            "{base}: the signed host is the dialled host"
        );
        assert_eq!(
            r.table.words.lock().unwrap()[0],
            (b"POST".to_vec(), head_path.as_bytes().to_vec()),
            "{base}: the head's path"
        );
        assert_eq!(
            r.auth.facts.lock().unwrap()[0].2,
            head_path.as_bytes().to_vec(),
            "{base}: the signed path is the head's path"
        );
    }
}

#[tokio::test]
async fn a_stalled_auth_call_is_bounded_by_the_attempt_cap() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        Some(50),
    );
    r.auth.stall.store(true, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    let started = std::time::Instant::now();
    let sent = tokio::time::timeout(std::time::Duration::from_secs(5), far.send(&t, request()))
        .await
        .expect("the auth wait is bounded");
    assert!(!sent);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert!(r.table.opened.lock().unwrap().is_empty());
    assert!(r.book.observed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_attempt_whose_auth_refuses_records_nothing_against_the_member() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.auth.refuse.store(true, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(!far.send(&t, request()).await);
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 1, "the one auth call");
    assert!(r.table.opened.lock().unwrap().is_empty(), "nothing dialled");
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "nothing recorded against the member"
    );
}

#[tokio::test]
async fn a_dial_whose_auth_refuses_or_fails_records_nothing_against_the_destination() {
    for err in [ConnError::AuthRefused, ConnError::AuthFailed] {
        let r = rig(
            &[("a.test", Script::OpenFails(err))],
            OnExhausted::Status503,
            None,
        );
        let t = token();
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        assert!(!far.send(&t, request()).await, "{err:?}: nothing was sent");
        assert_eq!(
            r.table.opened.lock().unwrap().len(),
            1,
            "{err:?}: the dial was asked"
        );
        assert!(
            r.book.observed.lock().unwrap().is_empty(),
            "{err:?}: nothing recorded against the destination"
        );
    }
    let r = rig(
        &[("a.test", Script::OpenFails(ConnError::Refused))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(!far.send(&t, request()).await);
    assert!(
        !r.book.observed.lock().unwrap().is_empty(),
        "the far end's refusal is recorded against it"
    );
}

#[test]
fn the_head_wipes_its_auth_values() {
    let mut head = busbar_contract::conn::OwnedHead::default();
    head.push("authorization".into(), b"Bearer sk-test".to_vec());
    head.push("content-type".into(), b"application/json".to_vec());
    head.wipe();
    assert!(head.view().iter().all(|(_, v)| v.iter().all(|b| *b == 0)));
}

#[test]
fn auth_material_never_prints() {
    let field = AuthField {
        name: b"authorization".to_vec(),
        value: b"Bearer sk-test".to_vec().into(),
        sensitive: true,
        query: false,
        require_secure: false,
    };
    let request = FieldsRequest {
        body: Default::default(),
        method: Default::default(),
        authority: Default::default(),
        path: Default::default(),
        query: Default::default(),
        headers: Default::default(),
        extensions: Default::default(),
        ..FieldsRequest::default()
    };
    let printed = format!("{field:?} {request:?}");
    assert!(
        !printed.contains("sk-test") && !printed.contains("caller-key"),
        "{printed}"
    );
}

#[tokio::test]
async fn trailers_are_handed_to_the_plane() {
    let r = rig(
        &[(
            "a.test",
            Script::Trailed(200, vec![b"ok"], b"far-status: 0"),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    let trailers: Vec<&FarPiece> = pieces.iter().filter(|p| p.fields).collect();
    assert_eq!(trailers.len(), 1, "{pieces:?}");
    assert_eq!(trailers[0].bytes, b"far-status: 0");
    assert!(pieces.last().unwrap().last);
}

#[tokio::test]
async fn a_status_stated_in_the_trailers_is_the_answer_never_a_cut() {
    use busbar_contract::transport::codes::{STATUS_CALLER_FAULT, STATUS_SUCCESS};
    let r = rig(
        &[(
            "a.test",
            Script::Ended(
                5,
                WireStatusClass::CallerFault,
                Some(WireFault::Caller),
                vec![],
            ),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert!(pieces.iter().all(|p| !p.fail_over), "{pieces:?}");
    assert_eq!(pieces[0].status, Some((0, u32::from(STATUS_SUCCESS))));
    let end = pieces.last().expect("the trailers");
    assert!(end.fields && end.last, "{pieces:?}");
    assert_eq!(end.bytes, b"far-detail: 1");
    assert_eq!(end.status, Some((5, u32::from(STATUS_CALLER_FAULT))));
    assert!(far.next(&t).await.is_none(), "nothing is read past the end");
    let observed = r.book.observed.lock().unwrap().clone();
    assert!(
        !observed
            .iter()
            .any(|(_, o)| matches!(o, Outcome::Transient { .. })),
        "no transient against the member: {observed:?}"
    );
    assert_eq!(observed[0], (DestinationId::new(1), Outcome::Success));
    assert_eq!(
        r.book.refunded.load(Ordering::SeqCst),
        0,
        "an answer, not a cut"
    );
    assert_eq!(r.table.opened.lock().unwrap().len(), 1, "never failed over");
    drop(far);
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_non_success_end_stated_in_the_trailers_keeps_the_budget_unit_its_head_spent() {
    for (code, class, fault) in [
        (5, WireStatusClass::CallerFault, WireFault::Caller),
        (14, WireStatusClass::FarEndFault, WireFault::Transient),
    ] {
        for read in [true, false] {
            let r = rig(
                &[(
                    "a.test",
                    Script::Ended(code, class, Some(fault), vec![b"msg"]),
                )],
                OnExhausted::Status503,
                None,
            );
            let t = token();
            let far = r.egress.unit(route());
            let _ = far.member(&t, 1).await;
            assert!(far.send(&t, request()).await);
            loop {
                let p = far.next(&t).await.expect("a piece through the last");
                if read || !p.last {
                    far.judged(&t, FAULT_NONE);
                }
                if p.last {
                    break;
                }
            }
            drop(far);
            assert_eq!(r.book.spent.load(Ordering::SeqCst), 1, "{code} read={read}");
            assert_eq!(
                r.book.refunded.load(Ordering::SeqCst),
                0,
                "{code} read={read}: the unit is kept"
            );
        }
    }
}

#[tokio::test]
async fn the_trailers_status_is_judged_plane_first_and_a_success_ends_as_it_ends() {
    use busbar_contract::transport::codes::STATUS_SUCCESS;
    let ended = |code, class, fault| {
        rig(
            &[("a.test", Script::Ended(code, class, fault, vec![b"msg"]))],
            OnExhausted::Status503,
            None,
        )
    };

    let r = ended(5, WireStatusClass::CallerFault, Some(WireFault::Caller));
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    loop {
        let p = far.next(&t).await.expect("a piece through the last");
        far.judged(&t, if p.fields { FAULT_HEALTHY } else { FAULT_NONE });
        if p.last {
            break;
        }
    }
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::Success)],
        "one answer, one success"
    );
    drop(far);

    let r = ended(14, WireStatusClass::FarEndFault, Some(WireFault::Transient));
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert!(pieces.iter().all(|p| !p.fail_over), "{pieces:?}");
    assert!(pieces.last().is_some_and(|p| p.fields && p.last));
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![
            (DestinationId::new(1), Outcome::Success),
            (
                DestinationId::new(1),
                Outcome::Transient { retry_after: None }
            ),
        ]
    );
    assert_eq!(r.table.opened.lock().unwrap().len(), 1, "never failed over");
    drop(far);

    let r = ended(0, WireStatusClass::Success, None);
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    let trailers: Vec<&FarPiece> = pieces.iter().filter(|p| p.fields).collect();
    assert_eq!(trailers.len(), 1, "{pieces:?}");
    assert_eq!(trailers[0].status, Some((0, u32::from(STATUS_SUCCESS))));
    assert!(!trailers[0].last, "a success's end is its completion");
    assert!(pieces.last().is_some_and(|p| p.last && !p.fields));
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::Success)]
    );
}

#[tokio::test]
async fn a_stated_scope_reaches_the_auth_call_and_never_the_wire() {
    use busbar_contract::auth_calls::codes::{EXT_SCOPE, SCOPE_REQUEST_FIELD};
    use busbar_contract::kinds::codes::extensions;
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    for scope in [Some("fs_read_file fs_write_file"), None] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        let mut req = request();
        if let Some(scope) = scope {
            req.fields.push((
                SCOPE_REQUEST_FIELD.as_bytes().to_vec(),
                scope.as_bytes().to_vec(),
            ));
        }
        assert!(far.send(&t, req).await);
        let _ = drain(&far, &t).await;
    }
    let lent = r.auth.extensions.lock().unwrap().clone();
    assert_eq!(lent.len(), 2);
    assert_eq!(
        extensions::get(&lent[0], EXT_SCOPE),
        Some(&b"fs_read_file fs_write_file"[..])
    );
    assert!(lent[1].is_empty(), "no scope stated, no extensions lent");
    for (_, head, _, _) in r.table.opened.lock().unwrap().iter() {
        assert!(
            head.iter().all(|(n, _)| n != SCOPE_REQUEST_FIELD),
            "the host's field never reaches the wire: {head:?}"
        );
    }
}

/// HEAD-OUT: the exchange's own scope rides as the request's member. It reaches the credential call
/// exactly as a scope field in the head did, the wire sees the same head either way, and a scope field
/// the plane wrote in its head is still read first.
#[tokio::test]
async fn a_scope_member_reaches_the_auth_call_as_the_field_did_and_the_head_is_unchanged() {
    use busbar_contract::auth_calls::codes::{EXT_SCOPE, SCOPE_REQUEST_FIELD};
    use busbar_contract::kinds::codes::extensions;
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let field = |req: &mut OutboundRequest, scope: &str| {
        req.fields.push((
            SCOPE_REQUEST_FIELD.as_bytes().to_vec(),
            scope.as_bytes().to_vec(),
        ));
    };
    let mut by_field = request();
    field(&mut by_field, "tenant-1");
    let by_member = OutboundRequest {
        scope: Some(b"tenant-1".to_vec()),
        ..request()
    };
    let mut both = OutboundRequest {
        scope: Some(b"typed".to_vec()),
        ..request()
    };
    field(&mut both, "written");
    for req in [by_field, by_member, both] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        assert!(far.send(&t, req).await);
        let _ = drain(&far, &t).await;
    }
    let lent = r.auth.extensions.lock().unwrap().clone();
    let scopes: Vec<_> = lent.iter().map(|l| extensions::get(l, EXT_SCOPE)).collect();
    assert_eq!(
        scopes,
        [
            Some(&b"tenant-1"[..]),
            Some(&b"tenant-1"[..]),
            Some(&b"written"[..])
        ],
        "the member scope is lent as the field's was; a written field comes first"
    );
    let signed = r.auth.heads.lock().unwrap().clone();
    assert_eq!(
        signed[0], signed[1],
        "the credential call is lent the same head"
    );
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened.len(), 3);
    assert_eq!(opened[0].0, opened[1].0);
    assert_eq!(opened[0].1, opened[1].1, "the wire head is the same");
    assert_eq!(opened[0].1, opened[2].1);
    for (_, head, _, _) in opened.iter() {
        assert!(
            head.iter().all(|(n, _)| n != SCOPE_REQUEST_FIELD),
            "{head:?}"
        );
    }
}

#[tokio::test]
async fn a_body_signing_style_is_called_at_head_body_with_the_whole_body() {
    let r = rig(
        &[
            ("a.test", Script::Answer(503, None, vec![b"x"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    for n in 1..=2 {
        let _ = far.member(&t, n).await;
        assert!(far.send(&t, request()).await);
        let _ = drain(&far, &t).await;
    }
    assert_eq!(
        *r.auth.points.lock().unwrap(),
        vec![
            (AuthPoint::Head, None),
            (AuthPoint::HeadBody, Some(request().body)),
        ]
    );
}

#[tokio::test]
async fn a_relayed_failures_body_is_capped_and_a_success_is_not() {
    let mut r = rig(
        &[(
            "a.test",
            Script::Answer(400, None, vec![b"0123", b"4567", b"89"]),
        )],
        OnExhausted::Status503,
        None,
    );
    r.egress.error_body_max = 6;
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    let body: Vec<u8> = pieces.iter().flat_map(|p| p.bytes.clone()).collect();
    assert_eq!(body, b"012345", "cut at the cap");
    assert!(pieces.last().unwrap().last, "the cut ends the answer");
    assert_eq!(
        r.table.closed.load(Ordering::SeqCst),
        1,
        "its connection closed"
    );
    assert!(far.next(&t).await.is_none(), "nothing more is read");

    let mut r = rig(
        &[(
            "a.test",
            Script::Answer(200, None, vec![b"0123", b"4567", b"89"]),
        )],
        OnExhausted::Status503,
        None,
    );
    r.egress.error_body_max = 6;
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let body: Vec<u8> = drain(&far, &t)
        .await
        .iter()
        .flat_map(|p| p.bytes.clone())
        .collect();
    assert_eq!(body, b"0123456789", "a success is never capped");
}

#[tokio::test]
async fn a_context_length_refusal_excludes_only_the_member_that_refused() {
    let mut r = rig(
        &[
            ("a.test", Script::Answer(413, None, vec![b"too long"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
            ("c.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );

    r.book.too_long.lock().unwrap().push(DestinationId::new(1));
    let set = r.egress.member_sets.get_mut(POOL).expect("the member set");
    set.set_failover(Failover {
        exclusions: vec!["m1".into()],
        ..set.failover().clone()
    });
    let t = token();
    let far = r.egress.unit(route());
    assert!(
        matches!(far.member(&t, 1).await, Pick::Member { ref name, .. } if name == "m0"),
        "the heaviest admissible member first"
    );
    assert!(far.send(&t, request()).await);
    assert!(far.next(&t).await.expect("a piece").fail_over);
    let w = far.lock();
    assert!(
        w.walk.ctx().is_excluded(DestinationId::new(1)),
        "the member that refused"
    );
    assert!(
        !w.walk.ctx().is_excluded(DestinationId::new(2)),
        "a blocklisted member is not the exclusion's to record"
    );
    assert!(
        !w.walk.ctx().is_excluded(DestinationId::new(3)),
        "core reads no size from the refusal: every other member stays in the walk"
    );
}

#[tokio::test]
async fn the_hooks_constraint_orders_and_restricts_the_pick() {
    use crate::plane_driver::{Constraint, MemberFacts};
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
            ("c.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let described = Arc::new(foldhash::HashMap::from_iter([(
        "m2".to_string(),
        MemberFacts {
            tags: Arc::from(["baa".to_string()]),
            tier: Some(Text::fixed("gold")),
            ..MemberFacts::default()
        },
    )]));
    let far = r.egress.unit(route()).described(described);
    let candidates = shown(&far, &t).expect("the walk names its pool's members");
    assert_eq!(
        far.scope(&t).map(|scope| scope.member_set),
        Some(Text::fixed(POOL))
    );
    let names: Vec<(usize, &str, &str)> = candidates
        .iter()
        .map(|c| (c.idx, c.wire_name.as_str(), c.provider.as_str()))
        .collect();
    assert_eq!(names, [(0, "m0", "p0"), (1, "m1", "p1"), (2, "m2", "p2")]);
    assert_eq!(&candidates[2].tags[..], ["baa"]);
    assert_eq!(candidates[2].tier.as_deref(), Some("gold"));

    far.constrain(
        &t,
        Constraint {
            keep: Some(vec![1, 2]),
            order: Some(vec![2]),
            ..Constraint::default()
        },
    );
    let picked = |p: Pick| match p {
        Pick::Member { name, .. } => name,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        picked(far.member(&t, 1).await),
        "m2",
        "the hooks' order first"
    );
    assert!(far.send(&t, request()).await);
    let _ = drain(&far, &t).await;
    assert_eq!(
        picked(far.member(&t, 2).await),
        "m1",
        "then what the hooks kept"
    );
}

#[tokio::test]
async fn a_required_restrict_refuses_at_the_fallback_pool() {
    use crate::plane_driver::{Constraint, Restrict};
    let mut r = rig(
        &[("a.test", Script::Refused)],
        OnExhausted::FallbackMemberSet("fb".into()),
        None,
    );
    let mut fallback = MemberSet::new("fb", vec![Member::new(DestinationId::new(1), "m0", 1)]);
    fallback.set_failover(Failover {
        timeout_secs: 30,
        max_hops: 3,
        exclusions: Vec::new(),
    });
    r.egress.member_sets.insert("fb".into(), fallback);
    let t = token();
    let far = r.egress.unit(route());
    far.constrain(
        &t,
        Constraint {
            restricts: vec![Restrict {
                tags_any: vec!["baa".into()],
                on_empty: crate::config::PolicyOnError::Reject,
                name: "compliance".into(),
                by_policy: false,
            }],
            ..Constraint::default()
        },
    );
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(!far.send(&t, request()).await, "the dial is refused");
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Vetoed {
            status: 503,
            text: "No upstream satisfies a required gate's restriction. Please retry shortly.",
        }
    );
}

#[tokio::test]
async fn prioritize_keeps_ranking_inside_groups_and_all_eligible_fallbacks() {
    let mut r = rig(
        &[
            ("a.test", Script::Refused),
            ("b.test", Script::Refused),
            ("c.test", Script::Refused),
            ("d.test", Script::Refused),
        ],
        OnExhausted::Status503,
        None,
    );
    {
        let pool = r.egress.member_sets.get_mut(POOL).unwrap();
        pool.set_failover(Failover {
            max_hops: 4,
            ..pool.failover().clone()
        });
    }
    let t = token();
    let far = r.egress.unit(route());
    far.constrain(
        &t,
        crate::plane_driver::Constraint {
            prioritize: Some(vec![1, 2]),
            order: Some(vec![3, 2, 1, 0]),
            ..Default::default()
        },
    );
    for (attempt, expected) in ["m2", "m1", "m3", "m0"].into_iter().enumerate() {
        assert!(
            matches!(far.member(&t, attempt as u32 + 1).await, Pick::Member { name, .. } if name == expected)
        );
        assert!(!far.send(&t, request()).await);
    }
}

#[tokio::test]
async fn prioritize_preserves_weighted_rotation_tiers_restrictions_and_affinity() {
    let mut r = rig(
        &[
            ("a.test", Script::Refused),
            ("b.test", Script::Refused),
            ("c.test", Script::Refused),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let constraint = crate::plane_driver::Constraint {
        prioritize: Some(vec![2, 1]),
        ..Default::default()
    };
    let mut counts = [0; 3];
    for _ in 0..12 {
        let far = r.egress.unit(route());
        far.constrain(&t, constraint.clone());
        let Pick::Member { name, .. } = far.member(&t, 1).await else {
            panic!("no member")
        };
        counts[name[1..].parse::<usize>().unwrap()] += 1;
    }
    assert_eq!(counts, [0, 8, 4], "SWRR uses weights 2:1, not source order");
    r.egress
        .member_sets
        .get_mut(POOL)
        .unwrap()
        .edit_members(|members| members[1].tier = 9);
    let far = r.egress.unit(route());
    far.constrain(&t, constraint.clone());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m2"));
    let far = r.egress.unit(UnitRoute {
        affinity: Some(0),
        ..route()
    });
    far.constrain(&t, constraint.clone());
    assert!(
        matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m0"),
        "priority does not migrate affinity"
    );
    let far = r.egress.unit(route());
    far.constrain(
        &t,
        crate::plane_driver::Constraint {
            keep: Some(vec![0]),
            ..constraint.clone()
        },
    );
    assert!(
        matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m0"),
        "priority cannot bypass restrictions"
    );
    r.book.cooldown.lock().unwrap().extend([
        (DestinationId::new(2), u64::MAX),
        (DestinationId::new(3), u64::MAX),
    ]);
    let far = r.egress.unit(route());
    far.constrain(&t, constraint);
    assert!(
        matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m0"),
        "unavailable priority members retain healthy fallback"
    );
}

#[tokio::test]
async fn every_dispatch_is_recorded_under_its_unit() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(UnitRoute {
        unit: busbar_contract::UnitKey::new(77),
        ..route()
    });
    let _member = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let kept = r.journal.0.lock().unwrap().clone();
    assert_eq!(kept.len(), 1, "one record, before the dial");
    assert_eq!(kept[0].unit, busbar_contract::UnitKey::new(77));
}

#[tokio::test]
async fn a_far_request_opens_on_the_need_it_names() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    for route in r.egress.routes.values_mut() {
        route.rides =
            std::collections::BTreeMap::from([(NeedId(3), super::ResponseKeep::default())]);
    }
    let t = token();
    for (named, opened) in [(4, Some(3)), (0, Some(0)), (1, Some(0)), (9, None)] {
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        let before = r.table.needs.lock().unwrap().len();
        let sent = far
            .send(
                &t,
                OutboundRequest {
                    need: named,
                    ..request()
                },
            )
            .await;
        assert_eq!(sent, opened.is_some(), "named {named}");
        let needs = r.table.needs.lock().unwrap().clone();
        assert_eq!(needs.get(before).copied(), opened, "named {named}");
        drop(far);
    }
}

#[tokio::test]
async fn a_far_request_on_a_spelled_need_dials_that_needs_base_url() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    for route in r.egress.routes.values_mut() {
        route.rides =
            std::collections::BTreeMap::from([(NeedId(3), super::ResponseKeep::default())]);
        route.spelled =
            std::collections::BTreeMap::from([(NeedId(3), "wss://a.test/v1/".to_string())]);
    }
    let t = token();
    for (named, dialled) in [(4, "wss://a.test/v1/chat"), (0, "https://a.test/v1/chat")] {
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        let before = r.table.opened.lock().unwrap().len();
        let sent = far
            .send(
                &t,
                OutboundRequest {
                    need: named,
                    ..request()
                },
            )
            .await;
        assert!(sent, "named {named}");
        let opened = r.table.opened.lock().unwrap().clone();
        assert_eq!(opened[before].0, dialled, "named {named}");
        drop(far);
    }
}

#[tokio::test]
async fn a_member_bound_over_an_upgrade_need_dials_its_spelled_base() {
    use busbar_contract::json::JsonContainerTrait as _;
    let mut r = rig(
        &[("a.test", Script::Headed(101, None, b""))],
        OnExhausted::Status503,
        None,
    );
    // The member's route as the seat composes it from its configured upstream, holding the rig's binding.
    let section = busbar_contract::json::json!({"m0": {"url": "https://a.test/v1/"}});
    let upstreams = crate::upstreams::ConfiguredUpstreams::from_config(
        section.as_object().expect("a map"),
        &std::collections::BTreeMap::new(),
        &crate::plugin_config::upstream_anchor,
    )
    .expect("the upstream types");
    let composed = crate::plane_driver::port_egress::SeatMemberSet::of(POOL, &upstreams)
        .expect("the seat composes");
    let mut composed = composed.routes.into_values().next().expect("its route");
    let destination = DestinationId::new(1);
    let held = r
        .egress
        .routes
        .remove(&destination)
        .expect("the rig's route");
    composed.auth = held.auth;
    let own = composed.need;
    r.egress.routes.insert(destination, composed);
    let t = token();
    let websocket = OutboundRequest {
        need: RIDE_MESSAGES,
        verb: b"GET".to_vec(),
        body: Vec::new(),
        ..request()
    };
    for (sent, dialled) in [
        (websocket, "wss://a.test/v1/chat"),
        (request(), "https://a.test/v1/chat"),
    ] {
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        let before = r.table.opened.lock().unwrap().len();
        assert!(far.send(&t, sent).await, "{dialled} is sent");
        let opened = r.table.opened.lock().unwrap().clone();
        assert_eq!(opened.len(), before + 1, "one open");
        assert_eq!(opened[before].0, dialled);
        if dialled.starts_with("wss://") {
            let head = far.next(&t).await.expect("upgrade head");
            assert!(!head.fail_over);
            assert!(far.lock().live.as_ref().unwrap().error_left.is_none());
            for text in [false, true] {
                assert!(
                    far.write(
                        &t,
                        OutboundRequest {
                            body: Vec::new(),
                            text,
                            ..request()
                        }
                    )
                    .await
                );
            }
            assert_eq!(*r.table.empty_messages.lock().unwrap(), [false, true]);
            assert!(far.close(&t, true).await);
            assert_eq!(*r.table.written.lock().unwrap(), [(1, Vec::new(), true)]);
        }
        let coding = opened[before]
            .1
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, value)| value.as_slice());
        assert_eq!(
            coding,
            dialled
                .starts_with("https://")
                .then_some(b"identity".as_slice())
        );
        assert!(
            opened[before]
                .1
                .iter()
                .any(|(name, value)| name == "authorization" && value == b"Bearer sk-test"),
            "the member's binding leads {dialled}: {:?}",
            opened[before].1
        );
        drop(far);
    }
    let needs = r.table.needs.lock().unwrap().clone();
    assert_eq!(needs.len(), 2);
    assert_ne!(
        needs[0], own.0,
        "the WebSocket request opens on the ride's own need"
    );
    assert_eq!(needs[1], own.0, "the HTTP request on the member's need");
}

#[tokio::test]
async fn a_held_far_ends_frame_goes_into_the_answered_connection() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"hel", b"lo"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let frame = |body: &[u8]| OutboundRequest {
        body: body.to_vec(),
        ..request()
    };
    assert!(
        !far.write(&t, frame(b"early")).await,
        "nothing is held before a dial"
    );
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    assert!(
        !far.write(&t, frame(b"unanswered")).await,
        "a dial its far end has not answered holds nothing"
    );
    let first = far.next(&t).await.expect("the answer's first piece");
    assert_eq!(first.status, Some((200, 1)));
    assert!(far.write(&t, frame(b"two")).await);
    assert_eq!(
        *r.table.written.lock().unwrap(),
        vec![(1, b"two".to_vec(), true)],
        "into the answered connection, as one message"
    );
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        1,
        "never a second open"
    );
    let rest = drain(&far, &t).await;
    assert!(rest.last().is_some_and(|p| p.last));
    assert!(
        !far.write(&t, frame(b"late")).await,
        "an ended answer holds nothing"
    );
    assert_eq!(r.table.written.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_text_request_opens_bare_and_is_written_as_text() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let sent = far
        .send(
            &t,
            OutboundRequest {
                text: true,
                ..request()
            },
        )
        .await;
    assert!(sent);
    let opened = r.table.opened.lock().unwrap().clone();
    assert!(opened[0].2.is_empty(), "the opening carries no body");
    assert_eq!(
        r.table.written.lock().unwrap().clone(),
        [(1, b"{}".to_vec(), true)],
        "the body is written, whole"
    );
    assert_eq!(r.table.texts.lock().unwrap().clone(), [true]);
    drop(far);

    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    assert_eq!(r.table.opened.lock().unwrap()[1].2, b"{}");
    assert_eq!(
        r.table.written.lock().unwrap().len(),
        1,
        "no write of its own"
    );
}

#[tokio::test]
async fn the_planes_transient_reading_outranks_the_transports_callers_fault() {
    let r = rig(
        &[("a.test", Script::Answer(400, Some(9), vec![b"slow down"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(
        !p.fail_over,
        "the caller's fault is relayed to the plane: {p:?}"
    );
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "nothing is recorded until the plane has read the answer"
    );
    far.judged(&t, FAULT_TRANSIENT);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(
            DestinationId::new(1),
            Outcome::Transient {
                retry_after: Some(9)
            }
        )],
        "the plane's reading is the one recorded"
    );

    far.judged(&t, FAULT_HARD);
    assert_eq!(r.book.observed.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn the_planes_callers_reading_outranks_the_transports_hard_down() {
    let r = rig(
        &[("a.test", Script::Answer(401, None, vec![b"no"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = far.next(&t).await.expect("a piece");
    far.judged(&t, FAULT_CALLER);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::RecordNothing)],
        "the plane said the caller's: nothing is held against the destination"
    );
}

#[tokio::test]
async fn an_answer_the_plane_never_reads_is_recorded_with_the_transports_reading() {
    let r = rig(
        &[("a.test", Script::Answer(403, None, vec![b"no"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = far.next(&t).await.expect("a piece");
    drop(far);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::HardDown)],
        "the transport's reading, recorded as the attempt settled"
    );
}

#[tokio::test]
async fn dispatch_carries_the_won_probe_through_each_organic_observation() {
    let failure = Outcome::Transient { retry_after: None };
    for (script, expected) in [
        (
            Script::Answer(200, None, vec![b"ok"]),
            vec![(Outcome::Success, Some(7))],
        ),
        (
            Script::Answer(503, None, vec![b"busy"]),
            vec![(failure, Some(7))],
        ),
        (
            Script::ReadFault(ConnCause {
                stage: CAUSE_FRAMER,
                text: "read failed".into(),
                outbound: false,
                untrusted: None,
            }),
            vec![(failure, Some(7))],
        ),
        (
            Script::Broken(200, vec![b"partial"]),
            vec![(Outcome::Success, Some(7)), (failure, None)],
        ),
    ] {
        let r = rig(&[("a.test", script)], OnExhausted::Status503, None);
        *r.book.next_probe.lock().unwrap() = Some(7);
        let t = token();
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        while let Some(piece) = far.next(&t).await {
            far.judged(&t, FAULT_NONE);
            if piece.last || piece.fail_over {
                break;
            }
        }
        drop(far);
        assert_eq!(
            *r.book.observed.lock().unwrap(),
            expected
                .iter()
                .map(|(outcome, _)| (DestinationId::new(1), *outcome))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            *r.book.observed_probes.lock().unwrap(),
            expected.iter().map(|(_, epoch)| *epoch).collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
async fn a_failed_over_answer_is_recorded_at_once_with_the_transports_reading() {
    let r = rig(
        &[
            ("a.test", Script::Answer(503, None, vec![b"x"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(p.fail_over);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        )]
    );
}

async fn relayed_502(fault: Option<u8>) -> Vec<(DestinationId, Outcome)> {
    let r = rig(
        &[(
            "a.test",
            Script::Answer(502, None, vec![b"{\"error\":\"upstream\"}"]),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(UnitRoute {
        once: true,
        ..route()
    });
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(!p.fail_over, "{p:?}");
    assert_eq!(p.status.map(|s| s.0), Some(502));

    far.judged(&t, FAULT_NONE);
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "a non-success head's record waits for the plane's reading"
    );
    loop {
        let p = far.next(&t).await.expect("a piece through the last");
        far.judged(
            &t,
            if p.last {
                fault.unwrap_or(FAULT_NONE)
            } else {
                FAULT_NONE
            },
        );
        if p.last {
            break;
        }
    }
    let observed = r.book.observed.lock().unwrap().clone();
    observed
}

#[tokio::test]
async fn a_502_the_plane_reads_healthy_records_success() {
    assert_eq!(
        relayed_502(Some(FAULT_HEALTHY)).await,
        vec![(DestinationId::new(1), Outcome::Success)]
    );
}

#[tokio::test]
async fn a_502_the_plane_reads_transient_records_a_failure() {
    assert_eq!(
        relayed_502(Some(FAULT_TRANSIENT)).await,
        vec![(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        )]
    );
}

#[tokio::test]
async fn a_502_with_no_plane_reading_falls_back_to_the_status_table() {
    assert_eq!(
        relayed_502(None).await,
        vec![(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        )]
    );
}

#[tokio::test]
async fn a_401_the_plane_reads_hard_records_hard_down() {
    let r = rig(
        &[("a.test", Script::Answer(401, None, vec![b"refused"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(!p.fail_over, "{p:?}");
    far.judged(&t, FAULT_HARD);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::HardDown)]
    );
}

/// K4B: the plane's hard-down reason is carried BY VALUE from its classification to the breaker
/// record. Classified, then settled before the plane's judgement reaches the far end (the walk
/// ended first), the attempt still records the plane's verdict with the plane's reason.
#[tokio::test]
async fn a_hard_down_the_plane_classified_keeps_its_reason_when_the_attempt_settles_first() {
    let r = rig(
        &[("a.test", Script::Answer(401, None, vec![b"refused"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(!p.fail_over, "{p:?}");
    far.classified(&t, FAULT_HARD, None, Some("auth rejected (HTTP 401)"));
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "classifying holds the verdict; it records nothing"
    );
    drop(far);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::HardDown)],
        "the settled attempt records the plane's hard-down"
    );
    assert_eq!(
        *r.book.observed_reasons.lock().unwrap(),
        vec![Some("auth rejected (HTTP 401)".to_owned())],
        "the plane's reason reaches the breaker record"
    );
}

fn head_then_body_502() -> Rig {
    rig(
        &[(
            "a.test",
            Script::Answer(502, None, vec![b"", b"{\"error\":\"upstream\"}"]),
        )],
        OnExhausted::Status503,
        None,
    )
}

#[tokio::test]
async fn a_502_head_with_no_reading_then_a_healthy_body_records_success() {
    let r = head_then_body_502();
    let t = token();
    let far = r.egress.unit(UnitRoute {
        once: true,
        ..route()
    });
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let head = far.next(&t).await.expect("the head");
    assert_eq!(head.status.map(|s| s.0), Some(502));
    assert!(head.bytes.is_empty(), "{head:?}");
    far.judged(&t, FAULT_NONE);
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "a head read with no reading keeps the hold"
    );
    let body = far.next(&t).await.expect("the body");
    assert!(!body.bytes.is_empty() && !body.last, "{body:?}");
    far.judged(&t, FAULT_HEALTHY);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(DestinationId::new(1), Outcome::Success)]
    );
}

#[tokio::test]
async fn a_502_head_with_no_reading_settled_unread_records_by_the_table() {
    let r = head_then_body_502();
    let t = token();
    let far = r.egress.unit(UnitRoute {
        once: true,
        ..route()
    });
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = far.next(&t).await.expect("the head");
    far.judged(&t, FAULT_NONE);
    assert!(r.book.observed.lock().unwrap().is_empty());
    drop(far);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        )]
    );
}

struct Resolving {
    answers: Mutex<VecDeque<Option<u64>>>,
    asked: AtomicU64,
}

impl busbar_contract::auth_calls::PerRequestHandle for Resolving {
    fn handle_now(&self) -> Option<u64> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.answers.lock().unwrap().pop_front().flatten()
    }
}

/// An auth binding presenting the handle it is asked on (`authorization: Bearer h<handle>`), so
/// the wire shows which opened credential a request carried.
#[derive(Default)]
struct ByHandle {
    calls: AtomicU64,
}

impl OutboundAuth for ByHandle {
    fn fields_now(&self, handle: u64, _: &FieldsRequest<'_>) -> Option<Fields> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Some(Fields::Ready(vec![AuthField {
            name: b"authorization".to_vec(),
            value: format!("Bearer h{handle}").into_bytes().into(),
            sensitive: true,
            query: false,
            require_secure: false,
        }]))
    }
    fn fields(&self, h: u64, r: &FieldsRequest<'_>, _: u64) -> Box<dyn Fielding> {
        Box::new(Done(self.fields_now(h, r).unwrap_or(Fields::Failed)))
    }
}

fn resolving(r: &mut Rig, answers: &[Option<u64>]) -> (Arc<Resolving>, Arc<ByHandle>) {
    let per = Arc::new(Resolving {
        answers: Mutex::new(answers.iter().copied().collect()),
        asked: AtomicU64::new(0),
    });
    let auth = Arc::new(ByHandle::default());
    r.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .expect("m0's route")
        .auth = Some(AuthBinding::Configured(
        crate::plane_driver::ConfiguredAuthBinding {
            auth: Arc::clone(&auth) as Arc<dyn OutboundAuth>,
            handle: 1,
            style_flags: 0,
            points: AuthPoints::HEAD,
            per_request: Some(
                Arc::clone(&per) as Arc<dyn busbar_contract::auth_calls::PerRequestHandle>
            ),
        },
    ));
    (per, auth)
}

fn authorizations(r: &Rig) -> Vec<Option<Vec<u8>>> {
    r.table
        .opened
        .lock()
        .unwrap()
        .iter()
        .map(|(_, head, _, _)| {
            head.iter()
                .find(|(n, _)| n == "authorization")
                .map(|(_, v)| v.clone())
        })
        .collect()
}

#[tokio::test]
async fn each_attempt_presents_the_handle_its_credential_resolves_to_now() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let (per, auth) = resolving(&mut r, &[Some(7), Some(8)]);
    let t = token();
    for _ in 0..2 {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        assert!(far.send(&t, request()).await);
        let _ = drain(&far, &t).await;
    }
    assert_eq!(
        authorizations(&r),
        vec![Some(b"Bearer h7".to_vec()), Some(b"Bearer h8".to_vec())],
        "each request carried the handle resolved for it, not the sealed one (h1)"
    );
    assert_eq!(
        per.asked.load(Ordering::SeqCst),
        2,
        "asked once per request"
    );
    assert_eq!(auth.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_unavailable_credential_refuses_the_unit_before_the_dial() {
    let mut r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let (per, auth) = resolving(&mut r, &[None]);
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { ref name, .. } if name == "m0"));
    assert!(!far.send(&t, request()).await, "nothing was sent");
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Refused(busbar_contract::caps::ReasonCode::CredentialUnavailable),
        "the unit is refused, not failed over"
    );
    assert!(r.table.opened.lock().unwrap().is_empty(), "nothing dialled");
    assert_eq!(auth.calls.load(Ordering::SeqCst), 0, "nothing presented");
    assert_eq!(per.asked.load(Ordering::SeqCst), 1);
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "nothing recorded against the member"
    );
}

/// Fail closed, no shared fallback: a unit whose member route (or whose own unit route) requires a
/// connection, and which holds no prepared authorisation of its own, is refused before the dial.
/// The rig's configured shared credential stays bound to the member and is never asked in its
/// place, on either requirement.
#[tokio::test]
async fn a_unit_with_no_prepared_authorisation_never_falls_back_to_a_shared_credential() {
    for member_requires in [true, false] {
        let mut r = rig(
            &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
            OnExhausted::Status503,
            None,
        );
        r.table.secured.store(true, Ordering::SeqCst);
        r.egress
            .routes
            .get_mut(&DestinationId::new(1))
            .unwrap()
            .connection_required = member_requires;
        let t = token();
        let far = r.egress.unit(UnitRoute {
            connection_required: !member_requires,
            ..route()
        });
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(!far.send(&t, request()).await, "nothing was sent");
        assert_eq!(
            far.member(&t, 2).await,
            Pick::Refused(busbar_contract::caps::ReasonCode::CredentialUnavailable),
            "the unit is refused as credential-unavailable, not failed over (member route: {member_requires})"
        );
        assert!(r.table.opened.lock().unwrap().is_empty(), "nothing dialled");
        assert_eq!(
            r.auth.calls.load(Ordering::SeqCst),
            0,
            "the shared configured credential is never asked (member route: {member_requires})"
        );
        assert!(
            r.book.observed.lock().unwrap().is_empty(),
            "nothing recorded against the member"
        );
    }
}

#[tokio::test]
async fn a_waived_request_carries_no_member_auth_and_the_waiver_never_reaches_the_wire() {
    use busbar_contract::auth_calls::codes::NO_MEMBER_AUTH_FIELD;
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let (per, auth) = resolving(&mut r, &[Some(5)]);
    let t = token();
    for waived in [true, false] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        let mut req = request();
        if waived {
            req.fields
                .push((NO_MEMBER_AUTH_FIELD.as_bytes().to_vec(), b"1".to_vec()));
        }
        assert!(far.send(&t, req).await);
        let _ = drain(&far, &t).await;
    }
    assert_eq!(
        authorizations(&r),
        vec![None, Some(b"Bearer h5".to_vec())],
        "the waived request presented nothing; the other its member's credential"
    );
    assert_eq!(
        per.asked.load(Ordering::SeqCst),
        1,
        "only the unwaived asked"
    );
    assert_eq!(auth.calls.load(Ordering::SeqCst), 1);
    for (_, head, _, _) in r.table.opened.lock().unwrap().iter() {
        assert!(
            head.iter()
                .all(|(n, _)| !n.eq_ignore_ascii_case(NO_MEMBER_AUTH_FIELD)),
            "the host's field never reaches the wire: {head:?}"
        );
    }
}

/// HEAD-OUT: an exchange that waives its member's credential (`OUTBOUND_NONE`, the request's
/// `no_member_auth`) sends none, exactly as the waiver field did: the same head on the wire, nothing
/// asked of the binding, no sealed-fields line. A request that does not waive it sends it.
#[tokio::test]
async fn a_waived_member_sends_no_credential_and_the_same_head_the_waiver_field_sent() {
    use busbar_contract::auth_calls::codes::NO_MEMBER_AUTH_FIELD;
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let (per, auth) = resolving(&mut r, &[Some(5)]);
    let t = token();
    let mut by_field = request();
    by_field
        .fields
        .push((NO_MEMBER_AUTH_FIELD.as_bytes().to_vec(), b"1".to_vec()));
    let by_member = OutboundRequest {
        no_member_auth: true,
        open_body: false,
        ..request()
    };
    for req in [by_field, by_member, request()] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        assert!(far.send(&t, req).await);
        let _ = drain(&far, &t).await;
    }
    assert_eq!(
        authorizations(&r),
        vec![None, None, Some(b"Bearer h5".to_vec())],
        "both waived requests presented nothing; the other its member's credential"
    );
    assert_eq!(
        per.asked.load(Ordering::SeqCst),
        1,
        "only the unwaived asked"
    );
    assert_eq!(auth.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *r.table.sealed.lock().unwrap(),
        [None, None, Some(b"authorization".to_vec())]
    );
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened[0].0, opened[1].0);
    assert_eq!(opened[0].1, opened[1].1, "the wire head is the same");
    for (_, head, _, _) in opened.iter() {
        assert!(
            head.iter()
                .all(|(n, _)| !n.eq_ignore_ascii_case(NO_MEMBER_AUTH_FIELD)),
            "{head:?}"
        );
    }
}

#[tokio::test]
async fn an_answer_cut_after_its_head_ends_on_a_cut_piece_and_a_complete_one_does_not() {
    let r = rig(
        &[("a.test", Script::Broken(200, vec![b"data: one\n\n"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let Pick::Member { .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    let last = pieces.last().expect("a last piece");
    assert!(last.last && last.cut, "{pieces:?}");
    assert!(
        pieces[..pieces.len() - 1].iter().all(|p| !p.cut),
        "only the last piece is cut: {pieces:?}"
    );
    assert!(r.book.observed.lock().unwrap().contains(&(
        DestinationId::new(1),
        Outcome::Transient { retry_after: None }
    )));

    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"whole"]))],
        OnExhausted::Status503,
        None,
    );
    let far = r.egress.unit(route());
    let Pick::Member { .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert!(
        pieces.iter().all(|p| !p.cut),
        "a complete answer is not cut: {pieces:?}"
    );
}

/// The upstream-failure dispositions the far end counted on the real counters, one per count.
fn failed_dispositions() -> Vec<String> {
    let mut failed = Vec::new();
    for sample in crate::snapshot::snapshot()
        .expect("the actual host recorder is installed")
        .iter()
        .flat_map(|f| &f.samples)
        .filter(|s| s.name == crate::telemetry::UPSTREAM_FAILURES_TOTAL)
    {
        let n = sample.value.parse::<f64>().unwrap_or(0.0);
        let disposition = sample.labels.iter().find(|(k, _)| k == "disposition");
        let mut counted = 0.0;
        while counted < n {
            counted += 1.0;
            failed.extend(disposition.map(|(_, v)| v.clone()));
        }
    }
    failed
}

async fn read_last_as(script: Script, fault: u8) -> (Vec<(DestinationId, Outcome)>, Vec<String>) {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let r = rig(&[("a.test", script)], OnExhausted::Status503, None);
    let t = token();
    let far = r.egress.unit(UnitRoute {
        once: true,
        ..route()
    });
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    loop {
        let p = far.next(&t).await.expect("a piece through the last");
        far.judged(&t, if p.last { fault } else { FAULT_NONE });
        if p.last {
            break;
        }
    }
    drop(far);
    let observed = r.book.observed.lock().unwrap().clone();
    let failed = failed_dispositions();
    (observed, failed)
}

#[tokio::test]
async fn a_plane_fault_before_completion_reaches_the_breaker() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"error"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let head = far.next(&t).await.expect("response head");
    assert!(!head.last);
    far.judged(&t, FAULT_TRANSIENT);
    assert_eq!(
        r.book.observed.lock().unwrap().last(),
        Some(&(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        ))
    );
}

#[tokio::test]
async fn a_plane_fault_refunds_only_an_unreleased_debit_once() {
    for trailers in [false, true] {
        for released in [false, true] {
            let script = Script::Ended(
                14,
                WireStatusClass::FarEndFault,
                Some(WireFault::Transient),
                vec![b"event"],
            );
            let r = rig(&[("a.test", script)], OnExhausted::Status503, None);
            let t = token();
            let far = r.egress.unit(route());
            let _ = far.member(&t, 1).await;
            assert!(far.send(&t, request()).await);
            assert!(!far.next(&t).await.unwrap().last);
            if released {
                far.taken(&t);
            }
            if trailers {
                while !far.next(&t).await.unwrap().last {}
            }
            far.judged(&t, FAULT_TRANSIENT);
            assert_eq!(r.book.refunded.load(Ordering::SeqCst), u64::from(!released));
            far.judged(&t, FAULT_TRANSIENT);
            drop(far);
            assert_eq!(r.book.refunded.load(Ordering::SeqCst), u64::from(!released));
        }
    }
}

#[tokio::test]
async fn an_elapsed_head_budget_does_not_locate_an_unlimited_head() {
    let r = rig(
        &[("a.test", Script::Silent)],
        OnExhausted::Status503,
        Some(0),
    );
    r.table.budget_defaults.store(true, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(!far.send(&t, request()).await);
    assert!(r.table.opened.lock().unwrap().is_empty());
    assert_eq!(
        r.book.observed.lock().unwrap().last(),
        Some(&(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        ))
    );
}

#[tokio::test]
async fn a_fault_read_inside_a_success_records_the_breaker_and_counts_no_upstream_failure() {
    let (observed, failed) = read_last_as(
        Script::Answer(
            200,
            None,
            vec![b"data: {\"a\":1}\n\n", b"data: {\"error\":{}}\n\n"],
        ),
        FAULT_TRANSIENT,
    )
    .await;
    assert_eq!(
        observed,
        vec![
            (DestinationId::new(1), Outcome::Success),
            (
                DestinationId::new(1),
                Outcome::Transient { retry_after: None }
            ),
        ],
        "the head's success, then the compensating transient the plane's reading states"
    );
    assert!(
        failed.is_empty(),
        "a fault inside a success counts no upstream failure (1.5.5): {failed:?}"
    );
}

#[tokio::test]
async fn a_plane_fault_on_a_successful_body_piece_precedes_completion() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"data", b"more"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let piece = far.next(&t).await.expect("response data");
    assert!(!piece.last);
    far.judged(&t, FAULT_TRANSIENT);
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        [
            (DestinationId::new(1), Outcome::Success),
            (
                DestinationId::new(1),
                Outcome::Transient { retry_after: None }
            ),
        ]
    );
}

#[tokio::test]
async fn a_relayed_failure_the_plane_reads_transient_counts_its_upstream_failure() {
    let (observed, failed) = read_last_as(
        Script::Answer(502, None, vec![b"{\"error\":\"upstream\"}"]),
        FAULT_TRANSIENT,
    )
    .await;
    assert_eq!(
        observed,
        vec![(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        )]
    );
    assert_eq!(failed, vec!["transient"]);
}

async fn unsent_after(r: &Rig, pick: bool, request: OutboundRequest) -> Option<RefusalCode> {
    let t = token();
    let far = r.egress.unit(route());
    assert_eq!(far.unsent(&t), None, "no attempt yet, nothing to say");
    if pick {
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    }
    assert!(!far.send(&t, request).await, "nothing was sent");
    far.unsent(&t)
}

fn one_member() -> Rig {
    rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    )
}

#[tokio::test]
async fn a_send_with_no_member_in_hand_says_nothing_was_attempted() {
    let r = one_member();
    assert_eq!(
        unsent_after(&r, false, request()).await,
        Some(RefusalCode::UnsentNoAttempt)
    );
    assert!(r.table.opened.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_member_with_no_route_says_nothing_left() {
    let mut r = one_member();
    r.egress.routes.remove(&DestinationId::new(1));
    assert_eq!(
        unsent_after(&r, true, request()).await,
        Some(RefusalCode::UnsentNoRoute)
    );
    assert!(r.table.opened.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_unbound_need_says_nothing_left() {
    let mut r = one_member();
    for route in r.egress.routes.values_mut() {
        route.rides =
            std::collections::BTreeMap::from([(NeedId(3), super::ResponseKeep::default())]);
    }
    let request = OutboundRequest {
        need: 9,
        ..request()
    };
    assert_eq!(
        unsent_after(&r, true, request).await,
        Some(RefusalCode::UnsentNeedUnbound)
    );
    assert!(r.table.opened.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_target_that_is_not_a_path_says_nothing_left() {
    let r = one_member();
    let request = OutboundRequest {
        target: b"@evil.test/x".to_vec(),
        ..request()
    };
    assert_eq!(
        unsent_after(&r, true, request).await,
        Some(RefusalCode::UnsentTargetNotPath)
    );
    assert!(r.table.opened.lock().unwrap().is_empty());
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 0);
}

/// UP_ORIGIN_PATH (plane revision 2, 2A-sec DESIGN-RULING XD-MCP-4): an origin-relative target goes to the
/// member's own origin (`https://a.test`), never under its url (`https://a.test/v1/`), and the member's own
/// credential is presented there exactly as for its url: the one connection opened is on the member's origin.
#[tokio::test]
async fn an_origin_relative_target_reaches_the_members_origin_with_its_credential() {
    let r = one_member();
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let req = OutboundRequest {
        target: b"/messages?sessionId=s1".to_vec(),
        origin_path: true,
        ..request()
    };
    assert!(far.send(&t, req).await);
    let _ = drain(&far, &t).await;
    let opened = r.table.opened.lock().unwrap().clone();
    assert_eq!(opened.len(), 1, "one connection, on the member's origin");
    assert_eq!(opened[0].0, "https://a.test/messages?sessionId=s1");
    assert_eq!(
        *r.table.words.lock().unwrap(),
        vec![(b"POST".to_vec(), b"/messages?sessionId=s1".to_vec())]
    );
    assert!(
        opened[0]
            .1
            .iter()
            .any(|(name, value)| name == "authorization" && value == b"Bearer sk-test"),
        "the member's credential rides the origin-relative target: {:?}",
        opened[0].1
    );
    // Unflagged, the same target joins under the member's url, as always.
    let r = one_member();
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let req = OutboundRequest {
        target: b"/messages?sessionId=s1".to_vec(),
        ..request()
    };
    assert!(far.send(&t, req).await);
    let _ = drain(&far, &t).await;
    assert_eq!(
        r.table.opened.lock().unwrap()[0].0,
        "https://a.test/v1/messages?sessionId=s1"
    );
}

/// DESIGN-RULING XD-MCP-4: core refuses every origin-relative target not of the one form, before anything is
/// dialled or any credential is asked for: a relative path, a scheme, an authority, `//`, a dot segment spelled
/// or percent-encoded, `..` anywhere, an encoded `/` or `\`, a backslash, a fragment, a byte not printable
/// ASCII.
#[tokio::test]
async fn an_origin_relative_target_of_any_other_form_is_never_sent() {
    for target in [
        &b"messages?sessionId=s1"[..],
        b"",
        b"https://evil.test/messages",
        b"//evil.test/messages",
        b"/a//b",
        b"/a/../messages",
        b"/./messages",
        b"/a/%2e%2E/messages",
        b"/messages?x=..",
        b"/a%2fb",
        b"/a%5Cb",
        b"/a\\b",
        b"/\\evil.test/x",
        b"/messages#frag",
        b"/a b",
        b"/a\r\nHost: evil.test",
        b"/a\x00b",
        b"/caf\xc3\xa9",
        b"/\xff",
    ] {
        let r = one_member();
        let request = OutboundRequest {
            target: target.to_vec(),
            origin_path: true,
            ..request()
        };
        assert_eq!(
            unsent_after(&r, true, request).await,
            Some(RefusalCode::UnsentTargetNotPath),
            "{:?}",
            String::from_utf8_lossy(target)
        );
        assert!(r.table.opened.lock().unwrap().is_empty());
        assert_eq!(r.auth.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn a_field_name_that_is_not_a_token_says_nothing_left() {
    let r = one_member();
    let mut request = request();
    request
        .fields
        .push((b"authorization:x".to_vec(), b"v".to_vec()));
    assert_eq!(
        unsent_after(&r, true, request).await,
        Some(RefusalCode::UnsentFieldName)
    );
    assert!(r.table.opened.lock().unwrap().is_empty());
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 0);
}

struct Unwritable;
impl Journal for Unwritable {
    fn dispatched(&self, _: &Dispatched) -> Result<(), DurabilityUnavailable> {
        Err(DurabilityUnavailable)
    }
    fn abandoned(&self, _: &Dispatched) {}
}

#[tokio::test]
async fn an_unrecordable_dispatch_says_nothing_left() {
    let mut r = one_member();
    r.egress.journal = Arc::new(Unwritable);
    assert_eq!(
        unsent_after(&r, true, request()).await,
        Some(RefusalCode::UnsentUnrecorded)
    );
    assert!(r.table.opened.lock().unwrap().is_empty());
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_failed_auth_call_says_nothing_left() {
    let r = one_member();
    r.auth.refuse.store(true, Ordering::SeqCst);
    assert_eq!(
        unsent_after(&r, true, request()).await,
        Some(RefusalCode::UnsentAuthFailed)
    );
    assert_eq!(r.auth.calls.load(Ordering::SeqCst), 1, "the one auth call");
    assert!(r.table.opened.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_refused_open_says_nothing_left() {
    let r = rig(&[("a.test", Script::Refused)], OnExhausted::Status503, None);
    assert_eq!(
        unsent_after(&r, true, request()).await,
        Some(RefusalCode::UnsentOpenRefused)
    );
    assert_eq!(
        r.book.observed.lock().unwrap().clone(),
        vec![(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        )],
        "the refused dial is the member's transient, as before"
    );
}

#[tokio::test]
async fn a_sent_attempt_that_fails_over_carries_no_pre_byte_reason() {
    let r = rig(
        &[("a.test", Script::Silent), ("b.test", Script::Refused)],
        OnExhausted::Status503,
        Some(50),
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await, "the first attempt is sent");
    let p = far.next(&t).await.expect("a piece");
    assert!(p.fail_over, "{p:?}");
    assert_eq!(far.unsent(&t), None, "a sent attempt says nothing left");
    assert!(matches!(far.member(&t, 2).await, Pick::Member { .. }));
    assert!(!far.send(&t, request()).await, "the refused dial");
    assert_eq!(
        far.unsent(&t),
        None,
        "a walk that sent an attempt names no pre-byte reason"
    );

    let r = rig(
        &[("a.test", Script::Refused), ("b.test", Script::Silent)],
        OnExhausted::Status503,
        Some(50),
    );
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(!far.send(&t, request()).await, "the refused dial");
    assert_eq!(
        far.unsent(&t),
        Some(RefusalCode::UnsentOpenRefused),
        "RED arm: nothing has left yet"
    );
    assert!(matches!(far.member(&t, 2).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await, "the second attempt is sent");
    let p = far.next(&t).await.expect("a piece");
    assert!(p.fail_over, "{p:?}");
    assert_eq!(far.unsent(&t), None, "the sent attempt clears it");
}

#[tokio::test]
async fn the_framers_own_head_lines_follow_the_planes_fields_in_the_head_that_goes_out() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    *r.table.defaults.lock().unwrap() = vec![
        (b"accept".to_vec(), b"*/*".to_vec()),
        (b"host".to_vec(), b"a.test".to_vec()),
    ];
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = drain(&far, &t).await;
    let opened = r.table.opened.lock().unwrap().clone();
    let head: Vec<(&str, &[u8])> = opened[0]
        .1
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_slice()))
        .collect();
    assert_eq!(
        head,
        [
            ("authorization", b"Bearer sk-test".as_slice()),
            ("content-type", b"application/json".as_slice()),
            ("accept-encoding", b"identity".as_slice()),
            ("accept", b"*/*".as_slice()),
            ("host", b"a.test".as_slice()),
        ]
    );

    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let mut req = request();
    req.fields
        .push((b"Accept".to_vec(), b"text/plain".to_vec()));
    assert!(far.send(&t, req).await);
    let _ = drain(&far, &t).await;
    let opened = r.table.opened.lock().unwrap().clone();
    let head: Vec<&str> = opened[1].1.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        head,
        [
            "authorization",
            "content-type",
            "Accept",
            "accept-encoding",
            "host"
        ]
    );
}

#[tokio::test]
async fn a_framer_that_states_its_length_has_the_bodys_length_last_in_the_head() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    *r.table.defaults.lock().unwrap() = vec![
        (b"accept".to_vec(), b"*/*".to_vec()),
        (b"host".to_vec(), b"a.test".to_vec()),
    ];
    r.table
        .states_length
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let t = token();
    let names =
        |n: usize| -> Vec<(String, Vec<u8>)> { r.table.opened.lock().unwrap()[n].1.clone() };
    let signed = |n: usize| -> Vec<(String, String)> {
        r.auth.heads.lock().unwrap()[n]
            .iter()
            .map(|(k, v)| {
                (
                    String::from_utf8_lossy(k).into_owned(),
                    String::from_utf8_lossy(v).into_owned(),
                )
            })
            .collect()
    };
    let pairs = |p: &[(&str, &str)]| -> Vec<(String, String)> {
        p.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = drain(&far, &t).await;

    assert_eq!(
        signed(0),
        pairs(&[
            ("content-type", "application/json"),
            ("accept-encoding", "identity"),
            ("accept", "*/*"),
            ("host", "a.test"),
            ("content-length", "2"),
        ])
    );

    let head = names(0);
    let head: Vec<(&str, &[u8])> = head
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_slice()))
        .collect();
    assert_eq!(
        head,
        [
            ("authorization", b"Bearer sk-test".as_slice()),
            ("content-type", b"application/json".as_slice()),
            ("accept-encoding", b"identity".as_slice()),
            ("accept", b"*/*".as_slice()),
            ("host", b"a.test".as_slice()),
        ]
    );

    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let mut req = request();
    req.body.clear();
    assert!(far.send(&t, req).await);
    let _ = drain(&far, &t).await;
    assert_eq!(
        signed(1),
        pairs(&[
            ("content-type", "application/json"),
            ("accept-encoding", "identity"),
            ("accept", "*/*"),
            ("host", "a.test"),
        ])
    );
    let head: Vec<String> = names(1).into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        head,
        [
            "authorization",
            "content-type",
            "accept-encoding",
            "accept",
            "host"
        ]
    );

    r.table
        .states_length
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = drain(&far, &t).await;
    assert_eq!(
        signed(2),
        pairs(&[
            ("content-type", "application/json"),
            ("accept-encoding", "identity"),
            ("accept", "*/*"),
            ("host", "a.test"),
        ])
    );
    let head: Vec<String> = names(2).into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        head,
        [
            "authorization",
            "content-type",
            "accept-encoding",
            "accept",
            "host"
        ]
    );
}

#[tokio::test]
async fn a_far_request_names_its_auth_fields_sealed_to_the_connector() {
    use busbar_contract::auth_calls::codes::NO_MEMBER_AUTH_FIELD;
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let _ = resolving(&mut r, &[Some(5)]);
    let t = token();
    for waived in [false, true] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        let mut req = request();
        if waived {
            req.fields
                .push((NO_MEMBER_AUTH_FIELD.as_bytes().to_vec(), b"1".to_vec()));
        }
        assert!(far.send(&t, req).await);
        let _ = drain(&far, &t).await;
    }
    let sealed = r.table.sealed.lock().unwrap().clone();
    assert_eq!(
        sealed,
        vec![Some(b"authorization".to_vec()), None],
        "the credential's field is named sealed; a request presenting none names none"
    );
}

#[tokio::test]
async fn a_far_query_credential_preserves_the_signed_target_and_same_named_plane_header() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.auth.query.store(true, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    let mut req = request();
    req.target = b"/call?existing=1".to_vec();
    req.fields
        .push((b"authorization".to_vec(), b"plane-header".to_vec()));
    req.fields
        .push((b"busbar-sealed-query".to_vec(), b"forged=value".to_vec()));
    assert!(far.send(&t, req).await);
    let _ = drain(&far, &t).await;
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened.len(), 1);
    let (target, fields, _, _) = &opened[0];
    assert!(!target.contains("sk-test"));
    assert!(fields
        .iter()
        .any(|(n, v)| n == "authorization" && v == b"plane-header"));
    assert_eq!(
        fields
            .iter()
            .filter(|(n, _)| n == "busbar-sealed-query")
            .map(|(_, v)| v.as_slice())
            .collect::<Vec<_>>(),
        [b"authorization=Bearer%20sk-test".as_slice()]
    );
    assert_eq!(*r.table.sealed.lock().unwrap(), [None]);
    assert!(!r.table.words.lock().unwrap()[0]
        .1
        .windows(7)
        .any(|w| w == b"sk-test"));
    let signed = r.auth.facts.lock().unwrap();
    assert_eq!(
        signed.len(),
        1,
        "auth signs exactly once, before query injection"
    );
    assert!(!signed[0].2.windows(7).any(|w| w == b"sk-test"));
    let signed_heads = r.auth.heads.lock().unwrap();
    assert!(!signed_heads[0]
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(b"busbar-sealed-query")));
    assert!(signed_heads[0]
        .iter()
        .any(|(name, value)| name == b"authorization" && value == b"plane-header"));
}

#[tokio::test]
async fn a_far_request_is_dialled_within_the_address_set_its_plane_judged() {
    use busbar_contract::conn::codes::WITHIN_REQUEST_FIELD;
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let pinned: Vec<std::net::IpAddr> = vec![
        "203.0.113.7".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
    ];
    for stated in [Some(&b"203.0.113.7, 2001:db8::1"[..]), None] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        let mut req = request();
        if let Some(v) = stated {
            req.fields
                .push((WITHIN_REQUEST_FIELD.as_bytes().to_vec(), v.to_vec()));
        }
        assert!(far.send(&t, req).await);
        let _ = drain(&far, &t).await;
    }
    assert_eq!(
        *r.table.withins.lock().unwrap(),
        vec![pinned, Vec::new()],
        "the stated set pins the dial; none states no pin"
    );
    for (_, head, _, _) in r.table.opened.lock().unwrap().iter() {
        assert!(
            head.iter()
                .all(|(n, _)| !n.eq_ignore_ascii_case(WITHIN_REQUEST_FIELD)),
            "the host's field never reaches the wire: {head:?}"
        );
    }
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    let mut req = request();
    req.fields
        .push((WITHIN_REQUEST_FIELD.as_bytes().to_vec(), b"a.test".to_vec()));
    assert!(!far.send(&t, req).await, "an unreadable pin sends nothing");
    assert_eq!(r.table.opened.lock().unwrap().len(), 2, "nothing dialled");
}

#[tokio::test]
async fn protected_auth_never_uses_a_raw_connector_and_does_not_blame_the_destination() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.auth.require_secure.store(true, Ordering::SeqCst);
    let t = token();
    for query in [false, true] {
        r.auth.query.store(query, Ordering::SeqCst);
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        assert!(!far.send(&t, request()).await);
    }
    assert!(r.table.opened.lock().unwrap().is_empty());
    assert!(r.book.observed.lock().unwrap().is_empty());
}

#[test]
fn opaque_status_namespace_survives_without_a_reserved_fallback() {
    let mut answer = piece(PieceKind::Fields, 0, Some((0, None)));
    answer.status_namespace = Some("vendor-unknown-numbering".into());
    let code = super::wire_code(&answer).expect("zero is a valid numbered status");
    assert_eq!(code.namespace.as_ref(), "vendor-unknown-numbering");
    assert_eq!(code.code, 0);
    assert_ne!(code.namespace.as_ref(), "other-vendor");
    answer.status_namespace = None;
    assert!(super::wire_code(&answer).is_none());
    answer.status_namespace = Some("".into());
    assert!(super::wire_code(&answer).is_none());
}

#[tokio::test]
async fn attempt_timeout_defaults_are_signed_and_sent_without_post_auth_mutation() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.table.budget_defaults.store(true, Ordering::SeqCst);
    let t = token();
    for explicit in [None, Some(b"1m".as_slice())] {
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        let mut req = request();
        if let Some(value) = explicit {
            req.fields.push((b"grpc-timeout".to_vec(), value.to_vec()));
        }
        assert!(far.send(&t, req).await);
        let signed = r
            .auth
            .heads
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(b"grpc-timeout"))
            .expect("auth sees the timeout")
            .1
            .clone();
        let sent = r
            .table
            .opened
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .1
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("grpc-timeout"))
            .expect("the authenticated timeout reaches the wire")
            .1
            .clone();
        assert_eq!(signed, sent);
        if let Some(value) = explicit {
            assert_eq!(sent, value);
        }
        let _ = drain(&far, &t).await;
    }
}

#[tokio::test]
async fn failed_timeout_defaults_refuse_before_authentication_or_open() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.table.fail_defaults.store(true, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(!far.send(&t, request()).await);
    assert!(r.auth.heads.lock().unwrap().is_empty());
    assert!(r.table.opened.lock().unwrap().is_empty());
    assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentOpenRefused));
}

/// Counts ERROR events: the one diagnostic a local fault must leave.
struct CountErrors(Arc<std::sync::atomic::AtomicUsize>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountErrors {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *e.metadata().level() == tracing::Level::ERROR {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// THE HOST'S OWN OUTBOUND FRAMER FAULT before the answer (the table names `CAUSE_FRAMER`,
/// `outbound`): refused as the internal error it is (500, no Retry-After, no fail-over), audited as
/// `Internal` in place of the false `BreakerOpen`, explained by exactly one diagnostic, and never
/// charged to the member, which did nothing wrong.
#[tokio::test]
async fn an_outbound_framer_fault_before_the_answer_is_refused_as_internal_and_never_charged() {
    use tracing_subscriber::layer::SubscriberExt;
    let errors = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _logs = tracing::subscriber::set_default(
        tracing_subscriber::registry().with(CountErrors(errors.clone())),
    );
    let r = rig(
        &[(
            "a.test",
            Script::ReadFault(ConnCause {
                stage: CAUSE_FRAMER,
                text: "stream 1 already carries a request".into(),
                outbound: true,
                untrusted: None,
            }),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let _ = far.next(&t).await;
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Exhausted {
            status: 500,
            retry_after: None,
            detail: busbar_kernel_egress::wire::DETAIL_INTERNAL_ERROR,
        },
        "the host's own fault is a 500, never 503 overloaded with a Retry-After"
    );
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "the host's own fault is never charged to the member's breaker"
    );
    assert_eq!(
        far.unsent(&t),
        Some(RefusalCode::Internal),
        "audited as the internal fault it is, not as BreakerOpen"
    );
    assert_eq!(errors.load(Ordering::SeqCst), 1, "exactly one diagnostic");
}

/// The text of every ERROR event, `name=value` per field.
#[derive(Clone, Default)]
struct ErrorText(Arc<std::sync::Mutex<Vec<String>>>);

struct ErrorFields<'a>(&'a mut String);

impl tracing::field::Visit for ErrorFields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for ErrorText {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *e.metadata().level() == tracing::Level::ERROR {
            let mut line = String::new();
            e.record(&mut ErrorFields(&mut line));
            self.0.lock().unwrap().push(line);
        }
    }
}

/// BUSBAR-5052: the host's own outbound framer fault is logged once at error with the code, the
/// member set, the member and the framing fault text; a far end's framer fault (not `outbound`)
/// never logs it.
#[tokio::test]
async fn an_outbound_framer_fault_logs_busbar_5052_naming_the_member_and_the_fault() {
    use tracing_subscriber::layer::SubscriberExt;
    for (outbound, logged) in [(true, 1usize), (false, 0usize)] {
        let errors = ErrorText::default();
        let _logs =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(errors.clone()));
        let hosts: &[(&'static str, Script)] = &[(
            "a.test",
            Script::ReadFault(ConnCause {
                stage: CAUSE_FRAMER,
                text: "stream 5052 already carries a request".into(),
                outbound,
                untrusted: None,
            }),
        )];
        let r = rig(hosts, OnExhausted::Status503, None);
        let t = token();
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        assert!(far.send(&t, request()).await);
        let _ = far.next(&t).await;
        let _ = far.member(&t, 2).await;
        let lines = errors.0.lock().unwrap().clone();
        let coded: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("diag=BUSBAR-5052"))
            .collect();
        assert_eq!(coded.len(), logged, "outbound {outbound}: {lines:?}");
        if outbound {
            assert!(
                coded[0].contains("stream 5052 already carries a request")
                    && coded[0].contains("member_set=")
                    && coded[0].contains("member=m0"),
                "the log names the member set, the member and the fault: {}",
                coded[0]
            );
        }
    }
}

/// THE DIRECTION SPLIT, pinned at the walk: a framer fault that is NOT the host's outbound emit
/// (the framer rejected the far end's bytes, a resume failed, or a carried socket read failed:
/// `CAUSE_FRAMER` without `outbound`) stays the member's failure. The walk fails over to the next
/// member, which answers, and the broken member is charged to its breaker so it leaves rotation.
#[tokio::test]
async fn a_far_end_framer_fault_before_the_answer_still_fails_over_and_charges_the_member() {
    let r = rig(
        &[
            (
                "a.test",
                Script::ReadFault(ConnCause {
                    stage: CAUSE_FRAMER,
                    text: "a malformed reply".into(),
                    outbound: false,
                    untrusted: None,
                }),
            ),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let Pick::Member { .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    assert!(far.send(&t, request()).await);
    assert!(
        far.next(&t).await.expect("a piece").fail_over,
        "a broken member's fault fails over"
    );
    assert_eq!(
        *r.book.observed.lock().unwrap(),
        vec![(
            DestinationId::new(1),
            Outcome::Transient { retry_after: None }
        )],
        "and is charged to that member's breaker"
    );
    let Pick::Member { .. } = far.member(&t, 2).await else {
        panic!("the next member")
    };
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(!p.fail_over, "{p:?}");
    assert_eq!(p.status.map(|(code, _)| code), Some(200));
}

/// OWNER RULING 6, the not-trusted class at the walk: a member whose far end is refused at its handshake
/// as not the destination configured (the table names `CAUSE_SECURITY`, not trusted) fails over, is
/// NEVER charged to its breaker (a trip would hide a possible interception behind "no upstream"), and
/// leaves the walk marked not trusted, so its exhausted answer is refused `R_NOT_TRUSTED` (403). The
/// lane names the refusal for `/stats` until a far end of it answers again.
#[tokio::test]
async fn a_far_end_that_is_not_trusted_fails_over_uncharged_and_marks_the_walk_not_trusted() {
    let r = rig(
        &[(
            "a.test",
            Script::Untrusted(busbar_contract::conn::Untrusted::PinMismatch),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let Pick::Member { .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    assert!(far.send(&t, request()).await);
    assert!(
        far.next(&t).await.expect("a piece").fail_over,
        "the walk moves on"
    );
    assert!(
        r.book.observed.lock().unwrap().is_empty(),
        "a far end that is not trusted is never charged to the member's breaker"
    );
    assert!(far.untrusted(&t), "the walk is marked not trusted");
    assert_eq!(
        far.failure(&t),
        Some(busbar_kernel_egress::ports::net::UNTRUSTED)
    );
    let reason = r
        .egress
        .telemetry
        .untrusted_reason(DestinationId::new(1))
        .expect("the lane names the refusal");
    assert!(reason.starts_with("untrusted (pin_mismatch)"), "{reason}");
    assert!(
        matches!(far.member(&t, 2).await, Pick::Exhausted { .. }),
        "no member is left"
    );
    assert!(far.untrusted(&t), "and the mark outlives the attempt");
    // PM decision (B13 hold): the refusal puts the member on its own self-closing not-trusted hold, not on an
    // answer-cleared flag: nothing on the success path clears it; a re-dial that verifies lifts it (the breaker's
    // tests), and `/stats` names the refusal only while the hold stands.
    assert_eq!(
        *r.book.held.lock().unwrap(),
        vec![DestinationId::new(1)],
        "the member is put on its not-trusted hold"
    );
}

// ---- A walk's last answer when its last member's credential could not be presented ----

/// One attempt of `far` on its next member: picked, sent, and (when it went out) read to its
/// first piece, which ends it. Answers whether the request went out.
async fn attempt(far: &EgressFarEnd<'_>, t: &Pass<Route>, attempt_no: u32) -> bool {
    assert!(
        matches!(far.member(t, attempt_no).await, Pick::Member { .. }),
        "attempt {attempt_no} picks a member"
    );
    let sent = far.send(t, request()).await;
    if sent {
        let _first = far.next(t).await;
    }
    sent
}

#[tokio::test]
async fn a_member_whose_auth_fields_answer_nothing_refused_its_credential() {
    let r = one_member();
    r.auth.refuse.store(true, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    assert!(!attempt(&far, &t, 1).await);
    assert!(far.credential_refused(&t));
    assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentAuthFailed));
}

#[tokio::test]
async fn a_member_whose_open_fails_on_its_credential_refused_its_credential() {
    for err in [ConnError::AuthRefused, ConnError::AuthFailed] {
        let r = rig(
            &[("a.test", Script::OpenFails(err))],
            OnExhausted::Status503,
            None,
        );
        let t = token();
        let far = r.egress.unit(route());
        assert!(!attempt(&far, &t, 1).await, "{err:?}");
        assert!(far.credential_refused(&t), "{err:?}");
        assert_eq!(
            far.unsent(&t),
            Some(RefusalCode::UnsentAuthFailed),
            "{err:?}: the refused piece names the credential"
        );
    }
}

#[tokio::test]
async fn a_member_whose_first_read_fails_on_its_credential_refused_its_credential() {
    let r = rig(
        &[("a.test", Script::ReadFails(ConnError::AuthFailed))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(attempt(&far, &t, 1).await);
    assert!(far.credential_refused(&t));
    assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentAuthFailed));
}

#[tokio::test]
async fn a_credential_refusal_followed_by_a_shed_is_not_the_walks_answer() {
    for first in [
        Script::OpenFails(ConnError::AuthRefused),
        Script::ReadFails(ConnError::AuthFailed),
    ] {
        for then in [
            Script::Answer(503, None, vec![b"x"]),
            Script::Refused,
            Script::ReadFails(ConnError::Timeout),
        ] {
            let r = rig(
                &[("a.test", first.clone()), ("b.test", then)],
                OnExhausted::Status503,
                None,
            );
            let t = token();
            let far = r.egress.unit(route());
            let _ = attempt(&far, &t, 1).await;
            assert!(far.credential_refused(&t), "the first member refused");
            let _ = attempt(&far, &t, 2).await;
            assert!(
                !far.credential_refused(&t),
                "the last attempted member failed on something else: its retryable answer stands"
            );
            assert_ne!(far.unsent(&t), Some(RefusalCode::UnsentAuthFailed));
        }
    }
}

#[tokio::test]
async fn an_auth_fields_refusal_is_forgotten_when_the_next_member_is_installed() {
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(503, None, vec![b"x"])),
        ],
        OnExhausted::Status503,
        None,
    );
    r.auth.refuse.store(true, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    assert!(!attempt(&far, &t, 1).await);
    assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentAuthFailed));
    assert!(far.credential_refused(&t));
    r.auth.refuse.store(false, Ordering::SeqCst);
    assert!(matches!(far.member(&t, 2).await, Pick::Member { .. }));
    assert_eq!(
        far.unsent(&t),
        None,
        "the next attempt starts with nothing to say"
    );
    assert!(!far.credential_refused(&t));
}

#[tokio::test]
async fn a_shed_followed_by_a_credential_refusal_is_the_walks_answer() {
    for then in [
        Script::OpenFails(ConnError::AuthRefused),
        Script::ReadFails(ConnError::AuthFailed),
    ] {
        let r = rig(
            &[
                ("a.test", Script::Answer(503, None, vec![b"x"])),
                ("b.test", then),
            ],
            OnExhausted::Status503,
            None,
        );
        let t = token();
        let far = r.egress.unit(route());
        assert!(attempt(&far, &t, 1).await);
        assert!(!far.credential_refused(&t));
        let _ = attempt(&far, &t, 2).await;
        assert!(
            far.credential_refused(&t),
            "the last attempted member refused"
        );
    }
}

/// Walks the port path's egress walk ([`EgressWalk`](crate::plane_driver::port_egress::EgressWalk)) over this
/// rig's production far end to its end: every member picked is sent the exchange and, when that fails, told
/// the failure the attempt loop tells it. Answers the Retry-After the walk states for the exhausted session
/// (`Members::retry_after`, the wait core stamps on the P_EXHAUSTED answer's head).
async fn exhausted_wait_over(hosts: &[(&'static str, Script)]) -> Option<u32> {
    exhausted_end_over(&rig(hosts, OnExhausted::Status503, None))
        .await
        .0
}

/// [`exhausted_wait_over`] over `r`: the walk's end as the exhausted session reads it, the Retry-After
/// (`Members::retry_after`) and why the last attempt sent nothing (`Members::unsent`, the `FACT_UNSENT` the
/// P_EXHAUSTED piece carries). No member of these walks serves: every answer is one the plane fails over from.
async fn exhausted_end_over(r: &Rig) -> (Option<u32>, Option<u32>) {
    use crate::plane_driver::port_egress::{EgressWalk, MemberTarget};
    use crate::plane_driver::port_session::UpExchange;
    use crate::plane_driver::port_upstream::{Failure, Members, UpSend, Wants};
    use crate::plane_driver::request_admission::RequestMemberSetReceipt;
    use busbar_plugin_sdk::plane::{ATT_RETRY, FC_SERVER};

    let t = token();
    let make = |_: &Wants, _: Option<&RequestMemberSetReceipt>| r.egress.unit(route());
    let targets = |_: &str, _: &str| Some(MemberTarget::bare());
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, POOL);
    let walk = EgressWalk::new(&make, &t, &targets, &verify);
    let (mut members, mut send) = (walk.members(), walk.sender());
    let unsent = Failure {
        verdict: ATT_RETRY,
        class: FC_SERVER,
        retry_after_s: 0,
    };
    let mut picks = 0;
    while let Some(member) = members.next(&Wants::default()).await {
        picks += 1;
        assert!(picks <= 8, "the walk ends");
        let exchange = UpExchange {
            method: Some("POST".into()),
            path: Some("/chat".into()),
            body: b"{}".to_vec(),
            ..UpExchange::default()
        };
        // An answer (a shed) the plane reads as RETRY, a send that failed as the attempt loop reports it.
        let _answered = send.open(&member, exchange).await.is_ok();
        members.failed(&member, &unsent);
    }
    (members.retry_after(), members.unsent())
}

/// ONE-PATH step 2, VERIFY (E11, BA-F-6), in the walk itself: every member the egress walk has in
/// hand is verified before it can be dialled. Members the trust book holds and the operator has
/// not approved (a declared pin still pending) are never handed out, and a walk left with no
/// verified member is refused `R_NOT_TRUSTED`, not "no route". The control: the same members with
/// no book holding them are configured destinations and are walked as before, with no refusal.
#[tokio::test]
async fn the_walk_verifies_every_member_before_it_is_dialled() {
    use crate::plane_driver::port_egress::{EgressWalk, MemberTarget};
    use crate::plane_driver::port_upstream::{Members, Wants};
    use crate::plane_driver::request_admission::RequestMemberSetReceipt;
    use crate::plane_driver::verify_step::SeatVerify;
    use crate::trust::book::TrustBook;
    use crate::trust::reverify::Policy;
    use crate::trust::section::{DeclaredPin, TrustEntry};
    use busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED;

    let pending = || TrustEntry {
        pin: Some(DeclaredPin {
            mechanism: "fingerprint".into(),
            root: false,
            peer_key: false,
            key: None,
            fingerprint: Some("sha256:declared".into()),
        }),
        policy: Policy {
            ttl_ms: 0,
            recovery_backoff_ms: 0,
        },
        approved: std::collections::BTreeMap::new(),
    };
    let held = TrustBook::default();
    held.admit(
        &Arc::<str>::from(POOL),
        [("m0".to_owned(), pending()), ("m1".to_owned(), pending())],
        [],
    );
    let held = Arc::new(held);
    for (book, untrusted) in [(Some(held), true), (None, false)] {
        let r = rig(
            &[
                ("a.test", Script::Answer(200, None, vec![b"ok"])),
                ("b.test", Script::Answer(200, None, vec![b"ok"])),
            ],
            OnExhausted::Status503,
            None,
        );
        let verify = SeatVerify::new(book, POOL);
        let t = token();
        let make = |_: &Wants, _: Option<&RequestMemberSetReceipt>| r.egress.unit(route());
        let targets = |_: &str, _: &str| Some(MemberTarget::bare());
        let walk = EgressWalk::new(&make, &t, &targets, &verify);
        let mut members = walk.members();
        let picked = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            members.next(&Wants::default()),
        )
        .await
        .expect("the walk ends");
        if untrusted {
            assert_eq!(
                picked.map(|member| member.upstream),
                None,
                "a member the operator never approved is never handed out to be dialled"
            );
            assert_eq!(
                members.refusal(),
                Some(R_NOT_TRUSTED),
                "a walk with no verified member left is refused as not trusted"
            );
        } else {
            assert!(
                picked.is_some(),
                "a configured member no book holds is walked"
            );
            assert_eq!(members.refusal(), None);
        }
    }
}

/// v1.5.5 `an_exhausted_walk_whose_last_member_refused_its_credential_fails_credential_unavailable`
/// (PROOF-093-C row 163, P094 ruling on NEEDS 163): a walk that exhausts because its LAST attempted member
/// could not present its credential is no overload, and a retry meets the same refusal, so the exhausted
/// session's answer states no Retry-After, whether that member was the only one, came after a shed, or came
/// after another credential refusal. A walk whose last member shed keeps its wait (the control).
#[tokio::test]
async fn an_exhausted_walk_whose_last_member_refused_its_credential_fails_credential_unavailable() {
    let refused = || Script::OpenFails(ConnError::AuthRefused);
    let shed = || Script::Answer(503, None, vec![b"x"]);
    for hosts in [
        vec![("a.test", refused())],
        vec![("a.test", shed()), ("b.test", refused())],
        vec![
            ("a.test", refused()),
            ("b.test", Script::OpenFails(ConnError::AuthFailed)),
        ],
    ] {
        let names: Vec<&str> = hosts.iter().map(|(host, _)| *host).collect();
        assert_eq!(
            exhausted_wait_over(&hosts).await,
            None,
            "{names:?}: the last member's credential was refused: no Retry-After"
        );
    }
    assert_eq!(
        exhausted_wait_over(&[("a.test", refused()), ("b.test", shed())]).await,
        Some(2),
        "the last member shed: the walk's retryable answer and its wait stand"
    );
}

/// v1.5.5 `a_walk_that_exhausted_with_nothing_sent_names_why_on_its_refused_piece` (PROOF-093-C row 154, P094
/// ruling on NEEDS 163): a walk none of whose attempts sent a request names its last attempt's pre-byte class
/// on its exhausted piece (`FACT_UNSENT` after the REFUSAL, port_serve's `exhausted`), so a plane can tell a hop
/// that never left from one that left and failed over; a walk that sent an attempt names none. The ABI's class
/// numbers are the wire refusal codes of the same classes, one per class.
#[tokio::test]
async fn a_walk_that_exhausted_with_nothing_sent_names_why_on_its_refused_piece() {
    use busbar_plugin_sdk::fail::unsent::{
        UN_AUTH_FAILED, UN_FIELD_NAME, UN_NEED_UNBOUND, UN_NO_ATTEMPT, UN_NO_ROUTE,
        UN_OPEN_REFUSED, UN_TARGET_NOT_PATH, UN_UNRECORDED,
    };
    let classes = [
        (UN_NO_ATTEMPT, RefusalCode::UnsentNoAttempt),
        (UN_NO_ROUTE, RefusalCode::UnsentNoRoute),
        (UN_NEED_UNBOUND, RefusalCode::UnsentNeedUnbound),
        (UN_TARGET_NOT_PATH, RefusalCode::UnsentTargetNotPath),
        (UN_FIELD_NAME, RefusalCode::UnsentFieldName),
        (UN_UNRECORDED, RefusalCode::UnsentUnrecorded),
        (UN_AUTH_FAILED, RefusalCode::UnsentAuthFailed),
        (UN_OPEN_REFUSED, RefusalCode::UnsentOpenRefused),
    ];
    for (class, code) in classes {
        assert_eq!(class, code.code(), "{code:?}");
    }
    assert_eq!(
        RefusalCode::ALL.iter().filter(|code| code.unsent()).count(),
        classes.len(),
        "one class per pre-byte refusal"
    );

    let shed = rig(
        &[("a.test", Script::Answer(503, None, vec![b"x"]))],
        OnExhausted::Status503,
        None,
    );
    assert_eq!(
        exhausted_end_over(&shed).await,
        (Some(2), None),
        "a walk whose last attempt left names no class"
    );
    let credential = rig(
        &[("a.test", Script::OpenFails(ConnError::AuthRefused))],
        OnExhausted::Status503,
        None,
    );
    assert_eq!(
        exhausted_end_over(&credential).await.1,
        Some(UN_AUTH_FAILED),
        "the member's credential could not be presented: nothing left"
    );
    let unopened = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    unopened.table.fail_defaults.store(true, Ordering::SeqCst);
    assert_eq!(
        exhausted_end_over(&unopened).await.1,
        Some(UN_OPEN_REFUSED),
        "the connection table refused to open the attempt: nothing left"
    );
    assert!(unopened.table.opened.lock().unwrap().is_empty());
    let after_a_shed = rig(
        &[
            ("a.test", Script::Answer(503, None, vec![b"x"])),
            ("b.test", Script::OpenFails(ConnError::AuthRefused)),
        ],
        OnExhausted::Status503,
        None,
    );
    assert_eq!(
        exhausted_end_over(&after_a_shed).await,
        (None, None),
        "a walk that sent an attempt names no pre-byte class (and its credential refusal states no wait)"
    );
    let neither = rig(
        &[
            ("a.test", Script::OpenFails(ConnError::AuthRefused)),
            ("b.test", Script::OpenFails(ConnError::AuthFailed)),
        ],
        OnExhausted::Status503,
        None,
    );
    assert_eq!(
        exhausted_end_over(&neither).await.1,
        Some(UN_AUTH_FAILED),
        "no attempt left: the last one's class is named"
    );
}

#[path = "auth_fields_copy_tests.rs"]
mod auth_fields_copy_tests;

#[path = "native_credential_custody_tests.rs"]
mod native_credential_custody_tests;

#[path = "far_end_open_body_tests.rs"]
mod far_end_open_body_tests;

#[path = "byok_far_end_tests.rs"]
pub(crate) mod byok_far_end_tests;

#[tokio::test]
async fn native_credential_hashes_exact_body_bytes() {
    use crate::auth_bindings::native_tests::{native_binding, NativePort};
    let rig = rig(&[], OnExhausted::Status503, None);
    let far = rig.egress.unit(route());
    let port = Arc::new(NativePort::default());
    let binding = native_binding(
        Arc::clone(&port),
        busbar_plugin_sdk::auth::STYLE_PER_REQUEST,
        1,
    );
    for (body, digest) in [
        (
            &b""[..],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            &b"abc"[..],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            &b"\0\xffa\0"[..],
            "68fb72a776827f2a507010fa33656289515073d97e757a66d8f93a1a1f8a2a35",
        ),
    ] {
        let mut request = request();
        request.body = body.to_vec();
        let now = super::dialing(&far.egress.clock);
        far.native_credential(
            &binding,
            &request,
            "https://a.test/chat",
            None,
            &[],
            &[],
            now,
        )
        .await
        .unwrap();
        let recorded = port.body_hashes.lock().unwrap();
        let actual = recorded.last().unwrap().unwrap();
        assert_eq!(actual.as_slice(), hex::decode(digest).unwrap());
        assert_eq!(request.body, body);
    }
    assert_eq!(port.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn native_selected_send_seals_credentials_and_requires_secure_connector() {
    use crate::auth_bindings::native::{NativeRouteBindings, SelectedCredential};
    use crate::auth_bindings::native_tests::{native_binding, NativePort};
    let mut rig = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(NativePort::default());
    let binding = native_binding(Arc::clone(&port), 0, 1);
    rig.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .unwrap()
        .auth = Some(AuthBinding::Native(
        NativeRouteBindings::new([(
            "p".into(),
            "m0".into(),
            DestinationId::new(1),
            SelectedCredential::Required(binding),
        )])
        .unwrap(),
    ));
    let token = token();
    let far = rig.egress.unit(route());
    let _ = far.member(&token, 1).await;
    assert!(
        !far.send(&token, request()).await,
        "credential must refuse plaintext connector"
    );
    assert!(rig.table.opened.lock().unwrap().is_empty());
    rig.table.secured.store(true, Ordering::SeqCst);
    let waived = rig.egress.unit(route());
    let _ = waived.member(&token, 1).await;
    let before = port.calls.load(Ordering::SeqCst);
    let mut unauthenticated = request();
    unauthenticated.no_member_auth = true;
    assert!(waived.send(&token, unauthenticated).await);
    assert_eq!(port.calls.load(Ordering::SeqCst), before);
    assert!(rig
        .table
        .opened
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .1
        .iter()
        .all(|(name, _)| !name.eq_ignore_ascii_case("authorization")));
    let _ = drain(&waived, &token).await;
    let far = rig.egress.unit(route());
    let _ = far.member(&token, 1).await;
    let mut request = request();
    request
        .fields
        .push((b"AuThOrIzAtIoN".to_vec(), b"plane-value".to_vec()));
    assert!(far.send(&token, request).await);
    let opened = rig.table.opened.lock().unwrap();
    let fields = &opened.last().unwrap().1;
    assert_eq!(
        fields
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .count(),
        1
    );
    assert!(fields
        .iter()
        .any(|(name, value)| name == "authorization" && value == b"native-canary"));
    assert_eq!(
        rig.auth.calls.load(Ordering::SeqCst),
        0,
        "native never calls historical fields"
    );
    assert_eq!(
        port.calls.load(Ordering::SeqCst),
        1,
        "failed dial keeps existing shared credential custody"
    );
    assert!(rig
        .egress
        .probe(DestinationId::new(1), Duration::from_secs(1))
        .is_none());
    assert!(rig
        .egress
        .probe_selected("wrong", "m0", DestinationId::new(1), Duration::from_secs(1))
        .is_none());
    assert!(rig
        .egress
        .probe_selected("p", "m0", DestinationId::new(1), Duration::from_secs(1))
        .is_some());
}

/// A native route with no exact row for the attempt, and a Caller-source row whose unit holds no admitted head
/// (BYOK-MODEL: the second shape of the deleted passthrough member flag): neither falls back to the shared
/// configured auth; nothing is dialled.
#[tokio::test]
async fn native_missing_exact_row_and_passthrough_never_fall_back_to_shared_auth() {
    use crate::auth_bindings::native::{NativeRouteBindings, SelectedCredential};
    for passthrough in [false, true] {
        let mut rig = rig(
            &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
            OnExhausted::Status503,
            None,
        );
        rig.egress
            .routes
            .get_mut(&DestinationId::new(1))
            .unwrap()
            .auth = Some(if passthrough {
            byok_far_end_tests::caller_binding(0).0
        } else {
            AuthBinding::Native(
                NativeRouteBindings::new([(
                    "another-pool".into(),
                    "m0".into(),
                    DestinationId::new(1),
                    SelectedCredential::None,
                )])
                .unwrap(),
            )
        });
        let token = token();
        let far = rig.egress.unit(route());
        let _ = far.member(&token, 1).await;
        assert!(!far.send(&token, request()).await);
        assert!(rig.table.opened.lock().unwrap().is_empty());
        assert_eq!(rig.auth.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn native_retry_mints_for_the_actual_second_destination() {
    use crate::auth_bindings::native::{
        NativeBinding, NativeBindingSpec, NativeRouteBindings, SelectedCredential, SelectedRouteKey,
    };
    use crate::auth_bindings::native_tests::NativePort;
    use crate::custody::{CredCache, CredPolicy};
    let mut rig = rig(
        &[
            ("a.test", Script::Answer(503, None, vec![b"down"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    rig.table.secured.store(true, Ordering::SeqCst);
    let ports = [
        Arc::new(NativePort::default()),
        Arc::new(NativePort::default()),
    ];
    let cache = Arc::new(CredCache::new(
        CredPolicy::DEFAULT,
        |_, _| crate::retry::Retry::Stop,
        |_, _| {},
    ));
    for (index, port) in ports.iter().enumerate() {
        let destination = DestinationId::new(index as u64 + 1);
        let name = format!("m{index}");
        let binding = Arc::new(
            NativeBinding::new(
                NativeBindingSpec {
                    key: SelectedRouteKey {
                        plane: "plane".into(),
                        member_set: "p".into(),
                        member: name.clone().into(),
                    },
                    destination,
                    upstream: "provider".into(),
                    auth_instance: 21,
                    credential_namespace: index as u64 + 1,
                    style_flags: 0,
                    source: crate::auth_bindings::caller_source::UpstreamCredentialSource::Operator,
                    cache_max_s: None,
                },
                port.clone(),
                Arc::clone(&cache),
            )
            .unwrap(),
        );
        rig.egress.routes.get_mut(&destination).unwrap().auth = Some(AuthBinding::Native(
            NativeRouteBindings::new([(
                "p".into(),
                name.into(),
                destination,
                SelectedCredential::Required(binding),
            )])
            .unwrap(),
        ));
    }
    let token = token();
    let far = rig.egress.unit(route());
    for attempt in 1..=2 {
        assert!(matches!(
            far.member(&token, attempt).await,
            Pick::Member { .. }
        ));
        assert!(far.send(&token, request()).await);
        let _ = drain(&far, &token).await;
    }
    for port in ports {
        assert_eq!(port.calls.load(Ordering::SeqCst), 1);
    }
    let opened = rig.table.opened.lock().unwrap();
    assert!(opened[0].0.contains("a.test"));
    assert!(opened[1].0.contains("b.test"));
    assert_eq!(rig.auth.calls.load(Ordering::SeqCst), 0);
}

/// HEAD-OUT: an attempt moves its request's fields into the outbound head; it copies none of them.
/// Ten fields of 4 KiB each, sent with no credential binding: what this thread allocates while the
/// attempt is sent, over the same attempt with no fields, is the test table's own record of the head
/// it was handed (one copy of every value) and a few small lists, never a second copy of the values.
#[cfg(not(target_env = "msvc"))]
#[tokio::test(flavor = "current_thread")]
async fn an_attempt_moves_its_fields_into_the_head_and_copies_no_value() {
    const FIELDS: usize = 10;
    const VALUE: usize = 4096;
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .unwrap()
        .auth = None;
    let t = token();
    let mut sent = Vec::new();
    // The first send warms what is made once per thread; the next two are measured.
    for fields in [FIELDS, 0, FIELDS] {
        let far = r.egress.unit(route());
        let _ = far.member(&t, 1).await;
        let mut req = request();
        req.fields = (0..fields)
            .map(|k| (format!("x-field-{k:02}").into_bytes(), vec![b'v'; VALUE]))
            .collect();
        crate::ThreadAllocated::reset();
        assert!(far.send(&t, req).await);
        sent.push(crate::ThreadAllocated::bytes());
        let _ = drain(&far, &t).await;
    }
    let values = (FIELDS * VALUE) as u64;
    let extra = sent[2].saturating_sub(sent[1]);
    println!(
        "HEAD-OUT attempt bytes (warm-up, no fields, ten 4 KiB fields): {sent:?}; extra {extra}"
    );
    assert!(
        extra >= values,
        "the table's record holds one copy of every value: {sent:?}"
    );
    assert!(
        extra < values + values / 2,
        "the far end copied the fields' values ({extra} bytes over {values} for one copy): {sent:?}"
    );
}

/// A provider's `base_url` is a prefix, not the API root: the far end's URL is `base_url` (less its
/// trailing `/`s) followed by the plane's own path, which always begins `/v1/<operation>` for an
/// provider of the `/v1`-path protocol kind. This is v1.5.5's composition, kept for upgrades; docs/providers.md says
/// so and its examples carry no `/v1`.
#[test]
fn test_base_url_is_a_prefix_the_plane_appends_its_v1_path_to() {
    let url = |base: &str, target: &str| {
        let mut out = String::new();
        join_into(&mut out, base, target.as_bytes());
        out
    };
    for (base, target, want) in [
        (
            "http://h",
            "/v1/chat/completions",
            "http://h/v1/chat/completions",
        ),
        (
            "http://h/",
            "/v1/chat/completions",
            "http://h/v1/chat/completions",
        ),
        (
            "http://h/prefix",
            "/v1/chat/completions",
            "http://h/prefix/v1/chat/completions",
        ),
        (
            "http://h/prefix/",
            "/v1/audio/speech",
            "http://h/prefix/v1/audio/speech",
        ),
        // A base_url that already ends /v1 is a prefix like any other: the path doubles.
        (
            "http://h/v1",
            "/v1/chat/completions",
            "http://h/v1/v1/chat/completions",
        ),
    ] {
        assert_eq!(url(base, target), want, "{base} + {target}");
    }
}

/// A target of `/` alone is the configured endpoint itself (a plane dials its server's `url`
/// with it): the endpoint's path is left as written, never given a trailing `/`, so a server at
/// `http://h/endpoint` is POSTed at `/endpoint`, not `/endpoint/`. A base with no path is the root.
#[test]
fn test_a_slash_target_leaves_the_configured_endpoint_path_unchanged() {
    let url = |base: &str, target: &str| {
        let mut out = String::new();
        join_into(&mut out, base, target.as_bytes());
        out
    };
    for (base, want) in [
        ("http://h/endpoint", "http://h/endpoint"),
        ("http://h/endpoint/", "http://h/endpoint/"),
        ("https://h:8443/a/b", "https://h:8443/a/b"),
        ("http://h", "http://h/"),
        ("https://h?variant=2", "https://h/?variant=2"),
        ("https://h?next=/a", "https://h/?next=/a"),
        ("http://h/", "http://h/"),
        ("http://h\\endpoint", "http://h/endpoint"),
    ] {
        assert_eq!(url(base, "/"), want, "{base} + /");
    }
    // Any other target still joins under the base, less its trailing `/`s.
    assert_eq!(url("http://h/endpoint/", "/x"), "http://h/endpoint/x");
}

/// UP_ORIGIN_PATH (DESIGN-RULING XD-MCP-4): an origin-relative target keeps only the base's scheme and
/// authority (as configured: port, userinfo and letter case unchanged), never its path, query or fragment; a
/// target not of the one form, or a base that is not a web URL with an authority, joins to nothing.
#[test]
fn test_an_origin_relative_target_keeps_only_the_bases_origin() {
    let url = |base: &str, target: &str| {
        let mut out = String::from("stale");
        let joined = origin_join_into(&mut out, base, target.as_bytes());
        (joined, out)
    };
    for (base, target, want) in [
        (
            "https://127.0.0.1:8443/mcp",
            "/messages?sessionId=s1",
            "https://127.0.0.1:8443/messages?sessionId=s1",
        ),
        ("http://h/a/b/sse", "/messages", "http://h/messages"),
        ("http://h", "/messages", "http://h/messages"),
        ("http://h/", "/", "http://h/"),
        ("https://h?variant=2", "/m", "https://h/m"),
        ("https://h#frag", "/m", "https://h/m"),
        ("http://h\\mcp", "/m", "http://h/m"),
        ("HTTPS://H.example:443/mcp", "/m", "HTTPS://H.example:443/m"),
        ("https://u@h/mcp", "/m", "https://u@h/m"),
        ("wss://h/socket", "/m", "wss://h/m"),
    ] {
        assert_eq!(
            url(base, target),
            (true, want.to_owned()),
            "{base} + {target}"
        );
    }
    for (base, target) in [
        ("https://h/mcp", "messages"),
        ("https://h/mcp", "//evil.test/m"),
        ("https://h/mcp", "/a/../m"),
        ("https://h/mcp", "/a\\m"),
        ("https://h/mcp", "/m#x"),
        ("h/mcp", "/m"),
        ("https:///mcp", "/m"),
        ("file:///etc", "/m"),
        ("unix://h/mcp", "/m"),
    ] {
        assert_eq!(
            url(base, target),
            (false, String::new()),
            "{base} + {target}: nothing is joined"
        );
    }
}

#[path = "frame_auth_tests.rs"]
mod frame_auth_tests;

/// E3 (R3), BYOK-MODEL: a caller-mode binding presents a grant core holds for the verified caller: the upstream
/// credential is the caller's (the breaker table's owner column), and it never presents the credential the caller
/// presented to Busbar.
mod credential_owner_split {
    use super::*;

    /// The caller's Busbar credential (the one the gate consumed), which a caller-mode member must never present.
    const BUSBAR_KEY: &[u8] = b"alice-busbar-key";
    /// The connection's grant core holds for alice, and the credential the auth port mints from it.
    const GRANT: &[u8] = b"alice-connection-grant";
    const PRESENTED: &[u8] = b"Bearer alice-connected-upstream-token";

    fn unsupported(code: u32) -> busbar_ports::PortError {
        busbar_ports::PortError::Refused {
            code,
            text: "unsupported".into(),
            error: None,
        }
    }

    /// A caller-mode auth instance: answers a credential only for the grant core passed it.
    struct GrantPort;

    impl busbar_ports::auth::AuthPort for GrantPort {
        fn facts(&self) -> u64 {
            busbar_plugin_sdk::auth::FB_LOGIN_REDIRECT
        }
        fn cred_headers(&self) -> &[Box<str>] {
            &[]
        }
        fn issued_kind(&self) -> Option<&str> {
            None
        }
        fn verify<'a>(
            &'a self,
            _: busbar_ports::CallCx,
            _: &busbar_ports::auth::AuthIn<'_>,
            _: Option<&[u8]>,
        ) -> busbar_ports::auth::Verify<'a> {
            busbar_ports::auth::Verify::Done(Err(unsupported(
                busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            )))
        }
        fn login<'a>(
            &'a self,
            _: busbar_ports::CallCx,
            _: busbar_ports::auth::LoginIn<'a>,
        ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
            'a,
            Result<busbar_ports::auth::LoginAnswer, busbar_ports::PortError>,
        > {
            Box::pin(async { Err(unsupported(busbar_plugin_sdk::fail::refused::R_UNSUPPORTED)) })
        }
        fn outbound<'a>(
            &'a self,
            _: busbar_ports::CallCx,
            req: &'a busbar_ports::auth::UpstreamIn<'a>,
        ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
            'a,
            Result<busbar_ports::auth::OutboundAnswer, busbar_ports::PortError>,
        > {
            assert!(
                req.caller_cred.is_empty(),
                "a caller-mode presentation is never handed the caller's own credential"
            );
            let answer = match req.caller_grant {
                Some(grant) if grant == GRANT => Ok(busbar_ports::auth::OutboundAnswer {
                    headers: vec![(
                        "authorization".into(),
                        busbar_contract::secure::SecureVec::from(PRESENTED),
                    )],
                    query: Vec::new(),
                    cache_s: 0,
                    grant_update: None,
                    chain_seed: None,
                }),
                _ => Err(unsupported(busbar_plugin_sdk::fail::refused::R_UNSUPPORTED)),
            };
            Box::pin(async move { answer })
        }
        fn refresh<'a>(
            &'a self,
            _: busbar_ports::CallCx,
        ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
            'a,
            Result<Option<u32>, busbar_ports::PortError>,
        > {
            Box::pin(async { Err(unsupported(busbar_plugin_sdk::fail::refused::R_UNSUPPORTED)) })
        }
        fn serve<'a>(
            &'a self,
            _: busbar_ports::CallCx,
            _: &'a busbar_ports::auth::ServeIn<'a>,
        ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
            'a,
            Result<busbar_ports::auth::ServeOut, busbar_ports::PortError>,
        > {
            Box::pin(async { Err(unsupported(busbar_plugin_sdk::fail::refused::R_UNSUPPORTED)) })
        }
    }

    /// `upstream-x`, bound caller-mode to [`GrantPort`].
    struct OneUpstream(Arc<crate::upstreams::UpstreamDef>);

    impl crate::upstreams::Upstreams for OneUpstream {
        fn get(&self, name: &str) -> Option<Arc<crate::upstreams::UpstreamDef>> {
            (name == "upstream-x").then(|| Arc::clone(&self.0))
        }
    }

    /// A caller-mode binding whose seat holds [`GRANT`] for `alice`.
    async fn granted_caller_mode() -> AuthBinding {
        let upstream = Arc::new(crate::upstreams::UpstreamDef {
            name: "upstream-x".into(),
            resource: None,
            allow_private: false,
            insecure_transport: None,
            url: Some("https://a.test".into()),
            command: None,
            tls: crate::upstreams::UpstreamTls {
                pin_spki: Vec::new(),
                client_identity: None,
                trust: None,
            },
            auth: Some(crate::upstreams::UpstreamAuth {
                instance: "grant-port".into(),
                cache_max_s: None,
                connect_callback: Some("/connect/x/callback".into()),
                caller: true,
                scoped: false,
                per_request: false,
                framed: false,
                challenge: false,
            }),
        });
        let logins: Vec<(&str, Arc<dyn busbar_ports::auth::AuthPort>)> =
            vec![("grant-port", Arc::new(GrantPort))];
        let connections = Arc::new(
            crate::connections::StoreConnections::new(
                Arc::new(crate::plugin_records::StoreRecords::new(
                    crate::real_store::core().await,
                )),
                &[9u8; 32],
                Arc::new(OneUpstream(upstream)),
                Arc::new(crate::connections::ConnectLogins::new(logins)),
                "https://busbar.example",
            )
            .expect("a 32-byte at-rest key"),
        );
        let who = crate::plane_driver::port_intents::Namespace {
            plugin: Arc::from("plane-a"),
            name: Arc::from("tools"),
            instance: 3,
            slot: 0,
        };
        connections
            .update(&who.caller(), "alice", "upstream-x", GRANT)
            .await
            .expect("alice's connection grant is stored");
        AuthBinding::Caller(crate::auth_bindings::native::CallerRouteBinding {
            upstream: "upstream-x".into(),
            grants: Arc::new(crate::connections::SeatGrants::new(connections, who)),
        })
    }

    /// alice's unit, carrying an admitted head that holds her Busbar key on `authorization` (the carrier the
    /// gate consumed) and on a second field: a caller-mode member must present neither (designer 2A-sec T6).
    fn alices_unit() -> UnitRoute {
        let mut head = http::HeaderMap::new();
        let bearer = [&b"Bearer "[..], BUSBAR_KEY].concat();
        head.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_bytes(&bearer).unwrap(),
        );
        head.insert(
            http::HeaderName::from_static("x-api-key"),
            http::HeaderValue::from_bytes(BUSBAR_KEY).unwrap(),
        );
        UnitRoute {
            subject: Some(Arc::from("alice")),
            admitted: Some(crate::auth_bindings::caller_source::AdmittedHead::new(head)),
            ..route()
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// REVIEW (1): the far end of a caller-connection member is sent the connection's grant and no
    /// byte sequence of the caller's Busbar credential, though the unit carries one marked foreign.
    #[tokio::test]
    async fn a_caller_mode_member_is_sent_the_connection_grant_and_never_the_callers_busbar_key() {
        let mut r = rig(
            &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
            OnExhausted::Status503,
            None,
        );
        r.egress
            .routes
            .get_mut(&DestinationId::new(1))
            .expect("m0's route")
            .auth = Some(granted_caller_mode().await);
        // The grant is a credential: it is presented only on a secured connector.
        r.table.secured.store(true, Ordering::SeqCst);
        let t = token();
        // A non-empty grant answer requires a secure connector (NativeCredential::require_secure).
        r.table.secured.store(true, Ordering::SeqCst);
        let far = r.egress.unit(alices_unit());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { ref name, .. } if name == "m0"));
        assert!(far.send(&t, request()).await, "alice's grant is presented");
        let _ = drain(&far, &t).await;
        let opened = r.table.opened.lock().unwrap().clone();
        assert_eq!(opened.len(), 1, "dialled once");
        let (target, head, body, _) = &opened[0];
        assert!(
            head.iter()
                .any(|(n, v)| n.eq_ignore_ascii_case("authorization") && v.as_slice() == PRESENTED),
            "the connection's grant is presented: {head:?}"
        );
        assert!(!contains(target.as_bytes(), BUSBAR_KEY), "{target}");
        assert!(!contains(body, BUSBAR_KEY));
        for (name, value) in head {
            assert!(
                !contains(name.as_bytes(), BUSBAR_KEY) && !contains(value, BUSBAR_KEY),
                "the caller's Busbar credential reached the far end in `{name}`"
            );
        }
        assert_eq!(
            r.auth.calls.load(Ordering::SeqCst),
            0,
            "no configured binding was asked (none is ever lent a caller's credential)"
        );
    }

    /// REVIEW (3): a caller's own 401 on a caller-mode member is the caller's: relayed, and nothing
    /// is recorded against the member (no hard-down): the breaker table's owner column reads it as the caller's fault.
    #[tokio::test]
    async fn a_callers_own_401_on_a_caller_mode_member_does_not_hard_down_the_member() {
        let mut r = rig(
            &[("a.test", Script::Answer(401, None, vec![b"your grant"]))],
            OnExhausted::Status503,
            None,
        );
        r.egress
            .routes
            .get_mut(&DestinationId::new(1))
            .expect("m0's route")
            .auth = Some(granted_caller_mode().await);
        // The grant is a credential: it is presented only on a secured connector.
        r.table.secured.store(true, Ordering::SeqCst);
        let t = token();
        // A non-empty grant answer requires a secure connector (NativeCredential::require_secure).
        r.table.secured.store(true, Ordering::SeqCst);
        let far = r.egress.unit(alices_unit());
        let Pick::Member { caller_owned, .. } = far.member(&t, 1).await else {
            panic!("a member")
        };
        assert!(
            caller_owned,
            "the plane is told the attempt is caller-owned"
        );
        assert!(far.send(&t, request()).await);
        let p = far.next(&t).await.expect("a piece");
        assert!(!p.fail_over, "{p:?}");
        assert_eq!(p.status, Some((401, 2)));
        assert_eq!(p.bytes, b"your grant");
        // Retirement publishes the deferred transport verdict; inspect after that publication.
        drop(far);
        let observed = r.book.observed.lock().unwrap().clone();
        // T6 (ruled 16:19): the one no-op reading `record_reading` always reports, nothing charged.
        assert_eq!(
            observed,
            vec![(DestinationId::new(1), Outcome::RecordNothing)],
            "the caller's own rejected grant records nothing against the member"
        );
    }

    /// HOST-DEL-OUTBOUND guard: deleting the host-held prepared-body slot took the far end's
    /// `protected` term out of the dial's secure-connection requirement. That term was true only
    /// for a prepared body (`take_prepared`), which nothing in the product ever filled. Every
    /// credential the far end can still present carries its own requirement: a configured binding's
    /// field, a Caller-source member lent the caller's own key from the admitted head's carrier (bring
    /// your own key; BYOK-MODEL rules 1-2 and INTERFACE-MOVE row 15 replaced the passthrough flag), a
    /// native binding's answer and a caller-mode connection grant. Each such dial is refused on a
    /// connector that is not secure (nothing dialled, nothing recorded against the member) and goes
    /// out once the connector is secure.
    #[tokio::test]
    async fn every_credential_bearing_dial_still_requires_a_secure_connection() {
        use crate::auth_bindings::native::{NativeRouteBindings, SelectedCredential};
        use crate::auth_bindings::native_tests::{native_binding, NativePort};
        const CALLER_KEY: &[u8] = b"caller-own-provider-key";
        for case in ["configured", "caller source", "native", "caller-mode grant"] {
            for secured in [false, true] {
                let mut r = rig(
                    &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
                    OnExhausted::Status503,
                    None,
                );
                r.table.secured.store(secured, Ordering::SeqCst);
                r.auth.require_secure.store(true, Ordering::SeqCst);
                // The Caller-source member's port: what it was lent is the caller's own key.
                let mut lending = None;
                let binding = match case {
                    "configured" => None,
                    "caller source" => {
                        // As the seat assembles a Caller-source member set: its own caller route
                        // (carriers and refusal latch), the member's credential read from the carrier.
                        let source = super::byok_far_end_tests::caller_source();
                        r.egress.caller_fields =
                            crate::plane_driver::CallerRoutes::of([(POOL, &source)]);
                        let (binding, port) = super::byok_far_end_tests::caller_binding(0);
                        lending = Some(port);
                        Some(binding)
                    }
                    "native" => Some(AuthBinding::Native(
                        NativeRouteBindings::new([(
                            "p".into(),
                            "m0".into(),
                            DestinationId::new(1),
                            SelectedCredential::Required(native_binding(
                                Arc::new(NativePort::default()),
                                0,
                                1,
                            )),
                        )])
                        .unwrap(),
                    )),
                    _ => Some(granted_caller_mode().await),
                };
                if let Some(binding) = binding {
                    r.egress
                        .routes
                        .get_mut(&DestinationId::new(1))
                        .expect("m0's route")
                        .auth = Some(binding);
                }
                let unit = match case {
                    "caller source" => {
                        // The caller's own key on the declared carrier the gate did not consume.
                        let mut head = http::HeaderMap::new();
                        head.insert(
                            http::header::AUTHORIZATION,
                            http::HeaderValue::from_static("Bearer bbk_busbar-virtual-key"),
                        );
                        head.insert(
                            http::HeaderName::from_static("x-api-key"),
                            http::HeaderValue::from_bytes(CALLER_KEY).unwrap(),
                        );
                        UnitRoute {
                            admitted: Some(crate::auth_bindings::caller_source::AdmittedHead::new(
                                head,
                            )),
                            ..route()
                        }
                    }
                    "caller-mode grant" => alices_unit(),
                    _ => route(),
                };
                let t = token();
                let far = r.egress.unit(unit);
                assert!(
                    matches!(far.member(&t, 1).await, Pick::Member { .. }),
                    "{case}: a member"
                );
                let sent = far.send(&t, request()).await;
                let opened = r.table.opened.lock().unwrap().clone();
                if secured {
                    assert!(sent, "{case}: sent on a secure connector");
                    assert_eq!(opened.len(), 1, "{case}: dialled once");
                    assert!(
                        opened[0]
                            .1
                            .iter()
                            .any(|(n, _)| n.eq_ignore_ascii_case("authorization")),
                        "{case}: the dial carries a credential: {:?}",
                        opened[0].1
                    );
                    let _ = drain(&far, &t).await;
                } else {
                    assert!(
                        !sent,
                        "{case}: a credential is never sent on a plaintext connector"
                    );
                    assert!(opened.is_empty(), "{case}: nothing dialled");
                    assert!(
                        r.book.observed.lock().unwrap().is_empty(),
                        "{case}: the refusal is not blamed on the member"
                    );
                }
                if case == "caller source" && secured {
                    let port = lending.as_ref().expect("the Caller-source member's port");
                    assert_eq!(
                        *port.lent.lock().unwrap(),
                        vec![vec![CALLER_KEY.to_vec()]],
                        "the caller's own key is what the Caller-source member was lent"
                    );
                }
            }
        }
    }
}

// ---- B13 ONE-PATH, OWNER RULING 6: a far end that is not the destination configured ----
//
// A member whose far end's key moved from its pin (or whose certificate does not name the host) is
// refused at its handshake and sent nothing. PM ruling (ANSWER UNTRUSTED-SIGNOFF): every such member
// is audited `upstream_untrusted` and counted on `busbar_upstream_untrusted_total`, is never charged to
// its breaker and never retried; the caller is answered 403 `R_NOT_TRUSTED` ONLY when every member that
// could have served was refused as not trusted; a walk where some member failed for an ordinary reason
// and none served answers the ordinary 503; a walk where another member serves is served.

/// The handshake's own words for a key that moved from its pin, as the connector's pin check says them.
const PIN_MOVED: &str = "the far end's key does not match the destination's pinned key";

/// A member whose dial is refused at its handshake because its far end's key moved from its pin: the
/// open succeeds and the first read fails with the connector's `CAUSE_SECURITY` cause.
///
/// B13 FIX STEP: once `ConnCause` carries the not-trusted class (`untrusted: Option<Untrusted>`), this
/// cause gains `untrusted: Some(busbar_contract::conn::Untrusted::PinMismatch)`, the one line the fix
/// changes here. Until then it is exactly what the connector raises for a moved pin today: an ordinary
/// security failure, which the walk charges and answers as an outage.
fn pin_moved() -> Script {
    Script::ReadFault(ConnCause {
        stage: busbar_contract::conn::codes::CAUSE_SECURITY,
        text: PIN_MOVED.into(),
        outbound: false,
        untrusted: Some(busbar_contract::conn::Untrusted::PinMismatch),
    })
}

/// Collects the members named by every `upstream_untrusted` audit event (`busbar::audit`).
#[derive(Clone, Default)]
struct UntrustedAudits(Arc<Mutex<Vec<String>>>);

impl UntrustedAudits {
    fn members(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for UntrustedAudits {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        #[derive(Default)]
        struct Fields {
            action: Option<String>,
            member: Option<String>,
        }
        impl tracing::field::Visit for Fields {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.keep(field.name(), value.to_owned());
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.keep(field.name(), format!("{value:?}"));
            }
        }
        impl Fields {
            fn keep(&mut self, name: &str, value: String) {
                match name {
                    "action" => self.action = Some(value),
                    "member" => self.member = Some(value),
                    _ => {}
                }
            }
        }
        if e.metadata().target() != "busbar::audit" {
            return;
        }
        let mut fields = Fields::default();
        e.record(&mut fields);
        if fields.action.as_deref() == Some("upstream_untrusted") {
            self.0
                .lock()
                .unwrap()
                .push(fields.member.unwrap_or_default());
        }
    }
}

/// Counts every counter registered on this thread, by name and label set (`name{k=v,...}`).
#[derive(Default)]
struct Series(Mutex<std::collections::BTreeMap<String, Arc<AtomicU64>>>);

impl Series {
    /// The sum of every `busbar_upstream_untrusted_total` series whose `trigger` is `pin_mismatch`.
    fn untrusted_pin_mismatch(&self) -> u64 {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(series, _)| {
                series.starts_with("busbar_upstream_untrusted_total{")
                    && series.contains("trigger=pin_mismatch")
            })
            .map(|(_, n)| n.load(Ordering::Relaxed))
            .sum()
    }
}

impl metrics::Recorder for Series {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        let cell = Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
                .or_default(),
        );
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// The destinations `r`'s breaker book was charged with, in order.
fn charged(r: &Rig) -> Vec<DestinationId> {
    r.book
        .observed
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, outcome)| *outcome != Outcome::Success)
        .map(|(destination, _)| *destination)
        .collect()
}

/// Walks the port path's egress walk over `hosts` to its end as [`exhausted_end_over`] does (no member's
/// answer is one the plane keeps) and answers the walk's refusal: what the exhausted session refuses the
/// unit as (`Members::refusal`), `None` for the ordinary "no upstream" (503).
async fn walk_refusal_over(hosts: &[(&'static str, Script)]) -> Option<u32> {
    walk_end_on(&rig(hosts, OnExhausted::Status503, None))
        .await
        .0
}

/// [`walk_refusal_over`] on the rig `r` (its breaker book and far ends kept from one walk to the next):
/// the walk's refusal and the Retry-After its exhausted answer states.
async fn walk_end_on(r: &Rig) -> (Option<u32>, Option<u32>) {
    use crate::plane_driver::port_egress::{EgressWalk, MemberTarget};
    use crate::plane_driver::port_session::UpExchange;
    use crate::plane_driver::port_upstream::{Failure, Members, UpSend, Wants};
    use crate::plane_driver::request_admission::RequestMemberSetReceipt;
    use busbar_plugin_sdk::plane::{ATT_RETRY, FC_SERVER};

    let t = token();
    let make = |_: &Wants, _: Option<&RequestMemberSetReceipt>| r.egress.unit(route());
    let targets = |_: &str, _: &str| Some(MemberTarget::bare());
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, POOL);
    let walk = EgressWalk::new(&make, &t, &targets, &verify);
    let (mut members, mut send) = (walk.members(), walk.sender());
    let failed = Failure {
        verdict: ATT_RETRY,
        class: FC_SERVER,
        retry_after_s: 0,
    };
    let mut picks = 0;
    while let Some(member) = members.next(&Wants::default()).await {
        picks += 1;
        assert!(picks <= 8, "the walk ends");
        let exchange = UpExchange {
            method: Some("POST".into()),
            path: Some("/chat".into()),
            body: b"{}".to_vec(),
            ..UpExchange::default()
        };
        let _answered = send.open(&member, exchange).await.is_ok();
        members.failed(&member, &failed);
    }
    (members.refusal(), members.retry_after())
}

/// B13 (all untrusted): every member's far end is refused at its handshake as not the destination
/// configured. The walk is refused `R_NOT_TRUSTED` (403), never "no upstream" (503); no member is
/// charged to its breaker (a trip would hide a possible interception behind "no upstream"); each
/// member is audited `upstream_untrusted` and counted on `busbar_upstream_untrusted_total` once.
#[tokio::test]
async fn a_walk_whose_every_member_is_not_trusted_is_refused_not_trusted_uncharged_and_audited_each(
) {
    use busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED;
    use tracing_subscriber::layer::SubscriberExt;
    let audits = UntrustedAudits::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(audits.clone()));
    let series = Series::default();
    let _metrics = metrics::set_default_local_recorder(&series);

    let hosts = [("a.test", pin_moved()), ("b.test", pin_moved())];
    let r = rig(&hosts, OnExhausted::Status503, None);
    let t = token();
    let far = r.egress.unit(route());
    let _ = attempt(&far, &t, 1).await;
    let _ = attempt(&far, &t, 2).await;
    assert!(
        matches!(far.member(&t, 3).await, Pick::Exhausted { .. }),
        "no member is left"
    );
    assert_eq!(
        charged(&r),
        Vec::<DestinationId>::new(),
        "a far end that is not trusted is never charged to its member's breaker"
    );
    assert_eq!(
        audits.members(),
        vec!["m0".to_owned(), "m1".to_owned()],
        "each member refused as not trusted is audited upstream_untrusted once"
    );
    assert_eq!(
        series.untrusted_pin_mismatch(),
        2,
        "and counted on busbar_upstream_untrusted_total{{trigger=pin_mismatch}} once each"
    );

    assert_eq!(
        walk_refusal_over(&hosts).await,
        Some(R_NOT_TRUSTED),
        "a walk whose every member was refused as not trusted is refused 403 not trusted, not 503"
    );
}

/// B13 (mixed): one member is refused as not trusted, the other fails for an ordinary reason (it times
/// out, or refuses the connection), and none serves. The caller cannot act on a trust error it did not
/// cause, so the answer is the ordinary 503, never 403 (PM ruling, point 3), in either order. The
/// untrusted member is still audited and counted, and is still never charged; the down member is.
#[tokio::test]
async fn a_walk_with_one_untrusted_and_one_down_member_answers_the_ordinary_503() {
    use busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED;
    use tracing_subscriber::layer::SubscriberExt;
    for down in [Script::ReadFails(ConnError::Timeout), Script::Refused] {
        for untrusted_first in [true, false] {
            let audits = UntrustedAudits::default();
            let _logs = tracing::subscriber::set_default(
                tracing_subscriber::registry().with(audits.clone()),
            );
            let series = Series::default();
            let _metrics = metrics::set_default_local_recorder(&series);

            let hosts = if untrusted_first {
                [("a.test", pin_moved()), ("b.test", down.clone())]
            } else {
                [("a.test", down.clone()), ("b.test", pin_moved())]
            };
            let (untrusted, down_at, untrusted_name) = if untrusted_first {
                (DestinationId::new(1), DestinationId::new(2), "m0")
            } else {
                (DestinationId::new(2), DestinationId::new(1), "m1")
            };
            let r = rig(&hosts, OnExhausted::Status503, None);
            let t = token();
            let far = r.egress.unit(route());
            let _ = attempt(&far, &t, 1).await;
            let _ = attempt(&far, &t, 2).await;
            assert!(
                matches!(far.member(&t, 3).await, Pick::Exhausted { status: 503, .. }),
                "untrusted first: {untrusted_first}: the exhausted walk is the ordinary 503"
            );
            let charged = charged(&r);
            assert!(
                !charged.contains(&untrusted),
                "untrusted first: {untrusted_first}: the untrusted member is never charged: {charged:?}"
            );
            assert!(
                charged.contains(&down_at),
                "untrusted first: {untrusted_first}: the down member is charged as before: {charged:?}"
            );
            assert_eq!(
                audits.members(),
                vec![untrusted_name.to_owned()],
                "untrusted first: {untrusted_first}: the untrusted member is audited whatever the answer"
            );
            assert_eq!(
                series.untrusted_pin_mismatch(),
                1,
                "untrusted first: {untrusted_first}: and counted whatever the answer"
            );

            let refusal = walk_refusal_over(&hosts).await;
            assert_ne!(
                refusal,
                Some(R_NOT_TRUSTED),
                "untrusted first: {untrusted_first}: a mixed walk is not refused 403 not trusted"
            );
            assert_eq!(
                refusal, None,
                "untrusted first: {untrusted_first}: a mixed walk answers the ordinary no upstream"
            );
        }
    }
}

/// B13 (untrusted + healthy): one member is refused as not trusted, the next answers. The unit is
/// served (200) by the healthy member; the untrusted one is audited and counted, never charged.
#[tokio::test]
async fn a_walk_with_one_untrusted_and_one_healthy_member_is_served() {
    use tracing_subscriber::layer::SubscriberExt;
    let audits = UntrustedAudits::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(audits.clone()));
    let series = Series::default();
    let _metrics = metrics::set_default_local_recorder(&series);

    let r = rig(
        &[
            ("a.test", pin_moved()),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let Pick::Member { .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    assert!(far.send(&t, request()).await);
    assert!(
        far.next(&t).await.expect("a piece").fail_over,
        "the walk moves on from a far end that is not trusted"
    );
    let Pick::Member { .. } = far.member(&t, 2).await else {
        panic!("the next member")
    };
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(!p.fail_over, "{p:?}");
    assert_eq!(
        p.status.map(|(code, _)| code),
        Some(200),
        "the healthy member serves"
    );
    assert_eq!(
        charged(&r),
        Vec::<DestinationId>::new(),
        "the untrusted member is never charged to its breaker"
    );
    assert_eq!(
        audits.members(),
        vec!["m0".to_owned()],
        "the untrusted member is audited upstream_untrusted"
    );
    assert_eq!(
        series.untrusted_pin_mismatch(),
        1,
        "and counted on busbar_upstream_untrusted_total"
    );
}

// ---- B13-ONE-PATH REVIEW: name_mismatch, and no caller data in the line or /stats ----

/// A member whose far end's certificate does not name the host it was dialled at: the connector's
/// `CAUSE_SECURITY` cause, classed not trusted `name_mismatch`.
fn name_elsewhere() -> Script {
    Script::ReadFault(ConnCause {
        stage: busbar_contract::conn::codes::CAUSE_SECURITY,
        text: "invalid peer certificate: certificate not valid for name \"a.test\"".into(),
        outbound: false,
        untrusted: Some(busbar_contract::conn::Untrusted::NameMismatch),
    })
}

impl Series {
    /// The sum of every `busbar_upstream_untrusted_total` series whose `trigger` is `trigger`.
    fn untrusted_by(&self, trigger: &str) -> u64 {
        let label = format!("trigger={trigger}");
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(series, _)| {
                series.starts_with("busbar_upstream_untrusted_total{")
                    && series.split([',', '{', '}']).any(|l| l == label)
            })
            .map(|(_, n)| n.load(Ordering::Relaxed))
            .sum()
    }
}

/// Every field of every `upstream_untrusted` line (`busbar::audit`), as text.
#[derive(Clone, Default)]
struct UntrustedLines(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for UntrustedLines {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct All(String, bool);
        impl tracing::field::Visit for All {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.1 |= field.name() == "action" && value == "upstream_untrusted";
                let _ = std::fmt::Write::write_fmt(
                    &mut self.0,
                    format_args!(" {}={value}", field.name()),
                );
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let value = format!("{value:?}");
                self.1 |= field.name() == "action" && value.contains("upstream_untrusted");
                let _ = std::fmt::Write::write_fmt(
                    &mut self.0,
                    format_args!(" {}={value}", field.name()),
                );
            }
        }
        if e.metadata().target() != "busbar::audit" {
            return;
        }
        let mut all = All(String::new(), false);
        e.record(&mut all);
        if all.1 {
            self.0.lock().unwrap().push(all.0);
        }
    }
}

/// B13 REVIEW binding test 1: every member's far end presents a certificate that does not name its
/// host. As for a moved pin: no member is charged, each is named on one `upstream_untrusted` line and
/// counted once under `trigger=name_mismatch`, `/stats` names the refusal, and the walk is refused
/// `R_NOT_TRUSTED` (403), never "no upstream" (503).
#[tokio::test]
async fn a_walk_whose_every_member_names_another_host_is_refused_not_trusted_uncharged_and_counted()
{
    use busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED;
    use tracing_subscriber::layer::SubscriberExt;
    let audits = UntrustedAudits::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(audits.clone()));
    let series = Series::default();
    let _metrics = metrics::set_default_local_recorder(&series);

    let hosts = [("a.test", name_elsewhere()), ("b.test", name_elsewhere())];
    let r = rig(&hosts, OnExhausted::Status503, None);
    let t = token();
    let far = r.egress.unit(route());
    let _ = attempt(&far, &t, 1).await;
    let _ = attempt(&far, &t, 2).await;
    assert!(
        matches!(far.member(&t, 3).await, Pick::Exhausted { .. }),
        "no member is left"
    );
    assert_eq!(
        charged(&r),
        Vec::<DestinationId>::new(),
        "a certificate for another host is never charged to the member's breaker"
    );
    assert_eq!(
        audits.members(),
        vec!["m0".to_owned(), "m1".to_owned()],
        "each member is named on one upstream_untrusted line"
    );
    assert_eq!(
        series.untrusted_by("name_mismatch"),
        2,
        "counted per member"
    );
    assert_eq!(
        series.untrusted_by("pin_mismatch"),
        0,
        "under its own trigger"
    );
    assert!(far.untrusted(&t), "every attempt was refused not trusted");
    let reason = r
        .egress
        .telemetry
        .untrusted_reason(DestinationId::new(1))
        .expect("the lane names the refusal");
    assert!(reason.starts_with("untrusted (name_mismatch)"), "{reason}");
    assert_eq!(
        walk_refusal_over(&hosts).await,
        Some(R_NOT_TRUSTED),
        "refused 403 not trusted, not 503"
    );
}

/// B13 REVIEW binding test 3: the caller's header values, path and body never reach the
/// `upstream_untrusted` line nor the lane's `/stats` reason: they carry the handshake's words and the
/// configuration's names only.
#[tokio::test]
async fn no_caller_header_path_or_body_reaches_the_untrusted_line_or_the_stats_reason() {
    use tracing_subscriber::layer::SubscriberExt;
    let lines = UntrustedLines::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));

    let r = rig(&[("a.test", pin_moved())], OnExhausted::Status503, None);
    let t = token();
    let far = r.egress.unit(route());
    let Pick::Member { .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    let mut req = request();
    req.target = b"/caller-path-b13".to_vec();
    req.fields
        .push((b"x-caller-secret".to_vec(), b"caller-header-b13".to_vec()));
    req.body = b"caller-body-b13".to_vec();
    assert!(far.send(&t, req).await);
    assert!(far.next(&t).await.expect("a piece").fail_over);

    let written = lines.0.lock().unwrap().clone();
    assert_eq!(written.len(), 1, "one upstream_untrusted line: {written:?}");
    let reason = r
        .egress
        .telemetry
        .untrusted_reason(DestinationId::new(1))
        .expect("the lane names the refusal");
    for caller in ["caller-path-b13", "caller-header-b13", "caller-body-b13"] {
        assert!(
            !written[0].contains(caller),
            "no caller data on the line: {}",
            written[0]
        );
        assert!(
            !reason.contains(caller),
            "no caller data in /stats dead_reason: {reason}"
        );
    }
    assert!(
        written[0].contains("trigger=pin_mismatch"),
        "the line names its trigger: {}",
        written[0]
    );
}

/// The `detail` of every `upstream_untrusted` line (`busbar::audit`).
#[derive(Clone, Default)]
struct UntrustedDetails(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for UntrustedDetails {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Detail(Option<String>);
        impl tracing::field::Visit for Detail {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "detail" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        if e.metadata().target() != "busbar::audit" {
            return;
        }
        let mut detail = Detail(None);
        e.record(&mut detail);
        if let Some(detail) = detail.0 {
            self.0.lock().unwrap().push(detail);
        }
    }
}

/// PT1-NO-DEFER gap 1: the handshake's words a far end can shape (rustls echoes the names its certificate
/// presents) reach the `upstream_untrusted` line's `detail` and the lane's `/stats` reason bounded as the
/// BUSBAR-5047 line bounds them: at most 256 characters, control characters escaped, never raw.
#[tokio::test]
async fn the_untrusted_line_and_stats_reason_carry_the_handshake_words_bounded() {
    use tracing_subscriber::layer::SubscriberExt;
    let details = UntrustedDetails::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(details.clone()));
    let long = format!(
        "certificate not valid for name \"a.test\"; certificate is only valid for {}\nInjected: 1\u{1b}[2J",
        "x".repeat(600)
    );
    let r = rig(
        &[(
            "a.test",
            Script::ReadFault(ConnCause {
                stage: busbar_contract::conn::codes::CAUSE_SECURITY,
                text: long.into(),
                outbound: false,
                untrusted: Some(busbar_contract::conn::Untrusted::NameMismatch),
            }),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = attempt(&far, &t, 1).await;

    let written = details.0.lock().unwrap().clone();
    assert_eq!(written.len(), 1, "one upstream_untrusted line: {written:?}");
    let reason = r
        .egress
        .telemetry
        .untrusted_reason(DestinationId::new(1))
        .expect("the lane names the refusal");
    let words = reason
        .strip_prefix("untrusted (name_mismatch): ")
        .expect("the /stats reason names its trigger");
    for (what, text) in [
        ("line detail", written[0].as_str()),
        ("/stats reason", words),
    ] {
        assert!(
            text.chars().count() <= 256,
            "the {what} is bounded to 256 characters: {}",
            text.chars().count()
        );
        assert!(
            !text.chars().any(char::is_control),
            "the {what} carries no raw control character: {text:?}"
        );
    }
}

// ---- B13+C5 designer-2 CHANGE 13:05: the self-closing not-trusted hold (PM decision) ----

/// PM decision on OWNER RULING 6 (B13 hold): a member refused as not trusted is put on a self-closing hold
/// under its own reason word, never charged to its breaker. The next walk within the hold does not dial it
/// again (a wrong certificate costs one handshake per cooldown, not one per request) and, every member being
/// held not trusted, it is refused not trusted (403, `R_NOT_TRUSTED`) with no Retry-After: never the
/// ordinary "no upstream" 503 the breaker's exclusion would give.
#[tokio::test]
async fn a_member_refused_not_trusted_is_held_out_uncharged_and_the_next_walk_is_refused_not_trusted_undialled(
) {
    use busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED;
    let r = rig(&[("a.test", pin_moved())], OnExhausted::Status503, None);
    assert_eq!(
        walk_end_on(&r).await,
        (Some(R_NOT_TRUSTED), None),
        "the first walk dials the member and is refused not trusted"
    );
    assert_eq!(r.table.opened.lock().unwrap().len(), 1, "one dial");
    assert_eq!(
        *r.book.held.lock().unwrap(),
        vec![DestinationId::new(1)],
        "the member is put on its not-trusted hold"
    );
    assert_eq!(
        charged(&r),
        Vec::<DestinationId>::new(),
        "and never charged to its breaker"
    );
    assert_eq!(
        walk_end_on(&r).await,
        (Some(R_NOT_TRUSTED), None),
        "a walk whose every member is held not trusted is refused not trusted, with no Retry-After"
    );
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        1,
        "the held member is not dialled again within its hold"
    );
}

/// The mixed walk with a hold: one member held not trusted, the other passed over because its breaker is
/// open for an ordinary fault. No member served and one is down for an ordinary reason, so the walk ends
/// the ordinary 503 (PM ruling UNTRUSTED-SIGNOFF point 3), never 403.
#[tokio::test]
async fn a_walk_with_one_member_not_trusted_and_one_breaker_open_is_the_ordinary_503() {
    let hosts = [
        ("a.test", pin_moved()),
        ("b.test", Script::Answer(200, None, vec![b"ok"])),
    ];
    let r = rig(&hosts, OnExhausted::Status503, None);
    r.book
        .cooldown
        .lock()
        .unwrap()
        .insert(DestinationId::new(2), u64::MAX);
    let (refusal, _) = walk_end_on(&r).await;
    assert_eq!(
        refusal, None,
        "one member down for an ordinary reason: the ordinary 503, not 403"
    );
}

/// UNTRUSTED-HOLD-SET (designer 2A-SEC: a per-set rule is not a per-walk rule): the not-trusted hold is
/// put under the member set the member was taken from, so a walk that spills `on_exhausted: fallback`
/// reads its exhaustion's holds under the member sets it walked, not only under the request's own. The
/// request's member set holds m0, its fallback holds m1, both far ends not trusted. The first walk dials
/// both (each held under its own member set); the next walk passes both over held and is refused not
/// trusted (403), never the ordinary 503.
#[tokio::test]
async fn a_walk_that_falls_back_to_a_member_set_whose_member_is_held_not_trusted_is_refused_not_trusted(
) {
    use busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED;
    let r = fallback_rig(&[("a.test", pin_moved()), ("b.test", pin_moved())], "fb");

    assert_eq!(
        walk_end_on(&r).await.0,
        Some(R_NOT_TRUSTED),
        "the first walk dials both members, each refused not trusted"
    );
    assert_eq!(r.table.opened.lock().unwrap().len(), 2, "two dials");
    assert_eq!(
        *r.book.held_in.lock().unwrap(),
        vec![
            (POOL.to_owned(), DestinationId::new(1)),
            ("fb".to_owned(), DestinationId::new(2)),
        ],
        "each member is held under the member set it was taken from"
    );
    assert_eq!(
        walk_end_on(&r).await.0,
        Some(R_NOT_TRUSTED),
        "a walk whose every member, the fallback's included, is held not trusted is refused not trusted, not 503"
    );
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        2,
        "no held member is dialled again within its hold"
    );
    assert_eq!(
        charged(&r),
        Vec::<DestinationId>::new(),
        "and none is charged to its breaker"
    );
}

/// The rig over `hosts` (two), split over two member sets: the request's own (`POOL`) holds m0 and
/// falls back (`on_exhausted: fallback`) to `fallback`, which holds m1.
fn fallback_rig(hosts: &[(&'static str, Script)], fallback: &str) -> Rig {
    let mut r = rig(hosts, OnExhausted::Status503, None);
    let failover = || Failover {
        timeout_secs: 30,
        max_hops: 3,
        exclusions: Vec::new(),
    };
    let mut primary = MemberSet::new(POOL, vec![Member::new(DestinationId::new(1), "m0", 1)]);
    primary.set_failover(failover());
    primary.on_exhausted = OnExhausted::FallbackMemberSet(fallback.into());
    let mut spill = MemberSet::new(fallback, vec![Member::new(DestinationId::new(2), "m1", 1)]);
    spill.set_failover(failover());
    r.egress.member_sets.insert(POOL.into(), primary);
    r.egress.member_sets.insert(fallback.into(), spill);
    r
}

/// The WARN lines written while it is the thread's subscriber.
#[derive(Clone, Default)]
struct WarnLines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for WarnLines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl WarnLines {
    /// The written lines that carry every one of `needles`.
    fn carrying(&self, needles: &[&str]) -> Vec<String> {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .lines()
            .filter(|line| needles.iter().all(|needle| line.contains(needle)))
            .map(str::to_owned)
            .collect()
    }

    /// Make the WARN lines' subscriber the thread's for as long as the guard lives.
    fn subscribe(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .without_time()
                .with_max_level(tracing::Level::WARN)
                .finish(),
        )
    }
}

/// UNTRUSTED-HOLD-SET sibling (designer 2A-SEC: a per-set rule follows `on_exhausted: fallback`): a
/// member's wait is its breaker cell's cooldown, and the cell is the member set's the member was taken
/// from. A member the walk took from its fallback has its wait read there, never missed because the
/// request's own member set does not hold it.
#[tokio::test]
async fn a_fallback_members_wait_is_read_under_the_member_set_it_was_taken_from() {
    let r = fallback_rig(
        &[("a.test", Script::Refused), ("b.test", Script::Refused)],
        "fb",
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(!attempt(&far, &t, 1).await, "m0 refuses its dial");
    assert!(
        !attempt(&far, &t, 2).await,
        "m1, the fallback's, refuses its dial"
    );
    r.book
        .cooldown
        .lock()
        .unwrap()
        .insert(DestinationId::new(2), 40);
    assert_eq!(
        far.member_wait(&t, "m1"),
        Some(40),
        "the fallback member's wait is its own member set's cooldown"
    );
    assert_eq!(
        far.member_wait(&t, "stranger"),
        None,
        "a member no walked member set holds has no wait"
    );
}

/// UNTRUSTED-HOLD-SET sibling: a fallback member's plaintext dial that no acceptance covers is refused
/// and audited `dest:<host>:<member set>` under the member set the member came from, not the
/// request's own; the WARN line names the same resource the audit row is written under.
#[tokio::test]
async fn a_fallback_members_refused_plaintext_dial_names_the_member_set_it_came_from() {
    let lines = WarnLines::default();
    let _logging = lines.subscribe();
    let mut r = fallback_rig(
        &[("a.test", Script::Refused), ("b.test", Script::Refused)],
        "hold-set-tls-fb",
    );
    r.egress
        .routes
        .get_mut(&DestinationId::new(2))
        .unwrap()
        .base_url = "http://plain.test/v1/".into();
    let t = token();
    let far = r.egress.unit(route());
    assert!(!attempt(&far, &t, 1).await, "m0 refuses its dial");
    assert!(
        !attempt(&far, &t, 2).await,
        "m1's plaintext dial is refused before it is made"
    );
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        1,
        "only m0 was dialled"
    );
    assert_eq!(
        lines
            .carrying(&[
                "egress.insecure_transport_refused",
                "dest:plain.test:hold-set-tls-fb"
            ])
            .len(),
        1,
        "the refusal names the fallback member set: {:?}",
        lines.carrying(&["egress.insecure_transport_refused"])
    );
}

/// C5 REVIEW point 7: a far end's words carrying a real control character and a bidi override (which would
/// reorder an operator's log line) reach the `upstream_untrusted` line and the `/stats` reason escaped,
/// never raw.
#[tokio::test]
async fn the_untrusted_line_and_stats_reason_escape_control_and_bidi_characters() {
    use tracing_subscriber::layer::SubscriberExt;
    let details = UntrustedDetails::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(details.clone()));
    let words = "certificate not valid for name \u{202e}tset.a\u{202c} \u{2066}x\u{2069}\u{200f}\u{1b}[2J\nInjected: 1";
    let r = rig(
        &[(
            "a.test",
            Script::ReadFault(ConnCause {
                stage: busbar_contract::conn::codes::CAUSE_SECURITY,
                text: words.into(),
                outbound: false,
                untrusted: Some(busbar_contract::conn::Untrusted::NameMismatch),
            }),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = attempt(&far, &t, 1).await;

    let written = details.0.lock().unwrap().clone();
    assert_eq!(written.len(), 1, "one upstream_untrusted line: {written:?}");
    let reason = r
        .egress
        .telemetry
        .untrusted_reason(DestinationId::new(1))
        .expect("the lane names the refusal");
    let format_char = |c: char| {
        matches!(
            c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'
        )
    };
    for (what, text) in [
        ("line detail", written[0].as_str()),
        ("/stats reason", reason.as_str()),
    ] {
        assert!(
            !text.chars().any(|c| c.is_control() || format_char(c)),
            "the {what} carries no raw control or bidi character: {text:?}"
        );
        assert!(
            text.contains("\\u{202e}") && text.contains("\\u{1b}"),
            "the {what} names them escaped: {text:?}"
        );
    }
}

/// The member a pick took, by name.
fn picked_name(pick: Pick) -> busbar_contract::kept::Text {
    match pick {
        Pick::Member { name, .. } => name,
        other => panic!("a member is picked: {other:?}"),
    }
}

/// N1 (MEMBER-SIGNALS): a member that answered shows the ordering hooks its time to the answer
/// head; a member never walked shows no sample. 1.5.5 fed every candidate `latency_ms` from the
/// lane's moving average (v1.5.5 crates/busbar/src/proxy/hooks.rs:1035), folded in at the answer
/// head (v1.5.5 crates/busbar/src/proxy/engine/mod.rs:2158).
#[tokio::test]
async fn an_answered_member_shows_the_hooks_its_head_time() {
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let before = shown(&r.egress.unit(route()), &t).expect("the walk shows its members");
    assert!(
        before.iter().all(|c| c.latency_ms.is_none()),
        "no sample before any answer: {before:?}"
    );
    let far = r.egress.unit(route());
    let name = picked_name(far.member(&t, 1).await);
    assert!(far.send(&t, request()).await);
    read_out(&far, &t).await;
    drop(far);
    let after = shown(&r.egress.unit(route()), &t).expect("the walk shows its members");
    for c in &after {
        if c.wire_name == name {
            assert!(
                c.latency_ms.is_some_and(|ms| ms > 0.0),
                "the member that answered shows its head time: {c:?}"
            );
        } else {
            assert_eq!(c.latency_ms, None, "a member never walked has no sample");
        }
    }
}

/// N1 (MEMBER-SIGNALS): the hooks see each capped member's free slots now, and an uncapped member
/// the ceiling (1.5.5 realised an uncapped lane as a `Semaphore::MAX_PERMITS` lane, v1.5.5
/// crates/busbar/src/store/in_memory/availability.rs:687, and fed its free permits,
/// proxy/hooks.rs:1036; the record's field is a u32, so the ceiling is `u32::MAX`).
#[tokio::test]
async fn the_hooks_see_each_members_free_slots_and_an_uncapped_member_the_ceiling() {
    let mut r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    r.egress.capacity = Arc::new(MemberPermits::new([(
        DestinationId::new(1),
        Arc::new(tokio::sync::Semaphore::new(3)),
    )]));
    let t = token();
    let free = |far: &EgressFarEnd<'_>| -> Vec<(String, usize)> {
        shown(far, &t)
            .expect("the walk shows its members")
            .iter()
            .map(|c| (c.wire_name.as_str().to_owned(), c.available_concurrency))
            .collect()
    };
    let ceiling = u32::MAX as usize;
    assert_eq!(
        free(&r.egress.unit(route())),
        [("m0".to_string(), 3), ("m1".to_string(), ceiling)]
    );
    let far = r.egress.unit(route());
    let name = picked_name(far.member(&t, 1).await);
    if name.as_str() == "m0" {
        assert_eq!(
            free(&r.egress.unit(route())),
            [("m0".to_string(), 2), ("m1".to_string(), ceiling)],
            "the attempt in hand holds one of m0's slots"
        );
    }
    assert!(far.send(&t, request()).await);
    read_out(&far, &t).await;
    drop(far);
    assert_eq!(
        free(&r.egress.unit(route())),
        [("m0".to_string(), 3), ("m1".to_string(), ceiling)],
        "the slot is free again once the attempt is done"
    );
}

/// The opt-in candidate signals `signals` name, as a hook declaring them states them.
fn declaring(signals: &[crate::hooks::Signal]) -> crate::hooks::RequestedSignals {
    let mut all = crate::hooks::RequestedSignals::default();
    for signal in signals {
        all.insert(*signal);
    }
    all
}

/// N1 (MEMBER-SIGNALS, ruling 2A CHANGE 3): the three opt-in candidate signals the hook ABI
/// promises (busbar-plugin-sdk kinds/hook.rs C_HAS_ERROR_RATE, C_HAS_BREAKER, C_HAS_LATENCY_P95;
/// #459, UD-07) are read for a hook that declared them, from the walk's breaker: the member's
/// breaker state, its recent error rate, and its p95 time to an answer head. A hook that declared
/// none is shown none of them, and a member with no sample shows none.
#[tokio::test]
async fn the_opt_in_signals_are_read_for_a_hook_that_declared_them_and_only_then() {
    use crate::hooks::Signal;
    let r = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    // m1's breaker holds it open: the walk takes m0.
    r.book
        .cooldown
        .lock()
        .unwrap()
        .insert(DestinationId::new(2), u64::MAX);
    let t = token();
    let far = r.egress.unit(route());
    assert_eq!(picked_name(far.member(&t, 1).await).as_str(), "m0");
    assert!(far.send(&t, request()).await);
    read_out(&far, &t).await;
    drop(far);

    let undeclared = shown(&r.egress.unit(route()), &t).expect("the walk shows its members");
    for c in &undeclared {
        assert_eq!(
            (c.breaker_state, c.error_rate, c.latency_p95_ms),
            (None, None, None),
            "no hook declared them: {c:?}"
        );
    }

    let all = declaring(&[
        Signal::CandidateBreakerState,
        Signal::CandidateErrorRate,
        Signal::CandidateLatencyP95Ms,
    ]);
    let declared = shown_for(&r.egress.unit(route()), &t, all).expect("the walk shows its members");
    let (m0, m1) = (&declared[0], &declared[1]);
    assert_eq!(m0.breaker_state, Some("closed"), "{m0:?}");
    assert_eq!(
        m0.error_rate,
        Some(0.0),
        "one success in its window: {m0:?}"
    );
    assert!(
        m0.latency_p95_ms.is_some_and(|ms| ms >= 1),
        "its one answer is its p95, in whole milliseconds rounded up: {m0:?}"
    );
    assert_eq!(m1.breaker_state, Some("open"), "{m1:?}");
    assert_eq!(m1.error_rate, None, "no outcome in its window: {m1:?}");
    assert_eq!(m1.latency_p95_ms, None, "it never answered: {m1:?}");

    let breaker_only = shown_for(
        &r.egress.unit(route()),
        &t,
        declaring(&[Signal::CandidateBreakerState]),
    )
    .expect("the walk shows its members");
    assert_eq!(breaker_only[0].breaker_state, Some("closed"));
    assert_eq!(
        (breaker_only[0].error_rate, breaker_only[0].latency_p95_ms),
        (None, None),
        "only what was declared is read"
    );
}

/// BUSBAR-5052: the host's own outbound framer fault before the answer leaves exactly one line under the
/// published code, at error, naming the framer's text; the walk is refused as the internal error it is.
#[tokio::test]
async fn a_local_framer_failure_logs_busbar_5052() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let r = rig(
        &[(
            "a.test",
            Script::ReadFault(ConnCause {
                stage: CAUSE_FRAMER,
                text: "stream 1 already carries a request".into(),
                outbound: true,
                untrusted: None,
            }),
        )],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, request()).await);
    let _ = far.next(&t).await;
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Exhausted {
            status: 500,
            retry_after: None,
            detail: busbar_kernel_egress::wire::DETAIL_INTERNAL_ERROR,
        },
    );
    assert_eq!(far.unsent(&t), Some(RefusalCode::Internal));
    let logged = lines.with("BUSBAR-5052");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::ERROR);
    assert!(
        logged[0]
            .text
            .contains("stream 1 already carries a request"),
        "{logged:?}"
    );
}
