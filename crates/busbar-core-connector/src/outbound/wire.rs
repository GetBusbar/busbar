// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE CONNECTION'S OUTPUT, DRIVEN: the delivery ledger, the sealed slots, the credit and the
//! lending state of one connection, applied to each of the transport's answers in the one order
//! that is right.
//!
//! The connection owns the socket, the TLS sessions and the socket queue; it hands every answer
//! here ([`Wire::answer`]) as its decoded items, and gets back what to do. For one answer:
//!
//! 1. Every item is checked, in order, against the output rules (L1 to L7, L9), the sealed
//!    grammar and the windows. A breach returns a [`Fault`] before a byte of the answer is
//!    queued: nothing of that answer is written, the session ends, every message still open is
//!    recorded `transport_fault`.
//! 2. The answer's parts, with the engine's sealed bytes where the transport marked them, are
//!    queued for the socket as one run in one write.
//! 3. The ledger learns where the socket queue stands.
//!
//! A sealed value is read from its slot only in step 2, into the run; it is never copied
//! anywhere else and never handed to the transport.

use busbar_contract::secure::SecureVec;

use super::credit::{Credit, Overrun, StreamCredit};
use super::delivery::{Breach, Delivery, Ledger, Reason, Role, State};
use super::lend::InUse;
use super::records::{Out, ResetStated as _, SessionStated as _, StreamReset, WIRE_PAYLOAD};
use super::redial::Ended;
use super::seal::{Covered, SealBreach, Slots};
use super::tunnel::Dialling;

/// Why an answer was refused whole. Each is FAULT BadRecords, charged to the plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// A rule of the output rules.
    Output(Breach),
    /// The sealed grammar.
    Sealed(SealBreach),
    /// A window the session stated.
    Window(Overrun),
    /// A record out of its place; the text says which.
    Order(&'static str),
    /// The socket queue or a TLS layer refused the run (not the transport's fault: the
    /// connection fails as for any write error).
    Queue,
}

impl Fault {
    /// The transport broke its answer grammar (every fault but [`Fault::Queue`]).
    pub(crate) const fn charged(&self) -> bool {
        !matches!(self, Self::Queue)
    }
}

/// One stream slot in the connection.
struct Sent {
    id: u64,
    slots: Slots,
    credit: StreamCredit,
    /// The far end's reset of the stream, if it sent one.
    reset: Option<StreamReset>,
    /// The stream sealed values were wiped (the head can no longer be sent again).
    released: bool,
    /// The far end ended its side.
    ended: bool,
}

/// What an answer asks of the connection, beyond the bytes it queued.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    /// `STREAM_OPENED`: the stream of the head just emitted.
    pub(crate) opened: Option<u64>,
    /// `STREAM_BUSY`: the head was not taken. Its sealed values, rewound, to offer on another
    /// connection. They never left the engine.
    pub(crate) busy: Option<Slots>,
    /// `CLOSE`: the session is over once the socket queue is written.
    pub(crate) closing: bool,
    /// The answer queued bytes for the socket.
    pub(crate) wrote: bool,
    /// CREDIT OWED NOW for inbound body bytes of lanes the engine has left, as `(stream, bytes)`
    /// with one entry per stream: `emit(stream, E_CONSUMED)` with `bytes` in the call's `credit`,
    /// once the answer's own items are acted on. Empty on a session that did not state
    /// `S_MULTIPLEX` (it is given no credit: the engine stops reading the socket instead).
    pub(crate) left: smallvec::SmallVec<[(u64, u64); 2]>,
}

/// An answer [`Wire::check`] admitted: what it asks of the connection and the run to give it, as
/// places in the caller's buffer and the slots (no byte of it is held here).
#[derive(Debug)]
pub(crate) struct Checked {
    /// What the answer asks of the connection.
    pub(crate) outcome: Outcome,
    run: smallvec::SmallVec<[Run; 16]>,
    len: u64,
}

impl Checked {
    /// The bytes the run gives the connection.
    pub(crate) const fn bytes(&self) -> u64 {
        self.len
    }
}

/// What pass one found a part to be.
#[derive(Clone, Copy, Debug)]
enum Run {
    /// The tail of the `WIRE_PART` at this index of the answer.
    Tail(usize),
    /// A covered run of a sealed value of the stream at this index.
    Sealed(usize, Covered),
}

/// THE DRIVER OF ONE CONNECTION'S OUTPUT.
pub(crate) struct Wire {
    role: Role,
    ledger: Ledger,
    credit: Option<Credit>,
    in_use: InUse,
    lanes: Vec<Sent>,
    /// The sealed values of the head being emitted, until `STREAM_OPENED` binds them.
    offered: Option<Slots>,
    /// The connection was handed over on UPGRADE ([`Self::adopt`]): the session that states the
    /// next `SESSION` is the adopting one, which serves the one upgraded stream.
    adopted: bool,
}

impl std::fmt::Debug for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wire")
            .field("role", &self.role)
            .field("lanes", &self.lanes.len())
            .finish_non_exhaustive()
    }
}

impl Wire {
    /// A connection before its session's `begin`.
    pub(crate) fn new(role: Role) -> Self {
        Self {
            role,
            ledger: Ledger::new(),
            credit: None,
            in_use: InUse::default(),
            lanes: Vec::new(),
            offered: None,
            adopted: false,
        }
    }

    fn at(&self, stream: u64) -> Option<usize> {
        self.lanes.iter().position(|one| one.id == stream)
    }

    /// IDLE RELEASE (owner's ruling: keep while active, release when idle): with no stream left,
    /// the emptied stream array and the ledger's entry array go; the next stream makes them again.
    pub(crate) fn release_idle(&mut self) {
        if self.lanes.is_empty() {
            self.lanes = Vec::new();
        }
        self.ledger.release_idle();
    }

    /// The head about to be emitted (`emit(0, HEAD)`) seals these values. The caller has applied
    /// [`Slots::admit`]. They are bound to the stream the transport opens.
    pub(crate) fn offer(&mut self, slots: Slots) {
        self.offered = Some(slots);
    }

    /// An accepted connection's transport announced `stream` (`STREAM_HEAD`).
    ///
    /// # Errors
    /// L2 for stream 0 or a stream already open.
    pub(crate) fn announced(&mut self, stream: u64) -> Result<(), Fault> {
        self.ledger
            .open(stream, Role::Answer)
            .map_err(Fault::Output)?;
        self.in_use.opened();
        self.lanes.push(Sent {
            id: stream,
            slots: Slots::default(),
            credit: StreamCredit::default(),
            reset: None,
            ended: false,
            released: false,
        });
        Ok(())
    }

    /// The engine is emitting `len` body bytes on `stream`.
    pub(crate) fn emitting_body(&mut self, stream: u64, len: u64) {
        self.ledger.emitted_body(stream, len);
    }

    /// The engine is emitting `E_END` on `stream`.
    pub(crate) fn emitting_end(&mut self, stream: u64) {
        self.ledger.asked_end(stream);
    }

    /// The engine is emitting `E_REFUSE` on `stream`.
    pub(crate) fn emitting_refuse(&mut self, stream: u64) {
        self.ledger.asked_refuse(stream);
    }

    /// The engine is stopping `stream` (`E_RESET`) for `reason`.
    pub(crate) fn stopping(&mut self, stream: u64, reason: Reason) {
        self.ledger.stopped(stream, reason);
    }

    /// ONE ANSWER of the transport, as its items in order. `tail(i)` = the bytes of the
    /// `WIRE_PART` at index `i`. `target_tls` and `dial` are the connection's layers, `out` its
    /// socket queue, `flushed` the bytes the socket has taken so far.
    ///
    /// # Errors
    /// The [`Fault`]: nothing of the answer was queued; the caller ends the session and calls
    /// [`Self::faulted`] (or [`Self::gone`] for [`Fault::Queue`]).
    pub(crate) fn answer<'a>(
        &mut self,
        items: &[Out],
        tail: impl Fn(usize) -> &'a [u8],
        target_tls: Option<&mut rustls::ClientConnection>,
        dial: &mut Dialling,
        out: &mut SecureVec,
        flushed: u64,
    ) -> Result<Outcome, Fault> {
        // Bytes that no answer carries were queued since the last one (a TLS handshake, the CONNECT, a
        // close): the ledger's queue position is brought to where the queue stands before this answer's
        // parts are placed, so a stream first byte is never placed before bytes that are not its own.
        self.ledger.queued(flushed + out.len() as u64);
        let (mut outcome, run) = self.pass_one(items)?;
        if !run.is_empty() {
            let pieces = self.pieces(&run, &tail);
            dial.run(target_tls, out, &pieces)
                .map_err(|_| Fault::Queue)?;
            outcome.wrote = true;
        }
        self.ledger.queued(flushed + out.len() as u64);
        Ok(outcome)
    }

    /// ONE ANSWER of the transport, checked whole and placed in the delivery ledger, with NOTHING
    /// QUEUED: for a connection whose session already holds the answer's bytes in its own buffer,
    /// charged to the connection's storage account (the accepted side). The connection is given
    /// [`Self::written`] straight from that buffer; the driver makes no copy of an answer byte.
    ///
    /// `queued` = the bytes ever given to the connection plus those it still has to take, before
    /// this answer. On `Ok` the ledger stands at `queued` + [`Checked::bytes`]: the caller gives the
    /// connection exactly [`Self::written`], in order, before any later answer's bytes, and reports
    /// what the connection took with [`Self::accepted`] / [`Self::reached`] as for a queue.
    ///
    /// # Errors
    /// The [`Fault`]: nothing of the answer may be written; the caller ends the session and calls
    /// [`Self::faulted`].
    pub(crate) fn check<'a>(
        &mut self,
        items: &[Out],
        tail: impl Fn(usize) -> &'a [u8],
        queued: u64,
    ) -> Result<Checked, Fault> {
        self.ledger.queued(queued);
        let (mut outcome, run) = self.pass_one(items)?;
        let len: u64 = self
            .pieces(&run, &tail)
            .iter()
            .map(|piece| piece.len() as u64)
            .sum();
        outcome.wrote = !run.is_empty();
        self.ledger.queued(queued + len);
        Ok(Checked { outcome, run, len })
    }

    /// The bytes of a [`Checked`] answer to give the connection, in order: each `WIRE_PART`'s tail
    /// where the caller holds it (`tail(i)`, the same as given to [`Self::check`]), and a sealed
    /// value's run read from its slot into the write only. Nothing is copied.
    pub(crate) fn written<'s, 'a: 's>(
        &'s self,
        checked: &Checked,
        tail: impl Fn(usize) -> &'a [u8],
    ) -> smallvec::SmallVec<[&'s [u8]; 16]> {
        self.pieces(&checked.run, &tail)
    }

    /// The run's pieces: the tails of its parts and the covered runs of its sealed values.
    fn pieces<'s, 'a: 's>(
        &'s self,
        run: &[Run],
        tail: &impl Fn(usize) -> &'a [u8],
    ) -> smallvec::SmallVec<[&'s [u8]; 16]> {
        run.iter()
            .map(|piece| match *piece {
                Run::Tail(index) => tail(index),
                Run::Sealed(at, covered) => self.lanes[at].slots.bytes(covered),
            })
            .collect()
    }

    /// PASS ONE of an answer: every item checked, in order, and acted on; the run its parts make,
    /// recorded in the ledger and returned. Nothing is queued or written here.
    fn pass_one(
        &mut self,
        items: &[Out],
    ) -> Result<(Outcome, smallvec::SmallVec<[Run; 16]>), Fault> {
        let mut outcome = Outcome::default();
        let mut run: smallvec::SmallVec<[Run; 16]> = smallvec::SmallVec::new();
        for (index, item) in items.iter().enumerate() {
            match *item {
                Out::Session(session) => {
                    if self.credit.is_some() {
                        return Err(Fault::Order("a second SESSION"));
                    }
                    // A multiplexing session states both windows; a session with one stream
                    // states none (the engine stops reading the socket instead).
                    let stated =
                        session.stream_window != 0 && session.conn_window >= session.stream_window;
                    if session.multiplexes() && !stated {
                        return Err(Fault::Order("a multiplexing SESSION states no window"));
                    }
                    // A session begun with CONN_UPGRADED is one answer on stream 1 (delivery
                    // evidence E.5): it carries one stream.
                    if self.adopted && session.multiplexes() {
                        return Err(Fault::Order("an adopted SESSION carries one stream"));
                    }
                    self.credit = Some(Credit::new(session));
                    // A stream open before the statement is open in the session it states: the
                    // upgraded stream of an adopted session, open from `begin`.
                    let mut in_use = InUse::begun(&session);
                    for _ in &self.lanes {
                        in_use.opened();
                    }
                    self.in_use = in_use;
                }
                Out::Opened(stream) => {
                    if self.credit.is_none() {
                        return Err(Fault::Order("STREAM_OPENED before SESSION"));
                    }
                    if outcome.opened.is_some() || outcome.busy.is_some() {
                        return Err(Fault::Order("a second answer to one head"));
                    }
                    self.ledger.open(stream, self.role).map_err(Fault::Output)?;
                    let mut slots = self.offered.take().unwrap_or_default();
                    slots.bind(stream);
                    self.in_use.opened();
                    self.lanes.push(Sent {
                        id: stream,
                        slots,
                        credit: StreamCredit::default(),
                        reset: None,
                        ended: false,
                        released: false,
                    });
                    outcome.opened = Some(stream);
                }
                Out::Busy => {
                    if outcome.opened.is_some() || outcome.busy.is_some() || !run.is_empty() {
                        return Err(Fault::Order("STREAM_BUSY is answered alone"));
                    }
                    self.in_use.busy();
                    let mut slots = self.offered.take().unwrap_or_default();
                    slots.rewind();
                    outcome.busy = Some(slots);
                }
                Out::NoNewLanes => self.in_use.draining(),
                Out::Part { part, len } => {
                    if part.stream != 0 && part.class == WIRE_PAYLOAD {
                        let at = self.at(part.stream).ok_or(Fault::Output(Breach::L2))?;
                        self.lanes[at]
                            .slots
                            .before_payload_or_end()
                            .map_err(Fault::Sealed)?;
                    }
                    self.ledger.part(part, len).map_err(Fault::Output)?;
                    run.push(Run::Tail(index));
                }
                Out::Sealed(sealed) => {
                    let at = self
                        .at(sealed.stream)
                        .ok_or(Fault::Sealed(SealBreach::WrongStream))?;
                    let covered = self.lanes[at].slots.cover(sealed).map_err(Fault::Sealed)?;
                    self.ledger
                        .sealed(sealed.stream, covered.len())
                        .map_err(Fault::Output)?;
                    run.push(Run::Sealed(at, covered));
                }
                Out::End(end) => {
                    let at = self.at(end.stream).ok_or(Fault::Output(Breach::L2))?;
                    if end.how != super::records::END_FAILED {
                        self.lanes[at]
                            .slots
                            .before_payload_or_end()
                            .map_err(Fault::Sealed)?;
                    }
                    self.ledger.end_in_answer(end).map_err(Fault::Output)?;
                }
                Out::Body { stream, len } => {
                    // A late body piece of a stream the engine has left is not a breach: the stream
                    // was open once. No reader will take it, so it is not held and stands against
                    // no window of the engine's. But the far end spent its windows sending it, and a
                    // multiplexing session reopens a window only by the credit the engine gives
                    // (`E_CONSUMED`), never on its own. So the engine owes that credit at once, for
                    // every such byte: credit is given for every inbound body byte, the tail of a
                    // stream that ended or was left included. Without it the connection's window
                    // would shrink by each left stream tail until every request on it stalls.
                    let Some(at) = self.at(stream) else {
                        if len != 0 && self.credit.as_ref().is_some_and(Credit::multiplexes) {
                            match outcome.left.iter_mut().find(|(left, _)| *left == stream) {
                                Some((_, owed)) => *owed += u64::from(len),
                                None => outcome.left.push((stream, u64::from(len))),
                            }
                        }
                        continue;
                    };
                    let credit = self
                        .credit
                        .as_mut()
                        .ok_or(Fault::Order("STREAM_BODY before SESSION"))?;
                    credit
                        .received(&mut self.lanes[at].credit, len)
                        .map_err(Fault::Window)?;
                }
                Out::Ended(stream) => {
                    if let Some(at) = self.at(stream) {
                        self.lanes[at].ended = true;
                    }
                }
                Out::Reset(reset) => {
                    if let Some(at) = self.at(reset.stream) {
                        self.lanes[at].reset = Some(reset);
                    }
                }
                Out::Close => {
                    self.in_use.draining();
                    outcome.closing = true;
                }
            }
        }
        Ok((outcome, run))
    }

    /// A head is mid-way: some stream sealed values are not all covered yet (a head may spill into
    /// a later answer). Until they are, the queue is not given to the socket: a head that never
    /// covers its values is refused at the first payload part or the end, and nothing of it has
    /// left the engine (rule L9).
    pub(crate) fn head_open(&self) -> bool {
        self.lanes.iter().any(|one| !one.slots.covered())
    }

    /// The socket has taken `flushed` bytes in all and the socket queue is empty of them.
    pub(crate) fn accepted(&mut self, flushed: u64) {
        self.ledger.accepted(flushed);
    }

    /// The connection's carrier last reported `total` bytes taken and no flush succeeded after it
    /// (the connection is being retired): it tells `part` from `none`, and makes nothing `whole`
    /// ([`super::delivery::Ledger::reached`]).
    pub(crate) fn reached(&mut self, total: u64) {
        self.ledger.reached(total);
    }

    /// The shutdown an `END_SHUTDOWN` asked for succeeded.
    pub(crate) fn shut_down(&mut self) {
        self.ledger.shut_down();
    }

    /// The stream reader took `len` inbound body bytes. `Some(n)` = `emit` `CONSUMED(stream, n)`.
    pub(crate) fn taken(&mut self, stream: u64, len: u64) -> Option<u64> {
        let at = self.at(stream)?;
        self.credit.as_mut()?.taken(&mut self.lanes[at].credit, len)
    }

    /// Whether the engine reads the socket now.
    pub(crate) fn reads_socket(&self) -> bool {
        self.credit.as_ref().is_none_or(Credit::reads_socket)
    }

    /// How many body bytes the engine may emit on `stream` now, by the windows the session stated.
    /// `flushed` and `queue_len` are the socket queue's.
    ///
    /// A session with one stream lets its body go only while the socket queue is empty. But while a
    /// head is open ([`Self::head_open`]) the queue is not the socket's backlog: the engine itself
    /// holds it back until the transport covers every sealed value, and the head is judged at the
    /// first payload part or the end (rule L9). Counting that queue would hold back the very part
    /// that judges the head: a head that never covers its values would wait to the deadline instead
    /// of being refused. So the held queue does not stand against the body.
    pub(crate) fn write_room(&self, stream: u64, flushed: u64, queue_len: u64) -> u64 {
        let Some(credit) = self.credit.as_ref() else {
            return 0;
        };
        // A head held back for its uncovered sealed values (`head_open`) is not a queue the body waits
        // behind: the first payload part or the end of that stream is what refuses it (rule L9), so it must be
        // able to arrive. The held head of that same stream is the only queue that is looked past.
        let held = self
            .at(stream)
            .is_some_and(|at| !self.lanes[at].slots.covered());
        let (flushed, queue_len) = if held { (0, 0) } else { (flushed, queue_len) };
        let stream_unsent = self
            .ledger
            .last_end(stream)
            .map_or(0, |end| end.saturating_sub(flushed).min(queue_len));
        let conn_unsent = if !credit.multiplexes() && self.head_open() {
            0
        } else {
            queue_len
        };
        credit.write_room(stream_unsent, conn_unsent)
    }

    /// The engine no longer needs to be able to send `stream` head again
    /// ([`super::redial::keeps_head`] turned false): its sealed values are wiped now.
    pub(crate) fn release_head(&mut self, stream: u64) {
        if let Some(at) = self.at(stream) {
            self.lanes[at].slots.wipe();
            self.lanes[at].released = true;
        }
    }

    /// How much of `stream` request the operating system accepted, as it stands.
    pub(crate) fn state_of(&self, stream: u64) -> State {
        self.ledger.state_of(stream)
    }

    /// How the attempt on `stream` ended, for [`super::redial::decide`], where the far end said so
    /// itself; `None` = the connection's own failure decides (`Connection`, `Deadline`, ...).
    pub(crate) fn ended_how(&self, stream: u64) -> Option<Ended> {
        let reset = self.lanes[self.at(stream)?].reset?;
        Some(if reset.not_processed() {
            Ended::NotProcessed
        } else {
            Ended::Connection
        })
    }

    /// The stream is over for the engine (its reader finished, or left): its slot is released.
    /// Returns the sealed values, rewound, when the request is to be sent again (`resend`), and
    /// the credit to give the transport for what the stream still owed.
    pub(crate) fn over(&mut self, stream: u64, resend: bool) -> (Option<Slots>, Option<u64>) {
        // Nobody reads the stream delivery verdict after this: its entry goes once it is final.
        self.ledger.leave(stream);
        let Some(at) = self.at(stream) else {
            return (None, None);
        };
        let mut sent = self.lanes.swap_remove(at);
        self.in_use.stream_over();
        let credit = self
            .credit
            .as_mut()
            .and_then(|credit| credit.over(&mut sent.credit));
        // A head whose values were already wiped cannot be sent again: it would go without them.
        let slots = if resend && !sent.released {
            sent.slots.rewind();
            Some(sent.slots)
        } else {
            sent.slots.wipe();
            None
        };
        (slots, credit)
    }

    /// The verdict of `stream` message, read by its owner: the delivery entry is released.
    pub(crate) fn take_verdict(&mut self, stream: u64) -> Option<Delivery> {
        self.ledger.take(stream)
    }

    /// The connection failed: every open message's verdict is frozen as the socket's progress stands and
    /// the connection takes no more lanes. The sealed values stay in their slots for the exchanges that
    /// may send their request again ([`Self::over`]); [`Self::gone`] wipes what is left when the connection
    /// is dropped.
    pub(crate) fn failed(&mut self, reason: Reason) {
        self.ledger.gone(reason);
        self.in_use.gone();
    }

    /// The connection is gone: every open message's verdict is frozen, every sealed value wiped.
    pub(crate) fn gone(&mut self, reason: Reason) {
        self.ledger.gone(reason);
        self.in_use.gone();
        for sent in &mut self.lanes {
            sent.slots.wipe();
            sent.released = true;
        }
        self.offered = None;
    }

    /// The transport broke a rule: as [`Self::gone`], recorded `transport_fault`.
    pub(crate) fn faulted(&mut self) {
        self.ledger.faulted();
        self.in_use.gone();
        for sent in &mut self.lanes {
            sent.slots.wipe();
            sent.released = true;
        }
        self.offered = None;
    }

    /// What the connection has said about taking lanes ([`super::lend::choose`] reads it).
    pub(crate) const fn in_use(&self) -> InUse {
        self.in_use
    }

    /// The session's credit, once `begin` answered.
    #[cfg(test)]
    pub(crate) const fn credit(&self) -> Option<&Credit> {
        self.credit.as_ref()
    }

    /// Hand-over on UPGRADE: `stream` delivery entry becomes stream 1 of the adopting session,
    /// open from that session's `begin`. The delivery ledger and its counters are not reset.
    ///
    /// THE ONE GRAMMAR OF AN ADOPTED SESSION. `SESSION` is stated exactly once per `begin` answer,
    /// by every session, one begun with CONN_UPGRADED included (the contract's rule for both
    /// roles; the session's own grammar check refuses a `begin` answer without it). The HTTP
    /// session that answered UPGRADE is over when the adopting transport's `begin` returns, and
    /// its statement goes with it: what this driver held against that session's windows is
    /// dropped (the adopting session never handed those bytes up and can be given no credit for
    /// them), and the adopting session's own `SESSION` is taken, once. A second one is refused
    /// as it is for any session, and until the first arrives nothing else of the session is.
    pub(crate) fn adopt(&mut self, stream: u64) {
        self.ledger.adopt(stream);
        if let Some(at) = self.at(stream) {
            self.lanes[at].id = 1;
        }
        for sent in &mut self.lanes {
            sent.credit = StreamCredit::default();
        }
        self.credit = None;
        self.adopted = true;
    }
}

/// THE REFERENCE TRANSPORT, CLIENT ROLE: a stand-in that answers as transport 1.0 says a correct
/// HTTP/1.1-shaped or multiplexing transport answers, so the driver is proven with no plugin. The
/// boundary tests of the real transport (`wire`'s reference fixture) replace these scripts with
/// the fixture's decoded answers and keep every assertion.
#[cfg(test)]
pub(crate) mod reference {
    use super::super::records::{
        Session, WireEnd, WirePart, WireSealed, END_FLUSH, S_MULTIPLEX, WIRE_CONTROL,
    };
    use super::*;

    /// A scripted answer: its items and the bytes of each part.
    #[derive(Default)]
    pub(crate) struct Script {
        pub(crate) items: Vec<Out>,
        pub(crate) tails: Vec<Vec<u8>>,
    }

    impl Script {
        pub(crate) fn item(mut self, item: Out) -> Self {
            self.items.push(item);
            self.tails.push(Vec::new());
            self
        }

        pub(crate) fn part(mut self, stream: u64, class: u32, bytes: &[u8]) -> Self {
            self.items.push(Out::Part {
                part: WirePart {
                    stream,
                    class,
                    _r: 0,
                },
                len: bytes.len() as u32,
            });
            self.tails.push(bytes.to_vec());
            self
        }

        pub(crate) fn sealed(self, stream: u64, slot: u32, offset: u32, len: u32) -> Self {
            self.item(Out::Sealed(WireSealed {
                stream,
                slot,
                offset,
                len,
                _r: 0,
            }))
        }

        pub(crate) fn end(self, stream: u64, how: u32, arg: u32) -> Self {
            self.item(Out::End(WireEnd { stream, how, arg }))
        }
    }

    /// `begin`'s answer.
    pub(crate) fn begin(multiplex: bool) -> Script {
        Script::default().item(Out::Session(Session {
            flags: if multiplex { S_MULTIPLEX } else { 0 },
            stream_window: if multiplex { 1 << 20 } else { 0 },
            conn_window: if multiplex { 4 << 20 } else { 0 },
            _r: 0,
        }))
    }

    /// The answer to `emit(0, HEAD)` of a GET whose head seals one header value of `sealed_len`
    /// bytes: the stream opens, the head is control with the mark where the value goes.
    pub(crate) fn head(stream: u64, sealed_len: u32) -> Script {
        let script = Script::default().item(Out::Opened(stream)).part(
            stream,
            WIRE_CONTROL,
            b"GET /v1/models HTTP/1.1\r\nhost: api.example\r\n",
        );
        if sealed_len == 0 {
            script.part(stream, WIRE_CONTROL, b"\r\n")
        } else {
            script
                .part(stream, WIRE_CONTROL, b"x-api-key: ")
                .sealed(stream, 0, 0, sealed_len)
                .part(stream, WIRE_CONTROL, b"\r\n\r\n")
        }
    }

    /// The answer to `emit(stream, END)` of a request with no body.
    pub(crate) fn end(stream: u64) -> Script {
        Script::default().end(stream, END_FLUSH, super::super::records::END_NO_BODY)
    }

    /// A connection in the clear, straight to the target, with its queue.
    pub(crate) struct Conn {
        pub(crate) wire: Wire,
        pub(crate) dial: Dialling,
        pub(crate) out: SecureVec,
        pub(crate) flushed: u64,
    }

    impl Conn {
        pub(crate) fn new() -> Self {
            Self {
                wire: Wire::new(Role::Attempt),
                dial: Dialling::direct(false),
                out: SecureVec::new(),
                flushed: 0,
            }
        }

        pub(crate) fn answer(&mut self, script: &Script) -> Result<Outcome, Fault> {
            self.wire.answer(
                &script.items,
                |index| script.tails[index].as_slice(),
                None,
                &mut self.dial,
                &mut self.out,
                self.flushed,
            )
        }

        /// The socket takes `n` of the queued bytes.
        pub(crate) fn socket_takes(&mut self, n: usize) -> Vec<u8> {
            let taken = self.out.as_slice()[..n].to_vec();
            self.out.consume(n);
            self.flushed += n as u64;
            self.wire.accepted(self.flushed);
            taken
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::records::{StreamReset, END_FLUSH, RESET_NOT_PROCESSED, WIRE_CONTROL};
    use super::super::redial;
    use super::reference::{begin, end, head, Conn, Script};
    use super::*;

    const KEY: &[u8] = b"sk-live-0123456789abcdef";

    fn sealed_head() -> Slots {
        let mut fields = vec![
            ("x-api-key".to_owned(), KEY.to_vec()),
            ("busbar-sealed-fields".to_owned(), b"x-api-key".to_vec()),
        ];
        Slots::take_from(&mut fields).unwrap()
    }

    fn count(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .filter(|window| *window == needle)
            .count()
    }

    #[test]
    fn the_credential_reaches_the_upstream_once_in_its_place_and_no_metadata_does() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(sealed_head());
        let script = head(1, KEY.len() as u32);
        assert!(
            script.tails.iter().all(|bytes| count(bytes, KEY) == 0),
            "no byte the transport made holds the credential"
        );
        let outcome = conn.answer(&script).unwrap();
        assert_eq!(outcome.opened, Some(1));
        let wire = conn.out.as_slice().to_vec();
        assert_eq!(count(&wire, KEY), 1);
        assert!(wire.ends_with(b"x-api-key: sk-live-0123456789abcdef\r\n\r\n"));
        assert_eq!(count(&wire, b"busbar-sealed"), 0);
    }

    #[test]
    fn a_provider_keyed_by_a_query_pair_gets_its_key_in_the_request_target() {
        let mut fields = vec![(
            "busbar-sealed-query".to_owned(),
            b"key=AIzaSyExample".to_vec(),
        )];
        let slots = Slots::take_from(&mut fields).unwrap();
        assert!(fields.is_empty());
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(slots);
        let script = Script::default()
            .item(Out::Opened(1))
            .part(1, WIRE_CONTROL, b"POST /v1beta/models/x:generate?key=")
            .sealed(1, 0, 0, 13)
            .part(1, WIRE_CONTROL, b" HTTP/1.1\r\nhost: g.example\r\n\r\n");
        conn.answer(&script).unwrap();
        assert!(conn
            .out
            .as_slice()
            .starts_with(b"POST /v1beta/models/x:generate?key=AIzaSyExample HTTP/1.1\r\n"));
    }

    #[test]
    fn a_breach_writes_nothing_of_that_answer() {
        for (name, script) in [
            ("wrong slot", head(1, 24).sealed(1, 1, 0, 1)),
            (
                "gap",
                Script::default()
                    .item(Out::Opened(1))
                    .part(1, WIRE_CONTROL, b"x-api-key: ")
                    .sealed(1, 0, 4, 20),
            ),
            (
                "short total then the end",
                Script::default()
                    .item(Out::Opened(1))
                    .part(1, WIRE_CONTROL, b"x-api-key: ")
                    .sealed(1, 0, 0, 23)
                    .end(1, END_FLUSH, 0),
            ),
            ("twice", head(1, 24).sealed(1, 0, 0, 24)),
            (
                "uncovered before payload",
                Script::default().item(Out::Opened(1)).part(
                    1,
                    super::super::records::WIRE_PAYLOAD,
                    b"{}",
                ),
            ),
        ] {
            let mut conn = Conn::new();
            conn.answer(&begin(false)).unwrap();
            conn.wire.offer(sealed_head());
            let fault = conn.answer(&script).unwrap_err();
            assert!(fault.charged(), "{name}: {fault:?}");
            assert!(conn.out.is_empty(), "{name}: nothing is written");
            conn.wire.faulted();
            assert_eq!(
                conn.wire.take_verdict(1).and_then(|d| d.reason),
                Some(Reason::TransportFault),
                "{name}"
            );
        }
    }

    #[test]
    fn a_head_spilled_into_the_next_answer_is_covered_there() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(sealed_head());
        let first = Script::default()
            .item(Out::Opened(1))
            .part(1, WIRE_CONTROL, b"\x00\x00\x10\x01\x04")
            .sealed(1, 0, 0, 10);
        conn.answer(&first).unwrap();
        // A CONTINUATION frame head between the two runs of the value.
        let second = Script::default()
            .part(1, WIRE_CONTROL, b"\x00\x00\x0e\x09\x04")
            .sealed(1, 0, 10, 14);
        conn.answer(&second).unwrap();
        assert_eq!(
            count(conn.out.as_slice(), KEY),
            0,
            "split by the frame head"
        );
        assert!(conn.out.as_slice().ends_with(&KEY[10..]));
        conn.wire.emitting_end(1);
        conn.answer(&end(1)).unwrap();
    }

    #[test]
    fn busy_gives_the_values_back_for_another_connection() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(sealed_head());
        let outcome = conn.answer(&Script::default().item(Out::Busy)).unwrap();
        assert!(conn.out.is_empty() && outcome.opened.is_none());
        assert!(!conn.wire.in_use().takes_a_stream());
        let mut other = Conn::new();
        other.answer(&begin(true)).unwrap();
        other.wire.offer(outcome.busy.unwrap());
        other.answer(&head(1, 24)).unwrap();
        assert_eq!(count(other.out.as_slice(), KEY), 1);
    }

    #[test]
    fn a_kept_connection_closed_before_any_byte_is_sent_again() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(sealed_head());
        conn.answer(&head(1, 24)).unwrap();
        // The far end had closed: the socket takes nothing.
        let sent = conn.wire.state_of(1);
        assert_eq!(sent, State::None);
        let decision = redial::decide(sent, redial::Ended::Connection, true, false);
        assert!(decision.resend && !decision.charge);
        let (slots, _) = conn.wire.over(1, decision.resend);
        conn.wire.gone(Reason::CallerGone);
        let mut fresh = Conn::new();
        fresh.answer(&begin(false)).unwrap();
        fresh.wire.offer(slots.unwrap());
        fresh.answer(&head(1, 24)).unwrap();
        assert_eq!(count(fresh.out.as_slice(), KEY), 1);
    }

    #[test]
    fn closed_after_the_head_was_accepted_is_not_sent_again() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        conn.socket_takes(10);
        let sent = conn.wire.state_of(1);
        assert_eq!(sent, State::Part);
        let decision = redial::decide(sent, redial::Ended::Connection, true, false);
        assert!(!decision.resend && decision.charge);
        assert_eq!(decision.record, redial::Recorded::Failed(State::Part));
    }

    #[test]
    fn two_requests_on_one_connection_only_the_unsent_one_is_sent_again() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        let first_len = conn.out.len();
        conn.wire.offer(Slots::default());
        conn.answer(&head(3, 0)).unwrap();
        conn.socket_takes(first_len);
        let (one, three) = (conn.wire.state_of(1), conn.wire.state_of(3));
        assert_eq!((one, three), (State::Part, State::None));
        assert!(!redial::decide(one, redial::Ended::Connection, true, false).resend);
        assert!(redial::decide(three, redial::Ended::Connection, true, false).resend);
    }

    #[test]
    fn a_stream_refused_unprocessed_is_sent_again_once_and_recorded() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        conn.wire.emitting_end(1);
        conn.answer(&end(1)).unwrap();
        let queued = conn.out.len();
        conn.socket_takes(queued);
        assert_eq!(conn.wire.state_of(1), State::Whole);
        let reset = Script::default().item(Out::Reset(StreamReset {
            stream: 1,
            code: 7,
            flags: RESET_NOT_PROCESSED,
        }));
        conn.answer(&reset).unwrap();
        let how = conn.wire.ended_how(1).unwrap();
        let decision = redial::decide(State::Whole, how, true, false);
        assert!(decision.resend && !decision.charge);
        assert_eq!(
            decision.record,
            redial::Recorded::RefusedUnprocessed(State::Whole)
        );
    }

    #[test]
    fn a_whole_request_has_a_whole_verdict_with_its_body_bytes() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        conn.wire.emitting_body(1, 2);
        conn.answer(&Script::default().part(1, super::super::records::WIRE_PAYLOAD, b"{}"))
            .unwrap();
        conn.wire.emitting_end(1);
        conn.answer(&Script::default().end(1, END_FLUSH, 0))
            .unwrap();
        assert_eq!(conn.wire.take_verdict(1), None);
        let queued = conn.out.len();
        conn.socket_takes(queued);
        assert_eq!(
            conn.wire.take_verdict(1),
            Some(Delivery {
                state: State::Whole,
                reason: None,
                body_bytes: 2
            })
        );
    }

    #[test]
    fn a_session_must_be_stated_before_any_stream() {
        let mut conn = Conn::new();
        conn.wire.offer(Slots::default());
        assert_eq!(
            conn.answer(&head(1, 0)).unwrap_err(),
            Fault::Order("STREAM_OPENED before SESSION")
        );
    }

    #[test]
    fn inbound_body_is_held_to_the_stated_window_and_credit_reopens_it() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        let body = |len| Script::default().item(Out::Body { stream: 1, len });
        conn.answer(&body(1 << 20)).unwrap();
        assert_eq!(
            conn.answer(&body(1)).unwrap_err(),
            Fault::Window(Overrun::Stream)
        );
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        conn.answer(&body(1 << 20)).unwrap();
        assert_eq!(conn.wire.taken(1, 1 << 20), Some(1 << 20));
        conn.answer(&body(1 << 20)).unwrap();
    }

    #[test]
    fn releasing_the_head_wipes_its_values_and_it_is_not_sent_again() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(sealed_head());
        conn.answer(&head(1, 24)).unwrap();
        conn.wire.release_head(1);
        let (slots, _) = conn.wire.over(1, true);
        assert!(slots.is_none(), "nothing is left to send again");
    }

    #[test]
    fn bytes_no_answer_carries_are_not_counted_as_a_requests_own() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        // A handshake's bytes were queued and taken before the first request.
        conn.out.extend(&[0_u8; 300]).unwrap();
        conn.socket_takes(300);
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        assert_eq!(
            conn.wire.state_of(1),
            State::None,
            "the socket took the handshake, nothing of the request"
        );
        conn.socket_takes(1);
        assert_eq!(conn.wire.state_of(1), State::Part);
    }

    #[test]
    fn a_failed_connection_keeps_the_sealed_values_for_the_request_that_is_sent_again() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(sealed_head());
        conn.answer(&head(1, 24)).unwrap();
        conn.wire.failed(Reason::CallerGone);
        assert_eq!(conn.wire.state_of(1), State::None);
        let (slots, _) = conn.wire.over(1, true);
        let mut fresh = Conn::new();
        fresh.answer(&begin(false)).unwrap();
        fresh.wire.offer(slots.expect("kept through the failure"));
        fresh.answer(&head(1, 24)).unwrap();
        assert_eq!(count(fresh.out.as_slice(), KEY), 1);
    }

    #[test]
    fn a_head_whose_values_were_wiped_is_never_offered_again() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(sealed_head());
        conn.answer(&head(1, 24)).unwrap();
        conn.wire.faulted();
        assert!(
            conn.wire.over(1, true).0.is_none(),
            "it would go without its credential"
        );
    }

    #[test]
    fn a_late_body_piece_of_a_stream_the_engine_left_faults_nobody() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(3, 0)).unwrap();
        // The caller of stream 1 left; the far end's data for it was already on its way.
        conn.wire.stopping(1, Reason::Cancelled);
        let _ = conn.wire.over(1, false);
        let late = Script::default().item(Out::Body {
            stream: 1,
            len: 4096,
        });
        let outcome = conn.answer(&late).unwrap();
        // It is held by nobody, and its credit is owed at once: the connection window the far end
        // spent on it is given back.
        assert_eq!(outcome.left.as_slice(), [(1, 4096)]);
        // Stream 3 is untouched and still takes its own body.
        conn.answer(&Script::default().item(Out::Body {
            stream: 3,
            len: 4096,
        }))
        .unwrap();
        assert_eq!(
            conn.wire.credit().map(|credit| credit.outstanding()),
            Some(4096)
        );
    }

    /// The transport design's credit rule: every inbound body byte is credited, the tail of a
    /// stream the engine has left included. A far end that keeps sending on a left stream is
    /// given all of it back, so the connection's window never shrinks behind cancelled requests.
    #[test]
    fn every_byte_of_a_left_streams_tail_is_credited_and_the_connection_window_stays_open() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        // The reader held some of the stream when it left: that is credited as the stream goes.
        let body = |stream, len| Script::default().item(Out::Body { stream, len });
        conn.answer(&body(1, 1000)).unwrap();
        conn.wire.stopping(1, Reason::Cancelled);
        let (_, at_leaving) = conn.wire.over(1, false);
        assert_eq!(at_leaving, Some(1000));
        // Far more than the connection window (4 MiB) arrives for it afterwards, in pieces; two
        // pieces in one answer are one credit for the stream. Each answer's bytes are owed in full.
        let mut credited = 0_u64;
        for _ in 0..64 {
            let two = Script::default()
                .item(Out::Body {
                    stream: 1,
                    len: 1 << 16,
                })
                .item(Out::Body {
                    stream: 1,
                    len: 1 << 16,
                });
            let outcome = conn.answer(&two).unwrap();
            assert_eq!(outcome.left.as_slice(), [(1, 2 << 16)]);
            credited += outcome.left[0].1;
        }
        assert_eq!(credited, 8 << 20, "every byte of the tail");
        assert_eq!(
            conn.wire.credit().map(|credit| credit.outstanding()),
            Some(0),
            "nothing of a left stream stands against the engine's windows"
        );
        // Another request on the connection still has its whole window.
        conn.wire.offer(Slots::default());
        conn.answer(&head(3, 0)).unwrap();
        assert!(conn.answer(&body(3, 1 << 20)).unwrap().left.is_empty());
    }

    /// A session with one stream is given no credit at all: the engine stops reading its socket.
    #[test]
    fn a_session_that_does_not_multiplex_is_owed_no_credit_for_a_left_stream() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        let _ = conn.wire.over(1, false);
        let late = Script::default().item(Out::Body {
            stream: 1,
            len: 4096,
        });
        assert!(conn.answer(&late).unwrap().left.is_empty());
    }

    #[test]
    fn a_part_for_a_stream_the_engine_left_is_still_a_breach() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        conn.wire.emitting_end(1);
        conn.answer(&end(1)).unwrap();
        assert_eq!(
            conn.answer(&Script::default().part(1, WIRE_CONTROL, b"x"))
                .unwrap_err(),
            Fault::Output(crate::outbound::delivery::Breach::L4)
        );
    }

    /// A kept connection carries request after request: the delivery entry of each one goes when
    /// the engine is done with its stream and its verdict is final, so the ledger holds only what
    /// is in flight (no growth per request, no longer search per request).
    #[test]
    fn a_kept_connection_holds_no_delivery_entry_for_a_finished_request() {
        let mut conn = Conn::new();
        conn.answer(&begin(false)).unwrap();
        for stream in 1..=64 {
            conn.wire.offer(Slots::default());
            conn.answer(&head(stream, 0)).unwrap();
            conn.wire.emitting_end(stream);
            conn.answer(&end(stream)).unwrap();
            let queued = conn.out.len();
            let _ = conn.socket_takes(queued);
            assert_eq!(conn.wire.state_of(stream), State::Whole);
            let _ = conn.wire.over(stream, false);
            assert_eq!(conn.wire.ledger.open_lanes(), 0, "request {stream}");
        }
    }

    /// A stream the engine left before its verdict was final keeps its entry (a late part of it is
    /// still judged) until the verdict freezes; then it goes.
    #[test]
    fn a_left_streams_entry_goes_once_its_verdict_is_final() {
        let mut conn = Conn::new();
        conn.answer(&begin(true)).unwrap();
        conn.wire.offer(Slots::default());
        conn.answer(&head(1, 0)).unwrap();
        conn.wire.stopping(1, Reason::Cancelled);
        let _ = conn.wire.over(1, false);
        assert_eq!(conn.wire.ledger.open_lanes(), 1, "not final yet");
        conn.wire.failed(Reason::CallerGone);
        assert_eq!(conn.wire.ledger.open_lanes(), 0, "final: released");
    }

    // ---- hand-over on UPGRADE: the adopting session's SESSION -----------------------------------

    const SWITCHING: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";

    /// An accepted connection's HTTP session at the moment it answers UPGRADE to the 101 of the
    /// request on `stream`: it stated its SESSION in its `begin` answer, announced the stream, and
    /// wrote nothing of the 101 (the adopting transport writes it).
    fn upgrading(stream: u64, multiplex: bool) -> Conn {
        let mut conn = Conn::new();
        conn.wire = Wire::new(Role::Answer);
        conn.answer(&begin(multiplex)).unwrap();
        conn.wire.announced(stream).unwrap();
        conn
    }

    /// The adopting transport's `begin` answer: its SESSION (exactly one per `begin` answer, a
    /// session begun with CONN_UPGRADED included), then the 101 as a control part on stream 1.
    fn opening() -> Script {
        begin(false).part(1, WIRE_CONTROL, SWITCHING)
    }

    /// The known wrong behaviour: the connection's driver moves whole into the adopting session
    /// with the HTTP session's SESSION still standing, so the adopting session's own was refused
    /// as `a second SESSION` and every hand-over faulted right after the 101 was decided.
    #[test]
    fn an_adopted_sessions_opening_record_is_accepted_exactly_once() {
        let mut conn = upgrading(1, false);
        conn.wire.adopt(1);
        let outcome = conn
            .answer(&opening())
            .expect("the adopting session states its own SESSION");
        assert!(outcome.wrote);
        assert_eq!(
            conn.out.as_slice(),
            SWITCHING,
            "the 101 is the adopting transport's, on stream 1"
        );
        // Exactly once: the adopting session is a session like any other from here on.
        assert_eq!(
            conn.answer(&begin(false)).unwrap_err(),
            Fault::Order("a second SESSION")
        );
    }

    #[test]
    fn an_adopted_session_that_states_its_session_twice_in_its_opening_answer_writes_nothing() {
        let mut conn = upgrading(1, false);
        conn.wire.adopt(1);
        let twice = begin(false)
            .item(begin(false).items[0])
            .part(1, WIRE_CONTROL, SWITCHING);
        assert_eq!(
            conn.answer(&twice).unwrap_err(),
            Fault::Order("a second SESSION")
        );
        assert!(conn.out.is_empty(), "no 101 of a session that broke a rule");
    }

    /// The refusal the hand-over must not weaken: a session that was not adopted states SESSION
    /// once, and a hand-over arms exactly one more, for the one adopting session.
    #[test]
    fn a_real_second_session_is_still_refused() {
        // No hand-over: the second SESSION of one session.
        let mut conn = upgrading(1, false);
        assert_eq!(
            conn.answer(&opening()).unwrap_err(),
            Fault::Order("a second SESSION")
        );
        assert!(conn.out.is_empty());
        // The dialled role is not touched by any of this.
        let mut dialled = Conn::new();
        dialled.answer(&begin(true)).unwrap();
        assert_eq!(
            dialled.answer(&begin(true)).unwrap_err(),
            Fault::Order("a second SESSION")
        );
    }

    /// Until the adopting session has stated its SESSION nothing else of it is taken: the HTTP
    /// session's statement does not stand in for it.
    #[test]
    fn an_adopted_session_states_its_session_before_anything_else() {
        let mut conn = upgrading(1, false);
        conn.wire.adopt(1);
        assert_eq!(
            conn.answer(&Script::default().item(Out::Body { stream: 1, len: 5 }))
                .unwrap_err(),
            Fault::Order("STREAM_BODY before SESSION")
        );
    }

    /// An upgraded session is one answer on stream 1 (delivery evidence E.5): it carries one
    /// stream, so a SESSION that states it carries several is refused, 101 unwritten.
    #[test]
    fn an_adopted_session_that_states_it_multiplexes_is_refused() {
        let mut conn = upgrading(1, false);
        conn.wire.adopt(1);
        let several = begin(true).part(1, WIRE_CONTROL, SWITCHING);
        assert_eq!(
            conn.answer(&several).unwrap_err(),
            Fault::Order("an adopted SESSION carries one stream")
        );
        assert!(conn.out.is_empty());
    }

    /// What the HTTP session held against its own windows is not carried into the adopting
    /// session's: the upgraded stream is open in it from `begin`, holding nothing, and the
    /// adopting session's accounting starts at its own SESSION.
    #[test]
    fn the_adopted_stream_is_open_from_begin_and_owes_nothing_of_the_http_sessions() {
        let mut conn = upgrading(1, true);
        // Bytes the HTTP session handed up for the request and nobody took.
        conn.answer(&Script::default().item(Out::Body {
            stream: 1,
            len: 4096,
        }))
        .unwrap();
        assert_eq!(conn.wire.credit().map(Credit::outstanding), Some(4096));
        conn.wire.adopt(1);
        assert!(
            conn.wire.credit().is_none(),
            "no session is stated between the hand-over and the adopting SESSION"
        );
        conn.answer(&opening()).unwrap();
        assert_eq!(conn.wire.credit().map(Credit::outstanding), Some(0));
        assert_eq!(conn.wire.in_use().lanes(), 1, "stream 1 is open from begin");
        assert!(
            !conn.wire.in_use().takes_a_stream(),
            "and it is the session's one stream"
        );
        // The caller's first message is the adopted session's own inbound body, and its reader
        // taking it leaves nothing standing (no count of the HTTP session's is subtracted).
        conn.answer(&Script::default().item(Out::Body { stream: 1, len: 5 }))
            .unwrap();
        assert!(!conn.wire.reads_socket());
        assert_eq!(conn.wire.taken(1, 5), None);
        assert!(conn.wire.reads_socket());
        // The session ends with the transport's close on stream 1.
        conn.wire.emitting_end(1);
        conn.answer(
            &Script::default()
                .part(1, WIRE_CONTROL, b"\x88\x00")
                .end(1, END_FLUSH, 0),
        )
        .unwrap();
        let queued = conn.out.len();
        conn.socket_takes(queued);
        assert_eq!(
            conn.wire.take_verdict(1).map(|delivery| delivery.state),
            Some(State::Whole)
        );
    }

    /// An upgrade on a stream that is not 1 (a later request of a kept connection): the entry and
    /// the slot are renamed together, so the adopting session's parts name a stream that is open.
    #[test]
    fn a_later_requests_stream_is_renamed_to_stream_one_for_the_adopting_session() {
        let mut conn = upgrading(5, false);
        conn.wire.adopt(5);
        conn.answer(&opening()).unwrap();
        assert_eq!(conn.out.as_slice(), SWITCHING);
        assert_eq!(
            conn.answer(&Script::default().part(5, WIRE_CONTROL, b"x"))
                .unwrap_err(),
            Fault::Output(crate::outbound::delivery::Breach::L2),
            "the HTTP session's number names nothing any more"
        );
    }
}

/// [`Wire::check`]: the accepted side's answer, checked and placed in the delivery ledger with no
/// queue of the driver's. Every byte the connection is given is read from where the session holds
/// it, which is charged to the connection's storage account; the driver adds no copy of its own.
#[cfg(test)]
mod wire_check {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};

    use super::super::records::{
        PartStated as _, Session, SessionStated as _, WireEnd, WirePart, END_FLUSH,
    };
    use super::*;

    /// A storage account that counts what it holds: the bytes charged to the connection.
    #[derive(Default)]
    struct Counted(AtomicUsize);

    impl StorageAccount for Counted {
        fn try_reserve(&self, bytes: usize) -> Result<(), StorageDenied> {
            self.0.fetch_add(bytes, Ordering::SeqCst);
            Ok(())
        }

        fn release(&self, bytes: usize) {
            self.0.fetch_sub(bytes, Ordering::SeqCst);
        }
    }

    const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n";
    const BODY: &[u8] = b"body";

    /// The session's output buffer as the session holds it: the answer's bytes in one wiped block,
    /// its whole capacity charged before it was made.
    struct Held {
        bytes: SecureVec,
        _credit: busbar_contract::storage::StorageCredit,
    }

    fn held(source: &StorageSource) -> Held {
        let len = HEAD.len() + BODY.len();
        let credit = source.try_reserve(len).unwrap();
        let mut bytes = SecureVec::with_capacity(len).unwrap();
        assert!(
            bytes.capacity() <= credit.len(),
            "the block is charged whole"
        );
        bytes.extend(HEAD).unwrap();
        bytes.extend(BODY).unwrap();
        Held {
            bytes,
            _credit: credit,
        }
    }

    /// An accepted connection whose session is stated, one stream announced, and the engine's
    /// four-byte body and end asked of it.
    fn accepted() -> Wire {
        let mut wire = Wire::new(Role::Answer);
        wire.check(
            &[Out::Session(Session::stated(false, 0, 0))],
            |_| &[][..],
            0,
        )
        .unwrap();
        wire.announced(1).unwrap();
        wire.emitting_body(1, BODY.len() as u64);
        wire.emitting_end(1);
        wire
    }

    fn items() -> [Out; 3] {
        [
            Out::Part {
                part: WirePart::stated(1, false),
                len: HEAD.len() as u32,
            },
            Out::Part {
                part: WirePart::stated(1, true),
                len: BODY.len() as u32,
            },
            Out::End(WireEnd {
                stream: 1,
                how: END_FLUSH,
                arg: 0,
            }),
        ]
    }

    /// The bytes of `WIRE_PART` `index` of [`items`], where the session holds them.
    fn tail(held: &Held, index: usize) -> &[u8] {
        let all = held.bytes.as_slice();
        match index {
            0 => &all[..HEAD.len()],
            1 => &all[HEAD.len()..],
            _ => &[],
        }
    }

    #[test]
    fn wire_check_every_answer_byte_the_connection_is_given_is_a_charged_byte() {
        let account = Arc::new(Counted::default());
        let source = StorageSource::new(account.clone());
        let held = held(&source);
        let charged = account.0.load(Ordering::SeqCst);
        assert_eq!(charged, HEAD.len() + BODY.len());

        let mut wire = accepted();
        let checked = wire.check(&items(), |index| tail(&held, index), 0).unwrap();
        assert!(checked.outcome.wrote);
        assert_eq!(checked.bytes(), (HEAD.len() + BODY.len()) as u64);

        // The bytes the connection is given, in order: every one of them is a byte of the charged
        // block, none a copy the driver made, and checking charged nothing more.
        let block = held.bytes.as_slice().as_ptr_range();
        let given = wire.written(&checked, |index| tail(&held, index));
        let mut charged_given = 0;
        for piece in &given {
            let range = piece.as_ptr_range();
            assert!(
                block.start <= range.start && range.end <= block.end,
                "a byte the connection is given lies outside the charged block"
            );
            charged_given += piece.len();
        }
        assert_eq!(charged_given as u64, checked.bytes());
        assert_eq!(given.concat(), [HEAD, BODY].concat());
        // The writer is done with the pieces (they borrow the driver's slots).
        drop(given);
        assert_eq!(
            account.0.load(Ordering::SeqCst),
            charged,
            "the check holds no answer byte of its own"
        );

        // The ledger stands where a queue would have put the run: half taken is not whole, all taken
        // and flushed is, with the body counted.
        wire.accepted(HEAD.len() as u64);
        assert_eq!(wire.state_of(1), State::None);
        wire.accepted(checked.bytes());
        let verdict = wire.take_verdict(1).unwrap();
        assert_eq!(verdict.state, State::Whole);
        assert_eq!(verdict.body_bytes, BODY.len() as u64);
    }

    /// The check places the run exactly where [`Wire::answer`] queues it: the same verdicts, read
    /// from the same socket counts.
    #[test]
    fn wire_check_places_the_run_where_the_queue_would() {
        let account = Arc::new(Counted::default());
        let held = held(&StorageSource::new(account));
        for taken in 0..=(HEAD.len() + BODY.len()) as u64 {
            let mut checking = accepted();
            let checked = checking
                .check(&items(), |index| tail(&held, index), 0)
                .unwrap();
            let mut queueing = Wire::new(Role::Answer);
            let mut out = SecureVec::new();
            let mut dial = Dialling::direct(false);
            queueing
                .answer(
                    &[Out::Session(Session::stated(false, 0, 0))],
                    |_| &[][..],
                    None,
                    &mut dial,
                    &mut out,
                    0,
                )
                .unwrap();
            queueing.announced(1).unwrap();
            queueing.emitting_body(1, BODY.len() as u64);
            queueing.emitting_end(1);
            queueing
                .answer(
                    &items(),
                    |index| tail(&held, index),
                    None,
                    &mut dial,
                    &mut out,
                    0,
                )
                .unwrap();
            assert_eq!(out.len() as u64, checked.bytes());
            checking.accepted(taken);
            queueing.accepted(taken);
            assert_eq!(checking.state_of(1), queueing.state_of(1), "{taken}");
            checking.reached(taken);
            queueing.reached(taken);
            checking.gone(Reason::CallerGone);
            queueing.gone(Reason::CallerGone);
            assert_eq!(
                checking.take_verdict(1).map(|d| (d.state, d.reason)),
                queueing.take_verdict(1).map(|d| (d.state, d.reason)),
                "{taken}"
            );
        }
    }

    /// A breach is refused before anything is placed: there is no run to give the connection.
    #[test]
    fn wire_check_a_breach_gives_the_connection_nothing() {
        let account = Arc::new(Counted::default());
        let held = held(&StorageSource::new(account));
        let mut wire = Wire::new(Role::Answer);
        wire.check(
            &[Out::Session(Session::stated(false, 0, 0))],
            |_| &[][..],
            0,
        )
        .unwrap();
        wire.announced(1).unwrap();
        // The engine asked for no end: an end mark is L5, the whole answer refused.
        let fault = wire
            .check(&items(), |index| tail(&held, index), 0)
            .unwrap_err();
        assert!(fault.charged());
        assert_eq!(fault, Fault::Output(super::super::delivery::Breach::L5));
        wire.faulted();
        assert_eq!(
            wire.take_verdict(1).and_then(|d| d.reason),
            Some(Reason::TransportFault)
        );
    }
}
