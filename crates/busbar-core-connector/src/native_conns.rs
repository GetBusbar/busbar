// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONNECTION TABLE'S SECOND KIND OF ENTRY: an exchange dialled natively (dial decision v2, deletion plan step
//! E2, half B; the seam `E2-SEAM.md` revision 2). The connection is a [`NativeConnection`] framed by the admitted
//! MIN-3 transport instance the root assigned the destination's carrier ([`Connector::carry_natively`]); nothing
//! here names the old framer interface.
//!
//! - A need whose scheme no old entry serves and core's scheme table dials is held as a [`NativeNeed`].
//! - Its open locates the target by the scheme table, holds it to the need's egress class, its trust and its sealed
//!   anchors exactly as a framed open is held, judges the address, and dials (or is lent an idle connection to the
//!   same key). The whole request (head and body) is handed to the connection; it is sent as the connection can.
//! - Its reads hand the connection's pieces up unchanged.
//! - Its close keeps the connection for the next exchange to the same key when the answer was read to its end and
//!   the connection is [`NativeConnection::reusable`]; otherwise it resets an unfinished stream and closes.
//!
//! MEMORY: nothing is made for an entry before its open; the entry keeps the request's head (wiped when sent) and
//! the body the opener lent (a shared reference, never a copy); it keeps no read buffer: every piece goes straight
//! from the connection into the caller's buffer. Reuse of an idle connection is HTTP keep-alive, bounded by the
//! deployment's idle-connections-per-host limit (connections kept per key) and its idle timeout
//! (how long one is kept), the same posture the framed reuse set holds ([`crate::reuse::ReusePosture`]). An idle
//! connection holds its socket, its TLS state and its framer's session: no stream, nothing queued.
//!
//! LOCKS: no plugin code runs under a host lock. An entry's exchange is taken out of its slot for the call and put
//! back after it (a second caller in the meantime is told Pending and woken when it is back).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use busbar_contract::conn::{ConnCause, ConnError, NeedRefusal, Piece, PieceKind};
use busbar_contract::storage::StorageSource;
use foldhash::{HashMap, HashMapExt as _};

use super::native_dial::{
    stage, Located, NativeCarrier, NativeConnection, NativeDial, NativeFailure, NativeHead,
};
use super::reuse::{ReuseKey, ReusePosture};
use super::{class_admits, Answer, Within};

// The open through the operator's proxy (the two judgements, the tunnelled dial).
#[path = "native_conns/route.rs"]
mod route;
// Sending a request again, from the evidence of what was sent of it.
#[path = "native_conns/again.rs"]
mod again;
// Messages on a message-framing upstream.
#[path = "native_conns/messages.rs"]
mod messages;
// Many requests on one connection, owned by one core.
#[path = "native_conns/shared.rs"]
pub(crate) mod shared;
// The plaintext rule for a credential, both ways.
#[cfg(test)]
#[path = "native_conns/plaintext_loopback_tests.rs"]
mod plaintext_loopback_tests;
// An operator's addition published at a commit holds at the next exchange: a kept connection is not lent past it.
#[cfg(test)]
#[path = "native_conns/native_egress_guard_tests.rs"]
mod native_egress_guard;

/// One carrier's client head lines, each a (name, value), shared.
pub(crate) type ClientLines = Arc<[(Vec<u8>, Vec<u8>)]>;

/// What `Connector::anchors_for` answers: the anchors, the authority (handed back), and the
/// registration they are the registration's own under.
pub(crate) type HeldAnchors = (
    Option<Arc<crate::tls::client::Sealed>>,
    String,
    Option<Arc<str>>,
);

/// The carriers the root assigned at boot and the account every native dial's framer session is charged to.
pub(crate) struct Natives {
    /// The instance that serves each carrier number, looked up by that number.
    pub(crate) carriers: std::collections::BTreeMap<u32, NativeCarrier>,
    /// Each carrier's client head lines (its transport's `ROLE_CLIENT` defaults), as a head's
    /// defaults: keyed like `carriers`, made once when the carriers are set.
    pub(crate) client_lines: std::collections::BTreeMap<u32, ClientLines>,
    pub(crate) storage: StorageSource,
}

impl Natives {
    /// The instance that carries `carrier`, if the build assigned one.
    pub(crate) fn carrier(&self, carrier: u32) -> Option<&NativeCarrier> {
        self.carriers.get(&carrier)
    }

    /// The client head lines of the instance that carries `carrier`, shared.
    pub(crate) fn client_lines(&self, carrier: u32) -> Option<&ClientLines> {
        self.client_lines.get(&carrier)
    }
}

/// What the connector holds for one need served natively: what its opens are held to, made once at declare and
/// shared by every open (an `Arc`).
pub(crate) struct NativeNeed {
    pub(crate) egress_class: u32,
    /// The target the need's `target_from` resolved to; `None` = the opener names it.
    pub(crate) declared_target: Option<Arc<str>>,
    /// The need's own client config (its operator CA on top of the public roots), else the connector's.
    pub(crate) tls: Option<Arc<rustls::ClientConfig>>,
    pub(crate) tls_policy: Option<busbar_contract::transport::trust::EgressTrust>,
    /// The loopback addresses this declaration's credential has been admitted in clear to, each audited once
    /// ([`ClearAudited`]): a new declaration (a new configuration) starts with none.
    pub(crate) clear_audited: Arc<ClearAudited>,
}

/// How many loopback addresses one need's [`ClearAudited`] holds. Past it, a dial to an address not held is
/// audited on every dial, as before: the bound never costs a record.
const CLEAR_AUDITED_HELD: usize = 32;

/// THE ONCE-FLAG OF A CREDENTIAL IN CLEAR (designer 1B, V-40490-REUSE-KEY): that an instance sends its credential
/// in clear to a loopback address is decided once per configuration, so it is audited once per (instance, dialled
/// address) per declaration of the need, never per dial (a record per dial is a store write per served request).
/// Held with the need's native record, made at its declaration; read without a lock: a repeat dial loads one
/// snapshot, finds its address and writes nothing. The first dial to an address publishes the next snapshot by
/// compare-and-swap; of dials racing to the same new address exactly one publishes it, and only that one audits.
#[derive(Default)]
pub(crate) struct ClearAudited {
    held: arc_swap::ArcSwap<Vec<std::net::SocketAddr>>,
}

impl ClearAudited {
    /// Whether this dial to `addr` is the one to audit: the first to it under this declaration (or the set is
    /// full and does not hold it).
    fn first(&self, addr: std::net::SocketAddr) -> bool {
        {
            let held = self.held.load();
            if held.contains(&addr) {
                return false;
            }
            if held.len() >= CLEAR_AUDITED_HELD {
                return true;
            }
        }
        let before = self.held.rcu(|held| {
            if held.contains(&addr) || held.len() >= CLEAR_AUDITED_HELD {
                return Arc::clone(held);
            }
            let mut next = Vec::with_capacity(held.len() + 1);
            next.extend_from_slice(held);
            next.push(addr);
            Arc::new(next)
        });
        !before.contains(&addr)
    }
}

/// THE NEED BOOK: everything an open or a close reads about the needs it serves, in one snapshot read without a lock
/// ([`super::Connector::need_book`], an `ArcSwap`): each need's place in the table, its declared timeout and its native
/// record, each owner's core-held plaintext grant, and the deployment's reuse posture. Only the cold
/// path writes it (a declaration, a grant, a posture change, a retirement), one writer at a time, each change
/// published whole: an open sees the book before a change or after it, never half of one.
#[derive(Clone, Default)]
pub(crate) struct NeedBook {
    pub(crate) owners: HashMap<super::InstanceId, Arc<OwnerNeeds>>,
    pub(crate) posture: ReusePosture,
}

/// One owner's page of the [`NeedBook`]: its grants and its needs (shared between books until it changes).
#[derive(Clone, Default)]
pub(crate) struct OwnerNeeds {
    /// The owner's core-held `insecure_transport.accept` holds `plaintext`
    /// ([`busbar_contract::conn::DeclaredConns::accept_plaintext`], #297 option A).
    pub(crate) plaintext: bool,
    pub(crate) needs: HashMap<super::NeedId, NeedEntry>,
}

/// One need in the [`NeedBook`].
#[derive(Clone, Default)]
pub(crate) struct NeedEntry {
    /// Declared to the connection table ([`busbar_contract::conn::ConnSlab::declare`]): its opens may be held.
    pub(crate) table: bool,
    /// The declaration's own timeout (`0` = none declared).
    pub(crate) timeout_ms: u64,
    /// Its native record; `None` = no entry serves it (refused, or never declared outbound).
    pub(crate) native: Option<Arc<NativeNeed>>,
    /// What the need's declaration answered ([`busbar_contract::conn::DeclaredConns::declared`]); `None` = never
    /// declared through it (a need only placed in the table).
    pub(crate) answer: Option<Result<(), ConnError>>,
    /// THE NEED'S REFUSAL CELL ([`busbar_contract::conn::DeclaredConns::refusal`]): why its latest declaration or
    /// open failed before a line existed. Its own cell OUTSIDE the snapshotted book, shared by every book until the
    /// owner retires: an open keeps or lets go of a refusal without a lock and copies nothing of the book.
    pub(crate) refusal: Arc<arc_swap::ArcSwapOption<NeedRefusal>>,
}

impl NeedEntry {
    /// Keep `why` as the need's refusal (`None` lets the one held go): no lock, nothing of the book copied. A
    /// refusal equal to the one held is not stored again, so a run of opens failing alike (a flapping upstream)
    /// and a run succeeding both write nothing. Opens that race are ordered as they store: the last is kept.
    pub(crate) fn keep_refusal(&self, why: Option<NeedRefusal>) {
        let held = self.refusal.load();
        if held.as_deref() == why.as_ref() {
            return;
        }
        drop(held);
        self.refusal.store(why.map(Arc::new));
    }
}

impl NeedBook {
    /// `owner`'s page, where it holds anything.
    pub(crate) fn owner(&self, owner: super::InstanceId) -> Option<&OwnerNeeds> {
        self.owners.get(&owner).map(Arc::as_ref)
    }

    /// `owner`'s `need`, where the book holds it.
    pub(crate) fn need(&self, owner: super::InstanceId, need: super::NeedId) -> Option<&NeedEntry> {
        self.owner(owner)?.needs.get(&need)
    }
}

/// Where a target goes, as a need's entry locates it.
pub(crate) struct Placed {
    /// `host:port`, held inline (no allocation to place a target).
    pub(crate) authority: super::native_dial::Authority,
    pub(crate) secure: bool,
}

/// A dial whose judgement pended: everything the dial needs once the address is known.
#[derive(Clone)]
pub(crate) struct PendingDial {
    pub(crate) carrier: NativeCarrier,
    pub(crate) located: Located,
    pub(crate) tls: Option<Arc<rustls::ClientConfig>>,
    pub(crate) anchors: Option<Arc<crate::tls::client::Sealed>>,
    pub(crate) open_timeout: Duration,
    pub(crate) egress_class: u32,
    /// Plaintext is admitted to the destination (the opener's core-held acceptance, or an exact
    /// `advanced.tls.destinations` entry).
    pub(crate) plain: bool,
    pub(crate) within: Within,
    /// A credential rides this dial and the dial is not secured: the owner whose instance's own
    /// `insecure_transport` acceptance let it ([`loopback_clear`]). Such a dial is made only directly (never
    /// through the operator's proxy) and only when every address it would go to is loopback. With it, the need's
    /// [`ClearAudited`]: the admission is audited once per address under the declaration, not per dial.
    pub(crate) credential_in_clear: Option<(super::InstanceId, Arc<ClearAudited>)>,
    /// The trust `tls` was taken from (the connector's store as that selection loaded it, or the instance's
    /// own configuration), carried to the dial so its refused handshake's BUSBAR-5047 record names it. Set
    /// on the open's path that really dials and on its kept reopen ([`super::Connector::open_native`]); a
    /// lent connection never takes one.
    pub(crate) judge: crate::egress_audit::Judge,
}

/// THE PLAINTEXT RULE FOR A CREDENTIAL (`docs/configuration.md` "The plaintext rule": "Credentials are never
/// sent in clear to a host that is not loopback, whatever an entry says"; the outbound-guard
/// design, M12: "require_secure is never lifted toward a non-loopback host"). A credential crosses a connection
/// that is not secured only when its instance accepted plaintext AND the dial is judged, on the LOCATED
/// addresses and never on the name, to go to loopback alone: `addr` and every other address the dial may fall
/// back to. Loopback is 127.0.0.0/8, `::1` and an IPv4-mapped loopback; nothing else is (not link-local, not a
/// private address, not an IPv4-compatible `::127.x.y.z`).
pub(crate) fn loopback_clear(addr: std::net::SocketAddr, also: &[std::net::SocketAddr]) -> bool {
    std::iter::once(&addr)
        .chain(also)
        .all(|at| is_loopback(at.ip()))
}

/// Whether `ip` is a loopback address, by the credential rule's narrow reading ([`loopback_clear`]).
fn is_loopback(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// The audit action of a dial on which a credential was admitted in clear to loopback.
pub(crate) const CREDENTIAL_IN_CLEAR_ACTION: &str = "egress.credential_in_clear_admitted";

/// A CREDENTIAL ADMITTED IN CLEAR TO LOOPBACK: one audit record per (instance, dialled address) per declaration of
/// the need ([`ClearAudited`]), naming the instance and the address dialled (never the credential). Its outcome
/// is `degraded`: the dial runs below verified TLS, by the instance's own acceptance.
#[cold]
fn credential_in_clear_audited(
    owner: super::InstanceId,
    authority: &str,
    addr: std::net::SocketAddr,
) {
    // The host as a record may name it (`shown`: at most 256 characters), the address and the instance number.
    const RESOURCE_TEXT: usize =
        256 + super::SOCKET_TEXT + "dest: addr: instance:".len() + (u64::MAX.ilog10() as usize + 1);
    let resource = super::StackText::<RESOURCE_TEXT>::of(&format_args!(
        "dest:{} addr:{addr} instance:{}",
        crate::conns::egress_audit::shown(authority),
        owner.0
    ));
    #[cfg(test)]
    audited::record(resource.as_str());
    busbar_kernel::audit_ring::AUDIT.record_by(
        CREDENTIAL_IN_CLEAR_ACTION,
        resource.as_str(),
        busbar_kernel::audit_ring::OUTCOME_DEGRADED,
        "system",
    );
}

/// THE DIAL'S ONE BOUND (`PendingDial::open_timeout`, from the open's one clock reading): the judgement's wait, the
/// connect and the TLS handshake are all spent from it. A judgement that pends is not given a fresh bound when it
/// answers: the dial gets only what is left, and past it the open is answered `Timeout` (stage DEADLINE) with
/// nothing dialled. The reader parked on the pended judgement is woken when it passes.
pub(crate) struct DialBound {
    /// When it passes; `None` = no instant names it (an unbounded wait).
    at: Option<Instant>,
    /// The waiting reader's wake at `at`, made the first time the judgement pends.
    timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl DialBound {
    /// `whole` from `from` (the operation's one clock reading).
    pub(crate) fn new(from: Instant, whole: Duration) -> Self {
        Self {
            at: from.checked_add(whole),
            timer: None,
        }
    }

    /// Whether it has passed while the judgement pends; `cx`'s waker is woken when it does.
    fn passed(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(at) = self.at else {
            return false;
        };
        if self.timer.is_none() {
            let _entered = crate::io::enter_process_runtime();
            if tokio::runtime::Handle::try_current().is_err() {
                // Off any runtime no timer can wake the reader: the bound still holds at every poll.
                return crate::clock::now() >= at;
            }
            self.timer = Some(Box::pin(tokio::time::sleep_until(
                tokio::time::Instant::from_std(at),
            )));
        }
        self.timer
            .as_mut()
            .is_some_and(|timer| std::future::Future::poll(timer.as_mut(), cx).is_ready())
    }

    /// What is left of it at `now` for the connect and the handshake (`whole` where no instant names its end);
    /// `None` once it has passed.
    fn left(&self, whole: Duration, now: Instant) -> Option<Duration> {
        match self.at {
            None => Some(whole),
            Some(at) => at
                .checked_duration_since(now)
                .filter(|left| !left.is_zero()),
        }
    }
}

/// Where an entry's connection is.
#[expect(
    clippy::large_enum_variant,
    reason = "NativeConnection is held by value: boxing it costs one heap allocation per dial on the request path"
)]
pub(crate) enum State {
    /// The judge has not answered yet.
    Judging {
        answer: Answer,
        dial: PendingDial,
        /// The operator's proxy this dial goes through, with the judgement of the proxy's own host.
        via: Option<route::Via>,
        /// The dial's one bound, running while the judgement pends.
        bound: DialBound,
    },
    Dialled(NativeConnection),
    /// A stream on a connection other exchanges on this core ride too (its session multiplexes).
    Shared(Arc<shared::Shared>),
    /// Failed or handed back.
    Gone,
}

/// The request still to be handed to the connection.
pub(crate) struct Sending {
    /// Taken (and wiped) when its records are encoded.
    pub(crate) head: Option<NativeHead>,
    /// The opener's body, shared with it (never copied here).
    pub(crate) body: busbar_contract::conn::Bytes,
    pub(crate) sent: usize,
}

/// One exchange on one native connection.
pub(crate) struct Exchange {
    pub(crate) state: State,
    pub(crate) sending: Option<Sending>,
    pub(crate) stream: Option<u64>,
    /// The answer's end was read: the connection may serve the next exchange.
    pub(crate) ended: bool,
    pub(crate) failed: Option<ConnError>,
    /// Why it failed, where a stage is known.
    pub(crate) cause: Option<ConnCause>,
    /// Why its judgement or its dial failed before a line existed, in words naming who failed
    /// (`DeclaredConns::conn_refusal`): a pended refusal is busbar's policy, never the path's.
    pub(crate) refused: Option<NeedRefusal>,
    /// Where the connection goes back to when the exchange ended whole; `None` = it is never kept. Moved into the
    /// idle set with the connection (never copied).
    pub(crate) key: Option<ReuseKey>,
    /// What it takes to dial this same request again; `None` once it can no longer be sent again.
    pub(crate) reopen: Option<again::Reopen>,
    /// The connection was lent (kept idle, or a stream on one in use), not dialled for this exchange.
    pub(crate) kept: bool,
    /// The one redial of this exchange is spent.
    pub(crate) redialled: bool,
    /// The connector must judge and dial again before the next poll (`Connector::redial_native`).
    pub(crate) resend: bool,
    /// Sealed values handed back for the next head (by a busy connection or a failed attempt).
    pub(crate) sealed: Option<crate::outbound::seal::Slots>,
    /// What is recorded of each attempt, in order.
    pub(crate) evidence: smallvec::SmallVec<[crate::outbound::redial::Recorded; 2]>,
    /// A message-framing upstream states; `None` for an HTTP exchange.
    pub(crate) upgraded: Option<crate::outbound::upgraded::Upstream>,
    /// A message-framing upstream only: the kind of the message the body piece last read belongs to
    /// (`NativeConnection::message_text` at that read).
    pub(crate) last_text: Option<bool>,
    /// A message-framing upstream only: the code the far end reset the stream with, taken from the connection at
    /// the read that failed, before the connection is let go (`NativeConnection::close_code`).
    pub(crate) closed_with: Option<u32>,
    /// The guard's publication generation its connection was judged under ([`crate::guard::generation`], read
    /// once at the open, before its judgement or its lend): kept or shared under it, never lent under a later one.
    pub(crate) judged_under: u64,
    /// The request body is open (`OpenDesc::open_body`) and not yet ended: a write is more of it, and only an
    /// empty write ends it. Cleared once its end was handed over.
    pub(crate) open_body: bool,
}

/// The exchange's slot in its entry: out while a call has it.
struct Slot {
    exchange: Option<Exchange>,
    out: bool,
    closed: bool,
    /// The calls that found it out, woken when it is back: one entry per waker, keyed by what
    /// `Waker::will_wake` compares (its data and vtable addresses).
    missed: HashMap<(usize, usize), Waker>,
}

/// A native entry of the connection table, beside the framed one in [`super::Held`].
pub(crate) struct NativeHeld {
    slot: Mutex<Slot>,
    /// The core whose idle set the connection goes back to: the core the open ran on, which dialled it or was lent
    /// it from its own set.
    pub(crate) core: usize,
    /// The upstream frames messages: a write after the open is a message.
    messages: bool,
    /// What the reads of a message-framing upstream stated: the kind of the piece last read and the code the far
    /// end closed with. Beside the slot, not in it, so the reader asks without waiting for a write that has
    /// the exchange out.
    said: messages::Said,
}

impl NativeHeld {
    pub(crate) fn new(exchange: Exchange, core: usize) -> Self {
        Self {
            messages: exchange.upgraded.is_some(),
            said: messages::Said::default(),
            slot: Mutex::new(Slot {
                exchange: Some(exchange),
                out: false,
                closed: false,
                missed: HashMap::new(),
            }),
            core,
        }
    }

    /// What the reads of a message-framing upstream stated (nothing, for any other entry).
    pub(crate) fn said(&self) -> &messages::Said {
        &self.said
    }

    /// The upstream frames messages: a write after the open is a message.
    pub(crate) fn carries_messages(&self) -> bool {
        self.messages
    }

    /// Take the exchange out for one call; `None` (with `waker` kept) while another call has it.
    pub(crate) fn begin(&self, waker: &Waker) -> Option<Exchange> {
        let incoming = waker.clone();
        let mut slot = self.slot.lock().expect("native slot");
        if slot.closed {
            drop(slot);
            // This caller obtained the entry before its removal. Its next poll sees Closed.
            waker.wake_by_ref();
            return None;
        }
        if slot.out {
            slot.missed
                .entry((
                    waker.data().addr(),
                    std::ptr::from_ref(waker.vtable()).addr(),
                ))
                .or_insert(incoming);
            return None;
        }
        let exchange = slot.exchange.take()?;
        slot.out = true;
        Some(exchange)
    }

    /// Return the exchange, or release it when the table entry closed while it was out.
    pub(crate) fn end(&self, exchange: Exchange) {
        let mut exchange = Some(exchange);
        let missed = {
            let mut slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !slot.closed {
                slot.exchange = exchange.take();
            }
            slot.out = false;
            std::mem::take(&mut slot.missed)
        };
        if let Some(exchange) = exchange {
            // The entry is gone. Release its lane, and close any connection it owns alone.
            match exchange.release() {
                Ok((_, conn)) | Err(Some(conn)) => conn.close(),
                Err(None) => {}
            }
        }
        for w in missed.into_values() {
            w.wake();
        }
    }

    /// Whether the entry's next read will not pend, for a wait over several connections. While another call
    /// has the exchange out the answer is no, and `waker` is woken when it is back. An exchange that is not
    /// yet reading an answer (judging, dialling, sending) is named ready, as before: its read is what drives
    /// it, and that read pends with the waker kept.
    pub(crate) fn ready(&self, waker: &Waker) -> bool {
        let Some(mut exchange) = self.begin(waker) else {
            // Out with another call: not ready, and that call's end wakes `waker`. Gone for good (the entry
            // is closing): its read answers at once.
            let slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return slot.closed || !slot.out;
        };
        let ready = exchange.read_ready(&mut Context::from_waker(waker));
        self.end(exchange);
        ready
    }

    /// Close the slot and take its exchange. If a call has it out, `end` releases it.
    pub(crate) fn take(&self) -> Option<Exchange> {
        let mut slot = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.closed = true;
        slot.exchange.take()
    }
}

/// The address a native dial goes to, judged: refused, or dialled now.
pub(crate) fn dial_at(
    dial: PendingDial,
    addr: std::net::SocketAddr,
    also: Vec<std::net::SocketAddr>,
    storage: &StorageSource,
    why: &mut Option<NeedRefusal>,
) -> Result<NativeConnection, ConnError> {
    let PendingDial {
        carrier,
        located,
        tls,
        anchors,
        open_timeout,
        egress_class,
        plain,
        within,
        credential_in_clear,
        judge,
    } = dial;
    if !class_admits(egress_class, located.secure, plain, &within, addr) {
        crate::conns::egress_audit::dial_refused(
            located.authority.as_str(),
            Some(egress_class),
            "plaintext",
            None,
            &mut None,
        );
        *why = Some(NeedRefusal::Policy(super::refusal_text::PLAINTEXT));
        return Err(ConnError::Refused);
    }
    // A credential in clear: every located address, the fall-backs included, before any is dropped or dialled.
    if let Some((owner, audited_once)) = credential_in_clear {
        if !loopback_clear(addr, &also) {
            crate::conns::egress_audit::dial_refused(
                located.authority.as_str(),
                Some(egress_class),
                "plaintext",
                None,
                &mut None,
            );
            *why = Some(NeedRefusal::Policy(super::refusal_text::PLAINTEXT));
            return Err(ConnError::AuthRefused);
        }
        // Once per address under the need's declaration: a repeat dial writes no record and starts no store write.
        if audited_once.first(addr) {
            credential_in_clear_audited(owner, located.authority.as_str(), addr);
        }
    }
    // The other addresses are tried only where the same rule admits them.
    let mut also = also;
    let mut at = 0;
    while at < also.len() {
        if class_admits(egress_class, located.secure, plain, &within, also[at]) {
            at += 1;
        } else {
            also.swap_remove(at);
        }
    }
    NativeConnection::dial(
        carrier,
        NativeDial {
            located,
            addr,
            also,
            tls,
            anchors,
            open_timeout,
            storage: storage.clone(),
            tunnel: None,
        },
    )
    .map(|conn| conn.judged_by(judge))
    .map_err(|failure| {
        *why = Some(crate::cold::conns::native_unreached(&failure));
        error_of(&failure)
    })
}

/// A credential in clear whose dial the operator's proxy would carry: refused as the credential's refusal
/// ([`loopback_clear`] judges a direct dial only), nothing shown to the proxy.
fn proxied_credential_refused(dial: &PendingDial, why: &mut Option<NeedRefusal>) -> ConnError {
    crate::conns::egress_audit::dial_refused(
        dial.located.authority.as_str(),
        Some(dial.egress_class),
        "plaintext",
        None,
        &mut None,
    );
    *why = Some(NeedRefusal::Policy(super::refusal_text::PLAINTEXT));
    ConnError::AuthRefused
}

/// What a native failure answers the connection's caller.
pub(crate) fn error_of(failure: &NativeFailure) -> ConnError {
    if failure.cause.stage == stage::DEADLINE {
        ConnError::Timeout
    } else {
        ConnError::Fault
    }
}

impl Exchange {
    /// Whether the next read will not pend ([`NativeHeld::ready`]).
    fn read_ready(&mut self, cx: &mut Context<'_>) -> bool {
        if self.failed.is_some() || self.ended {
            return true;
        }
        match (&mut self.state, self.stream) {
            (State::Dialled(conn), Some(stream)) => conn.poll_ready(cx, stream),
            (State::Shared(shared), Some(stream)) => {
                shared.with(|conn| conn.poll_ready(cx, stream))
            }
            _ => true,
        }
    }

    /// Drive the judgement and the dial until a connection exists. `Pending` with `cx`'s waker kept.
    fn connected(
        &mut self,
        cx: &mut Context<'_>,
        storage: &StorageSource,
    ) -> Poll<Result<(), ConnError>> {
        if let Some(error) = self.failed {
            return Poll::Ready(Err(error));
        }
        // The target's judgement and, where the operator's proxy carries the dial, the judgement of the
        // proxy's own host: the dial begins when every one asked for has answered.
        let got = match &self.state {
            State::Dialled(_) | State::Shared(_) => return Poll::Ready(Ok(())),
            State::Gone => return Poll::Ready(Err(ConnError::Closed)),
            State::Judging {
                answer,
                via: Some(via),
                ..
            } => route::both_judged(answer, via, cx).map(|(target, proxy)| (target, Some(proxy))),
            State::Judging {
                answer, via: None, ..
            } => {
                let mut a = answer.lock().expect("judgement");
                match a.0.take() {
                    Some(verdict) => Some(((verdict, std::mem::take(&mut a.2)), None)),
                    None => {
                        let previous = a.1.replace(cx.waker().clone());
                        drop(a);
                        drop(previous);
                        None
                    }
                }
            }
        };
        let Some(((verdict, also), proxy)) = got else {
            // The dial's one bound runs while the judgement pends: the parked reader is woken when it passes.
            if let State::Judging { bound, .. } = &mut self.state {
                if bound.passed(cx) {
                    return self.dial_bound_passed();
                }
            }
            return Poll::Pending;
        };
        let State::Judging {
            mut dial,
            via,
            bound,
            ..
        } = std::mem::replace(&mut self.state, State::Gone)
        else {
            return Poll::Ready(Err(ConnError::Closed));
        };
        // A judgement that pended hands the connect and the handshake only what is left of the bound, never a new
        // one; a refusal is answered as the refusal it is.
        if verdict.is_ok() {
            match bound.left(dial.open_timeout, crate::clock::now()) {
                Some(left) => dial.open_timeout = left,
                None => return self.dial_bound_passed(),
            }
        }
        let mut why = None;
        let dialled = match (via, proxy) {
            // A credential in clear never goes through the operator's proxy: a proxied dial is never loopback.
            (Some(_), Some(_)) if dial.credential_in_clear.is_some() => {
                Err(proxied_credential_refused(&dial, &mut why))
            }
            // Through the proxy: the two judgements, the tunnel's target, the plaintext rule on the
            // target's own address. A refused target never reaches the proxy.
            (Some(via), Some(proxy)) => {
                route::dial_through(dial, via, verdict, proxy, storage, &mut why)
            }
            _ => match verdict {
                Err(v) => {
                    crate::conns::egress_audit::dial_refused(
                        dial.located.authority.as_str(),
                        Some(dial.egress_class),
                        crate::conns::egress_audit::verdict_name(v),
                        None,
                        &mut None,
                    );
                    why = Some(crate::cold::conns::verdict_reason(v, false));
                    Err(super::pended_verdict(v))
                }
                Ok(addr) => dial_at(dial, addr, also, storage, &mut why),
            },
        };
        match dialled {
            Ok(conn) => {
                self.state = State::Dialled(conn);
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                // A dial refused or failed at the operator's proxy before any connection existed is the
                // proxy's: the cause says so, and the walk charges no provider for it.
                if let Some(NeedRefusal::ProxyPolicy(_) | NeedRefusal::ProxyUnreached(_)) = &why {
                    self.cause = Some(ConnCause {
                        stage: stage::PROXY,
                        text: std::borrow::Cow::Borrowed(route::text::PROXY_UNREACHED),
                        outbound: false,
                        untrusted: None,
                    });
                    self.evidence
                        .push(crate::outbound::redial::Recorded::AtProxy);
                }
                self.refused = why;
                self.failed = Some(error);
                Poll::Ready(Err(error))
            }
        }
    }

    /// The dial's bound passed before its judgement let the dial begin: nothing is dialled, the judgement is let
    /// go of and the head wiped, and the open is answered `Timeout` at stage DEADLINE. No far end was reached, so
    /// no provider is charged for it.
    fn dial_bound_passed(&mut self) -> Poll<Result<(), ConnError>> {
        self.state = State::Gone;
        let failure = NativeFailure {
            cause: ConnCause {
                stage: stage::DEADLINE,
                text: std::borrow::Cow::Borrowed(
                    "the dial's bound passed before its destination was judged",
                ),
                outbound: false,
                untrusted: None,
            },
        };
        self.refused = Some(crate::cold::conns::native_unreached(&failure));
        let error = error_of(&failure);
        self.cause = Some(failure.cause);
        self.failed = Some(error);
        self.let_go_of_head(true);
        Poll::Ready(Err(error))
    }

    /// A failed attempt, decided from what was sent of it (`again::attempt_failed`): `Pending` when the
    /// same request is being sent again on a fresh dial (the connector's `redial_native` wakes the caller),
    /// else the failure.
    fn attempt_ended<T>(&mut self, failure: &NativeFailure) -> Poll<Result<T, ConnError>> {
        match self.attempt_failed(failure) {
            ConnError::Pending => Poll::Pending,
            error => Poll::Ready(Err(error)),
        }
    }

    /// Hand the request to the connection as far as it takes it: `Ready(Ok)` once all of it was handed over.
    /// The head and the body stay with the exchange while the request may still be sent again, and are let
    /// go of (the head wiped) the moment it may not.
    fn send(
        &mut self,
        cx: &mut Context<'_>,
        storage: &StorageSource,
    ) -> Poll<Result<u64, ConnError>> {
        if self.resend {
            // The connector dials afresh before the next poll.
            return Poll::Pending;
        }
        std::task::ready!(self.connected(cx, storage))?;
        let Some(mut conn) = shared::riding(&mut self.state) else {
            return Poll::Ready(Err(ConnError::Closed));
        };
        let Some(sending) = self.sending.as_mut() else {
            return Poll::Ready(self.stream.ok_or(ConnError::Closed));
        };
        let stream = match self.stream {
            Some(stream) => stream,
            None => {
                // A head sent again: its sealed values never left the engine and are offered back.
                if let Some(slots) = self.sealed.take() {
                    conn.offer_sealed(slots);
                }
                // An open body rides only a session that multiplexes: its stream stays open while the answer is
                // read. On any other the open is refused before a byte of it is sent.
                if self.open_body {
                    match std::task::ready!(conn.poll_multiplexes(cx)) {
                        Err(failure) => return self.attempt_ended(&failure),
                        Ok(false) => {
                            tracing::warn!(
                                "an open request body was refused: the far end's session does not multiplex"
                            );
                            return Poll::Ready(Err(ConnError::Refused));
                        }
                        Ok(true) => {}
                    }
                }
                let follows = self.open_body || !sending.body.is_empty();
                match conn.poll_send_head(cx, &mut sending.head, follows) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(failure)) => return self.attempt_ended(&failure),
                    Poll::Ready(Ok(stream)) => {
                        self.stream = Some(stream);
                        stream
                    }
                }
            }
        };
        while sending.sent < sending.body.len() {
            match conn.poll_send_body(cx, stream, &sending.body[sending.sent..], !self.open_body) {
                Poll::Ready(Ok(0)) | Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(n)) => sending.sent += n,
                Poll::Ready(Err(failure)) => return self.attempt_ended(&failure),
            }
        }
        // The head and the body were handed over: they are let go of as soon as the evidence says the
        // request can no longer be sent again (the socket accepted a byte of it, or its answer began).
        self.let_go_of_head(false);
        Poll::Ready(Ok(stream))
    }

    /// The next piece of the answer into `buf`.
    pub(crate) fn read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        fields: Option<&mut busbar_contract::secure::SecureVec>,
        storage: &StorageSource,
    ) -> Poll<Result<Piece, ConnError>> {
        if self.ended {
            return Poll::Ready(Err(ConnError::Closed));
        }
        let stream = match std::task::ready!(self.send(cx, storage)) {
            Ok(stream) => stream,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let Some(mut conn) = shared::riding(&mut self.state) else {
            return Poll::Ready(Err(ConnError::Closed));
        };
        match conn.poll_read(cx, stream, buf, fields) {
            Poll::Pending => {
                self.let_go_of_head(false);
                Poll::Pending
            }
            Poll::Ready(Err(failure)) => {
                // A message-framing upstream that closed with a code: the code is read off the stream now, while
                // the connection still has it (the failure lets the connection go).
                if self.upgraded.is_some() {
                    if let Some(code) = conn.close_code(stream) {
                        self.closed_with = Some(code);
                    }
                }
                self.attempt_ended(&failure)
            }
            Poll::Ready(Ok(piece)) => {
                // A message-framing upstream body piece is of a message: its kind is the stream statement
                // at this read.
                if self.upgraded.is_some() && piece.kind == PieceKind::Body {
                    self.last_text = conn.message_text(stream);
                }
                // A message-framing upstream: the answer's head opens (or refuses) the session, its end closes it.
                self.message_read(&piece);
                if piece.kind == PieceKind::Completion {
                    self.ended = true;
                    // An open body not yet ended keeps its stream: the body goes on (or is cut) after the answer.
                    if !self.open_body {
                        if let Some(mut conn) = shared::riding(&mut self.state) {
                            conn.finish(stream);
                        }
                    }
                }
                // An answer has begun: nothing of this request is ever sent again.
                self.let_go_of_head(self.ended);
                Poll::Ready(Ok(piece))
            }
        }
    }

    /// A write after the open. The open handed the connection the whole request (its end included), so only an
    /// empty write is taken; the rest of the request is sent here as the connection takes it.
    pub(crate) fn write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        storage: &StorageSource,
    ) -> Result<usize, ConnError> {
        match self.send(cx, storage) {
            Poll::Pending => Err(ConnError::Pending),
            Poll::Ready(Err(error)) => Err(error),
            // An open body: bytes are more of it, an empty write is its end (E_END).
            Poll::Ready(Ok(stream)) if self.open_body => self.write_body(cx, stream, bytes),
            Poll::Ready(Ok(_)) if bytes.is_empty() => Ok(0),
            // A message-framing upstream carries messages after its open (a binary piece that ends its message;
            // the connection table's typed write is `Connector::write_native_message`).
            Poll::Ready(Ok(_)) if self.upgraded.is_some() => {
                self.write_message(cx, bytes, (false, true), false, storage)
            }
            Poll::Ready(Ok(_)) => Err(ConnError::Closed),
        }
    }

    /// More of an open request body, as the session's windows take it (`Ok(0)` for a non-empty write is a
    /// full window: the caller's ticket is woken). An empty write ends the body; nothing is written after it.
    fn write_body(
        &mut self,
        cx: &mut Context<'_>,
        stream: u64,
        bytes: &[u8],
    ) -> Result<usize, ConnError> {
        let Some(mut conn) = shared::riding(&mut self.state) else {
            return Err(ConnError::Closed);
        };
        let end = bytes.is_empty();
        match conn.poll_send_body(cx, stream, bytes, end) {
            Poll::Pending => Err(ConnError::Pending),
            Poll::Ready(Err(failure)) => Err(self.attempt_failed(&failure)),
            Poll::Ready(Ok(n)) => {
                if end {
                    self.open_body = false;
                    // The answer was already read to its end: the stream is over both ways now.
                    if self.ended {
                        conn.finish(stream);
                    }
                }
                Ok(n)
            }
        }
    }

    /// The connection, once it exists.
    pub(crate) fn connection(&self) -> Option<&NativeConnection> {
        match &self.state {
            State::Dialled(conn) => Some(conn),
            // A shared connection is not this exchange's alone to describe.
            State::Shared(_) | State::Judging { .. } | State::Gone => None,
        }
    }

    /// The connection for good, as its entry closes: kept for reuse (`Ok`) when its answer was read to its end and
    /// it can carry another exchange; else (`Err`) whatever is left of it, its unfinished stream reset.
    #[expect(
        clippy::result_large_err,
        reason = "NativeConnection is not boxed: one heap allocation per dial on the request path"
    )]
    pub(crate) fn release(self) -> Result<(ReuseKey, NativeConnection), Option<NativeConnection>> {
        let Self {
            state,
            stream,
            ended,
            failed,
            key,
            open_body,
            ..
        } = self;
        // An open request body that was never ended is unfinished whatever was read of the answer: its stream
        // is reset (no end of it is ever sent), and its connection is not kept.
        let ended = ended && !open_body;
        // A stream on a shared connection: only the stream is given up (reset when its answer was not read
        // to its end, or its open body never got its end; the others finish). The connection stays in its
        // core's set for the opens that follow.
        if let State::Shared(shared) = &state {
            if let Some(stream) = stream {
                shared.leave(stream, !ended, open_body);
            }
            return Err(None);
        }
        let State::Dialled(mut conn) = state else {
            return Err(None);
        };
        // A message-framing connection is never kept (`conn.reusable()` answers no for its carrier), nor one
        // whose open body was cut.
        if let Some(key) =
            key.filter(|_| ended && !open_body && failed.is_none() && conn.reusable())
        {
            return Ok((key, conn));
        }
        if let Some(stream) = stream {
            if open_body {
                conn.cut(stream);
            } else if !ended {
                conn.reset(stream);
            }
        }
        Err(Some(conn))
    }
}

/// A KEPT CONNECTION: an idle connection and the guard's publication generation its dial was judged under
/// ([`crate::guard::generation`]). It is lent only while that generation is still in force.
pub(crate) struct Kept {
    conn: NativeConnection,
    judged_under: u64,
}

impl Kept {
    /// Closed, never lent again.
    pub(crate) fn close(self) {
        self.conn.close();
    }
}

/// A connection a test hands to the idle set itself was dialled (and so judged) just now.
#[cfg(test)]
impl From<NativeConnection> for Kept {
    fn from(conn: NativeConnection) -> Self {
        Self {
            conn,
            judged_under: crate::guard::generation(),
        }
    }
}

/// One core's idle connections, by key, and when its next sweep of expired ones is due.
pub(crate) struct CoreIdle {
    /// The core's connections in use that other opens to the same key may ride, with what is known of
    /// each key. Empty until a session states that it multiplexes; a key's entry goes with its last
    /// connection.
    pub(crate) in_use: Mutex<shared::InUse<ReuseKey, Arc<shared::Shared>>>,
    /// The guard's publication generation every connection in `in_use` was judged under or after; read and
    /// moved on only with `in_use` locked. It never moves back.
    shared_under: AtomicU64,
    pub(crate) map: Mutex<HashMap<ReuseKey, Vec<(Kept, Instant)>>>,
    /// In nanoseconds since [`Idle::epoch`]; `u64::MAX` = none due.
    pub(crate) sweep_due: AtomicU64,
    /// The posture's idle timeout in nanoseconds, as of the last park: what the sweep timer sweeps by.
    timeout_ns: AtomicU64,
    /// Whether a sweep timer task is running for this core (one at most; it ends when nothing is parked).
    timer: std::sync::atomic::AtomicBool,
}

impl Default for CoreIdle {
    fn default() -> Self {
        Self {
            in_use: Mutex::new(shared::InUse::new()),
            shared_under: AtomicU64::new(0),
            map: Mutex::new(HashMap::new()),
            sweep_due: AtomicU64::new(u64::MAX),
            timeout_ns: AtomicU64::new(0),
            timer: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl CoreIdle {
    /// Bring the connections in use (`set`, this core's `in_use`, locked) to generation `now`: a publication
    /// since they were judged retires them all. They leave the set, the lanes riding them finish on their own
    /// handles, and none is lent again.
    fn shared_current(&self, set: &mut shared::InUse<ReuseKey, Arc<shared::Shared>>, now: u64) {
        if self.shared_under.load(Ordering::Relaxed) < now {
            set.sweep(|_| false);
            self.shared_under.store(now, Ordering::Relaxed);
        }
    }
}

/// THE IDLE NATIVE CONNECTIONS, PER CORE (DESIGN-request-on-one-thread T5): HTTP keep-alive. A connection goes
/// back to the core that dialled it and is lent only to an open on that core, so no lock is shared between cores and
/// no socket is polled from another core. The cores' sets are made at the first connection kept (one slot per
/// worker shard, `reuse set::shard_count`: the machine's parallelism, at most 16), not at start.
///
/// Bound, per core: the deployment's idle-connections-per-host limit of connections per key (its posture, the figure the
/// framed reuse set holds), each for at most its idle timeout; an empty key is removed with its list, so
/// nothing is held for a destination with no idle connection.
pub(crate) struct Idle {
    pub(crate) cores: std::sync::OnceLock<Arc<[CoreIdle]>>,
    /// The instant the store was made: what each core's `sweep_due` counts from.
    pub(crate) epoch: Instant,
}

impl Default for Idle {
    fn default() -> Self {
        Self {
            cores: std::sync::OnceLock::new(),
            epoch: crate::clock::now(),
        }
    }
}

impl Idle {
    /// A connection in use on `core` to `key` that takes another stream now, judged under the guard's publication
    /// generation `generation` (the open's one read) or a later one: none judged before a publication is lent.
    pub(crate) fn lend_stream(
        &self,
        core: usize,
        key: &ReuseKey,
        now: Instant,
        posture: ReusePosture,
        generation: u64,
    ) -> Option<Arc<shared::Shared>> {
        let held = self.core(core)?;
        let mut set = held.in_use.lock().expect("native connections in use");
        held.shared_current(&mut set, generation);
        shared::lend_stream(&mut set, key, false, now, posture.idle_timeout)
    }

    /// Share `exchange`'s connection on `core` once its session states that it multiplexes. A connection judged
    /// before the guard's last publication is never shared: it finishes its exchange alone and is never lent.
    pub(crate) fn share(&self, core: usize, exchange: &mut Exchange, posture: ReusePosture) {
        if !matches!(&exchange.state, State::Dialled(conn) if conn.multiplexes()) {
            return;
        }
        let cores = self.made_cores();
        if let Some(held) = cores.get(core) {
            let mut set = held.in_use.lock().expect("native connections in use");
            // Read with the set locked, so no lend moves the set past it before the connection goes in.
            let generation = crate::guard::generation();
            if exchange.judged_under < generation {
                return;
            }
            held.shared_current(&mut set, generation);
            exchange.share(&mut set);
            // One pass over the core's shared connections, at a promotion (rare, never per request):
            // those that failed, drained, or idled past the timeout leave the set and are closed.
            let now = crate::clock::now();
            set.sweep(|conn| {
                !conn.in_use().finished() && !conn.idle_past(now, posture.idle_timeout)
            });
        }
    }

    /// `core`'s set, where any connection was ever kept.
    fn core(&self, core: usize) -> Option<&CoreIdle> {
        self.cores.get().and_then(|cores| cores.get(core))
    }

    /// An idle connection to `key` that `core` holds, still able to carry an exchange: one judged before the guard's
    /// last publication, one the posture's timeout let lapse, or one whose far end closed it while it idled, is
    /// closed here and the next is tried. A connection judged before an operator's addition is never lent: the open
    /// dials afresh, through the guard.
    pub(crate) fn take(
        &self,
        core: usize,
        key: &ReuseKey,
        now: Instant,
        posture: ReusePosture,
    ) -> Option<NativeConnection> {
        let held = self.core(core)?;
        // The lend's one read of the guard's publication generation.
        let generation = crate::guard::generation();
        loop {
            let got = {
                let mut map = held.map.lock().expect("idle native connections");
                let list = map.get_mut(key)?;
                let one = list.pop();
                if list.is_empty() {
                    map.remove(key);
                }
                one
            };
            let (kept, since) = got?;
            if kept.judged_under < generation
                || now.saturating_duration_since(since) >= posture.idle_timeout
            {
                kept.close();
                continue;
            }
            let mut conn = kept.conn;
            // One look at the socket with no waker: a far end that closed the idle connection is seen here.
            let _ = conn.poll_flushed(&mut Context::from_waker(Waker::noop()));
            if conn.reusable() {
                return Some(conn);
            }
            conn.close();
        }
    }

    /// Keep `conn` (with the generation it was judged under) on `core` (the core that dialled it) for the next
    /// exchange to `key`; past the posture's bound it is closed instead. Expired connections of every key on that
    /// core are closed when its sweep is due.
    pub(crate) fn put(
        &self,
        core: usize,
        key: ReuseKey,
        conn: impl Into<Kept>,
        now: Instant,
        posture: ReusePosture,
    ) {
        let conn = conn.into();
        let cores = self.made_cores();
        let Some(held) = cores.get(core) else {
            conn.close();
            return;
        };
        let refused = {
            let mut map = held.map.lock().expect("idle native connections");
            let list = map.entry(key).or_default();
            // The stated figure is the deployment's, divided across the cores (at least one per core), as
            // v1.5.5 divided it across its worker threads: not the whole figure on every core.
            if list.len()
                >= crate::outbound::lend::idle_bound(posture.max_idle_per_host, cores.len())
            {
                Some(conn)
            } else {
                list.push((conn, now));
                None
            }
        };
        if let Some(conn) = refused {
            conn.close();
        }
        held.timeout_ns.store(
            u64::try_from(posture.idle_timeout.as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        let at =
            u64::try_from(now.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX);
        let due = held.sweep_due.load(Ordering::Acquire);
        if due == u64::MAX {
            let next = at
                .saturating_add(u64::try_from(posture.idle_timeout.as_nanos()).unwrap_or(u64::MAX));
            held.sweep_due.store(next, Ordering::Release);
        } else if at >= due {
            crate::off_path::conns::sweep_native_idle(held, self.epoch, now, posture);
        }
        // Lines parked now are swept when they lapse even if nothing is ever parked again.
        Self::arm_sweep(cores, core, self.epoch);
    }

    /// Start `core`'s sweep timer unless one runs: one task per core that holds parked lines, sleeping until the
    /// next line lapses, sweeping that core's set (the sweep a park runs, with no lock held while it closes), and
    /// ending when the set is empty (a later park starts it again). It holds the core sets alive only while it
    /// runs. Outside a runtime there is nothing to start: the next park sweeps, as before.
    fn arm_sweep(cores: &Arc<[CoreIdle]>, core: usize, epoch: Instant) {
        let Some(held) = cores.get(core) else {
            return;
        };
        if held.timer.load(Ordering::Acquire) || held.timer.swap(true, Ordering::AcqRel) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            held.timer.store(false, Ordering::Release);
            return;
        };
        let cores = Arc::clone(cores);
        runtime.spawn(async move {
            let held = &cores[core];
            loop {
                let due = held.sweep_due.load(Ordering::Acquire);
                if due == u64::MAX {
                    held.timer.store(false, Ordering::Release);
                    // A park between the read and the release saw the timer running and started none.
                    if held.sweep_due.load(Ordering::Acquire) == u64::MAX
                        || held.timer.swap(true, Ordering::AcqRel)
                    {
                        return;
                    }
                    continue;
                }
                let at = epoch + Duration::from_nanos(due);
                tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await;
                let now = crate::clock::now();
                if now.saturating_duration_since(epoch) >= Duration::from_nanos(due) {
                    let posture = ReusePosture {
                        max_idle_per_host: 0,
                        idle_timeout: Duration::from_nanos(held.timeout_ns.load(Ordering::Relaxed)),
                    };
                    crate::off_path::conns::sweep_native_idle(held, epoch, now, posture);
                }
            }
        });
    }
}

impl super::Connector {
    /// The need `owner` declared as `need`, where it is served natively (read from the need book, no lock).
    pub(crate) fn native_need(
        &self,
        owner: super::InstanceId,
        need: super::NeedId,
    ) -> Option<Arc<NativeNeed>> {
        self.need_book
            .load()
            .need(owner, need)
            .and_then(|entry| entry.native.clone())
    }

    /// The deployment's reuse posture, as the need book holds it (no lock).
    pub(crate) fn posture(&self) -> ReusePosture {
        self.need_book.load().posture
    }

    /// Whether core's scheme table dials `transport` (a scheme word) natively.
    pub(crate) fn dials_natively(transport: &str) -> bool {
        busbar_kernel::config_validate::schemes::dial_scheme(transport).is_ok()
    }

    /// The trust anchors an open of `caller`'s `need` naming `member` at `authority` (lower-cased) is held to:
    /// the registration's own seal at that authority, else the destination's, which every registration sealed
    /// there must agree with; re-based on the policy in force (`own`: the need has its own client config, and
    /// its policy). Answers the anchors, the authority (lent and handed back) and the registration they are the
    /// registration's own under.
    pub(crate) fn anchors_for(
        &self,
        caller: super::InstanceId,
        need: super::NeedId,
        member: &str,
        authority: String,
        (own_tls, own_policy): (
            bool,
            Option<&busbar_contract::transport::trust::EgressTrust>,
        ),
    ) -> Result<HeldAnchors, ConnError> {
        let own = (!member.is_empty())
            .then(|| {
                // The anchor books are process-wide locks (GROWTH rank 3 folds them): each take is counted.
                busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
                self.member_anchored
                    .lock()
                    .expect("anchors")
                    .get(caller, need, member)
                    .filter(|(at, _, _)| *at == authority)
                    .map(|(_, sealed, name)| (sealed.clone(), Arc::clone(name)))
            })
            .flatten();

        // The registration's name, shared from its seal: no copy per open.
        let (own, anchored_as) =
            own.map_or((None, None), |(sealed, name)| (Some(sealed), Some(name)));

        // The lowered authority keys the anchor books here and the reuse set below: it is made once,
        // lent to the books' key and taken back.
        let (anchors, authority) = match own {
            Some(sealed) => (sealed, authority),
            None => {
                let at = (caller, need, authority);
                busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
                let anchored = self.anchored.lock().expect("anchors");
                let own = anchored.get(&at);
                busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
                let anchors = match self.registered.lock().expect("anchors").get(&at) {
                    Some(registered) => registered.held(own)?,
                    None => own.cloned(),
                };
                drop(anchored);
                (anchors, at.2)
            }
        };

        let anchors = if let Some(sealed) = anchors.as_ref().filter(|s| !s.extra_anchors.is_empty())
        {
            let current = if own_tls {
                own_policy
            } else {
                self.tls_policy.as_ref()
            };
            if sealed.policy.as_ref() != current {
                Some(crate::tls::client::rebase(sealed, current).map_err(|_| ConnError::Refused)?)
            } else {
                anchors
            }
        } else {
            anchors
        };
        Ok((anchors, authority, anchored_as))
    }

    /// The head defaults of a native need at `target` (empty = the need's own): the carrier's own client lines
    /// and the lines its transport declares it writes itself (`D_OWNED_HEAD`); the host states the body's length
    /// (the framer is handed it as `H_BODY_LEN`).
    pub(crate) fn native_head(
        &self,
        native: &NativeNeed,
        target: &str,
    ) -> Result<busbar_contract::conn::HeadDefaults, ConnError> {
        let target = match (target, native.declared_target.as_deref()) {
            ("", Some(declared)) => declared,
            (named, _) => named,
        };
        let located = super::native_dial::locate(target).map_err(|_| ConnError::Refused)?;
        let natives = self.native.get().ok_or(ConnError::Refused)?;
        let lines = natives
            .client_lines(located.carrier)
            .ok_or(ConnError::Refused)?;
        // The lines the carrying transport declared it writes itself (`D_OWNED_HEAD`), shared.
        let carrier = natives.carrier(located.carrier).ok_or(ConnError::Refused)?;
        Ok(busbar_contract::conn::HeadDefaults {
            lines: Arc::clone(lines),
            states_length: true,
            owned: Arc::clone(&carrier.owned_head),
        })
    }

    /// THE NATIVE OPEN: `desc` on `caller`'s natively served `need`, held to everything a framed open is held to.
    /// `started` is the open's one clock reading. `native`, the deployment's reuse `posture` and whether the owner
    /// holds a core-held plaintext grant are read by the opener from one need book ([`NeedBook`]), no lock taken.
    pub(crate) fn open_native(
        &self,
        (caller, need): (super::InstanceId, super::NeedId),
        desc: &super::OpenDesc<'_>,
        (native, posture, owner_plaintext): (&NativeNeed, ReusePosture, bool),
        (started, open_timeout): (Instant, Duration),
        require_secure: bool,
        owned: Option<super::OwnedHead>,
        why: &mut Option<NeedRefusal>,
    ) -> Result<super::Held, ConnError> {
        let declared_target = native.declared_target.as_deref();
        let target = match (desc.target, declared_target) {
            ("", Some(declared)) => declared,
            (named, _) => named,
        };
        crate::conns::endpoint::named(target).map_err(|_| ConnError::Refused)?;
        let located = super::native_dial::locate(target).map_err(|_| {
            *why = Some(NeedRefusal::Policy(super::refusal_text::UNLOCATED));
            ConnError::Refused
        })?;
        // A credential on a connection that is not secured: refused here unless the opener's own judged
        // acceptance admits plaintext to the target (the instance's `insecure_transport`, never the owner-wide
        // switch nor a destination entry); where it does, the dial is judged on its located addresses
        // ([`loopback_clear`], in `dial_at`).
        let credential_in_clear = require_secure && !located.secure;
        if credential_in_clear && !desc.plaintext_accepted {
            return Err(ConnError::AuthRefused);
        }
        if let Some(declared) = declared_target {
            let pinned = super::native_dial::locate(declared).map_err(|_| ConnError::Refused)?;
            if !pinned
                .authority
                .eq_ignore_ascii_case(located.authority.as_str())
                || pinned.secure != located.secure
            {
                return Err(ConnError::Refused);
            }
        }
        if !super::scheme_admits(native.egress_class, located.secure) {
            *why = Some(NeedRefusal::Policy(super::refusal_text::PLAINTEXT));
            return Err(ConnError::Refused);
        }
        let natives = self.native.get();
        let Some((carrier, natives)) =
            natives.and_then(|natives| natives.carrier(located.carrier).map(|one| (one, natives)))
        else {
            crate::cold::conns::no_native_carrier(located.carrier);
            *why = Some(NeedRefusal::Policy(super::refusal_text::NO_CARRIER));
            return Err(ConnError::Refused);
        };
        // The operator's egress proxy is honoured here as on every other dial: a destination its choice
        // selects is tunnelled through it (`route::dial_through`), never dialled around it and never refused
        // for it.
        // The trust the configuration is taken from is decided here, once, and carried to the dial that
        // uses it (`PendingDial::judge`): the instance's own, or the store this selection loaded.
        let (tls, judge) = match &native.tls {
            Some(own) => (
                Some(Arc::clone(own)),
                crate::conns::egress_audit::Judge::Instance,
            ),
            None => self.tls_judged_for(target)?,
        };
        let (anchors, authority, anchored_as) = self.anchors_for(
            caller,
            need,
            desc.member,
            crate::off_path::conns::lowered(located.authority.as_str()),
            (native.tls.is_some(), native.tls_policy.as_ref()),
        )?;
        if anchors.as_ref().is_some_and(|a| {
            (a.key_pin.is_some() || !a.extra_anchors.is_empty()) && !located.secure
        }) {
            return Err(ConnError::Refused);
        }
        let reach = !desc.member.is_empty()
            && {
                busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
                true
            }
            && self
                .reaching
                .lock()
                .expect("reach")
                .get(caller, need, desc.member)
                .is_some_and(|(at, secure)| {
                    at.eq_ignore_ascii_case(located.authority.as_str()) && *secure == located.secure
                });
        let judged_class = crate::conns::guard::judged_class(
            native.egress_class,
            declared_target.is_some() && desc.member.is_empty(),
        );
        let core = self.reuse_sets.shard();
        // The open's one read of the guard's publication generation, before any lend or judgement: what a dialled
        // connection is recorded as judged under, and what a lent one must have been judged under (or after).
        let generation = crate::guard::generation();
        // SEC-2 (#297 option A): the opener's stated acceptance or the owner's core-held grant, nothing else.
        let plain = desc.plaintext_accepted
            || owner_plaintext
            || self.plaintext_admitted(located.authority.as_str());
        // A connection that is never lent again (a credential in clear rides only the one dialled for it) is
        // given no reuse key: it is closed when its answer is read, never parked in the idle set to idle forever.
        let lendable = located.secure || (plain && !credential_in_clear);
        let key =
            (lendable && posture.max_idle_per_host > 0 && desc.within.is_empty()).then(|| {
                self.reuse_sets.keyed(ReuseKey {
                    owner: caller,
                    need,
                    door: Arc::as_ptr(&carrier.port).cast::<()>() as usize,
                    authority,
                    secure: located.secure,
                    name: crate::off_path::conns::owned_name(located.name()),
                    class: (judged_class, native.egress_class),
                    reach,
                    anchored_as,
                    trust: tls.clone().map(super::reuse::Same::of),
                    sealed: anchors.clone().map(super::reuse::Same::of),
                    hash: 0,
                })
            });
        // A message-framing upstream (its transport declares it): the open is the upgrade; after its 101 the
        // exchange carries messages both ways and its connection is never kept or shared.
        let upgraded = carrier.messages;
        let sending = Sending {
            head: Some(NativeHead {
                method: crate::off_path::conns::owned_bytes(desc.method),
                target: crate::off_path::conns::owned_bytes(desc.head_target),
                fields: super::opening_fields(desc.fields, owned),
                // An open body states no length: the transport frames it its own way (DATA frames).
                body_len: (!desc.open_body && !desc.body.is_empty())
                    .then(|| desc.body.len() as u64),
                budget: (desc.timeout_ms != 0)
                    .then(|| started + Duration::from_millis(desc.timeout_ms)),
                // A sealed value crosses a connection that is not secured only by the destination's own
                // acceptance, never the owner-wide one.
                sealed_in_clear: self.sealed_in_clear(desc, located.authority.as_str()),
            }),
            body: desc.body.clone(),
            sent: 0,
        };
        let secure = located.secure;
        let dial = PendingDial {
            carrier: carrier.clone(),
            plain,
            located,
            tls,
            anchors,
            open_timeout,
            egress_class: native.egress_class,
            within: Within::from_slice(desc.within),
            credential_in_clear: credential_in_clear
                .then(|| (caller, Arc::clone(&native.clear_audited))),
            // Set below: the trust the selection above loaded moves to the kept reopen, and is cloned for
            // the dial only on the path that really dials (a lent connection takes none).
            judge: crate::conns::egress_audit::Judge::default(),
        };
        // What it takes to dial this same request again, kept while the evidence may still allow it.
        let reopen = again::Reopen {
            dial: dial.clone(),
            judged_class,
            reach,
        };
        let held = |state, key, kept: bool, judge: crate::conns::egress_audit::Judge| {
            let mut reopen = reopen;
            reopen.dial.judge = judge;
            let exchange = Exchange {
                state,
                sending: Some(sending),
                stream: None,
                ended: false,
                failed: None,
                cause: None,
                refused: None,
                key,
                reopen: Some(reopen),
                kept,
                redialled: false,
                resend: false,
                sealed: None,
                evidence: smallvec::SmallVec::new(),
                upgraded: upgraded.then(crate::outbound::upgraded::Upstream::new),
                last_text: None,
                closed_with: None,
                judged_under: generation,
                open_body: desc.open_body,
            };
            let mut held = super::Held::new().bounded(started, desc.timeout_ms);
            held.native = Some(NativeHeld::new(exchange, core));
            held
        };
        // Many requests on one connection: a connection in use on this core to the same key, whose session
        // multiplexes and takes another stream now, carries this exchange as one more stream. No dial, no
        // handshake, no socket. The key separates owner, need, trust, seal and reach, so a stream is never
        // opened on a connection another registration's trust made; the plaintext rule is the idle set's. A
        // credential in clear is never lent a connection: it rides only one dialled for it, its addresses judged
        // loopback ([`loopback_clear`]). Nor is one judged before the guard's last publication: an operator's
        // addition holds at the next exchange, and the open dials afresh through the guard.
        if let Some(shared) = key.as_ref().filter(|_| lendable).and_then(|key| {
            self.native_idle
                .lend_stream(core, key, started, posture, generation)
        }) {
            return Ok(held(State::Shared(shared), None, true, judge));
        }
        // HTTP keep-alive: an idle connection this core dialled to the same key carries the exchange (it was judged
        // when it was dialled, under this very key and the guard's publication still in force, and tunnelled then
        // where the operator's proxy carries it: nothing about the proxy is done again). A plaintext one is lent
        // only to an open whose own plaintext admission holds: the key does not carry the opener's acceptance, so
        // an open without it dials and is held to the plaintext rule.
        if let Some(conn) = key
            .as_ref()
            .filter(|_| lendable)
            .and_then(|key| self.native_idle.take(core, key, started, posture))
        {
            return Ok(held(State::Dialled(conn), key, true, judge));
        }
        // This open dials: the dial carries the trust its configuration was taken from.
        let mut dial = dial;
        dial.judge = judge.clone();
        let answer: Answer = Arc::new(Mutex::new((None, None, Vec::new())));
        let judged = self.judge_into(
            dial.located.authority.as_str(),
            secure,
            judged_class,
            reach,
            &answer,
        );
        // The operator's proxy, where its choice selects this destination: the target is judged first, as for
        // a direct dial, and the proxy's own host second (operator infrastructure). A target the guard refuses
        // is never shown to the proxy.
        let via = match &judged {
            Some(Err(_)) => None,
            _ => self.via_for(secure, dial.located.authority.as_str())?,
        };
        if via.is_some() && dial.credential_in_clear.is_some() {
            return Err(proxied_credential_refused(&dial, why));
        }
        let state = match (judged, via) {
            (None, via) => State::Judging {
                answer,
                dial,
                via,
                bound: DialBound::new(started, open_timeout),
            },
            (Some(Err(v)), _) => {
                crate::conns::egress_audit::dial_refused(
                    dial.located.authority.as_str(),
                    Some(dial.egress_class),
                    crate::conns::egress_audit::verdict_name(v),
                    None,
                    &mut None,
                );
                *why = Some(crate::cold::conns::verdict_reason(v, false));
                return Err(ConnError::Refused);
            }
            (Some(Ok(addr)), None) => {
                State::Dialled(dial_at(dial, addr, Vec::new(), &natives.storage, why)?)
            }
            (Some(Ok(addr)), Some(via)) => {
                // The target answered at once; the dial waits for the proxy's own judgement.
                answer.lock().expect("judgement").0 = Some(Ok(addr));
                State::Judging {
                    answer,
                    dial,
                    via: Some(via),
                    bound: DialBound::new(started, open_timeout),
                }
            }
        };
        Ok(held(state, key, false, judge))
    }

    /// One read of a native entry.
    pub(crate) fn read_native(
        &self,
        native: &NativeHeld,
        waker: &Waker,
        buf: &mut [u8],
        fields: Option<&mut busbar_contract::secure::SecureVec>,
    ) -> Result<Piece, ConnError> {
        let Some(storage) = self.native.get().map(|natives| &natives.storage) else {
            return Err(ConnError::Closed);
        };
        let Some(mut exchange) = native.begin(waker) else {
            return Err(ConnError::Pending);
        };
        let read = exchange.read(&mut Context::from_waker(waker), buf, fields, storage);
        // A message-framing upstream: what this read stated is kept in the entry for the reader's next question
        // (the kind of the piece it was handed; the code the far end closed with).
        if native.carries_messages() {
            match &read {
                Poll::Ready(Ok(piece)) if piece.kind == PieceKind::Body => {
                    native.said().read_piece(exchange.last_text);
                }
                Poll::Ready(Err(_)) => native.said().closed(exchange.closed_with),
                Poll::Ready(Ok(_)) | Poll::Pending => {}
            }
        }
        // A request the evidence allows to be sent again (a kept connection that turned out closed with
        // nothing sent, a stream the far end refused unprocessed, a busy connection) is judged and dialled
        // afresh here; the caller's read pends and its ticket is woken to drive the new dial.
        let again = self.redial_native(&mut exchange, waker);
        // A connection whose session states that it multiplexes is shared from here on: later opens to the
        // same key on this core ride it.
        self.native_idle
            .share(native.core, &mut exchange, self.posture());
        native.end(exchange);
        again?;
        match read {
            Poll::Pending => Err(ConnError::Pending),
            Poll::Ready(read) => read,
        }
    }

    /// One write on a native entry.
    pub(crate) fn write_native(
        &self,
        native: &NativeHeld,
        bytes: &[u8],
    ) -> Result<usize, ConnError> {
        let Some(storage) = self.native.get().map(|natives| &natives.storage) else {
            return Err(ConnError::Closed);
        };
        let Some(mut exchange) = native.begin(Waker::noop()) else {
            return Err(ConnError::Pending);
        };
        let wrote = exchange.write(&mut Context::from_waker(Waker::noop()), bytes, storage);
        let again = self.redial_native(&mut exchange, Waker::noop());
        native.end(exchange);
        again?;
        wrote
    }

    /// One message piece on a native entry whose upstream frames messages (`text` = the message's kind on
    /// its first piece; `end` = this piece ends the message; an empty piece with `end` after a finished
    /// message is the engine's close).
    pub(crate) fn write_native_message(
        &self,
        native: &NativeHeld,
        waker: &Waker,
        bytes: &[u8],
        (text, end): (bool, bool),
        close_on_empty: bool,
    ) -> Result<usize, ConnError> {
        let Some(storage) = self.native.get().map(|natives| &natives.storage) else {
            return Err(ConnError::Closed);
        };
        let Some(mut exchange) = native.begin(waker) else {
            return Err(ConnError::Pending);
        };
        let wrote = exchange.write_message(
            &mut Context::from_waker(waker),
            bytes,
            (text, end),
            close_on_empty,
            storage,
        );
        let again = self.redial_native(&mut exchange, waker);
        // A connection whose session states that it multiplexes is shared from here on: later opens to the
        // same key on this core ride it.
        self.native_idle
            .share(native.core, &mut exchange, self.posture());
        native.end(exchange);
        again?;
        wrote
    }

    /// Whether a native entry's connection has landed (dialled, secured, nothing queued).
    pub(crate) fn landed_native(
        &self,
        native: &NativeHeld,
        waker: &Waker,
    ) -> Result<(), ConnError> {
        let Some(storage) = self.native.get().map(|natives| &natives.storage) else {
            return Err(ConnError::Closed);
        };
        let Some(mut exchange) = native.begin(waker) else {
            return Err(ConnError::Pending);
        };
        let mut cx = Context::from_waker(waker);
        let landed = match exchange.connected(&mut cx, storage) {
            Poll::Pending => Err(ConnError::Pending),
            Poll::Ready(Err(error)) => Err(error),
            Poll::Ready(Ok(())) => match &mut exchange.state {
                State::Dialled(conn) => match conn.poll_flushed(&mut cx) {
                    Poll::Pending => Err(ConnError::Pending),
                    Poll::Ready(Ok(())) => Ok(()),
                    Poll::Ready(Err(failure)) => Err(exchange.attempt_failed(&failure)),
                },
                // A shared connection landed when the exchange that dialled it did.
                State::Shared(_) => Ok(()),
                State::Judging { .. } | State::Gone => Err(ConnError::Closed),
            },
        };
        let again = self.redial_native(&mut exchange, waker);
        // A connection whose session states that it multiplexes is shared from here on: later opens to the
        // same key on this core ride it.
        self.native_idle
            .share(native.core, &mut exchange, self.posture());
        native.end(exchange);
        again?;
        landed
    }

    /// The kind of the message the body piece last read from a native entry belongs to
    /// (`PollConns::message_text`); `None` for an entry whose upstream does not frame messages.
    pub(crate) fn native_message_text(native: &NativeHeld) -> Option<bool> {
        if !native.carries_messages() {
            return None;
        }
        native.said().text()
    }

    /// The code a native entry's message-framing upstream closed with (`PollConns::close_code`); `None` for an
    /// entry whose upstream does not frame messages.
    pub(crate) fn native_close_code(native: &NativeHeld) -> Option<u32> {
        if !native.carries_messages() {
            return None;
        }
        native.said().close_code()
    }

    /// Why a native entry failed, where it did.
    pub(crate) fn native_cause(native: &NativeHeld) -> Option<ConnCause> {
        let exchange = native.begin(Waker::noop())?;
        let cause = exchange
            .cause
            .clone()
            .or_else(|| exchange.connection().and_then(|conn| conn.cause().cloned()));
        native.end(exchange);
        cause
    }

    /// Why a native entry's judgement or dial failed before a line existed, where it did.
    pub(crate) fn native_refusal(native: &NativeHeld) -> Option<NeedRefusal> {
        let exchange = native.begin(Waker::noop())?;
        let refused = exchange.refused.clone();
        native.end(exchange);
        refused
    }

    /// THE NATIVE CLOSE: the connection goes back to its core's idle set when its answer was read whole and it can
    /// carry another exchange; otherwise its unfinished stream is reset and it is closed. No lock is held while it
    /// writes.
    pub(crate) fn close_native(&self, native: &NativeHeld) {
        let Some(exchange) = native.take() else {
            return;
        };
        let judged_under = exchange.judged_under;
        match exchange.release() {
            Ok((key, conn)) => {
                // The close's one clock reading: when the connection began to idle.
                let now = crate::clock::now();
                self.native_idle.put(
                    native.core,
                    key,
                    Kept { conn, judged_under },
                    now,
                    self.posture(),
                );
            }
            Err(Some(conn)) => conn.close(),
            Err(None) => {}
        }
    }
}

/// What [`credential_in_clear_audited`] wrote, as the tests read it back (the admin audit lands only in the
/// store-backed log, which a connector test has none of).
#[cfg(test)]
pub(crate) mod audited {
    use std::sync::Mutex;

    static RECORDS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pub(crate) fn record(resource: &str) {
        RECORDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(resource.to_owned());
    }

    /// The records written so far whose resource names `addr`.
    pub(crate) fn naming(addr: &str) -> Vec<String> {
        RECORDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|resource| resource.contains(addr))
            .cloned()
            .collect()
    }
}
