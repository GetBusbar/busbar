// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONNECTION TABLE ([`Connector`]) and every module the connector serves a request through: the
//! connector's request-path tree (its marker is on `mod conns` in lib.rs). What it needs off the
//! request path lives beside it, in `crate::cold` (refusal text) and `crate::off_path` (once per
//! configuration or process).

// Unix process groups go through rustix (no unsafe); the Windows job objects and ACLs are busbar-ffi's calls.
pub mod child_job;
pub mod clock;
pub mod egress_audit;
pub mod endpoint;
pub mod fetch;
pub mod framed_stream;
pub mod guard;
pub mod io;
pub mod io_compat;
pub mod listen;
pub(crate) mod native_conns;
pub mod native_dial;
pub mod process;
pub mod proxy;
pub mod proxy_route;
pub mod raw_progress;
pub mod reuse;
pub mod secure_vec;
pub mod socket;
#[cfg(any(test, feature = "test-support"))]
pub use crate::off_path::conns::test_support;
// Loopback stand-ins for the far side of a dial: a scripted HTTP/1.1 provider and a CONNECT proxy,
// declared beside the test kit off the request-path tree.
#[cfg(any(test, feature = "test-support"))]
pub use crate::off_path::conns::test_support_far_ends;
// Row 18 T6: the process count of dialled sessions closed on their residue, defined once in the cold
// module beside its audit row; exported (the static itself, no copy) for whoever reports the process.
pub use crate::cold::conns::RESIDUE_CLOSED;
pub mod tls;

use foldhash::{HashMap, HashMapExt as _, HashSet, HashSetExt as _};
use std::future::Future as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use busbar_contract::conn::codes::{EGRESS_LOOPBACK_ALLOWED, EGRESS_OPEN_WEB};
use busbar_contract::conn::{
    ConnCause, ConnId, ConnSlab, Conns, DeclaredConns, HeadDefaults, InstanceId, LocatedTarget,
    NeedId, NeedRefusal, OpenDesc, OwnedHead, Piece, PollConns, Ticket, NO_TICKET,
};
use busbar_contract::rendering::ReadNeed;
use busbar_contract::services::codes::{DEST_NO_ADDRESSES, DEST_UNRESOLVABLE};
// Named by tests as `crate::ConnError`.
pub(crate) use busbar_contract::conn::ConnError;
use busbar_contract::transport::ConnFacts;
use busbar_plugin_sdk::plane::CARRIER_DEFAULT;

use crate::cold::conns::verdict_reason;
use crate::reuse::{ReusePosture, ReuseSets};

/// How the host wakes a caller's ticket, naming the caller that handed it the ticket: the supplier
pub type WakeTicket = busbar_contract::conn::ConnWake;

/// A `DEST_*` verdict (`busbar_contract::services::codes::service`) refusing a dial.
pub type Verdict = u64;

/// Where a pended judgement goes: the address to dial, or the verdict refusing it. Called once,
pub type Judged = Box<dyn FnOnce(Result<SocketAddr, Verdict>) + Send>;

/// Where a pended judgement goes with the name's OTHER admitted addresses, in the resolver's order:
/// on the pinned address's port, handed over as the resolver's own list (none with a refusal).
pub type JudgedAll = Box<dyn FnOnce(Result<SocketAddr, Verdict>, Vec<std::net::IpAddr>) + Send>;

/// A need's `egress_class` `0`: the connector's default class (`busbar_contract::conn::codes::EGRESS_DEFAULT`).
pub const DEFAULT_CLASS: u32 = 0;

/// THE KERNEL'S DESTINATION JUDGE, as a dial reaches it (`dest.judge`, R-K): every authority the
pub trait DialJudge: Send + Sync {
    /// Judge a transport-located authority with independent security intent and egress class.
    fn judge_target_all(
        &self,
        target: busbar_kernel::host_services::Destination<'_>,
        reach: bool,
        done: JudgedAll,
    ) -> Option<Result<SocketAddr, Verdict>> {
        if !scheme_admits(target.egress_class, target.secure) {
            return Some(Err(busbar_contract::services::codes::DEST_PLAINTEXT));
        }
        self.judge_dial_all(target.authority, target.egress_class, reach, done)
    }

    /// Static policy for an explicit transport destination.
    fn judge_target_static(
        &self,
        target: busbar_kernel::host_services::Destination<'_>,
    ) -> Option<Verdict> {
        if !scheme_admits(target.egress_class, target.secure) {
            return Some(busbar_contract::services::codes::DEST_PLAINTEXT);
        }
        self.judge_static(target.authority, target.egress_class)
    }

    /// Replace the bootstrap listener-port metadata before the effective plugins open.
    fn own_ports_applied(&self, _ports: &[u16]) {}

    /// Judge `dest` (`host:port`) under egress class `class`.
    fn judge_dial(
        &self,
        dest: &str,
        class: u32,
        done: Judged,
    ) -> Option<Result<SocketAddr, Verdict>>;

    /// [`DialJudge::judge_dial`] for a destination the dialling need holds a PRIVATE REACH to (the
    fn judge_dial_reaching(
        &self,
        dest: &str,
        class: u32,
        done: Judged,
    ) -> Option<Result<SocketAddr, Verdict>> {
        self.judge_dial(dest, class, done)
    }

    /// [`DialJudge::judge_dial`] (with the need's private reach when `reach`) whose pended answer
    fn judge_dial_all(
        &self,
        dest: &str,
        class: u32,
        reach: bool,
        done: JudgedAll,
    ) -> Option<Result<SocketAddr, Verdict>> {
        let done: Judged = Box::new(move |v| done(v, Vec::new()));
        if reach {
            self.judge_dial_reaching(dest, class, done)
        } else {
            self.judge_dial(dest, class, done)
        }
    }

    /// THE STATIC ARM ALONE: the refusal `dest` (`host:port`) meets under class `class` before any
    fn judge_static(&self, dest: &str, class: u32) -> Option<Verdict> {
        let _ = (dest, class);
        None
    }
}

/// Any function of the judge's shape is a judge: [`process::judge`] joins the deployment's one
impl<F> DialJudge for F
where
    F: Fn(&str, u32, Judged) -> Option<Result<SocketAddr, Verdict>> + Send + Sync,
{
    fn judge_dial(
        &self,
        dest: &str,
        class: u32,
        done: Judged,
    ) -> Option<Result<SocketAddr, Verdict>> {
        self(dest, class, done)
    }
}

/// The longest text an [`IpAddr`] displays as (an IPv6 address with an embedded IPv4 tail).
pub(crate) const IP_TEXT: usize = 46;

/// The longest text a [`SocketAddr`] displays as (`[` IPv6 `%` scope `]:` port).
pub(crate) const SOCKET_TEXT: usize = 64;

/// A value's display text, written into a fixed buffer on the stack: the text of an address the
/// connector hands on as `&str`, without a `String` per call. Text past `N` bytes is cut short
/// (the address texts it is sized for never are).
#[derive(Clone, Copy)]
pub(crate) struct StackText<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> std::fmt::Debug for StackText<N> {
    /// As the text's own `str` shows.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> StackText<N> {
    /// `value`'s display text.
    pub(crate) fn of(value: &dyn std::fmt::Display) -> Self {
        use std::fmt::Write as _;
        let mut text = Self {
            buf: [0; N],
            len: 0,
        };
        let _ = write!(text, "{value}");
        text
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

impl<const N: usize> std::fmt::Write for StackText<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        let into = self.buf.get_mut(self.len..end).ok_or(std::fmt::Error)?;
        into.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The judge a connector built with none holds: an IP literal is its own address, judged by the
pub(crate) struct LiteralsOnly(pub(crate) guard::Guard);

impl DialJudge for LiteralsOnly {
    fn judge_dial(&self, dest: &str, class: u32, _: Judged) -> Option<Result<SocketAddr, Verdict>> {
        let Some(at) = socket::address_of(dest) else {
            return Some(Err(busbar_contract::services::codes::DEST_UNRESOLVABLE));
        };
        let host = StackText::<IP_TEXT>::of(&at.ip());
        Some(
            self.0
                .judge_answer(host.as_str(), &[at.ip()], class)
                .map(|()| at)
                .map_err(|r| r.verdict),
        )
    }

    fn judge_dial_reaching(
        &self,
        dest: &str,
        class: u32,
        _: Judged,
    ) -> Option<Result<SocketAddr, Verdict>> {
        let Some(at) = socket::address_of(dest) else {
            return Some(Err(busbar_contract::services::codes::DEST_UNRESOLVABLE));
        };
        let host = StackText::<IP_TEXT>::of(&at.ip());
        Some(
            self.0
                .judge_answer_with(host.as_str(), &[at.ip()], class, false, true)
                .map(|()| at)
                .map_err(|r| r.verdict),
        )
    }
}

/// THE SCHEME RULE OF A NEED'S EGRESS CLASS (`abi::host::conn::connector`, `EGRESS_*`), held
pub(crate) fn scheme_admits(egress_class: u32, secure: bool) -> bool {
    egress_class != EGRESS_OPEN_WEB || secure
}

///
/// WHETHER A CARRIER'S CLEARTEXT WINDOW ([`compose::Connection::hold_clear_window`]) may stand in
/// for the plaintext rule in `egress_class`: never in `loopback-allowed`, whose ABI contract
/// (`EGRESS_LOOPBACK_ALLOWED`) is a secure connection or plaintext to loopback, so a carrier there
/// is refused at its dial unless it is secure or its owner's acceptance admits plaintext to loopback.
fn carrier_window_admits(egress_class: u32) -> bool {
    egress_class != EGRESS_LOOPBACK_ALLOWED
}

///
/// THE ONE PLAINTEXT RULE (every class; SEC-2: nothing hard-coded exempt, not loopback): a dial
/// that is not secured from its first byte is admitted only when its opener's core-held
/// `insecure_transport.accept` admits plaintext to it ([`Planned::plaintext_accepted`], #297 option
/// A) or an exact `outbound.tls.destinations` entry admits plaintext to it (`plain_admitted`, which a carrier that
/// upgrades later also carries: its cleartext window is held on the connection instead,
/// [`compose::Connection::hold_clear_window`]). `open-web` never admits plaintext.
pub(crate) fn class_admits(
    egress_class: u32,
    secure: bool,
    plain_admitted: bool,
    within: &[IpAddr],
    addr: SocketAddr,
) -> bool {
    (within.is_empty() || within.contains(&addr.ip()))
        && match egress_class {
            EGRESS_OPEN_WEB => secure,
            // The class's ABI contract narrows (never widens) the rule: plaintext only to loopback.
            EGRESS_LOOPBACK_ALLOWED => secure || (plain_admitted && guard::is_loopback(addr.ip())),
            _ => secure || plain_admitted,
        }
}

/// WHAT A JUDGEMENT THAT PENDED ON A RESOLUTION ANSWERS THE CONNECTION'S CALLER. A name that did
fn pended_verdict(v: Verdict) -> ConnError {
    match v {
        DEST_UNRESOLVABLE | DEST_NO_ADDRESSES => ConnError::Fault,
        _ => ConnError::Refused,
    }
}

/// THE REFUSAL TEXTS (host-only, [`NeedRefusal`]): static, naming no hop (the renderer names it)
/// and only keys the operator can set.
pub(crate) mod refusal_text {
    /// The URL carries userinfo.
    pub(crate) const CREDENTIALED: &str =
        "the URL carries userinfo; busbar never sends credentials embedded in a URL";
    /// No loaded transport serves the need's scheme.
    pub(crate) const UNSERVED: &str = "busbar serves no transport for the URL's scheme";
    /// The target is malformed or not located by its transport.
    pub(crate) const UNLOCATED: &str = "the target is not a host busbar can dial";
    /// The need names a target or trust the configuration does not provide.
    pub(crate) const UNRESOLVED: &str =
        "the need names a target or trust anchors the configuration does not provide";
    /// Plaintext to a destination whose class asks for connection security.
    pub(crate) const PLAINTEXT: &str = "plaintext is not admitted to this destination";
    /// None of the above.
    pub(crate) const CHECKS: &str = "the connector's own checks refused the target";
    /// The build assigns no transport image the destination's carrier.
    pub(crate) const NO_CARRIER: &str =
        "no transport image carries this destination's protocol in this build";
}

/// A guard verdict in words (never `guard::Refusal`'s Display: its catch-all and the operator's
/// blocked list would be misnamed).
pub(crate) const fn verdict_text(v: Verdict) -> &'static str {
    use busbar_contract::services::codes::{
        DEST_INTERNAL, DEST_METADATA, DEST_NO_HOST, DEST_OBFUSCATED, DEST_PLAINTEXT, DEST_SCHEME,
    };
    match v {
        DEST_METADATA => {
            "the destination guard refuses a cloud-metadata host or a host listed in \
             security.blocked_metadata_hosts"
        }
        DEST_INTERNAL => {
            "the destination guard refuses an internal or loopback address (enable allow_private on its upstream registration to allow it)"
        }
        DEST_OBFUSCATED => {
            "the destination guard refuses an alternate IPv4 spelling; write the address in \
             dotted-quad form"
        }
        DEST_NO_HOST => "the destination guard cannot judge the host, so it refuses it",
        DEST_PLAINTEXT => refusal_text::PLAINTEXT,
        DEST_SCHEME => "the destination guard does not admit the scheme",
        DEST_UNRESOLVABLE => "the name did not resolve",
        DEST_NO_ADDRESSES => "the name resolved to no addresses",
        _ => refusal_text::CHECKS,
    }
}

/// Why a caller's head is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadRefused {
    /// A line break or NUL in the head, or a framing field (the host frames every request).
    Malformed,
    /// A field that would re-target the request ([`retargets`]).
    Retargets,
}

/// The reason a re-targeting head's refusal is audited under: fixed core text, never a field's
/// name or value.
pub(crate) const RETARGETING_FIELD: &str = "retargeting-field";

/// Whether caller field `name` would re-target its request: `host` (an HTTP/1.1 framer lets it
/// stand in for the authority) or any pseudo-field (`:authority`, `:path`, `:scheme`, `:method`,
/// `:protocol`: an HTTP/2 or HTTP/3 framer reads them as the request's own). The host writes the
/// authority of every connection from its located, judged target (`H_AUTHORITY`).
/// `x-forwarded-host` and `forwarded` are not among them: they stay plain fields, sent as written
/// and never read or trusted by core.
fn retargets(name: &str) -> bool {
    let name = name.trim();
    name.eq_ignore_ascii_case("host") || name.starts_with(':')
}

/// Caller-owned request fields cannot set framing or the authority: a malformed head, else one
/// carrying a field that would re-target the request, from any opener and for every owner alike,
/// is refused, never sent beside the host's own authority.
fn head_refusal(desc: &OpenDesc<'_>) -> Option<HeadRefused> {
    const FRAMING: [&str; 2] = ["content-length", "transfer-encoding"];
    let breaks = |b: &[u8]| b.iter().any(|c| matches!(c, b'\r' | b'\n' | b'\0'));
    let malformed = breaks(desc.target.as_bytes())
        || breaks(desc.method)
        || breaks(desc.head_target)
        || desc.fields.iter().any(|(name, value)| {
            let name_is = |f: &str| name.trim().eq_ignore_ascii_case(f);
            breaks(name.as_bytes()) || breaks(value) || FRAMING.iter().any(|f| name_is(f))
        });
    if malformed {
        return Some(HeadRefused::Malformed);
    }
    desc.fields
        .iter()
        .any(|(name, _)| retargets(name))
        .then_some(HeadRefused::Retargets)
}

/// The opening's fields: the head the opener built and moved in ([`Conns::open_owned`]), kept as
/// it is; else a copy of the borrowed head an opener lent.
fn opening_fields(fields: &[(&str, &[u8])], owned: Option<OwnedHead>) -> Vec<(String, Vec<u8>)> {
    if let Some(owned) = owned {
        return owned.into_fields();
    }
    busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::OutboundHead);
    crate::off_path::conns::copied_fields(fields)
}

/// Host defaults remain in the signed wire head, but cannot authorize caller framing fields.
fn request_head_refusal(
    caller: InstanceId,
    need: NeedId,
    desc: &OpenDesc<'_>,
) -> Option<HeadRefused> {
    let Some(completed) = desc.completed_head else {
        return head_refusal(desc);
    };
    let Some(count) = completed.caller_field_count(caller, need, desc) else {
        return Some(HeadRefused::Malformed);
    };
    let caller_head = OpenDesc {
        fields: &desc.fields[..count],
        completed_head: None,
        ..desc.clone()
    };
    head_refusal(&caller_head)
}

/// A judgement's answer once it came, and the waker of the read or wait that found none.
type Answer = Arc<
    Mutex<(
        Option<Result<SocketAddr, Verdict>>,
        Option<Waker>,
        Vec<SocketAddr>,
    )>,
>;

/// The trust anchors sealed per destination (the transport pin), by the need's owner, the need and
pub(crate) type Anchored = Mutex<HashMap<(InstanceId, NeedId, String), Arc<tls::client::Sealed>>>;

/// THE REGISTRATIONS' SEALS AT ONE DESTINATION: each registration's seal at its authority, by name
/// (`None`: it holds no anchors), in name order. An open naming no registration sealed there is held
/// to the one answer they and the destination's own seal all give, and refused where they disagree:
/// a pin nobody enforces is refused, never dropped, and no registration's anchors are erased by
/// another's.
#[derive(Default)]
pub(crate) struct Registered {
    pub(crate) members: std::collections::BTreeMap<String, Option<Arc<tls::client::Sealed>>>,
}

impl Registered {
    /// What an open naming no registration is held to, with the destination's `own` seal: the one
    fn held(
        &self,
        own: Option<&Arc<tls::client::Sealed>>,
    ) -> Result<Option<Arc<tls::client::Sealed>>, ConnError> {
        let mut seals = own
            .into_iter()
            .map(Some)
            .chain(self.members.values().map(Option::as_ref));
        let Some(first) = seals.next() else {
            return Ok(None);
        };
        if seals.all(|other| same_anchors(first, other)) {
            Ok(first.cloned())
        } else {
            Err(ConnError::Refused)
        }
    }
}

/// Whether two seals hold a connection to the same: the same key pin and the same client identity
fn same_anchors(
    a: Option<&Arc<tls::client::Sealed>>,
    b: Option<&Arc<tls::client::Sealed>>,
) -> bool {
    let pins = a.and_then(|s| s.key_pin.as_deref()) == b.and_then(|s| s.key_pin.as_deref());
    let identities = match (
        a.and_then(|s| s.identity.as_deref()),
        b.and_then(|s| s.identity.as_deref()),
    ) {
        (None, None) => true,
        (Some(x), Some(y)) => x.cert == y.cert,
        _ => false,
    };
    let roots = a.map(|s| s.extra_anchors.as_slice()).unwrap_or_default()
        == b.map(|s| s.extra_anchors.as_slice()).unwrap_or_default();
    pins && identities && roots
}

/// The trust anchors sealed per REGISTRATION, by the need's owner, the need and the registration's
/// name: its authority, its seal, and its name, made shared once as it is sealed (an open held to it
/// shares the name in its reuse set key).
pub(crate) type MemberAnchored =
    Mutex<ByMember<(String, Option<Arc<tls::client::Sealed>>, Arc<str>)>>;

/// What is held per registration: by the need's owner, then the need, then the registration's
/// name, so a lookup borrows the name and an owner's entries go with it in one removal.
pub(crate) struct ByMember<V>(pub(crate) HashMap<InstanceId, HashMap<NeedId, HashMap<String, V>>>);

impl<V> Default for ByMember<V> {
    fn default() -> Self {
        Self(HashMap::default())
    }
}

impl<V> ByMember<V> {
    fn get(&self, owner: InstanceId, need: NeedId, member: &str) -> Option<&V> {
        self.0.get(&owner)?.get(&need)?.get(member)
    }

    pub(crate) fn remove(&mut self, owner: InstanceId, need: NeedId, member: &str) -> Option<V> {
        self.0.get_mut(&owner)?.get_mut(&need)?.remove(member)
    }

    /// Every entry `owner` holds goes.
    pub(crate) fn forget(&mut self, owner: InstanceId) {
        self.0.remove(&owner);
    }
}

/// Wakers held once each, in the order they first registered (woken first registered, first
/// woken): a repeat registration is found by its [`waker_key`] in `held`, never by a scan of those
/// held.
#[derive(Default)]
struct Wakers {
    held: HashSet<(usize, usize)>,
    order: Vec<Waker>,
}

impl Wakers {
    /// Wake every held waker, in registration order.
    fn wake_all(self) {
        for waker in self.order {
            waker.wake();
        }
    }
}

/// What [`Waker::will_wake`] compares two wakers by: their data pointer and their vtable.
fn waker_key(waker: &Waker) -> (usize, usize) {
    (
        waker.data().addr(),
        std::ptr::from_ref(waker.vtable()).addr(),
    )
}

/// The address set a pended dial's pinned address must be in, held inline for the usual few.
type Within = smallvec::SmallVec<[IpAddr; 4]>;

/// Whether a target judgement's refusal is only that the name does not resolve HERE: behind a
pub(crate) fn unresolved_here(verdict: Verdict) -> bool {
    verdict == DEST_UNRESOLVABLE || verdict == DEST_NO_ADDRESSES
}

/// One connection the connector holds for its owner: the line it rides and the stream it reads
pub(crate) struct Held {
    /// THE REQUEST'S WHOLE BOUND until its answer (`OpenDesc::timeout_ms`; `None` = unbounded
    due: Mutex<Option<Due>>,
    /// The exchange, dialled natively ([`native_conns`]); `None` only while its open builds it.
    native: Option<native_conns::NativeHeld>,
}

/// The open's bound when the caller states none.
pub const DEFAULT_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether `name` is a field only a member program reads (its expected instance or generation).
fn is_expected_field(name: &str) -> bool {
    name.trim()
        .eq_ignore_ascii_case(busbar_contract::conn::PROGRAM_EXPECT_INSTANCE_FIELD)
        || name
            .trim()
            .eq_ignore_ascii_case(busbar_contract::conn::PROGRAM_EXPECT_GENERATION_FIELD)
}

/// The instant a request's `timeout_ms` (the plugin's own number, unclamped: `RequestPiece` and
fn due_at(now: std::time::Instant, timeout_ms: u64) -> Option<std::time::Instant> {
    if timeout_ms == 0 {
        return None;
    }
    now.checked_add(Duration::from_millis(timeout_ms))
}

/// THE WHOLE REQUEST'S BOUND (`RequestPiece::timeout_ms`, BUSBAR-1.6.0.md:4890 "timeout clamped to
/// the deadline class"; the `call` class, :3496-3505): from the open, through the dial, the
/// judgement, the handshake and the send, until the far end's FIRST piece of its answer. Past it a
/// read is answered [`ConnError::Timeout`], and a reader waiting on the connection is woken to read
/// it. Once an answer has begun the bound is spent: what bounds a streamed answer is its own class,
/// as its reader keeps it, never this one (an answer cut mid-stream by a time-to-answer bound would
/// be a different outcome from the one the reader chose).
#[derive(Clone)]
pub(crate) struct Due {
    at: std::time::Instant,
    timer: Arc<std::sync::OnceLock<Mutex<Option<DeadlineTimer>>>>,
    wake: Arc<DeadlineWake>,
}

type DeadlineTimer = std::pin::Pin<Box<tokio::time::Sleep>>;

#[derive(Clone, Copy)]
pub(crate) enum DeadlineInterest {
    Ticket(Ticket),
    Task,
}

#[derive(Default)]
struct DeadlineWaiters {
    tickets: HashMap<Ticket, Waker>,
    tasks: Wakers,
}

#[derive(Default)]
pub(crate) struct DeadlineWake {
    cancelled: AtomicBool,
    waiters: Mutex<DeadlineWaiters>,
}

impl DeadlineWake {
    fn register(&self, interest: DeadlineInterest, waker: &Waker) {
        if matches!(interest, DeadlineInterest::Ticket(NO_TICKET)) {
            return;
        }

        let mut fresh = Some(waker.clone());
        let previous = {
            let mut waiters = self.waiters.lock().expect("deadline waiters");
            if self.cancelled.load(Ordering::Acquire) {
                None
            } else {
                match interest {
                    DeadlineInterest::Ticket(ticket) => {
                        waiters.tickets.insert(ticket, fresh.take().unwrap())
                    }
                    DeadlineInterest::Task => {
                        if waiters.tasks.held.insert(waker_key(waker)) {
                            waiters.tasks.order.push(fresh.take().unwrap());
                        }
                        None
                    }
                }
            }
        };
        drop(previous);
        drop(fresh);
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let waiters = std::mem::take(&mut *self.waiters.lock().expect("deadline waiters"));
        drop(waiters);
    }
}

impl Wake for DeadlineWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiters = std::mem::take(&mut *self.waiters.lock().expect("deadline waiters"));
        for waker in waiters.tickets.into_values() {
            waker.wake();
        }
        waiters.tasks.wake_all();
    }
}

impl Due {
    fn new(at: std::time::Instant) -> Self {
        Self {
            at,
            timer: Arc::default(),
            wake: Arc::default(),
        }
    }

    fn cancel(&self) {
        self.wake.cancel();
        let timer = self
            .timer
            .get()
            .and_then(|slot| slot.lock().expect("deadline timer").take());
        drop(timer);
    }

    /// Poll the one timer outside every host guard. Copies retain one clock across polls.
    fn check(&self) -> Result<(), ConnError> {
        if self.wake.cancelled.load(Ordering::Acquire) {
            return Ok(());
        }
        if crate::clock::now() >= self.at {
            return Err(ConnError::Timeout);
        }
        let _entered = crate::io::enter_process_runtime();
        if tokio::runtime::Handle::try_current().is_ok() {
            let slot = self.timer.get_or_init(|| {
                Mutex::new(Some(Box::pin(tokio::time::sleep_until(
                    tokio::time::Instant::from_std(self.at),
                ))))
            });
            let timer = slot.lock().expect("deadline timer").take();
            let Some(mut timer) = timer else {
                return Ok(());
            };
            let waker = Waker::from(self.wake.clone());
            let ready = std::pin::Pin::new(&mut timer)
                .poll(&mut Context::from_waker(&waker))
                .is_ready();
            let mut timer = Some(timer);
            let previous = {
                let mut slot = slot.lock().expect("deadline timer");
                if !self.wake.cancelled.load(Ordering::Acquire) {
                    slot.replace(timer.take().expect("the polled timer"))
                } else {
                    None
                }
            };
            drop(previous);
            drop(timer);
            if ready {
                return Err(ConnError::Timeout);
            }
        }
        Ok(())
    }
}

impl Held {
    /// An entry with no bound and no exchange yet.
    pub(crate) fn new() -> Self {
        Held {
            due: Mutex::new(None),
            native: None,
        }
    }

    /// Bounded by `timeout_ms` from `now` (the op's one clock reading) until its answer begins;
    /// `0`, or a bound no instant can
    fn bounded(self, now: std::time::Instant, timeout_ms: u64) -> Self {
        if let Some(at) = due_at(now, timeout_ms) {
            *self.due.lock().expect("due") = Some(Due::new(at));
        }
        self
    }

    fn watch_deadlines(&self, interest: DeadlineInterest, waker: &Waker) {
        let due = self.due.lock().expect("due").clone();
        let now = crate::clock::now();
        if let Some(due) = due.filter(|due| now < due.at) {
            due.wake.register(interest, waker);
        }
    }

    /// [`ConnError::Timeout`] once the bound has passed; subscribers are woken when it passes.
    fn within_due(&self) -> Result<(), ConnError> {
        let due = self.due.lock().expect("due").clone();
        due.map_or(Ok(()), |d| d.check())
    }

    /// The answer began: the bound is spent.
    fn answered(&self) {
        let due = self.due.lock().expect("due").take();
        if let Some(due) = &due {
            due.cancel();
        }
        drop(due);
    }
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held").finish_non_exhaustive()
    }
}

/// A need as an instance declared it, whole, the answer its declaration got, and why its latest
/// `declare` or `open` failed before any connection existed (host-only, [`NeedRefusal`]).
pub(crate) type Declared = (ReadNeed, Result<(), ConnError>, Option<NeedRefusal>);

type TlsPolicy = (
    Arc<rustls::ClientConfig>,
    busbar_contract::transport::trust::EgressTrust,
);

/// THE CONNECTOR: the host side of the connection table.
pub struct Connector {
    pub(crate) slab: ConnSlab<Held>,
    /// Every need an instance declared through [`DeclaredConns::declare`], whole, and the answer
    pub(crate) declared: Mutex<HashMap<(InstanceId, NeedId), Declared>>,
    pub(crate) tls: Option<Arc<rustls::ClientConfig>>,
    pub(crate) tls_policy: Option<busbar_contract::transport::trust::EgressTrust>,
    wake: WakeTicket,
    judge: Arc<dyn DialJudge>,
    /// One listener per inbound need.
    /// The per-worker reuse sets of dialled connections.
    pub(crate) reuse_sets: ReuseSets,
    /// The trust anchors each sealed destination's connections are held to.
    pub(crate) anchored: Anchored,
    /// The trust anchors each sealed REGISTRATION's own connections are held to: two registrations
    pub(crate) member_anchored: MemberAnchored,
    /// The registrations' seals at each destination, by the need's owner, the need and the
    pub(crate) registered: Mutex<HashMap<(InstanceId, NeedId, String), Registered>>,
    /// The core-selected registrations holding private reach, by the need's
    pub(crate) reaching: Mutex<ByMember<(String, bool)>>,
    /// THE ABI RULES FLAGGED, once per instance and code ([`Connector::flag_once`]): BUSBAR-6017 (a
    /// retired need shape), 6014 (a refused call) and 6015 (an honoured deprecated value), each
    /// logged and audited the first time an instance meets it; its flags go when it retires.
    pub(crate) flagged: Mutex<HashSet<(InstanceId, u16)>>,
    /// THE PROXY ENVIRONMENT ([`proxy`]); `None` = every dial direct.
    proxy: Option<Arc<proxy::ProxyChoice>>,
    /// THE OUTBOUND TLS TRUST STORE (`outbound.tls`), selected by the guard-judged dial host;
    /// empty = the connector's own config (`tls`) for every dial.
    trust: arc_swap::ArcSwapOption<tls::store::TrustStore>,
    /// `outbound.proxy_resolution: local` (the default, `true`): behind a proxy the target must
    /// resolve here, every address it answers is judged, and the CONNECT names the judged
    /// address; `proxy` (`false`): a name that does not resolve here is CONNECTed by name and its
    /// address check is the proxy's (BUSBAR-3149 at boot).
    proxy_by_address: std::sync::atomic::AtomicBool,
    /// Requests sent again on a fresh connection from the evidence of what was sent
    /// (`native_conns/again.rs`): a kept connection that turned out closed, a stream the far end
    /// refused unprocessed, a busy connection.
    redials: std::sync::atomic::AtomicU64,
    /// Opens refused for a head field that would re-target the request ([`retargets`]), from any
    /// opener: counted here, audited once per destination per window.
    retargets_refused: std::sync::atomic::AtomicU64,
    /// THE NATIVE CARRIERS ([`Connector::carry_natively`]): the transport instance the build assigned each
    /// outbound carrier, and the account their sessions are charged to; set once at boot, held for the process.
    pub(crate) native: std::sync::OnceLock<native_conns::Natives>,
    /// THE NEED BOOK ([`native_conns::NeedBook`]): each need's place in the table, declared timeout and native
    /// record, each owner's plaintext grant, and the reuse posture, read by every open and close
    /// without a lock. Written only through [`Connector::write_need_book`] (cold path).
    pub(crate) need_book: arc_swap::ArcSwap<native_conns::NeedBook>,
    /// The need book's one writer at a time: taken by the cold path only, never by an open, a read or a close.
    pub(crate) need_book_writer: Mutex<()>,
    /// The idle native connections, per core ([`native_conns::Idle`]).
    pub(crate) native_idle: native_conns::Idle,
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connector").finish_non_exhaustive()
    }
}

impl Default for Connector {
    fn default() -> Self {
        Self {
            slab: ConnSlab::default(),
            declared: Mutex::new(HashMap::new()),
            tls: None,
            tls_policy: None,
            wake: Arc::new(|_, _| {}),
            judge: Arc::new(LiteralsOnly(guard::Guard::default())),
            reuse_sets: ReuseSets::new(),
            anchored: Mutex::new(HashMap::new()),
            member_anchored: Mutex::default(),
            registered: Mutex::new(HashMap::new()),
            reaching: Mutex::default(),
            flagged: Mutex::new(HashSet::new()),
            proxy: None,
            trust: arc_swap::ArcSwapOption::empty(),
            proxy_by_address: std::sync::atomic::AtomicBool::new(true),
            redials: std::sync::atomic::AtomicU64::new(0),
            retargets_refused: std::sync::atomic::AtomicU64::new(0),
            native: std::sync::OnceLock::new(),
            need_book: arc_swap::ArcSwap::from_pointee(native_conns::NeedBook::default()),
            need_book_writer: Mutex::new(()),
            native_idle: native_conns::Idle::default(),
        }
    }
}

struct TicketWake {
    wake: WakeTicket,
    /// The caller whose ticket this is.
    owner: InstanceId,
    ticket: Ticket,
}

impl Wake for TicketWake {
    fn wake(self: Arc<Self>) {
        (self.wake)(self.owner, self.ticket);
    }
}

impl Connector {
    /// A connector holding no connection, no declared need and no transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A connector judging every dial's address through `judge`,
    #[must_use]
    pub fn serving(
        judge: Arc<dyn DialJudge>,
        tls: Option<Arc<rustls::ClientConfig>>,
        wake: WakeTicket,
    ) -> Self {
        Self {
            tls,
            wake,
            judge,
            ..Self::default()
        }
    }

    /// A connector with explicit TLS policy provenance, permitting member-local CA additions.
    pub fn serving_with_trust(
        judge: Arc<dyn DialJudge>,
        trust: busbar_contract::transport::trust::EgressTrust,
        wake: WakeTicket,
    ) -> Result<Self, tls::client::BadClientIdentity> {
        let config = Arc::new(tls::client::build_client_config(&trust)?);
        let mut connector = Self::serving(judge, Some(config), wake);
        connector.tls_policy = Some(trust);
        Ok(connector)
    }

    /// INSTALL THE TRUST STORE every later dial selects its TLS configuration from (boot-time; a
    /// second install replaces the first, as the effective configuration replaces the bootstrap
    /// one).
    pub fn install_trust_store(&self, store: Arc<tls::store::TrustStore>) {
        egress_audit::install_store(Arc::clone(&store));
        self.trust.store(Some(store));
    }

    /// THE CLIENT TLS CONFIG for a dial of `target` (the guard-judged target, `host:port` or a
    /// URL): the trust store's selection for its host, else the connector's own. A destination no
    /// anchor applies to is refused, coded and audited.
    fn tls_for(&self, target: &str) -> Result<Option<Arc<rustls::ClientConfig>>, ConnError> {
        self.tls_judged_for(target).map(|(config, _)| config)
    }

    /// [`Self::tls_for`], with the trust that selection was judged by: the store it loaded (`None` = the
    /// connector has none), the ONE load, carried to the dial and its refused handshake's record
    /// ([`egress_audit::Judge::Own`]). Never loaded a second time, so a reload between the selection
    /// and the record cannot make the record name another store.
    pub(crate) fn tls_judged_for(
        &self,
        target: &str,
    ) -> Result<(Option<Arc<rustls::ClientConfig>>, egress_audit::Judge), ConnError> {
        let Some(store) = self.trust.load_full() else {
            return Ok((self.tls.clone(), egress_audit::Judge::Own(None)));
        };
        match store.config_for(&host_of(target)) {
            Ok(Some(config)) => Ok((Some(config), egress_audit::Judge::Own(Some(store)))),
            Ok(None) => Ok((self.tls.clone(), egress_audit::Judge::Own(Some(store)))),
            Err(refusal) => {
                crate::cold::conns::trust_refused(target, &refusal);
                Err(ConnError::Refused)
            }
        }
    }

    /// Set `outbound.proxy_resolution`: `true` = `local` (judge and CONNECT by address), `false`
    /// = `proxy` (CONNECT by name; the proxy resolves a name busbar cannot).
    pub fn set_proxy_by_address(&self, by_address: bool) {
        self.proxy_by_address.store(by_address, Ordering::Relaxed);
    }

    /// Whether `outbound.proxy_resolution` is `proxy`: the proxy resolves a name busbar cannot.
    pub(crate) fn proxy_delegated(&self) -> bool {
        !self.proxy_by_address.load(Ordering::Relaxed)
    }

    /// Whether the host registered `owner`'s core-held plaintext acceptance
    /// ([`DeclaredConns::accept_plaintext`]; read from the need book, no lock).
    fn owner_accepts_plaintext(&self, owner: InstanceId) -> bool {
        self.need_book
            .load()
            .owner(owner)
            .is_some_and(|page| page.plaintext)
    }

    /// Whether an exact `outbound.tls.destinations` entry admits plaintext to `authority`'s host.
    fn plaintext_admitted(&self, authority: &str) -> bool {
        self.trust
            .load()
            .as_ref()
            .is_some_and(|s| s.plaintext_admitted(&host_of(authority)))
    }

    /// The framer `owner`'s `need` rides, located at `target` (empty = the need's own, as an open
    fn framer_head(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
    ) -> Result<HeadDefaults, ConnError> {
        self.framer_located(owner, need, target, CARRIER_DEFAULT)
            .map(|(head, _)| head)
    }

    /// [`Connector::framer_head`], keeping the framer's whole locate answer for the open that
    /// dials it ([`Conns::open_located`]). Only a framer's own locate is carried: a carrier's
    /// answer and a datagram's rendezvous are worked out again at the open, as before.
    fn framer_located(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
        carrier: u32,
    ) -> Result<(HeadDefaults, Option<Arc<LocatedTarget>>), ConnError> {
        // Borrowed from the need book's one load: no lock, no `Arc` clone per head.
        let book = self.need_book.load();
        let native = book
            .need(owner, need)
            .and_then(|entry| entry.native.as_deref())
            .ok_or(ConnError::Refused)?;
        self.native_head(native, target, carrier)
            .map(|head| (head, None))
    }

    /// Where `target` goes per the entry serving `owner`'s `need`, framed or native: `None` = no such need;
    /// `Some(None)` = its entry does not locate the target; else the place and whether a carrier (carried as
    /// itself) serves it.
    pub(crate) fn place_of(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
    ) -> Option<Option<(native_conns::Placed, bool)>> {
        if !self
            .need_book
            .load()
            .need(owner, need)
            .is_some_and(|entry| entry.native.is_some())
        {
            return None;
        }
        Some(native_dial::locate(target).ok().map(|located| {
            (
                native_conns::Placed {
                    authority: located.authority,
                    secure: located.secure,
                },
                false,
            )
        }))
    }

    /// The same connector dialling every framed connection through the proxy `config` selects for
    #[must_use]
    pub fn proxying(mut self, config: Option<Arc<proxy::ProxyChoice>>) -> Self {
        self.proxy = config;
        self
    }

    /// Publish the effective boot's validated transport view, listener ports and reuse set posture
    pub fn finalize_boot_metadata(&self, own_ports: &[u16], posture: ReusePosture) {
        self.judge.own_ports_applied(own_ports);
        // Published before the flush: an open after this point keys and parks under the new posture.
        self.set_posture(posture);
        crate::off_path::conns::flush_native_idle(&self.native_idle, None);
    }

    /// Judge `dest` under `class` (with the need's private reach when `reach`), the pended answer
    fn judge_into(
        &self,
        dest: &str,
        secure: bool,
        class: u32,
        reach: bool,
        answer: &Answer,
    ) -> Option<Result<SocketAddr, Verdict>> {
        let answering = Arc::clone(answer);
        let done: JudgedAll = Box::new(move |v, also| {
            let waiting = {
                let mut a = answering.lock().expect("judgement");
                a.0 = Some(v);
                // The dial's own fall-back list, on the pinned address's port.
                a.2.clear();
                if let Ok(at) = v {
                    a.2.extend(also.into_iter().map(|ip| SocketAddr::new(ip, at.port())));
                }
                a.1.take()
            };
            if let Some(w) = waiting {
                w.wake();
            }
        });
        self.judge.judge_target_all(
            busbar_kernel::host_services::Destination {
                authority: dest,
                secure,
                egress_class: class,
            },
            reach,
            done,
        )
    }

    /// The same connector keeping dialled connections under `posture` (the deployment's
    #[must_use]
    pub fn pooling(self, posture: ReusePosture) -> Self {
        self.set_posture(posture);
        self
    }

    /// Record that `owner` declared `need` — the only needs it may open. A need declared without a
    pub fn declare(&self, owner: InstanceId, need: NeedId) {
        self.declare_table(owner, need);
    }

    /// Whether a loaded transport entry serves `transport` (a scheme).
    #[must_use]
    pub fn serves_scheme(&self, transport: &str) -> bool {
        Self::dials_natively(transport)
    }

    /// Opens refused, since this connector started, for a head field that would re-target the
    /// request (`host`, `:authority` or any other pseudo-field), from any opener.
    #[must_use]
    pub fn retargets_refused(&self) -> u64 {
        self.retargets_refused.load(Ordering::Relaxed)
    }

    /// A HEAD THAT WOULD RE-TARGET ITS REQUEST, refused: counted, and audited once per destination
    /// per window (one BUSBAR-5051 line and one `egress.dial_refused` record under the fixed reason
    /// [`RETARGETING_FIELD`], rate-limited as every refused dial is). The record names only the
    /// destination's host and the owner; no field name or value is handed to it.
    #[cold]
    fn retarget_refused(&self, caller: InstanceId, need: NeedId, target: &str) {
        self.retargets_refused.fetch_add(1, Ordering::Relaxed);
        egress_audit::dial_refused(
            target,
            None,
            RETARGETING_FIELD,
            Some((caller.0, need.0)),
            &mut None,
        );
    }

    /// Flag `diag` for `owner` once: the first time an instance meets an ABI rule, one coded line
    /// and one audit record; `false` (nothing written) every time after.
    pub(crate) fn flag_once(
        &self,
        owner: InstanceId,
        diag: &busbar_contract::diagnostic::Diagnostic,
        refusal: busbar_kernel::audit::auditlog::PluginRefusal,
        what: &str,
    ) -> bool {
        let first = self
            .flagged
            .lock()
            .expect("flagged")
            .insert((owner, diag.code));
        if first {
            crate::cold::conns::flag_first(owner, diag, refusal, what);
        }
        first
    }

    /// Record that `owner` declared `need` over `transport` (a scheme the registry view serves), in
    pub fn declare_over(
        &self,
        owner: InstanceId,
        need: NeedId,
        transport: &str,
    ) -> Result<(), ConnError> {
        self.declare_need(owner, need, transport, DEFAULT_CLASS)
    }

    /// Record that `owner` declared `need` over `transport`, its dials judged under the need's own
    pub fn declare_need(
        &self,
        owner: InstanceId,
        need: NeedId,
        transport: &str,
        egress_class: u32,
    ) -> Result<(), ConnError> {
        self.record(owner, need, transport, egress_class, None, None)
    }

    /// THE SCHEME MATCH: the need is recorded over the entry serving `transport`, resolved here
    pub(crate) fn record(
        &self,
        owner: InstanceId,
        need: NeedId,
        transport: &str,
        egress_class: u32,
        declared_target: Option<&str>,
        security: Option<TlsPolicy>,
    ) -> Result<(), ConnError> {
        let (tls, tls_policy) = security.map_or((None, None), |(config, policy)| {
            (Some(config), Some(policy))
        });
        // Made once at declaration and shared by every open (an `Arc` clone, not a copy).
        let declared_target: Option<Arc<str>> = declared_target.map(Arc::from);
        // Core's scheme table dials the scheme natively, through the transport the build assigns its
        // carrier (looked up at each open: a carrier no image carries is refused there).
        if !Self::dials_natively(transport) {
            self.set_native_need(owner, need, None);
            return Err(ConnError::Refused);
        }
        self.declare_table(owner, need);
        self.set_native_need(
            owner,
            need,
            Some(native_conns::NativeNeed {
                egress_class,
                declared_target,
                tls,
                tls_policy,
                clear_audited: Arc::default(),
            }),
        );
        Ok(())
    }

    /// THE ADMISSION OF A PINNED TARGET (FAIL-CLOSED: the verdict `need_admit` reports is the one
    pub(crate) fn admits_pinned(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
        egress_class: u32,
    ) -> Result<(), NeedRefusal> {
        let unlocated = |_| NeedRefusal::Policy(refusal_text::UNLOCATED);
        endpoint::named(target).map_err(unlocated)?;
        let (located, carried) = self
            .place_of(owner, need, target)
            .ok_or(NeedRefusal::Policy(refusal_text::CHECKS))?
            .ok_or(NeedRefusal::Policy(refusal_text::UNLOCATED))?;
        endpoint::named(located.authority.as_str()).map_err(unlocated)?;
        if !scheme_admits(egress_class, located.secure) {
            return Err(NeedRefusal::Policy(refusal_text::PLAINTEXT));
        }
        let judged_class = guard::judged_class(egress_class, true);
        if let Some(v) = self
            .judge
            .judge_target_static(busbar_kernel::host_services::Destination {
                authority: located.authority.as_str(),
                secure: located.secure,
                egress_class: judged_class,
            })
        {
            return Err(verdict_reason(v, false));
        }
        if socket::address_of(located.authority.as_str()).is_some() {
            // The admission's clock memo: either refusal below is its one reading.
            let mut now = None;
            match self.judge.judge_target_all(
                busbar_kernel::host_services::Destination {
                    authority: located.authority.as_str(),
                    secure: located.secure,
                    egress_class: judged_class,
                },
                false,
                Box::new(|_, _| {}),
            ) {
                Some(Ok(addr))
                    if class_admits(
                        egress_class,
                        located.secure,
                        (carried && carrier_window_admits(egress_class))
                            || self.plaintext_admitted(located.authority.as_str())
                            || self.owner_accepts_plaintext(owner),
                        &[],
                        addr,
                    ) => {}
                Some(Ok(_)) => {
                    egress_audit::dial_refused(
                        located.authority.as_str(),
                        Some(egress_class),
                        "plaintext",
                        Some((owner.0, need.0)),
                        &mut now,
                    );
                    return Err(NeedRefusal::Policy(refusal_text::PLAINTEXT));
                }
                Some(Err(v)) => {
                    egress_audit::dial_refused(
                        located.authority.as_str(),
                        Some(egress_class),
                        egress_audit::verdict_name(v),
                        Some((owner.0, need.0)),
                        &mut now,
                    );
                    return Err(verdict_reason(v, false));
                }
                None => {}
            }
        }
        Ok(())
    }

    /// Record (or, with `None`, drop) the native need `owner` declared as `need`, in the need book
    /// (cold path: a declaration).
    pub(crate) fn set_native_need(
        &self,
        owner: InstanceId,
        need: NeedId,
        record: Option<native_conns::NativeNeed>,
    ) {
        let record = record.map(Arc::new);
        // The record let go is dropped here, after the book's writer lock is released.
        let before = match record {
            Some(r) => self.write_need(owner, need, |entry| entry.native.replace(r)),
            None if self.need_book.load().need(owner, need).is_some() => {
                self.write_need(owner, need, |entry| entry.native.take())
            }
            None => None,
        };
        drop(before);
    }

    /// One read of `conn`, waking `waker` when nothing is ready yet: the body [`Conns::read`] (a
    fn read_waking(
        &self,
        caller: InstanceId,
        conn: ConnId,
        waker: &Waker,
        interest: DeadlineInterest,
        buf: &mut [u8],
        fields: Option<&mut busbar_contract::secure::SecureVec>,
    ) -> Result<Piece, ConnError> {
        let (_, held) = self.slab.get(caller, conn)?;
        held.watch_deadlines(interest, waker);

        held.within_due()?;
        let native = held.native.as_ref().ok_or(ConnError::Closed)?;
        let read = self.read_native(native, waker, buf, fields);
        if read.is_ok() {
            held.answered();
        }
        read
    }

    /// The waker of `owner`'s `ticket`: it names `owner` when it wakes.
    fn waker(&self, owner: InstanceId, ticket: Ticket) -> Waker {
        if ticket == NO_TICKET {
            return Waker::noop().clone();
        }
        Waker::from(Arc::new(TicketWake {
            wake: Arc::clone(&self.wake),
            owner,
            ticket,
        }))
    }
}

/// The host name a dial target names: a URL's host, or a bare `host:port`'s host, unbracketed.
fn host_of(target: &str) -> std::borrow::Cow<'_, str> {
    if target.contains("://") {
        if let Ok(parts) = busbar_contract::net::parse_url(target) {
            return std::borrow::Cow::Owned(parts.host);
        }
    }
    let authority = target.split(['/', '?', '#']).next().unwrap_or(target);
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !port.contains(']') => h,
        _ => authority,
    };
    std::borrow::Cow::Borrowed(host.trim_start_matches('[').trim_end_matches(']'))
}

/// Whether a dial target carries a userinfo (`user:pass@`): a URL by the contract's one reader, a
pub(crate) fn carries_userinfo(target: &str) -> bool {
    match busbar_contract::net::parse_url(target) {
        Ok(parts) => parts.userinfo,
        Err(_) => target
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('@')),
    }
}

/// Whether a need's `target_from` reads its target from the plugin's OWN settings: one
pub(crate) fn settings_derived(target_from: &str) -> bool {
    target_from
        .strip_prefix("settings.")
        .is_some_and(|keys| keys.split('.').all(|k| !k.is_empty() && k != "*"))
}

impl DeclaredConns for Connector {
    fn open_request(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
        require_secure: bool,
        dial_timeout_ms: u64,
    ) -> Result<ConnId, ConnError> {
        self.open_timed(
            caller,
            need,
            desc,
            (require_secure, Some(dial_timeout_ms), false),
            (CARRIER_DEFAULT, None),
        )
    }

    fn prepare_request(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
        dial_timeout_ms: u64,
    ) -> Result<ConnId, ConnError> {
        self.open_timed(
            caller,
            need,
            desc,
            (false, Some(dial_timeout_ms), true),
            (CARRIER_DEFAULT, None),
        )
    }

    fn accept_plaintext(&self, owner: InstanceId) {
        // A grant is set as an instance is loaded: off the request path.
        self.write_owner(owner, |page| page.plaintext = true);
    }

    fn declare(
        &self,
        owner: InstanceId,
        need: NeedId,
        spec: &ReadNeed,
        target: Option<&str>,
        trust: Option<&str>,
    ) -> Result<(), ConnError> {
        // A need is declared once per configuration: off the request path.
        self.declare_read_need(owner, need, spec, target, trust)
    }

    fn declare_pinned(
        &self,
        owner: InstanceId,
        need: NeedId,
        spec: &ReadNeed,
        roots: &[Vec<u8>],
    ) -> Result<(), ConnError> {
        // A need is declared once per configuration: off the request path.
        self.declare_pinned_need(owner, need, spec, roots)
    }

    fn declared(&self, owner: InstanceId, need: NeedId) -> Option<Result<(), ConnError>> {
        // Read from the need book (no lock): a push or a probe asking per request takes none.
        self.need_book
            .load()
            .need(owner, need)
            .and_then(|entry| entry.answer)
    }

    /// THE DIAL HAS LANDED: its judgement answered and the far end took the connect (a name's
    fn landed(&self, caller: InstanceId, conn: ConnId, ticket: Ticket) -> Result<(), ConnError> {
        let (_, held) = self.slab.get(caller, conn)?;
        let native = held.native.as_ref().ok_or(ConnError::Closed)?;
        let waker = self.waker(caller, ticket);
        held.watch_deadlines(DeadlineInterest::Ticket(ticket), &waker);
        self.landed_native(native, &waker)
    }

    /// A need is framed when the entry serving its transport is a FRAMER (http's kind, over the
    fn request_head(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
        _timeout_ms: u64,
    ) -> Result<HeadDefaults, ConnError> {
        self.framer_head(owner, need, target)
    }

    fn framed(&self, owner: InstanceId, need: NeedId) -> bool {
        // Read from the need book: no lock, no `Arc` clone.
        self.need_book
            .load()
            .need(owner, need)
            .is_some_and(|entry| entry.native.is_some())
    }

    fn serves_scheme(&self, transport: &str) -> bool {
        Connector::serves_scheme(self, transport)
    }

    fn cause(&self, owner: InstanceId, conn: ConnId) -> Option<ConnCause> {
        let (_, held) = self.slab.get(owner, conn).ok()?;
        Self::native_cause(held.native.as_ref()?)
    }

    fn conn_refusal(&self, owner: InstanceId, conn: ConnId) -> Option<NeedRefusal> {
        let (_, held) = self.slab.get(owner, conn).ok()?;
        Self::native_refusal(held.native.as_ref()?)
    }

    fn refusal(&self, owner: InstanceId, need: NeedId) -> Option<NeedRefusal> {
        // The need's own refusal cell, read without a lock.
        self.need_book
            .load()
            .need(owner, need)
            .and_then(|entry| entry.refusal.load_full())
            .map(|why| NeedRefusal::clone(&why))
    }

    /// THE INSTANCE IS GONE: its connections close (a member lease among them ends), then every
    fn forget(&self, owner: InstanceId) {
        // Retirement is lifecycle work, built off the request path.
        self.retire(owner);
    }
}

impl Connector {
    /// Open `desc` on `caller`'s `need`, holding why the open failed before any connection existed
    /// as the need's refusal ([`DeclaredConns::refusal`]); an open that succeeds clears it. `how`:
    /// whether the line must be secure, the dial's own timeout, whether the open is only prepared.
    ///
    /// HOT PATH: everything the open reads about the need, its owner and the reuse posture comes
    /// from ONE load of the need book (no lock), and the refusal it keeps or lets go of is written to
    /// the need's own cell ([`native_conns::NeedEntry::keep_refusal`]): no open, refused or not,
    /// takes a lock another core holds or copies the book.
    fn open_timed(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
        how: (bool, Option<u64>, bool),
        head: (u32, Option<OwnedHead>),
    ) -> Result<ConnId, ConnError> {
        let book = self.need_book.load();
        let mut why = None;
        let opened = self.open_timed_reasoned(&book, (caller, need), desc, how, head, &mut why);
        // Only a need declared through [`DeclaredConns::declare`] keeps a refusal, as before.
        if let Some(entry) = book
            .need(caller, need)
            .filter(|entry| entry.answer.is_some())
        {
            entry.keep_refusal(if opened.is_ok() { None } else { why });
        }
        drop(book);
        opened
    }

    fn open_timed_reasoned(
        &self,
        book: &native_conns::NeedBook,
        (caller, need): (InstanceId, NeedId),
        desc: &OpenDesc<'_>,
        (require_secure, dial_timeout_ms, prepare): (bool, Option<u64>, bool),
        (carrier, owned): (u32, Option<OwnedHead>),
        why: &mut Option<NeedRefusal>,
    ) -> Result<ConnId, ConnError> {
        let started = crate::clock::now();
        // FAIL-CLOSED: a need the book does not place in the table is undeclared, whatever else is held.
        let page = book.owner(caller);
        let entry = page
            .and_then(|page| page.needs.get(&need))
            .filter(|entry| entry.table)
            .ok_or(ConnError::UndeclaredNeed)?;
        let declared_timeout_ms = entry.timeout_ms;
        let dial_timeout_ms = dial_timeout_ms.unwrap_or(desc.timeout_ms);
        let dial_timeout_ms = if dial_timeout_ms == 0 {
            declared_timeout_ms
        } else {
            dial_timeout_ms
        };
        let open_timeout = if dial_timeout_ms == 0 {
            DEFAULT_OPEN_TIMEOUT
        } else {
            Duration::from_millis(dial_timeout_ms)
        };
        // The head the opener built and moved in, where it did: every check below reads it as the
        // borrowed fields an opener lending it would have passed, and the dial keeps it uncopied.
        let lent = owned.as_ref().map(OwnedHead::view);
        let viewed = lent.as_deref().map(|fields| OpenDesc {
            fields,
            ..desc.clone()
        });
        let read = viewed.as_ref().unwrap_or(desc);
        if let Some(refused) = request_head_refusal(caller, need, read) {
            if refused == HeadRefused::Retargets {
                self.retarget_refused(caller, need, read.target);
            }
            return Err(ConnError::Refused);
        }

        let native = entry.native.as_deref().ok_or(ConnError::Refused)?;
        // A natively served need has no member programs: a field only a program reads is refused.
        if prepare || read.fields.iter().any(|(name, _)| is_expected_field(name)) {
            return Err(ConnError::Refused);
        }
        drop(viewed);
        drop(lent);
        let owner_plaintext = page.is_some_and(|page| page.plaintext);
        let held = self.open_native(
            (caller, need),
            desc,
            (native, book.posture, owner_plaintext, carrier),
            (started, open_timeout),
            require_secure,
            owned,
            why,
        )?;
        self.slab.insert(caller, need, held)
    }
}

impl Conns for Connector {
    fn open(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
    ) -> Result<ConnId, ConnError> {
        self.open_with_security(caller, need, desc, false)
    }

    fn open_with_security(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
        require_secure: bool,
    ) -> Result<ConnId, ConnError> {
        self.open_timed(
            caller,
            need,
            desc,
            (require_secure, None, false),
            (CARRIER_DEFAULT, None),
        )
    }

    fn open_located(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
        require_secure: bool,
        _located: Option<&Arc<LocatedTarget>>,
    ) -> Result<ConnId, ConnError> {
        self.open_timed(
            caller,
            need,
            desc,
            (require_secure, None, false),
            (CARRIER_DEFAULT, None),
        )
    }

    fn open_owned(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
        head: OwnedHead,
        require_secure: bool,
        _located: Option<&Arc<LocatedTarget>>,
    ) -> Result<ConnId, ConnError> {
        self.open_timed(
            caller,
            need,
            desc,
            (require_secure, None, false),
            (CARRIER_DEFAULT, Some(head)),
        )
    }

    /// A write is taken whole, short, or (no room under
    fn write(
        &self,
        caller: InstanceId,
        conn: ConnId,
        bytes: &[u8],
        end: bool,
        text: bool,
    ) -> Result<usize, ConnError> {
        let (_, held) = self.slab.get(caller, conn)?;
        let native = held.native.as_ref().ok_or(ConnError::Closed)?;
        // A message-framing upstream carries messages after its open: the write's `end` and `text` are the
        // message's. An HTTP exchange handed its whole request over at the open.
        if native.carries_messages() {
            return self.write_native_message(
                native,
                // As for every native write: a pended write is offered again on the caller's next wake.
                Waker::noop(),
                bytes,
                (text, end),
                true,
            );
        }
        self.write_native(native, bytes)
    }

    fn write_empty_message(
        &self,
        caller: InstanceId,
        conn: ConnId,
        text: bool,
    ) -> Result<usize, ConnError> {
        let (_, held) = self.slab.get(caller, conn)?;
        let native = held.native.as_ref().ok_or(ConnError::Closed)?;
        self.write_native_message(native, Waker::noop(), &[], (text, true), false)
    }

    fn read(
        &self,
        caller: InstanceId,
        conn: ConnId,
        ticket: Ticket,
        buf: &mut [u8],
    ) -> Result<Piece, ConnError> {
        self.read_waking(
            caller,
            conn,
            &self.waker(caller, ticket),
            DeadlineInterest::Ticket(ticket),
            buf,
            None,
        )
    }

    fn wait(&self, caller: InstanceId, set: &[ConnId], ticket: Ticket) -> Result<usize, ConnError> {
        let waker = self.waker(caller, ticket);
        for (at, conn) in set.iter().enumerate() {
            let (_, held) = self.slab.get(caller, *conn)?;
            held.watch_deadlines(DeadlineInterest::Ticket(ticket), &waker);
            if held.within_due().is_err() {
                return Ok(at);
            }
            // A native entry is named only when its next read will not pend (a piece waiting, ended or failed);
            // otherwise the ticket's waker is kept on its connection and the next entry is looked at, so the
            // wait names the connection that answered, not the first of the set.
            let native = held.native.as_ref().ok_or(ConnError::Closed)?;
            if native.ready(&waker) {
                return Ok(at);
            }
        }
        Err(ConnError::Pending)
    }

    fn facts(&self, caller: InstanceId, conn: ConnId) -> Result<ConnFacts, ConnError> {
        let (_, held) = self.slab.get(caller, conn)?;
        held.within_due()?;
        let native = held.native.as_ref().ok_or(ConnError::Closed)?;
        // No proxied request asks for a connection's facts: off the request path.
        crate::off_path::conns::native_facts(native)
    }

    fn close(&self, caller: InstanceId, conn: ConnId) -> Result<(), ConnError> {
        let held = self.slab.remove(caller, conn)?;
        held.answered();
        if let Some(native) = &held.native {
            self.close_native(native);
        }
        Ok(())
    }
}

impl PollConns for Connector {
    fn failure_cause(&self, caller: InstanceId, conn: ConnId) -> Option<ConnCause> {
        DeclaredConns::cause(self, caller, conn)
    }

    fn message_text(&self, caller: InstanceId, conn: ConnId) -> Option<bool> {
        let (_, held) = self.slab.get(caller, conn).ok()?;
        Self::native_message_text(held.native.as_ref()?)
    }

    fn close_code(&self, caller: InstanceId, conn: ConnId) -> Option<u32> {
        let (_, held) = self.slab.get(caller, conn).ok()?;
        Self::native_close_code(held.native.as_ref()?)
    }

    fn attempt_evidence(
        &self,
        caller: InstanceId,
        conn: ConnId,
        each: &mut dyn FnMut(busbar_contract::conn::AttemptEvidence),
    ) {
        let Ok((_, held)) = self.slab.get(caller, conn) else {
            return;
        };
        if let Some(native) = &held.native {
            Self::native_evidence(native, each);
        }
    }

    /// The framer the need rides, located at `target`: its own head lines, and whether its head
    fn head_defaults(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
        _timeout_ms: u64,
    ) -> Result<HeadDefaults, ConnError> {
        self.framer_head(owner, need, target)
    }

    fn locate_head(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
        _timeout_ms: u64,
    ) -> Result<(HeadDefaults, Option<Arc<LocatedTarget>>), ConnError> {
        self.framer_located(owner, need, target, CARRIER_DEFAULT)
    }

    fn locate_head_on(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
        _timeout_ms: u64,
        carrier: u32,
    ) -> Result<(HeadDefaults, Option<Arc<LocatedTarget>>), ConnError> {
        self.framer_located(owner, need, target, carrier)
    }

    fn open_owned_on(
        &self,
        caller: InstanceId,
        (need, carrier): (NeedId, u32),
        desc: &OpenDesc<'_>,
        head: OwnedHead,
        require_secure: bool,
        _located: Option<&Arc<LocatedTarget>>,
    ) -> Result<ConnId, ConnError> {
        self.open_timed(
            caller,
            need,
            desc,
            (require_secure, None, false),
            (carrier, Some(head)),
        )
    }

    fn poll_read(
        &self,
        caller: InstanceId,
        conn: ConnId,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<Piece, ConnError>> {
        match self.read_waking(caller, conn, cx.waker(), DeadlineInterest::Task, buf, None) {
            Err(ConnError::Pending) => Poll::Pending,
            done => Poll::Ready(done),
        }
    }

    fn poll_read_fields(
        &self,
        caller: InstanceId,
        conn: ConnId,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        fields: &mut busbar_contract::secure::SecureVec,
    ) -> Poll<Result<Piece, ConnError>> {
        match self.read_waking(
            caller,
            conn,
            cx.waker(),
            DeadlineInterest::Task,
            buf,
            Some(fields),
        ) {
            Err(ConnError::Pending) => Poll::Pending,
            done => Poll::Ready(done),
        }
    }

    /// The anchors are sealed against the authority the need's own entry locates `target` at, the
    fn anchor(
        &self,
        owner: InstanceId,
        need: NeedId,
        member: &str,
        target: &str,
        anchors: &busbar_contract::transport::trust::Anchors,
    ) -> Result<(), ConnError> {
        // A registration is sealed at declaration: off the request path.
        self.seal_anchors(owner, need, member, target, anchors)
    }
}

#[cfg(test)]
#[path = "tests/native_conns_tests.rs"]
mod native_conns_tests;

#[cfg(test)]
#[path = "tests/explain_tests.rs"]
mod explain_tests;

#[cfg(test)]
#[path = "tests/support_lib.rs"]
pub(crate) mod support;

#[cfg(test)]
#[path = "tests/waiter_order_tests.rs"]
mod waiter_order_tests;

#[cfg(test)]
#[path = "tests/need_book_tests.rs"]
mod need_book_tests;
