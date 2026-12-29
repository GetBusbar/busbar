// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ROLE_DATAGRAM` media sessions and rendezvous bridge (`RV_ACCEPT` / `RV_REMOTE` / `CARRIER_DATAGRAM`).
//!
//! Discovers the datagram transport strictly by kind and fact bit (`KindCode::Transport` + `FB_DATAGRAM`),
//! drives UDP I/O and per-path DTLS 1.2 over `busbar-crypto::dtls` + `dimpl`, verifies peer certificate
//! fingerprints before exporting SRTP keying material (`EV_KEYING`), and runs held calls on a detached
//! task so the caller's HTTP connection stays free for sibling requests.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use busbar_crypto::dtls::{dtls_provider, dtls_self_signed, DtlsCert};
use busbar_host::carriers::Upstream;
use busbar_host::kinds::{Answer, Event, Plane, Transport};
use busbar_host::Image;
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::ffi::{KindCode, Status};
use busbar_plugin_sdk::host_side::codec::plane::answer::Call as PlaneCall;
use busbar_plugin_sdk::host_side::codec::plane::out::{FactRef, PlaneOut};
use busbar_plugin_sdk::host_side::codec::plane::{encode_refusal, encode_upstream_head};
use busbar_plugin_sdk::host_side::codec::transport::{
    decode_batch as decode_transport_batch, encode_keying, encode_path, encode_rendezvous,
    Call as TransportCall, TransportOut,
};
use busbar_plugin_sdk::host_side::{host_vt::vt, BufQueues};
use busbar_plugin_sdk::plane::{self as p, SessionHandle as PlaneSession};
use busbar_plugin_sdk::records::commit::APPLIED;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer as _};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::transport::{self as t, ConnInfo, SessionHandle as TransportSession};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_plugin_sdk::wire::Wire;
use tokio::net::UdpSocket;

use crate::audit::{End, Ledger, OwnedHold, Unit, UsageClasses};
use crate::exchange::{held_head, note_dial, UpEx};
use crate::grants::Grants;
use crate::snapshot::{Member, Route, Snapshot, Walk};

const OUT_MAX: usize = 256 * 1024;
const MAX_PATHS: usize = 64;
const MAX_EARLY_DTLS: (usize, usize) = (8, 16 * 1024);
const MAX_PENDING_APP: (usize, usize) = (64, 64 * 1024);
const UNFORWARDED_DEADLINE: Duration = Duration::from_secs(15);
pub(crate) const MAX_SESSION_LIFE: Duration = Duration::from_secs(300);
pub(crate) const MAX_DATAGRAM_ASSOCIATIONS_GLOBAL: usize = 1024;
pub(crate) const MAX_DATAGRAM_ASSOCIATIONS_PER_DOOR: usize = 64;
pub(crate) const BOUND_SILENCE_TIMEOUT: Duration = Duration::from_secs(30);
// Anti-amplification and rate bounds on unverified paths.
const UNPROVEN_AMPLIFICATION_FACTOR: u64 = 3;
const UNPROVEN_TARGET_GRANT: u64 = 1_200;
const UNPROVEN_MAX_DATAGRAM: usize = 600;
const UNPROVEN_PER_SECOND: usize = 20;
const BUDGET_TICK: Duration = Duration::from_millis(200);
/// The datagrams of one leg taken in a row before the call looks at its standing and its timers again.
const DRAIN_MOST: usize = 16;
/// How long a stopping node waits for its held calls to say goodbye and be sealed.
const HELD_DRAIN: Duration = Duration::from_secs(3);
/// How long after a due timer whose plugin could not be called then it is asked again, in nanoseconds.
const RETIMER_NS: u64 = 500_000_000;

static GLOBAL_DATAGRAM_SEMAPHORE: LazyLock<Arc<tokio::sync::Semaphore>> = LazyLock::new(|| {
    let sem = tokio::sync::Semaphore::new(MAX_DATAGRAM_ASSOCIATIONS_GLOBAL);
    Arc::new(sem)
});

/// Process-wide (1,024) and per-door (64) datagram association admission caps.
#[derive(Debug)]
pub(crate) struct DatagramCaps {
    global: Arc<tokio::sync::Semaphore>,
    per_door: usize,
    doors: Mutex<BTreeMap<u32, Arc<tokio::sync::Semaphore>>>,
}

/// RAII permits held for the lifetime of one datagram association (global + per-door).
#[derive(Debug)]
pub(crate) struct AssociationPermits {
    global: tokio::sync::OwnedSemaphorePermit,
    _door: tokio::sync::OwnedSemaphorePermit,
}

impl Default for DatagramCaps {
    fn default() -> Self {
        Self {
            global: Arc::clone(&GLOBAL_DATAGRAM_SEMAPHORE),
            per_door: MAX_DATAGRAM_ASSOCIATIONS_PER_DOOR,
            doors: Mutex::new(BTreeMap::new()),
        }
    }
}

impl DatagramCaps {
    /// Reserves one per-door permit and one global permit before binding a UDP socket.
    pub(crate) fn try_acquire(&self, door_id: u32) -> Option<AssociationPermits> {
        let door_sem = {
            let mut doors = self.doors.lock().ok()?;
            Arc::clone(
                doors
                    .entry(door_id)
                    .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.per_door))),
            )
        };
        let door = door_sem.try_acquire_owned().ok()?;
        let global = Arc::clone(&self.global).try_acquire_owned().ok()?;
        Some(AssociationPermits {
            global,
            _door: door,
        })
    }
}

/// Opens the admitted datagram transport (`KindCode::Transport` stating `FB_DATAGRAM`), if any.
pub fn open_datagram(images: &[Image]) -> Option<Arc<Transport>> {
    let image = images
        .iter()
        .find(|img| img.kind == KindCode::Transport && img.masks().1 & t::FB_DATAGRAM != 0)?;
    match Transport::open(image, "datagram") {
        Ok(tr) => Some(Arc::new(tr)),
        Err(why) => {
            busbar_host::say!(2, " WARN busbar: datagram transport refused open: {why}");
            None
        }
    }
}

/// Formats `der`'s SHA-256 digest as `sha-256 AA:BB:...:FF` for `ConnInfo.local_fingerprint`.
fn sha256_fingerprint(der: &[u8]) -> String {
    let hex: Vec<String> = busbar_crypto::sha256(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    format!("sha-256 {}", hex.join(":"))
}

/// Constant-time certificate digest comparison against `SECURE`'s `(alg, expected)`.
fn verify_peer_cert(alg: u32, der: &[u8], expected: &[u8]) -> bool {
    match alg {
        t::FP_SHA256 => busbar_crypto::ct_eq(&busbar_crypto::sha256(der), expected),
        t::FP_SHA384 => busbar_crypto::ct_eq(&busbar_crypto::sha384(der), expected),
        t::FP_SHA512 => busbar_crypto::ct_eq(&busbar_crypto::sha512(der), expected),
        _ => false,
    }
}

/// Maps `dimpl::SrtpProfile` to RFC 5764 / RFC 7714 protection profile code (`KeyingRec.profile`).
fn srtp_profile_code(profile: dimpl::SrtpProfile) -> Option<u32> {
    match profile {
        dimpl::SrtpProfile::AES128_CM_SHA1_80 => Some(0x0001),
        dimpl::SrtpProfile::AEAD_AES_128_GCM => Some(0x0007),
        dimpl::SrtpProfile::AEAD_AES_256_GCM => Some(0x0008),
        _ => None,
    }
}

/// Per-path DTLS 1.2 state.
struct DtlsState {
    dtls: dimpl::Dtls,
    alg: u32,
    expected_fp: Vec<u8>,
    cert_checked: bool,
    cert_ok: bool,
    connected: bool,
    pending_keying: Option<(u32, SecureVec)>,
    pending_app: VecDeque<SecureVec>,
    next_timeout: Option<Instant>,
}

#[derive(Default)]
struct DtlsPolled {
    packets: Vec<Vec<u8>>,
    app_data: Vec<SecureVec>,
    keying: Option<(u32, SecureVec)>,
    rejected: bool,
    closed: bool,
}

impl DtlsState {
    fn new(cert: &DtlsCert, role: u32, alg: u32, expected_fp: Vec<u8>) -> Result<Self, String> {
        let provider = dtls_provider().map_err(|e| format!("dtls provider: {e}"))?;
        let config = dimpl::Config::builder()
            .use_server_cookie(false)
            .with_crypto_provider(provider)
            .build()
            .map_err(|e| format!("dtls config: {e}"))?;
        let dc = dimpl::DtlsCertificate {
            certificate: cert.der().to_vec(),
            private_key: cert.handle().to_vec(),
        };
        let now = Instant::now();
        let mut dtls = dimpl::Dtls::new_12(Arc::new(config), dc, now);
        let active = role == t::DTLS_CLIENT;
        dtls.set_active(active);
        let _ = dtls.handle_timeout(now);
        if active {
            let _ = dtls.handle_timeout(now);
        }
        Ok(Self {
            dtls,
            alg,
            expected_fp,
            cert_checked: false,
            cert_ok: false,
            connected: false,
            pending_keying: None,
            pending_app: VecDeque::new(),
            next_timeout: None,
        })
    }

    fn poll(&mut self) -> DtlsPolled {
        let mut out = DtlsPolled::default();
        let mut buf = SecureVec::zeroed(4096);
        // Keys the transport could not be told yet: they are given out once.
        out.keying = self.pending_keying.take_if(|_| self.cert_ok);
        loop {
            match self.dtls.poll_output(&mut buf) {
                dimpl::Output::Packet(pkt) => out.packets.push(pkt.to_vec()),
                dimpl::Output::BufferTooSmall { needed } => buf = SecureVec::zeroed(needed),
                dimpl::Output::Timeout(at) => {
                    self.next_timeout = Some(at);
                    // Every packet left, so the transmit queue has room for what is still queued here.
                    if !self.flush_pending_app() {
                        break;
                    }
                }
                dimpl::Output::Connected => self.connected = true,
                dimpl::Output::PeerCert(der) => {
                    self.cert_checked = true;
                    self.cert_ok = verify_peer_cert(self.alg, der, &self.expected_fp);
                    if !self.cert_ok {
                        // Nothing polled with a rejected certificate is transmitted, delivered or exported.
                        return DtlsPolled {
                            rejected: true,
                            ..DtlsPolled::default()
                        };
                    }
                    if let Some(k) = self.pending_keying.take() {
                        out.keying = Some(k);
                    }
                }
                dimpl::Output::KeyingMaterial(mat, profile) => {
                    if let Some(code) = srtp_profile_code(profile) {
                        let pair = (code, SecureVec::from(&mat[..]));
                        if self.cert_checked {
                            if self.cert_ok {
                                out.keying = Some(pair);
                            }
                        } else {
                            self.pending_keying = Some(pair);
                        }
                    }
                }
                dimpl::Output::ApplicationData(plain) if self.peer_verified() => {
                    out.app_data.push(SecureVec::from(plain));
                }
                dimpl::Output::CloseNotify => out.closed = true,
                _ => {}
            }
        }
        out
    }

    impl_one! {
        /// Advances the clock to `now`, then takes in `packet`, if any. A timer error is final: the association is given up as a rejected one is.
        fn step(&mut self, now: Instant, packet: &[u8]) -> DtlsPolled { if let Err(dimpl::Error::Timeout(_)) = self.dtls.handle_timeout(now) { return DtlsPolled { rejected: true, ..DtlsPolled::default() }; }; if !packet.is_empty() { let _ = self.dtls.handle_packet(packet); } self.poll() }
    }

    /// Application data passes, either way, only once the handshake is complete and the peer's fingerprint matched.
    fn peer_verified(&self) -> bool {
        self.connected && self.cert_checked && self.cert_ok
    }

    /// Sends the queued application data that fits, in order, once [`Self::peer_verified`]: whether any went. A record
    /// that can never be sent is dropped, so it holds up none behind it.
    fn flush_pending_app(&mut self) -> bool {
        let mut went = false;
        while self.peer_verified() {
            let Some(front) = self.pending_app.front() else {
                break;
            };
            match self.dtls.send_application_data(front) {
                Err(dimpl::Error::TransmitQueueFull) => break,
                Ok(n) if n < front.len() => break,
                Ok(_) => went = true,
                Err(_) => crate::metrics::count("busbar_datagram_secured_dropped_total", &[], 1),
            }
            self.pending_app.pop_front();
        }
        went
    }

    fn send_app(&mut self, bytes: &[u8]) -> DtlsPolled {
        let sent = self.peer_verified() && self.pending_app.is_empty();
        let sent = sent && self.dtls.send_application_data(bytes) == Ok(bytes.len());
        let held = self.pending_app.iter().map(SecureVec::len).sum::<usize>() + bytes.len();
        if !sent && self.pending_app.len() < MAX_PENDING_APP.0 && held <= MAX_PENDING_APP.1 {
            self.pending_app.push_back(SecureVec::from(bytes));
        } else if !sent {
            crate::metrics::count("busbar_datagram_secured_dropped_total", &[], 1);
        }
        self.poll()
    }
}

struct PathState {
    id: u32,
    addr: SocketAddr,
    sent: bool,
    recvd: bool,
    verified: bool,
    bound: bool,
    bytes_recvd: u64,
    bytes_sent: u64,
    target_grant: u64,
    unproven_sends: VecDeque<Instant>,
    dtls: Option<DtlsState>,
    early_dtls: VecDeque<Vec<u8>>,
}

impl PathState {
    fn new(id: u32, addr: SocketAddr, target_grant: u64) -> Self {
        Self {
            id,
            addr,
            sent: false,
            recvd: false,
            verified: false,
            bound: false,
            bytes_recvd: 0,
            bytes_sent: 0,
            target_grant,
            unproven_sends: VecDeque::new(),
            dtls: None,
            early_dtls: VecDeque::new(),
        }
    }

    impl_one! {
        fn can_secure(&self) -> bool { self.verified }
        fn can_send_secured(&self) -> bool { self.bound }
        /// Keeps a DTLS record heard before the path is secured, up to [`MAX_EARLY_DTLS`] records and bytes.
        fn hold_early(&mut self, bytes: &[u8]) { let held = self.early_dtls.iter().map(Vec::len).sum::<usize>() + bytes.len(); if self.early_dtls.len() < MAX_EARLY_DTLS.0 && held <= MAX_EARLY_DTLS.1 { self.early_dtls.push_back(bytes.to_vec()); } }
        fn note_recv(&mut self, len: usize) { self.recvd = true; self.bytes_recvd = self.bytes_recvd.saturating_add(len as u64); }
    }

    /// Anti-amplification + packet-size/rate budget for plain sends to unverified paths.
    fn allow_plain_send(&mut self, len: usize, now: Instant) -> bool {
        if self.verified {
            return true;
        }
        if len > UNPROVEN_MAX_DATAGRAM {
            return false;
        }
        while self
            .unproven_sends
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= Duration::from_secs(1))
        {
            self.unproven_sends.pop_front();
        }
        if self.unproven_sends.len() >= UNPROVEN_PER_SECOND {
            return false;
        }
        let limit = self.target_grant.saturating_add(
            self.bytes_recvd
                .saturating_mul(UNPROVEN_AMPLIFICATION_FACTOR),
        );
        let next_sent = self.bytes_sent.saturating_add(len as u64);
        if next_sent > limit {
            return false;
        }
        self.bytes_sent = next_sent;
        self.unproven_sends.push_back(now);
        true
    }
}

impl_one! {
    /// RFC 8842 §6: every verified path of the leg is part of one DTLS association, so a record arriving on `id`
    /// belongs to its own path's association, else (a verified path the far end moved to before the transport
    /// rebinds) to the bound path's. A path that is not verified never reaches the association.
    fn dtls_owner(paths: &[PathState], id: u32) -> Option<u32> { let p = paths.iter().find(|p| p.id == id)?; let bound = paths.iter().find(|b| b.bound && b.dtls.is_some()).map(|b| b.id); p.dtls.is_some().then_some(id).or(bound.filter(|_| p.verified)) }
    /// The path a full table gives up for a new one: its oldest heard-only path, if any.
    fn reclaimable(paths: &[PathState]) -> Option<usize> { paths.iter().position(|p| !p.verified && !p.bound && p.dtls.is_none() && p.target_grant == 0).filter(|_| paths.len() >= MAX_PATHS) }
    /// Binds `pid`, carrying the association of the path it replaces when `pid` has none of its own (RFC 8842 §6).
    fn bind_path(paths: &mut [PathState], pid: u32) { let fresh = paths.iter().any(|p| p.id == pid && p.dtls.is_none()); let mut carried = paths.iter_mut().find(|p| fresh && p.bound && p.id != pid).and_then(|p| p.dtls.take()); for p in paths.iter_mut() { p.bound = p.id == pid; if p.bound && carried.is_some() { p.dtls = carried.take(); } } }
}

/// Silence clock for the currently bound path (`BOUND_SILENCE_TIMEOUT` = 30 s).
#[derive(Default)]
struct BoundSilence {
    last_heard: Option<Instant>,
}

impl BoundSilence {
    impl_one! {
        fn on_bind(&mut self, now: Instant) { self.last_heard = Some(now); }
        fn expired(&self, now: Instant) -> bool { self.last_heard.is_some_and(|at| now.saturating_duration_since(at) >= BOUND_SILENCE_TIMEOUT) }
        fn deadline(&self) -> Option<Instant> { self.last_heard.and_then(|at| at.checked_add(BOUND_SILENCE_TIMEOUT)) }
    }

    fn on_heard(&mut self, now: Instant) {
        if let Some(last) = &mut self.last_heard {
            if now > *last {
                *last = now;
            }
        }
    }
}

/// One settled stream announced by a datagram transport session.
#[derive(Clone)]
struct MediaStreamInfo {
    kind: u32,
    word: String,
}

/// Decoded action emitted by a datagram transport call, collected out of the borrowed `HostOut` answer.
enum Action {
    SendTo {
        path: u32,
        secured: bool,
        bytes: SecureVec,
    },
    Secure {
        path: u32,
        role: u32,
        alg: u32,
        fp: Vec<u8>,
    },
    Rendezvous(SecureVec),
    PathTarget(String),
    PathProven(u32),
    PathBind(u32),
    StreamHead {
        stream: u64,
        raw_pairs: SecureVec,
    },
    StreamBody {
        stream: u64,
        flags: u32,
        bytes: SecureVec,
    },
    StreamEnd(u64),
    WakeAt(u64),
    Close,
}

/// Event surfaced by a [`DatagramLeg`] for delivery to the plane session.
pub(crate) enum LegEvent {
    Head {
        exchange: u32,
        from: u32,
        bytes: SecureVec,
    },
    Msg {
        exchange: u32,
        from: u32,
        flags: u32,
        bytes: SecureVec,
    },
    End {
        exchange: u32,
        from: u32,
        bytes: SecureVec,
    },
    Closed,
}

crate::impl_one! {
    impl LegEvent { fn into_piece(self) -> Option<(u32, u32, u32, SecureVec)> { match self { Self::Head { exchange, from, bytes } => Some((exchange, from, p::P_HEAD, bytes)), Self::Msg { exchange, from, flags, bytes } => Some((exchange, from, flags, bytes)), Self::End { exchange, from, bytes } => Some((exchange, from, p::P_END, bytes)), Self::Closed => None } } }
}

/// One live `ROLE_DATAGRAM` transport leg (either caller `CONN_ACCEPT` or provider `CONN_DIAL`).
pub(crate) struct DatagramLeg {
    exchange: u32,
    from_side: u32,
    socket: UdpSocket,
    session: TransportSession,
    wire: Wire,
    cert: DtlsCert,
    reach: busbar_host::egress::Reach,
    /// Whether the transport takes `E_FLUSH`, and `E_PACED`.
    media: (bool, bool),
    paths: Vec<PathState>,
    next_path_id: u32,
    wake_at: Option<u64>,
    streams: Vec<MediaStreamInfo>,
    opening_pending: bool,
    bound_silence: BoundSilence,
    /// Why core cut the leg off, if it did: the call's close reason.
    cut: Option<&'static str>,
    /// A failure of the transport was logged for this leg.
    warned: bool,
    closed: bool,
}

/// Computes the egress [`busbar_host::egress::Reach`] for a media datagram leg.
///
/// Private reach is granted ONLY from explicit operator policy (`allow_private`); binding to `0.0.0.0`, `::`,
/// or a private LAN address NEVER unlocks private or loopback candidates. An explicit loopback bind (`127.0.0.1`
/// or `::1`) permits loopback peers only, and cloud metadata addresses are refused unconditionally by the host guard.
pub(crate) fn media_reach(listen: IpAddr, allow_private: bool) -> busbar_host::egress::Reach {
    if allow_private {
        busbar_host::egress::Reach::Private
    } else if listen.is_loopback() {
        busbar_host::egress::Reach::Loopback
    } else {
        busbar_host::egress::Reach::Public
    }
}

fn path_target_allowed(sa: SocketAddr, reach: busbar_host::egress::Reach) -> bool {
    sa.port() != 0 && busbar_host::needs::refused_address(sa.ip(), reach).is_none()
}

macro_rules! dg_call {
    ($self:ident, $what:expr, $kind:expr, $call:expr) => {{
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        // A transport that faults carries the leg no further; one another session's fault has set aside will serve it again.
        let ans = ($call)(&mut $self.session, &mut buf).map_err(|e| {
            if e != busbar_plugin_sdk::fail::CallError::Quarantined {
                // The fault is logged whatever was logged before it.
                ($self.closed, $self.warned) = (true, false);
                $self.cut = Some("transport_error");
            }
            format!("datagram {}: {e:?}", $what)
        })?;
        if ans.status != Status::OK {
            return Err(format!("datagram {} status {}", $what, ans.status.0));
        }
        decode_actions(ans.records(), $kind, &mut $self.wire)
    }};
}

impl DatagramLeg {
    async fn open_leg(
        transport: &Transport,
        exchange: u32,
        role: (u32, u32),
        listen: IpAddr,
        reach: busbar_host::egress::Reach,
        head_bytes: &[u8],
    ) -> Result<(Self, Option<SecureVec>), String> {
        let cert = dtls_self_signed().map_err(|e| format!("dtls cert: {e}"))?;
        let fp = sha256_fingerprint(cert.der());
        let socket = UdpSocket::bind(SocketAddr::new(listen, 0))
            .await
            .map_err(|e| format!("bind media udp on {listen}: {e}"))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| format!("media udp local_addr: {e}"))?
            .to_string();
        let (session, wire, begin_actions) =
            begin_sync(transport, role.0, &local_addr, &fp, head_bytes)?;
        let mut leg = Self {
            exchange,
            from_side: role.1,
            socket,
            session,
            wire,
            cert,
            reach,
            media: transport.media(),
            paths: Vec::new(),
            next_path_id: 1,
            wake_at: None,
            streams: Vec::new(),
            opening_pending: false,
            bound_silence: BoundSilence::default(),
            cut: None,
            warned: false,
            closed: false,
        };
        let mut rv = None;
        leg.apply_actions(begin_actions, &mut rv, &mut Vec::new())
            .await?;
        Ok((leg, rv))
    }

    /// Opens an accepted caller media leg (`CONN_ACCEPT`) and returns `(leg, local_answer)`.
    pub(crate) async fn accept(
        transport: &Transport,
        exchange: u32,
        listen: IpAddr,
        reach: busbar_host::egress::Reach,
        offer: &str,
    ) -> Result<(Self, SecureVec), String> {
        let (mut leg, mut rv) = Self::open_leg(
            transport,
            exchange,
            (t::CONN_ACCEPT, p::FROM_CLIENT),
            listen,
            reach,
            &[],
        )
        .await?;
        let mut ev_arg = Reply::new();
        encode_rendezvous(&mut ev_arg, offer).map_err(|_| "offer does not fit".to_owned())?;
        let ev_actions = leg.event_sync(t::EV_RENDEZVOUS, ev_arg.as_bytes())?;
        let mut events = Vec::new();
        leg.apply_actions(ev_actions, &mut rv, &mut events).await?;
        let answer =
            rv.ok_or_else(|| "datagram transport answered no rendezvous description".to_owned())?;
        Ok((leg, answer))
    }

    /// Opens a dialled provider media leg (`CONN_DIAL`) and returns `(leg, local_offer)`.
    async fn dial(
        transport: &Transport,
        exchange: u32,
        listen: IpAddr,
        reach: busbar_host::egress::Reach,
        head_bytes: &[u8],
    ) -> Result<(Self, SecureVec), String> {
        let (leg, rv) = Self::open_leg(
            transport,
            exchange,
            (t::CONN_DIAL, p::FROM_UPSTREAM),
            listen,
            reach,
            head_bytes,
        )
        .await?;
        let offer =
            rv.ok_or_else(|| "dial datagram transport answered no offer description".to_owned())?;
        Ok((leg, offer))
    }

    /// Feeds the far end's session answer (`RV_REMOTE`) to a dialled leg.
    async fn apply_remote(
        &mut self,
        remote_desc: &[u8],
        events: &mut Vec<LegEvent>,
    ) -> Result<(), String> {
        let mut ev_arg = Reply::new();
        encode_rendezvous(&mut ev_arg, std::str::from_utf8(remote_desc).unwrap_or(""))
            .map_err(|_| "remote description does not fit".to_owned())?;
        let actions = self.event_sync(t::EV_RENDEZVOUS, ev_arg.as_bytes())?;
        self.apply_actions(actions, &mut None, events).await
    }

    /// Encodes `PAIR("media", kind)` then `PAIR("channel", label)` once this leg's opening has settled.
    fn mirror_head(&self) -> Option<Vec<u8>> {
        if self.streams.is_empty() || self.opening_pending {
            return None;
        }
        let mut out = Reply::new();
        for s in self.streams.iter().filter(|s| s.kind == p::SK_MEDIA) {
            let _ = out.put_pair(g::PAIR, "media", s.word.as_bytes());
        }
        for s in self.streams.iter().filter(|s| s.kind == p::SK_CHANNEL) {
            let _ = out.put_pair(g::PAIR, "channel", s.word.as_bytes());
        }
        Some(out.as_bytes().to_vec())
    }

    /// Handles one inbound UDP datagram from `from`.
    async fn on_udp(
        &mut self,
        from: SocketAddr,
        bytes: &[u8],
        events: &mut Vec<LegEvent>,
    ) -> Result<(), String> {
        if bytes.is_empty() || self.closed {
            return Ok(());
        }
        let path_id = if let Some(p) = self.paths.iter_mut().find(|p| p.addr == from) {
            p.note_recv(bytes.len());
            if p.bound {
                self.bound_silence.on_heard(Instant::now());
            }
            p.id
        } else {
            // An inbound peer is judged as a PathTarget is: the operator's allowlist, never cloud metadata.
            if !path_target_allowed(from, self.reach) {
                return Ok(());
            }
            let gone = self.reclaim_path()?;
            self.apply_actions(gone, &mut None, events).await?;
            let Some(id) = self.add_path(from, 0) else {
                return Ok(());
            };
            if let Some(p) = self.paths.last_mut() {
                p.note_recv(bytes.len());
            }
            self.send_path_event(id, t::PATH_NEW, &from.to_string(), events)
                .await?;
            id
        };
        let is_dtls = (20..=63).contains(&bytes[0]);
        if is_dtls {
            if let Some(owner) = dtls_owner(&self.paths, path_id) {
                let more = self.drive_dtls_packet_actions(owner, bytes).await?;
                self.apply_actions(more, &mut None, events).await?;
                return Ok(());
            }
            if let Some(p) = self.paths.iter_mut().find(|p| p.id == path_id) {
                p.hold_early(bytes);
            }
            return Ok(());
        }
        let actions = self.datagram_sync(path_id, 0, bytes)?;
        self.apply_actions(actions, &mut None, events).await
    }

    /// Drives transport `WAKE_AT` and per-path DTLS retransmit timers.
    async fn on_timer(&mut self, events: &mut Vec<LegEvent>) -> Result<(), String> {
        if self.closed {
            return Ok(());
        }
        let now = Instant::now();
        if self.bound_silence.expired(now) {
            self.cut = Some("liveness");
            self.closed = true;
            events.push(LegEvent::Closed);
            return Ok(());
        }
        let dtls_due: Vec<u32> = self
            .paths
            .iter()
            .filter_map(|p| {
                p.dtls
                    .as_ref()
                    .and_then(|d| d.next_timeout)
                    .filter(|at| *at <= now)
                    .map(|_| p.id)
            })
            .collect();
        for pid in dtls_due {
            let polled = self.paths.iter_mut().find(|p| p.id == pid).and_then(|p| {
                let d = p.dtls.as_mut()?;
                Some((p.addr, d.step(now, &[])))
            });
            if let Some((addr, polled)) = polled {
                let more = self.drain_dtls_polled(pid, addr, polled).await?;
                self.apply_actions(more, &mut None, events).await?;
            }
        }
        let mono = busbar_plugin_sdk::host_side::refresh_mono_ns();
        if self.wake_at.is_some_and(|wake| mono >= wake) {
            // Asked again soon when the transport cannot be called now.
            self.wake_at = Some(mono.saturating_add(RETIMER_NS));
            let actions = self.timer_sync()?;
            self.wake_at = None;
            self.apply_actions(actions, &mut None, events).await?;
        }
        Ok(())
    }

    /// Emits a plane `EX_MSG` onto `stream`.
    async fn emit_msg(
        &mut self,
        stream: u64,
        flags: u32,
        bytes: &[u8],
        events: &mut Vec<LegEvent>,
    ) -> Result<(), String> {
        if self.closed || (flags & p::MSG_FLUSH != 0 && !self.media.0) {
            return Ok(());
        }
        let actions = if flags & p::MSG_FLUSH != 0 {
            self.emit_sync(stream, t::E_FLUSH, 0, &[])?
        } else {
            let mut arg = 0u32;
            if flags & p::MSG_TEXT != 0 {
                arg |= t::MSG_TEXT;
            }
            if flags & p::MSG_BINARY != 0 {
                arg |= t::MSG_BINARY;
            }
            if flags & p::MSG_FIN != 0 {
                arg |= t::MSG_FIN;
            }
            let pieces = if flags & p::MSG_PACED != 0 && self.media.1 {
                t::E_BODY | t::E_PACED
            } else {
                t::E_BODY
            };
            self.emit_sync(stream, pieces, arg, bytes)?
        };
        self.apply_actions(actions, &mut None, events).await
    }

    /// Sends `E_CLOSE` and flushes any final goodbye datagrams.
    async fn close(&mut self, reason: u32) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Ok(actions) = self.emit_sync(0, t::E_CLOSE, reason, &[]) {
            let _ = self
                .apply_actions(actions, &mut None, &mut Vec::new())
                .await;
        }
        for p in &mut self.paths {
            if let Some(d) = p.dtls.as_mut() {
                if d.connected && d.cert_ok && d.dtls.close().is_ok() {
                    for pkt in d.poll().packets {
                        let _ = self.socket.send_to(&pkt, p.addr).await;
                    }
                }
            }
            p.dtls = None;
        }
    }

    impl_one! {
        /// Takes in the datagram read into `buf` and those that had arrived with it, in order, [`DRAIN_MOST`] at most.
        async fn on_arrived(&mut self, (mut n, mut from): (usize, SocketAddr), buf: &mut [u8], events: &mut Vec<LegEvent>) { for left in (0..DRAIN_MOST).rev() { if let Err(why) = self.on_udp(from, &buf[..n], events).await { self.note(&why); }; if left == 0 || self.closed { return; } match self.socket.try_recv_from(buf) { Ok(next) => (n, from) = next, Err(_) => return, } } }
        /// Gives the transport a path's media keys. The handshake states them once, so while another session's fault has the transport
        /// set aside the path keeps them and is asked again soon.
        fn state_keying(&mut self, path_id: u32, keying: (u32, SecureVec)) -> Result<Vec<Action>, String> { let mut arg = Reply::new(); encode_keying(&mut arg, path_id, keying.0, &keying.1).map_err(|_| "keying event does not fit".to_owned())?; let stated = self.event_sync(t::EV_KEYING, arg.as_bytes()); if stated.as_ref().is_err_and(|why| why == "datagram event: Quarantined") { if let Some(d) = self.paths.iter_mut().find(|p| p.id == path_id).and_then(|p| p.dtls.as_mut()) { d.pending_keying = Some(keying); d.next_timeout = Some(Instant::now() + Duration::from_nanos(RETIMER_NS)); return Ok(Vec::new()); } } stated }
        /// Logs what the leg's transport refused, once a leg: far ends can make it refuse at will.
        fn note(&mut self, why: &str) { if !std::mem::replace(&mut self.warned, true) { busbar_host::say!(2, " WARN busbar: held media transport error: {why}"); } }
        /// [`Self::on_timer`], its failure logged.
        async fn on_due(&mut self, events: &mut Vec<LegEvent>) { if let Err(why) = self.on_timer(events).await { self.note(&why); } }
        /// At [`MAX_PATHS`], forgets the oldest path only ever heard from (never proven, bound, secured or asked for), so
        /// unproven senders cannot hold every slot; what the transport answers to its going.
        fn reclaim_path(&mut self) -> Result<Vec<Action>, String> { let Some(at) = reclaimable(&self.paths) else { return Ok(Vec::new()); }; let gone = self.paths.remove(at); self.path_event_actions(gone.id, t::PATH_GONE, &gone.addr.to_string()) }
    }

    /// A new path to `addr` (none past [`MAX_PATHS`]), allowed `target_grant` plain bytes before it is heard.
    fn add_path(&mut self, addr: SocketAddr, target_grant: u64) -> Option<u32> {
        if self.paths.len() >= MAX_PATHS {
            return None;
        }
        let id = self.next_path_id;
        self.next_path_id = self.next_path_id.saturating_add(1);
        self.paths.push(PathState::new(id, addr, target_grant));
        Some(id)
    }

    fn next_deadline(&self) -> Option<Instant> {
        let wake = self
            .wake_at
            .map(|w| Instant::now() + Duration::from_nanos(w.saturating_sub(vt::mono())));
        self.paths
            .iter()
            .filter_map(|p| p.dtls.as_ref().and_then(|d| d.next_timeout))
            .chain(wake)
            .chain(self.bound_silence.deadline())
            .min()
    }

    async fn drive_dtls_packet_actions(
        &mut self,
        path_id: u32,
        bytes: &[u8],
    ) -> Result<Vec<Action>, String> {
        let polled = self
            .paths
            .iter_mut()
            .find(|p| p.id == path_id)
            .and_then(|p| {
                let d = p.dtls.as_mut()?;
                Some((p.addr, d.step(Instant::now(), bytes)))
            });
        match polled {
            Some((addr, polled)) => self.drain_dtls_polled(path_id, addr, polled).await,
            None => Ok(Vec::new()),
        }
    }

    async fn drain_dtls_polled(
        &mut self,
        path_id: u32,
        addr: SocketAddr,
        polled: DtlsPolled,
    ) -> Result<Vec<Action>, String> {
        let mut out = Vec::new();
        if polled.rejected {
            if let Some(p) = self.paths.iter_mut().find(|p| p.id == path_id) {
                p.dtls = None;
            }
            out.extend(self.path_event_actions(path_id, t::PATH_REJECTED, &addr.to_string())?);
            return Ok(out);
        }
        for pkt in polled.packets {
            let _ = self.socket.send_to(&pkt, addr).await;
            if let Some(p) = self.paths.iter_mut().find(|p| p.id == path_id) {
                p.sent = true;
            }
        }
        if let Some(keying) = polled.keying {
            out.extend(self.state_keying(path_id, keying)?);
        }
        if self.paths.iter().any(|p| p.id == path_id && p.bound) {
            for plain in polled.app_data {
                out.extend(self.datagram_sync(path_id, t::DG_SECURED, &plain)?);
            }
        }
        if polled.closed {
            out.extend(self.path_event_actions(path_id, t::PATH_GONE, &addr.to_string())?);
        }
        Ok(out)
    }

    fn path_event_actions(
        &mut self,
        path: u32,
        flags: u32,
        addr: &str,
    ) -> Result<Vec<Action>, String> {
        let mut arg = Reply::new();
        encode_path(&mut arg, path, flags, addr)
            .map_err(|_| "path event does not fit".to_owned())?;
        self.event_sync(t::EV_PATH, arg.as_bytes())
    }

    async fn send_path_event(
        &mut self,
        path: u32,
        flags: u32,
        addr: &str,
        events: &mut Vec<LegEvent>,
    ) -> Result<(), String> {
        let actions = self.path_event_actions(path, flags, addr)?;
        self.apply_actions(actions, &mut None, events).await
    }

    fn emit_path(&mut self, queue: &mut VecDeque<Action>, pid: u32, flag: u32, addr: &str) {
        let mut arg = Reply::new();
        let _ = encode_path(&mut arg, pid, flag, addr);
        match self.event_sync(t::EV_PATH, arg.as_bytes()) {
            Ok(more) => queue.extend(more),
            Err(why) => self.note(&why),
        }
    }

    async fn apply_actions(
        &mut self,
        initial: Vec<Action>,
        rv: &mut Option<SecureVec>,
        events: &mut Vec<LegEvent>,
    ) -> Result<(), String> {
        let mut queue: VecDeque<Action> = initial.into_iter().collect();
        let mut steps = 0usize;
        while let Some(act) = queue.pop_front() {
            steps += 1;
            if steps > 1024 {
                self.note("more than 1024 steps in one answer, the rest dropped");
                break;
            }
            match act {
                Action::Rendezvous(desc) => *rv = Some(desc),
                Action::WakeAt(at) => self.wake_at = Some(at),
                Action::Close => {
                    self.closed = true;
                    events.push(LegEvent::Closed);
                }
                Action::PathTarget(addr_str) => {
                    let parsed = addr_str.parse::<SocketAddr>().ok();
                    let allowed = parsed.is_some_and(|sa| path_target_allowed(sa, self.reach));
                    if let (Some(sa), true) = (parsed, allowed) {
                        let mut known = self.paths.iter().find(|p| p.addr == sa).map(|p| p.id);
                        if known.is_none() {
                            queue.extend(self.reclaim_path().unwrap_or_default());
                            known = self.add_path(sa, UNPROVEN_TARGET_GRANT);
                        }
                        let flag = known.map_or(t::PATH_DENIED, |_| t::PATH_NEW);
                        self.emit_path(&mut queue, known.unwrap_or(0), flag, &addr_str);
                    } else {
                        self.emit_path(&mut queue, 0, t::PATH_DENIED, &addr_str);
                    }
                }
                Action::PathProven(pid) => {
                    let info = self.paths.iter_mut().find(|p| p.id == pid).map(|p| {
                        let ok = p.sent && p.recvd;
                        if ok {
                            p.verified = true;
                        }
                        (ok, p.addr.to_string())
                    });
                    if let Some((ok, addr)) = info {
                        let flag = if ok {
                            t::PATH_VERIFIED
                        } else {
                            t::PATH_REJECTED
                        };
                        self.emit_path(&mut queue, pid, flag, &addr);
                    }
                }
                Action::PathBind(pid) => {
                    let ok = self
                        .paths
                        .iter()
                        .find(|p| p.id == pid)
                        .map(|p| (p.verified, p.addr.to_string()));
                    if let Some((verified, addr)) = ok {
                        if verified {
                            bind_path(&mut self.paths, pid);
                            self.bound_silence.on_bind(Instant::now());
                        }
                        let flag = if verified {
                            t::PATH_BOUND
                        } else {
                            t::PATH_REJECTED
                        };
                        self.emit_path(&mut queue, pid, flag, &addr);
                    }
                }
                Action::Secure {
                    path: pid,
                    role,
                    alg,
                    fp,
                } => {
                    let setup = self.paths.iter_mut().find(|p| p.id == pid).map(|p| {
                        if !p.can_secure() {
                            return (p.addr, None);
                        }
                        let early: Vec<Vec<u8>> = p.early_dtls.drain(..).collect();
                        (p.addr, Some(early))
                    });
                    if let Some((addr, early_opt)) = setup {
                        let Some(early) = early_opt else {
                            self.emit_path(&mut queue, pid, t::PATH_REJECTED, &addr.to_string());
                            continue;
                        };
                        let mut st = DtlsState::new(&self.cert, role, alg, fp)?;
                        let first = st.poll();
                        if let Some(p) = self.paths.iter_mut().find(|p| p.id == pid) {
                            p.dtls = Some(st);
                        }
                        queue.extend(self.drain_dtls_polled(pid, addr, first).await?);
                        for pkt in early {
                            queue.extend(self.drive_dtls_packet_actions(pid, &pkt).await?);
                        }
                    }
                }
                Action::SendTo {
                    path: pid,
                    secured,
                    bytes,
                } => {
                    if secured {
                        let polled = self
                            .paths
                            .iter_mut()
                            .find(|p| p.id == pid && p.can_send_secured())
                            .and_then(|p| {
                                let d = p.dtls.as_mut()?;
                                Some((p.addr, d.send_app(&bytes)))
                            });
                        if let Some((addr, polled)) = polled {
                            queue.extend(self.drain_dtls_polled(pid, addr, polled).await?);
                        }
                    } else if let Some(p) = self.paths.iter_mut().find(|p| p.id == pid) {
                        if p.allow_plain_send(bytes.len(), Instant::now()) {
                            let _ = self.socket.send_to(&bytes, p.addr).await;
                            p.sent = true;
                        }
                    }
                }
                Action::StreamHead { stream, raw_pairs } => {
                    let mut kind_word: Option<(u32, String)> = None;
                    for rec in Records::new(&raw_pairs).flatten() {
                        if rec.tag == g::PAIR {
                            if let Ok((name, val)) = rec.pair() {
                                let val_str = String::from_utf8_lossy(val);
                                if name == "kind" && kind_word.is_none() {
                                    kind_word = Some((p::SK_MEDIA, val_str.into_owned()));
                                } else if name == "label" && kind_word.is_none() {
                                    kind_word = Some((p::SK_CHANNEL, val_str.into_owned()));
                                } else if name == "opening-pending" {
                                    self.opening_pending = val_str == "1";
                                }
                            }
                        }
                    }
                    if let Some((kind, word)) = kind_word {
                        let line = u32::try_from(self.streams.len()).unwrap_or(u32::MAX);
                        // No label past the 64th is kept: a far end may open channels on and on.
                        let label = if line < 64 { word.as_str() } else { "" };
                        self.streams.push(MediaStreamInfo {
                            kind,
                            word: label.to_owned(),
                        });
                        let mut rec_buf = Reply::new();
                        let _ = rec_buf.put_pod_tail(
                            p::tag::STREAM_KIND,
                            &p::StreamKindRec { kind, line },
                            word.as_bytes(),
                        );
                        let cap = 8 + rec_buf.as_bytes().len() + raw_pairs.len();
                        let mut bytes = SecureVec::with_capacity(cap).unwrap_or_default();
                        bytes.extend_from_slice(&stream.to_le_bytes());
                        bytes.extend_from_slice(rec_buf.as_bytes());
                        bytes.extend_from_slice(&raw_pairs);
                        events.push(LegEvent::Head {
                            exchange: self.exchange,
                            from: self.from_side,
                            bytes,
                        });
                    }
                }
                Action::StreamBody {
                    stream,
                    flags,
                    bytes: body,
                } => {
                    let mut pflags = crate::exchange::msg_to_piece(flags);
                    if pflags == 0 {
                        pflags = p::P_BINARY | p::P_FIN;
                    }
                    let mut bytes = SecureVec::with_capacity(8 + body.len()).unwrap_or_default();
                    bytes.extend_from_slice(&stream.to_le_bytes());
                    bytes.extend_from_slice(&body);
                    events.push(LegEvent::Msg {
                        exchange: self.exchange,
                        from: self.from_side,
                        flags: pflags,
                        bytes,
                    });
                }
                Action::StreamEnd(stream) => {
                    events.push(LegEvent::End {
                        exchange: self.exchange,
                        from: self.from_side,
                        bytes: SecureVec::from(stream.to_le_bytes().as_slice()),
                    });
                }
            }
        }
        Ok(())
    }

    fn event_sync(&mut self, ev: u32, arg: &[u8]) -> Result<Vec<Action>, String> {
        dg_call!(
            self,
            "event",
            TransportCall::Other,
            |s: &mut TransportSession, b| s.event(b, ev, arg)
        )
    }

    fn datagram_sync(
        &mut self,
        path: u32,
        flags: u32,
        bytes: &[u8],
    ) -> Result<Vec<Action>, String> {
        dg_call!(
            self,
            "recv",
            TransportCall::Other,
            |s: &mut TransportSession, b| s.datagram(b, path, flags, bytes)
        )
    }

    fn timer_sync(&mut self) -> Result<Vec<Action>, String> {
        dg_call!(
            self,
            "timer",
            TransportCall::Timer,
            |s: &mut TransportSession, b| s.timer(b)
        )
    }

    fn emit_sync(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        body: &[u8],
    ) -> Result<Vec<Action>, String> {
        let parts_arr = [Bytes::new(body)];
        let parts: &[Bytes<'_>] = if pieces & t::E_BODY != 0 {
            &parts_arr
        } else {
            &[]
        };
        let kind = TransportCall::Emit {
            piece: pieces,
            stream,
            head: &[],
        };
        dg_call!(self, "emit", kind, |s: &mut TransportSession, b| s
            .emit(b, stream, pieces, arg, 0, parts))
    }
}

fn begin_sync(
    transport: &Transport,
    flags: u32,
    local: &str,
    local_fp: &str,
    head: &[u8],
) -> Result<(TransportSession, Wire, Vec<Action>), String> {
    let conn = ConnInfo {
        role: t::ROLE_DATAGRAM,
        flags,
        alpn: Str::EMPTY,
        sni: Str::EMPTY,
        peer: Str::EMPTY,
        local: Str::new(local),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::EMPTY,
        head: Bytes::new(head),
        local_fingerprint: Str::new(local_fp),
        mono_ns: vt::mono(),
    };
    let mut buf = BufQueues::global().acquire(OUT_MAX);
    let mut wire = Wire::new().with_answer_slab(transport.answer_slab());
    let (handle, ans) = transport
        .proxy()
        .begin(&mut buf, &conn)
        .map_err(|e| format!("datagram begin: {e:?}"))?;
    let Some(handle) = handle else {
        return Err(format!("datagram begin status {}", ans.status.0));
    };
    let actions = decode_actions(ans.records(), TransportCall::Begin, &mut wire)?;
    Ok((handle, wire, actions))
}

fn decode_actions(
    recs: Records<'_>,
    call: TransportCall<'_>,
    wire: &mut Wire,
) -> Result<Vec<Action>, String> {
    let mut actions = Vec::new();
    for out in
        decode_transport_batch(recs, call, wire).map_err(|e| format!("datagram decode: {e:?}"))?
    {
        match out {
            TransportOut::SendTo {
                path,
                secured,
                bytes,
            } => actions.push(Action::SendTo {
                path,
                secured,
                bytes: SecureVec::from(bytes),
            }),
            TransportOut::Secure {
                path,
                role,
                alg,
                peer_fingerprint,
            } => actions.push(Action::Secure {
                path,
                role,
                alg,
                fp: peer_fingerprint.to_vec(),
            }),
            TransportOut::Rendezvous(d) => actions.push(Action::Rendezvous(d.as_bytes().into())),
            TransportOut::PathTarget(addr) => actions.push(Action::PathTarget(addr.to_owned())),
            TransportOut::PathProven { path } => actions.push(Action::PathProven(path)),
            TransportOut::PathBind { path, .. } => actions.push(Action::PathBind(path)),
            TransportOut::StreamHead { stream, head, .. } => actions.push(Action::StreamHead {
                stream,
                raw_pairs: SecureVec::from(head.rest()),
            }),
            TransportOut::SlabHead { stream, slab, .. } => {
                let mut reply = Reply::new();
                busbar_plugin_sdk::slab::encode_slab_head(slab, &mut reply)
                    .map_err(|_| "datagram slab head overflow".to_owned())?;
                actions.push(Action::StreamHead {
                    stream,
                    raw_pairs: SecureVec::from(reply.as_bytes()),
                });
            }
            TransportOut::StreamBody {
                stream,
                flags,
                bytes,
            } => actions.push(Action::StreamBody {
                stream,
                flags,
                bytes: SecureVec::from(bytes),
            }),
            TransportOut::StreamEnd(stream) => actions.push(Action::StreamEnd(stream)),
            TransportOut::WakeAt(at) => actions.push(Action::WakeAt(at)),
            TransportOut::Close { .. } => actions.push(Action::Close),
            _ => {}
        }
    }
    Ok(actions)
}

/// Owned plane handles needed by a spawned held media session.
pub(crate) struct HeldServing {
    pub snapshot: Snapshot,
    pub plane: Arc<Plane>,
    pub transport: Arc<Transport>,
    pub datagram: Arc<Transport>,
    pub records: crate::records::Records,
    pub signals: Arc<crate::channel::SignalHub>,
    pub works: Arc<crate::pipeline::WorkBook>,
    pub trust: Arc<crate::trust::TrustBook>,
    pub hooks: Option<Arc<crate::hooks::HookRuntime>>,
    pub minters: Vec<Option<Arc<busbar_host::mint::Minter>>>,
}

impl_one! {
    impl crate::exchange::Mints for HeldServing { fn mints(&self) -> (&Snapshot, &[Option<Arc<busbar_host::mint::Minter>>]) { (&self.snapshot, self.minters.as_slice()) } }
    fn held_hooks<'a>(serving: &'a HeldServing, unit: &Unit, active_member: Option<usize>) -> Vec<&'a str> { let mut out: Vec<&'a str> = serving.snapshot.section_hooks.iter().map(String::as_str).collect(); if let Some(set) = unit.named.as_deref().and_then(|n| serving.snapshot.sets.iter().find(|s| s.name == n)) { out.extend(set.hooks.iter().map(String::as_str)); }; if let Some(m) = active_member.and_then(|i| serving.snapshot.members.get(i)) { out.extend(m.hooks.iter().map(String::as_str)); } out }
    /// Datagram media frames (audio, binary) without `MSG_TEXT` are tagged binary so
    /// screening hooks apply their opaque/binary policy instead of misparsing media as JSON.
    fn held_msg_kind(flags: u32) -> u64 { if flags & p::MSG_TEXT != 0 && flags & p::MSG_BINARY == 0 { busbar_plugin_sdk::hook::MESSAGE_TEXT } else { busbar_plugin_sdk::hook::MESSAGE_BINARY } }
    async fn gate_held_frame<B: crate::hooks::GateBuf>(serving: &HeldServing, (unit, group, active_member): (&mut Unit, Option<&str>, Option<usize>), (output, flags): (bool, Option<u32>), (method, path): (&str, &str), bytes: &mut B) -> Result<(), crate::hooks::HookReject> {
        let Some(hooks) = serving.hooks.as_ref() else { return Ok(()); };
        let attached = held_hooks(serving, unit, active_member);
        if (output && !hooks.has_output_work(&attached)) || (!output && !hooks.has_send_work(&attached)) { return Ok(()); }
        let member = active_member.and_then(|i| serving.snapshot.members.get(i));
        let (term, provider) = (serving.snapshot.term.as_str(), member.map_or("", |m| m.provider.as_str()));
        let wire = member.map(|m| m.protocol.as_str()).filter(|s| !s.is_empty()).unwrap_or(term);
        let mk = flags.map(held_msg_kind);
        let res = if output {
            let ct = if mk == Some(busbar_plugin_sdk::hook::MESSAGE_BINARY) { "application/octet-stream" } else { "application/json" };
            hooks.gate_output((&attached, group), (wire, ct, path), &[], bytes, true, crate::hooks::HookMeta::output(term, provider, mk)).await
        } else {
            hooks.gate_send((&attached, group), (method, path, wire), bytes, false, crate::hooks::HookMeta::send(term, provider, "upstream", mk)).await
        };
        if let Err(r) = res { unit.hook.clone_from(&r.hook); return Err(r); }
        Ok(())
    }
}

/// Owned handoff state for a held media session spawned onto a detached task after its `201` answer flushes.
pub(crate) struct HeldCall {
    pub serving: HeldServing,
    pub route: Route,
    pub grants: Grants,
    pub ledger: Arc<Ledger>,
    pub group: Option<String>,
    pub subject: Option<String>,
    pub unit: Unit,
    pub hold: Option<OwnedHold>,
    pub since: Instant,
    pub session: PlaneSession,
    pub caller_leg: DatagramLeg,
    pub admitted_member: Option<String>,
    pub wake_at: Option<u64>,
    pub forward_pending: bool,
    pub forward_member: Option<String>,
    pub finish: bool,
    pub standing: Option<crate::standing::OwnedStanding>,
    pub permits: AssociationPermits,
}

impl_one! {
    /// Says that writes of a session its plane has closed were lost: nobody is left to tell with `P_STORE_FAILED`.
    fn lost_writes(failed: &[SecureVec], committed: &[(u32, u32, u32, u32)]) { if !failed.is_empty() || committed.iter().any(|c| c.1 != APPLIED) { crate::pipeline::warn("held media: a record write failed after the session was closed"); } }
    fn reprice_held((serving, ledger, hold): (&HeldServing, &Arc<Ledger>, &mut Option<OwnedHold>), group: Option<&str>, unit: &Unit, (set, idx, member): (Option<&str>, usize, &str)) -> bool { if let Some(acc) = unit.named.as_deref() { if set.is_some_and(|s| s != acc) || !serving.snapshot.sets.iter().any(|s| s.name == acc && s.members.contains(&idx)) { return true; } } else if set.is_some() { return true; }; let scope = (group, Some(unit.instance.as_ref()), unit.named.as_deref()); let c = [member]; if let Some(h) = hold.as_mut() { h.reprice_for_candidates(scope, &c, Some(unit.arrived_ms), unit.money).is_err() } else if group.is_some() { ledger.admit_with_candidates(scope, Some(c.as_slice()), Some(unit.arrived_ms), unit.money, 1).map(|h| *hold = Some(h.into_owned(Arc::clone(ledger)))).is_err() } else { false } }
    /// Tells the held calls of this process to end and waits until each one is sealed, `HELD_DRAIN` at most; one more stop signal ends the
    /// wait. No new call is taken from then on. Call it before the workers' runtimes stop: a call still running there is dropped unsealed.
    pub fn drain_held() { drain(&GLOBAL_DATAGRAM_SEMAPHORE, MAX_DATAGRAM_ASSOCIATIONS_GLOBAL); }
    /// [`drain_held`] for the calls that hold the `most` permits of `held`.
    fn drain(held: &tokio::sync::Semaphore, most: usize) { held.close(); for _ in 0..HELD_DRAIN.as_millis() / 10 { if held.available_permits() >= most { return; } busbar_host::carriers::pause(Duration::from_millis(10)); } }
    /// Returns once the node that gave a call its `permits` is stopping.
    async fn held_stop(permits: &AssociationPermits) { while !permits.global.semaphore().is_closed() { tokio::time::sleep(BUDGET_TICK).await; } }
    /// The close reason of a call one of whose legs its far end closed.
    fn gone_word(caller: &DatagramLeg) -> &'static str { if caller.closed { "client_gone" } else { "upstream_gone" } }
    /// The transport's close reason for a call that ended for `close_reason`, and the reason its plane is told first (0: none).
    fn held_ending(close_reason: &str, end: End) -> (u32, u32) { match close_reason { "budget" => (t::CR_REVOKED, p::END_BUDGET_EXHAUSTED), "revoked" | "denied" => (t::CR_REVOKED, p::END_REVOKED), "draining" => (t::CR_DRAIN, p::END_DRAINING), "deadline" => (t::CR_TIMEOUT, p::END_DEADLINE), _ if end == End::Refused("hook_veto") => (t::CR_REVOKED, p::END_POLICY_BLOCKED), _ => (t::CR_NORMAL, 0) } }
    /// Tells a plane that takes endings why its call ends, and sends the caller what it says to that, through the same gates, while the
    /// caller's leg is still open.
    async fn end_held((serving, group, active_member): (&HeldServing, Option<&str>, Option<usize>), turn: &mut HeldTurn, (session, unit, ledger, leg): (&mut PlaneSession, &mut Unit, &Ledger, &mut DatagramLeg), reason: u32) { let plane = &serving.plane; if turn.session_closed || !plane.describe().flatten().any(|r| r.tag == p::tag::D_ENDING) { return; } let mut raw = [0u8; 16]; raw[..4].copy_from_slice(&reason.to_le_bytes()); if reason == p::END_DRAINING { raw[8..].copy_from_slice(&(HELD_DRAIN.as_secs() * 1000).to_le_bytes()); } turn.ex_msgs.clear(); if let Err(why) = turn.feed(plane, (&mut *session, &mut *unit), (p::FROM_CORE, 0, p::P_ENDING), &raw) { busbar_host::say!(2, " WARN busbar: held media ending error: {why}"); if why.contains("plane audit") { ledger.record_plane_audit_overflow(1); } } for (ex, stream, flags, mut bytes) in std::mem::take(&mut turn.ex_msgs) { if ex == leg.exchange && (gate_held_frame(serving, (&mut *unit, group, active_member), (true, Some(flags)), ("", "/"), &mut bytes).await.is_err() || leg.emit_msg(stream, flags, &bytes, &mut Vec::new()).await.is_err()) { return; } } }
    /// Restarts both legs' silence clocks after a wait in which no datagram was read.
    fn heard_meanwhile(st: &mut DrainState<'_>) { let now = Instant::now(); st.caller_leg.bound_silence.on_heard(now); if let Some(leg) = st.provider_leg.as_mut() { leg.bound_silence.on_heard(now); } }
    /// Whether a budget check is due at `now`: one each [`BUDGET_TICK`], however many events wake the call.
    fn budget_due(at: &mut Instant, now: Instant) -> bool { let due = now >= *at; if due { *at = now + BUDGET_TICK; } due }
    fn finalize_held_end(unit: &mut Unit, hold: &mut Option<OwnedHold>, (close_reason, dispatched): (&str, bool)) { if unit.end == End::Completed && matches!(close_reason, "error" | "upstream_error" | "dial_failed" | "liveness" | "transport_error" | "unforwarded" | "draining") { unit.end = End::Failed; } else if unit.end == End::Completed && close_reason == "no_route" { unit.end = End::Refused("no_route"); } else if matches!(close_reason, "budget" | "denied") { unit.end = End::Refused(if close_reason == "budget" { "budget" } else { "denied" }); if !dispatched && unit.classes.is_empty() && unit.session_fees == 0 && unit.request_fees.unwrap_or(0) == 0 { if let Some(h) = hold.as_mut() { h.refund(); } } else { unit.attempts = unit.attempts.max(1); } } }
}

async fn recv_opt_leg(
    leg: &mut Option<DatagramLeg>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match leg.as_mut() {
        Some(l) => l.socket.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn wait_standing_lost(standing: &mut Option<crate::standing::OwnedStanding>) -> &'static str {
    match standing.as_mut() {
        Some(s) => s.lost().await,
        None => std::future::pending().await,
    }
}

enum HeldWrite {
    Store(u32, SecureVec, SecureVec, u64),
    Delete(u32, SecureVec),
    Commit(u32, SecureVec),
}

#[derive(Default)]
struct HeldTurn {
    forward: bool,
    member: Option<String>,
    wake_at: Option<u64>,
    finish: bool,
    session_closed: bool,
    rv_remotes: Vec<(u32, SecureVec)>,
    ex_msgs: Vec<(u32, u64, u32, SecureVec)>,
    ups: Vec<UpEx>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    writes: Vec<HeldWrite>,
    signals: Vec<(u32, Vec<u8>)>,
    open_up: bool,
    ledger: Option<Arc<Ledger>>,
    plane_unused: usize,
    plane_slots: usize,
    pending_runs: Vec<(String, UsageClasses)>,
}

impl Drop for HeldTurn {
    crate::impl_one! { fn drop(&mut self) { if let Some(ref l) = self.ledger { l.release_plane_slots(self.plane_unused.saturating_add(self.plane_slots)); } } }
}

impl HeldTurn {
    fn push_up(&mut self, id: u32, carrier: u32, outbound: u32) {
        self.ups.push(UpEx {
            id,
            method: Some("POST".to_owned()),
            path: Some("/".to_owned()),
            framed: carrier == p::CARRIER_DATAGRAM,
            outbound,
            ..UpEx::default()
        });
        self.open_up = true;
    }

    fn on_up(&mut self, f: impl FnOnce(&mut UpEx)) {
        if self.open_up {
            if let Some(u) = self.ups.last_mut() {
                f(u);
            }
        }
    }

    crate::impl_one! {
        /// Gives an open session one piece and takes in its answer. A piece the plane faults on is an error of the call: the plane is out
        /// of step with it from then on. While another session's fault has the plane set aside, what its far ends say is lost and a timer waits.
        fn feed(&mut self, plane: &Plane, (session, unit): (&mut PlaneSession, &mut Unit), (from, exchange, flags): (u32, u32, u32), bytes: &[u8]) -> Result<(), String> { if self.session_closed { return Ok(()); } let mut buf = Plane::buffer(); let ans = match Plane::piece_on(session, &mut buf, from, exchange, flags, bytes) { Err(why) if why == "piece: Quarantined" && (from != p::FROM_CORE || flags == p::P_TIMER) => { if from == p::FROM_CORE { self.wake_at = Some(vt::mono().saturating_add(RETIMER_NS)); } return Ok(()); } ans => ans? }; self.absorb_piece(plane, from, flags, bytes, &ans, unit) }
        /// Drops the writes and signals not made yet. The runs earlier answers stated stay to be billed.
        fn clear_effects(&mut self) { self.writes.clear(); self.signals.clear(); }
        fn absorb(&mut self, plane: &Plane, call: PlaneCall, ans: &Answer<'_>, unit: &mut Unit) -> Result<(), String> { self.absorb_with(plane, call, 0, &[], ans, unit) }
        fn absorb_piece(&mut self, plane: &Plane, from: u32, flags: u32, raw_body: &[u8], ans: &Answer<'_>, unit: &mut Unit) -> Result<(), String> { self.absorb_with(plane, PlaneCall::Piece(from), flags, raw_body, ans, unit) }
        fn absorb_with(&mut self, plane: &Plane, call: PlaneCall, piece_flags: u32, raw_body: &[u8], ans: &Answer<'_>, unit: &mut Unit) -> Result<(), String> { let (mut audit_cap, mut staged_usage, mut staged_run) = (false, Vec::new(), None); let mut sink = |item: PlaneOut<'_>| match item { PlaneOut::RunUsage(ru) => staged_run = Some(ru.run.to_owned()), PlaneOut::Ledger { thing, total_micros } => crate::exchange::stage_usage(&mut staged_usage, thing, total_micros), _ if audit_cap => {} PlaneOut::Forward { .. } => { self.forward = true; self.open_up = false; } PlaneOut::Want(p::W_MEMBER, FactRef::Text(m)) | PlaneOut::Fact(p::W_MEMBER, FactRef::Text(m)) => self.member = Some(m.to_owned()), PlaneOut::WakeAt(at) => self.wake_at = Some(at), PlaneOut::Finish => self.finish = true, PlaneOut::FinishClosed => { self.finish = true; self.session_closed = true; } PlaneOut::Rendezvous { exchange, flags, description } if flags & p::RV_REMOTE != 0 => self.rv_remotes.push((exchange, description.as_bytes().into())), PlaneOut::ExMsg { exchange, stream, flags, bytes } => self.ex_msgs.push((exchange, stream, flags, SecureVec::from(bytes))), PlaneOut::UpCarrier { carrier, outbound } => self.push_up(0, carrier, outbound), PlaneOut::UpNew { exchange, carrier, outbound } => self.push_up(exchange, carrier, outbound), PlaneOut::UpMethod(m) => self.on_up(|u| u.method = Some(m.to_owned())), PlaneOut::UpPath(path) => self.on_up(|u| u.path = Some(path.to_owned())), PlaneOut::UpOriginPath => self.on_up(|u| u.origin = true), PlaneOut::UpScope(s) if !s.is_empty() => self.on_up(|u| u.scope = Some(s.to_owned())), PlaneOut::Header(name, val) => self.on_up(|u| u.headers.push((name.to_owned(), val.into()))), PlaneOut::UpBody(b) => self.on_up(|u| u.body.extend_from_slice(b)), PlaneOut::UpBodyUnchanged => self.on_up(|u| u.body.extend_from_slice(raw_body)), PlaneOut::BodyUnchanged => {} PlaneOut::UpEnd => self.open_up = false, PlaneOut::Lookup { flags, limit, key } => self.lookups.push((flags, limit, key.to_vec())), PlaneOut::Entitle { check, grant } => self.entitles.push((check, grant.to_owned())), PlaneOut::Store { flags, ttl_s, key, value } => self.writes.push(HeldWrite::Store(flags, key.into(), value.into(), ttl_s)), PlaneOut::Delete { flags, key } => self.writes.push(HeldWrite::Delete(flags, key.into())), PlaneOut::Commit { check, ops } => self.writes.push(HeldWrite::Commit(check, ops.rest().into())), PlaneOut::Signal { flags, key } => self.signals.push((flags, key.to_vec())), PlaneOut::Audit { verdict, action, resource } => { if self.plane_unused > 0 { self.plane_unused -= 1; self.plane_slots += 1; } else if let Some(ref l) = self.ledger { match l.try_reserve_plane_row() { Ok(true) => self.plane_slots += 1, Ok(false) => {} Err(()) => { audit_cap = true; return; } } } unit.plane_audits.push((verdict, action.to_owned(), resource.to_owned())); } PlaneOut::LedgerUnread { reason } => { if self.plane_unused > 0 { self.plane_unused -= 1; self.plane_slots += 1; } else if let Some(ref l) = self.ledger { match l.try_reserve_plane_row() { Ok(true) => self.plane_slots += 1, Ok(false) => {} Err(()) => { audit_cap = true; return; } } } let res = if reason == busbar_plugin_sdk::records::ledger::LU_TRUNCATED { "unread:truncated" } else { "unread:unreadable" }; unit.plane_audits.push((p::AUDIT_DEGRADED, "plane-usage-unread".to_owned(), res.to_owned())); } _ => {} }; let walked = match call { PlaneCall::Piece(from) => crate::exchange::walk_piece(plane, from, piece_flags, ans, &mut sink), _ => crate::exchange::walk(plane, call, ans, &mut sink), }; if let Err(why) = walked { self.clear_effects(); return Err(why); } else if let Some(run_ref) = staged_run { let mut rc = Vec::new(); for (c, m) in staged_usage { if matches!(c.as_ref(), "per_request" | "per_session") { unit.ledger_cow(c, m); } else if m > 0 { rc.push((c, m)); } } if audit_cap { self.clear_effects(); return Err("plane audit evidence queue is at capacity; durability unavailable".to_owned()); } else if self.ledger.as_ref().is_some_and(|l| l.money_unavailable()) { self.clear_effects(); return Err("money billing durability unavailable".to_owned()); } self.pending_runs.push((run_ref, rc)); } else { for (c, m) in staged_usage { if !audit_cap || matches!(c.as_ref(), "per_request" | "per_session") { unit.ledger_cow(c, m); } } if audit_cap { self.clear_effects(); return Err("plane audit evidence queue is at capacity; durability unavailable".to_owned()); } } Ok(()) }
        fn admit_runs(&mut self, serving: &HeldServing, subject: Option<&str>, unit: &Unit) -> Result<(), String> { let Some(ref l) = self.ledger else { self.pending_runs.clear(); return Ok(()); }; while let Some((run_ref, rc)) = self.pending_runs.first().cloned() { if l.try_admit_and_meter_run(|| crate::exchange::apply_run_usage_classes(&serving.works, subject, &run_ref, rc, unit)).is_err() { self.clear_effects(); self.pending_runs.clear(); return Err("money billing durability unavailable".to_owned()); } self.pending_runs.remove(0); } Ok(()) }
    }
}

/// Spawns the detached task driving a held `ROLE_DATAGRAM` call until finish, budget cut, or close.
pub(crate) fn spawn_held_call(call: HeldCall) {
    tokio::spawn(async move {
        drive_held_call(call).await;
    });
}

async fn drive_held_call(mut call: HeldCall) {
    let serving = &call.serving;
    let plane = &serving.plane;
    let datagram = Arc::clone(&serving.datagram);
    let listen = call
        .route
        .media_listen
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let mut provider_leg: Option<DatagramLeg> = None;
    let mut pending_dial: Option<(u32, Option<Vec<u8>>, usize)> = None;
    let mut active_member: Option<usize> = None;
    let mut forwarded = false;
    let mut wake_at = call.wake_at;
    let mut forward_pending = call.forward_pending;
    let mut forward_member = call.forward_member.take();
    let mut finish = call.finish;
    let unforwarded_at = Instant::now() + UNFORWARDED_DEADLINE;
    let life_end = Instant::now() + MAX_SESSION_LIFE;
    let mut close_reason = "completed";
    let mut udp_c = vec![0u8; 65_536];
    let mut udp_p = vec![0u8; 65_536];
    let mut turn = HeldTurn::default();
    turn.ledger = Some(Arc::clone(&call.ledger));
    (turn.plane_unused, turn.plane_slots) =
        call.hold.as_mut().map_or((0, 0), |h| h.take_plane_slots());
    let mut budget_at = Instant::now();
    let mut timer = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
    'call: loop {
        // The node is stopping (`drain_held`); the call wakes at least once a tick.
        if call.permits.global.semaphore().is_closed() {
            close_reason = "draining";
            break;
        }
        // Once a tick, never once a datagram.
        if budget_due(&mut budget_at, Instant::now())
            && call.hold.as_mut().map_or_else(
                || call.ledger.budget_dried(call.group.as_deref(), &call.unit),
                |h| h.budget_dried(call.group.as_deref(), &call.unit),
            )
        {
            close_reason = "budget";
            break;
        }

        let mut drain_state = DrainState {
            caller_leg: &mut call.caller_leg,
            provider_leg: &mut provider_leg,
            pending_dial: &mut pending_dial,
            active_member: &mut active_member,
            wake_at: &mut wake_at,
            forward_pending: &mut forward_pending,
            forward_member: &mut forward_member,
            finish: &mut finish,
            standing: &mut call.standing,
            permits: &call.permits,
            life_end,
        };
        if let Err(why) = drain_turn(
            serving,
            (&call.grants, call.subject.as_deref(), call.group.as_deref()),
            &mut call.session,
            &mut call.unit,
            (&mut turn, &mut drain_state),
        )
        .await
        {
            busbar_host::say!(2, " WARN busbar: held media turn error: {why}");
            close_reason = "error";
            break;
        }

        if finish
            || turn.session_closed
            || call.caller_leg.closed
            || provider_leg.as_ref().is_some_and(|p| p.closed)
        {
            let far = provider_leg.as_ref().and_then(|p| p.cut);
            if let Some(why) = call.caller_leg.cut.or(far) {
                close_reason = why;
            } else if !finish && !turn.session_closed {
                close_reason = gone_word(&call.caller_leg);
            }
            break;
        }

        if forward_pending && !forwarded {
            forward_pending = false;
            forwarded = true;
            if forward_member.as_deref() != call.admitted_member.as_deref() {
                close_reason = "denied";
                break;
            }
            let wanted = forward_member
                .take()
                .or_else(|| call.admitted_member.clone())
                .or_else(
                    || match (&serving.snapshot.members[..], &serving.snapshot.sets[..]) {
                        ([only], []) => Some(only.name.clone()),
                        _ => None,
                    },
                );
            let term = serving.snapshot.term.as_str();
            let resolved =
                wanted
                    .as_deref()
                    .and_then(|name| match serving.snapshot.walk(name)? {
                        Walk::Member(idx) => {
                            let byok = serving.snapshot.members[idx].caller.is_some();
                            Some((idx, name.to_owned(), byok, false))
                        }
                        Walk::Set(set) => {
                            let idx = set.members.first().copied()?;
                            Some((idx, set.name.clone(), set.caller.is_some(), true))
                        }
                    });
            if let Some((idx, walk_name, is_byok, is_set)) = resolved {
                let m = &serving.snapshot.members[idx];
                let permitted =
                    call.grants.permits(term, &walk_name) || call.grants.permits(term, &m.name);
                if !permitted || is_byok {
                    let name = &m.name;
                    busbar_host::say!(
                        2,
                        " WARN busbar: held media forward denied for member '{name}'"
                    );
                    close_reason = "denied";
                    break;
                }
                let target = (is_set.then_some(walk_name.as_str()), idx, m.name.as_str());
                let g = call.group.as_deref();
                let ctx = (serving, &call.ledger, &mut call.hold);
                if reprice_held(ctx, g, &call.unit, target)
                    || call.hold.as_mut().map_or_else(
                        || call.ledger.budget_dried(g, &call.unit),
                        |h| h.budget_dried(g, &call.unit),
                    )
                {
                    close_reason = "budget";
                    break;
                }
                active_member = Some(idx);
                call.unit.member = Some(Arc::from(m.name.as_str()));
                call.unit.provider = Some(Arc::from(m.provider.as_str()));
                let target = crate::exchange::target_of(m);
                let mut buf = Plane::buffer();
                match Plane::upstream(&mut call.session, &mut buf, &target) {
                    Ok(ans) => {
                        if let Err(why) =
                            turn.absorb(plane, PlaneCall::Upstream, &ans, &mut call.unit)
                        {
                            busbar_host::say!(
                                2,
                                " WARN busbar: held media upstream absorb error: {why}"
                            );
                            close_reason = "error";
                            break;
                        }
                    }
                    Err(why) => {
                        busbar_host::say!(2, " WARN busbar: held media upstream error: {why}");
                        close_reason = "upstream_error";
                        break;
                    }
                }
                continue;
            } else {
                close_reason = "no_route";
                break;
            }
        }

        if let Some((dial_ex, explicit_head, member_idx)) = pending_dial.as_ref() {
            let head_opt = explicit_head
                .clone()
                .or_else(|| call.caller_leg.mirror_head());
            if let Some(head_bytes) = head_opt {
                let dial_ex = *dial_ex;
                let member_idx = *member_idx;
                pending_dial = None;
                let allow_priv = serving
                    .snapshot
                    .members
                    .get(member_idx)
                    .is_some_and(|m| m.private_reach);
                let reach = media_reach(listen, allow_priv);
                match DatagramLeg::dial(&datagram, dial_ex, listen, reach, &head_bytes).await {
                    Ok((p_leg, local_offer)) => {
                        provider_leg = Some(p_leg);
                        let ctx = (&mut call.session, &mut call.unit);
                        let piece = (p::FROM_CORE, dial_ex, p::P_RENDEZVOUS);
                        if let Err(why) = turn.feed(plane, ctx, piece, local_offer.as_ref()) {
                            busbar_host::say!(2, " WARN busbar: held media dial error: {why}");
                            close_reason = "error";
                            break;
                        }
                        continue;
                    }
                    Err(why) => {
                        busbar_host::say!(2, " WARN busbar: dial datagram leg failed: {why}");
                        close_reason = "dial_failed";
                        break;
                    }
                }
            }
        }

        let now = Instant::now();
        if now >= life_end {
            close_reason = "deadline";
            break;
        }
        if !forwarded && now >= unforwarded_at {
            close_reason = "unforwarded";
            break;
        }
        let mut deadline = budget_at;
        if !forwarded {
            deadline = deadline.min(unforwarded_at);
        }
        deadline = deadline.min(life_end);
        if let Some(at) = call.caller_leg.next_deadline() {
            deadline = deadline.min(at);
        }
        if let Some(at) = provider_leg.as_ref().and_then(DatagramLeg::next_deadline) {
            deadline = deadline.min(at);
        }
        if let Some(wake) = wake_at {
            let rem = Duration::from_nanos(wake.saturating_sub(vt::mono()));
            deadline = deadline.min(now + rem);
        }
        let due = tokio::time::Instant::from_std(deadline);
        if timer.deadline() != due {
            timer.as_mut().reset(due);
        }
        let mut leg_events = Vec::new();
        tokio::select! {
            // Liveness first: the standing cut and the timer (bound-path silence, deadlines) are never starved by
            // a flood of datagrams.
            biased;
            _ = wait_standing_lost(&mut call.standing) => {
                close_reason = "revoked";
                call.unit.end = End::Failed;
                break;
            }
            () = &mut timer => {
                call.caller_leg.on_due(&mut leg_events).await;
                if let Some(p_leg) = provider_leg.as_mut() {
                    p_leg.on_due(&mut leg_events).await;
                }
            }
            res = call.caller_leg.socket.recv_from(&mut udp_c) => {
                if let Ok(first) = res {
                    let _ = call.caller_leg.on_arrived(first, &mut udp_c, &mut leg_events).await;
                }
            }
            res = recv_opt_leg(&mut provider_leg, &mut udp_p) => {
                if let (Ok(first), Some(p_leg)) = (res, provider_leg.as_mut()) {
                    let _ = p_leg.on_arrived(first, &mut udp_p, &mut leg_events).await;
                }
            }
        }

        if !turn.session_closed {
            if let Some(wake) = wake_at {
                if busbar_plugin_sdk::host_side::refresh_mono_ns() >= wake {
                    wake_at = None;
                    let ctx = (&mut call.session, &mut call.unit);
                    if let Err(why) = turn.feed(plane, ctx, (p::FROM_CORE, 0, p::P_TIMER), &[]) {
                        busbar_host::say!(2, " WARN busbar: held media timer error: {why}");
                        close_reason = "error";
                        break;
                    }
                }
            }
        }

        for ev in leg_events {
            if turn.session_closed {
                break;
            }
            if matches!(ev, LegEvent::Closed) {
                close_reason = gone_word(&call.caller_leg);
                continue;
            }
            if matches!(ev, LegEvent::Msg { .. }) && !forwarded {
                continue;
            }
            if let Some((exchange, from, flags, bytes)) = ev.into_piece() {
                let ctx = (&mut call.session, &mut call.unit);
                if let Err(why) = turn.feed(plane, ctx, (from, exchange, flags), &bytes) {
                    busbar_host::say!(2, " WARN busbar: held media event error: {why}");
                    close_reason = "error";
                    break 'call;
                }
            }
        }
    }

    let (code, ending) = held_ending(close_reason, call.unit.end);
    if ending != 0 {
        let (ledger, leg) = (call.ledger.as_ref(), &mut call.caller_leg);
        let end_ctx = (&mut call.session, &mut call.unit, ledger, leg);
        let who = (serving, call.group.as_deref(), active_member);
        end_held(who, &mut turn, end_ctx, ending).await;
    }
    call.caller_leg.close(code).await;
    if let Some(mut p_leg) = provider_leg {
        p_leg.close(code).await;
    }
    busbar_host::say!(
        3,
        " INFO busbar: media_session_closed reason=\"{close_reason}\""
    );
    let mut buf = Plane::buffer();
    let ended = if turn.session_closed {
        call.session.retire();
        true
    } else {
        match Plane::end(call.session, &mut buf) {
            Ok(ans) => match turn.absorb(plane, PlaneCall::End, &ans, &mut call.unit) {
                Ok(()) => true,
                Err(why) => {
                    busbar_host::say!(2, " WARN busbar: held media end absorb error: {why}");
                    if why.contains("plane audit") {
                        call.ledger.record_plane_audit_overflow(1);
                    }
                    false
                }
            },
            Err(why) => {
                busbar_host::say!(2, " WARN busbar: held media end error: {why}");
                false
            }
        }
    };
    // The runs its answers stated are billed however the call ended.
    let admitted = turn.admit_runs(serving, call.subject.as_deref(), &call.unit);
    if let Err(why) = &admitted {
        busbar_host::say!(2, " WARN busbar: held media end run admission error: {why}");
    }
    let end_ok = ended && admitted.is_ok();
    if end_ok && close_reason != "error" {
        let caller_scope = call.subject.as_deref().map(crate::store::subject_scope);
        let (records, scope) = (&serving.records, caller_scope.as_ref());
        for w in turn.writes.drain(..) {
            let kept = match w {
                HeldWrite::Store(f, k, v, ttl) => records.put(f, ttl, &k, &v, scope).await,
                HeldWrite::Delete(f, k) => records.remove(f, &k, scope).await,
                HeldWrite::Commit(_, ops) => records.commit(&ops, scope).await.0 == APPLIED,
            };
            if !kept {
                crate::pipeline::warn("held media end: a record write failed");
            }
        }
        for (flags, key) in turn.signals.drain(..) {
            serving.signals.signal(flags, &key, call.subject.as_deref());
        }
    } else {
        turn.clear_effects();
        let gone = matches!(close_reason, "client_gone" | "upstream_gone");
        if !end_ok && (gone || matches!(close_reason, "completed" | "deadline")) {
            close_reason = "error";
        }
    }
    if let Some(allowed) = &call.route.charges {
        call.unit
            .classes
            .retain(|(class, _)| allowed.iter().any(|name| name.as_str() == class.as_ref()));
    }
    call.unit.total_us = u64::try_from(call.since.elapsed().as_micros()).unwrap_or(u64::MAX);
    let end_state = (close_reason, active_member.is_some());
    finalize_held_end(&mut call.unit, &mut call.hold, end_state);
    call.ledger.seal_with_slots(
        call.unit,
        std::mem::take(&mut turn.plane_unused)
            .saturating_add(std::mem::take(&mut turn.plane_slots)),
    );
    drop(call.hold);
}

struct DrainState<'a> {
    caller_leg: &'a mut DatagramLeg,
    provider_leg: &'a mut Option<DatagramLeg>,
    pending_dial: &'a mut Option<(u32, Option<Vec<u8>>, usize)>,
    active_member: &'a mut Option<usize>,
    wake_at: &'a mut Option<u64>,
    forward_pending: &'a mut bool,
    forward_member: &'a mut Option<String>,
    finish: &'a mut bool,
    standing: &'a mut Option<crate::standing::OwnedStanding>,
    permits: &'a AssociationPermits,
    life_end: Instant,
}

async fn drain_turn(
    serving: &HeldServing,
    (grants, subject, group): (&Grants, Option<&str>, Option<&str>),
    session: &mut PlaneSession,
    unit: &mut Unit,
    work: (&mut HeldTurn, &mut DrainState<'_>),
) -> Result<(), String> {
    let (turn, st) = work;
    let plane = &serving.plane;
    let caller_scope = subject.map(crate::store::subject_scope);
    for _ in 0..16 {
        if !turn.pending_runs.is_empty() {
            turn.admit_runs(serving, subject, unit)?;
        }
        if turn.forward {
            turn.forward = false;
            *st.forward_pending = true;
        }
        if let Some(m) = turn.member.take() {
            *st.forward_member = Some(m);
        }
        if let Some(at) = turn.wake_at.take() {
            *st.wake_at = Some(at);
        }
        if turn.finish {
            turn.finish = false;
            *st.finish = true;
        }

        let (mut store_failed, mut committed) = (Vec::new(), Vec::new());
        for w in turn.writes.drain(..) {
            match w {
                HeldWrite::Store(f, k, v, ttl) => {
                    if !serving
                        .records
                        .put(f, ttl, &k, &v, caller_scope.as_ref())
                        .await
                    {
                        store_failed.push(k);
                    }
                }
                HeldWrite::Delete(f, k) => {
                    if !serving.records.remove(f, &k, caller_scope.as_ref()).await {
                        store_failed.push(k);
                    }
                }
                HeldWrite::Commit(check, ops) => {
                    let (o, f, s) = serving.records.commit(&ops, caller_scope.as_ref()).await;
                    committed.push((check, o, f, s));
                }
            }
        }
        for (flags, key) in turn.signals.drain(..) {
            serving.signals.signal(flags, &key, subject);
        }
        if turn.session_closed {
            lost_writes(&store_failed, &committed);
            *st.finish = true;
            break;
        }

        let mut leg_events = Vec::new();
        for (ex, desc) in turn.rv_remotes.drain(..) {
            if let Some(p_leg) = st.provider_leg.as_mut() {
                if p_leg.exchange == ex {
                    p_leg.apply_remote(&desc, &mut leg_events).await?;
                }
            }
        }

        for (ex, stream, flags, mut bytes) in turn.ex_msgs.drain(..) {
            if ex == st.caller_leg.exchange {
                if gate_held_frame(
                    serving,
                    (unit, group, *st.active_member),
                    (true, Some(flags)),
                    ("", "/"),
                    &mut bytes,
                )
                .await
                .is_err()
                {
                    unit.end = End::Refused("hook_veto");
                    *st.finish = true;
                    return Ok(());
                }
                st.caller_leg
                    .emit_msg(stream, flags, &bytes, &mut leg_events)
                    .await?;
            } else if let Some(p_leg) = st.provider_leg.as_mut() {
                if p_leg.exchange == ex {
                    if gate_held_frame(
                        serving,
                        (unit, group, *st.active_member),
                        (false, Some(flags)),
                        ("MSG", "/"),
                        &mut bytes,
                    )
                    .await
                    .is_err()
                    {
                        unit.end = End::Refused("hook_veto");
                        *st.finish = true;
                        return Ok(());
                    }
                    p_leg
                        .emit_msg(stream, flags, &bytes, &mut leg_events)
                        .await?;
                }
            }
        }

        let ups: Vec<UpEx> = std::mem::take(&mut turn.ups);
        for mut up in ups {
            if turn.session_closed {
                break;
            }
            if up.framed {
                let mut explicit = Reply::new();
                let mut has_explicit = false;
                let mut is_mirror = false;
                for (name, val) in &up.headers {
                    if name == "mirror" {
                        is_mirror = true;
                    } else if matches!(name.as_str(), "media" | "channel") {
                        let _ = explicit.put_pair(g::PAIR, name, val);
                        has_explicit = true;
                    }
                }
                let head_opt = (!is_mirror && has_explicit).then(|| explicit.as_bytes().to_vec());
                if let Some(idx) = *st.active_member {
                    *st.pending_dial = Some((up.id, head_opt, idx));
                }
            } else if let Some(idx) = *st.active_member {
                let member = &serving.snapshot.members[idx];
                let (m, p) = (
                    up.method.as_deref().unwrap_or("POST"),
                    up.path.as_deref().unwrap_or("/"),
                );
                if let Err(r) = gate_held_frame(
                    serving,
                    (unit, group, Some(idx)),
                    (false, None),
                    (m, p),
                    &mut up.body,
                )
                .await
                {
                    let what = (r.status, refused::R_POLICY);
                    emit_up_err(plane, session, up.id, what, &r.message, turn, unit)?;
                    continue;
                }
                dial_http_up(serving, member, &up, session, unit, turn, st).await?;
                heard_meanwhile(st);
            }
        }

        if turn.session_closed {
            lost_writes(&store_failed, &committed);
            *st.finish = true;
            break;
        }
        let mut pieces: Vec<(u32, SecureVec)> = store_failed
            .into_iter()
            .map(|k| (p::P_STORE_FAILED, k))
            .collect();
        crate::exchange::append_core_pieces(
            (&serving.records, serving.snapshot.term.as_str()),
            caller_scope.as_ref(),
            Some(grants),
            (&mut turn.lookups, &mut committed, &mut turn.entitles),
            &mut pieces,
        )
        .await?;
        let had_work = !pieces.is_empty() || !leg_events.is_empty();
        for (flags, bytes) in pieces {
            turn.feed(plane, (session, unit), (p::FROM_CORE, 0, flags), &bytes)?;
        }
        for piece in leg_events.into_iter().filter_map(LegEvent::into_piece) {
            let (exchange, from, flags, bytes) = piece;
            turn.feed(plane, (session, unit), (from, exchange, flags), &bytes)?;
        }
        if !had_work
            && turn.rv_remotes.is_empty()
            && turn.ex_msgs.is_empty()
            && turn.ups.is_empty()
            && turn.lookups.is_empty()
            && turn.entitles.is_empty()
            && turn.writes.is_empty()
            && turn.signals.is_empty()
            && !turn.forward
            && !turn.finish
        {
            break;
        }
    }
    Ok(())
}

fn emit_up_piece(
    plane: &Plane,
    session: &mut PlaneSession,
    up_id: u32,
    piece: u32,
    payload: &[u8],
    turn: &mut HeldTurn,
    unit: &mut Unit,
) -> Result<(), String> {
    let from = (p::FROM_UPSTREAM, up_id, piece);
    turn.feed(plane, (session, unit), from, payload)
}

fn emit_up_err(
    plane: &Plane,
    session: &mut PlaneSession,
    up_id: u32,
    (status, code): (u16, u32),
    msg: &str,
    turn: &mut HeldTurn,
    unit: &mut Unit,
) -> Result<(), String> {
    let mut ref_buf = Reply::new();
    let _ = encode_refusal(&mut ref_buf, status, code, msg);
    emit_up_piece(
        plane,
        session,
        up_id,
        p::P_ERROR,
        ref_buf.as_bytes(),
        turn,
        unit,
    )
}

/// Dials a plain HTTP `UP_NEW` exchange emitted inside a held call (e.g. outbound session creation).
async fn dial_http_up(
    serving: &HeldServing,
    member: &Member,
    up: &UpEx,
    session: &mut PlaneSession,
    unit: &mut Unit,
    turn: &mut HeldTurn,
    st: &mut DrainState<'_>,
) -> Result<(), String> {
    let plane = &serving.plane;
    const MAX_RESP_HEADERS: usize = 128;
    const MAX_RESP_HEADER_BYTES: usize = 64 * 1024;
    const HELD_DIAL_READ_TIMEOUT: Duration = Duration::from_secs(30);
    let mut status_code: Option<u16> = None;
    let mut resp_headers: Vec<(String, SecureVec)> = Vec::new();
    let mut resp_header_bytes: usize = 0;
    let mut resp_body = SecureVec::new();
    let mut ended = false;
    let mut overflowed = false;
    let mut failed_err: Option<String> = None;
    let mut fail = (502u16, refused::R_NO_ROUTE);
    let served = Box::pin(async {
        if serving.trust.holds(&member.name)
            && serving.trust.destination(&member.name) != p::DISTRUST_NONE
        {
            fail = (403, refused::R_NOT_TRUSTED);
            failed_err = Some("the counterparty is not trusted".to_owned());
            return;
        }
        let head = match held_head(serving, member, up, &serving.transport).await {
            Ok(head) => head,
            Err((status, why)) => {
                (fail.0, failed_err) = (status, Some(why.to_owned()));
                return;
            }
        };
        let reach = member.egress_reach();
        let (tr, tls) = (&serving.transport, member.tls.as_ref());
        let dialed = Upstream::dial_judged(tr, &member.host, member.port, tls, reach, None).await;
        let mut up_conn = match dialed {
            Ok(c) => c,
            Err(why) => {
                let (status, code, text) = note_dial(unit.named.as_deref(), &member.name, &why);
                (fail, failed_err) = ((status, code), Some(text.to_owned()));
                return;
            }
        };
        if let Err(why) = up_conn.send(head.as_bytes(), &up.body).await {
            crate::pipeline::warn(&format!("member {}: {why}", member.name));
            failed_err = Some("the upstream could not be reached".to_owned());
            return;
        }
        while !ended && !overflowed {
            let mut on = |ev: Event<'_>| match ev {
                Event::Head { end, head, .. } => {
                    for rec in head.flatten() {
                        if rec.tag == g::H_STATUS {
                            if let Ok(u) = rec.pod::<busbar_plugin_sdk::records::U32Rec>() {
                                status_code = u16::try_from(u.value).ok();
                            }
                        } else if rec.tag == g::PAIR {
                            if let Ok((n, v)) = rec.pair() {
                                let next_bytes = resp_header_bytes
                                    .saturating_add(n.len())
                                    .saturating_add(v.len());
                                if resp_headers.len() >= MAX_RESP_HEADERS
                                    || next_bytes > MAX_RESP_HEADER_BYTES
                                {
                                    overflowed = true;
                                    break;
                                }
                                resp_header_bytes = next_bytes;
                                resp_headers.push((n.to_owned(), v.into()));
                            }
                        }
                    }
                    if end {
                        ended = true;
                    }
                }
                Event::SlabHead { end, slab, .. } => {
                    if slab.header().status != 0 {
                        status_code = Some(slab.header().status);
                    }
                    for (n, v, _) in slab.pairs() {
                        let next_bytes = resp_header_bytes
                            .saturating_add(n.len())
                            .saturating_add(v.len());
                        if resp_headers.len() >= MAX_RESP_HEADERS
                            || next_bytes > MAX_RESP_HEADER_BYTES
                        {
                            overflowed = true;
                            break;
                        }
                        resp_header_bytes = next_bytes;
                        resp_headers.push((n.to_owned(), v.into()));
                    }
                    if end {
                        ended = true;
                    }
                }
                Event::Body { bytes, .. } => {
                    if resp_body.len().saturating_add(bytes.len()) > OUT_MAX {
                        overflowed = true;
                    } else {
                        resp_body.extend_from_slice(bytes);
                    }
                }
                Event::End(_) => ended = true,
                Event::Reset(_, _) => {
                    failed_err = Some("held media upstream reset the stream".into());
                    ended = true;
                }
                _ => {}
            };
            let step = up_conn.read(&mut on).await;
            match step {
                Ok(true) => {}
                Ok(false) => {
                    if !ended {
                        let why = "held media upstream closed before response ended";
                        failed_err = Some(why.into());
                    }
                    break;
                }
                Err(_) => {
                    failed_err = Some("held media upstream read failed".into());
                    break;
                }
            }
        }
    });
    // A lost standing or the call's end of life cuts the dial, the send and the read alike; the call loop ends it.
    let left = st.life_end.saturating_duration_since(Instant::now());
    let timed_out = tokio::select! {
        biased;
        _ = wait_standing_lost(st.standing) => return Ok(()),
        () = tokio::time::sleep(left) => return Ok(()),
        () = held_stop(st.permits) => return Ok(()),
        done = tokio::time::timeout(HELD_DIAL_READ_TIMEOUT, served) => done.is_err(),
    };
    if timed_out || overflowed || failed_err.is_some() {
        let (status, msg) = if timed_out {
            (504u16, "held media upstream response timed out")
        } else if overflowed {
            (502u16, "held media upstream response exceeded size limit")
        } else {
            let why = failed_err.as_deref();
            (fail.0, why.unwrap_or("held media upstream failed"))
        };
        return emit_up_err(plane, session, up.id, (status, fail.1), msg, turn, unit);
    }
    let status = status_code.unwrap_or(502);
    let pairs: Vec<Pair<'_>> = resp_headers
        .iter()
        .map(|(n, v)| Pair {
            name: Str::new(n),
            value: Bytes::new(v),
        })
        .collect();
    let mut head_enc = Reply::new();
    let _ = encode_upstream_head(&mut head_enc, status, &pairs, None, None);
    let head = head_enc.as_bytes();
    emit_up_piece(plane, session, up.id, p::P_HEAD, head, turn, unit)?;
    if !resp_body.is_empty() {
        emit_up_piece(plane, session, up.id, p::P_BODY, &resp_body, turn, unit)?;
    }
    emit_up_piece(plane, session, up.id, p::P_END, &[], turn, unit)
}

#[cfg(test)]
mod private_ip_tests {
    use super::{media_reach, path_target_allowed};
    use busbar_host::egress::Reach;
    use std::net::{IpAddr, SocketAddr};

    #[test]
    fn wildcard_or_private_bind_never_grants_private_reach_and_metadata_always_refused() {
        for bind in ["0.0.0.0", "::", "10.0.0.2", "192.168.1.5", "203.0.113.10"] {
            let ip: IpAddr = bind.parse().expect("valid ip");
            assert_eq!(
                media_reach(ip, false),
                Reach::Public,
                "bind {bind} without explicit allow_private must stay Reach::Public"
            );
            assert_eq!(media_reach(ip, true), Reach::Private);
        }
        assert_eq!(
            media_reach("127.0.0.1".parse().expect("v4"), false),
            Reach::Loopback
        );
        assert_eq!(
            media_reach("::1".parse().expect("v6"), false),
            Reach::Loopback
        );

        let public_reach = media_reach("0.0.0.0".parse().expect("v4"), false);
        for blocked in [
            "127.0.0.1:5000",
            "[::1]:5000",
            "10.0.0.1:5000",
            "100.64.0.1:5000",
            "169.254.169.254:5000",
            "[fe80::1]:5000",
            "[::ffff:127.0.0.1]:5000",
            "[::ffff:10.0.0.1]:5000",
            "[::ffff:169.254.169.254]:5000",
        ] {
            let sa: SocketAddr = blocked.parse().expect("valid sock");
            assert!(
                !path_target_allowed(sa, public_reach),
                "{blocked} must be refused when bound to 0.0.0.0 without allow_private"
            );
        }
        assert!(path_target_allowed(
            "93.184.216.34:5000".parse().expect("public"),
            public_reach
        ));

        // Even with explicit Reach::Private, cloud metadata and link-local remain refused unconditionally.
        for metadata in [
            "169.254.169.254:80",
            "[fe80::1]:5000",
            "[::ffff:169.254.169.254]:80",
            "0.0.0.0:5000",
        ] {
            let sa: SocketAddr = metadata.parse().expect("valid sock");
            assert!(
                !path_target_allowed(sa, Reach::Private),
                "{metadata} must be refused even under Reach::Private"
            );
        }
        assert!(path_target_allowed(
            "10.0.0.5:5000".parse().expect("private"),
            Reach::Private
        ));
        assert!(path_target_allowed(
            "127.0.0.1:5000".parse().expect("loopback"),
            Reach::Loopback
        ));
        assert!(!path_target_allowed(
            "10.0.0.5:5000".parse().expect("private"),
            Reach::Loopback
        ));
    }

    #[test]
    fn datagram_association_caps_enforce_per_door_64_global_limit_drop_release_and_300s_life() {
        use super::{DatagramCaps, MAX_DATAGRAM_ASSOCIATIONS_GLOBAL};
        use super::{MAX_DATAGRAM_ASSOCIATIONS_PER_DOOR, MAX_SESSION_LIFE};
        use std::collections::BTreeMap;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        assert_eq!(MAX_SESSION_LIFE, Duration::from_secs(300));
        assert_eq!(MAX_DATAGRAM_ASSOCIATIONS_GLOBAL, 1024);
        assert_eq!(MAX_DATAGRAM_ASSOCIATIONS_PER_DOOR, 64);

        // Injectable global cap (100) with real per-door cap (64).
        let caps = DatagramCaps {
            global: Arc::new(tokio::sync::Semaphore::new(100)),
            per_door: MAX_DATAGRAM_ASSOCIATIONS_PER_DOOR,
            doors: Mutex::new(BTreeMap::new()),
        };

        // Door 1 admits 64 associations, then refuses the 65th.
        let mut door1 = Vec::new();
        for _ in 0..64 {
            door1.push(caps.try_acquire(1).expect("door 1 slot available"));
        }
        assert!(caps.try_acquire(1).is_none(), "door 1 capped at 64");

        // Door 2 can acquire the remaining 36 slots until the global cap (100) is hit.
        let mut door2 = Vec::new();
        for _ in 0..36 {
            door2.push(caps.try_acquire(2).expect("door 2 slot available"));
        }
        assert!(caps.try_acquire(2).is_none(), "global cap reached at 100");
        assert!(
            caps.try_acquire(3).is_none(),
            "door 3 also blocked by global"
        );

        // Dropping one permit from door 1 frees both global and door 1 slots (no permit leak on door 2).
        door1.pop();
        let p2 = caps
            .try_acquire(2)
            .expect("door 2 acquires freed global slot");
        assert!(caps.try_acquire(1).is_none(), "global cap full again");
        drop(p2);
        let p1 = caps
            .try_acquire(1)
            .expect("door 1 acquires freed slot after drop");
        drop(p1);
        drop(door1);
        drop(door2);
        assert_eq!(caps.global.available_permits(), 100);
    }

    #[test]
    fn datagram_path_rules_enforce_secure_amplification_bound_and_30s_silence() {
        use super::UNPROVEN_PER_SECOND;
        use super::{BoundSilence, PathState, BOUND_SILENCE_TIMEOUT, UNPROVEN_MAX_DATAGRAM};
        use std::net::SocketAddr;
        use std::time::{Duration, Instant};

        let sa: SocketAddr = "198.51.100.7:40000".parse().expect("sa");
        let t0 = Instant::now();

        // 1. Unverified path refuses Secure and secured sends.
        let mut p = PathState::new(1, sa, 0);
        assert!(
            !p.can_secure(),
            "unverified path must refuse Action::Secure"
        );
        assert!(
            !p.can_send_secured(),
            "unbound path must drop DG_SECURED sends"
        );

        // 2. Anti-amplification on unverified heard path (target_grant = 0): max 3 * bytes_recvd.
        assert!(
            !p.allow_plain_send(1, t0),
            "unverified heard path with 0 received allows 0 sent"
        );
        p.note_recv(100);
        assert!(p.allow_plain_send(200, t0), "200 <= 3 * 100 allowed");
        assert!(p.allow_plain_send(100, t0), "300 <= 3 * 100 allowed");
        assert!(
            !p.allow_plain_send(1, t0),
            "301 > 3 * 100 must be blocked by anti-amplification budget"
        );

        // Max datagram size on unverified path.
        p.note_recv(10_000);
        assert!(
            !p.allow_plain_send(UNPROVEN_MAX_DATAGRAM + 1, t0),
            "plain datagram over UNPROVEN_MAX_DATAGRAM must be dropped"
        );

        // Per-path rate cap (UNPROVEN_PER_SECOND in a rolling 1-second window).
        let mut rate = PathState::new(2, sa, 0);
        rate.note_recv(100_000);
        for _ in 0..UNPROVEN_PER_SECOND {
            assert!(rate.allow_plain_send(10, t0));
        }
        assert!(
            !rate.allow_plain_send(10, t0 + Duration::from_millis(500)),
            "rate cap blocks excess sends within 1 s window"
        );
        assert!(
            rate.allow_plain_send(10, t0 + Duration::from_secs(1)),
            "rolling 1 s window reopens after 1 s"
        );

        // 3. Verified path allows Secure and unbounded plain sends, but DG_SECURED still requires bound.
        p.verified = true;
        assert!(p.can_secure(), "verified path allows Action::Secure");
        assert!(
            p.allow_plain_send(1400, t0),
            "verified path not rate-capped"
        );
        assert!(
            !p.can_send_secured(),
            "verified-but-unbound path must still drop DG_SECURED sends"
        );
        p.bound = true;
        assert!(p.can_send_secured(), "bound path allows DG_SECURED sends");

        // 4. Bound-path 30 s silence timeout.
        assert_eq!(BOUND_SILENCE_TIMEOUT, Duration::from_secs(30));
        let mut silence = BoundSilence::default();
        assert!(
            !silence.expired(t0),
            "unbound session has no silence expiry"
        );
        silence.on_bind(t0);
        assert_eq!(silence.deadline(), Some(t0 + BOUND_SILENCE_TIMEOUT));
        assert!(!silence.expired(t0 + Duration::from_secs(29)));
        assert!(silence.expired(t0 + Duration::from_secs(30)));
        silence.on_heard(t0 + Duration::from_secs(25));
        assert!(!silence.expired(t0 + Duration::from_secs(54)));
        assert!(silence.expired(t0 + Duration::from_secs(55)));
    }
}

#[cfg(test)]
mod fix1_held_end_tests {
    use super::{finalize_held_end, End, Unit};

    /// A held call that broke, or never reached a provider, is not recorded as completed.
    #[test]
    fn fix1_a_held_call_cut_by_a_fault_is_not_recorded_as_completed() {
        for (reason, end) in [
            ("completed", End::Completed),
            ("client_gone", End::Completed),
            ("deadline", End::Completed),
            ("error", End::Failed),
            ("upstream_error", End::Failed),
            ("dial_failed", End::Failed),
            ("liveness", End::Failed),
            ("unforwarded", End::Failed),
            ("no_route", End::Refused("no_route")),
        ] {
            let mut unit = Unit::default();
            finalize_held_end(&mut unit, &mut None, (reason, true));
            assert_eq!(unit.end, end, "a call closed for {reason}");
        }
    }
}

#[cfg(test)]
mod held_bounds_tests {
    use super::{budget_due, reclaimable, PathState, BUDGET_TICK, MAX_EARLY_DTLS, MAX_PATHS};
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    fn path(id: u32, target_grant: u64) -> PathState {
        PathState::new(
            id,
            SocketAddr::from(([198, 51, 100, 7], 40_000)),
            target_grant,
        )
    }

    #[test]
    fn a_budget_check_is_due_once_a_tick_however_often_the_call_wakes() {
        let start = Instant::now();
        let mut at = start;
        assert!(budget_due(&mut at, start), "the first pass checks");
        assert!(!budget_due(&mut at, start));
        assert!(!budget_due(&mut at, start + BUDGET_TICK / 2));
        assert!(budget_due(&mut at, start + BUDGET_TICK));
        assert!(!budget_due(
            &mut at,
            start + BUDGET_TICK + Duration::from_millis(1)
        ));
    }

    #[test]
    fn a_full_path_table_gives_up_only_its_oldest_heard_only_path() {
        let mut paths = vec![path(1, 1_200), path(2, 0), path(3, 0)];
        paths[1].verified = true;
        assert_eq!(reclaimable(&paths), None, "there is still room");
        let full = u32::try_from(MAX_PATHS).expect("a small cap");
        paths.extend((4..=full).map(|id| path(id, 0)));
        assert_eq!(
            reclaimable(&paths),
            Some(2),
            "not the target asked for, nor the proven path"
        );
        for p in &mut paths {
            p.verified = true;
        }
        assert_eq!(reclaimable(&paths), None, "no proven path is given up");
    }

    #[test]
    fn early_dtls_records_are_capped_by_count_and_bytes() {
        let mut small = path(1, 0);
        let mut large = path(2, 0);
        for _ in 0..100 {
            small.hold_early(&[22; 100]);
            large.hold_early(&[22; 9_000]);
        }
        assert_eq!(small.early_dtls.len(), MAX_EARLY_DTLS.0);
        assert_eq!(
            large.early_dtls.len(),
            1,
            "a second would pass the byte cap"
        );
    }
}

#[cfg(test)]
mod dtls_queue_tests {
    use super::{dtls_self_signed, DtlsState};

    /// A path whose handshake never connects queues secured sends only up to a bound: a peer that keeps the
    /// path alive with handshake noise cannot grow the gateway's memory one held datagram at a time.
    #[test]
    fn secured_sends_before_the_handshake_connects_are_capped_by_count_and_bytes() {
        let cert = dtls_self_signed().expect("a DTLS certificate");
        // Small datagrams meet the cap on their number, large ones the cap on their bytes.
        for (size, count) in [(1, 64), (1200, 54)] {
            let mut state = DtlsState::new(&cert, 0, 0, Vec::new()).expect("a passive DTLS state");
            let datagram = vec![0x5a_u8; size];
            for _ in 0..10_000 {
                let _ = state.send_app(&datagram);
            }
            assert!(!state.connected, "nothing completed the handshake");
            let held: usize = state.pending_app.iter().map(super::SecureVec::len).sum();
            assert_eq!((state.pending_app.len(), held), (count, count * size));
        }
    }
}

#[cfg(test)]
mod dtls_migration_tests {
    use super::{bind_path, dtls_owner, dtls_self_signed, DtlsState, PathState};
    use std::net::SocketAddr;

    /// RFC 8842 §6: a DTLS record on a second verified path joins the bound association and rebind carries it.
    #[test]
    fn dtls_on_a_second_verified_path_joins_the_bound_association_and_a_rebind_carries_it() {
        let cert = dtls_self_signed().expect("a DTLS certificate");
        let state = || DtlsState::new(&cert, 0, 0, Vec::new()).expect("a passive DTLS state");
        let addr = |port| SocketAddr::from(([198, 51, 100, 7], port));
        let mut paths: Vec<PathState> = (1..=3)
            .map(|id| PathState::new(id, addr(40_000 + id as u16), 0))
            .collect();
        paths[0].verified = true;
        paths[0].bound = true;
        paths[0].dtls = Some(state());
        paths[1].verified = true;
        assert_eq!(
            dtls_owner(&paths, 1),
            Some(1),
            "the bound path owns its association"
        );
        assert_eq!(
            dtls_owner(&paths, 2),
            Some(1),
            "a record on a second verified path joins the bound path's association"
        );
        assert_eq!(
            dtls_owner(&paths, 3),
            None,
            "an unverified path never reaches it"
        );
        assert_eq!(dtls_owner(&paths, 9), None, "no path, no association");

        bind_path(&mut paths, 2);
        assert!(
            paths[1].bound && !paths[0].bound,
            "path 2 is the one bound path"
        );
        assert!(
            paths[1].dtls.is_some() && paths[0].dtls.is_none(),
            "PathBind moved the association from the old bound path to path 2"
        );
        assert_eq!(dtls_owner(&paths, 2), Some(2));
        assert_eq!(
            dtls_owner(&paths, 1),
            Some(2),
            "the old verified path's late records still reach the moved association"
        );

        // A rebind to a path that holds its own association moves nothing.
        paths[2].verified = true;
        paths[2].dtls = Some(state());
        bind_path(&mut paths, 3);
        assert!(paths[2].bound && !paths[1].bound);
        assert!(paths[1].dtls.is_some() && paths[2].dtls.is_some());
    }
}

#[cfg(test)]
mod dtls_peer_verification_tests {
    use super::{dtls_self_signed, t, DtlsCert, DtlsState, SecureVec};

    const QUEUED: &[u8] = b"queued before the handshake completed";

    /// A gateway (DTLS server) holding the far end's last handshake flight, not yet polled: its next poll cycle
    /// yields `PeerCert` and `Connected` together. The certificates live as long as the associations using their keys.
    pub(super) struct Handshake {
        pub(super) gateway: DtlsState,
        pub(super) far: DtlsState,
        pub(super) _certs: [DtlsCert; 2],
    }

    pub(super) fn feed(state: &mut DtlsState, packets: &[Vec<u8>]) {
        for packet in packets {
            state.dtls.handle_packet(packet).expect("a valid flight");
        }
    }

    /// The application data records (content type 23) in `packets`, by their 13-byte DTLS record headers.
    fn app_records(packets: &[Vec<u8>]) -> usize {
        let mut found = 0;
        for packet in packets {
            let mut rest = packet.as_slice();
            while rest.len() >= 13 {
                found += usize::from(rest[0] == 23);
                let end = 13 + usize::from(u16::from_be_bytes([rest[11], rest[12]]));
                rest = rest.get(end..).unwrap_or_default();
            }
        }
        found
    }

    /// Runs the handshake up to that last flight, with [`QUEUED`] sent by the gateway while it is in progress.
    pub(super) fn handshake(far_cert_matches: bool) -> Handshake {
        let gateway_cert = dtls_self_signed().expect("the gateway's certificate");
        let far_cert = dtls_self_signed().expect("the far end's certificate");
        let pin = |cert: &DtlsCert| busbar_crypto::sha256(cert.der()).to_vec();
        let expected = pin(if far_cert_matches {
            &far_cert
        } else {
            &gateway_cert
        });
        let mut gateway = DtlsState::new(&gateway_cert, t::DTLS_SERVER, t::FP_SHA256, expected)
            .expect("the gateway's association");
        let mut far = DtlsState::new(&far_cert, t::DTLS_CLIENT, t::FP_SHA256, pin(&gateway_cert))
            .expect("the far end's association");

        feed(&mut gateway, &far.poll().packets);
        let flight = gateway.send_app(QUEUED).packets;
        assert!(
            !flight.is_empty(),
            "handshake packets leave while verification is pending"
        );
        assert_eq!(app_records(&flight), 0, "application data does not");
        assert_eq!(gateway.pending_app.len(), 1, "it is queued");
        feed(&mut far, &flight);
        feed(&mut gateway, &far.poll().packets);
        assert!(!gateway.connected && !gateway.cert_checked);
        Handshake {
            gateway,
            far,
            _certs: [gateway_cert, far_cert],
        }
    }

    /// `PeerCert` and `Connected` in one poll cycle: a matching certificate flushes the queue exactly once, a
    /// mismatched one ends the batch with nothing sent, delivered or exported.
    #[test]
    fn queued_data_is_flushed_once_for_a_matching_certificate_and_never_for_a_mismatched_one() {
        let mut matching = handshake(true);
        let polled = matching.gateway.poll();
        assert!(!polled.rejected && matching.gateway.connected);
        assert!(polled.keying.is_some(), "a verified peer's keys export");
        assert_eq!(app_records(&polled.packets), 1, "the queue is flushed");
        assert!(matching.gateway.pending_app.is_empty());
        feed(&mut matching.far, &polled.packets);
        assert_eq!(
            matching
                .far
                .poll()
                .app_data
                .iter()
                .map(SecureVec::as_slice)
                .collect::<Vec<_>>(),
            [QUEUED]
        );
        let again = matching.gateway.poll().packets;
        assert_eq!(app_records(&again), 0, "it is flushed exactly once");

        let mut mismatched = handshake(false);
        let polled = mismatched.gateway.poll();
        assert!(polled.rejected, "the fingerprint does not match");
        assert_eq!(
            app_records(&polled.packets),
            0,
            "queued application data was sent to a peer whose certificate was rejected"
        );
        assert_eq!(mismatched.gateway.pending_app.len(), 1, "nothing was sent");
        assert!(polled.app_data.is_empty(), "nothing is delivered");
        assert!(polled.keying.is_none(), "no keying material is exported");
        assert!(
            polled.packets.is_empty(),
            "no packet of the rejected batch is transmitted"
        );
        let later = mismatched.gateway.poll();
        assert_eq!(app_records(&later.packets), 0, "nor by a later poll");
        assert!(later.app_data.is_empty() && later.keying.is_none());
    }

    /// More queued records than one transmit queue holds all leave, in order, and later sends are not held behind them.
    #[test]
    fn fix1_a_queue_longer_than_the_transmit_queue_leaves_whole_and_in_order() {
        let Handshake {
            mut gateway,
            mut far,
            _certs,
        } = handshake(true);
        let sent: Vec<Vec<u8>> = (0u8..40).map(|n| vec![n; 1000]).collect();
        gateway
            .pending_app
            .extend(sent.iter().map(|v| SecureVec::from(v.as_slice())));
        let polled = gateway.poll();
        assert!(
            gateway.pending_app.is_empty(),
            "{} queued records never left",
            gateway.pending_app.len()
        );
        let mut heard = Vec::new();
        for packet in &polled.packets {
            feed(&mut far, std::slice::from_ref(packet));
            heard.extend(far.poll().app_data.into_iter().map(SecureVec::into_vec));
        }
        assert_eq!(heard.len(), 41, "every record arrives");
        assert_eq!(heard[0], QUEUED);
        assert_eq!(&heard[1..], &sent[..], "in the order they were sent");
        assert_eq!(app_records(&gateway.send_app(b"next").packets), 1);
    }

    /// A connected association whose peer certificate is not verified yet neither sends nor delivers application data.
    #[test]
    fn a_connected_association_withholds_application_data_until_the_peer_is_verified() {
        let Handshake {
            mut gateway,
            mut far,
            _certs,
        } = handshake(true);
        let last = gateway.poll().packets;
        feed(&mut far, &last);
        let _ = far.poll();
        assert!(gateway.connected && far.connected);
        gateway.cert_checked = false;
        gateway.cert_ok = false;

        let sent = gateway.send_app(b"outbound").packets;
        assert_eq!(
            app_records(&sent),
            0,
            "application data was sent before the peer certificate was verified"
        );
        assert_eq!(gateway.pending_app.len(), 1, "it is held instead");

        let inbound = far.send_app(b"inbound").packets;
        assert_eq!(app_records(&inbound), 1, "the far end did send");
        feed(&mut gateway, &inbound);
        assert!(
            gateway.poll().app_data.is_empty(),
            "application data was delivered before the peer certificate was verified"
        );
    }
}

#[cfg(test)]
#[path = "rendezvous_wipe_tests.rs"]
mod wipe_tests;
