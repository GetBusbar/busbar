// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ROLE_DATAGRAM` media sessions and rendezvous bridge (`RV_ACCEPT` / `RV_REMOTE` / `CARRIER_DATAGRAM`).
//!
//! Discovers the datagram transport strictly by kind and fact bit (`KindCode::Transport` + `FB_DATAGRAM`),
//! drives UDP I/O and per-path DTLS 1.2 over `busbar-crypto::dtls` + `dimpl`, verifies peer certificate
//! fingerprints before exporting SRTP keying material (`EV_KEYING`), and runs held calls on a detached
//! task so the caller's HTTP connection stays free for sibling requests.

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use busbar_crypto::dtls::{dtls_provider, dtls_self_signed, DtlsCert};
use busbar_host::{
    kinds::{Answer, Event, Plane, Transport},
    Image,
};
use busbar_plugin_sdk::ffi::{KindCode, Status};
use busbar_plugin_sdk::host_side::codec::plane::answer::Call as PlaneCall;
use busbar_plugin_sdk::host_side::codec::plane::out::{FactRef, PlaneOut};
use busbar_plugin_sdk::host_side::codec::plane::{
    encode_committed, encode_entitle_answers, encode_lookup_hits, encode_refusal,
    encode_upstream_head,
};
use busbar_plugin_sdk::host_side::codec::transport::{
    decode as decode_transport, encode_keying, encode_path, encode_rendezvous,
    Call as TransportCall, TransportOut,
};
use busbar_plugin_sdk::host_side::{host_vt::vt, BufQueues};
use busbar_plugin_sdk::plane::{self as p, SessionHandle as PlaneSession};
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer as _};
use busbar_plugin_sdk::transport::{self as t, ConnInfo, SessionHandle as TransportSession};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_plugin_sdk::wire::Wire;
use tokio::net::UdpSocket;

use crate::audit::{End, Ledger, OwnedHold, Unit};
use crate::grants::Grants;
use crate::snapshot::{Member, Route, Snapshot, Walk};

/// Per-call transport output buffer size (matches `busbar_host::image::OUT_MAX`).
const OUT_MAX: usize = 256 * 1024;
/// Maximum live paths per datagram session (SDK `PATH_TARGET` cap).
const MAX_PATHS: usize = 64;
/// Maximum early DTLS datagrams buffered before the transport asks `SECURE`.
const MAX_EARLY_DTLS: usize = 8;
/// Deadline for a held call that has answered `201` without stating `FORWARD` or `FINISH` (SDK §12.13).
const UNFORWARDED_DEADLINE: Duration = Duration::from_secs(15);
/// Upper bound on one held media session's lifetime (1 hour).
const MAX_SESSION_LIFE: Duration = Duration::from_secs(3600);
/// Periodic budget-cut checkpoint interval on a held call.
const BUDGET_TICK: Duration = Duration::from_millis(200);

/// Opens the admitted datagram transport (`KindCode::Transport` stating `FB_DATAGRAM`), if any.
pub fn open_datagram(images: &[Image]) -> Option<Arc<Transport>> {
    let image = images
        .iter()
        .find(|img| img.kind == KindCode::Transport && img.masks().1 & t::FB_DATAGRAM != 0)?;
    match Transport::open(image, "datagram") {
        Ok(tr) => Some(Arc::new(tr)),
        Err(why) => {
            eprintln!(" WARN busbar: datagram transport refused open: {why}");
            None
        }
    }
}

/// Formats `der`'s SHA-256 digest as `sha-256 AA:BB:...:FF` for `ConnInfo.local_fingerprint`.
fn sha256_fingerprint(der: &[u8]) -> String {
    let digest = busbar_crypto::sha256(der);
    let mut out = String::with_capacity(8 + 32 * 3);
    out.push_str("sha-256 ");
    for (i, byte) in digest.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02X}");
    }
    out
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
    pending_keying: Option<(u32, Vec<u8>)>,
    pending_app: VecDeque<Vec<u8>>,
    next_timeout: Option<Instant>,
}

#[derive(Default)]
struct DtlsPolled {
    packets: Vec<Vec<u8>>,
    app_data: Vec<Vec<u8>>,
    keying: Option<(u32, Vec<u8>)>,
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
        let mut buf = vec![0u8; 4096];
        loop {
            match self.dtls.poll_output(&mut buf) {
                dimpl::Output::Packet(pkt) => out.packets.push(pkt.to_vec()),
                dimpl::Output::BufferTooSmall { needed } => buf.resize(needed, 0),
                dimpl::Output::Timeout(at) => {
                    self.next_timeout = Some(at);
                    break;
                }
                dimpl::Output::Connected => {
                    self.connected = true;
                    while let Some(front) = self.pending_app.front() {
                        match self.dtls.send_application_data(front) {
                            Ok(n) if n > 0 => {
                                self.pending_app.pop_front();
                            }
                            _ => break,
                        }
                    }
                }
                dimpl::Output::PeerCert(der) => {
                    self.cert_checked = true;
                    self.cert_ok = verify_peer_cert(self.alg, der, &self.expected_fp);
                    if !self.cert_ok {
                        out.rejected = true;
                    } else if let Some(k) = self.pending_keying.take() {
                        out.keying = Some(k);
                    }
                }
                dimpl::Output::KeyingMaterial(mat, profile) => {
                    if let Some(code) = srtp_profile_code(profile) {
                        let pair = (code, mat.to_vec());
                        if self.cert_checked {
                            if self.cert_ok {
                                out.keying = Some(pair);
                            }
                        } else {
                            self.pending_keying = Some(pair);
                        }
                    }
                }
                dimpl::Output::ApplicationData(plain) => out.app_data.push(plain.to_vec()),
                dimpl::Output::CloseNotify => out.closed = true,
                _ => {}
            }
        }
        out
    }

    fn send_app(&mut self, bytes: &[u8]) -> DtlsPolled {
        if self.connected && self.pending_app.is_empty() {
            match self.dtls.send_application_data(bytes) {
                Ok(n) if n > 0 => {}
                _ => self.pending_app.push_back(bytes.to_vec()),
            }
        } else {
            self.pending_app.push_back(bytes.to_vec());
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
    dtls: Option<DtlsState>,
    early_dtls: VecDeque<Vec<u8>>,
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
        bytes: Vec<u8>,
    },
    Secure {
        path: u32,
        role: u32,
        alg: u32,
        fp: Vec<u8>,
    },
    Rendezvous(String),
    PathTarget(String),
    PathProven(u32),
    PathBind(u32),
    StreamHead {
        stream: u64,
        raw_pairs: Vec<u8>,
    },
    StreamBody {
        stream: u64,
        flags: u32,
        bytes: Vec<u8>,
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
        bytes: Vec<u8>,
    },
    Msg {
        exchange: u32,
        from: u32,
        flags: u32,
        bytes: Vec<u8>,
    },
    End {
        exchange: u32,
        from: u32,
        bytes: Vec<u8>,
    },
    Closed,
}

/// One live `ROLE_DATAGRAM` transport leg (either caller `CONN_ACCEPT` or provider `CONN_DIAL`).
pub(crate) struct DatagramLeg {
    exchange: u32,
    from_side: u32,
    socket: UdpSocket,
    session: TransportSession,
    wire: Wire,
    cert: DtlsCert,
    allow_private: bool,
    paths: Vec<PathState>,
    next_path_id: u32,
    wake_at: Option<u64>,
    streams: Vec<MediaStreamInfo>,
    opening_pending: bool,
    closed: bool,
}

impl DatagramLeg {
    /// Opens an accepted caller media leg (`CONN_ACCEPT`) and returns `(leg, local_answer)`.
    pub(crate) async fn accept(
        transport: &Transport,
        exchange: u32,
        listen: IpAddr,
        offer: &str,
    ) -> Result<(Self, String), String> {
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
            begin_sync(transport, t::CONN_ACCEPT, &local_addr, &fp, &[])?;
        let mut leg = Self {
            exchange,
            from_side: p::FROM_CLIENT,
            socket,
            session,
            wire,
            cert,
            allow_private: match listen {
                IpAddr::V4(v4) => {
                    v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
                }
                IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local(),
            },
            paths: Vec::new(),
            next_path_id: 1,
            wake_at: None,
            streams: Vec::new(),
            opening_pending: false,
            closed: false,
        };
        let mut events = Vec::new();
        let mut rv = None;
        leg.apply_actions(begin_actions, &mut rv, &mut events)
            .await?;
        let mut ev_arg = Reply::new();
        encode_rendezvous(&mut ev_arg, offer).map_err(|_| "offer does not fit".to_owned())?;
        let ev_actions = leg.event_sync(t::EV_RENDEZVOUS, ev_arg.as_bytes())?;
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
        allow_private: bool,
        head_bytes: &[u8],
    ) -> Result<(Self, String), String> {
        let cert = dtls_self_signed().map_err(|e| format!("dtls cert: {e}"))?;
        let fp = sha256_fingerprint(cert.der());
        let socket = UdpSocket::bind(SocketAddr::new(listen, 0))
            .await
            .map_err(|e| format!("bind dial media udp on {listen}: {e}"))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| format!("dial media udp local_addr: {e}"))?
            .to_string();
        let (session, wire, begin_actions) =
            begin_sync(transport, t::CONN_DIAL, &local_addr, &fp, head_bytes)?;
        let mut leg = Self {
            exchange,
            from_side: p::FROM_UPSTREAM,
            socket,
            session,
            wire,
            cert,
            allow_private: allow_private || listen.is_loopback(),
            paths: Vec::new(),
            next_path_id: 1,
            wake_at: None,
            streams: Vec::new(),
            opening_pending: false,
            closed: false,
        };
        let mut events = Vec::new();
        let mut rv = None;
        leg.apply_actions(begin_actions, &mut rv, &mut events)
            .await?;
        let offer =
            rv.ok_or_else(|| "dial datagram transport answered no offer description".to_owned())?;
        Ok((leg, offer))
    }

    /// Feeds the far end's session answer (`RV_REMOTE`) to a dialled leg.
    async fn apply_remote(
        &mut self,
        remote_desc: &str,
        events: &mut Vec<LegEvent>,
    ) -> Result<(), String> {
        let mut ev_arg = Reply::new();
        encode_rendezvous(&mut ev_arg, remote_desc)
            .map_err(|_| "remote description does not fit".to_owned())?;
        let actions = self.event_sync(t::EV_RENDEZVOUS, ev_arg.as_bytes())?;
        let mut rv = None;
        self.apply_actions(actions, &mut rv, events).await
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
            p.recvd = true;
            p.id
        } else {
            if self.paths.len() >= MAX_PATHS {
                return Ok(());
            }
            let id = self.next_path_id;
            self.next_path_id = self.next_path_id.saturating_add(1);
            self.paths.push(PathState {
                id,
                addr: from,
                sent: false,
                recvd: true,
                verified: false,
                bound: false,
                dtls: None,
                early_dtls: VecDeque::new(),
            });
            self.send_path_event(id, t::PATH_NEW, &from.to_string(), events)
                .await?;
            id
        };
        let is_dtls = (20..=63).contains(&bytes[0]);
        if is_dtls {
            let has_dtls = self
                .paths
                .iter()
                .find(|p| p.id == path_id)
                .is_some_and(|p| p.dtls.is_some());
            if has_dtls {
                let more = self.drive_dtls_packet_actions(path_id, bytes).await?;
                let mut rv = None;
                self.apply_actions(more, &mut rv, events).await?;
                return Ok(());
            }
            if let Some(p) = self.paths.iter_mut().find(|p| p.id == path_id) {
                if p.early_dtls.len() < MAX_EARLY_DTLS {
                    p.early_dtls.push_back(bytes.to_vec());
                }
            }
            return Ok(());
        }
        let actions = self.datagram_sync(path_id, 0, bytes)?;
        let mut rv = None;
        self.apply_actions(actions, &mut rv, events).await
    }

    /// Drives transport `WAKE_AT` and per-path DTLS retransmit timers.
    async fn on_timer(&mut self, events: &mut Vec<LegEvent>) -> Result<(), String> {
        if self.closed {
            return Ok(());
        }
        let now = Instant::now();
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
                let _ = d.dtls.handle_timeout(now);
                Some((p.addr, d.poll()))
            });
            if let Some((addr, polled)) = polled {
                let more = self.drain_dtls_polled(pid, addr, polled).await?;
                let mut rv = None;
                self.apply_actions(more, &mut rv, events).await?;
            }
        }
        if let Some(wake) = self.wake_at {
            if vt::mono() >= wake {
                self.wake_at = None;
                let actions = self.timer_sync()?;
                let mut rv = None;
                self.apply_actions(actions, &mut rv, events).await?;
            }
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
        if self.closed {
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
            let pieces = if flags & p::MSG_PACED != 0 {
                t::E_BODY | t::E_PACED
            } else {
                t::E_BODY
            };
            self.emit_sync(stream, pieces, arg, bytes)?
        };
        let mut rv = None;
        self.apply_actions(actions, &mut rv, events).await
    }

    /// Sends `E_CLOSE` and flushes any final goodbye datagrams.
    async fn close(&mut self, reason: u32) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Ok(actions) = self.emit_sync(0, t::E_CLOSE, reason, &[]) {
            let mut rv = None;
            let mut events = Vec::new();
            let _ = self.apply_actions(actions, &mut rv, &mut events).await;
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        let mut best: Option<Instant> = None;
        if let Some(wake) = self.wake_at {
            let rem = Duration::from_nanos(wake.saturating_sub(vt::mono()));
            let at = Instant::now() + rem;
            best = Some(best.map_or(at, |b| b.min(at)));
        }
        for p in &self.paths {
            if let Some(at) = p.dtls.as_ref().and_then(|d| d.next_timeout) {
                best = Some(best.map_or(at, |b| b.min(at)));
            }
        }
        best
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
                let _ = d.dtls.handle_packet(bytes);
                Some((p.addr, d.poll()))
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
        for pkt in polled.packets {
            let _ = self.socket.send_to(&pkt, addr).await;
            if let Some(p) = self.paths.iter_mut().find(|p| p.id == path_id) {
                p.sent = true;
            }
        }
        if polled.rejected {
            if let Some(p) = self.paths.iter_mut().find(|p| p.id == path_id) {
                p.dtls = None;
            }
            out.extend(self.path_event_actions(path_id, t::PATH_REJECTED, &addr.to_string())?);
            return Ok(out);
        }
        if let Some((profile, material)) = polled.keying {
            let mut arg = Reply::new();
            encode_keying(&mut arg, path_id, profile, &material)
                .map_err(|_| "keying event does not fit".to_owned())?;
            out.extend(self.event_sync(t::EV_KEYING, arg.as_bytes())?);
        }
        for plain in polled.app_data {
            out.extend(self.datagram_sync(path_id, t::DG_SECURED, &plain)?);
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
        let mut rv = None;
        self.apply_actions(actions, &mut rv, events).await
    }

    async fn apply_actions(
        &mut self,
        initial: Vec<Action>,
        rv: &mut Option<String>,
        events: &mut Vec<LegEvent>,
    ) -> Result<(), String> {
        let mut queue: VecDeque<Action> = initial.into_iter().collect();
        let mut steps = 0usize;
        while let Some(act) = queue.pop_front() {
            steps += 1;
            if steps > 1024 {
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
                    let allowed = parsed.is_some_and(|sa| {
                        self.allow_private || (!sa.ip().is_loopback() && !is_private_ip(sa.ip()))
                    });
                    if let (Some(sa), true) = (parsed, allowed) {
                        let pid = if let Some(existing) = self.paths.iter().find(|p| p.addr == sa) {
                            existing.id
                        } else if self.paths.len() < MAX_PATHS {
                            let id = self.next_path_id;
                            self.next_path_id = self.next_path_id.saturating_add(1);
                            self.paths.push(PathState {
                                id,
                                addr: sa,
                                sent: false,
                                recvd: false,
                                verified: false,
                                bound: false,
                                dtls: None,
                                early_dtls: VecDeque::new(),
                            });
                            id
                        } else {
                            0
                        };
                        if pid > 0 {
                            let mut arg = Reply::new();
                            let _ = encode_path(&mut arg, pid, t::PATH_NEW, &addr_str);
                            if let Ok(more) = self.event_sync(t::EV_PATH, arg.as_bytes()) {
                                queue.extend(more);
                            }
                        }
                    } else {
                        let mut arg = Reply::new();
                        let _ = encode_path(&mut arg, 0, t::PATH_DENIED, &addr_str);
                        if let Ok(more) = self.event_sync(t::EV_PATH, arg.as_bytes()) {
                            queue.extend(more);
                        }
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
                        let mut arg = Reply::new();
                        let _ = encode_path(&mut arg, pid, flag, &addr);
                        if let Ok(more) = self.event_sync(t::EV_PATH, arg.as_bytes()) {
                            queue.extend(more);
                        }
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
                            for p in &mut self.paths {
                                p.bound = p.id == pid;
                            }
                        }
                        let flag = if verified {
                            t::PATH_BOUND
                        } else {
                            t::PATH_REJECTED
                        };
                        let mut arg = Reply::new();
                        let _ = encode_path(&mut arg, pid, flag, &addr);
                        if let Ok(more) = self.event_sync(t::EV_PATH, arg.as_bytes()) {
                            queue.extend(more);
                        }
                    }
                }
                Action::Secure {
                    path: pid,
                    role,
                    alg,
                    fp,
                } => {
                    let setup = self.paths.iter_mut().find(|p| p.id == pid).map(|p| {
                        let early: Vec<Vec<u8>> = p.early_dtls.drain(..).collect();
                        (p.addr, early)
                    });
                    if let Some((addr, early)) = setup {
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
                        let polled = self.paths.iter_mut().find(|p| p.id == pid).and_then(|p| {
                            let d = p.dtls.as_mut()?;
                            Some((p.addr, d.send_app(&bytes)))
                        });
                        if let Some((addr, polled)) = polled {
                            queue.extend(self.drain_dtls_polled(pid, addr, polled).await?);
                        }
                    } else if let Some(p) = self.paths.iter_mut().find(|p| p.id == pid) {
                        let _ = self.socket.send_to(&bytes, p.addr).await;
                        p.sent = true;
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
                        self.streams.push(MediaStreamInfo {
                            kind,
                            word: word.clone(),
                        });
                        let mut rec_buf = Reply::new();
                        let _ = rec_buf.put_pod_tail(
                            p::tag::STREAM_KIND,
                            &p::StreamKindRec { kind, line },
                            word.as_bytes(),
                        );
                        let mut bytes =
                            Vec::with_capacity(8 + rec_buf.as_bytes().len() + raw_pairs.len());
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
                    let mut pflags = 0u32;
                    if flags & t::MSG_TEXT != 0 {
                        pflags |= p::P_TEXT;
                    }
                    if flags & t::MSG_BINARY != 0 {
                        pflags |= p::P_BINARY;
                    }
                    if flags & t::MSG_FIN != 0 {
                        pflags |= p::P_FIN;
                    }
                    if pflags == 0 {
                        pflags = p::P_BINARY | p::P_FIN;
                    }
                    let mut bytes = Vec::with_capacity(8 + body.len());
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
                        bytes: stream.to_le_bytes().to_vec(),
                    });
                }
            }
        }
        Ok(())
    }

    fn event_sync(&mut self, ev: u32, arg: &[u8]) -> Result<Vec<Action>, String> {
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let ans = self
            .session
            .event(&mut buf, ev, arg)
            .map_err(|e| format!("datagram event: {e:?}"))?;
        if ans.status != Status::OK {
            return Err(format!("datagram event status {}", ans.status.0));
        }
        decode_actions(ans.records(), TransportCall::Other, &mut self.wire)
    }

    fn datagram_sync(
        &mut self,
        path: u32,
        flags: u32,
        bytes: &[u8],
    ) -> Result<Vec<Action>, String> {
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let ans = self
            .session
            .datagram(&mut buf, path, flags, bytes)
            .map_err(|e| format!("datagram recv: {e:?}"))?;
        if ans.status != Status::OK {
            return Err(format!("datagram recv status {}", ans.status.0));
        }
        decode_actions(ans.records(), TransportCall::Other, &mut self.wire)
    }

    fn timer_sync(&mut self) -> Result<Vec<Action>, String> {
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let ans = self
            .session
            .timer(&mut buf)
            .map_err(|e| format!("datagram timer: {e:?}"))?;
        if ans.status != Status::OK {
            return Err(format!("datagram timer status {}", ans.status.0));
        }
        decode_actions(ans.records(), TransportCall::Timer, &mut self.wire)
    }

    fn emit_sync(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        body: &[u8],
    ) -> Result<Vec<Action>, String> {
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let parts_arr = [Bytes::new(body)];
        let parts: &[Bytes<'_>] = if pieces & t::E_BODY != 0 {
            &parts_arr
        } else {
            &[]
        };
        let ans = self
            .session
            .emit(&mut buf, stream, pieces, arg, 0, parts)
            .map_err(|e| format!("datagram emit: {e:?}"))?;
        if ans.status != Status::OK {
            return Err(format!("datagram emit status {}", ans.status.0));
        }
        decode_actions(
            ans.records(),
            TransportCall::Emit {
                piece: pieces,
                stream,
                head: &[],
            },
            &mut self.wire,
        )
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
    let mut wire = Wire::new();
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
    decode_transport(recs, call, wire, &mut |out| match out {
        TransportOut::SendTo {
            path,
            secured,
            bytes,
        } => actions.push(Action::SendTo {
            path,
            secured,
            bytes: bytes.to_vec(),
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
        TransportOut::Rendezvous(desc) => actions.push(Action::Rendezvous(desc.to_owned())),
        TransportOut::PathTarget(addr) => actions.push(Action::PathTarget(addr.to_owned())),
        TransportOut::PathProven { path } => actions.push(Action::PathProven(path)),
        TransportOut::PathBind { path, .. } => actions.push(Action::PathBind(path)),
        TransportOut::StreamHead { stream, head, .. } => actions.push(Action::StreamHead {
            stream,
            raw_pairs: head.rest().to_vec(),
        }),
        TransportOut::StreamBody {
            stream,
            flags,
            bytes,
        } => actions.push(Action::StreamBody {
            stream,
            flags,
            bytes: bytes.to_vec(),
        }),
        TransportOut::StreamEnd(stream) => actions.push(Action::StreamEnd(stream)),
        TransportOut::WakeAt(at) => actions.push(Action::WakeAt(at)),
        TransportOut::Close { .. } => actions.push(Action::Close),
        _ => {}
    })
    .map_err(|e| format!("datagram decode: {e:?}"))?;
    Ok(actions)
}

fn is_private_ip(ip: IpAddr) -> bool {
    busbar_plugin_sdk::net::ip_is_internal(&ip)
}

/// Owned plane handles needed by a spawned held media session.
pub(crate) struct HeldServing {
    pub snapshot: Snapshot,
    pub plane: Arc<Plane>,
    pub transport: Arc<Transport>,
    pub datagram: Arc<Transport>,
    pub records: crate::records::Records,
    pub signals: Arc<crate::channel::SignalHub>,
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
}

async fn wait_standing_lost(standing: &mut Option<crate::standing::OwnedStanding>) -> &'static str {
    match standing.as_mut() {
        Some(s) => s.lost().await,
        None => std::future::pending().await,
    }
}

#[derive(Default)]
struct HeldTurn {
    forward: bool,
    member: Option<String>,
    wake_at: Option<u64>,
    finish: bool,
    rv_remotes: Vec<(u32, String)>,
    ex_msgs: Vec<(u32, u64, u32, Vec<u8>)>,
    ups: Vec<HeldUp>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    stores: Vec<(u32, Vec<u8>, Vec<u8>, u64)>,
    deletes: Vec<(u32, Vec<u8>)>,
    commits: Vec<(u32, Vec<u8>)>,
    signals: Vec<(u32, Vec<u8>)>,
    open_up: bool,
}

#[derive(Default)]
struct HeldUp {
    id: u32,
    carrier: u32,
    outbound: u32,
    method: Option<String>,
    path: Option<String>,
    origin: bool,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl HeldTurn {
    fn absorb(
        &mut self,
        plane: &Plane,
        call: PlaneCall,
        ans: &Answer<'_>,
        unit: &mut Unit,
    ) -> Result<(), String> {
        crate::exchange::walk(plane, call, ans, &mut |item| match item {
            PlaneOut::Forward { .. } => {
                self.forward = true;
                self.open_up = false;
            }
            PlaneOut::Want(p::W_MEMBER, FactRef::Text(m))
            | PlaneOut::Fact(p::W_MEMBER, FactRef::Text(m)) => {
                self.member = Some(m.to_owned());
            }
            PlaneOut::WakeAt(at) => self.wake_at = Some(at),
            PlaneOut::Finish => self.finish = true,
            PlaneOut::Rendezvous {
                exchange,
                flags,
                description,
            } if flags & p::RV_REMOTE != 0 => {
                self.rv_remotes.push((exchange, description.to_owned()));
            }
            PlaneOut::ExMsg {
                exchange,
                stream,
                flags,
                bytes,
            } => {
                self.ex_msgs.push((exchange, stream, flags, bytes.to_vec()));
            }
            PlaneOut::UpCarrier { carrier, outbound } => {
                self.ups.push(HeldUp {
                    id: 0,
                    carrier,
                    outbound,
                    ..HeldUp::default()
                });
                self.open_up = true;
            }
            PlaneOut::UpNew {
                exchange,
                carrier,
                outbound,
            } => {
                self.ups.push(HeldUp {
                    id: exchange,
                    carrier,
                    outbound,
                    ..HeldUp::default()
                });
                self.open_up = true;
            }
            PlaneOut::UpMethod(m) if self.open_up => {
                if let Some(u) = self.ups.last_mut() {
                    u.method = Some(m.to_owned());
                }
            }
            PlaneOut::UpPath(path) if self.open_up => {
                if let Some(u) = self.ups.last_mut() {
                    u.path = Some(path.to_owned());
                }
            }
            PlaneOut::UpOriginPath if self.open_up => {
                if let Some(u) = self.ups.last_mut() {
                    u.origin = true;
                }
            }
            PlaneOut::Header(name, val) if self.open_up => {
                if let Some(u) = self.ups.last_mut() {
                    u.headers.push((name.to_owned(), val.to_vec()));
                }
            }
            PlaneOut::UpBody(b) if self.open_up => {
                if let Some(u) = self.ups.last_mut() {
                    u.body.extend_from_slice(b);
                }
            }
            PlaneOut::UpEnd => self.open_up = false,
            PlaneOut::Lookup { flags, limit, key } => {
                self.lookups.push((flags, limit, key.to_vec()));
            }
            PlaneOut::Entitle { check, grant } => {
                self.entitles.push((check, grant.to_owned()));
            }
            PlaneOut::Store {
                flags,
                ttl_s,
                key,
                value,
            } => self
                .stores
                .push((flags, key.to_vec(), value.to_vec(), ttl_s)),
            PlaneOut::Delete { flags, key } => self.deletes.push((flags, key.to_vec())),
            PlaneOut::Commit { check, ops } => {
                self.commits.push((check, ops.rest().to_vec()));
            }
            PlaneOut::Signal { flags, key } => self.signals.push((flags, key.to_vec())),
            PlaneOut::Ledger {
                thing,
                total_micros,
            } => unit.ledger(thing, total_micros),
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => unit
                .plane_audits
                .push((verdict, action.to_owned(), resource.to_owned())),
            _ => {}
        })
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

    loop {
        // 1. Check budget cut before continuing.
        if call.ledger.budget_dried(call.group.as_deref(), &call.unit) {
            close_reason = "budget";
            call.caller_leg.close(t::CR_REVOKED).await;
            if let Some(p_leg) = provider_leg.as_mut() {
                p_leg.close(t::CR_REVOKED).await;
            }
            let ending = p::EndingRec {
                reason: p::END_BUDGET_EXHAUSTED,
                _r: 0,
                drain_remaining_ms: 0,
            };
            let mut end_bytes = Vec::with_capacity(16);
            end_bytes.extend_from_slice(&ending.reason.to_le_bytes());
            end_bytes.extend_from_slice(&ending._r.to_le_bytes());
            end_bytes.extend_from_slice(&ending.drain_remaining_ms.to_le_bytes());
            let mut buf = Plane::buffer();
            if let Ok(ans) = Plane::piece(
                &mut call.session,
                &mut buf,
                p::FROM_CORE,
                p::P_ENDING,
                &end_bytes,
            ) {
                let _ = turn.absorb(plane, PlaneCall::Piece(p::FROM_CORE), &ans, &mut call.unit);
            }
            break;
        }

        // 2. Drain any pending turn outputs (RV_REMOTE, EX_MSG, HTTP/DATAGRAM UP_NEW, stores/lookups/entitles).
        let mut drain_state = DrainState {
            caller_leg: &mut call.caller_leg,
            provider_leg: &mut provider_leg,
            pending_dial: &mut pending_dial,
            active_member: &mut active_member,
            wake_at: &mut wake_at,
            forward_pending: &mut forward_pending,
            forward_member: &mut forward_member,
            finish: &mut finish,
        };
        if let Err(why) = drain_turn(
            serving,
            &call.grants,
            call.subject.as_deref(),
            &mut call.session,
            &mut call.unit,
            (&mut turn, &mut drain_state),
        )
        .await
        {
            eprintln!(" WARN busbar: held media turn error: {why}");
            close_reason = "error";
            break;
        }

        if finish || call.caller_leg.closed {
            if call.caller_leg.closed && !finish {
                close_reason = "client_gone";
            }
            break;
        }

        // 3. Deferred FORWARD -> Plane::upstream.
        if forward_pending && !forwarded {
            forward_pending = false;
            forwarded = true;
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
                        Walk::Member(idx) => Some((idx, name.to_owned(), false)),
                        Walk::Set(set) => {
                            let idx = set.members.first().copied()?;
                            Some((idx, set.name.clone(), set.caller.is_some()))
                        }
                    });
            if let Some((idx, walk_name, is_byok)) = resolved {
                let m = &serving.snapshot.members[idx];
                let permitted =
                    call.grants.permits(term, &walk_name) || call.grants.permits(term, &m.name);
                if !permitted || is_byok {
                    eprintln!(
                        " WARN busbar: held media forward denied for member '{}'",
                        m.name
                    );
                    close_reason = "denied";
                    break;
                }
                if call.ledger.budget_dried(call.group.as_deref(), &call.unit) {
                    close_reason = "budget";
                    call.caller_leg.close(t::CR_REVOKED).await;
                    let ending = p::EndingRec {
                        reason: p::END_BUDGET_EXHAUSTED,
                        _r: 0,
                        drain_remaining_ms: 0,
                    };
                    let mut end_bytes = Vec::with_capacity(16);
                    end_bytes.extend_from_slice(&ending.reason.to_le_bytes());
                    end_bytes.extend_from_slice(&ending._r.to_le_bytes());
                    end_bytes.extend_from_slice(&ending.drain_remaining_ms.to_le_bytes());
                    let mut buf = Plane::buffer();
                    let _ = Plane::piece(
                        &mut call.session,
                        &mut buf,
                        p::FROM_CORE,
                        p::P_ENDING,
                        &end_bytes,
                    );
                    break;
                }
                active_member = Some(idx);
                call.unit.member = Some(m.name.clone());
                call.unit.provider = Some(m.provider.clone());
                let target = crate::exchange::target_of(m);
                let mut buf = Plane::buffer();
                match Plane::upstream(&mut call.session, &mut buf, &target) {
                    Ok(ans) => {
                        let _ = turn.absorb(plane, PlaneCall::Upstream, &ans, &mut call.unit);
                    }
                    Err(why) => {
                        eprintln!(" WARN busbar: held media upstream error: {why}");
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

        // 4. Open dialled provider datagram leg once caller leg's opening has settled (or explicit head given).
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
                match DatagramLeg::dial(&datagram, dial_ex, listen, allow_priv, &head_bytes).await {
                    Ok((p_leg, local_offer)) => {
                        provider_leg = Some(p_leg);
                        let mut buf = Plane::buffer();
                        if let Ok(ans) = Plane::piece_on(
                            &mut call.session,
                            &mut buf,
                            p::FROM_CORE,
                            dial_ex,
                            p::P_RENDEZVOUS,
                            local_offer.as_bytes(),
                        ) {
                            let _ = turn.absorb(
                                plane,
                                PlaneCall::Piece(p::FROM_CORE),
                                &ans,
                                &mut call.unit,
                            );
                        }
                        continue;
                    }
                    Err(why) => {
                        eprintln!(" WARN busbar: dial datagram leg failed: {why}");
                        close_reason = "dial_failed";
                        break;
                    }
                }
            }
        }

        // 5. Wait for next UDP packet or timer.
        let now = Instant::now();
        if now >= life_end {
            close_reason = "deadline";
            break;
        }
        if !forwarded && now >= unforwarded_at {
            close_reason = "deadline";
            break;
        }
        let mut deadline = now + BUDGET_TICK;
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
        let sleep_dur = deadline.saturating_duration_since(now);
        let mut leg_events = Vec::new();
        if call
            .standing
            .as_ref()
            .and_then(crate::standing::OwnedStanding::now_lost)
            .is_some()
        {
            call.unit.end = End::Failed;
            break;
        }
        if let Some(p_leg) = provider_leg.as_mut() {
            tokio::select! {
                _ = wait_standing_lost(&mut call.standing) => {
                    call.unit.end = End::Failed;
                    break;
                }
                res = call.caller_leg.socket.recv_from(&mut udp_c) => {
                    if let Ok((n, from)) = res {
                        let _ = call.caller_leg.on_udp(from, &udp_c[..n], &mut leg_events).await;
                    }
                }
                res = p_leg.socket.recv_from(&mut udp_p) => {
                    if let Ok((n, from)) = res {
                        let _ = p_leg.on_udp(from, &udp_p[..n], &mut leg_events).await;
                    }
                }
                () = tokio::time::sleep(sleep_dur) => {
                    let _ = call.caller_leg.on_timer(&mut leg_events).await;
                    let _ = p_leg.on_timer(&mut leg_events).await;
                }
            }
        } else {
            tokio::select! {
                _ = wait_standing_lost(&mut call.standing) => {
                    call.unit.end = End::Failed;
                    break;
                }
                res = call.caller_leg.socket.recv_from(&mut udp_c) => {
                    if let Ok((n, from)) = res {
                        let _ = call.caller_leg.on_udp(from, &udp_c[..n], &mut leg_events).await;
                    }
                }
                () = tokio::time::sleep(sleep_dur) => {
                    let _ = call.caller_leg.on_timer(&mut leg_events).await;
                }
            }
        }

        // Plane timer wake.
        if let Some(wake) = wake_at {
            if vt::mono() >= wake {
                wake_at = None;
                let mut buf = Plane::buffer();
                if let Ok(ans) =
                    Plane::piece(&mut call.session, &mut buf, p::FROM_CORE, p::P_TIMER, &[])
                {
                    let _ =
                        turn.absorb(plane, PlaneCall::Piece(p::FROM_CORE), &ans, &mut call.unit);
                }
            }
        }

        // Deliver leg events to plane session.
        for ev in leg_events {
            let mut buf = Plane::buffer();
            match ev {
                LegEvent::Head {
                    exchange,
                    from,
                    bytes,
                } => {
                    if let Ok(ans) = Plane::piece_on(
                        &mut call.session,
                        &mut buf,
                        from,
                        exchange,
                        p::P_HEAD,
                        &bytes,
                    ) {
                        let _ = turn.absorb(plane, PlaneCall::Piece(from), &ans, &mut call.unit);
                    }
                }
                LegEvent::Msg {
                    exchange,
                    from,
                    flags,
                    bytes,
                } => {
                    if !forwarded {
                        continue;
                    }
                    if let Ok(ans) =
                        Plane::piece_on(&mut call.session, &mut buf, from, exchange, flags, &bytes)
                    {
                        let _ = turn.absorb(plane, PlaneCall::Piece(from), &ans, &mut call.unit);
                    }
                }
                LegEvent::End {
                    exchange,
                    from,
                    bytes,
                } => {
                    if let Ok(ans) = Plane::piece_on(
                        &mut call.session,
                        &mut buf,
                        from,
                        exchange,
                        p::P_END,
                        &bytes,
                    ) {
                        let _ = turn.absorb(plane, PlaneCall::Piece(from), &ans, &mut call.unit);
                    }
                }
                LegEvent::Closed => {
                    close_reason = "client_gone";
                }
            }
        }
    }

    call.caller_leg.close(t::CR_NORMAL).await;
    if let Some(mut p_leg) = provider_leg {
        p_leg.close(t::CR_NORMAL).await;
    }
    eprintln!(" INFO busbar: media_session_closed reason=\"{close_reason}\"");
    let mut buf = Plane::buffer();
    if let Ok(ans) = Plane::end(call.session, &mut buf) {
        let _ = turn.absorb(plane, PlaneCall::End, &ans, &mut call.unit);
    }
    if let Some(allowed) = &call.route.charges {
        call.unit
            .classes
            .retain(|(class, _)| allowed.iter().any(|name| name == class));
    }
    call.unit.total_us = u64::try_from(call.since.elapsed().as_micros()).unwrap_or(u64::MAX);
    if call.unit.end == End::Completed && close_reason == "error" {
        call.unit.end = End::Failed;
    }
    call.ledger.seal(call.unit);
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
}

async fn drain_turn(
    serving: &HeldServing,
    grants: &Grants,
    subject: Option<&str>,
    session: &mut PlaneSession,
    unit: &mut Unit,
    work: (&mut HeldTurn, &mut DrainState<'_>),
) -> Result<(), String> {
    let (turn, st) = work;
    let plane = &serving.plane;
    let caller_scope = subject.map(crate::store::subject_scope);
    for _ in 0..16 {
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

        // Apply stores / deletes / commits first.
        let mut store_failed: Vec<Vec<u8>> = Vec::new();
        for (flags, key, value, ttl_s) in turn.stores.drain(..) {
            if !serving
                .records
                .put(flags, ttl_s, &key, &value, caller_scope.as_ref())
                .await
            {
                store_failed.push(key);
            }
        }
        for (flags, key) in turn.deletes.drain(..) {
            if !serving
                .records
                .remove(flags, &key, caller_scope.as_ref())
                .await
            {
                store_failed.push(key);
            }
        }
        let mut committed = Vec::new();
        for (check, ops) in turn.commits.drain(..) {
            let (outcome, failed, status) =
                serving.records.commit(&ops, caller_scope.as_ref()).await;
            committed.push((check, outcome, failed, status));
        }
        for (flags, key) in turn.signals.drain(..) {
            serving.signals.signal(flags, &key, subject);
        }

        // RV_REMOTE -> provider leg.
        let mut leg_events = Vec::new();
        for (ex, desc) in turn.rv_remotes.drain(..) {
            if let Some(p_leg) = st.provider_leg.as_mut() {
                if p_leg.exchange == ex {
                    p_leg.apply_remote(&desc, &mut leg_events).await?;
                }
            }
        }

        // EX_MSG -> caller or provider leg.
        for (ex, stream, flags, bytes) in turn.ex_msgs.drain(..) {
            if ex == st.caller_leg.exchange {
                st.caller_leg
                    .emit_msg(stream, flags, &bytes, &mut leg_events)
                    .await?;
            } else if let Some(p_leg) = st.provider_leg.as_mut() {
                if p_leg.exchange == ex {
                    p_leg
                        .emit_msg(stream, flags, &bytes, &mut leg_events)
                        .await?;
                }
            }
        }

        // UP_CARRIER / UP_NEW exchanges.
        let ups: Vec<HeldUp> = std::mem::take(&mut turn.ups);
        for up in ups {
            if up.carrier == p::CARRIER_DATAGRAM {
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
                let head_opt = if !is_mirror && has_explicit {
                    Some(explicit.as_bytes().to_vec())
                } else {
                    None
                };
                if let Some(idx) = *st.active_member {
                    *st.pending_dial = Some((up.id, head_opt, idx));
                }
            } else if let Some(idx) = *st.active_member {
                let member = &serving.snapshot.members[idx];
                dial_http_up(serving, member, &up, session, unit, turn).await?;
            }
        }

        // Answer any FROM_CORE pieces (P_STORE_FAILED, P_LOOKUP, P_COMMITTED, P_ENTITLE).
        let mut pieces: Vec<(u32, Vec<u8>)> = store_failed
            .into_iter()
            .map(|k| (p::P_STORE_FAILED, k))
            .collect();
        if !turn.lookups.is_empty() {
            let mut hits = Reply::new();
            for (at, (flags, limit, key)) in turn.lookups.drain(..).enumerate() {
                let at = u32::try_from(at).unwrap_or(u32::MAX);
                for (k, v) in serving
                    .records
                    .find(flags, limit, &key, caller_scope.as_ref())
                    .await
                {
                    encode_lookup_hits(&mut hits, &[(at, k.as_slice(), v.as_slice())])
                        .map_err(|_| "rendezvous lookup reply exceeded buffer limit".to_owned())?;
                }
            }
            pieces.push((p::P_LOOKUP, hits.as_bytes().to_vec()));
        }
        if !committed.is_empty() {
            let mut arg = Reply::new();
            encode_committed(&mut arg, &committed)
                .map_err(|_| "rendezvous commit reply exceeded buffer limit".to_owned())?;
            pieces.push((p::P_COMMITTED, arg.as_bytes().to_vec()));
        }
        if !turn.entitles.is_empty() {
            let term = serving.snapshot.term.as_str();
            let granted: Vec<(u32, bool)> = turn
                .entitles
                .drain(..)
                .map(|(check, grant)| {
                    let (kind, name) = grant.split_once(':').unwrap_or((term, grant.as_str()));
                    let ok =
                        grants.permits(kind, name) || (kind != term && grants.permits(term, name));
                    (check, ok)
                })
                .collect();
            let mut arg = Reply::new();
            encode_entitle_answers(&mut arg, &granted)
                .map_err(|_| "rendezvous entitle reply exceeded buffer limit".to_owned())?;
            pieces.push((p::P_ENTITLE, arg.as_bytes().to_vec()));
        }
        let had_work = !pieces.is_empty() || !leg_events.is_empty();
        for (pflags, pbytes) in pieces {
            let mut buf = Plane::buffer();
            if let Ok(ans) = Plane::piece(session, &mut buf, p::FROM_CORE, pflags, &pbytes) {
                turn.absorb(plane, PlaneCall::Piece(p::FROM_CORE), &ans, unit)?;
            }
        }
        for ev in leg_events {
            let mut buf = Plane::buffer();
            match ev {
                LegEvent::Head {
                    exchange,
                    from,
                    bytes,
                } => {
                    if let Ok(ans) =
                        Plane::piece_on(session, &mut buf, from, exchange, p::P_HEAD, &bytes)
                    {
                        turn.absorb(plane, PlaneCall::Piece(from), &ans, unit)?;
                    }
                }
                LegEvent::Msg {
                    exchange,
                    from,
                    flags,
                    bytes,
                } => {
                    if let Ok(ans) =
                        Plane::piece_on(session, &mut buf, from, exchange, flags, &bytes)
                    {
                        turn.absorb(plane, PlaneCall::Piece(from), &ans, unit)?;
                    }
                }
                LegEvent::End {
                    exchange,
                    from,
                    bytes,
                } => {
                    if let Ok(ans) =
                        Plane::piece_on(session, &mut buf, from, exchange, p::P_END, &bytes)
                    {
                        turn.absorb(plane, PlaneCall::Piece(from), &ans, unit)?;
                    }
                }
                LegEvent::Closed => {}
            }
        }
        if !had_work
            && turn.rv_remotes.is_empty()
            && turn.ex_msgs.is_empty()
            && turn.ups.is_empty()
            && turn.lookups.is_empty()
            && turn.entitles.is_empty()
            && turn.stores.is_empty()
            && turn.deletes.is_empty()
            && turn.commits.is_empty()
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
    let mut buf = Plane::buffer();
    if let Ok(ans) = Plane::piece_on(session, &mut buf, p::FROM_UPSTREAM, up_id, piece, payload) {
        turn.absorb(plane, PlaneCall::Piece(p::FROM_UPSTREAM), &ans, unit)?;
    }
    Ok(())
}

fn emit_up_err(
    plane: &Plane,
    session: &mut PlaneSession,
    up_id: u32,
    status: u16,
    msg: &str,
    turn: &mut HeldTurn,
    unit: &mut Unit,
) -> Result<(), String> {
    let mut ref_buf = Reply::new();
    let _ = encode_refusal(
        &mut ref_buf,
        status,
        busbar_plugin_sdk::fail::refused::R_NO_ROUTE,
        msg,
    );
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
    up: &HeldUp,
    session: &mut PlaneSession,
    unit: &mut Unit,
    turn: &mut HeldTurn,
) -> Result<(), String> {
    let plane = &serving.plane;
    let method = up.method.as_deref().unwrap_or("POST");
    let raw_path = up.path.as_deref().unwrap_or("/");
    let path = if up.origin || member.prefix.is_empty() {
        raw_path.to_owned()
    } else if raw_path.starts_with('/') {
        format!("{}{raw_path}", member.prefix)
    } else {
        format!("{}/{raw_path}", member.prefix)
    };
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, method)
        .map_err(|_| "up method does not fit".to_owned())?;
    head.put_text(g::H_PATH, &path)
        .map_err(|_| "up path does not fit".to_owned())?;
    head.put_text(g::H_AUTHORITY, &member.authority)
        .map_err(|_| "up authority does not fit".to_owned())?;
    let mut has_auth = false;
    let mut has_accept = false;
    let mut has_ae = false;
    for (name, val) in &up.headers {
        if name.eq_ignore_ascii_case("authorization") {
            has_auth = true;
        }
        if name.eq_ignore_ascii_case("accept") {
            has_accept = true;
        }
        if name.eq_ignore_ascii_case("accept-encoding") {
            has_ae = true;
        }
        head.put_pair(g::PAIR, name, val)
            .map_err(|_| "up header does not fit".to_owned())?;
    }
    // Honor OUTBOUND_NONE: when the plane carries its own credential (e.g. sealed provider secret),
    // never add or overwrite with the deployment's own key.
    // Enforce BUSBAR-3146: never send a credential in cleartext over http://, ws://, or non-TLS without acceptance.
    let attaches_cred = up.outbound != p::OUTBOUND_NONE && !has_auth && member.credential.is_some();
    let in_clear = attaches_cred || has_auth;
    if matches!(member.scheme.as_str(), "http" | "ws") || member.tls.is_none() {
        let loopback = busbar_plugin_sdk::net::host_is_loopback(&member.host);
        if !member.accepts_plaintext || (in_clear && !loopback) {
            let status = if loopback { 502 } else { 503 };
            let text = if in_clear {
                "plaintext upstream with credential refused"
            } else {
                "plaintext upstream refused without insecure_transport acceptance"
            };
            return emit_up_err(plane, session, up.id, status, text, turn, unit);
        }
    }
    if attaches_cred {
        if let Some(cred) = &member.credential {
            head.put_pair(g::PAIR, "authorization", cred.0.as_bytes())
                .map_err(|_| "up credential does not fit".to_owned())?;
        }
    }
    if !has_accept {
        for (name, val) in serving.transport.defaults() {
            if !up.headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(name)) {
                let _ = head.put_pair(g::PAIR, name, val);
            }
        }
    }
    if !has_ae {
        let _ = head.put_pair(g::PAIR, "accept-encoding", b"identity");
    }
    let reach = member.egress_reach();
    let dial_res = busbar_host::carriers::Upstream::dial_judged(
        &serving.transport,
        &member.host,
        member.port,
        member.tls.as_ref(),
        reach,
        None,
    )
    .await;
    let mut up_conn = match dial_res {
        Ok(c) => c,
        Err(why) => {
            return emit_up_err(
                plane,
                session,
                up.id,
                502,
                &format!("upstream dial failed: {why}"),
                turn,
                unit,
            )
        }
    };
    if let Err(why) = up_conn.send(head.as_bytes(), &up.body).await {
        return emit_up_err(plane, session, up.id, 502, &why, turn, unit);
    }
    const MAX_RESP_HEADERS: usize = 128;
    const MAX_RESP_HEADER_BYTES: usize = 64 * 1024;
    const HELD_DIAL_READ_TIMEOUT: Duration = Duration::from_secs(30);
    let mut status_code: Option<u16> = None;
    let mut resp_headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut resp_header_bytes: usize = 0;
    let mut resp_body: Vec<u8> = Vec::new();
    let mut ended = false;
    let mut overflowed = false;
    let mut failed_err: Option<&str> = None;
    let read_res = tokio::time::timeout(HELD_DIAL_READ_TIMEOUT, async {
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
                                resp_headers.push((n.to_owned(), v.to_vec()));
                            }
                        }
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
                Event::Reset(_) => {
                    failed_err = Some("held media upstream reset the stream");
                    ended = true;
                }
                _ => {}
            };
            let step = up_conn.read(&mut on).await;
            match step {
                Ok(true) => {}
                Ok(false) => {
                    if !ended {
                        failed_err = Some("held media upstream closed before response ended");
                    }
                    break;
                }
                Err(_) => {
                    failed_err = Some("held media upstream read failed");
                    break;
                }
            }
        }
    })
    .await;
    if read_res.is_err() || overflowed || failed_err.is_some() {
        let (code, msg) = if read_res.is_err() {
            (504u16, "held media upstream response timed out")
        } else if overflowed {
            (502u16, "held media upstream response exceeded size limit")
        } else {
            (502u16, failed_err.unwrap_or("held media upstream failed"))
        };
        return emit_up_err(plane, session, up.id, code, msg, turn, unit);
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
    emit_up_piece(
        plane,
        session,
        up.id,
        p::P_HEAD,
        head_enc.as_bytes(),
        turn,
        unit,
    )?;
    if !resp_body.is_empty() {
        emit_up_piece(plane, session, up.id, p::P_BODY, &resp_body, turn, unit)?;
    }
    emit_up_piece(plane, session, up.id, p::P_END, &[], turn, unit)
}

#[cfg(test)]
mod private_ip_tests {
    use super::is_private_ip;
    use std::net::IpAddr;

    #[test]
    fn ipv6_link_local_and_ipv4_mapped_private_are_blocked() {
        for addr in [
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "100.64.0.1",
        ] {
            let ip: IpAddr = addr.parse().expect("valid ip");
            assert!(is_private_ip(ip), "{addr} must be treated as private");
        }
    }
}
