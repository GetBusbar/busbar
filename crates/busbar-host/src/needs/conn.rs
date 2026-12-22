// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Connection NEEDs (`open`, `starttls`, `write`, `read`, `close`, `release`) for `Bound`:
//! per-chain active table, idle reuse cache keyed by `(instance, dest, sni, alpn, egress, tls, trust, cert)`,
//! SSRF-guarded TCP dialing, verified TLS/mTLS/STARTTLS, and operator-approved Unix domain sockets.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::host_side::needs::{ConnId, NeedErr, NeedOut, OpenNeed, TlsMode};
use busbar_plugin_sdk::host_side::{transport_verdict, Accept, Caller, Verdict};
use busbar_plugin_sdk::need::{egress, need_flag, op, open_flag};
use busbar_plugin_sdk::secure::SecureVec;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_rustls::client::TlsStream;

use crate::egress::{private_reach_covers, Endpoint, Reach};
use crate::needs::{dial_err, judged, split_host_port};
use crate::tls::{self, ClientOpts, Outbound, Trust};

const MAX_CONNS_PER_CHAIN: usize = 8;
const MAX_READ_BYTES: u32 = 1 << 20;
const MAX_IDLE_PER_KEY: usize = 16;
const MAX_IDLE_TOTAL: usize = 256;
const IDLE_TTL: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest upgrade request an in-band connection may send before STARTTLS.
const CLEAR_MAX: usize = 64;

pub(crate) enum ConnStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl ConnStream {
    fn is_healthy(&mut self) -> bool {
        let mut peek = [0u8; 1];
        let res = match self {
            Self::Plain(tcp) => tcp.try_read(&mut peek),
            Self::Tls(tls) => {
                let (tcp, c) = tls.get_mut();
                match std::io::Read::read(&mut c.reader(), &mut peek) {
                    Err(e) if e.kind() == ErrorKind::WouldBlock => tcp.try_read(&mut peek),
                    _ => return false,
                }
            }
            #[cfg(unix)]
            Self::Unix(unix) => unix.try_read(&mut peek),
        };
        matches!(res, Err(e) if e.kind() == ErrorKind::WouldBlock)
    }

    async fn write_chunk(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(bytes).await,
            Self::Tls(tls) => {
                let n = tls.write(bytes).await?;
                tls.flush().await?;
                Ok(n)
            }
            #[cfg(unix)]
            Self::Unix(unix) => unix.write(bytes).await,
        }
    }

    async fn read_chunk(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.read(dst).await,
            Self::Tls(tls) => tls.read(dst).await,
            #[cfg(unix)]
            Self::Unix(unix) => unix.read(dst).await,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TlsPhase {
    None,
    Direct,
    Upgraded,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    instance: u64,
    dest: Box<str>,
    sni: Box<str>,
    alpn: Box<str>,
    class: u32,
    tls: TlsPhase,
    trust_digest: [u8; 32],
    cert_digest: [u8; 32],
}

pub(crate) struct HeldConn {
    stream: ConnStream,
    key: CacheKey,
    socket_id: u64,
    alpn: Box<str>,
    /// Awaiting STARTTLS: how many bytes the one write allowed in the clear may still carry.
    clear_left: Option<usize>,
}

struct IdleConn {
    id: u64,
    stream: ConnStream,
    alpn: Box<str>,
    parked_at: Instant,
}

type ActiveTable = HashMap<(u64, u64), Vec<(u64, HeldConn)>>;

/// Process-shared connection table and idle reuse cache for OPEN / STARTTLS / WRITE / READ / CLOSE.
#[derive(Default)]
pub(crate) struct ConnCache {
    active: Mutex<ActiveTable>,
    idle: Mutex<HashMap<CacheKey, Vec<IdleConn>>>,
    next_conn: AtomicU64,
    next_socket: AtomicU64,
}

static CACHES: Mutex<Vec<Weak<ConnCache>>> = Mutex::new(Vec::new());

impl_one! {
    /// Drops expired or peer-closed idle connections across every live `ConnCache`.
    pub(crate) fn sweep_all_idle() { let live: Vec<Arc<ConnCache>> = { let mut reg = crate::lock_of(&CACHES); reg.retain(|w| w.strong_count() > 0); reg.iter().filter_map(Weak::upgrade).collect() }; for cache in live { cache.sweep_idle(); } }
    fn resumed_flag(resumed: bool) -> u64 { if resumed { open_flag::TLS_RESUMED } else { 0 } }
    fn tls_bits(tls: TlsMode<'_>) -> u32 { match tls { TlsMode::None => need_flag::TLS_NONE, TlsMode::Required { .. } => need_flag::TLS_REQUIRED, TlsMode::Mutual { .. } => need_flag::TLS_MUTUAL, TlsMode::Inband { .. } => need_flag::TLS_INBAND } }
    fn tls_parts(tls: TlsMode<'_>) -> (&str, &str, u32, Option<u32>) { match tls { TlsMode::None => ("", "", 0, None), TlsMode::Required { sni, alpn, trust } => (sni, alpn, trust, None), TlsMode::Mutual { sni, alpn, trust, cert } => (sni, alpn, trust, Some(cert)), TlsMode::Inband { sni, alpn, trust, cert } => (sni, alpn, trust, cert) } }
    fn step_budget(cx: &Caller<'_>, cap: Duration) -> Result<Duration, NeedErr> { let left = cx.deadline.saturating_duration_since(Instant::now()); (!left.is_zero()).then(|| left.min(cap)).ok_or(NeedErr::Timeout) }
    fn map_io_err(e: &std::io::Error) -> NeedErr { match e.kind() { ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::NotConnected | ErrorKind::UnexpectedEof => NeedErr::Closed, ErrorKind::TimedOut => NeedErr::Timeout, _ => NeedErr::Unavailable } }
}

/// Parameters borrowed from `Bound` to authorize and dial one connection.
pub(crate) struct OpenPolicy<'a> {
    pub(crate) outbound: &'a Outbound,
    pub(crate) frozen: &'a [Endpoint],
    pub(crate) accept: Accept,
    pub(crate) trust_handles: &'a HashMap<u32, Trust>,
    pub(crate) cert_handles: &'a HashMap<u32, SecureVec>,
    pub(crate) unix_paths: &'a [Box<str>],
    pub(crate) private_reach: &'a [String],
}

fn open_reach(p: &OpenPolicy<'_>, class: u32, ep: &Endpoint, tls: bool) -> Result<Reach, NeedErr> {
    let dest = format!("{}://{}", if tls { "tls" } else { "tcp" }, ep.dest);
    let c = private_reach_covers(p.private_reach, &dest);
    let global = p.outbound.allow_private && matches!(class, egress::DEFAULT | egress::PROVIDER);
    match class {
        egress::OPERATOR_INFRASTRUCTURE if p.frozen.contains(ep) => {
            Ok(if c { Reach::Private } else { Reach::Public })
        }
        egress::LOOPBACK_ALLOWED if p.frozen.contains(ep) => {
            Ok(if c { Reach::Private } else { Reach::Loopback })
        }
        egress::OPERATOR_INFRASTRUCTURE | egress::LOOPBACK_ALLOWED => Err(NeedErr::Denied),
        _ => Ok(if c || global {
            Reach::Private
        } else {
            Reach::Public
        }),
    }
}

pub(super) fn trust_digest(trust: &Trust) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(trust.anchors.len() + trust.pins.len() + 3);
    parts.push(match trust.roots {
        crate::tls::Roots::Bundled => b"1",
        crate::tls::Roots::System => b"2",
        crate::tls::Roots::None => b"0",
    });
    parts.push(if trust.pin_only { b"1" } else { b"0" });
    if let Some(id) = &trust.client_identity {
        parts.push(id.as_bytes());
    }
    parts.extend(trust.anchors.iter().map(String::as_bytes));
    parts.extend(trust.pins.iter().map(<[u8; 32]>::as_slice));
    busbar_crypto::sha256_parts(&parts)
}

#[derive(Default)]
struct TlsMaterials<'a> {
    trust: Trust,
    trust_digest: [u8; 32],
    cert: Option<&'a [u8]>,
    cert_digest: [u8; 32],
}

fn resolve_tls_materials<'a>(
    policy: &'a OpenPolicy<'a>,
    host: &str,
    trust_handle: u32,
    cert_handle: Option<u32>,
) -> Result<TlsMaterials<'a>, NeedErr> {
    let (trust, trust_digest) = if trust_handle == 0 {
        (policy.outbound.trust(host), [0u8; 32])
    } else {
        let held = policy
            .trust_handles
            .get(&trust_handle)
            .ok_or(NeedErr::Invalid)?;
        (held.clone(), trust_digest(held))
    };
    let (cert, cert_digest) = match cert_handle {
        None => (None, [0u8; 32]),
        Some(0) => return Err(NeedErr::Invalid),
        Some(handle) => {
            let pem = policy.cert_handles.get(&handle).ok_or(NeedErr::Invalid)?;
            (Some(pem.as_slice()), busbar_crypto::sha256(pem.as_slice()))
        }
    };
    Ok(TlsMaterials {
        trust,
        trust_digest,
        cert,
        cert_digest,
    })
}

fn unix_rules<'a>(
    dest: &'a str,
    tls: TlsMode<'_>,
    class: u32,
    unix_paths: &[Box<str>],
) -> Option<Result<&'a str, NeedErr>> {
    let prefix = dest.get(..5)?;
    if !prefix.eq_ignore_ascii_case("unix:") {
        return None;
    }
    let path = dest.get(5..).unwrap_or_default();
    if crate::egress::bad_unix_path(path) || !matches!(tls, TlsMode::None) {
        return Some(Err(NeedErr::Invalid));
    }
    if class != egress::OPERATOR_INFRASTRUCTURE || !unix_paths.iter().any(|p| p.as_ref() == path) {
        return Some(Err(NeedErr::Denied));
    }
    Some(Ok(path))
}

impl ConnCache {
    fn insert_active(&self, instance: u64, chain: u64, held: HeldConn) -> Result<ConnId, NeedErr> {
        let mut active = crate::lock_of(&self.active);
        let list = active.entry((instance, chain)).or_default();
        if list.len() >= MAX_CONNS_PER_CHAIN {
            return Err(NeedErr::Limit);
        }
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed) + 1;
        list.push((id, held));
        Ok(ConnId(id))
    }

    fn take_active(&self, instance: u64, chain: u64, id: ConnId) -> Result<HeldConn, NeedErr> {
        let mut active = crate::lock_of(&self.active);
        let list = active.get_mut(&(instance, chain)).ok_or(NeedErr::Invalid)?;
        let at = list.iter().position(|(c, _)| *c == id.0);
        let pos = at.ok_or(NeedErr::Invalid)?;
        let (_, held) = list.swap_remove(pos);
        if list.is_empty() {
            active.remove(&(instance, chain));
        }
        Ok(held)
    }

    impl_one! {
        pub(crate) fn shared() -> Arc<Self> { let arc = Arc::new(Self::default()); let mut reg = crate::lock_of(&CACHES); reg.retain(|w| w.strong_count() > 0); reg.push(Arc::downgrade(&arc)); arc }
        fn prune_idle(idle: &mut HashMap<CacheKey, Vec<IdleConn>>) { idle.retain(|_, b| { b.retain_mut(|c| c.parked_at.elapsed() < IDLE_TTL && c.stream.is_healthy()); !b.is_empty() }); if idle.is_empty() { idle.shrink_to_fit(); } }
        pub(crate) fn sweep_idle(&self) { Self::prune_idle(&mut crate::lock_of(&self.idle)); }
        fn restore_active(&self, instance: u64, chain: u64, id: ConnId, held: HeldConn) { crate::lock_of(&self.active).entry((instance, chain)).or_default().push((id.0, held)); }
        /// `held` back among the active, then `err`.
        fn back(&self, cx: &Caller<'_>, id: ConnId, held: HeldConn, err: NeedErr) -> Result<(), NeedErr> { self.restore_active(cx.instance, cx.chain, id, held); Err(err) }
    }

    fn pop_idle(&self, key: &CacheKey) -> Option<IdleConn> {
        let mut idle = crate::lock_of(&self.idle);
        let bucket = idle.get_mut(key)?;
        while let Some(mut conn) = bucket.pop() {
            if conn.parked_at.elapsed() < IDLE_TTL && conn.stream.is_healthy() {
                if bucket.is_empty() {
                    idle.remove(key);
                }
                return Some(conn);
            }
        }
        idle.remove(key);
        None
    }

    fn push_idle(&self, mut held: HeldConn) {
        if held.clear_left.is_some() || !held.stream.is_healthy() {
            return;
        }
        let mut idle = crate::lock_of(&self.idle);
        if idle.values().map(Vec::len).sum::<usize>() >= MAX_IDLE_TOTAL {
            Self::prune_idle(&mut idle);
            if idle.values().map(Vec::len).sum::<usize>() >= MAX_IDLE_TOTAL {
                return;
            }
        }
        let bucket = idle.entry(held.key).or_default();
        if bucket.len() >= MAX_IDLE_PER_KEY {
            return;
        }
        bucket.push(IdleConn {
            id: held.socket_id,
            stream: held.stream,
            alpn: held.alpn,
            parked_at: Instant::now(),
        });
    }

    pub(crate) async fn open(
        &self,
        cx: &Caller<'_>,
        n: OpenNeed<'_>,
        policy: &OpenPolicy<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if cx.chain == 0 {
            return Err(NeedErr::Denied);
        }
        let budget = step_budget(cx, CONNECT_TIMEOUT)?;
        if let Some(unix) = unix_rules(n.dest, n.tls, n.egress, policy.unix_paths) {
            let path = unix?;
            return self.open_unix(cx, path, n.egress, budget, res).await;
        }
        if n.egress > egress::LOOPBACK_ALLOWED {
            return Err(NeedErr::Denied);
        }
        let bits = tls_bits(n.tls);
        if n.egress == egress::OPEN_WEB && bits == need_flag::TLS_NONE {
            return Err(NeedErr::Denied);
        }
        if matches!(
            transport_verdict(policy.accept, bits, n.dest),
            Verdict::Refuse
        ) {
            return Err(NeedErr::Denied);
        }
        let (host, port_text) = split_host_port(n.dest).ok_or(NeedErr::Invalid)?;
        let parsed = port_text.and_then(|p| p.parse::<u16>().ok());
        let port: u16 = parsed.filter(|p| *p > 0).ok_or(NeedErr::Invalid)?;
        if host.is_empty() {
            return Err(NeedErr::Invalid);
        }
        let flags = bits | (n.egress << need_flag::EGRESS_SHIFT);
        let endpoint = Endpoint::of(op::OPEN, flags, n.dest).ok_or(NeedErr::Invalid)?;
        let reach = open_reach(policy, n.egress, &endpoint, !matches!(n.tls, TlsMode::None))?;
        let (sni, alpn, trust_h, cert_h) = tls_parts(n.tls);
        let effective_sni = if sni.is_empty() { host } else { sni };
        if !matches!(n.tls, TlsMode::None) && !sni.is_empty() {
            let sni_norm = sni.trim_end_matches('.');
            let host_norm = host.trim_end_matches('.');
            if !sni_norm.eq_ignore_ascii_case(host_norm) {
                return Err(NeedErr::Denied);
            }
        }
        let mat = if matches!(n.tls, TlsMode::None) {
            TlsMaterials::default()
        } else {
            resolve_tls_materials(policy, host, trust_h, cert_h)?
        };
        let probe_phase = match n.tls {
            TlsMode::None => TlsPhase::None,
            TlsMode::Required { .. } | TlsMode::Mutual { .. } => TlsPhase::Direct,
            TlsMode::Inband { .. } => TlsPhase::Upgraded,
        };
        let key = CacheKey {
            instance: cx.instance,
            dest: endpoint.dest,
            sni: if matches!(n.tls, TlsMode::None) {
                Box::from("")
            } else {
                Box::from(effective_sni.to_ascii_lowercase())
            },
            alpn: Box::from(alpn),
            class: n.egress,
            tls: probe_phase,
            trust_digest: mat.trust_digest,
            cert_digest: mat.cert_digest,
        };
        if let Some(reused) = self.pop_idle(&key) {
            let fl = open_flag::REUSED
                | (u64::from(matches!(n.tls, TlsMode::Inband { .. })) * open_flag::TLS_DONE);
            let held = HeldConn {
                stream: reused.stream,
                key,
                socket_id: reused.id,
                alpn: reused.alpn,
                clear_left: None,
            };
            return self.finish_open(cx, held, fl, res);
        }
        let addrs = tokio::time::timeout(budget, judged(host, port, reach))
            .await
            .map_err(|_| NeedErr::Timeout)?
            .map_err(|why| dial_err(&why))?;
        let until = Instant::now() + step_budget(cx, CONNECT_TIMEOUT)?;
        let mut dialled = Err(NeedErr::Unavailable);
        for (at, addr) in addrs.iter().enumerate() {
            // Each address gets an equal share of what is left, so one that never answers does not spend it all.
            let untried = u32::try_from(addrs.len() - at).unwrap_or(u32::MAX);
            let share = until.saturating_duration_since(Instant::now()) / untried;
            match tokio::time::timeout(share, TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    dialled = Ok(tcp);
                    break;
                }
                Ok(Err(_)) => dialled = Err(NeedErr::Unavailable),
                Err(_) => dialled = Err(NeedErr::Timeout),
            }
        }
        let tcp = dialled?;
        let clear_left = matches!(n.tls, TlsMode::Inband { .. }).then_some(CLEAR_MAX);
        let (stream, out_alpn, out_flags) = match n.tls {
            TlsMode::None | TlsMode::Inband { .. } => (ConnStream::Plain(tcp), Box::from(""), 0),
            TlsMode::Required { .. } | TlsMode::Mutual { .. } => {
                let client = tls::Client::with_opts(&ClientOpts {
                    trust: &mat.trust,
                    alpn,
                    client_cert: mat.cert,
                })
                .map_err(|_| NeedErr::Tls)?;
                let left = step_budget(cx, CONNECT_TIMEOUT)?;
                let up = tokio::time::timeout(left, tls::upgrade(&client, effective_sni, tcp))
                    .await
                    .map_err(|_| NeedErr::Timeout)?
                    .map_err(|_| NeedErr::Tls)?;
                let stream = ConnStream::Tls(Box::new(up.stream));
                (stream, up.alpn, resumed_flag(up.resumed))
            }
        };
        let socket_id = self.next_socket.fetch_add(1, Ordering::Relaxed) + 1;
        let held = HeldConn {
            stream,
            key,
            socket_id,
            alpn: out_alpn,
            clear_left,
        };
        self.finish_open(cx, held, out_flags, res)
    }

    fn finish_open(
        &self,
        cx: &Caller<'_>,
        held: HeldConn,
        flags: u64,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        res.put0(held.alpn.as_bytes())?;
        res.put1(&held.socket_id.to_le_bytes())?;
        let conn_id = self.insert_active(cx.instance, cx.chain, held)?;
        res.set(conn_id.0, flags);
        Ok(())
    }

    async fn open_unix(
        &self,
        cx: &Caller<'_>,
        path: &str,
        class: u32,
        budget: Duration,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        #[cfg(not(unix))]
        {
            let _ = (cx, path, class, budget, res);
            Err(NeedErr::Denied)
        }
        #[cfg(unix)]
        {
            let key = CacheKey {
                instance: cx.instance,
                dest: Box::from(format!("unix:{path}")),
                sni: Box::from(""),
                alpn: Box::from(""),
                class,
                tls: TlsPhase::None,
                trust_digest: [0u8; 32],
                cert_digest: [0u8; 32],
            };
            if let Some(reused) = self.pop_idle(&key) {
                let held = HeldConn {
                    stream: reused.stream,
                    key,
                    socket_id: reused.id,
                    alpn: reused.alpn,
                    clear_left: None,
                };
                return self.finish_open(cx, held, open_flag::REUSED, res);
            }
            let unix = tokio::time::timeout(budget, UnixStream::connect(path))
                .await
                .map_err(|_| NeedErr::Timeout)?
                .map_err(|_| NeedErr::Unavailable)?;
            let socket_id = self.next_socket.fetch_add(1, Ordering::Relaxed) + 1;
            let held = HeldConn {
                stream: ConnStream::Unix(unix),
                key,
                socket_id,
                alpn: Box::from(""),
                clear_left: None,
            };
            self.finish_open(cx, held, 0, res)
        }
    }

    pub(crate) async fn starttls(
        &self,
        cx: &Caller<'_>,
        id: ConnId,
        tls: TlsMode<'_>,
        policy: &OpenPolicy<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if cx.chain == 0 {
            return Err(NeedErr::Invalid);
        }
        let held = self.take_active(cx.instance, cx.chain, id)?;
        if held.clear_left.is_none()
            || held.key.dest.starts_with("unix:")
            || matches!(tls, TlsMode::None)
        {
            return self.back(cx, id, held, NeedErr::Invalid);
        }
        let (host, _) = split_host_port(&held.key.dest).unwrap_or(("", None));
        let (sni, alpn, trust_h, cert_h) = tls_parts(tls);
        let effective_sni = if sni.is_empty() { host } else { sni };
        let mat = match resolve_tls_materials(policy, host, trust_h, cert_h) {
            Ok(m) => m,
            Err(err) => return self.back(cx, id, held, err),
        };
        let params_match = effective_sni.eq_ignore_ascii_case(&held.key.sni)
            && alpn == held.key.alpn.as_ref()
            && mat.trust_digest == held.key.trust_digest
            && mat.cert_digest == held.key.cert_digest;
        if !params_match {
            return self.back(cx, id, held, NeedErr::Invalid);
        }
        let client = tls::Client::with_opts(&ClientOpts {
            trust: &mat.trust,
            alpn,
            client_cert: mat.cert,
        })
        .map_err(|_| NeedErr::Tls)?;
        let ConnStream::Plain(tcp) = held.stream else {
            return self.back(cx, id, held, NeedErr::Invalid);
        };
        let left = step_budget(cx, CONNECT_TIMEOUT)?;
        let up = tokio::time::timeout(left, tls::upgrade(&client, effective_sni, tcp))
            .await
            .map_err(|_| NeedErr::Timeout)?
            .map_err(|_| NeedErr::Tls)?;
        let (alpn_copy, binding, fl) = (
            up.alpn.clone(),
            up.channel_binding,
            resumed_flag(up.resumed),
        );
        let updated = HeldConn {
            stream: ConnStream::Tls(Box::new(up.stream)),
            key: CacheKey {
                tls: TlsPhase::Upgraded,
                ..held.key
            },
            socket_id: held.socket_id,
            alpn: up.alpn,
            clear_left: None,
        };
        self.restore_active(cx.instance, cx.chain, id, updated);
        res.set(0, fl);
        res.put0(alpn_copy.as_bytes())?;
        res.put1(binding.as_bytes())?;
        Ok(())
    }

    fn take_for_io(&self, cx: &Caller<'_>, id: ConnId) -> Result<(Duration, HeldConn), NeedErr> {
        if cx.chain == 0 {
            return Err(NeedErr::Invalid);
        }
        let budget = step_budget(cx, IO_TIMEOUT)?;
        Ok((budget, self.take_active(cx.instance, cx.chain, id)?))
    }

    pub(crate) async fn write(
        &self,
        cx: &Caller<'_>,
        id: ConnId,
        bytes: &[u8],
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let (budget, mut held) = self.take_for_io(cx, id)?;
        // Before STARTTLS only the one short upgrade request goes out in the clear, whatever `accept` allows.
        if let Some(left) = held.clear_left {
            if bytes.len() > left {
                return self.back(cx, id, held, NeedErr::Denied);
            }
            held.clear_left = Some(0);
        }
        let n = tokio::time::timeout(budget, held.stream.write_chunk(bytes))
            .await
            .map_err(|_| NeedErr::Timeout)?
            .map_err(|e| map_io_err(&e))?;
        self.restore_active(cx.instance, cx.chain, id, held);
        res.set(u64::try_from(n).unwrap_or(u64::MAX), 0);
        Ok(())
    }

    pub(crate) async fn read(
        &self,
        cx: &Caller<'_>,
        id: ConnId,
        max: u32,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let (budget, mut held) = self.take_for_io(cx, id)?;
        let cap = usize::try_from(max.min(MAX_READ_BYTES)).unwrap_or(usize::MAX);
        if cap == 0 {
            return self.back(cx, id, held, NeedErr::Invalid);
        }
        let dst = res.spare0(cap);
        if dst.is_empty() {
            return self.back(cx, id, held, NeedErr::Limit);
        }
        let n = tokio::time::timeout(budget, held.stream.read_chunk(dst))
            .await
            .map_err(|_| NeedErr::Timeout)?
            .map_err(|e| map_io_err(&e))?;
        self.restore_active(cx.instance, cx.chain, id, held);
        if n > 0 {
            res.commit0(n);
        }
        res.set(u64::try_from(n).unwrap_or(u64::MAX), u64::from(n == 0));
        Ok(())
    }

    pub(crate) fn close(&self, cx: &Caller<'_>, id: ConnId, reusable: bool) {
        if cx.chain == 0 {
            return;
        }
        if let Ok(held) = self.take_active(cx.instance, cx.chain, id) {
            if reusable {
                self.push_idle(held);
            }
        }
    }

    impl_one! { pub(crate) fn release(&self, cx: &Caller<'_>) { crate::lock_of(&self.active).remove(&(cx.instance, cx.chain)); } }

    pub(crate) fn retire(&self, instance: u64) {
        crate::lock_of(&self.active).retain(|(inst, _), _| *inst != instance);
        crate::lock_of(&self.idle).retain(|key, _| key.instance != instance);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_ep(egress_class: u32, dest: &str) -> Endpoint {
        let flags = need_flag::TLS_NONE | (egress_class << need_flag::EGRESS_SHIFT);
        Endpoint::of(op::OPEN, flags, dest).expect("valid OPEN endpoint")
    }

    #[tokio::test]
    async fn open_operator_infrastructure_requires_private_reach_consent() {
        let outbound = Outbound::default();
        let trust_handles = HashMap::new();
        let cert_handles = HashMap::new();
        let ep = open_ep(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.5:6379");
        let frozen = [ep.clone()];

        let no_consent = OpenPolicy {
            outbound: &outbound,
            frozen: &frozen,
            accept: Accept(Accept::PLAINTEXT),
            trust_handles: &trust_handles,
            cert_handles: &cert_handles,
            unix_paths: &[],
            private_reach: &[],
        };
        let reach = open_reach(&no_consent, egress::OPERATOR_INFRASTRUCTURE, &ep, false)
            .expect("frozen endpoint judged");
        assert_eq!(reach, Reach::Public);
        assert!(
            judged("10.0.0.5", 6379, reach)
                .await
                .is_err_and(|why| why.contains("is refused")),
            "private IP must be refused without private_reach consent"
        );

        let wrong_port = ["10.0.0.5:6380".to_owned()];
        let wrong_policy = OpenPolicy {
            private_reach: &wrong_port,
            ..no_consent
        };
        assert_eq!(
            open_reach(&wrong_policy, egress::OPERATOR_INFRASTRUCTURE, &ep, false),
            Ok(Reach::Public)
        );
        // `tls://` consent must NOT authorize plaintext OPEN, only TLS OPEN.
        let tls_only = ["tls://10.0.0.5:6379".to_owned()];
        let tls_policy = OpenPolicy {
            private_reach: &tls_only,
            ..no_consent
        };
        assert_eq!(
            open_reach(&tls_policy, egress::OPERATOR_INFRASTRUCTURE, &ep, false),
            Ok(Reach::Public)
        );
        assert_eq!(
            open_reach(&tls_policy, egress::OPERATOR_INFRASTRUCTURE, &ep, true),
            Ok(Reach::Private)
        );
        // `OPEN_WEB` does NOT inherit global `outbound.allow_private`.
        let allow_global = Outbound {
            allow_private: true,
            ..Default::default()
        };
        let global_policy = OpenPolicy {
            outbound: &allow_global,
            ..no_consent
        };
        assert_eq!(
            open_reach(&global_policy, egress::OPEN_WEB, &ep, true),
            Ok(Reach::Public)
        );

        let consent = ["10.0.0.5:6379".to_owned()];
        let consented = OpenPolicy {
            private_reach: &consent,
            ..no_consent
        };
        let reach = open_reach(&consented, egress::OPERATOR_INFRASTRUCTURE, &ep, false)
            .expect("consented endpoint judged");
        assert_eq!(reach, Reach::Private);
        assert!(
            judged("10.0.0.5", 6379, reach).await.is_ok(),
            "private IP must be admitted with matching private_reach consent"
        );

        let unfrozen = open_ep(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.6:6379");
        assert_eq!(
            open_reach(
                &consented,
                egress::OPERATOR_INFRASTRUCTURE,
                &unfrozen,
                false
            ),
            Err(NeedErr::Denied)
        );
    }

    #[tokio::test]
    async fn open_loopback_allowed_promotes_only_with_private_reach_consent() {
        let outbound = Outbound::default();
        let trust_handles = HashMap::new();
        let cert_handles = HashMap::new();
        let ep = open_ep(egress::LOOPBACK_ALLOWED, "10.0.0.5:6379");
        let frozen = [ep.clone()];

        let no_consent = OpenPolicy {
            outbound: &outbound,
            frozen: &frozen,
            accept: Accept(Accept::PLAINTEXT),
            trust_handles: &trust_handles,
            cert_handles: &cert_handles,
            unix_paths: &[],
            private_reach: &[],
        };
        let reach = open_reach(&no_consent, egress::LOOPBACK_ALLOWED, &ep, false).expect("frozen");
        assert_eq!(reach, Reach::Loopback);
        assert!(judged("10.0.0.5", 6379, reach).await.is_err());

        let consent = ["10.0.0.0/8".to_owned()];
        let consented = OpenPolicy {
            private_reach: &consent,
            ..no_consent
        };
        let reach =
            open_reach(&consented, egress::LOOPBACK_ALLOWED, &ep, false).expect("consented");
        assert_eq!(reach, Reach::Private);
        assert!(judged("10.0.0.5", 6379, reach).await.is_ok());
    }

    mod fix1_inband {
        use super::*;
        use busbar_plugin_sdk::auth as a;
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::{need, ChainBytes, TrustHandle};
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::Reply;

        static DEST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        static SAID: Mutex<Vec<Result<(), need::NeedErr>>> = Mutex::new(Vec::new());

        /// Writes 65 bytes on one in-band connection, then 8 and 8 bytes on another, all before STARTTLS.
        struct Writes;

        impl Open for Writes {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(a::M_OUTBOUND);
                d.schema(r#"{"type":"object"}"#);
            }
        }

        impl busbar_plugin_sdk::Auth for Writes {
            async fn outbound(&self, _h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
                let dest = DEST.get().expect("a listener").as_str();
                let tls = need::Tls::Inband {
                    sni: "127.0.0.1",
                    alpn: &[],
                    trust: TrustHandle::NONE,
                    cert: None,
                };
                let long = need::open(dest, tls, egress::LOOPBACK_ALLOWED).await;
                let long = long.map_err(|_| Fail::failed(1))?;
                let over = need::write(&long.conn, &[0u8; 65]).await;
                let short = need::open(dest, tls, egress::LOOPBACK_ALLOWED).await;
                let short = short.map_err(|_| Fail::failed(2))?;
                let first = need::write(&short.conn, &[0u8; 8]).await;
                let second = need::write(&short.conn, &[0u8; 8]).await;
                *crate::lock_of(&SAID) = vec![over, first, second];
                Ok(Reply::new())
            }
        }

        busbar_plugin_sdk::plugin!(Auth, Writes, name: "fix1-inband");

        #[tokio::test]
        async fn fix1_an_inband_connection_sends_one_short_request_before_starttls() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let at = listener.local_addr().expect("a local address").to_string();
            let dest = DEST.get_or_init(|| at);
            let flags =
                need_flag::TLS_INBAND | (egress::LOOPBACK_ALLOWED << need_flag::EGRESS_SHIFT);
            let frozen = Endpoint::of(op::OPEN, flags, dest).expect("valid OPEN endpoint");
            let linked = crate::Linked {
                alias: "fix1-inband",
                plugin: &PLUGIN,
            };
            let image = crate::admit(linked, 0).expect("admit the stub");
            let auth = crate::kinds::Auth::open(&image, "inband", b"{}", None, Accept(0))
                .expect("open the stub");
            let transport = Arc::new(crate::instance::test_stub::opened("fix1-inband"));
            let outbound = Arc::new(Outbound::default());
            let bound = crate::needs::Opening::new(transport, outbound, None)
                .bound("inband", Box::new([frozen]));
            let until = Instant::now() + Duration::from_secs(10);
            let target = ("POST", "https://api.example/");
            let asked = auth.outbound(&bound, target, 0, until).await;
            assert_eq!(asked.map(drop), Ok(()), "both connections open");
            let denied = Err(need::NeedErr::Denied);
            assert_eq!(*crate::lock_of(&SAID), [denied, Ok(()), denied]);
        }
    }
}
