// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Connection NEEDs (`open`, `starttls`, `write`, `read`, `close`, `release`) for `Bound`:
//! per-chain active table, idle reuse pool keyed by `(instance, dest, sni, alpn, egress, tls, trust, cert)`,
//! SSRF-guarded TCP dialing, verified TLS/mTLS/STARTTLS, and operator-approved Unix domain sockets.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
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

use crate::egress::{Endpoint, Reach};
use crate::needs::{judged, split_host_port};
use crate::tls::{self, ClientOpts, Outbound, Trust};

const MAX_CONNS_PER_CHAIN: usize = 8;
const MAX_READ_BYTES: u32 = 1 << 20;
const MAX_POOLED_PER_KEY: usize = 16;
const MAX_POOLED_TOTAL: usize = 256;
const POOL_IDLE_TTL: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_UNIX_PATH: usize = 107;

pub(crate) enum ConnStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl ConnStream {
    fn is_healthy(&self) -> bool {
        let mut peek = [0u8; 1];
        match self {
            Self::Plain(tcp) => {
                matches!(tcp.try_read(&mut peek), Err(e) if e.kind() == ErrorKind::WouldBlock)
            }
            Self::Tls(tls) => {
                matches!(tls.get_ref().0.try_read(&mut peek), Err(e) if e.kind() == ErrorKind::WouldBlock)
            }
            #[cfg(unix)]
            Self::Unix(unix) => {
                matches!(unix.try_read(&mut peek), Err(e) if e.kind() == ErrorKind::WouldBlock)
            }
        }
    }

    async fn write_chunk(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(bytes).await,
            Self::Tls(tls) => tls.write(bytes).await,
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
pub(crate) struct PoolKey {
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
    key: PoolKey,
    pooled_id: u64,
    alpn: Box<str>,
    inband_pending: bool,
}

struct PooledConn {
    id: u64,
    stream: ConnStream,
    alpn: Box<str>,
    parked_at: Instant,
}

type ActiveTable = HashMap<(u64, u64), Vec<(u64, HeldConn)>>;

/// Process-shared connection table and idle reuse pool for OPEN / STARTTLS / WRITE / READ / CLOSE.
#[derive(Default)]
pub(crate) struct ConnPool {
    active: Mutex<ActiveTable>,
    idle: Mutex<HashMap<PoolKey, Vec<PooledConn>>>,
    next_conn: AtomicU64,
    next_pooled: AtomicU64,
}

/// Parameters borrowed from `Bound` to authorize and dial one connection.
pub(crate) struct OpenPolicy<'a> {
    pub(crate) outbound: &'a Outbound,
    pub(crate) frozen: &'a [Endpoint],
    pub(crate) accept: Accept,
    pub(crate) trust_handles: &'a HashMap<u32, Trust>,
    pub(crate) cert_handles: &'a HashMap<u32, SecureVec>,
    pub(crate) unix_paths: &'a [Box<str>],
}

fn tls_bits(tls: TlsMode<'_>) -> u32 {
    match tls {
        TlsMode::None => need_flag::TLS_NONE,
        TlsMode::Required { .. } => need_flag::TLS_REQUIRED,
        TlsMode::Mutual { .. } => need_flag::TLS_MUTUAL,
        TlsMode::Inband { .. } => need_flag::TLS_INBAND,
    }
}

fn tls_parts(tls: TlsMode<'_>) -> (&str, &str, u32, Option<u32>) {
    match tls {
        TlsMode::None => ("", "", 0, None),
        TlsMode::Required { sni, alpn, trust } => (sni, alpn, trust, None),
        TlsMode::Mutual {
            sni,
            alpn,
            trust,
            cert,
        } => (sni, alpn, trust, Some(cert)),
        TlsMode::Inband {
            sni,
            alpn,
            trust,
            cert,
        } => (sni, alpn, trust, cert),
    }
}

fn trust_digest(trust: &Trust) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(trust.anchors.len() + trust.pins.len() + 2);
    parts.push(if trust.roots { b"1" } else { b"0" });
    parts.push(if trust.pin_only { b"1" } else { b"0" });
    for a in &trust.anchors {
        parts.push(a.as_bytes());
    }
    for p in &trust.pins {
        parts.push(p.as_slice());
    }
    busbar_crypto::sha256_parts(&parts)
}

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
    let bad_path = !path.starts_with('/')
        || path.len() < 2
        || path.len() > MAX_UNIX_PATH
        || path.contains('\0')
        || path.contains("//")
        || path.contains("/./")
        || path.contains("/../")
        || path.ends_with("/.")
        || path.ends_with("/..");
    if bad_path || !matches!(tls, TlsMode::None) {
        return Some(Err(NeedErr::Invalid));
    }
    if class != egress::OPERATOR_INFRASTRUCTURE || !unix_paths.iter().any(|p| p.as_ref() == path) {
        return Some(Err(NeedErr::Denied));
    }
    Some(Ok(path))
}

fn step_budget(cx: &Caller<'_>, cap: Duration) -> Result<Duration, NeedErr> {
    let left = cx.deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(NeedErr::Timeout);
    }
    Ok(left.min(cap))
}

fn map_io_err(e: &std::io::Error) -> NeedErr {
    match e.kind() {
        ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::NotConnected
        | ErrorKind::UnexpectedEof => NeedErr::Closed,
        ErrorKind::TimedOut => NeedErr::Timeout,
        _ => NeedErr::Unavailable,
    }
}

impl ConnPool {
    fn insert_active(&self, instance: u64, chain: u64, held: HeldConn) -> Result<ConnId, NeedErr> {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let list = active.entry((instance, chain)).or_default();
        if list.len() >= MAX_CONNS_PER_CHAIN {
            return Err(NeedErr::Limit);
        }
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed) + 1;
        list.push((id, held));
        Ok(ConnId(id))
    }

    fn take_active(&self, instance: u64, chain: u64, id: ConnId) -> Result<HeldConn, NeedErr> {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let list = active.get_mut(&(instance, chain)).ok_or(NeedErr::Invalid)?;
        let pos = list
            .iter()
            .position(|(cid, _)| *cid == id.0)
            .ok_or(NeedErr::Invalid)?;
        let (_, held) = list.swap_remove(pos);
        if list.is_empty() {
            active.remove(&(instance, chain));
        }
        Ok(held)
    }

    fn restore_active(&self, instance: u64, chain: u64, id: ConnId, held: HeldConn) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active
            .entry((instance, chain))
            .or_default()
            .push((id.0, held));
    }

    fn pop_idle(&self, key: &PoolKey) -> Option<PooledConn> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let bucket = idle.get_mut(key)?;
        while let Some(conn) = bucket.pop() {
            if conn.parked_at.elapsed() < POOL_IDLE_TTL && conn.stream.is_healthy() {
                if bucket.is_empty() {
                    idle.remove(key);
                }
                return Some(conn);
            }
        }
        idle.remove(key);
        None
    }

    fn push_idle(&self, held: HeldConn) {
        if held.inband_pending || !held.stream.is_healthy() {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let total: usize = idle.values().map(Vec::len).sum();
        if total >= MAX_POOLED_TOTAL {
            return;
        }
        let bucket = idle.entry(held.key).or_default();
        if bucket.len() >= MAX_POOLED_PER_KEY {
            return;
        }
        bucket.push(PooledConn {
            id: held.pooled_id,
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
        let port: u16 = port_text
            .and_then(|p| p.parse().ok())
            .filter(|p| *p > 0)
            .ok_or(NeedErr::Invalid)?;
        if host.is_empty() {
            return Err(NeedErr::Invalid);
        }
        let flags = bits | (n.egress << need_flag::EGRESS_SHIFT);
        let endpoint = Endpoint::of(op::OPEN, flags, n.dest).ok_or(NeedErr::Invalid)?;
        let reach = match n.egress {
            egress::OPERATOR_INFRASTRUCTURE => {
                if !policy.frozen.contains(&endpoint) {
                    return Err(NeedErr::Denied);
                }
                Reach::Private
            }
            egress::LOOPBACK_ALLOWED => {
                if !policy.frozen.contains(&endpoint) {
                    return Err(NeedErr::Denied);
                }
                Reach::Loopback
            }
            egress::DEFAULT | egress::PROVIDER if policy.outbound.allow_private => Reach::Private,
            _ => Reach::Public,
        };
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
            TlsMaterials {
                trust: Trust::default(),
                trust_digest: [0u8; 32],
                cert: None,
                cert_digest: [0u8; 32],
            }
        } else {
            resolve_tls_materials(policy, host, trust_h, cert_h)?
        };
        let probe_phase = match n.tls {
            TlsMode::None => TlsPhase::None,
            TlsMode::Required { .. } | TlsMode::Mutual { .. } => TlsPhase::Direct,
            TlsMode::Inband { .. } => TlsPhase::Upgraded,
        };
        let key = PoolKey {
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
        if let Some(pooled) = self.pop_idle(&key) {
            let mut fl = open_flag::REUSED;
            if matches!(n.tls, TlsMode::Inband { .. }) {
                fl |= open_flag::TLS_DONE;
            }
            let held = HeldConn {
                stream: pooled.stream,
                key,
                pooled_id: pooled.id,
                alpn: pooled.alpn,
                inband_pending: false,
            };
            return self.finish_open(cx, held, fl, res);
        }
        let addrs = tokio::time::timeout(budget, judged(host, port, reach))
            .await
            .map_err(|_| NeedErr::Timeout)?
            .map_err(|why| {
                if why.contains("is refused") {
                    NeedErr::Denied
                } else {
                    NeedErr::Unavailable
                }
            })?;
        let mut tcp_opt = None;
        for addr in addrs {
            let left = step_budget(cx, CONNECT_TIMEOUT)?;
            match tokio::time::timeout(left, TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    tcp_opt = Some(tcp);
                    break;
                }
                Ok(Err(_)) => {}
                Err(_) => return Err(NeedErr::Timeout),
            }
        }
        let Some(tcp) = tcp_opt else {
            return Err(NeedErr::Unavailable);
        };
        let (stream, out_alpn, out_flags, inband_pending) = match n.tls {
            TlsMode::None => (ConnStream::Plain(tcp), Box::from(""), 0u64, false),
            TlsMode::Inband { .. } => (ConnStream::Plain(tcp), Box::from(""), 0u64, true),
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
                let fl = if up.resumed {
                    open_flag::TLS_RESUMED
                } else {
                    0
                };
                (ConnStream::Tls(Box::new(up.stream)), up.alpn, fl, false)
            }
        };
        let pooled_id = self.next_pooled.fetch_add(1, Ordering::Relaxed) + 1;
        self.finish_open(
            cx,
            HeldConn {
                stream,
                key,
                pooled_id,
                alpn: out_alpn,
                inband_pending,
            },
            out_flags,
            res,
        )
    }

    fn finish_open(
        &self,
        cx: &Caller<'_>,
        held: HeldConn,
        flags: u64,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let alpn = held.alpn.clone();
        let pooled_id = held.pooled_id;
        let conn_id = self.insert_active(cx.instance, cx.chain, held)?;
        res.set(conn_id.0, flags);
        res.put0(alpn.as_bytes())?;
        res.put1(&pooled_id.to_le_bytes())?;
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
            let key = PoolKey {
                instance: cx.instance,
                dest: Box::from(format!("unix:{path}")),
                sni: Box::from(""),
                alpn: Box::from(""),
                class,
                tls: TlsPhase::None,
                trust_digest: [0u8; 32],
                cert_digest: [0u8; 32],
            };
            if let Some(pooled) = self.pop_idle(&key) {
                let held = HeldConn {
                    stream: pooled.stream,
                    key,
                    pooled_id: pooled.id,
                    alpn: pooled.alpn,
                    inband_pending: false,
                };
                return self.finish_open(cx, held, open_flag::REUSED, res);
            }
            let unix = tokio::time::timeout(budget, UnixStream::connect(path))
                .await
                .map_err(|_| NeedErr::Timeout)?
                .map_err(|_| NeedErr::Unavailable)?;
            let pooled_id = self.next_pooled.fetch_add(1, Ordering::Relaxed) + 1;
            let held = HeldConn {
                stream: ConnStream::Unix(unix),
                key,
                pooled_id,
                alpn: Box::from(""),
                inband_pending: false,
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
        if !held.inband_pending
            || held.key.dest.starts_with("unix:")
            || matches!(tls, TlsMode::None)
        {
            self.restore_active(cx.instance, cx.chain, id, held);
            return Err(NeedErr::Invalid);
        }
        let (host, _) = split_host_port(&held.key.dest).unwrap_or(("", None));
        let (sni, alpn, trust_h, cert_h) = tls_parts(tls);
        let effective_sni = if sni.is_empty() { host } else { sni };
        let mat = match resolve_tls_materials(policy, host, trust_h, cert_h) {
            Ok(m) => m,
            Err(err) => {
                self.restore_active(cx.instance, cx.chain, id, held);
                return Err(err);
            }
        };
        let params_match = effective_sni.eq_ignore_ascii_case(&held.key.sni)
            && alpn == held.key.alpn.as_ref()
            && mat.trust_digest == held.key.trust_digest
            && mat.cert_digest == held.key.cert_digest;
        if !params_match {
            self.restore_active(cx.instance, cx.chain, id, held);
            return Err(NeedErr::Invalid);
        }
        let client = tls::Client::with_opts(&ClientOpts {
            trust: &mat.trust,
            alpn,
            client_cert: mat.cert,
        })
        .map_err(|_| NeedErr::Tls)?;
        let ConnStream::Plain(tcp) = held.stream else {
            self.restore_active(cx.instance, cx.chain, id, held);
            return Err(NeedErr::Invalid);
        };
        let budget = step_budget(cx, CONNECT_TIMEOUT)?;
        let up = tokio::time::timeout(budget, tls::upgrade(&client, effective_sni, tcp))
            .await
            .map_err(|_| NeedErr::Timeout)?
            .map_err(|_| NeedErr::Tls)?;
        let alpn_copy = up.alpn.clone();
        let binding = up.channel_binding;
        let fl = if up.resumed {
            open_flag::TLS_RESUMED
        } else {
            0
        };
        let updated = HeldConn {
            stream: ConnStream::Tls(Box::new(up.stream)),
            key: PoolKey {
                tls: TlsPhase::Upgraded,
                ..held.key
            },
            pooled_id: held.pooled_id,
            alpn: up.alpn,
            inband_pending: false,
        };
        self.restore_active(cx.instance, cx.chain, id, updated);
        res.set(0, fl);
        res.put0(alpn_copy.as_bytes())?;
        res.put1(binding.as_bytes())?;
        Ok(())
    }

    pub(crate) async fn write(
        &self,
        cx: &Caller<'_>,
        id: ConnId,
        bytes: &[u8],
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if cx.chain == 0 {
            return Err(NeedErr::Invalid);
        }
        let budget = step_budget(cx, IO_TIMEOUT)?;
        let mut held = self.take_active(cx.instance, cx.chain, id)?;
        match tokio::time::timeout(budget, held.stream.write_chunk(bytes)).await {
            Ok(Ok(n)) => {
                self.restore_active(cx.instance, cx.chain, id, held);
                res.set(u64::try_from(n).unwrap_or(u64::MAX), 0);
                Ok(())
            }
            Ok(Err(e)) => Err(map_io_err(&e)),
            Err(_) => Err(NeedErr::Timeout),
        }
    }

    pub(crate) async fn read(
        &self,
        cx: &Caller<'_>,
        id: ConnId,
        max: u32,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if cx.chain == 0 {
            return Err(NeedErr::Invalid);
        }
        let budget = step_budget(cx, IO_TIMEOUT)?;
        let mut held = self.take_active(cx.instance, cx.chain, id)?;
        let cap = usize::try_from(max.min(MAX_READ_BYTES)).unwrap_or(usize::MAX);
        let dst = res.spare0(cap);
        if dst.is_empty() && cap > 0 {
            self.restore_active(cx.instance, cx.chain, id, held);
            return Err(NeedErr::Limit);
        }
        match tokio::time::timeout(budget, held.stream.read_chunk(dst)).await {
            Ok(Ok(0)) => {
                self.restore_active(cx.instance, cx.chain, id, held);
                res.set(0, 1);
                Ok(())
            }
            Ok(Ok(n)) => {
                self.restore_active(cx.instance, cx.chain, id, held);
                res.commit0(n);
                res.set(u64::try_from(n).unwrap_or(u64::MAX), 0);
                Ok(())
            }
            Ok(Err(e)) => Err(map_io_err(&e)),
            Err(_) => Err(NeedErr::Timeout),
        }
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

    pub(crate) fn release(&self, cx: &Caller<'_>) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active.remove(&(cx.instance, cx.chain));
    }

    pub(crate) fn retire(&self, instance: u64) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active.retain(|(inst, _), _| *inst != instance);
        drop(active);
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.retain(|key, _| key.instance != instance);
    }
}
