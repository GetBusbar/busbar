// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one NEED driver (RC3-DESIGN §1.1 `needs.rs`): what core does when a plugin chain parks on a NEED (dial,
//! TLS, read, write, fetch, secret, record, directory). The SDK's `Driver` runs the step loop and decodes every
//! NEED; this is only the host's answer to each. The request path raises none: the plane's `request`, `upstream`,
//! `piece` and `end` are sync calls, and core dials the upstream itself through [`dial`]. A CHECK gets
//! [`Host`] (every NEED DENIED); an `open` chain and an outbound auth binding's chains get [`Bound`] ([`Opening`]):
//! its one credential (SECRET), its RECORDs and its FETCHes, over the shared client transport session; every other
//! NEED is DENIED.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

mod conn;

use tokio::net::TcpStream;

use busbar_plugin_sdk::host_side::needs::{
    ConnId, DirNeed, FetchNeed, NeedErr, NeedOut, Needs, OpenNeed, RecordNeed, TlsMode,
};
use busbar_plugin_sdk::host_side::Caller;
use busbar_plugin_sdk::net::{self, IpNet};
use busbar_plugin_sdk::records::{tag as g, Records as Pieces, Reply, U32Rec, U64Rec, Writer as _};
use busbar_plugin_sdk::secure::SecureVec;

use crate::carriers::{DialError, Upstream};
use crate::egress::{admitted_with_consent, Accept, Endpoint, Reach};
use crate::kinds::{Event, Transport};
use crate::tls::{Outbound, Trust};

/// The host's NEED answers.
#[derive(Clone, Copy, Debug, Default)]
pub struct Host;

macro_rules! deny_need {
    ($($f:ident($($t:ty),*)),* $(,)?) => {
        $(async fn $f(&self, $(_: $t),*) -> Result<(), NeedErr> { Err(NeedErr::Denied) })*
    };
}

impl Needs for Host {
    deny_need!(
        open(&Caller<'_>, OpenNeed<'_>, &mut NeedOut<'_>),
        starttls(&Caller<'_>, ConnId, TlsMode<'_>, &mut NeedOut<'_>),
        write(&Caller<'_>, ConnId, &[u8], &mut NeedOut<'_>),
        read(&Caller<'_>, ConnId, u32, &mut NeedOut<'_>),
        directory(&Caller<'_>, DirNeed<'_>, &mut NeedOut<'_>),
        fetch(&Caller<'_>, FetchNeed<'_>, &mut NeedOut<'_>),
        secret(&Caller<'_>, u32, &mut NeedOut<'_>),
        record(&Caller<'_>, RecordNeed<'_>, &mut NeedOut<'_>),
    );
    async fn close(&self, _: &Caller<'_>, _: ConnId, _: bool) {}
    fn release(&self, _: &Caller<'_>) {}
}

type BlockedHosts = (Vec<String>, Vec<IpAddr>);

static EXTRA_BLOCKED: RwLock<BlockedHosts> = RwLock::new((Vec::new(), Vec::new()));

thread_local! {
    static CANDIDATE_BLOCKED: std::cell::RefCell<Option<Arc<BlockedHosts>>> =
        const { std::cell::RefCell::new(None) };
}

fn parse_blocked_ip(raw: &str) -> Option<IpAddr> {
    raw.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .ok()
        .or_else(|| net::judged_host(raw).ok().and_then(|n| net::host_ip(&n)))
}

fn compile_blocked_hosts(hosts: Vec<String>) -> BlockedHosts {
    let (mut names, mut ips) = (Vec::new(), Vec::new());
    for h in hosts {
        if let Some(ip) = parse_blocked_ip(&h) {
            if let IpAddr::V6(v6) = ip {
                ips.extend(net::embedded_ipv4(&v6).map(IpAddr::V4));
            }
            ips.push(ip);
        } else if let Ok(n) = net::judged_host(&h) {
            names.push(n);
        }
    }
    (names, ips)
}

pub(crate) fn snapshot_candidate_blocked() -> Option<Arc<BlockedHosts>> {
    CANDIDATE_BLOCKED.with(|c| c.borrow().clone())
}

pub(crate) fn with_candidate_arc<T>(cand: Option<Arc<BlockedHosts>>, f: impl FnOnce() -> T) -> T {
    struct Guard(Option<Arc<BlockedHosts>>);
    impl Drop for Guard {
        fn drop(&mut self) {
            CANDIDATE_BLOCKED.with(|c| *c.borrow_mut() = self.0.take());
        }
    }
    let _g = Guard(CANDIDATE_BLOCKED.with(|c| std::mem::replace(&mut *c.borrow_mut(), cand)));
    f()
}

/// Runs `f` on the current thread with `hosts` overriding `EXTRA_BLOCKED` for candidate validation.
pub fn with_candidate_blocked_hosts<T>(hosts: Vec<String>, f: impl FnOnce() -> T) -> T {
    with_candidate_arc(Some(Arc::new(compile_blocked_hosts(hosts))), f)
}

/// Installs operator-configured `security.blocked_metadata_hosts` into the process-wide egress guard.
pub fn set_blocked_metadata_hosts(hosts: Vec<String>) {
    *EXTRA_BLOCKED
        .write()
        .unwrap_or_else(PoisonError::into_inner) = compile_blocked_hosts(hosts);
}

fn read_blocked<R>(f: impl FnOnce(&BlockedHosts) -> R) -> R {
    match snapshot_candidate_blocked() {
        Some(cand) => f(&cand),
        None => f(&EXTRA_BLOCKED.read().unwrap_or_else(PoisonError::into_inner)),
    }
}

fn is_extra_blocked_ip(ip: IpAddr) -> bool {
    read_blocked(|(_, ips)| {
        ips.contains(&ip)
            || matches!(ip, IpAddr::V6(v6) if !v6.is_loopback() && net::embedded_ipv4(&v6).is_some_and(|v4| ips.contains(&IpAddr::V4(v4))))
    })
}

/// Whether `host` matches an operator-added `security.blocked_metadata_hosts` entry.
pub(crate) fn is_extra_blocked(host: &str) -> bool {
    if let Some(ip) = parse_blocked_ip(host) {
        return is_extra_blocked_ip(ip);
    }
    net::judged_host(host).is_ok_and(|n| read_blocked(|(names, _)| names.contains(&n)))
}

/// Why the guard refuses a metadata destination, and a private one its reach does not admit.
const METADATA: &str = "it is a cloud metadata address";
const PRIVATE: &str = "it is a private address the operator did not write";

fn refused_address(ip: IpAddr, reach: Reach) -> Option<&'static str> {
    let read = match ip {
        IpAddr::V6(v6) if !v6.is_loopback() => net::embedded_ipv4(&v6).map_or(ip, IpAddr::V4),
        _ => ip,
    };
    if read.is_unspecified() || read.is_multicast() || read == IpAddr::V4(Ipv4Addr::BROADCAST) {
        return Some("it is not an address to dial");
    }
    if matches!(read, IpAddr::V6(v6) if net::is_link_local_v6(&v6))
        || net::ip_is_cloud_metadata(&ip)
        || is_extra_blocked_ip(ip)
    {
        return Some(METADATA);
    }
    let ok = match reach {
        Reach::Private => true,
        Reach::Loopback => net::ip_may_be_loopback(ip),
        Reach::Public => false,
    };
    (!ok && net::ip_is_internal(&ip)).then_some(PRIVATE)
}

const EXTRA_METADATA_HOSTS: &[&str] = &[
    "metadata",
    "metadata.goog",
    "metadata.azure.com",
    "metadata.azure.internal",
];

fn refused_name(host: &str, reach: Reach) -> Option<&'static str> {
    if host.contains('%') {
        return Some("IPv6 zone identifiers are refused");
    }
    let Ok(name) = net::judged_host(host) else {
        return Some("it names no host the guard can read");
    };
    if net::METADATA_HOSTS.contains(&name.as_str())
        || EXTRA_METADATA_HOSTS
            .iter()
            .any(|m| name.eq_ignore_ascii_case(m))
        || is_extra_blocked(&name)
    {
        return Some(METADATA);
    }
    let literal = net::host_ip(&name);
    if net::is_alternate_ipv4_encoding(&name) && !(reach == Reach::Loopback && literal.is_some()) {
        return Some("it is an alternate IPv4 encoding; write the address in dotted-quad form");
    }
    match literal {
        Some(ip) => refused_address(ip, reach),
        None => (reach == Reach::Public && net::host_may_be_loopback(&name)).then_some(PRIVATE),
    }
}

/// Dials `host:port` over TCP: the name is judged, resolved, and the first judged address that answers is the
/// connection. A configured provider may be on a private address or loopback (rc1 lifts a configured destination
/// to operator infrastructure).
pub async fn dial(host: &str, port: u16) -> Result<TcpStream, String> {
    judged_dial(host, port, Reach::Private).await
}

/// The addresses `host:port` may be dialled at under `reach`, as rc1's guard judges them: the name before
/// resolution ([`refused_name`]), then every resolved address ([`refused_address`]), one refused refusing the
/// destination.
async fn judged(host: &str, port: u16, reach: Reach) -> Result<Vec<SocketAddr>, String> {
    let refused = |why: &str| Err(format!("egress to {host} is refused: {why}"));
    if let Some(why) = refused_name(host, reach) {
        return refused(why);
    }
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return match refused_address(ip, reach) {
            Some(why) => refused(why),
            None => Ok(vec![SocketAddr::new(ip, port)]),
        };
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .collect();
    if resolved.is_empty() {
        return Err(format!("{host} resolves to no address"));
    }
    match resolved
        .iter()
        .find_map(|addr| refused_address(addr.ip(), reach))
    {
        Some(why) => refused(why),
        None => Ok(resolved),
    }
}

/// [`dial`] under `reach`: the name is judged before resolution and every resolved address after it.
pub(crate) async fn judged_dial(host: &str, port: u16, reach: Reach) -> Result<TcpStream, String> {
    let addrs = judged(host, port, reach).await?;
    let mut why = format!("{host} resolves to no address");
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Err(e) => why = format!("cannot connect to {addr}: {e}"),
        }
    }
    Err(why)
}

/// The SECRET handle of a bound instance's one credential (its config's `{"$secret": 1}`).
pub const CREDENTIAL: u32 = 1;
/// The default body cap for a FETCH answer when `max_body == 0` (1 MiB).
const FETCH_BODY_MAX: u64 = 1 << 20;
/// Hard ceiling for an explicit `max_body` (128 MiB, matching `plugins.fetch` tarball cap).
const FETCH_BODY_CAP: u64 = 128 << 20;
/// A FETCH's own deadline, within the chain's.
const FETCH_DEADLINE: Duration = Duration::from_secs(30);

/// The NEED answers of one instance's chains (its `open`, and an outbound binding's `auth.<provider>-outbound` mints):
/// its one credential (SECRET [`CREDENTIAL`], to that instance only; wiped when the binding drops), its RECORDs, and
/// the FETCHes it makes over the shared client transport session: `https` only, the name and every address judged
/// by the guard every dial asks, a private address only as rc1 admits it (a private-reach class to an endpoint its
/// CHECK froze;
/// [`crate::egress`]), verified against the outbound store's trust for the host, within the chain's deadline.
/// Everything else is DENIED.
pub struct Bound {
    transport: Arc<Transport>,
    outbound: Arc<Outbound>,
    /// The instance name it answers; any other caller is DENIED.
    name: Box<str>,
    secrets: Vec<SecureVec>,
    /// The endpoints its CHECK froze: a private-reach FETCH or OPEN reaches only these.
    frozen: Box<[Endpoint]>,
    /// Core's plugin records its RECORD NEEDs reach (`None`: no store is open; DENIED).
    records: Option<Arc<dyn Records>>,
    /// Core's IAM provisioning directory for DIRECTORY NEEDs (`None`: DENIED).
    directory: Option<Arc<dyn Directory>>,
    /// The operator's transport acceptance for this binding (empty: verified TLS only).
    accept: Accept,
    /// Shared active-connection table and idle reuse cache for OPEN / STARTTLS / WRITE / READ / CLOSE.
    conns: Arc<conn::ConnCache>,
    /// Operator trust-anchor handles (`{"$trust": n}`) bound for this instance.
    trust_handles: Arc<HashMap<u32, Trust>>,
    /// Operator client-certificate handles (`{"$cert": n}`) bound for this instance.
    cert_handles: Arc<HashMap<u32, SecureVec>>,
    /// Operator-approved Unix socket paths bound for this instance.
    unix_paths: Arc<[Box<str>]>,
    /// Operator-configured `private_reach` consent list for this instance.
    private_reach: Arc<[String]>,
    /// Where a refused private-address dial (`egress.dial_refused`) is audited.
    dial_audit: Arc<std::sync::OnceLock<DialAudit>>,
    dial_audited: Audited,
}

impl Bound {
    /// This binding answering its RECORD NEEDs through `records`.
    #[must_use]
    pub fn recording(mut self, records: Option<Arc<dyn Records>>) -> Self {
        self.records = records;
        self
    }

    /// This binding answering its DIRECTORY NEEDs through `directory`.
    #[must_use]
    pub fn directing(mut self, directory: Option<Arc<dyn Directory>>) -> Self {
        self.directory = directory;
        self
    }

    /// This binding judging its FETCH and OPEN NEEDs under `accept`.
    #[must_use]
    pub fn accepting(mut self, accept: Accept) -> Self {
        self.accept = accept;
        self
    }

    /// This binding answering `$trust`, `$cert`, and Unix socket handles.
    #[must_use]
    pub fn handles(
        mut self,
        trust_handles: Arc<HashMap<u32, Trust>>,
        cert_handles: Arc<HashMap<u32, SecureVec>>,
        unix_paths: Arc<[Box<str>]>,
    ) -> Self {
        self.trust_handles = trust_handles;
        self.cert_handles = cert_handles;
        self.unix_paths = unix_paths;
        self
    }

    fn open_policy(&self) -> conn::OpenPolicy<'_> {
        conn::OpenPolicy {
            outbound: &self.outbound,
            frozen: &self.frozen,
            accept: self.accept,
            trust_handles: &self.trust_handles,
            cert_handles: &self.cert_handles,
            unix_paths: &self.unix_paths,
        }
    }
}

/// Core's IAM Provisioning Directory (IF §12.29) behind DIRECTORY NEEDs; implemented by `busbar-engine::directory`.
pub trait Directory: Send + Sync {
    fn apply<'a, 'b>(
        &'a self,
        cx: &'a Caller<'_>,
        need: DirNeed<'a>,
        res: &'a mut NeedOut<'b>,
    ) -> Answer<'a, ()>;
}

type NeedRes = Result<(), NeedErr>;

/// Core's hook child-dispatch handler (`op::CHILD`, DESIGN-REFINE §23); implemented by `busbar-engine::hooks`.
pub trait ChildDispatch: Send + Sync {
    fn dispatch<'a>(&'a self, cx: &'a Caller<'_>, payload: &'a [u8]) -> Answer<'a, (u16, Vec<u8>)>;
}

/// Delegates all NEEDs to [`Bound`] while answering `op::CHILD` through a per-call [`ChildDispatch`].
pub struct WithChild {
    pub inner: Arc<Bound>,
    pub child: Option<Arc<dyn ChildDispatch>>,
}

impl Needs for WithChild {
    fn retire(&self, instance: u64) {
        self.inner.retire(instance);
    }
    async fn open(&self, x: &Caller<'_>, n: OpenNeed<'_>, r: &mut NeedOut<'_>) -> NeedRes {
        self.inner.open(x, n, r).await
    }
    async fn starttls(
        &self,
        x: &Caller<'_>,
        c: ConnId,
        t: TlsMode<'_>,
        r: &mut NeedOut<'_>,
    ) -> NeedRes {
        self.inner.starttls(x, c, t, r).await
    }
    async fn write(&self, x: &Caller<'_>, c: ConnId, b: &[u8], r: &mut NeedOut<'_>) -> NeedRes {
        self.inner.write(x, c, b, r).await
    }
    async fn read(&self, x: &Caller<'_>, c: ConnId, m: u32, r: &mut NeedOut<'_>) -> NeedRes {
        self.inner.read(x, c, m, r).await
    }
    async fn close(&self, x: &Caller<'_>, c: ConnId, reusable: bool) {
        self.inner.close(x, c, reusable).await;
    }
    async fn directory(&self, x: &Caller<'_>, n: DirNeed<'_>, r: &mut NeedOut<'_>) -> NeedRes {
        self.inner.directory(x, n, r).await
    }
    fn release(&self, x: &Caller<'_>) {
        self.inner.release(x);
    }
    async fn fetch(&self, x: &Caller<'_>, n: FetchNeed<'_>, r: &mut NeedOut<'_>) -> NeedRes {
        self.inner.fetch(x, n, r).await
    }
    async fn secret(&self, x: &Caller<'_>, h: u32, r: &mut NeedOut<'_>) -> NeedRes {
        self.inner.secret(x, h, r).await
    }
    async fn record(&self, x: &Caller<'_>, n: RecordNeed<'_>, r: &mut NeedOut<'_>) -> NeedRes {
        self.inner.record(x, n, r).await
    }
    async fn child(&self, x: &Caller<'_>, p: &[u8], r: &mut NeedOut<'_>) -> NeedRes {
        let (Some(child), true) = (self.child.as_deref(), *x.name == *self.inner.name) else {
            return Err(NeedErr::Denied);
        };
        let (status, body) = child.dispatch(x, p).await?;
        r.set(u64::from(status), 0);
        r.put0(&body)
    }
}

/// A boxed answer of [`Records`].
pub type Answer<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, NeedErr>> + Send + 'a>>;

/// Core's plugin records (IF §12.5) as a chain's RECORD NEEDs reach them: the records of the plugin stamped `plugin`,
/// instance `name`, its own scope (rc1's plugin records over the store; the engine supplies them).
pub trait Records: Send + Sync {
    /// The live record at `key`; `sealed` reads a sealed one (a plain read of a sealed record, or the reverse, is
    /// INVALID).
    fn get<'a>(
        &'a self,
        plugin: &'a str,
        name: &'a str,
        key: &'a [u8],
        sealed: bool,
    ) -> Answer<'a, Option<SecureVec>>;
    /// Writes `value` at `key` for `ttl_s` seconds (0: no expiry), sealed when `sealed`.
    fn put<'a>(
        &'a self,
        plugin: &'a str,
        name: &'a str,
        key: &'a [u8],
        value: &'a [u8],
        ttl_s: u64,
        sealed: bool,
    ) -> Answer<'a, ()>;
    /// Deletes the record at `key`.
    fn delete<'a>(&'a self, plugin: &'a str, name: &'a str, key: &'a [u8]) -> Answer<'a, ()>;
    /// Writes `value` at `key` only when no live record is there: whether it won.
    fn claim<'a>(
        &'a self,
        plugin: &'a str,
        name: &'a str,
        key: &'a [u8],
        value: &'a [u8],
        ttl_s: u64,
        sealed: bool,
    ) -> Answer<'a, bool>;
    /// The live plain records under `prefix`, at most `limit`, in key order.
    fn list<'a>(
        &'a self,
        plugin: &'a str,
        name: &'a str,
        prefix: &'a [u8],
        limit: u32,
    ) -> Answer<'a, Vec<(Vec<u8>, Vec<u8>)>>;
    /// One atomic commit of a COMMIT's nested records: applied, or the index of the first op that did not hold.
    fn commit<'a>(
        &'a self,
        plugin: &'a str,
        name: &'a str,
        raw: &'a [u8],
    ) -> Answer<'a, (bool, u32)>;
}

/// The most bytes a proxy's CONNECT answer head may take.
const CONNECT_HEAD_MAX: usize = 8 * 1024;

/// The HTTP proxy an `https` FETCH to `host` goes through (`HTTPS_PROXY`/`https_proxy`, unless `NO_PROXY`/
/// `no_proxy` exempts the host): its host, port and `Proxy-Authorization` value. `Err` for a proxy setting that
/// does not parse (no FETCH is sent then, never around it).
fn proxy_for(host: &str) -> Result<Option<(String, u16, Option<String>)>, ()> {
    let env = |upper: &str, lower: &str| {
        std::env::var(upper)
            .ok()
            .or_else(|| std::env::var(lower).ok())
            .filter(|v| !v.trim().is_empty())
    };
    let Some(url) = env("HTTPS_PROXY", "https_proxy") else {
        return Ok(None);
    };
    if exempt(&env("NO_PROXY", "no_proxy").unwrap_or_default(), host) {
        return Ok(None);
    }
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        Some(_) => return Err(()),
        None => url,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    let (name, port) = split_host_port(hostport).ok_or(())?;
    let port: u16 = port.map_or(Ok(80), str::parse).map_err(|_| ())?;
    if name.is_empty() {
        return Err(());
    }
    let auth = userinfo.map(|userinfo| {
        let decoded = busbar_plugin_sdk::codec::percent_decode_lossy(userinfo.as_bytes(), false);
        format!(
            "Basic {}",
            busbar_plugin_sdk::codec::base64_encode(&decoded)
        )
    });
    Ok(Some((name.to_owned(), port, auth)))
}

/// Whether a `NO_PROXY` list exempts `host`: `*`, the host itself, a domain it is under (`example.com` or
/// `.example.com`), or an IP address or CIDR block holding it.
fn exempt(list: &str, host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ip = host.parse::<IpAddr>().ok();
    list.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .any(|entry| {
            if entry == "*" {
                return true;
            }
            if let (Some(ip), Some((net, bits))) = (ip, entry.split_once('/')) {
                let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u8>()) else {
                    return false;
                };
                let same = ip.is_ipv4() == net.is_ipv4() && bits <= IpNet::full(ip);
                return same && IpNet::masked(ip, bits) == IpNet::masked(net, bits);
            }
            let entry = entry.trim_start_matches('[').trim_end_matches(']');
            let domain = entry.trim_start_matches('.');
            host.eq_ignore_ascii_case(domain)
                || (host.len() > domain.len()
                    && host
                        .get(host.len() - domain.len() - 1..)
                        .and_then(|tail| tail.strip_prefix('.'))
                        .is_some_and(|tail| tail.eq_ignore_ascii_case(domain)))
        })
}

/// A CONNECT tunnel to `host:port` through the proxy: the proxy dialled (its name judged; it is the operator's),
/// the CONNECT sent, its answer head read and judged 2xx.
async fn tunnel(
    (name, at, auth): &(String, u16, Option<String>),
    host: &str,
    port: u16,
) -> Result<TcpStream, NeedErr> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut socket = judged_dial(name, *at, Reach::Private)
        .await
        .map_err(|_| NeedErr::Unavailable)?;
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut ask = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = auth {
        ask.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    ask.push_str("\r\n");
    socket
        .write_all(ask.as_bytes())
        .await
        .map_err(|_| NeedErr::Unavailable)?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= CONNECT_HEAD_MAX {
            return Err(NeedErr::Unavailable);
        }
        let n = socket
            .read(&mut byte)
            .await
            .map_err(|_| NeedErr::Unavailable)?;
        if n == 0 {
            return Err(NeedErr::Unavailable);
        }
        head.extend_from_slice(&byte);
    }
    let status = head
        .split(|b| *b == b' ')
        .nth(1)
        .and_then(|code| std::str::from_utf8(code).ok())
        .and_then(|code| code.parse::<u16>().ok());
    match status {
        Some(200..=299) => Ok(socket),
        _ => Err(NeedErr::Unavailable),
    }
}

/// `host`, `host:port`, `[v6]` or `[v6]:port` split into its host (brackets off) and its port text, as written;
/// `None` for a bracket that does not close.
fn split_host_port(hostport: &str) -> Option<(&str, Option<&str>)> {
    if let Some(v6) = hostport.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        return Some((host, port));
    }
    Some(
        hostport
            .rsplit_once(':')
            .map_or((hostport, None), |(h, p)| (h, Some(p))),
    )
}

/// An `https://` (or `http://` when `plaintext` is true) URL's `(is_https, host, port, authority, target)`.
fn parse_fetch_url(url: &str, plaintext: bool) -> Option<(bool, &str, u16, &str, String)> {
    let (is_https, rest) = if url
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        (true, url.get(8..)?)
    } else if plaintext
        && url
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        (false, url.get(7..)?)
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return None;
    }
    let (host, port) = split_host_port(authority)?;
    let default_port = if is_https { 443 } else { 80 };
    let port = match port {
        Some(port) => port.parse().ok()?,
        None => default_port,
    };
    let tail = tail.split('#').next().unwrap_or_default();
    let target = match tail.chars().next() {
        Some('/') => tail.to_owned(),
        _ => format!("/{tail}"),
    };
    (!host.is_empty()).then_some((is_https, host, port, authority, target))
}

/// One outbound HTTPS (or explicitly accepted loopback HTTP) request core makes for a plugin (a FETCH NEED) or for itself.
pub struct Fetch<'f> {
    pub method: &'f str,
    pub url: &'f str,
    /// PAIR records.
    pub headers: Pieces<'f>,
    pub body: &'f [u8],
    /// The most body bytes taken (0: [`FETCH_BODY_MAX`]); a longer body is LIMIT.
    pub max_body: u64,
    /// Stop at the answer's head.
    pub status_only: bool,
    /// How far the destination may reach (rc1's class it is judged under).
    pub reach: Reach,
    /// Whether plaintext `http://` is accepted for this fetch (under `insecure_transport: { accept: plaintext }`).
    pub plaintext: bool,
}

/// A FETCH's answer: its status, its fields (names lowercase) and its body, wiped on drop.
pub struct Fetched {
    pub status: u16,
    pub fields: Vec<(String, SecureVec)>,
    pub body: SecureVec,
}

/// One FETCH over the shared client transport session: `https` only; the destination judged by name and every
/// address (a private one only where its reach admits it), reached directly or through the operator's
// `HTTPS_PROXY` (its `NO_PROXY` exemptions), TLS end to end with the destination under the outbound store's
/// trust for its host.
pub async fn fetch(
    transport: &Transport,
    outbound: &Outbound,
    f: Fetch<'_>,
) -> Result<Fetched, NeedErr> {
    fetch_with(transport, outbound, None, f).await
}

async fn fetch_with(
    transport: &Transport,
    outbound: &Outbound,
    trust_override: Option<&Trust>,
    f: Fetch<'_>,
) -> Result<Fetched, NeedErr> {
    let (is_https, host, port, authority, target) =
        parse_fetch_url(f.url, f.plaintext).ok_or(NeedErr::Denied)?;
    if refused_name(host, f.reach).is_some() {
        return Err(NeedErr::Denied);
    }
    let dialled = if is_https {
        let trust = match trust_override {
            Some(t) => t.clone(),
            None => outbound.trust(host),
        };
        let client = crate::tls::Client::new(&trust).map_err(|_| NeedErr::Tls)?;
        let proxy = proxy_for(host).map_err(|()| NeedErr::Unavailable)?;
        match &proxy {
            // Through the operator's proxy: the destination is judged here as a direct dial judges it (name, then
            // every address), then reached only through the tunnel.
            Some(hop) => {
                let resolved = judged(host, port, f.reach)
                    .await
                    .map_err(|_| NeedErr::Denied)?;
                let pinned = resolved.first().ok_or(NeedErr::Denied)?.ip().to_string();
                let socket = tunnel(hop, &pinned, port).await?;
                Upstream::over(transport, host, socket, Some(&client), None).await
            }
            None => {
                Upstream::dial_judged(transport, host, port, Some(&client), f.reach, None).await
            }
        }
    } else {
        Upstream::dial_judged(transport, host, port, None, f.reach, None).await
    };
    let mut up = dialled.map_err(|e| match e {
        DialError::Untrusted(_) => NeedErr::Tls,
        DialError::Unreachable(why) if why.contains("is refused") => NeedErr::Denied,
        DialError::Unreachable(_) => NeedErr::Unavailable,
    })?;
    let mut head = Reply::new();
    let scheme = if is_https { "https" } else { "http" };
    let mut put = head
        .put_text(g::H_METHOD, f.method)
        .and_then(|()| head.put_text(g::H_PATH, &target))
        .and_then(|()| head.put_text(g::H_AUTHORITY, authority))
        .and_then(|()| head.put_text(g::H_SCHEME, scheme));
    for rec in f.headers.flatten().filter(|rec| rec.tag == g::PAIR) {
        let (name, value) = rec.pair().map_err(|_| NeedErr::Invalid)?;
        put = put.and_then(|()| head.put_pair(g::PAIR, name, value));
    }
    if !f.body.is_empty() {
        let value = u64::try_from(f.body.len()).unwrap_or(u64::MAX);
        put = put.and_then(|()| head.put_pod(g::H_BODY_LEN, &U64Rec { value }));
    }
    put.map_err(|_| NeedErr::Limit)?;
    up.send(head.as_bytes(), f.body)
        .await
        .map_err(|_| NeedErr::Unavailable)?;
    let max = match f.max_body {
        0 => FETCH_BODY_MAX,
        max => max.min(FETCH_BODY_CAP),
    };
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let (mut status, mut fields, mut body) = (0u32, Vec::new(), SecureVec::default());
    let (mut over, status_only) = (false, f.status_only);
    loop {
        let more = up
            .read(&mut |event: Event<'_>| match event {
                Event::Head { head, .. } => {
                    for rec in head.flatten() {
                        if rec.tag == g::H_STATUS {
                            status = rec.pod::<U32Rec>().map_or(0, |s| s.value);
                        } else if rec.tag == g::PAIR {
                            if let Ok((name, value)) = rec.pair() {
                                fields.push((name.to_ascii_lowercase(), SecureVec::from(value)));
                            }
                        }
                    }
                }
                Event::Body { bytes, .. } if !status_only => {
                    if body.len() + bytes.len() > max {
                        over = true;
                    } else {
                        body.extend_from_slice(bytes);
                    }
                }
                _ => {}
            })
            .await
            .map_err(|_| NeedErr::Unavailable)?;
        if over {
            return Err(NeedErr::Limit);
        }
        if !more || (status_only && status != 0) {
            break;
        }
    }
    let status = u16::try_from(status)
        .ok()
        .filter(|s| *s != 0)
        .ok_or(NeedErr::Unavailable)?;
    Ok(Fetched {
        status,
        fields,
        body,
    })
}

impl Bound {
    async fn fetched(&self, n: FetchNeed<'_>, res: &mut NeedOut<'_>) -> Result<(), NeedErr> {
        if n.cert.is_some_and(|c| c != 0) {
            return Err(NeedErr::Denied);
        }
        let trust_override = (n.trust != 0)
            .then(|| self.trust_handles.get(&n.trust).ok_or(NeedErr::Denied))
            .transpose()?;
        let plaintext = self.accept.0 & Accept::PLAINTEXT != 0;
        let (_, host, _, _, _) = parse_fetch_url(n.url, plaintext).ok_or(NeedErr::Denied)?;
        // rc1's admission: the class the plugin states, a private-reach one to a frozen endpoint only;
        // `outbound.block_private_addresses: false` admits private/loopback destinations for provider egress.
        let reach = effective_reach(
            admitted_with_consent(
                &self.frozen,
                n.url,
                n.egress,
                plaintext,
                &self.private_reach,
            )
            .ok_or(NeedErr::Denied)?,
            self.outbound.allow_private,
            n.egress,
        );
        let asked = Fetch {
            method: n.method,
            url: n.url,
            headers: n.headers,
            body: n.body,
            max_body: n.max_body,
            status_only: n.status_only,
            reach,
            plaintext,
        };
        let fetched = fetch_with(&self.transport, &self.outbound, trust_override, asked)
            .await
            .inspect_err(|e| {
                if matches!(e, NeedErr::Denied) {
                    let why = if refused_name(host, reach) == Some(METADATA) {
                        "metadata"
                    } else {
                        "internal"
                    };
                    self.audit_dial_refusal(host, why);
                }
            })?;
        res.set(u64::from(fetched.status), 0);
        res.put0(&fetched.body)?;
        for (name, value) in &fetched.fields {
            res.pair1(name, value)?;
        }
        Ok(())
    }

    fn audit_dial_refusal(&self, host: &str, reason: &str) {
        let Some(audit) = self.dial_audit.get() else {
            return;
        };
        let mut audited = self
            .dial_audited
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        match audited.iter_mut().find(|(h, _)| &**h == host) {
            Some((_, at)) if now.saturating_duration_since(*at) < AUDIT_WINDOW => return,
            Some((_, at)) => *at = now,
            None => {
                if audited.len() == AUDIT_REMEMBERED {
                    audited.remove(0);
                }
                audited.push((host.into(), now));
            }
        }
        drop(audited);
        audit(host, reason);
    }
}

impl Needs for Bound {
    fn retire(&self, instance: u64) {
        self.conns.retire(instance);
    }

    async fn open(
        &self,
        cx: &Caller<'_>,
        n: OpenNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if *cx.name != *self.name {
            return Err(NeedErr::Denied);
        }
        let policy = self.open_policy();
        self.conns.open(cx, n, &policy, res).await
    }

    async fn starttls(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        tls: TlsMode<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if *cx.name != *self.name {
            return Err(NeedErr::Denied);
        }
        let policy = self.open_policy();
        self.conns.starttls(cx, c, tls, &policy, res).await
    }

    async fn write(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        bytes: &[u8],
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if *cx.name != *self.name {
            return Err(NeedErr::Denied);
        }
        self.conns.write(cx, c, bytes, res).await
    }

    async fn read(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        max: u32,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if *cx.name != *self.name {
            return Err(NeedErr::Denied);
        }
        self.conns.read(cx, c, max, res).await
    }

    async fn close(&self, cx: &Caller<'_>, c: ConnId, reusable: bool) {
        if *cx.name != *self.name {
            return;
        }
        self.conns.close(cx, c, reusable);
    }

    async fn directory(
        &self,
        cx: &Caller<'_>,
        n: DirNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if *cx.name != *self.name {
            return Err(NeedErr::Denied);
        }
        match &self.directory {
            Some(dir) => dir.apply(cx, n, res).await,
            None => Err(NeedErr::Denied),
        }
    }

    fn release(&self, cx: &Caller<'_>) {
        self.conns.release(cx);
    }

    async fn fetch(
        &self,
        cx: &Caller<'_>,
        n: FetchNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        if *cx.name != *self.name || cx.chain == 0 {
            return Err(NeedErr::Denied);
        }
        let left = cx
            .deadline
            .saturating_duration_since(Instant::now())
            .min(FETCH_DEADLINE);
        match tokio::time::timeout(left, self.fetched(n, res)).await {
            Ok(done) => done,
            Err(_) => Err(NeedErr::Timeout),
        }
    }

    async fn secret(
        &self,
        cx: &Caller<'_>,
        handle: u32,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let idx = usize::try_from(handle).ok().and_then(|h| h.checked_sub(1));
        match idx.and_then(|i| self.secrets.get(i)) {
            Some(value) if *cx.name == *self.name => res.put0(value),
            _ => Err(NeedErr::Denied),
        }
    }

    async fn record(
        &self,
        cx: &Caller<'_>,
        n: RecordNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let (Some(records), true) = (&self.records, *cx.name == *self.name) else {
            return Err(NeedErr::Denied);
        };
        let (plugin, name) = (cx.plugin, cx.name);
        let got = match n {
            RecordNeed::Get(key) => Some(records.get(plugin, name, key, false).await?),
            RecordNeed::GetSealed(key) => Some(records.get(plugin, name, key, true).await?),
            RecordNeed::Put(key, value, ttl) => {
                records.put(plugin, name, key, value, ttl, false).await?;
                None
            }
            RecordNeed::PutSealed(key, value, ttl) => {
                records.put(plugin, name, key, value, ttl, true).await?;
                None
            }
            RecordNeed::Del(key) => {
                records.delete(plugin, name, key).await?;
                None
            }
            RecordNeed::Claim(key, value, ttl) => {
                let won = records.claim(plugin, name, key, value, ttl, false).await?;
                res.set(u64::from(won), 0);
                None
            }
            RecordNeed::ClaimSealed(key, value, ttl) => {
                let won = records.claim(plugin, name, key, value, ttl, true).await?;
                res.set(u64::from(won), 0);
                None
            }
            RecordNeed::List(prefix, limit) => {
                // rc1's `max_list`.
                let hits = records.list(plugin, name, prefix, limit.min(1_000)).await?;
                for (key, value) in &hits {
                    res.pair0(key, value)?;
                }
                res.set(u64::try_from(hits.len()).unwrap_or(u64::MAX), 0);
                None
            }
            RecordNeed::Commit(recs) => {
                let (applied, failed) = records.commit(plugin, name, recs.rest()).await?;
                let commit = busbar_plugin_sdk::records::commit::APPLIED;
                let conflict = busbar_plugin_sdk::records::commit::CONFLICT;
                res.set(
                    u64::from(if applied { commit } else { conflict }),
                    u64::from(failed),
                );
                None
            }
        };
        match got {
            Some(Some(value)) => {
                res.set(1, 0);
                res.put0(&value)
            }
            Some(None) | None => Ok(()),
        }
    }
}

/// When each instance last had a refused private-reach check audited (rc1's per-instance window).
type Audited = Arc<std::sync::Mutex<Vec<(Box<str>, Instant)>>>;

/// What an `open` chain's NEEDs are answered with (rc1 answers them as any chain's): the client transport its
/// FETCHes ride, the outbound store's trust, core's plugin records, and the instance's one credential when it holds
/// one. Boot opens them before any auth instance or plane and hands them to each open ([`Image::open`]); an apply
/// or reload hands on the same ones.
///
/// [`Image::open`]: crate::Image::open
#[derive(Clone)]
pub struct Opening {
    transport: Arc<Transport>,
    outbound: Arc<Outbound>,
    records: Option<Arc<dyn Records>>,
    directory: Option<Arc<dyn Directory>>,
    conns: Arc<conn::ConnCache>,
    pub(crate) secrets: Vec<SecureVec>,
    pub(crate) trust_handles: HashMap<u32, Trust>,
    pub(crate) private_reach: Vec<String>,
    /// Where a refused private-reach check (BUSBAR-3164) is audited, once the node holds a ledger, and when each
    /// instance last was (rc1's per-instance window).
    audit: Arc<std::sync::OnceLock<ReachAudit>>,
    audited: Audited,
    /// Where a refused private-address dial (`egress.dial_refused`) is audited.
    dial_audit: Arc<std::sync::OnceLock<DialAudit>>,
    dial_audited: Audited,
}

/// The audit of a refused private-reach check: (instance, module), both as configured.
pub type ReachAudit = Box<dyn Fn(&str, &str) + Send + Sync>;

/// The audit of a refused egress dial (`egress.dial_refused`): (host, reason).
pub type DialAudit = Box<dyn Fn(&str, &str) + Send + Sync>;

/// How often one instance's private-reach refusal reaches the audit (rc1's `AUDIT_WINDOW`).
const AUDIT_WINDOW: Duration = Duration::from_secs(60);
/// The most instances the audit window remembers; past it the oldest are forgotten (rc1's `AUDIT_REMEMBERED`).
const AUDIT_REMEMBERED: usize = 4096;

impl Opening {
    pub fn new(
        transport: Arc<Transport>,
        outbound: Arc<Outbound>,
        records: Option<Arc<dyn Records>>,
    ) -> Self {
        Self {
            transport,
            outbound,
            records,
            directory: None,
            conns: Arc::new(conn::ConnCache::default()),
            secrets: Vec::new(),
            trust_handles: HashMap::new(),
            private_reach: Vec::new(),
            audit: Arc::default(),
            audited: Arc::default(),
            dial_audit: Arc::default(),
            dial_audited: Arc::default(),
        }
    }

    /// Answers DIRECTORY NEEDs through `directory` on every binding opened from this `Opening`.
    #[must_use]
    pub fn directing(mut self, directory: Option<Arc<dyn Directory>>) -> Self {
        self.directory = directory;
        self
    }

    /// A refused private-reach check (BUSBAR-3164) of every open over these answers, and their clones, is audited
    /// through `audit` from now on (set once: boot sets it when the node holds its ledger).
    pub fn auditing(&self, audit: ReachAudit) {
        let _ = self.audit.set(audit);
    }

    /// A refused outbound dial (`egress.dial_refused`) is audited through `audit` from now on.
    pub fn auditing_dial(&self, audit: DialAudit) {
        let _ = self.dial_audit.set(audit);
    }

    /// These answers, auditing through `from`'s sink and window (an outbound binding's own answers, boot's audit).
    #[must_use]
    pub fn auditing_as(mut self, from: &Opening) -> Self {
        self.audit = Arc::clone(&from.audit);
        self.audited = Arc::clone(&from.audited);
        self.dial_audit = Arc::clone(&from.dial_audit);
        self.dial_audited = Arc::clone(&from.dial_audited);
        self
    }

    /// rc1's point 7: the refusal of `instance` (module `module`) audited, the first in [`AUDIT_WINDOW`] only.
    pub(crate) fn reach_refused(&self, instance: &str, module: &str) {
        let Some(audit) = self.audit.get() else {
            return;
        };
        let due = {
            let mut audited = self
                .audited
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            match audited.iter_mut().find(|(i, _)| &**i == instance) {
                Some((_, at)) if now.saturating_duration_since(*at) < AUDIT_WINDOW => false,
                Some((_, at)) => {
                    *at = now;
                    true
                }
                None => {
                    if audited.len() == AUDIT_REMEMBERED {
                        audited.remove(0);
                    }
                    audited.push((instance.into(), now));
                    true
                }
            }
        };
        if due {
            audit(instance, module);
        }
    }

    /// These answers, the SECRET NEED answering `secret` ([`CREDENTIAL`]).
    #[must_use]
    pub fn holding(mut self, secret: Option<SecureVec>) -> Self {
        self.secrets = secret.into_iter().collect();
        self
    }

    /// These answers, SECRET NEEDs answering 1-based handles `1..=secrets.len()`.
    #[must_use]
    pub fn holding_all(mut self, secrets: Vec<SecureVec>) -> Self {
        self.secrets = secrets;
        self
    }

    /// These answers, operator trust-anchor handles (`{"$trust": n}`) bound for this instance.
    #[must_use]
    pub fn trusting(mut self, trust_handles: HashMap<u32, Trust>) -> Self {
        self.trust_handles = trust_handles;
        self
    }

    /// These answers, operator `private_reach` consent entries for this instance.
    #[must_use]
    pub fn reaching(mut self, private_reach: Vec<String>) -> Self {
        self.private_reach = private_reach;
        self
    }

    /// The NEED answers of the instance `name`, whose CHECK froze `frozen`.
    pub(crate) fn bound(&self, name: &str, frozen: Box<[Endpoint]>) -> Bound {
        Bound {
            transport: Arc::clone(&self.transport),
            outbound: Arc::clone(&self.outbound),
            name: name.into(),
            secrets: self.secrets.clone(),
            frozen,
            records: self.records.clone(),
            directory: self.directory.clone(),
            accept: Accept::default(),
            conns: Arc::clone(&self.conns),
            trust_handles: Arc::new(self.trust_handles.clone()),
            cert_handles: Arc::default(),
            unix_paths: Arc::from([]),
            private_reach: Arc::from(self.private_reach.as_slice()),
            dial_audit: Arc::clone(&self.dial_audit),
            dial_audited: Arc::clone(&self.dial_audited),
        }
    }
}

fn effective_reach(reach: Reach, allow_private: bool, egress: u32) -> Reach {
    use busbar_plugin_sdk::need::egress as eg;
    if allow_private
        && matches!(
            egress,
            eg::DEFAULT | eg::PROVIDER | eg::OPEN_WEB | eg::OPERATOR_INFRASTRUCTURE
        )
    {
        Reach::Private
    } else {
        reach
    }
}

#[cfg(test)]
#[path = "needs_tests.rs"]
mod tests;

#[cfg(test)]
mod blocked_host_tests {
    use super::*;

    #[test]
    fn blocked_metadata_hosts_catches_ipv4_embedded_ipv6_and_noncanonical_ipv6() {
        set_blocked_metadata_hosts(vec![
            "203.0.113.5".into(),
            "2001:0db8:0000:0000::1".into(),
            "meta.internal.example".into(),
        ]);
        let mapped: IpAddr = "::ffff:203.0.113.5".parse().expect("mapped");
        assert!(refused_address(mapped, Reach::Private).is_some());
        assert!(is_extra_blocked("[::ffff:203.0.113.5]"));
        assert!(is_extra_blocked("[2001:db8::1]"));
        assert!(refused_address("2001:db8::1".parse().expect("v6"), Reach::Private).is_some());
        assert!(is_extra_blocked("META.INTERNAL.EXAMPLE."));
        set_blocked_metadata_hosts(Vec::new());
    }

    #[test]
    fn split_host_port_rejects_trailing_garbage_after_bracket() {
        assert_eq!(split_host_port("[::1]evil.com"), None);
        assert_eq!(split_host_port("[::1]:8443"), Some(("::1", Some("8443"))));
        assert_eq!(split_host_port("[::1]"), Some(("::1", None)));
    }

    #[test]
    fn allow_private_admits_operator_infrastructure_and_defaults_closed() {
        use busbar_plugin_sdk::need::egress::OPERATOR_INFRASTRUCTURE;
        assert_eq!(
            effective_reach(Reach::Public, true, OPERATOR_INFRASTRUCTURE),
            Reach::Private
        );
        assert_eq!(
            effective_reach(Reach::Public, false, OPERATOR_INFRASTRUCTURE),
            Reach::Public
        );
        assert_eq!(
            effective_reach(Reach::Public, true, u32::MAX),
            Reach::Public
        );
    }
}
