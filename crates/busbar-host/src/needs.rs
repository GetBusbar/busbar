// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host NEED handlers (`Host` for deny-all CHECK, `Bound`/`Opening` for live instances) and SSRF-guarded dialing.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

pub(crate) mod conn;
pub mod proxy;

use tokio::net::TcpStream;

use busbar_plugin_sdk::host_side::needs::{ConnId, DirNeed, FetchNeed, NeedErr, NeedOut, Needs};
use busbar_plugin_sdk::host_side::needs::{OpenNeed, RecordNeed, TlsMode};
use busbar_plugin_sdk::host_side::Caller;
use busbar_plugin_sdk::net::{self, ReachOrigin};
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
/// Counts the changes of [`EXTRA_BLOCKED`]: a pooled connection judged under an older list is not reused.
static BLOCKED_GENERATION: AtomicU64 = AtomicU64::new(0);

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

impl_one! {
    pub(crate) fn snapshot_candidate_blocked() -> Option<Arc<BlockedHosts>> { CANDIDATE_BLOCKED.with(|c| c.borrow().clone()) }
    /// The addresses `ip` may stand for: a NAT64 local-use one is read at each place RFC 6052 section 2.2 puts the IPv4.
    fn readings(ip: IpAddr) -> [IpAddr; 4] { match ip { IpAddr::V6(v6) if v6.segments()[..3] == [0x64, 0xff9b, 1] => { let mut o = v6.octets(); o.copy_within(9.., 8); [6usize, 7, 8, 11].map(|at| IpAddr::V4(if o[at] == 0 { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::new(o[at], o[at + 1], o[at + 2], o[at + 3]) })) } IpAddr::V6(v6) if !v6.is_loopback() => [net::embedded_ipv4(&v6).map_or(ip, IpAddr::V4); 4], _ => [ip; 4] } }
    fn undialable(ip: &IpAddr) -> bool { ip.is_unspecified() || ip.is_multicast() || *ip == IpAddr::V4(Ipv4Addr::BROADCAST) }
}

pub(crate) fn with_candidate_arc<T>(cand: Option<Arc<BlockedHosts>>, f: impl FnOnce() -> T) -> T {
    struct Guard(Option<Arc<BlockedHosts>>);
    impl Drop for Guard {
        impl_one! { fn drop(&mut self) { CANDIDATE_BLOCKED.with(|c| *c.borrow_mut() = self.0.take()); } }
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
    let hosts = compile_blocked_hosts(hosts);
    let mut held = EXTRA_BLOCKED
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    if *held != hosts {
        *held = hosts;
        BLOCKED_GENERATION.fetch_add(1, Ordering::Release);
    }
}

// The generation of the blocked-hosts list now in force.
impl_one! { pub(crate) fn blocked_generation() -> u64 { BLOCKED_GENERATION.load(Ordering::Acquire) } }

fn read_blocked<R>(f: impl FnOnce(&BlockedHosts) -> R) -> R {
    match snapshot_candidate_blocked() {
        Some(cand) => f(&cand),
        None => f(&EXTRA_BLOCKED.read().unwrap_or_else(PoisonError::into_inner)),
    }
}

/// Whether `ip`, however it is written, is an operator-added `security.blocked_metadata_hosts` address.
pub fn is_extra_blocked_ip(ip: IpAddr) -> bool {
    read_blocked(|(_, ips)| {
        let listed = |read: &IpAddr| !undialable(read) && ips.contains(read);
        ips.contains(&ip) || readings(ip).iter().any(listed)
    })
}

/// Whether `host` matches an operator-added `security.blocked_metadata_hosts` entry.
pub fn is_extra_blocked(host: &str) -> bool {
    if let Some(ip) = parse_blocked_ip(host) {
        return is_extra_blocked_ip(ip);
    }
    net::judged_host(host).is_ok_and(|n| read_blocked(|(names, _)| names.contains(&n)))
}

/// Why the guard refuses a destination: `refuse` files each under the audit word for it.
const METADATA: &str = "it is a cloud metadata address";
const PRIVATE: &str = "it is a private address the operator did not write";
const UNDIALABLE: &str = "it is not an address to dial";
const ALTERNATE: &str = "it is an alternate IPv4 encoding; write the address in dotted-quad form";
const CLEAR: &str = "plaintext goes to a loopback address alone";

pub fn refused_address(ip: IpAddr, reach: Reach) -> Option<&'static str> {
    if readings(ip).iter().all(undialable) {
        return Some(UNDIALABLE);
    }
    if matches!(ip, IpAddr::V6(v6) if net::is_link_local_v6(&v6))
        || net::ip_is_cloud_metadata(&ip)
        || is_extra_blocked_ip(ip)
    {
        return Some(METADATA);
    }
    let ok = match reach {
        Reach::Private => true,
        Reach::Loopback => net::ip_may_be_loopback(ip),
        Reach::Public => false,
        Reach::Here => return (!net::ip_is_loopback(ip)).then_some(CLEAR),
    };
    (!ok && net::ip_is_internal(&ip)).then_some(PRIVATE)
}

fn refused_name(host: &str, reach: Reach) -> Option<&'static str> {
    if host.contains('%') {
        return Some("IPv6 zone identifiers are refused");
    }
    let Ok(name) = net::judged_host(host) else {
        return Some("it names no host the guard can read");
    };
    if net::METADATA_HOSTS.contains(&name.as_str()) || is_extra_blocked(&name) {
        return Some(METADATA);
    }
    let literal = net::host_ip(&name);
    let near = matches!(reach, Reach::Loopback | Reach::Here);
    if net::is_alternate_ipv4_encoding(&name) && !(near && literal.is_some()) {
        return Some(ALTERNATE);
    }
    match literal {
        Some(ip) => refused_address(ip, reach),
        None => (reach == Reach::Public && net::host_may_be_loopback(&name)).then_some(PRIVATE),
    }
}

/// Why a destination was not dialled.
#[derive(Debug)]
pub(crate) enum NotDialled {
    /// The guard refused it.
    Refused(String),
    /// Its name does not resolve here.
    Unresolved(String),
    /// An address did not answer in its time.
    Late(String),
    /// It could not be connected to.
    Failed(String),
}

impl NotDialled {
    impl_one! { pub(crate) fn need(&self) -> NeedErr { match self { Self::Refused(_) => NeedErr::Denied, Self::Late(_) => NeedErr::Timeout, Self::Unresolved(_) | Self::Failed(_) => NeedErr::Unavailable, } } }
}

impl_one! { impl std::fmt::Display for NotDialled { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { let (Self::Refused(why) | Self::Unresolved(why) | Self::Late(why) | Self::Failed(why)) = self; f.write_str(why) } } }

impl_one! { impl From<NotDialled> for DialError { fn from(why: NotDialled) -> Self { match why { NotDialled::Refused(why) => Self::Refused(why), other => Self::Unreachable(other.to_string()), } } } }

// The host a plugin's FETCH dials; plaintext its instance did not accept is refused, audited, as an OPEN's is.
impl_one! { fn fetch_host(url: &str, plaintext: bool) -> Result<&str, NeedErr> { let (secure, host, ..) = parse_fetch_url(url, true).ok_or(NeedErr::Denied)?; if secure || plaintext { return Ok(host); } audit_refused(host, "plaintext"); Err(NeedErr::Denied) } }

// The guard's refusal of `host`, audited.
impl_one! { fn refuse(host: &str, why: &str) -> NotDialled { let reason = match why { METADATA => "metadata", ALTERNATE => "obfuscated", PRIVATE | UNDIALABLE => "internal", CLEAR => "plaintext", _ => "no-host" }; audit_refused(host, reason); NotDialled::Refused(format!("egress to {host} is refused: {why}")) } }

// Validates hostname before DNS resolution and rejects the destination if any resolved IP is disallowed under `reach`.
async fn judged(host: &str, port: u16, reach: Reach) -> Result<Vec<SocketAddr>, NotDialled> {
    judged_by(host, port, reach, async {
        let found = tokio::net::lookup_host((host, port)).await;
        found.map(Iterator::collect)
    })
    .await
}

impl_one! {
    /// The reach a FETCH is dialled under: its plaintext in the open-web and the loopback-allowed class stays on this host.
    fn clear_reach(url: &str, class: u32, reach: Reach) -> Result<Reach, NeedErr> { use busbar_plugin_sdk::need::egress as eg; let Some((false, host, ..)) = parse_fetch_url(url, true) else { return Ok(reach); }; if !matches!(class, eg::OPEN_WEB | eg::LOOPBACK_ALLOWED) { return Ok(reach); } else if reach == Reach::Public { return Err(refuse(host, refused_name(host, reach).unwrap_or(CLEAR)).need()); } Ok(Reach::Here) }
    /// [`judged`], a name that is no address resolved by `lookup`.
    async fn judged_by(host: &str, port: u16, reach: Reach, lookup: impl Future<Output = std::io::Result<Vec<SocketAddr>>>,) -> Result<Vec<SocketAddr>, NotDialled> { if let Some(why) = refused_name(host, reach) { return Err(refuse(host, why)); } let stripped = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host); let resolved = match stripped.parse::<IpAddr>() { Ok(ip) => vec![SocketAddr::new(ip, port)], Err(_) => lookup.await.map_err(|e| NotDialled::Unresolved(format!("cannot resolve {host}: {e}")))?, }; if resolved.is_empty() { let why = format!("{host} resolves to no address"); return Err(NotDialled::Unresolved(why)); } match resolved.iter().find_map(|addr| refused_address(addr.ip(), reach)) { Some(why) => Err(refuse(host, why)), None => Ok(resolved), } }
}

/// Runs `dial` over `addrs` in turn until one answers. Each gets an equal share of what is left until `until`, so one
/// that never answers does not spend it all.
async fn each<F: Future<Output = Result<TcpStream, NotDialled>>>(
    addrs: &[SocketAddr],
    until: Instant,
    dial: impl Fn(SocketAddr, Instant) -> F,
) -> Result<TcpStream, NotDialled> {
    let mut last = NotDialled::Unresolved("no address to dial".into());
    for (at, &addr) in addrs.iter().enumerate() {
        let untried = u32::try_from(addrs.len() - at).unwrap_or(u32::MAX);
        let now = Instant::now();
        let share = until.saturating_duration_since(now) / untried;
        match tokio::time::timeout(share, dial(addr, now + share)).await {
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(why)) => last = why,
            Err(_) => last = NotDialled::Late(format!("{addr} did not answer in time")),
        }
    }
    Err(last)
}

/// A TCP connection to the first of `addrs` that answers by `until`.
pub(crate) async fn connect(addrs: &[SocketAddr], until: Instant) -> Result<TcpStream, NotDialled> {
    each(addrs, until, |addr, _| async move {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| NotDialled::Failed(format!("cannot connect to {addr}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        keepalive(&tcp);
        Ok(tcp)
    })
    .await
}

/// Dials `host:port` under `reach` by `until`, straight or through the egress proxy its scheme (`tls`) selects: the
/// name is judged before resolution and every resolved address after it. [`Reach::Here`] passes no proxy.
pub(crate) async fn judged_dial(
    host: &str,
    port: u16,
    reach: Reach,
    tls: bool,
    until: Instant,
) -> Result<TcpStream, NotDialled> {
    let hop = if reach == Reach::Here {
        None
    } else {
        proxy::Proxy::to(tls, host, port, &proxy::process_env)?
    };
    if let Some(hop) = hop {
        return hop.reach(host, port, reach, until).await;
    }
    connect(&judged(host, port, reach).await?, until).await
}

// Detect blackholed peers within ~60s (keepalive 30s idle / 10s interval x3, plus Linux TCP_USER_TIMEOUT 30s).
fn keepalive(tcp: &TcpStream) {
    let (sock, s) = (socket2::SockRef::from(tcp), Duration::from_secs);
    let probes = socket2::TcpKeepalive::new().with_time(s(30));
    let _ = sock.set_tcp_keepalive(&probes.with_interval(s(10)).with_retries(3));
    #[cfg(target_os = "linux")]
    let _ = sock.set_tcp_user_timeout(Some(s(30)));
}

/// Default SECRET handle for a bound instance's primary credential (`{"$secret": 1}`).
pub const CREDENTIAL: u32 = 1;
const FETCH_BODY_MAX: u64 = 1 << 20;
const FETCH_BODY_CAP: u64 = 128 << 20;
const FETCH_DEADLINE: Duration = Duration::from_secs(30);
/// The longest a FETCH waits for the answer's next byte.
const FETCH_QUIET: Duration = Duration::from_secs(30);

/// Per-instance NEED handler answering scoped `SECRET`, `RECORD`, `DIRECTORY`, `FETCH`, and connection NEEDs.
pub struct Bound {
    transport: Option<Arc<Transport>>,
    outbound: Arc<Outbound>,
    name: Box<str>,
    secrets: Vec<SecureVec>,
    frozen: Box<[Endpoint]>,
    records: Option<Arc<dyn Records>>,
    directory: Option<Arc<dyn Directory>>,
    accept: Accept,
    conns: Arc<conn::ConnCache>,
    trust_handles: Arc<HashMap<u32, Trust>>,
    unix_paths: Arc<[Box<str>]>,
    private_reach: Arc<[ReachOrigin]>,
}

impl Bound {
    impl_one! {
        /// This binding answering its RECORD NEEDs through `records`.
        #[must_use]
        pub fn recording(mut self, records: Option<Arc<dyn Records>>) -> Self { self.records = records; self }
        /// This binding answering its DIRECTORY NEEDs through `directory`.
        #[must_use]
        pub fn directing(mut self, directory: Option<Arc<dyn Directory>>) -> Self { self.directory = directory; self }
        /// This binding judging its FETCH and OPEN NEEDs under `accept`.
        #[must_use]
        pub fn accepting(mut self, accept: Accept) -> Self { self.accept = accept; self }
    }

    fn open_policy(&self) -> conn::OpenPolicy<'_> {
        conn::OpenPolicy {
            outbound: &self.outbound,
            frozen: &self.frozen,
            accept: self.accept,
            trust_handles: &self.trust_handles,
            secrets: &self.secrets,
            unix_paths: &self.unix_paths,
            private_reach: &self.private_reach,
        }
    }
}

/// Host IAM provisioning directory backend for `DIRECTORY` NEEDs.
pub trait Directory: Send + Sync {
    fn apply<'a, 'b>(
        &'a self,
        cx: &'a Caller<'_>,
        need: DirNeed<'a>,
        res: &'a mut NeedOut<'b>,
    ) -> Answer<'a, ()>;
}

type NeedRes = Result<(), NeedErr>;

/// Hook child-dispatch handler for `op::CHILD` NEEDs.
pub trait ChildDispatch: Send + Sync {
    fn dispatch<'a>(
        &'a self,
        cx: &'a Caller<'_>,
        payload: &'a [u8],
    ) -> Answer<'a, (u16, SecureVec)>;
}

/// Delegates all NEEDs to [`Bound`] while answering `op::CHILD` through a per-call [`ChildDispatch`].
pub struct WithChild {
    pub inner: Arc<Bound>,
    pub child: Option<Arc<dyn ChildDispatch>>,
}

macro_rules! forward_need {
    ($($name:ident($($arg:ident: $ty:ty),*)),* $(,)?) => {
        $(
            async fn $name(&self, x: &Caller<'_>, $($arg: $ty,)* r: &mut NeedOut<'_>) -> NeedRes {
                self.inner.$name(x, $($arg,)* r).await
            }
        )*
    };
}

impl Needs for WithChild {
    impl_one! {
        fn retire(&self, instance: u64) { self.inner.retire(instance); }
        fn release(&self, x: &Caller<'_>) { self.inner.release(x); }
    }
    async fn close(&self, x: &Caller<'_>, c: ConnId, reusable: bool) {
        self.inner.close(x, c, reusable).await;
    }
    forward_need!(
        open(n: OpenNeed<'_>),
        starttls(c: ConnId, t: TlsMode<'_>),
        write(c: ConnId, b: &[u8]),
        read(c: ConnId, m: u32),
        directory(n: DirNeed<'_>),
        fetch(n: FetchNeed<'_>),
        secret(h: u32),
        record(n: RecordNeed<'_>),
    );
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

/// Scoped key-value store interface backing plugin `RECORD` NEEDs.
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
    ) -> Answer<'a, Vec<(Vec<u8>, SecureVec)>>;
    /// One atomic commit of a COMMIT's nested records: applied, or the index of the first op that did not hold.
    fn commit<'a>(
        &'a self,
        plugin: &'a str,
        name: &'a str,
        raw: &'a [u8],
    ) -> Answer<'a, (bool, u32)>;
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
fn parse_fetch_url(url: &str, plaintext: bool) -> Option<(bool, &str, u16, &str, &str)> {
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
    // Borrowed: it may hold a credential. It may lack its leading slash, which the caller writes.
    let target = tail.split('#').next().unwrap_or_default();
    (!host.is_empty()).then_some((is_https, host, port, authority, target))
}

/// One outbound HTTPS (or explicitly accepted plaintext HTTP) request core makes for a plugin (a FETCH NEED) or for itself.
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
    pub reach: Reach,
    pub plaintext: bool,
}

/// Decoded FETCH response (headers lowercased; body wiped on drop).
pub struct Fetched {
    pub status: u16,
    pub fields: Vec<(String, SecureVec)>,
    pub body: SecureVec,
}

/// Executes an SSRF-guarded HTTPS (or explicitly permitted plaintext) request via `transport` and optional `HTTPS_PROXY`.
pub async fn fetch(
    transport: &Transport,
    outbound: &Outbound,
    f: Fetch<'_>,
) -> Result<Fetched, NeedErr> {
    fetch_with(transport, outbound, (None, FETCH_QUIET), f).await
}

async fn fetch_with(
    transport: &Transport,
    outbound: &Outbound,
    (trust_override, quiet): (Option<&Trust>, Duration),
    f: Fetch<'_>,
) -> Result<Fetched, NeedErr> {
    let (is_https, host, port, authority, target) =
        parse_fetch_url(f.url, f.plaintext).ok_or(NeedErr::Denied)?;
    if let Some(why) = refused_name(host, f.reach) {
        return Err(refuse(host, why).need());
    }
    let client = if is_https {
        let trust = match trust_override {
            Some(t) => t.clone(),
            None => outbound.trust(host),
        };
        let client = crate::tls::Client::cached(&trust, conn::trust_digest(&trust));
        Some(client.map_err(|_| conn::no_client(host))?)
    } else {
        None
    };
    let tls = client.as_ref();
    let dialled = Upstream::dial_judged(transport, host, port, tls, f.reach, None).await;
    let mut up = dialled.map_err(|e| match e {
        DialError::Untrusted(_) => NeedErr::Tls,
        DialError::Refused(_) => NeedErr::Denied,
        DialError::Unreachable(why) if why.contains("invalid peer certificate") => NeedErr::Tls,
        DialError::Unreachable(_) => NeedErr::Unavailable,
    })?;
    let mut head = Reply::new();
    let scheme = if is_https { "https" } else { "http" };
    let slash = if target.starts_with('/') { "" } else { "/" };
    let mut put = head
        .put_text(g::H_METHOD, f.method)
        .and_then(|()| head.put_parts(g::H_PATH, &[slash.as_bytes(), target.as_bytes()]))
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
    let (mut over, mut ended, status_only) = (false, false, f.status_only);
    let mut late = tokio::time::Instant::now() + quiet;
    loop {
        let had = (status, body.len());
        let read = up
            .read_until(Some(late), &mut |event: Event<'_>| match event {
                Event::Head { head, end, .. } => {
                    ended |= end;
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
                Event::SlabHead { slab, end, .. } => {
                    ended |= end;
                    status = u32::from(slab.header().status);
                    for (name, value, _) in slab.pairs() {
                        fields.push((name.to_ascii_lowercase(), SecureVec::from(value)));
                    }
                }
                Event::Body { bytes, .. } if !status_only => {
                    if body.len() + bytes.len() > max {
                        over = true;
                    } else {
                        body.extend_from_slice(bytes);
                    }
                }
                Event::End(_) => ended = true,
                _ => {}
            })
            .await
            .map_err(|_| NeedErr::Unavailable)?;
        let more = read.ok_or(NeedErr::Timeout)?;
        if had != (status, body.len()) {
            late = tokio::time::Instant::now() + quiet;
        }
        if over {
            return Err(NeedErr::Limit);
        }
        if !more || (status_only && status != 0) {
            break;
        }
    }
    // Reset, or closed before its end: what came of the body is not the answer.
    if !ended && !status_only {
        return Err(NeedErr::Unavailable);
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
        let host = fetch_host(n.url, plaintext)?;
        let reach = effective_reach(
            admitted_with_consent(
                &self.frozen,
                n.url,
                n.egress,
                plaintext,
                &self.private_reach,
            )
            .ok_or_else(|| {
                audit_refused(host, "undeclared");
                NeedErr::Denied
            })?,
            self.outbound.allow_private,
            n.egress,
        );
        let reach = clear_reach(n.url, n.egress, reach)?;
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
        let transport = self.transport.as_deref().ok_or(NeedErr::Denied)?;
        let how = (trust_override, FETCH_QUIET);
        let fetched = fetch_with(transport, &self.outbound, how, asked).await?;
        res.set(u64::from(fetched.status), 0);
        res.put0(&fetched.body)?;
        for (name, value) in &fetched.fields {
            res.pair1(name, value)?;
        }
        Ok(())
    }
}

/// Every dial of the process is judged by one guard, so its refusals have one audit sink and one window.
static DIAL_AUDIT: RwLock<Option<Arc<DialAudit>>> = RwLock::new(None);
static DIAL_AUDITED: AuditTable = Mutex::new(Vec::new());

impl_one! {
    /// A refused outbound dial (`egress.dial_refused`) is audited through `audit` from now on: its host, why, and the repeats held since its last record.
    pub fn audit_dials(audit: DialAudit) { let mut held = DIAL_AUDIT.write().unwrap_or_else(PoisonError::into_inner); *held = Some(Arc::new(audit)); }
}

// Audits a refused dial of `host`, at most once a minute per host and reason.
impl_one! { pub(crate) fn audit_refused(host: &str, reason: &str) { let audit = DIAL_AUDIT.read().unwrap_or_else(PoisonError::into_inner).clone(); if let Some(audit) = audit { if let Some(held) = audit_due(&DIAL_AUDITED, &format!("{host} {reason}")) { audit(host, reason, held); } } } }

// The repeats of `key` held since its last record when one is due now, else none: this one is held, and counted.
fn audit_due(audited: &AuditTable, key: &str) -> Option<u64> {
    let mut table = crate::lock_of(audited);
    let now = Instant::now();
    match table.iter_mut().find(|(k, ..)| &**k == key) {
        Some((_, at, held)) if now.saturating_duration_since(*at) < AUDIT_WINDOW => {
            *held += 1;
            None
        }
        Some((_, at, held)) => {
            *at = now;
            Some(std::mem::take(held))
        }
        None => {
            if table.len() == AUDIT_REMEMBERED {
                let gone = table.iter().position(|e| now - e.1 >= AUDIT_WINDOW)?;
                table.remove(gone);
            }
            table.push((key.into(), now, 0));
            Some(0)
        }
    }
}

impl Bound {
    fn check_caller(&self, cx: &Caller<'_>) -> NeedRes {
        (*cx.name == *self.name)
            .then_some(())
            .ok_or(NeedErr::Denied)
    }
}

impl Needs for Bound {
    impl_one! {
        fn retire(&self, instance: u64) { self.conns.retire(instance); }
        fn release(&self, cx: &Caller<'_>) { self.conns.release(cx); }
        async fn record(&self, cx: &Caller<'_>, n: RecordNeed<'_>, res: &mut NeedOut<'_>) -> NeedRes { let left = cx.deadline.saturating_duration_since(Instant::now()); tokio::time::timeout(left, self.stored(cx, n, res)).await.unwrap_or(Err(NeedErr::Timeout)) }
    }

    async fn open(&self, cx: &Caller<'_>, n: OpenNeed<'_>, res: &mut NeedOut<'_>) -> NeedRes {
        self.check_caller(cx)?;
        self.conns.open(cx, n, &self.open_policy(), res).await
    }

    async fn starttls(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        tls: TlsMode<'_>,
        res: &mut NeedOut<'_>,
    ) -> NeedRes {
        self.check_caller(cx)?;
        self.conns
            .starttls(cx, c, tls, &self.open_policy(), res)
            .await
    }

    async fn write(&self, cx: &Caller<'_>, c: ConnId, b: &[u8], res: &mut NeedOut<'_>) -> NeedRes {
        self.check_caller(cx)?;
        self.conns.write(cx, c, b, res).await
    }

    async fn read(&self, cx: &Caller<'_>, c: ConnId, max: u32, res: &mut NeedOut<'_>) -> NeedRes {
        self.check_caller(cx)?;
        self.conns.read(cx, c, max, res).await
    }

    async fn close(&self, cx: &Caller<'_>, c: ConnId, reusable: bool) {
        if self.check_caller(cx).is_ok() {
            self.conns.close(cx, c, reusable);
        }
    }

    async fn directory(&self, cx: &Caller<'_>, n: DirNeed<'_>, res: &mut NeedOut<'_>) -> NeedRes {
        self.check_caller(cx)?;
        match &self.directory {
            Some(dir) => dir.apply(cx, n, res).await,
            None => Err(NeedErr::Denied),
        }
    }

    async fn fetch(&self, cx: &Caller<'_>, n: FetchNeed<'_>, res: &mut NeedOut<'_>) -> NeedRes {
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

    async fn secret(&self, cx: &Caller<'_>, handle: u32, res: &mut NeedOut<'_>) -> NeedRes {
        let idx = usize::try_from(handle).ok().and_then(|h| h.checked_sub(1));
        match idx.and_then(|i| self.secrets.get(i)) {
            Some(value) if *cx.name == *self.name => res.put0(value),
            _ => Err(NeedErr::Denied),
        }
    }
}

impl Bound {
    async fn stored(&self, cx: &Caller<'_>, n: RecordNeed<'_>, res: &mut NeedOut<'_>) -> NeedRes {
        let (Some(records), true) = (&self.records, *cx.name == *self.name) else {
            return Err(NeedErr::Denied);
        };
        let (plugin, name) = (cx.plugin, cx.name);
        let got = match n {
            RecordNeed::Get(k) | RecordNeed::GetSealed(k) => {
                let sealed = matches!(n, RecordNeed::GetSealed(_));
                Some(records.get(plugin, name, k, sealed).await?)
            }
            RecordNeed::Put(k, v, ttl) | RecordNeed::PutSealed(k, v, ttl) => {
                let sealed = matches!(n, RecordNeed::PutSealed(..));
                records.put(plugin, name, k, v, ttl, sealed).await?;
                None
            }
            RecordNeed::Del(key) => {
                records.delete(plugin, name, key).await?;
                None
            }
            RecordNeed::Claim(k, v, ttl) | RecordNeed::ClaimSealed(k, v, ttl) => {
                let sealed = matches!(n, RecordNeed::ClaimSealed(..));
                let won = records.claim(plugin, name, k, v, ttl, sealed).await?;
                res.set(u64::from(won), 0);
                None
            }
            RecordNeed::List(prefix, limit) => {
                let hits = records.list(plugin, name, prefix, limit.min(1_000)).await?;
                for (key, value) in &hits {
                    res.pair0(key, value)?;
                }
                res.set(u64::try_from(hits.len()).unwrap_or(u64::MAX), 0);
                None
            }
            RecordNeed::Commit(recs) => {
                let (applied, failed) = records.commit(plugin, name, recs.rest()).await?;
                let code = if applied {
                    busbar_plugin_sdk::records::commit::APPLIED
                } else {
                    busbar_plugin_sdk::records::commit::CONFLICT
                };
                res.set(u64::from(code), u64::from(failed));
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

type AuditTable = Mutex<Vec<(Box<str>, Instant, u64)>>;
type Audited = Arc<AuditTable>;

/// Shared NEED environment passed into plugin `open` chains and cloned into per-instance [`Bound`] handlers.
#[derive(Clone)]
pub struct Opening {
    transport: Option<Arc<Transport>>,
    outbound: Arc<Outbound>,
    records: Option<Arc<dyn Records>>,
    directory: Option<Arc<dyn Directory>>,
    conns: Arc<conn::ConnCache>,
    pub(crate) secrets: Vec<SecureVec>,
    pub(crate) trust_handles: HashMap<u32, Trust>,
    pub(crate) private_reach: Vec<ReachOrigin>,
    audit: Arc<std::sync::OnceLock<ReachAudit>>,
    audited: Audited,
}

pub type ReachAudit = Box<dyn Fn(&str, &str) + Send + Sync>;

pub type DialAudit = Box<dyn Fn(&str, &str, u64) + Send + Sync>;

const AUDIT_WINDOW: Duration = Duration::from_secs(60);
const AUDIT_REMEMBERED: usize = 1024;

impl Opening {
    pub fn new(
        transport: Arc<Transport>,
        outbound: Arc<Outbound>,
        records: Option<Arc<dyn Records>>,
    ) -> Self {
        Self::with_transport(Some(transport), outbound, records)
    }

    /// Network-only `Opening` without an HTTP fetch transport (for standalone store migration).
    pub fn network_only(outbound: Arc<Outbound>) -> Self {
        Self::with_transport(None, outbound, None)
    }

    fn with_transport(
        transport: Option<Arc<Transport>>,
        outbound: Arc<Outbound>,
        records: Option<Arc<dyn Records>>,
    ) -> Self {
        Self {
            transport,
            outbound,
            records,
            directory: None,
            conns: conn::ConnCache::shared(),
            secrets: Vec::new(),
            trust_handles: HashMap::new(),
            private_reach: Vec::new(),
            audit: Arc::default(),
            audited: Arc::default(),
        }
    }

    impl_one! {
        /// Answers RECORD NEEDs through `records` on every binding opened from this `Opening`.
        #[must_use]
        pub fn recording(mut self, records: Option<Arc<dyn Records>>) -> Self { self.records = records; self }
        /// Answers DIRECTORY NEEDs through `directory` on every binding opened from this `Opening`.
        #[must_use]
        pub fn directing(mut self, directory: Option<Arc<dyn Directory>>) -> Self { self.directory = directory; self }
        /// A refused private-reach check (BUSBAR-3164) of every open over these answers, and their clones, is audited
        /// through `audit` from now on (set once: boot sets it when the node holds its ledger).
        pub fn auditing(&self, audit: ReachAudit) { let _ = self.audit.set(audit); }
        /// These answers, operator trust-anchor handles (`{"$trust": n}`) bound for this instance.
        #[must_use]
        pub fn trusting(mut self, trust_handles: HashMap<u32, Trust>) -> Self { self.trust_handles = trust_handles; self }
    }

    /// These answers, auditing through `from`'s sink and window (an outbound binding's own answers, boot's audit).
    #[must_use]
    pub fn auditing_as(mut self, from: &Opening) -> Self {
        self.audit = Arc::clone(&from.audit);
        self.audited = Arc::clone(&from.audited);
        self
    }

    // Rate-limits private-reach refusal audit records to once per AUDIT_WINDOW per instance.
    pub(crate) fn reach_refused(&self, instance: &str, module: &str) {
        if let Some(audit) = self.audit.get() {
            if audit_due(&self.audited, instance).is_some() {
                audit(instance, module);
            }
        }
    }

    impl_one! {
        /// These answers, the SECRET NEED answering `secret` ([`CREDENTIAL`]).
        #[must_use]
        pub fn holding(mut self, secret: Option<SecureVec>) -> Self { self.secrets = secret.into_iter().collect(); self }
        /// These answers, SECRET NEEDs answering 1-based handles `1..=secrets.len()`.
        #[must_use]
        pub fn holding_all(mut self, secrets: Vec<SecureVec>) -> Self { self.secrets = secrets; self }
    }

    impl_one! {
        /// These answers, operator `private_reach` consent entries for this instance.
        #[must_use]
        pub fn reaching(mut self, private_reach: Vec<ReachOrigin>) -> Self { self.private_reach = private_reach; self }
        /// The NEED answers of the instance `name`, whose CHECK froze `frozen`.
        pub(crate) fn bound(&self, name: &str, frozen: Box<[Endpoint]>) -> Bound { let unix_paths = frozen.iter().filter_map(|e| e.dest.strip_prefix("unix:").map(Box::from)).collect(); Bound { transport: self.transport.clone(), outbound: Arc::clone(&self.outbound), name: name.into(), secrets: self.secrets.clone(), frozen, records: self.records.clone(), directory: self.directory.clone(), accept: Accept::default(), conns: Arc::clone(&self.conns), trust_handles: Arc::new(self.trust_handles.clone()), unix_paths, private_reach: Arc::from(self.private_reach.as_slice()) } }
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
        let hosts = vec![
            "203.0.113.5".into(),
            "2001:0db8:0000:0000::1".into(),
            "meta.internal.example".into(),
        ];
        with_candidate_blocked_hosts(hosts, || {
            let mapped: IpAddr = "::ffff:203.0.113.5".parse().expect("mapped");
            assert!(refused_address(mapped, Reach::Private).is_some());
            assert!(is_extra_blocked("[::ffff:203.0.113.5]"));
            assert!(is_extra_blocked("[2001:db8::1]"));
            let v6: IpAddr = "2001:db8::1".parse().expect("v6");
            assert!(refused_address(v6, Reach::Private).is_some());
            assert!(is_extra_blocked("META.INTERNAL.EXAMPLE."));
        });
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

    #[test]
    fn allow_private_admits_open_web_fetch_when_configured() {
        use busbar_plugin_sdk::need::egress::{LOOPBACK_ALLOWED, OPEN_WEB};
        assert_eq!(
            effective_reach(Reach::Public, true, OPEN_WEB),
            Reach::Private
        );
        assert_eq!(
            effective_reach(Reach::Public, false, OPEN_WEB),
            Reach::Public
        );
        assert_eq!(
            effective_reach(Reach::Public, true, LOOPBACK_ALLOWED),
            Reach::Public
        );
    }
}
