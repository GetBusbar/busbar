// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LIVE FETCH TARGET (busbar-plugin-conformance `needs.fetch_live`): a FETCH whose URL is on one of the case's
//! origins (a CI service leg's loopback port) leaves the test host for the real server, through the engine's own
//! FETCH transport. busbar-core-connector's network owner (`ConnectorIo`) carries it: its one-connection HTTP
//! exchange (no redirect followed, no credential added, no retry, core's header and body caps, one deadline for the
//! whole exchange) and its TLS client, which trusts the bundled public roots or, when the plugin names a `$trust`
//! handle, only the anchor bound for that handle. The anchor is read from the operator's PEM by the kernel's own
//! D_TRUST_PATH reader (`busbar_core_connector::need::upstream_anchor`) when [`MemBinder`] binds the settings, so a
//! PEM core's binder refuses is refused here too.
//!
//! What this target stands in for is the destination guard's address judgement: the one route it admits is the
//! origin's own loopback address, so nothing the case did not state is dialled. The class rules core holds a FETCH to
//! before that judgement are held here as core holds them (a class past `loopback-allowed`, plaintext or an operator
//! anchor on the open web: DENIED). A client certificate is not carried (INVALID). Every other FETCH of the case
//! stays scripted, and a URL is live or scripted, never both.
//!
//! [`MemBinder`]: crate::suites::harness::MemBinder

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use busbar_core_connector::need::judge::Route;
use busbar_core_connector::need::network::{BootstrapConnector, NetworkInputs};
use busbar_core_connector::need::{Admission, ConnectorIo, FetchReq, NeedIo, NeedLimits};
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::host_side::needs::{FetchNeed, NeedErr, NeedOut};
use busbar_plugin_sdk::need::egress;
use busbar_ports::binder::TrustAnchor;

/// The longest one FETCH may take: core's dial policy for every egress class (`io_timeout`), within the call's own
/// deadline and the instance's `limits.timeout_ms`.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// What a live origin is, in the refusal of one that is not.
const ORIGIN_RULE: &str =
    "a live origin is http:// or https://, a loopback IP literal and its port, and nothing else";

/// One live origin: its scheme and its loopback socket address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Origin {
    https: bool,
    addr: SocketAddr,
}

/// The scheme and the rest of `url`, for `http://` and `https://` only.
fn scheme(url: &str) -> Option<(bool, &str)> {
    if let Some(rest) = url.strip_prefix("https://") {
        return Some((true, rest));
    }
    url.strip_prefix("http://").map(|rest| (false, rest))
}

/// A stated origin: `http(s)://<loopback IP literal>:<port>` with at most a trailing `/`.
fn origin(text: &str) -> Result<Origin, String> {
    let (https, rest) = scheme(text).ok_or_else(|| ORIGIN_RULE.to_owned())?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    let addr: SocketAddr = authority.parse().map_err(|_| ORIGIN_RULE.to_owned())?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(ORIGIN_RULE.to_owned());
    }
    Ok(Origin { https, addr })
}

/// The origin a FETCH URL names, when its authority is an IP literal and a port.
fn origin_of(url: &str) -> Option<Origin> {
    let (https, rest) = scheme(url)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let addr: SocketAddr = authority.parse().ok()?;
    Some(Origin { https, addr })
}

/// The admission of the one connection an exchange dials: the origin's own address, nothing else.
struct Loopback(Origin);

impl Admission for Loopback {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        secured: bool,
    ) -> BoxFut<'a, Result<Route, NeedErr>> {
        let admitted = host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port))
            .filter(|addr| *addr == self.0.addr && secured == self.0.https)
            .map(|addr| Route {
                addrs: vec![addr],
                tunnel: None,
            })
            .ok_or(NeedErr::Denied);
        Box::pin(std::future::ready(admitted))
    }
}

/// The live FETCH target of one case: its origins, the anchors bound per instance, and the network owner, made on
/// the first live FETCH on the runtime that drives it.
pub struct LiveFetch {
    origins: Vec<Origin>,
    /// Per instance: (trust handle, anchor), as the binder numbered them.
    anchors: Mutex<HashMap<u64, Vec<(u32, Arc<TrustAnchor>)>>>,
    io: OnceLock<ConnectorIo>,
}

impl LiveFetch {
    /// The target for `origins` (each `http(s)://<loopback IP literal>:<port>`, stated once).
    ///
    /// # Errors
    /// No origin, an origin stated twice, or one that is not a loopback IP literal with its port.
    pub fn new(origins: &[String]) -> Result<Self, String> {
        if origins.is_empty() {
            return Err("at least one live origin".to_owned());
        }
        let mut parsed: Vec<Origin> = Vec::with_capacity(origins.len());
        for text in origins {
            let one = origin(text)?;
            if parsed.contains(&one) {
                return Err("a live origin is stated once".to_owned());
            }
            parsed.push(one);
        }
        Ok(Self {
            origins: parsed,
            anchors: Mutex::default(),
            io: OnceLock::new(),
        })
    }

    /// Whether a FETCH of `url` goes live: its scheme and address are one of the origins.
    #[must_use]
    pub fn carries(&self, url: &str) -> bool {
        origin_of(url).is_some_and(|one| self.origins.contains(&one))
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Vec<(u32, Arc<TrustAnchor>)>>> {
        self.anchors.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Bind `instance`'s trust anchors: (pointer, handle, PEM) for every `$trust` handle the binder made, each read by
    /// the kernel's own reader. Err = the pointer of the first PEM that is not a usable anchor (nothing is bound).
    pub(crate) fn bind(&self, instance: u64, pems: &[(String, u32, String)]) -> Result<(), String> {
        let mut bound = Vec::with_capacity(pems.len());
        for (pointer, handle, pem) in pems {
            let anchor =
                busbar_core_connector::need::upstream_anchor(pem).map_err(|_| pointer.clone())?;
            bound.push((*handle, anchor));
        }
        self.lock().insert(instance, bound);
        Ok(())
    }

    /// `instance` is unbound: its anchors go.
    pub(crate) fn unbind(&self, instance: u64) {
        self.lock().remove(&instance);
    }

    fn anchor(&self, instance: u64, handle: u32) -> Option<Arc<TrustAnchor>> {
        self.lock()
            .get(&instance)?
            .iter()
            .find(|(bound, _)| *bound == handle)
            .map(|(_, anchor)| Arc::clone(anchor))
    }

    /// The network owner, made once on the runtime of the first live FETCH: the strict guard, the system resolver
    /// (unused: [`Loopback`] admits the route), the bundled public roots, no proxy.
    fn io(&self) -> Result<&ConnectorIo, NeedErr> {
        if let Some(io) = self.io.get() {
            return Ok(io);
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| NeedErr::Unavailable)?;
        let roots = busbar_core_connector::tls::store::TrustStore::build(
            &Default::default(),
            std::time::SystemTime::now(),
            &|_| None,
        )
        .map_err(|_| NeedErr::Unavailable)?;
        let io = BootstrapConnector::new(NetworkInputs {
            runtime,
            guard: busbar_core_connector::guard::Guard::default().freeze(),
            resolver: Arc::new(busbar_core_connector::guard::SystemResolver),
            trust: Arc::new(roots),
            proxy: None,
            resolution: Default::default(),
            observations: Arc::default(),
        })
        .io();
        Ok(self.io.get_or_init(|| io))
    }

    /// One live FETCH, its answer written to `res` by the engine's exchange.
    pub(crate) async fn fetch(
        &self,
        cx: &Caller<'_>,
        n: FetchNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let target = origin_of(n.url)
            .filter(|one| self.origins.contains(one))
            .ok_or(NeedErr::Denied)?;
        // Core's transport-security gate first, as `HostNeeds::fetch_plan`: an http:// URL needs the instance's
        // `accept: plaintext`, and an unverified TLS waiver is the instance's own `accept: unverified_tls`.
        let admit = busbar_core_connector::need::policy::admit_fetch(cx.limits.accept, n.url)?;
        let class = n.egress;
        if class > egress::LOOPBACK_ALLOWED {
            return Err(NeedErr::Denied);
        }
        // Core's class rules: an http FETCH never reaches the open web, which trusts the public roots only.
        if class == egress::OPEN_WEB && (!target.https || n.trust != 0) {
            return Err(NeedErr::Denied);
        }
        if n.cert.is_some_and(|cert| cert != 0) {
            // Core refuses a client identity in the clear; over TLS this target carries none.
            return Err(if target.https {
                NeedErr::Invalid
            } else {
                NeedErr::Denied
            });
        }
        let trust = match n.trust {
            0 => None,
            handle => Some(self.anchor(cx.instance, handle).ok_or(NeedErr::Invalid)?),
        };
        let mut timeout = IO_TIMEOUT.min(cx.deadline.saturating_duration_since(Instant::now()));
        if cx.limits.timeout_ms != 0 {
            timeout = timeout.min(Duration::from_millis(u64::from(cx.limits.timeout_ms)));
        }
        if timeout.is_zero() {
            return Err(NeedErr::Timeout);
        }
        let limits = NeedLimits::default();
        let req = FetchReq {
            instance: cx.instance,
            need: n,
            class,
            waive: admit == busbar_core_connector::need::policy::Admit::Waived,
            trust,
            cert: None,
            // 0 states no cap of its own: the core default.
            max_body: if n.max_body == 0 {
                limits.max_fetch_body
            } else {
                n.max_body.min(limits.max_fetch_body)
            },
            max_headers: limits.max_fetch_headers,
            timeout,
        };
        let io = self.io()?;
        io.fetch(req, &Loopback(target), res).await
    }
}
