// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator's egress proxy (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`): every judged upstream and FETCH
//! dial it covers goes through a CONNECT tunnel.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use busbar_plugin_sdk::codec::{base64_encode, percent_decode_lossy};
use busbar_plugin_sdk::net::{self, IpNet};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::{connect, each, judged, split_host_port, NotDialled};
use crate::egress::Reach;

/// The most bytes a proxy's CONNECT answer head may take.
const CONNECT_HEAD_MAX: usize = 8 * 1024;

/// `outbound.proxy_resolution: proxy`: the CONNECT names the target, and a name that does not resolve here is the
/// proxy's to judge.
static BY_NAME: AtomicBool = AtomicBool::new(false);

impl_one! {
    /// Sets who resolves a proxied name (`outbound.proxy_resolution`), at boot.
    pub fn set_resolves(by_proxy: bool) { BY_NAME.store(by_proxy, Ordering::Release); }
}

/// Reads one environment variable.
type Env<'e> = &'e dyn Fn(&str) -> Option<String>;

impl_one! { pub(super) fn process_env(name: &str) -> Option<String> { std::env::var(name).ok() } }

// The first of `names` that is set to something: an empty variable hides no other.
impl_one! { fn first_set(env: Env<'_>, names: &[&str]) -> Option<String> { let set = names.iter().filter_map(|name| env(name)); set.map(|v| v.trim().to_owned()).find(|v| !v.is_empty()) } }

impl_one! { fn proxy_url(tls: bool, env: Env<'_>) -> Option<String> { let [upper, lower] = if tls { ["HTTPS_PROXY", "https_proxy"] } else { ["HTTP_PROXY", "http_proxy"] }; first_set(env, &[upper, lower, "ALL_PROXY", "all_proxy"]) } }

impl_one! { fn no_proxy(env: Env<'_>) -> String { first_set(env, &["NO_PROXY", "no_proxy"]).unwrap_or_default() } }

impl_one! {
    /// The proxies in force and who resolves their targets (BUSBAR-3149), credentials left out. `None` without a proxy.
    pub fn posture() -> Option<String> { let said = |tls| { proxy_url(tls, &process_env).map(|url| match Proxy::parse(&url) { Some(hop) => format!("http://{}:{}", hop.host, hop.port), None => "unusable (it is no http:// proxy URL), so its dials fail".to_owned() }) }; let (https, http) = (said(true), said(false)); if https.is_none() && http.is_none() { return None; } let direct = || "direct".to_owned(); Some(format!("https={} http={} no_proxy={:?} proxy_resolution={}", https.unwrap_or_else(direct), http.unwrap_or_else(direct), no_proxy(&process_env), if BY_NAME.load(Ordering::Acquire) { "proxy" } else { "local" })) }
}

/// One HTTP proxy and its `Proxy-Authorization` value.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Proxy {
    host: String,
    port: u16,
    auth: Option<String>,
}

impl Proxy {
    /// The proxy a dial of `host:port` goes through: none for a loopback host or one `NO_PROXY` exempts. A setting
    /// that does not parse refuses the dial, never goes around it.
    pub(super) fn to(
        tls: bool,
        host: &str,
        port: u16,
        env: Env<'_>,
    ) -> Result<Option<Self>, NotDialled> {
        let Some(url) = proxy_url(tls, env) else {
            return Ok(None);
        };
        if net::host_may_be_loopback(host) || exempt(&no_proxy(env), host, port) {
            return Ok(None);
        }
        let hop = Self::parse(&url).ok_or_else(|| {
            NotDialled::Failed("the egress proxy setting is no http:// proxy URL".into())
        })?;
        Ok(Some(hop))
    }

    fn parse(url: &str) -> Option<Self> {
        let rest = match url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
            Some(_) => return None,
            None => url,
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hostport)) => (Some(userinfo), hostport),
            None => (None, authority),
        };
        let (host, port) = split_host_port(hostport)?;
        let port = port.map_or(Ok(80), str::parse).ok()?;
        // RFC 7617: the user and the password are joined by a colon, an absent password too.
        let auth = userinfo.map(|userinfo| {
            let colon = if userinfo.contains(':') { "" } else { ":" };
            let pair = percent_decode_lossy(format!("{userinfo}{colon}").as_bytes(), false);
            format!("Basic {}", base64_encode(&pair))
        });
        (!host.is_empty()).then(|| Self {
            host: host.to_owned(),
            port,
            auth,
        })
    }

    /// `host:port` through this proxy, judged under `reach` as a direct dial judges it: the name, then every address
    /// it resolves to here.
    pub(super) async fn reach(
        &self,
        host: &str,
        port: u16,
        reach: Reach,
        until: Instant,
    ) -> Result<TcpStream, NotDialled> {
        let by_name = BY_NAME.load(Ordering::Acquire);
        let addrs = match judged(host, port, reach).await {
            Err(NotDialled::Unresolved(_)) if by_name => Vec::new(),
            judged => judged?,
        };
        if by_name {
            let target = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            return self.tunnel(&target, until).await;
        }
        each(&addrs, until, |addr, until| async move {
            self.tunnel(&addr.to_string(), until).await
        })
        .await
    }

    /// A CONNECT tunnel to `target`: the proxy dialled (its name judged; it is the operator's, so it may be
    /// private), the CONNECT sent, its answer's head read and judged 2xx.
    async fn tunnel(&self, target: &str, until: Instant) -> Result<TcpStream, NotDialled> {
        let failed = |why: &dyn std::fmt::Display| {
            let (host, port) = (&self.host, self.port);
            NotDialled::Failed(format!("the egress proxy {host}:{port}: {why}"))
        };
        let addrs = judged(&self.host, self.port, Reach::Private).await?;
        let mut socket = connect(&addrs, until).await?;
        let mut ask = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(auth) = &self.auth {
            ask.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        ask.push_str("\r\n");
        let sent = socket.write_all(ask.as_bytes()).await;
        sent.map_err(|e| failed(&e))?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= CONNECT_HEAD_MAX {
                return Err(failed(&"its CONNECT answer is too long"));
            }
            let byte = socket.read_u8().await;
            head.push(byte.map_err(|e| failed(&e))?);
        }
        let status = connect_status(&head);
        if !matches!(status, Some(200..=299)) {
            return Err(failed(&format!("it answered CONNECT with {status:?}")));
        }
        Ok(socket)
    }
}

// The status of a CONNECT answer's head; its reason phrase may be missing, the space before it too.
impl_one! { fn connect_status(head: &[u8]) -> Option<u16> { let code = head.split(u8::is_ascii_whitespace).nth(1)?; std::str::from_utf8(code).ok()?.parse().ok() } }

/// Whether a `NO_PROXY` list exempts `host:port`: `*`, the host itself, a domain it is under (`example.com` or
/// `.example.com`), or an IP address or CIDR block holding it. An entry that states a port exempts that port alone.
fn exempt(list: &str, host: &str, port: u16) -> bool {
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
            let (name, at) = match entry.parse::<IpAddr>() {
                Ok(_) => (entry, None),
                Err(_) => split_host_port(entry).unwrap_or((entry, None)),
            };
            if at.is_some_and(|at| at.parse::<u16>().ok() != Some(port)) {
                return false;
            }
            let domain = name.trim_start_matches('.');
            host.eq_ignore_ascii_case(domain)
                || (host.len() > domain.len()
                    && host
                        .get(host.len() - domain.len() - 1..)
                        .and_then(|tail| tail.strip_prefix('.'))
                        .is_some_and(|tail| tail.eq_ignore_ascii_case(domain)))
        })
}

#[cfg(test)]
#[path = "proxy_tests.rs"]
mod tests;
