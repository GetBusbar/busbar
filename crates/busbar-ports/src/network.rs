// SPDX-License-Identifier: Apache-2.0
//! Host-only direct-Need endpoint vocabulary. CHECK facts are configuration-parser output;
//! the kernel owns freezing and admission. These types are never plugin ABI records.

use busbar_contract::net::IpAddr;
use busbar_plugin_sdk::need::{egress, need_flag, op};
use busbar_plugin_sdk::plugin::{ENDPOINTS_MAX, ENDPOINT_DEST_MAX};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// Host-owned generation lifetime; no process-wide retired-generation set.
#[derive(Clone, Debug)]
pub struct NetworkLease {
    instance: u64,
    live: Arc<AtomicBool>,
}
impl NetworkLease {
    pub fn new(instance: u64) -> Self {
        Self {
            instance,
            live: Arc::new(AtomicBool::new(true)),
        }
    }
    pub fn live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }
    pub fn retire(&self) {
        self.live.store(false, Ordering::Release);
    }
}
impl PartialEq for NetworkLease {
    fn eq(&self, other: &Self) -> bool {
        self.instance == other.instance
    }
}
impl Eq for NetworkLease {}
impl std::hash::Hash for NetworkLease {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.instance, state);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkEndpoint {
    pub op: u32,
    pub flags: u32,
    pub dest: Box<str>,
}

impl NetworkEndpoint {
    /// Canonical, bounded CHECK rows. Conflicting constraints at one operation/origin refuse.
    pub fn canonical_set(endpoints: &[Self]) -> Option<Box<[Self]>> {
        if endpoints.len() > ENDPOINTS_MAX {
            return None;
        }
        let mut frozen: Vec<Self> = Vec::new();
        for endpoint in endpoints {
            let canonical = Self::new(endpoint.op, endpoint.flags, &endpoint.dest)?;
            if let Some(existing) = frozen
                .iter()
                .find(|e| e.op == canonical.op && e.dest == canonical.dest)
            {
                if existing.flags != canonical.flags {
                    return None;
                }
            } else {
                frozen.push(canonical);
            }
        }
        Some(frozen.into_boxed_slice())
    }

    /// Decode a bounded CHECK endpoint into the same operation-specific authority used at dial.
    pub fn new(op: u32, flags: u32, dest: &str) -> Option<Self> {
        if dest.len() > ENDPOINT_DEST_MAX {
            return None;
        }
        Self::from_intent(op, flags, dest)
    }

    /// A live URL's path/query are not authority and retain the existing Need input bounds.
    pub fn from_intent(op: u32, flags: u32, dest: &str) -> Option<Self> {
        let known = need_flag::TLS_MASK | (0xf << 16);
        let tls = flags & need_flag::TLS_MASK;
        if flags & !known != 0 || flags >> 16 > egress::LOOPBACK_ALLOWED {
            return None;
        }
        // PLUGIN-URL-CREDENTIAL: no destination with userinfo, or an '@' after its authority would end, for any
        // operation, at CHECK, at freeze and at every live intent.
        if busbar_contract::net::dest_holds_userinfo(dest) {
            return None;
        }
        let dest = if op == op::OPEN {
            if let Some(path) = dest.strip_prefix("unix:") {
                if tls != need_flag::TLS_NONE
                    || !path.starts_with('/')
                    || path.len() <= 1
                    || path.len() > 107
                    || path.contains('\0')
                    || path.contains("/../")
                    || path.ends_with("/..")
                    || path.contains("/./")
                    || path.ends_with("/.")
                    || path.contains("//")
                {
                    return None;
                }
                dest.into()
            } else {
                busbar_contract::net::canonical_network_authority(dest, None)?
            }
        } else if op == op::FETCH {
            if dest.contains('#')
                || dest.contains('\\')
                || dest
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return None;
            }
            let (scheme, rest) = dest.split_once("://")?;
            let (scheme, port) = if scheme.eq_ignore_ascii_case("https")
                && matches!(tls, need_flag::TLS_REQUIRED | need_flag::TLS_MUTUAL)
            {
                ("https", 443)
            } else if scheme.eq_ignore_ascii_case("http") && tls == need_flag::TLS_NONE {
                ("http", 80)
            } else {
                return None;
            };
            let authority = rest.split(['/', '?']).next()?;
            let authority =
                busbar_contract::net::canonical_network_authority(authority, Some(port))?;
            format!("{scheme}://{authority}").into_boxed_str()
        } else {
            return None;
        };
        Some(Self { op, flags, dest })
    }
}

/// One entry of an instance's core-owned `private_reach` (H-OUTBOUND-AUTHZ §3.10): an origin, read as the dial
/// locates its target, its canonical `host:port` authority and whether it is reached secured. It is the
/// instance-scoped analogue of a registration's `allow_private`: an operator's word, never a class a plugin
/// states. One non-exact form exists, on loopback alone: any port of `localhost`, `127.0.0.1` or `[::1]`
/// (`any_port`, its `authority` the host without a port), because a test or development server binds a
/// random loopback port. The `tcp://host:port` form (`open`) names an OPEN at that authority in any TLS mode, so
/// a database or directory that upgrades in band (STARTTLS) or speaks plaintext can be named.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReachOrigin {
    /// The canonical `host:port` ([`busbar_contract::net::canonical_network_authority`]), a v6 host bracketed;
    /// for an `any_port` entry the loopback host alone (`localhost`, `127.0.0.1` or `[::1]`).
    pub authority: Box<str>,
    /// `https` (TLS from the first byte), not `http`.
    pub secure: bool,
    /// The loopback any-port form (`http(s)://localhost:*`, `127.0.0.1:*`, `[::1]:*`).
    pub any_port: bool,
    /// An OPEN's origin: written, the `tcp://host:port` form (any TLS mode); dialled, an OPEN endpoint.
    pub open: bool,
}

/// The hosts the any-port form may name: loopback, as written, nothing else.
const ANY_PORT_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

impl ReachOrigin {
    /// One written entry: an exact origin `scheme://host[:port]` (`https` or `http`, any case; a host and an
    /// optional port, nothing else), or the loopback any-port form `scheme://localhost:*`, `127.0.0.1:*` or
    /// `[::1]:*`. Refused, with the reason: any other scheme, a path (a trailing `/` included), a query or
    /// fragment, userinfo, any other wildcard, a CIDR or an IP range, a host the guard cannot read, and an
    /// `http` origin whose host is not loopback (plaintext private reach is to loopback only). A `tcp://host:port`
    /// entry (its port written, no wildcard) names an OPEN at that authority in any TLS mode; plaintext there
    /// still needs the instance's `insecure_transport`.
    ///
    /// # Errors
    /// The reason the entry is refused, naming the rule and never echoing the entry.
    pub fn parse(written: &str) -> Result<Self, &'static str> {
        if written.is_empty()
            || written
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("an entry is an exact origin `https://host[:port]`, with no spaces");
        }
        let Some((scheme, rest)) = written.split_once("://") else {
            return Err(
                "an entry is an exact origin `https://host[:port]` (scheme `https`, `http` or `tcp`)",
            );
        };
        let open = scheme.eq_ignore_ascii_case("tcp");
        let (secure, port) = if scheme.eq_ignore_ascii_case("https") {
            (true, 443)
        } else if scheme.eq_ignore_ascii_case("http") {
            (false, 80)
        } else if open {
            (false, 0)
        } else {
            return Err("an entry's scheme is `https`, `http` or `tcp`");
        };
        if rest.contains('@') {
            return Err("an entry holds no userinfo");
        }
        if let Some(host) = rest.strip_suffix(":*") {
            if open {
                return Err("a `tcp` entry is an exact `tcp://host:port`: no wildcard");
            }
            let host = host.to_ascii_lowercase();
            let Some(host) = ANY_PORT_HOSTS.iter().find(|known| **known == host) else {
                return Err("only a loopback host takes any port (`localhost:*`, `127.0.0.1:*` or `[::1]:*`); every other entry is an exact origin");
            };
            return Ok(Self {
                authority: (*host).into(),
                secure,
                any_port: true,
                open: false,
            });
        }
        if rest.contains('*') {
            return Err("an entry is an exact origin: no wildcard but the loopback any-port form");
        }
        if rest.contains(['/', '?', '#', '\\']) {
            return Err(
                "an entry is an origin: no path (not even a trailing `/`), query, fragment or CIDR",
            );
        }
        if let Some((low, _)) = rest.split_once('-') {
            if low.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
                return Err("an entry names one host: no IP range");
            }
        }
        // A `tcp` entry has no scheme default: its port is written (the canonical reader refuses one without).
        let default_port = (!open).then_some(port);
        let authority = busbar_contract::net::canonical_network_authority(rest, default_port)
            .ok_or(if open {
                "a `tcp` entry is `tcp://host:port`: a host the guard reads and its port, in canonical form"
            } else {
                "an entry's host and port must be a host the guard reads, in its canonical form"
            })?;
        let origin = Self {
            authority,
            secure,
            any_port: false,
            open,
        };
        if !secure && !open && !origin.is_loopback() {
            return Err("an `http` entry must name a loopback host (localhost, 127.0.0.0/8 or [::1]): plaintext private reach is to loopback only");
        }
        Ok(origin)
    }

    /// The origin a checked endpoint dials: a FETCH's `scheme://host:port`, an OPEN's `host:port` secured when
    /// its TLS mode is TLS from the first byte. A `unix:` path, and an OPEN's in-band STARTTLS, are judged as
    /// written: a `unix:` path names no origin, and an in-band upgrade starts in the clear (a `tcp://` entry
    /// names it).
    #[must_use]
    pub fn of_endpoint(endpoint: &NetworkEndpoint) -> Option<Self> {
        if endpoint.op == op::FETCH {
            let (scheme, authority) = endpoint.dest.split_once("://")?;
            Some(Self {
                authority: authority.into(),
                secure: scheme == "https",
                any_port: false,
                open: false,
            })
        } else if endpoint.op == op::OPEN && !endpoint.dest.starts_with("unix:") {
            Some(Self {
                authority: endpoint.dest.clone(),
                secure: matches!(
                    endpoint.flags & need_flag::TLS_MASK,
                    need_flag::TLS_REQUIRED | need_flag::TLS_MUTUAL
                ),
                any_port: false,
                open: true,
            })
        } else {
            None
        }
    }

    /// Whether this entry lifts `dialled` (an endpoint's [`ReachOrigin::of_endpoint`]): the same secure flag and
    /// the exact authority, or, for the loopback any-port form, the same loopback host at any port. A `tcp://`
    /// entry lifts an OPEN at its exact authority, in any TLS mode, and nothing else.
    #[must_use]
    pub fn covers(&self, dialled: &ReachOrigin) -> bool {
        if dialled.any_port {
            return false;
        }
        if self.open {
            return dialled.open && self.authority == dialled.authority;
        }
        if self.secure != dialled.secure {
            return false;
        }
        if !self.any_port {
            return self.authority == dialled.authority;
        }
        dialled
            .authority
            .rsplit_once(':')
            .is_some_and(|(host, port)| host == &*self.authority && !port.is_empty())
    }

    /// Whether the origin's host is written as loopback: `localhost` or a name under `.localhost`, an IPv4
    /// address in 127.0.0.0/8, or `[::1]` (a v4-mapped loopback included).
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        let host = match self.authority.strip_prefix('[') {
            Some(v6) => v6.split_once(']').map_or(v6, |(host, _)| host),
            None => self
                .authority
                .rsplit_once(':')
                .map_or(&*self.authority, |(host, _)| host),
        };
        match host.parse::<IpAddr>() {
            Ok(ip) => ip.to_canonical().is_loopback(),
            Err(_) => host == "localhost" || host.ends_with(".localhost"),
        }
    }
}

impl std::fmt::Display for ReachOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = match (self.open, self.secure) {
            (true, _) => "tcp",
            (false, true) => "https",
            (false, false) => "http",
        };
        let any = if self.any_port { ":*" } else { "" };
        write!(f, "{scheme}://{}{any}", self.authority)
    }
}

/// One kernel-checked operation, retaining exact authority through all awaited network stages.
/// `registration` is the one-based frozen endpoint ordinal, zero for restrictive ordinary use.
/// `lifted`: the instance's operator-written `private_reach` names this endpoint's origin
/// ([`ReachOrigin`]); set by the kernel's admission alone, never from plugin data.
#[derive(Clone, Debug)]
pub struct NetworkPermit {
    pub lease: NetworkLease,
    pub instance: u64,
    pub registration: u32,
    pub endpoint: NetworkEndpoint,
    pub lifted: bool,
}
impl NetworkPermit {
    pub fn class(&self) -> u32 {
        self.endpoint.flags >> 16
    }
    /// Whether this permit's dials may reach a private or loopback address: only when the instance's
    /// operator-written `private_reach` names the origin ([`NetworkPermit::lifted`]). A stated class grants none:
    /// operator infrastructure and loopback-allowed are refused private addresses like every other class.
    #[must_use]
    pub fn private_reach(&self) -> bool {
        self.lifted
    }
    /// The class the destination guard judges this permit's dials under. Unlifted: the stated class, whose
    /// private and loopback addresses the guard refuses (every class). Lifted (the instance's `private_reach`
    /// names the origin), whatever the stated class: loopback-allowed for an origin written on loopback (so a
    /// loopback name reaches loopback alone), operator infrastructure for any other (a secured origin, or an OPEN
    /// a `tcp://` entry names), each with the permit's reach. The guard's cloud-metadata, link-local,
    /// obfuscated-encoding and per-dial resolved-address refusals hold in both, unchanged. Every other use of the
    /// class (scheme rule, trust roots, reuse key) keeps the stated one.
    #[must_use]
    pub fn judged_class(&self) -> u32 {
        let class = self.class();
        if !self.lifted {
            return class;
        }
        match ReachOrigin::of_endpoint(&self.endpoint) {
            Some(origin) if !origin.is_loopback() && (origin.secure || origin.open) => {
                egress::OPERATOR_INFRASTRUCTURE
            }
            _ => egress::LOOPBACK_ALLOWED,
        }
    }
}
