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
        // Refuse destinations with userinfo or stray '@' across CHECK, freeze, and live intents.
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

/// Operator-configured `private_reach` origin (`https://host[:port]`, loopback `http://`,
/// loopback `scheme://host:*`, or `tcp://host:port` for `OPEN`). Never derived from plugin claims.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReachOrigin {
    pub authority: Box<str>,
    pub secure: bool,
    pub any_port: bool,
    pub open: bool,
}

const ANY_PORT_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

impl ReachOrigin {
    /// Parses a `private_reach` entry, rejecting paths, userinfo, non-loopback wildcards, IP ranges,
    /// and non-loopback `http://` origins.
    ///
    /// # Errors
    /// Returns a static rule message without echoing the rejected input.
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

    /// Extracts the origin of a checked `FETCH` or TCP `OPEN` endpoint (`None` for `unix:` paths).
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

    /// Whether this entry authorizes `dialled` (exact authority/scheme, loopback any-port, or `tcp://` OPEN).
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

    /// Whether the origin host is loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, or `[::1]`).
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

/// Kernel-admitted outbound operation permit; `lifted` is set only by kernel `private_reach` admission.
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
    /// Private/loopback reach is granted only when operator `private_reach` lifted this permit.
    #[must_use]
    pub fn private_reach(&self) -> bool {
        self.lifted
    }
    /// Egress class passed to the destination guard; lifted permits map loopback origins to
    /// `LOOPBACK_ALLOWED` and secured/OPEN non-loopback origins to `OPERATOR_INFRASTRUCTURE`.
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
