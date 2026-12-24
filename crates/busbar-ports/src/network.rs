// SPDX-License-Identifier: Apache-2.0
//! Host-only direct-Need endpoint vocabulary. CHECK facts are configuration-parser output;
//! the kernel owns freezing and admission. These types are never plugin ABI records.

pub use busbar_contract::net::ReachOrigin;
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

    /// The origin a `private_reach` entry must cover to lift this endpoint (`None` for `unix:` paths).
    #[must_use]
    pub fn origin(&self) -> Option<ReachOrigin> {
        ReachOrigin::of_endpoint(self.op, self.flags, &self.dest)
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
        match self.endpoint.origin() {
            Some(origin) if !origin.is_loopback() && (origin.secure || origin.open) => {
                egress::OPERATOR_INFRASTRUCTURE
            }
            _ => egress::LOOPBACK_ALLOWED,
        }
    }
}
