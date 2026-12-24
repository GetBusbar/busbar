// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one `private_reach` grammar: the exact origins an operator lets an instance reach on a
//! private or loopback address, and the match of a dial against them.

use super::{IpAddr, canonical_network_authority, host_is_loopback};
use crate::need::{need_flag, op};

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
                return Err(
                    "only a loopback host takes any port (`localhost:*`, `127.0.0.1:*` or `[::1]:*`); every other entry is an exact origin",
                );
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
        if let Some((low, _)) = rest.split_once('-')
            && low.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
        {
            return Err("an entry names one host: no IP range");
        }
        // A `tcp` entry has no scheme default: its port is written (the canonical reader refuses one without).
        let default_port = (!open).then_some(port);
        let authority = canonical_network_authority(rest, default_port)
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
            return Err(
                "an `http` entry must name a loopback host (localhost, 127.0.0.0/8 or [::1]): plaintext private reach is to loopback only",
            );
        }
        Ok(origin)
    }

    /// Extracts the origin of a canonical `FETCH` or TCP `OPEN` endpoint (`None` for `unix:` paths).
    #[must_use]
    pub fn of_endpoint(endpoint_op: u32, flags: u32, dest: &str) -> Option<Self> {
        if endpoint_op == op::FETCH {
            let (scheme, authority) = dest.split_once("://")?;
            Some(Self {
                authority: authority.into(),
                secure: scheme == "https",
                any_port: false,
                open: false,
            })
        } else if endpoint_op == op::OPEN && !dest.starts_with("unix:") {
            Some(Self {
                authority: dest.into(),
                secure: matches!(
                    flags & need_flag::TLS_MASK,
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
    /// An `http(s)://` entry covers fetches only, never a raw OPEN on the same authority.
    #[must_use]
    pub fn covers(&self, dialled: &ReachOrigin) -> bool {
        if dialled.any_port || self.open != dialled.open {
            return false;
        }
        if self.open {
            return self.authority == dialled.authority;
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

    /// Whether the origin host is loopback (`localhost`, `127.0.0.0/8`, or `[::1]`; never `*.localhost`).
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        let host = match self.authority.strip_prefix('[') {
            Some(v6) => v6.split_once(']').map_or(v6, |(host, _)| host),
            None => self
                .authority
                .rsplit_once(':')
                .map_or(&*self.authority, |(host, _)| host),
        };
        host_is_loopback(host)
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
