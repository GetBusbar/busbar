// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The outbound side of a `Target.upstream` exchange (IF §8.6 UpCarrier.outbound, §12.18 "upstream bindings",
//! §13 "the upstream head order"): which of the plane's facts reach that
//! binding (O_SCOPE only for a STYLE_SCOPE binding, O_CALLER_GRANT only for a STYLE_CALLER one), and the head the
//! binding's `outbound` sees: the plane's lines, then the transport's `defaults` the head lacks, never one of the
//! four handshake names the framer owns.

use std::ops::ControlFlow;

use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_ports::auth::Lines;

use crate::upstreams::UpstreamAuth;

/// The protocol handshake lines a framer adds itself after `outbound` (§8.7 `emit`, a closed list). Core drops
/// them, ASCII case-insensitively, from the plane's head and from `defaults` before `outbound`, so no auth style
/// sees or signs them and the wire never carries two of one.
const FRAMER_OWNED: [&str; 4] = [
    "upgrade",
    "connection",
    "sec-websocket-key",
    "sec-websocket-version",
];

/// Whether `name` is one of `FRAMER_OWNED`.
#[must_use]
pub fn framer_owned(name: &str) -> bool {
    FRAMER_OWNED.iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// The plane's UP_SCOPE as O_SCOPE: sent only to a STYLE_SCOPE binding; otherwise dropped (CredKey.scope zero).
#[must_use]
pub fn scope_for<'a>(binding: &UpstreamAuth, up_scope: Option<&'a str>) -> Option<&'a str> {
    up_scope.filter(|_| binding.scoped)
}

/// The head a binding's `outbound` sees (§13 round 22, round 23): the plane's PAIR* lines in order, then each
/// line of the carrying transport's `defaults(ROLE_CLIENT)` whose name the plane's head lacks (ASCII
/// case-insensitive), with every `FRAMER_OWNED` name dropped from both. A plane line that states its own value
/// keeps it (the default is not added).
///
/// The plane's lines and the defaults are read where they already live, each time the binding reads the
/// head: no list of pairs is built for it. Lent to the binding as `Head::Lent`.
pub struct UpstreamHead<'a, P, D> {
    /// The plane's PAIR* lines.
    pub plane: &'a [P],
    /// The carrying transport's `defaults(ROLE_CLIENT)`.
    pub defaults: &'a [D],
}

impl<P: Line, D: Line> Lines for UpstreamHead<'_, P, D> {
    fn each(&self, line: &mut dyn FnMut(Pair<'_>) -> ControlFlow<()>) -> ControlFlow<()> {
        each_line(self.plane, self.defaults, line)
    }
}

/// One head line as a pair view: a line whose name is not text is no line of the head.
pub trait Line: Sync {
    /// The line as a pair, or `None` when its name is not text.
    fn pair(&self) -> Option<Pair<'_>>;
}

impl Line for Pair<'_> {
    fn pair(&self) -> Option<Pair<'_>> {
        Some(*self)
    }
}

impl Line for (Vec<u8>, Vec<u8>) {
    fn pair(&self) -> Option<Pair<'_>> {
        let name = std::str::from_utf8(&self.0).ok()?;
        Some(Pair {
            name: Str::new(name),
            value: Bytes::new(&self.1),
        })
    }
}

impl Line for (&str, &[u8]) {
    fn pair(&self) -> Option<Pair<'_>> {
        Some(Pair {
            name: Str::new(self.0),
            value: Bytes::new(self.1),
        })
    }
}

/// The plane's lines not framer-owned, then each default neither framer-owned nor stated by one of them.
fn each_line<P: Line, D: Line>(
    plane: &[P],
    defaults: &[D],
    line: &mut dyn FnMut(Pair<'_>) -> ControlFlow<()>,
) -> ControlFlow<()> {
    for stated in plane.iter().filter_map(Line::pair) {
        if !framer_owned(stated.name.get()) {
            line(stated)?;
        }
    }
    for default in defaults.iter().filter_map(Line::pair) {
        let name = default.name.get();
        if framer_owned(name)
            || plane
                .iter()
                .filter_map(Line::pair)
                .any(|stated| stated.name.get().eq_ignore_ascii_case(name))
        {
            continue;
        }
        line(default)?;
    }
    ControlFlow::Continue(())
}

/// The authority core adds to the upstream head: host, then `:port` only when the URL states a port other than
/// its scheme's default. The bare host is lent from `url`; only a stated port is written.
#[must_use]
pub fn authority(url: &url::Url) -> Option<std::borrow::Cow<'_, str>> {
    let host = url.host_str()?;
    let Some(port) = url.port() else {
        return Some(std::borrow::Cow::Borrowed(host));
    };
    // The host, then `:` and at most five port digits, written into the one buffer returned.
    let mut out = String::with_capacity(host.len() + 6);
    out.push_str(host);
    {
        use std::fmt::Write as _;
        let _ = write!(out, ":{port}");
    }
    Some(std::borrow::Cow::Owned(out))
}
