// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The outbound side of a `Target.upstream` exchange (IF §8.6 UpCarrier.outbound, §12.18 "upstream bindings",
//! §13 "the upstream head order"): which of the plane's facts reach that
//! binding (O_SCOPE only for a STYLE_SCOPE binding, O_CALLER_GRANT only for a STYLE_CALLER one), and the head the
//! binding's `outbound` sees: the plane's lines, then the transport's `defaults` the head lacks, never one of the
//! handshake names the carrying transport declares it owns (D_OWNED_HEAD).

use std::ops::ControlFlow;

use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_ports::auth::Lines;

use crate::upstreams::UpstreamAuth;

/// Whether `name` is one of the protocol handshake lines the carrying transport writes itself after `outbound`
/// (§8.7 `emit`), as that transport declares them (D_OWNED_HEAD, `TransportPort::owned_head`): core keeps no
/// list of its own. Core drops them, ASCII case-insensitively, from the plane's head and from `defaults` before
/// `outbound`, so no auth style sees or signs them and the wire never carries two of one.
#[must_use]
pub fn framer_owned<S: AsRef<str>>(owned: &[S], name: &str) -> bool {
    owned.iter().any(|n| n.as_ref().eq_ignore_ascii_case(name))
}

/// The plane's UP_SCOPE as O_SCOPE: sent only to a STYLE_SCOPE binding; otherwise dropped (CredKey.scope zero).
#[must_use]
pub fn scope_for<'a>(binding: &UpstreamAuth, up_scope: Option<&'a str>) -> Option<&'a str> {
    up_scope.filter(|_| binding.scoped)
}

/// The head a binding's `outbound` sees (§13 round 22, round 23): the plane's PAIR* lines in order, then each
/// line of the carrying transport's `defaults(ROLE_CLIENT)` whose name the plane's head lacks (ASCII
/// case-insensitive), with every name the carrying transport declares it owns (D_OWNED_HEAD) dropped from both.
/// A plane line that states its own value keeps it (the default is not added).
///
/// The plane's lines and the defaults are read where they already live, each time the binding reads the
/// head: no list of pairs is built for it. Lent to the binding as `Head::Lent`.
pub struct UpstreamHead<'a, P, D> {
    /// The plane's PAIR* lines.
    pub plane: &'a [P],
    /// The carrying transport's `defaults(ROLE_CLIENT)`.
    pub defaults: &'a [D],
    /// The carrying transport's declared D_OWNED_HEAD names (`TransportPort::owned_head`).
    pub owned: &'a [Box<str>],
}

impl<P: Line, D: Line> Lines for UpstreamHead<'_, P, D> {
    fn each(&self, line: &mut dyn FnMut(Pair<'_>) -> ControlFlow<()>) -> ControlFlow<()> {
        each_line(self.plane, self.defaults, self.owned, line)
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
    owned: &[Box<str>],
    line: &mut dyn FnMut(Pair<'_>) -> ControlFlow<()>,
) -> ControlFlow<()> {
    for stated in plane.iter().filter_map(Line::pair) {
        if !framer_owned(owned, stated.name.get()) {
            line(stated)?;
        }
    }
    for default in defaults.iter().filter_map(Line::pair) {
        let name = default.name.get();
        if framer_owned(owned, name)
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
    Some(std::borrow::Cow::Owned(
        crate::cold::auth::chain::authority_with_port(host, port),
    ))
}
