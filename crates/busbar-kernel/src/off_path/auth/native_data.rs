// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code for `auth::native_data`: what a native route is bound with, written once when the
//! candidate's listener plan binds the route (`NativeDataRoute::bind`, `NativeSignedRoute::bind`,
//! `NativeUpgradeRoute::bind`) and then only read on each request.

use std::sync::Arc;

use crate::auth::native_chain::NativeChain;

/// An auth instance's `D_CHALLENGE` written for one route (KA-F9/F45): `{public_url}` becomes core's
/// public base URL (trailing `/` dropped) and `{mount}` the route's plane mount, the part of the
/// seat's public URL below that base (`""` at the root). `None` when the text needs a URL the
/// operator did not configure, a written URL could break the header's quoting, or the result is not
/// a header value: the route then keeps its plane's own challenge. Off the request path: written
/// when the route is bound (`auth::native_keys::route_challenge`).
pub(crate) fn instance_challenge(
    text: &str,
    public_url: Option<&str>,
    seat_url: Option<&str>,
) -> Option<Box<str>> {
    let quotable = |url: &str| {
        url.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    };
    let mut written = text.to_owned();
    if written.contains("{public_url}") || written.contains("{mount}") {
        let base = public_url?.trim_end_matches('/');
        let mount = match seat_url {
            Some(seat) => seat.trim_end_matches('/').strip_prefix(base)?,
            None => "",
        };
        if !quotable(base) || !quotable(mount) {
            return None;
        }
        written = written
            .replace("{public_url}", base)
            .replace("{mount}", mount);
    }
    written
        .bytes()
        .all(|b| b == b' ' || b == b'\t' || b.is_ascii_graphic())
        .then(|| written.into_boxed_str())
}

/// The credential carriers a native route is judged on, lowercase and once each: `authorization` (the
/// bearer the scan below reads), every D_CRED_HEADER its chain's instances declare, and the route's own
/// D_ROUTE_CRED_HEADER. Built once when the route is bound and kept by the route's completion (released
/// with its slot); every request on the route withholds exactly these from the plane. Off the request
/// path in the kernel: every kernel caller is a route bind. The listener's unrouted and core-key
/// refusals (`busbar::root`) also read it, on a refusal only.
pub fn withheld_carriers(chain: &NativeChain, cred_header: Option<&str>) -> Arc<[Box<str>]> {
    let mut carriers: Vec<Box<str>> = Vec::new();
    for name in std::iter::once("authorization")
        .chain(chain.carriers())
        .chain(chain.key_carriers())
        .chain(cred_header)
    {
        if !carriers
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
        {
            carriers.push(name.to_ascii_lowercase().into_boxed_str());
        }
    }
    carriers.into()
}
