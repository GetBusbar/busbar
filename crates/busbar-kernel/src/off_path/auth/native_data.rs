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

/// THE ONE STATEMENT of what the gate of a native seat consumes (BYOK-MODEL B5, designer 2A-sec 15:48), lowercase
/// and once each: `authorization` (every native route's bearer scan and core's own ticket verifier read it,
/// whatever the chain declares), every field in `read` (the chain positions' declared carriers, a cookie carrier
/// as the field `cookie`; the `keys` member's carriers; the admin chain's operator carriers), and the field the
/// issuer owner carries a proof of possession in when the build links one (`issuer::seam::proof_field`; a judged
/// proof is spent). Both readers of it take it from here, so they never disagree: the gate, through the list a
/// route withholds ([`withheld_carriers`]), and assembly, whose caller carrier is never one the gate consumes
/// (`config::caller_chain_carriers`, `auth_bindings::caller_source::choose_carrier`). Off the request path.
pub fn gate_consumed<'a>(read: impl IntoIterator<Item = &'a str>) -> Arc<[Box<str>]> {
    fn take(carriers: &mut Vec<Box<str>>, name: &str) {
        if !carriers
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
        {
            carriers.push(name.to_ascii_lowercase().into_boxed_str());
        }
    }
    let mut carriers: Vec<Box<str>> = Vec::new();
    take(&mut carriers, "authorization");
    for name in read {
        take(&mut carriers, name);
    }
    if let Some(proof) = crate::issuer::seam::proof_field() {
        take(&mut carriers, proof);
    }
    carriers.into()
}

/// The credential carriers a native route is judged on: what its gate consumes ([`gate_consumed`]) over every
/// header D_CARRIER its chain's instances declare and the fields its `keys` member reads a key from. Built once
/// when the route is bound and kept by the route's completion (released with its slot); every request on the
/// route withholds exactly these from the plane. Off the request path in the kernel: every kernel caller is a
/// route bind. The listener's unrouted and core-key refusals (`busbar::root`) also read it, on a refusal only.
pub fn withheld_carriers(chain: &NativeChain) -> Arc<[Box<str>]> {
    gate_consumed(chain.carriers().chain(chain.key_carriers()))
}
