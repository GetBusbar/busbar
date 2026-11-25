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

/// One reader of a seat's gate, as the ONE derivation of what that gate consumes ([`gate_consumed`]) takes it
/// (CALLER-KEY B5 as ruled, designer 2A-sec-B and 2A-sec-A 16:12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateReader<'a> {
    /// A head field the reader reads a credential from: a chain position's declared carrier (a cookie carrier as
    /// the field `cookie`), a field the `keys` member reads a key from.
    Reads(&'a str),
    /// A reader whose declaration is absent or cannot be read (a chain position that declares no carrier): FAIL
    /// CLOSED, it is taken to read `authorization` and `cookie`.
    Undeclared,
    /// A reader of `authorization` by construction: core's ticket verifier on a seat with a ticket desk, the
    /// admin seat's gate.
    Authorization,
}

/// THE ONE STATEMENT of what the gate of a native seat consumes (CALLER-KEY B5 as ruled, designer 2A-sec-B and
/// 2A-sec-A 16:12), lowercase and once each: every field a reader of that seat reads ([`GateReader`]), and the field
/// the issuer owner carries a proof of possession in when the build links one (`issuer::seam::proof_field`; a
/// judged proof is spent). `authorization` is in it exactly when a reader of the seat reads it (a chain position's
/// carrier, the `keys` carrier, the ticket verifier, the admin seat, or an undeclared position), never
/// unconditionally: the 1.5.5 passthrough recipe (the caller's own key in `Authorization` through an open relay)
/// stays expressible, and a credential the gate judged on is still never lent (rule 2). Every reader takes it
/// from here, once, off the request path, so they never disagree: assembly (BUSBAR-3414,
/// `config::caller_chain_carriers`), the list a route withholds ([`withheld_carriers`], [`withheld_on_seat`]) and
/// the gate's own reading (`NativeChain::consumes`).
pub fn gate_consumed<'a>(readers: impl IntoIterator<Item = GateReader<'a>>) -> Arc<[Box<str>]> {
    fn take(carriers: &mut Vec<Box<str>>, name: &str) {
        if !carriers
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
        {
            carriers.push(name.to_ascii_lowercase().into_boxed_str());
        }
    }
    let mut carriers: Vec<Box<str>> = Vec::new();
    for reader in readers {
        match reader {
            GateReader::Reads(name) => take(&mut carriers, name),
            GateReader::Undeclared => {
                take(&mut carriers, "authorization");
                take(&mut carriers, "cookie");
            }
            GateReader::Authorization => take(&mut carriers, "authorization"),
        }
    }
    if let Some(proof) = crate::issuer::seam::proof_field() {
        take(&mut carriers, proof);
    }
    carriers.into()
}

/// The credential carriers a native route is judged on: what its chain's gate consumes ([`gate_consumed`] over
/// [`NativeChain::gate_readers`]). Built once when the route is bound and kept by the route's completion
/// (released with its slot); every request on the route withholds exactly these from the plane. Off the request
/// path in the kernel: every kernel caller is a route bind. The listener's unrouted and core-key refusals
/// (`busbar::root`) also read it, on a refusal only.
pub fn withheld_carriers(chain: &NativeChain) -> Arc<[Box<str>]> {
    withheld_on_seat(chain, false)
}

/// [`withheld_carriers`] on a seat whose ticket desk is open (`ticket_desk`): core's ticket verifier reads
/// `authorization` there, so it is a reader of that seat's gate too ([`GateReader::Authorization`]).
pub fn withheld_on_seat(chain: &NativeChain, ticket_desk: bool) -> Arc<[Box<str>]> {
    gate_consumed(
        chain
            .gate_readers()
            .chain(ticket_desk.then_some(GateReader::Authorization)),
    )
}
