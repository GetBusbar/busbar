// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test fixture only: the signature arithmetic a signed route's bound auth instance answers by, restated
//! here because the instance is a plugin (protocols live in plugins) and these are core's chain tests
//! (HMAC-SHA256 over `{id}.{timestamp}.{body}`, five minutes either way). Core holds no signed-ingress
//! verifier (D6, CC-52): a signed route is verified only by its bound auth instance (auth-webhook-signature).
//! The kernel's chain tests stand that instance in with this check, so a wrong signature, a stale timestamp
//! and a changed body are refused by real arithmetic.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use busbar_contract::crypto;
use busbar_plugin_abi::types::Pair;

/// Clock tolerance either side of now, seconds.
pub(crate) const TOLERANCE_S: u64 = 300;

fn header<'a>(headers: &[Pair<'a>], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|p| p.name.get().eq_ignore_ascii_case(name))
        .and_then(|p| core::str::from_utf8(p.value.get()).ok())
}

/// The (webhook-id, webhook-timestamp) of a request that verified.
pub(crate) struct Verified<'a> {
    pub id: &'a str,
    pub timestamp: u64,
}

/// Headers present, timestamp inside the tolerance, one `v1,` signature matching under `secret`.
pub(crate) fn check<'a>(
    secret: &[u8],
    headers: &[Pair<'a>],
    body: &[u8],
    now_s: u64,
) -> Option<Verified<'a>> {
    let id = header(headers, "webhook-id")?;
    let ts = header(headers, "webhook-timestamp")?;
    let sigs = header(headers, "webhook-signature")?;
    let timestamp: u64 = ts.parse().ok()?;
    if now_s.abs_diff(timestamp) > TOLERANCE_S {
        return None;
    }
    let mac_key = crypto::HmacSha256Key::new(secret).ok()?;
    let mac = mac_key.sign_parts(&[id.as_bytes(), b".", ts.as_bytes(), b".", body]);
    let matched = sigs
        .split(' ')
        .filter_map(|candidate| candidate.strip_prefix("v1,"))
        .filter_map(|b64| STANDARD.decode(b64).ok())
        .fold(false, |hit, tag| hit | crypto::ct_eq(mac.as_slice(), &tag));
    matched.then_some(Verified { id, timestamp })
}
