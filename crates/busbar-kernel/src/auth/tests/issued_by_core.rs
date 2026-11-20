// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OAUTH-CORE section 3 (OAC-3): a credential core issued is judged by core alone, and the 401 of a
//! route whose chain admits one is core's to write. No plugin instance is involved in a core-issued
//! credential, so none states its challenge, and the route's plane needs to state none.

use super::route_challenge;

const PUBLIC_URL: &str = "https://gw.example.com";
const AUDIENCE: &str = "https://gw.example.com/resource";
const PLANE: &str =
    "Bearer resource_metadata=\"https://gw.example.com/.well-known/plane-stated/resource\"";

/// What the kernel's test issuer renders for [`AUDIENCE`]
/// (`issuer::issuer_seam_tests::owner_challenge`).
fn cores() -> Option<Box<str>> {
    crate::issuer::issuer_seam_tests::owner_challenge(AUDIENCE).map(String::into_boxed_str)
}

fn plane() -> Option<Box<str>> {
    Some(Box::from(PLANE))
}

/// A route whose chain names `keys` and states no challenge of its own, bound to an audience on a
/// deployment with a public URL, is answered with core's challenge for that audience: whether its
/// plane states one or not, and in place of the plane's.
#[test]
fn a_keys_route_bound_to_an_audience_is_challenged_by_core() {
    crate::issuer::issuer_seam_tests::owner();
    let core = cores();
    assert!(core.is_some(), "the test issuer renders a challenge");
    assert_eq!(
        route_challenge(
            None,
            true,
            Some(PUBLIC_URL),
            Some(PUBLIC_URL),
            Some(AUDIENCE),
            None
        ),
        core,
        "a [keys] chain on a plane that states no challenge: core writes it"
    );
    assert_eq!(
        route_challenge(
            None,
            true,
            Some(PUBLIC_URL),
            Some(PUBLIC_URL),
            Some(AUDIENCE),
            plane()
        ),
        core,
        "core's challenge, not the plane's, answers for a credential core issued"
    );
}

/// Core writes its challenge only where a credential it issued can be admitted: the chain names
/// `keys`, the route is bound to an audience (every credential core issues names one), and the
/// deployment has a public URL (its identity). Elsewhere the route keeps the plane's challenge, or
/// core's generic one. A chain instance that states a challenge answers with its own.
#[test]
fn core_challenges_only_where_its_credential_is_admitted() {
    crate::issuer::issuer_seam_tests::owner();
    let at = |instance: Option<&'static str>,
              keys: bool,
              public_url: Option<&'static str>,
              audience: Option<&'static str>,
              plane: Option<Box<str>>| {
        route_challenge(instance, keys, public_url, public_url, audience, plane)
    };
    let url = Some(PUBLIC_URL);
    let aud = Some(AUDIENCE);
    assert_eq!(at(None, false, url, aud, plane()), plane(), "no `keys`");
    assert_eq!(at(None, false, url, aud, None), None, "no `keys`, no plane");
    assert_eq!(at(None, true, url, None, plane()), plane(), "no audience");
    assert_eq!(
        at(None, true, url, None, None),
        None,
        "no audience, no plane"
    );
    assert_eq!(at(None, true, None, aud, None), None, "no public URL");
    assert_eq!(
        at(Some("Bearer realm=\"instance\""), true, url, aud, plane()).as_deref(),
        Some("Bearer realm=\"instance\""),
        "an instance's own challenge answers first"
    );
}
