// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE GATING PROOF: with `oauth_as:` absent (and no `public_url`) the issuer of core credentials is
//! built but dormant: it serves no route.
//!
//! This plane ships as three things at once — built in, taken as a published crate,
//! and INERT unless the operator's config asks for it — and only the third is a claim about running
//! behaviour, so only the third can be got wrong silently. A binary that links `oauth-as` and mounts
//! `/token` for every deployment is indistinguishable, from the outside, from one that does not,
//! right up until somebody points a scanner at it. This file is what makes the difference
//! observable.
//!
//! ## Why there are three tests and not one
//!
//! The obvious test — "with no config block, no `/authorize` in the route table" — is worth almost
//! nothing on its own, because it passes just as happily if the mount was deleted, if the plane
//! never worked, or if a route was renamed out from under the assertion. Each test below closes one
//! of those:
//!
//! 1. [`without_the_config_block_the_plane_serves_nothing`] is the claim itself.
//! 2. [`the_inventory_is_exactly_what_the_mount_registers`] is the FLOOR that makes (1) mean
//!    something: it takes the same two route tables, subtracts one from the other, and requires the
//!    difference to equal [`inventory`] EXACTLY. A route added to the authorization-server route mount
//!    and forgotten here fails as a surplus; a mount deleted fails as a shortfall. So (1) covering
//!    the inventory is (1) covering the whole plane.
//! 3. `an_absent_block_resolves_to_no_authorization_server` (in the OAuth owner unit tests) guards the layer above the router,
//!    where the realistic regression actually lives: nothing can mount an `AsPlane` that was never
//!    built, so the way this property dies is a `.unwrap_or_default()` on the config, not a stray
//!    `.route()` call.
//!
//! ## The inventory's shape is borrowed on purpose
//!
//! [`inventory`] destructures [`AsIdentity`] EXHAUSTIVELY, with no `..`, which is the same device
//! `config_validate::secret_refs` uses and for the same reason: a path field added to the identity
//! is then a COMPILE ERROR here until somebody has decided, in this file, whether it names a mounted
//! route. Omission is not something anybody has to remember.

use busbar_core_oauth2::config::{AsIdentity, OauthAsCfg};

use super::{application, AsDeployment};

/// The deployment's `public_url`: the issuer's only identity.
const ISSUER: &str = "https://as.example.com";

fn cfg() -> OauthAsCfg {
    OauthAsCfg {
        issuer: None,
        signing_key: None,
        key_id: None,
        default_grant: Vec::new(),
        access_token_ttl_secs: None,
        refresh_token_ttl_secs: None,
        fapi2: false,
        clients: Vec::new(),
    }
}

/// `block` deployed under [`ISSUER`].
fn deployed(block: &OauthAsCfg) -> AsDeployment<'_> {
    AsDeployment {
        public_url: ISSUER,
        block,
    }
}

/// The identity `block` validates to under [`ISSUER`].
fn identity(block: &OauthAsCfg) -> AsIdentity {
    AsIdentity::from_cfg(block, ISSUER).expect("valid")
}

fn inventory(id: &AsIdentity) -> Vec<String> {
    // Every path is fixed now (read through the identity's accessors); the exhaustive destructure
    // stays so a field added to the identity is a COMPILE error here until this file has decided
    // whether it names a mounted route.
    let AsIdentity {
        issuer: _,
        default_grant: _,
        access_token_ttl: _,
        refresh_token_ttl: _,
        key_id: _,
        signing_key: _,

        fapi2,

        clients: _,
    } = id;

    let mut paths = vec![
        id.metadata_path().to_string(),
        id.authorize_path().to_string(),
        id.token_path().to_string(),
        id.device_authorization_path().to_string(),
        id.revocation_path().to_string(),
        id.jwks_path().to_string(),
        id.register_path().to_string(),
    ];
    if *fapi2 {
        paths.push(id.par_path().to_string());
    }
    paths
}

fn served_paths(app: &busbar_kernel::state::App) -> std::collections::BTreeSet<String> {
    // The issuer's routes are mounted on every boot; a dormant or FAPI-off one is bound as no
    // route, so a path is SERVED only when it is mounted and the owner does not call it no route.
    busbar_kernel::base_data_core_lines(app)
        .into_iter()
        .map(|(path, _method, _auth)| path)
        .filter(|path| !busbar_kernel::issuer::seam::no_route(app.issuer(), path))
        .collect()
}

#[tokio::test]
async fn without_the_config_block_the_plane_serves_nothing() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let app = application(None, None).await;
    assert!(
        app.issuer().is_some(),
        "the issuer is always built (OAUTH-CORE section 2); with no block and no public_url it \
         is dormant, and the checks below prove it serves nothing"
    );
    let served = served_paths(&app);

    for path in inventory(&identity(&cfg())) {
        assert!(
            !served.contains(&path),
            "`oauth_as:` is absent, so `{path}` must not be mounted. A deployment that did not \
             ask to be an authorization server is not one, and this is the property the whole \
             built-in placement rests on."
        );
    }

    for path in &served {
        assert!(
            !path.starts_with("/.well-known/oauth-authorization-server"),
            "unconfigured, no RFC 8414 metadata document may be served; found `{path}`"
        );
    }
}

#[tokio::test]
async fn the_inventory_is_exactly_what_the_mount_registers() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let baseline = application(None, None).await;
    let without = served_paths(&baseline);

    let block = cfg();
    let app = application(Some(deployed(&block)), Some(&baseline)).await;
    assert!(app.issuer().is_some(), "the issuer is always built");
    let with = served_paths(&app);

    let added: std::collections::BTreeSet<String> = with.difference(&without).cloned().collect();
    let expected: std::collections::BTreeSet<String> =
        inventory(&identity(&block)).into_iter().collect();

    assert_eq!(
        added, expected,
        "the routes `oauth_as:` adds must be exactly the inventory this file gates on. A path in \
         `added` and not `expected` is a route the gating test above never looks for; a path in \
         `expected` and not `added` is a mount that no longer happens."
    );
    assert!(
        !expected.is_empty(),
        "an empty inventory would make the gating test pass by asserting nothing"
    );

    assert!(
        expected.contains("/register"),
        "`/register` is mounted whenever the plane is: registration is one of the three always-on \
         mechanisms, with no toggle"
    );
    assert!(
        without.is_subset(&with),
        "turning `oauth_as:` on must ADD routes and remove none: the plane is additive, and a \
         route it displaced would be an existing surface it silently took over"
    );
}

#[tokio::test]
async fn the_fapi2_posture_adds_exactly_the_par_endpoint() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let baseline = application(None, None).await;
    let without = served_paths(&baseline);
    let plain_app = application(Some(deployed(&cfg())), Some(&baseline)).await;
    let plain = served_paths(&plain_app);

    let mut block = cfg();
    block.fapi2 = true;
    let fapi2 = served_paths(
        application(Some(deployed(&block)), Some(&plain_app))
            .await
            .as_ref(),
    );

    let added: std::collections::BTreeSet<String> = fapi2.difference(&without).cloned().collect();
    let expected: std::collections::BTreeSet<String> =
        inventory(&identity(&block)).into_iter().collect();
    assert_eq!(
        added, expected,
        "under `fapi2: true` the routes `oauth_as:` adds must still be exactly the inventory"
    );
    assert_eq!(
        fapi2.difference(&plain).cloned().collect::<Vec<_>>(),
        vec!["/par".to_string()],
        "the posture adds the RFC 9126 endpoint and nothing else"
    );
    assert!(
        plain.is_subset(&fapi2),
        "the posture removes no plain endpoint"
    );
}

#[tokio::test]
async fn the_mounted_surface_and_the_app_state_cannot_disagree() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    // A route admitting core-issued credentials is what makes the issuer serve (a chain-less
    // deployment keeps it dormant, every path bound as no route), so the configured deployment
    // is the one whose chain verifies the issuer's own tokens.
    let app = super::application_with_resource_auth(Some(deployed(&cfg())), None, true).await;
    assert!(app.issuer().is_some(), "always built");
    let served = served_paths(&app);
    for path in inventory(&identity(&cfg())) {
        assert!(
            served.contains(&path),
            "`{path}` is derived from the configured identity, so the actual product router \
             built with that configuration must serve it"
        );
    }
}

/// #140: the operator approval pages are the ADMIN listener's, at fixed paths, declared `Admin`, and
/// mounted whether or not `oauth_as:` is on (each answers 404 while the server is off); the data
/// listener's inventory above names none of them.
#[tokio::test]
async fn the_admin_listener_declares_exactly_the_operator_approval_pages() {
    use busbar_contract::route::{RouteAuth, RouteMethod};
    use busbar_core_oauth2::config::{OPERATOR_CONSENT_PATH, OPERATOR_DEVICE_PATH};
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let _app = application(None, None).await;
    let operator: std::collections::HashSet<(String, RouteMethod, RouteAuth)> =
        busbar_kernel::admin_core_lines()
            .into_iter()
            .filter(|(path, _, _)| path.starts_with("/oauth/"))
            .collect();
    let expected: std::collections::HashSet<(String, RouteMethod, RouteAuth)> = [
        (OPERATOR_DEVICE_PATH, RouteMethod::Get),
        (OPERATOR_DEVICE_PATH, RouteMethod::Post),
        (OPERATOR_CONSENT_PATH, RouteMethod::Get),
        (OPERATOR_CONSENT_PATH, RouteMethod::Post),
    ]
    .into_iter()
    .map(|(path, method)| (path.to_string(), method, RouteAuth::Admin))
    .collect();
    assert_eq!(operator, expected);
    for (path, _, auth) in
        busbar_kernel::base_data_core_lines(&*application(Some(deployed(&cfg())), None).await)
    {
        assert!(
            auth != RouteAuth::Admin && !path.starts_with("/oauth/"),
            "the data listener declares an operator route: {path}"
        );
    }
}
