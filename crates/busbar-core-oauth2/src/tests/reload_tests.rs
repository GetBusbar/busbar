// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use busbar_kernel::issuer::seam::{IssuerBuild, IssuerHandle};
use oauth_as::store::Storage as _;

async fn generation(prior: Option<&IssuerHandle>) -> IssuerHandle {
    crate::testkit::generation(crate::testkit::awake(
        Some(&crate::config::OauthAsCfg::default()),
        vec![crate::testkit::RESOURCE.to_string()],
        prior.cloned(),
        crate::testkit::memory_store().await,
    ))
    .await
}

fn client(id: &str) -> oauth_as::client::Client {
    oauth_as::client::Client {
        client_id: oauth_as::client::ClientId::new(id),
        auth: oauth_as::client::ClientAuth::Public,
        grant_types: vec![oauth_as::grant::GrantType::AuthorizationCode],
        redirect_uris: vec!["https://app.example.com/cb".to_string()],
        allowed_scopes: oauth_as::scope::ScopeSet::default(),
        default_scopes: oauth_as::scope::ScopeSet::default(),
        name: None,
        registration: None,
    }
}

#[tokio::test]
async fn a_reload_carries_the_servers_records_sessions_and_key() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let until = SystemTime::now() + Duration::from_secs(300);

    let boot = generation(None).await;
    let first = crate::testkit::serving_of(&boot);
    {
        assert!(matches!(
            first.server().store().claim_replay_id("jti-1", until).await,
            Ok(true)
        ));
        first
            .server()
            .store()
            .put_client(client("registered-1"))
            .await
            .expect("the client is stored");
    }
    let session = first
        .open_session("operator", "session-1".to_string())
        .await
        .expect("the store keeps the session");
    first
        .stake(&session, crate::consent::Key::of("request-1"), true)
        .await
        .expect("the store keeps the answer");
    let key = first.server().jwks();
    assert!(key.is_some(), "the server publishes its key");

    let reload = generation(Some(&boot)).await;
    let second = crate::testkit::serving_of(&reload);
    assert!(
        !std::ptr::eq(first, second),
        "the reload built a new generation"
    );
    {
        assert!(
            matches!(
                second
                    .server()
                    .store()
                    .claim_replay_id("jti-1", until)
                    .await,
                Ok(false)
            ),
            "a `jti` seen before the reload is a replay after it"
        );
        assert!(
            matches!(
                second
                    .server()
                    .store()
                    .get_client(&oauth_as::client::ClientId::new("registered-1"))
                    .await,
                Ok(Some(_))
            ),
            "a client registered before the reload is known after it"
        );
    }
    assert!(
        second
            .is_staked(&session, &crate::consent::Key::of("request-1"))
            .await,
        "the operator's consent session and its staked answer survive the reload"
    );
    assert_eq!(
        second.server().jwks(),
        key,
        "the generated key the issued tokens verify against survives the reload"
    );
}

/// A reload that goes dormant (here: `public_url` removed) and a later one that wakes hand the
/// server's state on: the registration budget and records are the same ones.
#[tokio::test]
async fn a_dormant_generation_carries_the_state_to_the_next_that_wakes() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let boot = generation(None).await;
    let key = crate::testkit::serving_of(&boot).server().jwks();
    crate::testkit::serving_of(&boot)
        .server()
        .store()
        .put_client(client("registered-1"))
        .await
        .expect("the client is stored");

    let dormant = crate::testkit::generation(IssuerBuild {
        public_url: None,
        ..crate::testkit::awake(
            None,
            vec![crate::testkit::RESOURCE.to_string()],
            Some(Arc::clone(&boot)),
            crate::testkit::memory_store().await,
        )
    })
    .await;
    assert!(crate::issuer::serving(&dormant).is_none());

    let woken = generation(Some(&dormant)).await;
    let woken = crate::testkit::serving_of(&woken);
    assert!(matches!(
        woken
            .server()
            .store()
            .get_client(&oauth_as::client::ClientId::new("registered-1"))
            .await,
        Ok(Some(_))
    ));
    assert_eq!(woken.server().jwks(), key);
}

/// #140: the admin listener is bound once at boot and the approval pages are published at its
/// address, so an apply that names another one (a changed `admin_listen` or `admin_tls`) never
/// moves what is published: the boot address stays until a restart.
#[tokio::test]
async fn a_reload_that_moves_the_admin_listener_keeps_the_bound_address() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let boot = generation(None).await;
    let moved = crate::testkit::generation(IssuerBuild {
        admin_origin: Ok("https://127.0.0.1:8081".to_string()),
        ..crate::testkit::awake(
            None,
            vec![crate::testkit::RESOURCE.to_string()],
            Some(Arc::clone(&boot)),
            crate::testkit::memory_store().await,
        )
    })
    .await;
    let issuer = crate::testkit::serving_of(&moved);
    assert_eq!(issuer.admin_origin(), Some(crate::testkit::ADMIN_ORIGIN));
    assert_eq!(
        issuer.consent_url().as_deref(),
        Some(format!("{}/oauth/consent", crate::testkit::ADMIN_ORIGIN).as_str())
    );

    // Nor does a reload wake approval flows a non-loopback boot could not publish.
    let unknown = crate::testkit::generation(IssuerBuild {
        admin_origin: Err("not loopback".to_string()),
        ..crate::testkit::awake(
            None,
            vec![crate::testkit::RESOURCE.to_string()],
            None,
            crate::testkit::memory_store().await,
        )
    })
    .await;
    let reloaded = generation(Some(&unknown)).await;
    assert_eq!(crate::testkit::serving_of(&reloaded).admin_origin(), None);
}
