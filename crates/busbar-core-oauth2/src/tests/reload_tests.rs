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
/// address, so an apply that names another one (a changed `admin_listen` or `admin_tls`) is
/// refused while the issuer publishes them: the refusal names the keys and the address bound at
/// boot, and a restart moves it. A deployment that issues nothing published no page, so its
/// change waits for a restart as any bound listener's does.
#[tokio::test]
async fn a_reload_that_moves_the_admin_listener_is_refused() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let moved = |block: Option<&crate::config::OauthAsCfg>, prior: &IssuerHandle, store| {
        crate::testkit::built(IssuerBuild {
            admin_origin: Ok("https://127.0.0.1:8081".to_string()),
            ..crate::testkit::awake(
                block,
                vec![crate::testkit::RESOURCE.to_string()],
                Some(Arc::clone(prior)),
                store,
            )
        })
    };
    let refused_with = |refused: &str| {
        assert!(
            refused.contains("Restart busbar")
                && refused.contains("admin_listen")
                && refused.contains(crate::testkit::ADMIN_ORIGIN),
            "{refused}"
        );
    };

    // A written block, serving.
    let boot = generation(None).await;
    let Err(refused) = moved(
        Some(&crate::config::OauthAsCfg::default()),
        &boot,
        crate::testkit::memory_store().await,
    )
    .await
    else {
        panic!("a generation that moves the admin origin must not build");
    };
    refused_with(&refused);

    // No block, serving under public_url: its pages are published the same.
    let unwritten = crate::testkit::generation(crate::testkit::awake(
        None,
        vec![crate::testkit::RESOURCE.to_string()],
        None,
        crate::testkit::memory_store().await,
    ))
    .await;
    let Err(refused) = moved(None, &unwritten, crate::testkit::memory_store().await).await else {
        panic!("a serving issuer's admin origin does not move on a reload");
    };
    refused_with(&refused);

    // Nor does a reload publish approval pages a non-loopback boot could not publish.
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
    assert_eq!(crate::testkit::serving_of(&unknown).admin_origin(), None);
    let Err(refused) = crate::testkit::built(crate::testkit::awake(
        Some(&crate::config::OauthAsCfg::default()),
        vec![crate::testkit::RESOURCE.to_string()],
        Some(Arc::clone(&unknown)),
        crate::testkit::memory_store().await,
    ))
    .await
    else {
        panic!("a reload does not publish an admin origin the boot could not");
    };
    assert!(
        refused.contains("Restart busbar") && refused.contains("admin_listen"),
        "{refused}"
    );

    // A deployment that issues nothing: the change builds, dormant, keeping the boot address.
    let dormant = crate::testkit::generation(IssuerBuild {
        public_url: None,
        ..crate::testkit::awake(
            None,
            vec![crate::testkit::RESOURCE.to_string()],
            None,
            crate::testkit::memory_store().await,
        )
    })
    .await;
    let still = crate::testkit::built(IssuerBuild {
        public_url: None,
        admin_origin: Ok("https://127.0.0.1:8081".to_string()),
        ..crate::testkit::awake(
            None,
            vec![crate::testkit::RESOURCE.to_string()],
            Some(Arc::clone(&dormant)),
            crate::testkit::memory_store().await,
        )
    })
    .await
    .expect("a deployment that issues nothing is not refused for its admin listener");
    assert!(crate::issuer::serving(&still).is_none());
}
