// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's issuer is always built and serves only while its preconditions hold (OAUTH-CORE S1, S2,
//! S5, S9, S10): no identity, no store or no route that admits what it issues, and every public
//! path answers exactly as no route, no key is generated and no row is written.

use std::sync::Arc;

use axum::body::Body;
use busbar_contract::json::JsonContainerTrait as _;
use busbar_kernel::issuer::seam::{IssuerBuild, IssuerHandle, IssuerVerdict, Presentation};

use crate::config::{
    AUTHORIZE_PATH, DEVICE_AUTHORIZATION_PATH, JWKS_PATH, METADATA_PATH, PAR_PATH, REGISTER_PATH,
    REVOCATION_PATH, TOKEN_PATH,
};
use crate::testkit::{awake, generation, memory_store, serving_of, PUBLIC_URL, RESOURCE};

const OTHER_RESOURCE: &str = "https://gw.example.com/resource/b";

const NO_ROUTE: &str = r#"{"error":"not_found"}"#;

fn request(method: &str, path: &str) -> axum::extract::Request {
    http::Request::builder()
        .method(method)
        .uri(path)
        // A request naming a host is never an identity: nothing is derived from it.
        .header(http::header::HOST, "attacker.example")
        .header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(Body::empty())
        .expect("a test request is well formed")
}

/// Every public path, as the data listener routes it: `(method, path)`.
const PUBLIC_PATHS: [(&str, &str); 8] = [
    ("GET", METADATA_PATH),
    ("GET", JWKS_PATH),
    ("GET", AUTHORIZE_PATH),
    ("POST", TOKEN_PATH),
    ("POST", DEVICE_AUTHORIZATION_PATH),
    ("POST", REVOCATION_PATH),
    ("POST", REGISTER_PATH),
    ("POST", PAR_PATH),
];

/// The answer to `method path` on `handle`'s generation: status, headers and body.
async fn answer(
    handle: &IssuerHandle,
    method: &str,
    path: &str,
) -> (http::StatusCode, http::HeaderMap, String) {
    let issuer = crate::issuer::answering(handle, path);
    let request = request(method, path);
    let response = if path.starts_with(AUTHORIZE_PATH) {
        crate::routes::authorize_on(issuer, request).await
    } else {
        crate::routes::forward_on(issuer, request).await
    };
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .expect("the body is read whole");
    (
        parts.status,
        parts.headers,
        String::from_utf8(bytes.to_vec()).expect("a UTF-8 body"),
    )
}

/// Every public path answers exactly as no route.
async fn serves_nothing(handle: &IssuerHandle) {
    assert!(crate::issuer::serving(handle).is_none(), "dormant");
    for (method, path) in PUBLIC_PATHS {
        let (status, _, body) = answer(handle, method, path).await;
        assert_eq!(status, http::StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(body, NO_ROUTE, "{method} {path}");
    }
}

/// The kept signing key row of `store`, exactly as a reader of the store sees it.
async fn kept_key_row(
    store: Arc<busbar_kernel::persistence::facade::CoreStore>,
) -> Option<Vec<u8>> {
    crate::issuer::Carried::over(store)
        .expect("the store opens the issuer's scope")
        .store()
        .kept_signing_row()
        .await
        .expect("the store answers")
}

/// What `handle` answers about `token` presented as a bearer at `url`.
async fn judged(handle: &IssuerHandle, token: &str, url: &str) -> IssuerVerdict {
    let bearer = format!("Bearer {token}");
    let fields = [("authorization", bearer.as_str())];
    crate::issuer::seam_judge(
        handle,
        Presentation {
            method: "GET",
            url,
            fields: &fields,
        },
    )
    .await
}

fn json_of(body: &str) -> busbar_contract::json::Value {
    busbar_contract::json::parse_value(body.as_bytes()).expect("a JSON document")
}

#[tokio::test]
async fn no_public_url_serves_nothing() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let store = memory_store().await;
    let build = IssuerBuild {
        public_url: None,
        ..awake(None, vec![RESOURCE.to_string()], None, Arc::clone(&store))
    };
    let handle = generation(build).await;
    serves_nothing(&handle).await;
    assert_eq!(
        judged(&handle, "a.b.c", RESOURCE).await,
        IssuerVerdict::NotMine,
        "an issuer with no identity issued nothing"
    );
    assert_eq!(
        kept_key_row(store).await,
        None,
        "no key is generated and no row is written"
    );

    // A 1.6-dev block naming its own issuer does not stand in for public_url: the operator wrote
    // an identity that cannot be served, so the block is refused, naming the key.
    let legacy = crate::config::OauthAsCfg {
        issuer: Some(PUBLIC_URL.to_string()),
        ..Default::default()
    };
    let build = IssuerBuild {
        public_url: None,
        ..awake(
            Some(&legacy),
            vec![RESOURCE.to_string()],
            None,
            memory_store().await,
        )
    };
    let Err(refused) = crate::testkit::built(build).await else {
        panic!("an issuer.issuer with no public_url refuses the block");
    };
    assert!(
        refused.contains("issuer.issuer") && refused.contains("public_url"),
        "{refused}"
    );
}

#[tokio::test]
async fn no_block_serves_metadata_under_public_url() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let handle = generation(awake(
        None,
        vec![RESOURCE.to_string()],
        None,
        memory_store().await,
    ))
    .await;
    let (status, _, body) = answer(&handle, "GET", METADATA_PATH).await;
    assert_eq!(status, http::StatusCode::OK, "{body}");
    let metadata = json_of(&body);
    assert_eq!(metadata["issuer"], PUBLIC_URL, "the issuer is public_url");
    assert_eq!(
        metadata["authorization_endpoint"],
        format!("{PUBLIC_URL}{AUTHORIZE_PATH}")
    );
    assert_eq!(
        metadata["token_endpoint"],
        format!("{PUBLIC_URL}{TOKEN_PATH}")
    );
    assert_eq!(metadata["jwks_uri"], format!("{PUBLIC_URL}{JWKS_PATH}"));
    assert!(
        !body.contains("attacker.example"),
        "nothing is read from the request's Host"
    );

    let (status, _, body) = answer(&handle, "GET", JWKS_PATH).await;
    assert_eq!(status, http::StatusCode::OK, "{body}");
    assert!(
        json_of(&body)["keys"]
            .as_array()
            .is_some_and(|keys| !keys.is_empty()),
        "the key set publishes the signing key: {body}"
    );

    let (status, _, body) = answer(&handle, "POST", PAR_PATH).await;
    assert_eq!(
        (status, body.as_str()),
        (http::StatusCode::NOT_FOUND, NO_ROUTE),
        "the pushed authorization request endpoint is no route outside the FAPI 2.0 posture"
    );

    // The same with a 1.6-dev block whose issuer is public_url: it loads unchanged.
    let legacy = crate::config::OauthAsCfg {
        issuer: Some(format!("{PUBLIC_URL}/")),
        ..Default::default()
    };
    let handle = generation(awake(
        Some(&legacy),
        vec![RESOURCE.to_string()],
        None,
        memory_store().await,
    ))
    .await;
    assert_eq!(serving_of(&handle).identity().issuer(), PUBLIC_URL);

    // A block naming ANOTHER issuer never moves the identity: it is refused, naming the key.
    let moved = crate::config::OauthAsCfg {
        issuer: Some("https://old-as.example.com".to_string()),
        ..Default::default()
    };
    let Err(refused) = crate::testkit::built(awake(
        Some(&moved),
        vec![RESOURCE.to_string()],
        None,
        memory_store().await,
    ))
    .await
    else {
        panic!("an issuer.issuer other than public_url refuses the block");
    };
    assert!(
        refused.contains("issuer.issuer") && refused.contains("old-as.example.com"),
        "{refused}"
    );
}

/// The block from its JSON spelling, exactly as core hands it over.
fn block_of(block: busbar_contract::json::Value) -> busbar_contract::yaml::Value {
    let bytes = busbar_contract::json::to_vec(&block).expect("plain JSON");
    busbar_contract::yaml::from_slice(&bytes).expect("JSON is YAML")
}

/// A written `issuer:` block that cannot be built refuses the generation, so boot and apply are
/// refused, naming the key: never a dormant issuer and a warning. Checked before any precondition,
/// so a deployment that does not issue yet still learns its block is wrong.
#[tokio::test]
async fn a_written_block_that_cannot_be_built_refuses_naming_the_key() {
    use base64::Engine as _;
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let keyed = block_of(busbar_contract::json::json!({
        "signing_key": { "module": "fixture-source", "settings": { "slot": "AS_SIGNING_KEY" } },
    }));
    let with_key = |resources: Vec<String>, secrets: Vec<(String, &str)>, store| IssuerBuild {
        block: Some(keyed.clone()),
        secrets: secrets
            .into_iter()
            .map(|(path, value)| (path, busbar_contract::secure::SecureString::from(value)))
            .collect(),
        ..awake(None, resources, None, store)
    };
    let refused_naming = |refused: Result<IssuerHandle, String>, key: &str, case: &str| {
        let Err(refused) = refused else {
            panic!("{case}: a written block that cannot be built must not build");
        };
        assert!(refused.contains(key), "{case}: names {key}: {refused}");
    };
    let path = crate::config::SIGNING_KEY_PATH.to_string();
    let not_a_key = base64::engine::general_purpose::STANDARD.encode(b"not a PKCS#8 key");

    refused_naming(
        crate::testkit::built(with_key(
            vec![RESOURCE.to_string()],
            Vec::new(),
            memory_store().await,
        ))
        .await,
        "issuer.signing_key",
        "an unresolved signing_key reference",
    );
    refused_naming(
        crate::testkit::built(with_key(
            vec![RESOURCE.to_string()],
            vec![(path.clone(), "not base64 !!")],
            memory_store().await,
        ))
        .await,
        "issuer.signing_key",
        "a signing_key that is not base64",
    );
    refused_naming(
        crate::testkit::built(with_key(
            vec![RESOURCE.to_string()],
            vec![(path.clone(), not_a_key.as_str())],
            memory_store().await,
        ))
        .await,
        "issuer.signing_key",
        "a signing_key that is not a P-256 key",
    );
    // A precondition unmet (no route admits what it issues) does not hide a bad key.
    refused_naming(
        crate::testkit::built(with_key(
            Vec::new(),
            vec![(path.clone(), not_a_key.as_str())],
            memory_store().await,
        ))
        .await,
        "issuer.signing_key",
        "a bad signing_key with no protected resource",
    );
    // A block that is not the owner's settings.
    refused_naming(
        crate::testkit::built(IssuerBuild {
            block: Some(block_of(busbar_contract::json::json!(["not", "a", "map"]))),
            ..awake(None, vec![RESOURCE.to_string()], None, memory_store().await)
        })
        .await,
        "issuer",
        "a block that is not a mapping",
    );
    // A written block with no signing_key and no at-rest key in core custody to seal one.
    refused_naming(
        crate::testkit::built_in(
            awake(
                Some(&crate::config::OauthAsCfg::default()),
                vec![RESOURCE.to_string()],
                None,
                memory_store().await,
            ),
            None,
        )
        .await,
        "issuer.signing_key",
        "a written block nothing can sign for",
    );

    // The same block with a good key builds and serves.
    let der = crate::signer::Es256Key::generate_pkcs8().expect("generate a key");
    let good = base64::engine::general_purpose::STANDARD.encode(&der);
    let handle = crate::testkit::built(with_key(
        vec![RESOURCE.to_string()],
        vec![(path, good.as_str())],
        memory_store().await,
    ))
    .await
    .expect("a block with a good signing key builds");
    serving_of(&handle);
}

#[tokio::test]
async fn no_resource_and_two_resources_names_no_route() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    // No route admits what it would issue: it issues nothing.
    let none = generation(awake(None, Vec::new(), None, memory_store().await)).await;
    serves_nothing(&none).await;

    // Two resources, and a grant that names neither: the token's audience is the issuer itself,
    // which no audience-bound route admits. Never the first of the two.
    let two = generation(awake(
        None,
        vec![RESOURCE.to_string(), OTHER_RESOURCE.to_string()],
        None,
        memory_store().await,
    ))
    .await;
    let issuer = serving_of(&two);
    crate::testkit::register_client(issuer).await;
    let unnamed = crate::testkit::code_token(issuer, None, None).await;
    for url in [RESOURCE, OTHER_RESOURCE] {
        let IssuerVerdict::Live(issued) = judged(&two, &unnamed, url).await else {
            panic!("a held, unexpired token is live");
        };
        assert_eq!(issued.audience, PUBLIC_URL, "at {url}");
    }
    let signed = oauth_as::jwt::CompactJws::parse(&unnamed).expect("a JWT");
    assert_eq!(signed.claim_str("aud"), Some(PUBLIC_URL));

    // A grant that names one of them is for that one only.
    let named = crate::testkit::code_token(issuer, Some(OTHER_RESOURCE), None).await;
    let IssuerVerdict::Live(issued) = judged(&two, &named, OTHER_RESOURCE).await else {
        panic!("a held, unexpired token is live");
    };
    assert_eq!(issued.audience, OTHER_RESOURCE);
    let IssuerVerdict::Live(elsewhere) = judged(&two, &named, RESOURCE).await else {
        panic!("a held, unexpired token is live");
    };
    assert_ne!(
        elsewhere.audience, RESOURCE,
        "a token for one resource names no other"
    );

    // Exactly one resource: a grant that names none is for that one, as it always was.
    let one = generation(awake(
        None,
        vec![RESOURCE.to_string()],
        None,
        memory_store().await,
    ))
    .await;
    let issuer = serving_of(&one);
    crate::testkit::register_client(issuer).await;
    let unnamed = crate::testkit::code_token(issuer, None, None).await;
    let IssuerVerdict::Live(issued) = judged(&one, &unnamed, RESOURCE).await else {
        panic!("a held, unexpired token is live");
    };
    assert_eq!(issued.audience, RESOURCE);
}

#[tokio::test]
async fn non_loopback_admin_refuses_approval_flows_not_boot() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let unknown = busbar_kernel::issuer::seam::admin_origin("0.0.0.0:8081", false)
        .expect_err("a wildcard admin_listen has no address busbar can know");
    let build = IssuerBuild {
        admin_origin: Err(unknown),
        ..awake(None, vec![RESOURCE.to_string()], None, memory_store().await)
    };
    let handle = generation(build).await;
    let issuer = crate::issuer::serving(&handle).expect("boot is not refused: the issuer serves");
    assert_eq!(issuer.admin_origin(), None);
    assert_eq!(issuer.consent_url(), None, "no approval address is guessed");

    let (status, _, metadata) = answer(&handle, "GET", METADATA_PATH).await;
    assert_eq!(status, http::StatusCode::OK);
    assert!(
        !metadata.contains("8081") && !metadata.contains("/oauth/"),
        "no admin address is published: {metadata}"
    );

    let authorize = format!(
        "{AUTHORIZE_PATH}?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fclient.example%2Fcb\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
    );
    let (status, headers, page) = answer(&handle, "GET", &authorize).await;
    assert_eq!(status, http::StatusCode::FORBIDDEN, "{page}");
    assert!(page.contains("access_denied"), "{page}");
    assert!(
        headers.get(http::header::LOCATION).is_none(),
        "never sent to an unvalidated redirect_uri"
    );

    let (status, _, body) = answer(&handle, "POST", DEVICE_AUTHORIZATION_PATH).await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(json_of(&body)["error"], "unauthorized_client");
    assert!(
        !body.contains("verification_uri"),
        "no verification_uri is published: {body}"
    );
}

#[tokio::test]
async fn generated_key_is_store_kept_and_never_read_back() {
    use base64::Engine as _;
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let store = memory_store().await;
    let first = generation(awake(
        None,
        vec![RESOURCE.to_string()],
        None,
        Arc::clone(&store),
    ))
    .await;
    let published = serving_of(&first).server().jwks();
    assert!(published.is_some(), "a key was generated and is published");

    let row = kept_key_row(Arc::clone(&store))
        .await
        .expect("the generated key is kept in the core store");
    let row = String::from_utf8(row).expect("the row is text");
    assert!(
        busbar_kernel::governance::at_rest::sealed_kid(&row).is_some(),
        "the kept key is sealed under core's at-rest key, never stored in the clear"
    );
    assert!(
        base64::engine::general_purpose::STANDARD
            .decode(&row)
            .is_err(),
        "the row is not the key's own base64 document"
    );

    // Another node on the same store, holding the same at-rest key, signs with the same key.
    let second = generation(awake(
        None,
        vec![RESOURCE.to_string()],
        None,
        Arc::clone(&store),
    ))
    .await;
    assert_eq!(serving_of(&second).server().jwks(), published);

    // A node whose at-rest key cannot open it serves nothing rather than minting a second key.
    let stranger: Arc<crate::issuer::KeyCustody> = Arc::new(
        busbar_kernel::governance::at_rest::AtRestKeys::new(&[9_u8; 32], None),
    );
    let refused = crate::testkit::built_in(
        awake(None, vec![RESOURCE.to_string()], None, Arc::clone(&store)),
        Some(stranger),
    )
    .await
    .expect("with no block written, a key it cannot open leaves it dormant");
    assert!(crate::issuer::serving(&refused).is_none());

    // No at-rest key in core custody and no signing_key: nothing is generated, nothing kept.
    let bare = memory_store().await;
    let custodyless = crate::testkit::built_in(
        awake(None, vec![RESOURCE.to_string()], None, Arc::clone(&bare)),
        None,
    )
    .await
    .expect("with no block written, no custody leaves it dormant");
    serves_nothing(&custodyless).await;
    assert_eq!(kept_key_row(bare).await, None);

    // A key an earlier build kept in the clear is sealed where it lies, and still signs.
    let legacy_store = memory_store().await;
    let der = crate::signer::Es256Key::generate_pkcs8().expect("generate a key");
    let plain = base64::engine::general_purpose::STANDARD.encode(&der);
    let carried = crate::issuer::Carried::over(Arc::clone(&legacy_store)).expect("scope opens");
    carried
        .store()
        .submit(crate::shared::Shared::candidate(
            crate::shared::atomic_schema("key"),
            "signing",
            None,
            plain.clone().into_bytes(),
        ))
        .await
        .expect("the earlier build's row is written");
    let resealed = generation(awake(
        None,
        vec![RESOURCE.to_string()],
        None,
        Arc::clone(&legacy_store),
    ))
    .await;
    let row = String::from_utf8(kept_key_row(legacy_store).await.expect("kept")).expect("text");
    assert!(busbar_kernel::governance::at_rest::sealed_kid(&row).is_some());
    let configured = crate::issuer::Issuer::build(
        crate::testkit::identity(&crate::config::OauthAsCfg::default()),
        Some(&plain),
        vec![RESOURCE.to_string()],
        crate::cimd::unconnected(),
    )
    .await
    .expect("the same key, configured, builds");
    assert_eq!(
        serving_of(&resealed).server().jwks(),
        configured.server().jwks(),
        "the resealed key is the key it always was"
    );

    // Never read back: the authoring form of a block with no signing_key names no key.
    let authored = busbar_contract::yaml::to_value(
        crate::config::OauthAsCfg::default().authoring(&busbar_kernel::test_hooks::tokens::seal()),
    )
    .expect("the owner config serializes");
    let authored = format!("{authored:?}");
    assert!(
        !authored.contains(&plain) && !row.contains(&plain),
        "no key material in the readback or the row"
    );
}

#[tokio::test]
async fn no_store_is_dormant() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let build = IssuerBuild {
        store: None,
        ..awake(None, vec![RESOURCE.to_string()], None, memory_store().await)
    };
    let handle = generation(build).await;
    serves_nothing(&handle).await;
    assert_eq!(
        judged(&handle, "a.b.c", RESOURCE).await,
        IssuerVerdict::NotMine
    );
}

/// A built generation that is not yet settled with its protected resources fails closed: it issues
/// nothing and admits no credential (the store's answer, never `NotMine`). It publishes only its
/// metadata and key set, a verifier opened before the planes reads them, and the key is the one the
/// settled generation signs with. It is settled exactly once: the same resources again are a no-op,
/// other resources are refused.
#[tokio::test]
async fn an_unsettled_generation_fails_closed_and_settles_once() {
    let build = IssuerBuild {
        custody: Some(Arc::new(crate::testkit::custody())),
        ..awake(None, Vec::new(), None, memory_store().await)
    };
    let handle = crate::issuer::seam_build::<crate::NoConnections>(build)
        .await
        .expect("a generation with nothing written builds");
    assert!(
        crate::issuer::serving(&handle).is_none(),
        "unsettled serves nothing"
    );
    for (method, path) in PUBLIC_PATHS {
        let (status, _, body) = answer(&handle, method, path).await;
        if path == METADATA_PATH || path == JWKS_PATH {
            assert_eq!(status, http::StatusCode::OK, "{method} {path} is published");
        } else {
            assert_eq!(status, http::StatusCode::NOT_FOUND, "{method} {path}");
            assert_eq!(body, NO_ROUTE, "{method} {path}");
        }
    }
    let (_, _, published_keys) = answer(&handle, "GET", JWKS_PATH).await;
    let presented = Presentation {
        method: "GET",
        url: RESOURCE,
        fields: &[("authorization", "Bearer not-yet")],
    };
    assert_eq!(
        crate::issuer::seam_judge(&handle, presented).await,
        IssuerVerdict::Unavailable,
        "an unsettled generation admits nothing and never says NotMine"
    );

    let resources = vec![RESOURCE.to_string()];
    crate::issuer::seam_settle::<crate::NoConnections>(&handle, resources.clone())
        .await
        .expect("the first settlement builds the generation");
    assert!(
        crate::issuer::serving(&handle).is_some(),
        "settled over a resource, it serves"
    );
    let (_, _, settled_keys) = answer(&handle, "GET", JWKS_PATH).await;
    assert_eq!(
        published_keys, settled_keys,
        "it signs with the key it published"
    );
    crate::issuer::seam_settle::<crate::NoConnections>(&handle, resources)
        .await
        .expect("settling again with the same resources is a no-op");
    let refused = crate::issuer::seam_settle::<crate::NoConnections>(
        &handle,
        vec!["https://other.example/api".to_string()],
    )
    .await;
    assert!(
        refused.is_err(),
        "a second settlement naming other resources is refused"
    );
}

/// BUSBAR-4025: an issuer with no `issuer.signing_key` signs with the key generated for the
/// deployment and warns once (its tokens do not outlive the core store's key); an issuer holding a
/// configured key emits no such warning.
#[tokio::test]
async fn an_issuer_without_a_signing_key_warns_busbar_4025() {
    use base64::Engine as _;
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    {
        let (_guard, captured) = crate::capture_logs::capture_logs();
        let _generated = generation(awake(
            None,
            vec![RESOURCE.to_string()],
            None,
            memory_store().await,
        ))
        .await;
        let logged = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert_eq!(
            logged.matches("BUSBAR-4025").count(),
            1,
            "one WARN BUSBAR-4025 for the generated key: {logged}"
        );
        assert!(logged.contains("WARN"), "{logged}");
    }
    let (_guard, captured) = crate::capture_logs::capture_logs();
    let der = crate::signer::Es256Key::generate_pkcs8().expect("generate a key");
    let key = base64::engine::general_purpose::STANDARD.encode(&der);
    let keyed = block_of(busbar_contract::json::json!({
        "signing_key": { "module": "fixture-source", "settings": { "slot": "AS_SIGNING_KEY" } },
    }));
    let _configured = crate::testkit::built(IssuerBuild {
        block: Some(keyed),
        secrets: vec![(
            crate::config::SIGNING_KEY_PATH.to_string(),
            busbar_contract::secure::SecureString::from(key.as_str()),
        )],
        ..awake(None, vec![RESOURCE.to_string()], None, memory_store().await)
    })
    .await
    .expect("a configured key builds");
    let logged = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert!(
        !logged.contains("BUSBAR-4025"),
        "a configured signing key emits no BUSBAR-4025: {logged}"
    );
}
