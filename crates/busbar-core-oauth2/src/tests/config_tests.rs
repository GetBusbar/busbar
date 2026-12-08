// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueMutTrait as _, JsonValueTrait as _};

use crate::config::{AsCfgError, AsIdentity, OauthAsCfg, StaticClientCfg};

const PUBLIC_URL: &str = "https://gw.example.com";

/// The identity a block validates to under `public_url`.
fn under(cfg: &OauthAsCfg, public_url: &str) -> Result<AsIdentity, AsCfgError> {
    AsIdentity::from_cfg(cfg, public_url)
}

fn defaults() -> OauthAsCfg {
    OauthAsCfg::default()
}

#[test]
fn every_path_is_fixed_under_public_url() {
    let id = under(&defaults(), PUBLIC_URL).expect("valid");
    assert_eq!(id.issuer(), PUBLIC_URL, "the identity is public_url");
    assert_eq!(id.origin(), PUBLIC_URL);
    assert_eq!(
        id.metadata_path(),
        "/.well-known/oauth-authorization-server",
        "RFC 8414 section 3: an issuer with no path serves the bare well-known document"
    );
    assert_eq!(id.authorize_path(), "/authorize");
    assert_eq!(id.token_path(), "/token");
    assert_eq!(id.register_path(), "/register");
    assert_eq!(id.par_path(), "/par");
    assert_eq!(id.par_endpoint(), "https://gw.example.com/par");
    assert_eq!(id.jwks_uri(), "https://gw.example.com/jwks");
    assert_eq!(
        under(&defaults(), "https://gw.example.com/")
            .expect("a trailing slash names the same origin")
            .issuer(),
        PUBLIC_URL,
        "one spelling of the identity"
    );
}

#[test]
fn a_public_url_that_is_not_an_origin_names_no_issuer() {
    for bad in [
        "gw.example.com",
        "",
        "https://gw.example.com/tenant1",
        "https://gw.example.com?x=1",
        "https://gw.example.com#f",
        "https://as.example\\@evil.example",
        "https://\\@evil.example/as",
    ] {
        assert!(
            matches!(
                under(&defaults(), bad),
                Err(AsCfgError::PublicUrlNotAnOrigin(_))
            ),
            "`{bad}` was accepted as the issuer's identity"
        );
    }
}

#[test]
fn a_written_issuer_must_be_public_url() {
    let legacy = |issuer: &str| OauthAsCfg {
        issuer: Some(issuer.to_string()),
        ..defaults()
    };
    assert_eq!(
        under(&legacy(PUBLIC_URL), PUBLIC_URL)
            .expect("the 1.6-dev block loads unchanged")
            .issuer(),
        PUBLIC_URL
    );
    for moved in [
        "https://other.example.com",
        "https://gw.example.com/tenant1",
    ] {
        assert_eq!(
            under(&legacy(moved), PUBLIC_URL),
            Err(AsCfgError::IssuerDiffers(
                moved.to_string(),
                PUBLIC_URL.to_string()
            )),
            "an identity is never changed silently"
        );
    }
}

#[test]
fn a_default_grant_entry_that_is_not_a_scope_token_is_refused_at_boot() {
    let c = OauthAsCfg {
        default_grant: vec!["files:read".into(), "not a token".into()],
        ..defaults()
    };
    assert!(matches!(
        under(&c, PUBLIC_URL),
        Err(AsCfgError::ScopeNotAToken(_))
    ));
}

#[test]
fn the_fapi2_posture_is_off_unless_the_block_names_it() {
    let written: OauthAsCfg = json::from_value(&json::json!({})).expect("an empty block parses");
    assert!(!written.fapi2, "an unnamed `fapi2` must parse as off");
    let id = under(&written, PUBLIC_URL).expect("valid");
    assert!(
        !id.fapi2(),
        "the plain block must validate to the plain posture"
    );
}

#[test]
fn fapi2_true_turns_the_posture_on() {
    let written: OauthAsCfg =
        json::from_value(&json::json!({ "fapi2": true })).expect("a block naming fapi2 parses");
    assert!(under(&written, PUBLIC_URL).expect("valid").fapi2());
}

fn public_jwk() -> json::Value {
    json::json!({
        "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    })
}

fn with_client(client: json::Value) -> Result<AsIdentity, AsCfgError> {
    let written: OauthAsCfg = json::from_value(&json::json!({
        "clients": [client],
    }))
    .expect("the block parses");
    under(&written, PUBLIC_URL)
}

fn client(jwk: json::Value) -> json::Value {
    json::json!({
        "client_id": "fapi-client",
        "redirect_uris": ["https://client.example/cb"],
        "jwks": { "keys": [jwk] },
    })
}

#[test]
fn no_static_client_is_declared_unless_the_block_lists_one() {
    let written: OauthAsCfg = json::from_value(&json::json!({})).expect("parses");
    assert!(written.clients.is_empty());
    assert!(under(&written, PUBLIC_URL)
        .expect("valid")
        .clients
        .is_empty());
}

#[test]
fn a_static_private_key_jwt_client_with_a_public_jwk_validates() {
    let id = with_client(client(public_jwk())).expect("a well-formed static client validates");
    let clients: &[StaticClientCfg] = &id.clients;
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].client_id, "fapi-client");
    assert_eq!(
        clients[0].jwks.keys[0].x.as_deref(),
        public_jwk()["x"].as_str()
    );
}

#[test]
fn a_malformed_static_client_is_refused_at_boot() {
    let refused = |c: json::Value, why: &str| match with_client(c) {
        Err(AsCfgError::StaticClient { .. }) => {}
        other => panic!("{why}: expected a StaticClient refusal, got {other:?}"),
    };
    let mut private = public_jwk();
    private["d"] = json::json!("ESExQVFhcYGRobHB0eHxAhIiMkJSYnKCkqKywtLi8gM");
    refused(client(private), "a private key must never be configured");
    let mut other_curve = public_jwk();
    other_curve["crv"] = json::json!("P-384");
    refused(client(other_curve), "P-256 only");
    let mut rsa_alg = public_jwk();
    rsa_alg["alg"] = json::json!("RS256");
    refused(client(rsa_alg), "ES256 only");
    let mut short = public_jwk();
    short["x"] = json::json!("AAAA");
    refused(client(short), "a P-256 coordinate is 32 bytes");
    let mut no_keys = client(public_jwk());
    no_keys["jwks"]["keys"] = json::json!([]);
    refused(no_keys, "a key is required");
    let mut no_redirect = client(public_jwk());
    no_redirect["redirect_uris"] = json::json!([]);
    refused(no_redirect, "a redirect URI is required");
    let mut relative = client(public_jwk());
    relative["redirect_uris"] = json::json!(["/cb"]);
    refused(relative, "a redirect URI is absolute");
    let mut fragment = client(public_jwk());
    fragment["redirect_uris"] = json::json!(["https://client.example/cb#f"]);
    refused(fragment, "a redirect URI carries no fragment");
    let mut empty_id = client(public_jwk());
    empty_id["client_id"] = json::json!("");
    refused(empty_id, "a client id is required");

    let twice: OauthAsCfg = json::from_value(&json::json!({
        "clients": [client(public_jwk()), client(public_jwk())],
    }))
    .expect("parses");
    assert!(
        matches!(
            under(&twice, PUBLIC_URL),
            Err(AsCfgError::StaticClient { .. })
        ),
        "two clients with one id is refused"
    );
}

fn modulus(bytes: usize) -> String {
    base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        vec![0xC5u8; bytes],
    )
}

fn rsa_jwk() -> json::Value {
    json::json!({ "kty": "RSA", "kid": "r1", "use": "sig", "alg": "PS256", "n": modulus(256), "e": "AQAB" })
}

#[test]
fn a_static_ps256_client_with_an_rsa_public_jwk_validates() {
    let id = with_client(client(rsa_jwk())).expect("a 2048-bit RSA public JWK for PS256 validates");
    assert_eq!(id.clients[0].jwks.keys[0].kty, "RSA");
    let mut no_alg = rsa_jwk();
    no_alg.as_object_mut().unwrap().remove(&"alg");
    with_client(client(no_alg)).expect("an RSA key with no `alg` is PS256");
}

#[test]
fn a_malformed_rsa_static_client_is_refused_at_boot() {
    let refused = |c: json::Value, why: &str| match with_client(c) {
        Err(AsCfgError::StaticClient { .. }) => {}
        other => panic!("{why}: expected a StaticClient refusal, got {other:?}"),
    };
    let mut private = rsa_jwk();
    private["d"] = json::json!(modulus(256));
    refused(client(private), "a private key must never be configured");
    let mut weak = rsa_jwk();
    weak["n"] = json::json!(modulus(128));
    refused(client(weak), "a modulus under 2048 bits");
    let mut rs256 = rsa_jwk();
    rs256["alg"] = json::json!("RS256");
    refused(client(rs256), "PS256 only, never RS256");
    let mut no_e = rsa_jwk();
    no_e.as_object_mut().unwrap().remove(&"e");
    refused(client(no_e), "an RSA key carries `e`");
    let mut mixed = client(rsa_jwk());
    mixed["jwks"]["keys"] = json::json!([rsa_jwk(), public_jwk()]);
    refused(mixed, "one client, one algorithm");
}

/// The owner's `check`, as core hands it the block: a refusal is this crate's own text.
fn check(block: json::Value) -> Result<Vec<(String, busbar_contract::kinds::SecretRef)>, String> {
    let bytes = json::to_vec(&block).expect("plain JSON");
    let block: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_slice(&bytes).expect("JSON is YAML");
    crate::config::seam_check(&block)
}

#[test]
fn an_invalid_block_is_refused_by_check_with_this_crates_text() {
    let refused = check(json::json!({ "default_grant": ["not a token"] }))
        .expect_err("a scope that is not a token must refuse the block");
    assert_eq!(
        refused,
        AsCfgError::ScopeNotAToken("not a token".into()).to_string()
    );
    let refused = check(json::json!({ "access_token_ttl_secs": 0 })).expect_err("a zero lifetime");
    assert!(refused.contains("access_token_ttl_secs"), "{refused}");
}

#[test]
fn an_unknown_key_in_the_block_is_refused_by_check() {
    let refused = check(json::json!({ "not_a_key": true }))
        .expect_err("deny_unknown_fields must hold in the owner's parse");
    assert!(
        refused.starts_with("issuer: ") && refused.contains("not_a_key"),
        "{refused}"
    );
}

#[test]
fn the_signing_key_reference_is_listed_for_the_kernel_to_resolve() {
    // db6f4149aa retired the built-in `{env: …}` / `{file: …}` sugar: a shorthand exists only when
    // an admitted source declares it, so with none admitted it refuses without echoing the value.
    let refused = check(json::json!({
        "signing_key": { "env": "AS_SIGNING_KEY" },
    }))
    .expect_err("an undeclared shorthand is refused");
    assert_eq!(
        refused,
        "issuer: unknown reference member: shorthand requires an admitted source declaration (value not echoed)"
    );

    let listed = check(json::json!({
        "signing_key": { "module": "fixture-source", "settings": { "slot": "AS_SIGNING_KEY" } },
    }))
    .expect("valid");
    let paths: Vec<&str> = listed.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(paths, ["issuer.signing_key"]);

    assert!(check(json::json!({})).expect("valid").is_empty());
}

#[tokio::test]
async fn a_refresh_chain_has_a_bounded_lifetime() {
    let plain: crate::config::OauthAsCfg = json::from_value(&json::json!({})).expect("parses");
    let issuer = crate::issuer::Issuer::build(
        crate::testkit::identity(&plain),
        None,
        vec![crate::testkit::RESOURCE.to_string()],
        crate::cimd::unconnected(),
    )
    .await
    .expect("builds");
    assert_eq!(
        issuer.server().config().refresh_token_ttl,
        Some(std::time::Duration::from_secs(30 * 24 * 60 * 60)),
        "absent, a refresh chain lives thirty days"
    );

    let written: crate::config::OauthAsCfg = json::from_value(&json::json!({
        "refresh_token_ttl_secs": 3600,
    }))
    .expect("the refresh lifetime is a key of the block");
    let issuer = crate::issuer::Issuer::build(
        crate::testkit::identity(&written),
        None,
        vec![crate::testkit::RESOURCE.to_string()],
        crate::cimd::unconnected(),
    )
    .await
    .expect("builds");
    assert_eq!(
        issuer.server().config().refresh_token_ttl,
        Some(std::time::Duration::from_secs(3600))
    );
}

#[test]
fn a_token_lifetime_out_of_range_is_refused() {
    for (key, secs) in [
        ("access_token_ttl_secs", 0_u64),
        ("access_token_ttl_secs", 24 * 60 * 60 + 1),
        ("access_token_ttl_secs", u64::MAX),
        ("refresh_token_ttl_secs", 0),
        ("refresh_token_ttl_secs", 365 * 24 * 60 * 60 + 1),
    ] {
        let mut block = json::Map::new();
        block.insert(key, secs);
        let cfg: Result<crate::config::OauthAsCfg, _> = json::from_value(&json::Value::from(block));
        let refused = cfg.map(|cfg| under(&cfg, PUBLIC_URL).is_err());
        assert!(
            matches!(refused, Ok(true)),
            "{key}: {secs} is refused at boot"
        );
    }
}

#[test]
fn an_absolute_url_split_differently_by_the_dialling_stack_is_refused_at_boot() {
    for bad in [
        "https://client.example\\@evil.example/cb",
        "https://\\@evil.example/cb",
    ] {
        let mut c = client(public_jwk());
        c["redirect_uris"] = json::json!([bad]);
        assert!(
            matches!(with_client(c), Err(AsCfgError::StaticClient { .. })),
            "{bad}"
        );
    }
}

/// #140: the operator approval pages live on the admin listener and the issuer publishes that
/// listener's address. Busbar can only know the address a browser reaches when `admin_listen` is
/// loopback (reached on-host, over `ssh -L` or `kubectl port-forward`, all of which keep host and
/// port). Any other `admin_listen` no longer refuses boot (the issuer is always present): the
/// approval flows refuse instead, and no address is ever guessed or published.
#[tokio::test]
async fn a_non_loopback_admin_listener_publishes_no_approval_address() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    for admin_listen in [
        "0.0.0.0:8081",
        "[::]:8081",
        "10.0.0.5:8081",
        "gw.example.com:8081",
        "127.0.0.1:0",
        // ADMIN-LOOPBACK-LITERAL: a name (localhost too) is resolved at bind time, so only a
        // literal loopback address is loopback.
        "localhost:8081",
    ] {
        let unknown = busbar_kernel::issuer::seam::admin_origin(admin_listen, false)
            .expect_err("no address busbar can know");
        assert!(
            unknown.contains(admin_listen)
                && unknown.contains("ssh -L")
                && unknown.contains("kubectl port-forward"),
            "{admin_listen}: the boot line names the remedy: {unknown}"
        );
        let handle = crate::testkit::generation(busbar_kernel::issuer::seam::IssuerBuild {
            admin_origin: Err(unknown),
            ..crate::testkit::awake(
                None,
                vec![crate::testkit::RESOURCE.to_string()],
                None,
                crate::testkit::memory_store().await,
            )
        })
        .await;
        let issuer = crate::testkit::serving_of(&handle);
        assert_eq!(issuer.consent_url(), None, "{admin_listen}");
    }
    for admin_listen in ["127.0.0.1:8081", "[::1]:8081"] {
        assert!(
            busbar_kernel::issuer::seam::admin_origin(admin_listen, false).is_ok(),
            "{admin_listen} is loopback, so its address is published"
        );
    }
}

/// `access_token_ttl_secs` up to 86400 (one day) is taken as written; 86401 is refused at boot,
/// naming the field, the value and the ceiling.
#[test]
fn max_access_token_ttl_secs_fires_at_its_published_value() {
    assert_eq!(crate::config::MAX_ACCESS_TOKEN_TTL_SECS, 86_400);
    let mut cfg = defaults();
    cfg.access_token_ttl_secs = Some(86_400);
    let at = under(&cfg, PUBLIC_URL).expect("86400 s is inside the ceiling");
    assert_eq!(at.access_token_ttl, std::time::Duration::from_secs(86_400));
    cfg.access_token_ttl_secs = Some(86_401);
    assert!(
        matches!(
            under(&cfg, PUBLIC_URL),
            Err(AsCfgError::TtlOutOfRange {
                field: "access_token_ttl_secs",
                secs: 86_401,
                max: 86_400,
            })
        ),
        "86401 s is past the ceiling"
    );
}

/// `refresh_token_ttl_secs` up to 31536000 (365 days) is taken as written; 31536001 is refused at
/// boot, naming the field, the value and the ceiling.
#[test]
fn max_refresh_token_ttl_secs_holds_at_its_boundary() {
    assert_eq!(crate::config::MAX_REFRESH_TOKEN_TTL_SECS, 31_536_000);
    let mut cfg = defaults();
    cfg.refresh_token_ttl_secs = Some(31_536_000);
    let at = under(&cfg, PUBLIC_URL).expect("31536000 s is inside the ceiling");
    assert_eq!(
        at.refresh_token_ttl,
        std::time::Duration::from_secs(31_536_000)
    );
    cfg.refresh_token_ttl_secs = Some(31_536_001);
    assert!(
        matches!(
            under(&cfg, PUBLIC_URL),
            Err(AsCfgError::TtlOutOfRange {
                field: "refresh_token_ttl_secs",
                secs: 31_536_001,
                max: 31_536_000,
            })
        ),
        "31536001 s is past the ceiling"
    );
}
