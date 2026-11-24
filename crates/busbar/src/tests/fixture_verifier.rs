// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine-side half of the fixture verifier: a neutral token-verifying `kind: auth` image
//! (`crates/busbar-plugin-test/tests/fixtures/fixture_verifier_image.rs`, built by `scripts/test-libs.sh`,
//! `BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB`). Core's admin, custody and mint tests need an admitted identity provider
//! that answers a verified subject, groups, an expiry and an audience; they prove core's behaviour, never a vendor's.
//! This module stages that image and builds the credentials and settings it reads. Core names no plugin here.

use std::path::Path;

use crate::root::test_plugins as plugins;

/// The issuer the fixture's default settings name and its default tokens carry.
pub const ISSUER: &str = "https://issuer.e2e.invalid";

/// Stage the fixture image under `plugins_dir` as a signed native archive of the fixture publisher and return its
/// module name (the image's own stamped name).
pub fn install(plugins_dir: &Path) -> String {
    plugins::stage_dropped_in(plugins_dir, "auth", "BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB")
}

/// The fixture's settings for a verifier of `audience` under the default issuer.
pub fn settings(audience: &str) -> busbar_contract::json::Map {
    busbar_contract::json::json!({ "issuer": ISSUER, "audience": audience })
        .as_object()
        .expect("fixture verifier settings")
        .clone()
}

/// Settings for a verifier that gives no verdict: it cannot reach what it judges with (KEYS_STALE for its own
/// issuer's tokens), the way a verifier whose key source is down answers.
pub fn settings_in_outage(audience: &str) -> busbar_contract::json::Map {
    let mut settings = settings(audience);
    settings.insert("outage", busbar_contract::json::json!("keys unreachable"));
    settings
}

/// The exact issuer-qualified identity the fixture states for `sub` under the default issuer.
pub fn principal_id(sub: &str) -> String {
    principal_id_of(ISSUER, sub)
}

/// The exact identity the fixture states for `sub` under `issuer`.
fn principal_id_of(issuer: &str, sub: &str) -> String {
    format!("fixture-v1:{}:{sub}", hex::encode(issuer))
}

/// A bearer credential for `sub` holding `roles` (its groups), bound to `aud`, valid for an hour.
pub fn token_for(sub: &str, roles: &[&str], aud: &str) -> String {
    token_with_claims(sub, roles, aud, busbar_contract::json::json!({}))
}

/// As [`token_for`], with `extra` claims: `iss` (another issuer) and `exp` (whole seconds) are read.
pub fn token_with_claims(
    sub: &str,
    roles: &[&str],
    aud: &str,
    extra: impl serde::Serialize,
) -> String {
    use busbar_contract::json::JsonValueTrait as _;
    let extra = busbar_contract::json::to_value(&extra).expect("additional test claims serialize");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock")
        .as_secs();
    assert!(extra.is_object(), "additional test claims are an object");
    let issuer = extra.get("iss").and_then(|v| v.as_str()).unwrap_or(ISSUER);
    let exp = extra
        .get("exp")
        .and_then(|v| v.as_u64())
        .unwrap_or(now + 3600);
    let mut text = format!("{issuer}\n{sub}\n{aud}\n{exp}");
    for role in roles {
        text.push('\n');
        text.push_str(role);
    }
    format!("fixture.{}", hex::encode(text))
}

/// The separately built fixture image itself, for a harness that stages the auth image it is handed.
pub fn cdylib_path() -> std::path::PathBuf {
    crate::root::exit::needs_dropped_in_plugins("BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB");
    let path = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB").unwrap_or_else(|| {
            panic!("BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB is unset: it names the fixture verifier image (. scripts/test-libs.sh && test_libs); this test never skips")
        }),
    );
    assert!(
        path.is_absolute() && path.is_file(),
        "BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB must name an existing image file, got {}",
        path.display()
    );
    path
}

/// The structured form of a credential for `sub` holding `roles`, bound to `aud`, valid for an hour: a three-segment
/// JWS shape (`{"typ":"fixture"}` header, JSON claims, an unchecked third segment), for tests of core's own bearer
/// readers (the audience pre-filter, the key-binding check), which read that shape and never its signature.
pub fn structured_token_for(sub: &str, roles: &[&str], aud: &str) -> String {
    structured_token_with_claims(sub, roles, aud, busbar_contract::json::json!({}))
}

/// As [`structured_token_for`], with `extra` claims merged over the default ones (`iss`, `exp`, or a claim only core
/// reads, such as `cnf`).
pub fn structured_token_with_claims(
    sub: &str,
    roles: &[&str],
    aud: &str,
    extra: impl serde::Serialize,
) -> String {
    use busbar_contract::json::{JsonValueMutTrait as _, JsonValueTrait as _};
    let extra = busbar_contract::json::to_value(&extra).expect("additional test claims serialize");
    use base64::Engine as _;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock")
        .as_secs();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut claims = busbar_contract::json::json!({
        "iss": ISSUER, "aud": aud, "sub": sub, "groups": roles, "exp": now + 3600,
    });
    let merged = claims.as_object_mut().expect("the claims object");
    for (name, claim) in extra
        .as_object()
        .expect("additional test claims are an object")
        .iter()
    {
        merged.insert(name, claim.clone());
    }
    let header = b64.encode(br#"{"typ":"fixture"}"#);
    let claims = b64.encode(busbar_contract::json::to_vec(&claims).expect("the claims serialize"));
    format!("{header}.{claims}.unsigned")
}
