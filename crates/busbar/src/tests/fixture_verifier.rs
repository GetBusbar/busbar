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
pub fn settings(audience: &str) -> serde_json::Map<String, serde_json::Value> {
    serde_json::json!({ "issuer": ISSUER, "audience": audience })
        .as_object()
        .expect("fixture verifier settings")
        .clone()
}

/// Settings for a verifier that gives no verdict: it cannot reach what it judges with (KEYS_STALE for its own
/// issuer's tokens), the way a verifier whose key source is down answers.
pub fn settings_in_outage(audience: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut settings = settings(audience);
    settings.insert("outage".into(), serde_json::json!("keys unreachable"));
    settings
}

/// The exact issuer-qualified identity the fixture states for `sub` under the default issuer.
pub fn principal_id(sub: &str) -> String {
    principal_id_of(ISSUER, sub)
}

/// The exact identity the fixture states for `sub` under `issuer`.
pub fn principal_id_of(issuer: &str, sub: &str) -> String {
    format!("fixture-v1:{}:{sub}", hex::encode(issuer))
}

/// A bearer credential for `sub` holding `roles` (its groups), bound to `aud`, valid for an hour.
pub fn token_for(sub: &str, roles: &[&str], aud: &str) -> String {
    token_with_claims(sub, roles, aud, serde_json::json!({}))
}

/// As [`token_for`], with `extra` claims: `iss` (another issuer) and `exp` (whole seconds) are read.
pub fn token_with_claims(sub: &str, roles: &[&str], aud: &str, extra: serde_json::Value) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock")
        .as_secs();
    let extra = extra
        .as_object()
        .expect("additional test claims are an object");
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
