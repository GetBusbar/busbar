// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUG-NEEDS-2: what a 1.5.5 config set that a linked plane now reads stays in force after the
//! upgrade, planned from the facts the linked images declare (never from a table).
//!
//! - r14 (security): a 1.5.5 `auth.chain` instance of the former built-in `webhook-signature`
//!   module, variant `twilio`, verified the telephony door. 1.6.0 serves a signed door (the plane's
//!   `D_ROUTE_CALLER` of `CALLER_SIGNED`) only once `routes.<id>.auth_instances` binds it, so the
//!   upgrade binds that door to exactly that instance: never unauthenticated, never another one.
//!
//! - r27 (ARCH-X01 precedent): core keeps `limits.request_body_max_bytes` as its inbound body cap;
//!   the upgrade COPIES a 1.5.5 value into the pools plane block's `pools.limits.request_body_max_bytes`
//!   (never moves it, never overwrites one already there).
//!
//! These cases need the pools plane linked; the r14 case also needs the streaming plane.

#![cfg(linked_section_pools)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::yaml::{self, Value, ValueExt};
use busbar_migrate::Inputs;

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A scratch deployment directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-root-migrate-plane-carry-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    /// config.yaml with `text`, and the empty catalog 1.5.5 required beside it.
    fn deployment(&self, text: &str) -> PathBuf {
        std::fs::write(self.0.join("providers.yaml"), "{}\n").expect("catalog");
        let path = self.0.join("config.yaml");
        std::fs::write(&path, text).expect("config.yaml");
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn no_env(_: &str) -> Option<String> {
    None
}

fn accept(_: &str, _: Option<&str>) -> Result<(), String> {
    Ok(())
}

fn at<'v>(doc: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(doc, |value, key| value.get(*key))
}

/// The planned document of `source` under the linked images' facts, and its report.
fn planned(source: &str) -> (Value, String, String) {
    let dir = Dir::new();
    let config = dir.deployment(source);
    let mut facts = super::facts().unwrap_or_else(|text| panic!("the linked images read: {text}"));
    facts.env = no_env;
    let planned = busbar_migrate::plan(&Inputs::new(&config, &facts, &accept))
        .unwrap_or_else(|refusal| panic!("the 1.5.5 config upgrades: {refusal}"));
    let text = planned.planned().to_owned();
    let doc: Value = yaml::from_str(&text).expect("the planned document parses");
    (doc, text, planned.report().join("\n"))
}

/// The 1.5.5 deployment whose `twilio` instance (module `webhook-signature`, variant `twilio`)
/// stood in `auth.chain`.
const SIGNED_1_5_5: &str =
    include_str!("../../../../../dist/default/tests/fixtures/upgrade_1_5_5/former_builtins.yaml");

/// The streaming plane's root term and its telephony door, as the plane declares them
/// (`D_ROOT_TERM`, the `D_ROUTE_CALLER` of `CALLER_SIGNED`).
#[cfg(linked_section_streams)]
const STREAMS: &str = "streams";
#[cfg(linked_section_streams)]
const TELEPHONY_ROUTE: &str = "5";

/// The auth instances the planned document binds the telephony door to.
#[cfg(linked_section_streams)]
fn bound(doc: &Value) -> Option<Vec<&str>> {
    at(doc, &[STREAMS, "routes", TELEPHONY_ROUTE, "auth_instances"])
        .and_then(Value::as_sequence)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
}

#[cfg(linked_section_streams)]
#[test]
fn a_1_5_5_signed_twilio_route_stays_bound_to_its_instance_after_migrate() {
    let (doc, text, report) = planned(SIGNED_1_5_5);
    assert_eq!(
        bound(&doc),
        Some(vec!["twilio"]),
        "the telephony door is bound to the 1.5.5 chain's twilio instance:\n{text}\n{report}"
    );
    assert_eq!(
        at(&doc, &["identity-providers", "twilio", "module"]).and_then(Value::as_str),
        Some("webhook-signature"),
        "the instance is kept as written:\n{text}"
    );
    assert!(
        text.contains("signing_secret: { env: TWILIO_AUTH_TOKEN }"),
        "the signing secret stays a reference:\n{text}"
    );
    assert!(
        report.contains("streams.routes.5.auth_instances"),
        "the binding is reported:\n{report}"
    );

    // An instance of another variant verified no Twilio request: it binds nothing.
    let other = SIGNED_1_5_5.replace("variant: twilio", "variant: standard-webhooks");
    let (doc, text, _) = planned(&other);
    assert_eq!(bound(&doc), None, "no other variant is bound:\n{text}");

    // An instance the chain did not name verified nothing in 1.5.5: it binds nothing.
    let unchained = SIGNED_1_5_5.replace("chain: [keys, twilio]", "chain: [keys]");
    let (doc, text, _) = planned(&unchained);
    assert_eq!(
        bound(&doc),
        None,
        "an unchained instance is not bound:\n{text}"
    );

    // A binding the operator already wrote is theirs: never overwritten.
    let written = format!(
        "{SIGNED_1_5_5}streams:\n  routes:\n    \"5\": {{ auth_instances: [edge-signer] }}\n"
    );
    let (doc, text, _) = planned(&written);
    assert_eq!(
        bound(&doc),
        Some(vec!["edge-signer"]),
        "the operator's binding is kept:\n{text}"
    );
}

/// The pools plane's root term, as it declares it (`D_ROOT_TERM`).
const POOLS: &str = "pools";

fn body_cap(doc: &Value, section: &[&str]) -> Option<u64> {
    at(doc, section).and_then(ValueExt::as_u64)
}

#[test]
fn a_1_5_5_request_body_cap_is_copied_into_the_llm_plane_limits_and_kept_at_the_root() {
    let base = "listen: \"127.0.0.1:0\"\nstore: { module: memory }\nproviders:\n  mock:\n    api_key: { env: MOCK_KEY }\nmodels:\n  test-model:\n    provider: mock\n";
    let root_cap = ["limits", "request_body_max_bytes"];
    let plane_cap = [POOLS, "limits", "request_body_max_bytes"];

    // Set in 1.5.5: copied into the plane's block, and core's own cap stays.
    let (doc, text, report) = planned(&format!(
        "{base}limits:\n  request_body_max_bytes: 123456\n"
    ));
    assert_eq!(
        body_cap(&doc, &plane_cap),
        Some(123_456),
        "copied into the plane block:\n{text}\n{report}"
    );
    assert_eq!(
        body_cap(&doc, &root_cap),
        Some(123_456),
        "core's inbound cap is unchanged:\n{text}"
    );

    // Not set in 1.5.5: nothing is invented.
    let (doc, text, _) = planned(base);
    assert_eq!(body_cap(&doc, &plane_cap), None, "nothing copied:\n{text}");
    assert_eq!(body_cap(&doc, &root_cap), None, "{text}");

    // Already under pools.limits: the operator's value is never overwritten.
    let (doc, text, _) = planned(&format!(
        "{base}limits:\n  request_body_max_bytes: 123456\npools:\n  limits:\n    request_body_max_bytes: 777\n"
    ));
    assert_eq!(
        body_cap(&doc, &plane_cap),
        Some(777),
        "the plane block's own value is kept:\n{text}"
    );
    assert_eq!(body_cap(&doc, &root_cap), Some(123_456), "{text}");
}
