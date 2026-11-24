// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUG-NEEDS-2: what a 1.5.5 config set that a linked plane now reads stays in force after the
//! upgrade, planned from the facts the linked images declare (never from a table).
//!
//! - r27 (ARCH-X01 precedent): core keeps `limits.request_body_max_bytes` as its inbound body cap;
//!   the upgrade COPIES a 1.5.5 value into the pools plane block's `pools.limits.request_body_max_bytes`
//!   (never moves it, never overwrites one already there).
//!
//! These cases need the pools plane linked.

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
