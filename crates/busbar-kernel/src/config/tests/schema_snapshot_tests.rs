// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `advanced:` section against `config-schema.snapshot.json`: every key the typed
//! configuration accepts is in the snapshot, and every key in the snapshot is accepted.
//!
//! The snapshot is the 1.6.0 baseline of core's config grammar (no plane-owned section). Nothing
//! generates it, so these tests tie it to the types. This one covers the section it names, reading
//! the typed side from serde itself: a `deny_unknown_fields` struct lists every key it accepts when it refuses an unknown one.

use std::collections::BTreeSet;

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

use super::*;

const SNAPSHOT: &str = include_str!("../config-schema.snapshot.json");

fn snapshot_keys(type_name: &str) -> BTreeSet<String> {
    let snapshot: busbar_contract::json::Value =
        busbar_contract::json::parse_str(SNAPSHOT).expect("the snapshot parses");
    snapshot["types"][type_name]["fields"]
        .as_object()
        .unwrap_or_else(|| panic!("the snapshot has no struct {type_name}"))
        .iter()
        .map(|(key, _)| key.to_string())
        .collect()
}

fn accepted_keys<T: serde::de::DeserializeOwned>() -> BTreeSet<String> {
    let error = busbar_contract::yaml::from_str::<T>("no_such_key_for_the_probe: 1\n")
        .err()
        .expect("an unknown key is refused")
        .to_string();
    let (_, listed) = error
        .split_once(", expected ")
        .unwrap_or_else(|| panic!("serde lists the accepted keys: {error}"));
    listed
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_advanced_section_and_the_schema_snapshot_name_the_same_keys() {
    assert_eq!(
        accepted_keys::<AdvancedCfg>(),
        snapshot_keys("AdvancedCfg"),
        "AdvancedCfg and config-schema.snapshot.json disagree"
    );
    assert_eq!(
        accepted_keys::<ResponseHeadersCfg>(),
        snapshot_keys("ResponseHeadersCfg"),
        "ResponseHeadersCfg and config-schema.snapshot.json disagree"
    );
    assert_eq!(
        accepted_keys::<StrictTransportSecurityCfg>(),
        snapshot_keys("StrictTransportSecurityCfg"),
        "StrictTransportSecurityCfg and config-schema.snapshot.json disagree"
    );
}

/// The sections and types a plane owns (RULES D.1): core's grammar has no `models`, `pools`,
/// `agents`, `tools` or protocol-endpoint sections, so the baseline must not pin any of them, nor
/// the types that only they carry.
const PLANE_OWNED_SECTIONS: &[&str] = &[
    "agent_push",
    "agents",
    "decisions",
    "mcp",
    "models",
    "per_request_fee",
    "pools",
    "rate_card",
    "streams",
    "tools",
];

const PLANE_OWNED_TYPES: &[&str] = &[
    "AffinityCfg",
    "AgentDefCfg",
    "AgentsCfg",
    "AskEntryCfg",
    "BreakerCfg",
    "CandidatePoolCfg",
    "DecisionsSection",
    "EndpointSection",
    "FailoverCfg",
    "McpCfg",
    "McpServerDefCfg",
    "ModelCfg",
    "OnExhaustedCfg",
    "PoolCfg",
    "PoolMember",
    "PoolPolicy",
    "PoolsCfg",
    "QueueBody",
    "RawPoolCfg",
    "ReasoningEffortBudgets",
    "RichMember",
    "StreamsCfg",
    "ToolAllowCfg",
    "ToolsCfg",
];

#[test]
fn the_snapshot_names_no_plane_owned_section() {
    let snapshot: busbar_contract::json::Value =
        busbar_contract::json::parse_str(SNAPSHOT).expect("the snapshot parses");
    let deploy = snapshot_keys("DeployCfg");
    for section in PLANE_OWNED_SECTIONS {
        assert!(
            !deploy.contains(*section),
            "DeployCfg in the snapshot names the plane-owned section `{section}`"
        );
    }
    let limits = snapshot_keys("LimitsCfg");
    for key in ["default_max_tokens", "reasoning_effort_budgets"] {
        assert!(
            !limits.contains(key),
            "LimitsCfg in the snapshot names a plane's `{key}`"
        );
    }
    let types = snapshot["types"].as_object().expect("`types`");
    for (name, _) in types.iter() {
        let bare = name.rsplit(' ').next().unwrap_or(name);
        assert!(
            !PLANE_OWNED_TYPES.contains(&bare),
            "the snapshot names the plane-owned type `{name}`"
        );
    }
}

#[test]
fn the_snapshot_header_is_the_1_6_0_baseline_and_names_no_absent_generator() {
    let snapshot: busbar_contract::json::Value =
        busbar_contract::json::parse_str(SNAPSHOT).expect("the snapshot parses");
    let meta = snapshot["_meta"].as_object().expect("`_meta`");
    let text = meta
        .iter()
        .map(|(_, value)| value.as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>()
        .join("\n");
    for stale in ["1.5.3", "FROZEN", ".py", "additive-only forever"] {
        assert!(
            !text.contains(stale),
            "the snapshot header still says `{stale}`"
        );
    }
    assert_eq!(snapshot["_meta"]["baseline"].as_str(), Some("1.6.0"));
}
