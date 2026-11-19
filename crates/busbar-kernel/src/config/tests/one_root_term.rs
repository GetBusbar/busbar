// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE ROOT TERM PER PLANE (ARCH-PLAN D1, D1a, D1b; ARCH-DECISIONS §1). At boot each plane states
//! one root config term; core hands that whole block to the plane, opaque, and keeps only its own
//! reserved keys (card, fees, transport acceptance, routes). Core's own document names no plane
//! key: no `models`, `pools`, `rate_card`, `per_request_fee`, `providers_file` or `oauth_as`
//! section of its own, and no plane-only limit.

use super::*;
use crate::config::grammar::{Item, ItemKind, Standing};

/// A grammar whose admitted planes state `terms` as their root terms.
fn grammar(terms: &[&str]) -> Grammar {
    Grammar::new(Default::default(), Default::default(), Vec::new()).with_items(
        terms
            .iter()
            .map(|term| Item {
                kind: ItemKind::Section,
                name: (*term).to_owned(),
                module: format!("stub-{term}"),
                image: "linked".to_owned(),
                standing: Standing::Counts,
            })
            .collect(),
    )
}

fn yaml(text: &str) -> busbar_contract::yaml::Value {
    busbar_contract::yaml::from_str(text).expect("test yaml")
}

/// A block whose keys mean nothing to core, including words core used to read itself.
const BLOCK: &str = "\
greeting: hi
models:
  m1: { provider: p1, weight: 3 }
limits:
  default_max_tokens: 8
  reasoning_effort_budgets: { low: 1 }
nested:
  list: [1, two, { three: 3 }]
  deep: { a: { b: { c: d } } }
";

fn indented(block: &str) -> String {
    block.lines().map(|line| format!("  {line}\n")).collect()
}

#[test]
fn a_stub_plane_term_receives_its_whole_block_unchanged() {
    let text = format!("xyz:\n{}", indented(BLOCK));
    let deploy = deploy_from_yaml_str(&text, &grammar(&["xyz"]))
        .expect("a block under a declared root term parses");
    assert_eq!(deploy.door_sections().get("xyz"), Some(&yaml(BLOCK)));
}

#[test]
fn the_term_pools_receives_its_whole_block_with_models_and_limits() {
    // D1a/D1b: the llm plane states `pools`; `models` and its limits are keys inside that block.
    let block = format!("{BLOCK}main:\n  members: [m1]\n");
    let text = format!("pools:\n{}", indented(&block));
    let deploy = deploy_from_yaml_str(&text, &grammar(&["pools"]))
        .expect("`pools:` under a plane that states it parses as that plane's block");
    assert_eq!(deploy.door_sections().get("pools"), Some(&yaml(&block)));
}

#[test]
fn the_core_document_names_no_plane_key() {
    for key in [
        "models",
        "pools",
        "rate_card",
        "per_request_fee",
        "providers_file",
        "oauth_as",
        "mcp",
        "tools",
        "agents",
        "streams",
        "decisions",
    ] {
        assert!(
            !recognizer::is_core_key(key),
            "`{key}` is a plane's root term or a key inside one, never a core section"
        );
    }
    let limits = grammar_fields::struct_keys(<LimitsCfg as serde::Deserialize>::deserialize);
    assert!(!limits.is_empty(), "the probe reads the `limits:` keys");
    for key in [
        "default_max_tokens",
        "reasoning_effort_budgets",
        "request_body_max_bytes",
    ] {
        assert!(
            !limits.contains(&key),
            "`limits.{key}` belongs inside the plane's own block"
        );
    }
}
