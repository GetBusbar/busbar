// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ROOT-TERM-CUT G3 (NEEDS 927): the facts step 1 plans from carry the boundary moves the linked
//! plane images declare (`D_ROOT_TERM`, `D_ADOPTS_ROOT`, `D_LEGACY_CLASS`, `D_GROUP_PATH`,
//! `D_UPSTREAM_PATH`), read from the images and never from a table. Without them a 1.5.5 `models:`,
//! `rate_card:` and `per_request_fee:` stay at the root once core no longer reads them there.
//!
//! These cases need the LLM plane linked (the distribution's root, which links its `pools` section).
//! Core alone links no plane and declares no move.
#![cfg(linked_section_pools)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::yaml::{self, Value, ValueExt};
use busbar_migrate::{Adopted, GroupPaths, Inputs};

/// The LLM plane's root term, as it declares it (`D_ROOT_TERM`).
const TERM: &str = "pools";

fn path(dotted: &str) -> Vec<String> {
    dotted.split('.').map(str::to_owned).collect()
}

fn adopted(from: &str, into: &str) -> Adopted {
    Adopted {
        from: path(from),
        term: TERM.to_owned(),
        into: path(into),
    }
}

#[test]
fn migrate_moves_the_facts_carry_the_linked_llm_planes_moves() {
    let facts = super::facts().unwrap_or_else(|text| panic!("the linked images read: {text}"));
    let moves = &facts.moves;
    assert!(
        moves.terms.iter().any(|term| term == TERM),
        "the plane's root term: {:?}",
        moves.terms
    );
    for (from, into) in [
        ("models", "models"),
        ("rate_card", "rate_card"),
        ("per_request_fee", "fees.per_request"),
    ] {
        let want = adopted(from, into);
        assert!(
            moves.adopted.contains(&want),
            "`{from}` adopted into `{TERM}.{into}`: {:?}",
            moves.adopted
        );
    }
    let legacy = moves
        .legacy
        .as_ref()
        .expect("the plane that declares legacy names");
    assert_eq!(legacy.term, TERM);
    for (from, class) in [
        ("input_utok", "input"),
        ("output_utok", "output"),
        ("cache_read_utok", "cache_read"),
        ("cache_write_utok", "cache_write"),
        ("tokens_input", "input"),
        ("per_request_fee", "per_request"),
    ] {
        assert!(
            legacy
                .classes
                .contains(&(from.to_owned(), class.to_owned())),
            "`{from}` maps to `{class}`: {:?}",
            legacy.classes
        );
    }
    assert!(
        moves.groups.contains(&GroupPaths {
            term: TERM.to_owned(),
            groups: vec!["/*".to_owned()],
            upstreams: vec!["/models/*".to_owned()],
            legacy_member_key: Some("model".to_owned()),
        }),
        "the plane's group and member paths: {:?}",
        moves.groups
    );
    let reach = moves
        .reach
        .as_ref()
        .expect("what the plane that declares legacy names granted and routed by");
    assert_eq!(reach.term, TERM);
    assert_eq!(reach.kind, "pool", "the scope kind its routes walk");
    assert!(
        reach.routed.contains(&path("models")),
        "the 1.5.5 routed entries: {:?}",
        reach.routed
    );
}

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A scratch deployment directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-root-migrate-moves-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    /// config.yaml with `text`, and the catalog 1.5.5 required beside it: its `openai` entry's
    /// protocol is the one the upgrade converts the lane's 1.5.5 rates by (RULING (c)).
    fn deployment(&self, text: &str) -> PathBuf {
        std::fs::write(
            self.0.join("providers.yaml"),
            "openai:\n  protocol: openai\n  base_url: \"https://api.openai.com/v1\"\n",
        )
        .expect("catalog");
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

pub(crate) const SOURCE: &str = "\
# a 1.5.5 gateway
listen: 127.0.0.1:8080
providers:
  openai:
    api_key: { env: OPENAI_KEY }
models:
  gpt:
    provider: openai
pools:
  main:
    members:
      - model: gpt
rate_card:
  gpt:
    input_utok: 2000
    output_utok: 8000
per_request_fee: 2
store:
  module: memory
";

fn at<'v>(doc: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(doc, |value, key| value.get(*key))
}

/// MONEY: the 1.5.5 card moves into the plane's block priced exactly as 1.5.5 billed it, every field
/// a declared class (`units.<class>`), never carried raw; the fee moves to `fees.per_request`; the
/// models and the pool move with it, the pool's members in the one member shape.
#[test]
fn migrate_moves_a_1_5_5_llm_config_plans_into_the_plane_block_priced_exactly() {
    let dir = Dir::new();
    let config = dir.deployment(SOURCE);
    let mut facts = super::facts().unwrap_or_else(|text| panic!("the linked images read: {text}"));
    facts.env = no_env;
    let planned = busbar_migrate::plan(&Inputs::new(&config, &facts, &accept))
        .unwrap_or_else(|refusal| panic!("the 1.5.5 config upgrades: {refusal}"));
    let text = planned.planned();
    let doc: Value = yaml::from_str(text).expect("the planned document parses");

    for root in ["models", "rate_card", "per_request_fee"] {
        assert!(doc.get(root).is_none(), "`{root}` left the root:\n{text}");
    }
    assert_eq!(
        at(&doc, &[TERM, "models", "gpt", "provider"]).and_then(Value::as_str),
        Some("openai"),
        "{text}"
    );
    let lane = at(&doc, &[TERM, "rate_card", "gpt"]).expect("the lane moved");
    assert!(
        lane.get("input_utok").is_none() && lane.get("output_utok").is_none(),
        "no 1.5.5 field is carried raw:\n{text}"
    );
    let unit = |class: &str| {
        at(lane, &["units", class])
            .and_then(ValueExt::as_u64)
            .unwrap_or_else(|| panic!("`units.{class}` priced:\n{text}"))
    };
    assert_eq!(unit("input"), 2000);
    assert_eq!(unit("output"), 8000);
    assert_eq!(
        unit("cache_write"),
        2000,
        "cache_write at input, as 1.5.5 billed it"
    );
    assert_eq!(unit("cache_read"), 0, "cache_read at 0, as 1.5.5 billed it");
    assert_eq!(
        at(&doc, &[TERM, "fees", "per_request"]).and_then(ValueExt::as_u64),
        Some(2),
        "{text}"
    );
    let member = at(&doc, &[TERM, "main", "members"])
        .and_then(|members| members.get(0))
        .expect("the pool's member");
    assert_eq!(
        member.get("name").and_then(Value::as_str),
        Some("gpt"),
        "{text}"
    );
    assert!(member.get("model").is_none(), "{text}");
}
