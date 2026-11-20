// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ARCH-PLAN E16 (with DESIGN-REVIEW E16-C1, M6) red-first: every 1.5.5 shape core used to own
//! moves through a generic mechanism driven by what the installed planes declare, and nothing else.
//! A 1.5.5 config with `models:`, a `limits` key, a root `rate_card:` and `per_request_fee:`
//! migrates to the D1b (the plane's block, `D_ADOPTS_ROOT`) and D3a (`units.<class>` under the
//! plane's card by its `D_LEGACY_CLASS` map, the fee under `fees`) shapes; `oauth_as:` (core's own)
//! and the provider entry (its format does not change) are kept as written; a 1.5.5 ledger converts
//! to `(lane, unit, count)` rows with identical totals; and a legacy name the plane declares no
//! class for refuses the upgrade naming it, never dropped and never zeroed.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::yaml::{self, Value, ValueExt};
use busbar_migrate::records::units::{self, LegacyColumns, UnitCounts};
use busbar_migrate::records::{Metering, Units, UsageCell};
use busbar_migrate::{plan, Adopted, Facts, Inputs, LegacyPlane, Moves};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A scratch deployment directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-migrate-arch-{}-{}",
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

const SOURCE: &str = "\
# a 1.5.5 gateway
listen: 0.0.0.0:8080
auth:
  chain: [keys]
providers:
  vertex:
    auth: jwt-bearer
    api_key: { env: VERTEX_SA }
    scope: https://www.googleapis.com/auth/cloud-platform
models:
  gemini:
    provider: vertex
limits:
  default_max_tokens: 4096
  pool_max_idle_per_host: 8
rate_card:
  gemini:
    input_utok: 1.25
    output_utok: 10
per_request_fee: 2
oauth_as:
  issuer: https://gw.example.com
store:
  module: memory
";

/// The term a stand-in plane declares.
const TERM: &str = "xyz";

/// The stand-in plane's `D_LEGACY_CLASS` map: its 1.5.5 card fields and ledger columns, each to one
/// of its declared classes.
const LEGACY: [(&str, &str); 8] = [
    ("input_utok", "input"),
    ("output_utok", "output"),
    ("cache_read_utok", "cache_read"),
    ("cache_write_utok", "cache_write"),
    ("tokens_input", "input"),
    ("tokens_output", "output"),
    ("tokens_cache_read", "cache_read"),
    ("tokens_cache_write", "cache_write"),
];

fn legacy_plane(map: &[(&str, &str)]) -> LegacyPlane {
    LegacyPlane {
        term: TERM.to_owned(),
        classes: map
            .iter()
            .map(|(from, class)| ((*from).to_owned(), (*class).to_owned()))
            .collect(),
    }
}

/// What a build whose plane declares `xyz`, adopts `models` and a limits key, and maps its legacy
/// names, hands the upgrade.
fn declared(map: &[(&str, &str)]) -> Facts {
    let mut facts = Facts::of_process(Vec::new(), vec!["protocol".to_owned()]);
    facts.env = no_env;
    let adopt = |from: &[&str], into: &[&str]| Adopted {
        from: from.iter().map(|s| (*s).to_owned()).collect(),
        term: TERM.to_owned(),
        into: into.iter().map(|s| (*s).to_owned()).collect(),
    };
    facts.moves = Moves {
        terms: vec![TERM.to_owned()],
        adopted: vec![
            adopt(&["models"], &["models"]),
            adopt(
                &["limits", "default_max_tokens"],
                &["limits", "default_max_tokens"],
            ),
        ],
        legacy: Some(legacy_plane(map)),
        ..Moves::default()
    };
    facts
}

fn at<'v>(doc: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(doc, |value, key| value.get(*key))
}

#[test]
fn arch_1_6_moves_a_1_5_5_config_to_the_plane_owned_shapes() {
    let dir = Dir::new();
    let path = dir.deployment(SOURCE);
    let facts = declared(&LEGACY);
    let planned = plan(&Inputs::new(&path, &facts, &accept))
        .unwrap_or_else(|refusal| panic!("the 1.5.5 config upgrades: {refusal}"));
    let doc: Value = yaml::from_str(planned.planned()).expect("the planned document parses");

    // D1b: the plane's root block holds what it adopted; core keeps its own limits key.
    assert!(doc.get("models").is_none(), "{}", planned.planned());
    assert_eq!(
        at(&doc, &[TERM, "models", "gemini", "provider"]).and_then(Value::as_str),
        Some("vertex")
    );
    assert_eq!(
        at(&doc, &[TERM, "limits", "default_max_tokens"]).and_then(ValueExt::as_u64),
        Some(4096)
    );
    assert_eq!(
        at(&doc, &["limits", "pool_max_idle_per_host"]).and_then(ValueExt::as_u64),
        Some(8)
    );
    assert!(at(&doc, &["limits", "default_max_tokens"]).is_none());

    // D3a: the card and the fee sit under the plane's block, every field a declared class, priced
    // as on 1.5.5 (omitted cache_read at 0, omitted cache_write at the input rate).
    assert!(doc.get("rate_card").is_none() && doc.get("per_request_fee").is_none());
    let lane = at(&doc, &[TERM, "rate_card", "gemini"]).expect("the lane moved");
    assert!(lane.get("input_utok").is_none() && lane.get("output_utok").is_none());
    let units = lane.get("units").expect("the lane's units");
    let input = units.get("input").expect("input priced");
    assert!(units.get("output").is_some(), "output priced");
    assert_eq!(
        units.get("cache_write"),
        Some(input),
        "cache_write at input, as 1.5.5 billed it"
    );
    assert_eq!(
        units.get("cache_read").and_then(ValueExt::as_u64),
        Some(0),
        "cache_read at 0, as 1.5.5 billed it"
    );
    assert_eq!(
        at(&doc, &[TERM, "fees", "per_request"]).and_then(ValueExt::as_u64),
        Some(2)
    );

    // Kept as written: core's `oauth_as:` and the provider entry's format (M6).
    assert_eq!(
        at(&doc, &["oauth_as", "issuer"]).and_then(Value::as_str),
        Some("https://gw.example.com")
    );
    assert_eq!(
        at(&doc, &["providers", "vertex", "auth"]).and_then(Value::as_str),
        Some("jwt-bearer")
    );
    assert_eq!(
        at(&doc, &["providers", "vertex", "api_key", "env"]).and_then(Value::as_str),
        Some("VERTEX_SA")
    );
    assert!(at(&doc, &["providers", "vertex", "scope"]).is_some());
    assert!(at(&doc, &["identity-providers", "vertex-outbound"]).is_none());
}

/// A destination an operator already uses is never overwritten: a pool named like an adopted root
/// refuses CONFIG naming the path, and nothing is planned.
#[test]
fn arch_1_6_moves_never_overwrite_an_occupied_destination() {
    let dir = Dir::new();
    let path = dir.deployment(&format!(
        "{SOURCE}{TERM}:\n  models:\n    members: [gemini]\n"
    ));
    let facts = declared(&LEGACY);
    let refusal = plan(&Inputs::new(&path, &facts, &accept)).expect_err("occupied destination");
    assert_eq!(refusal.word(), "CONFIG", "{refusal}");
    assert!(
        refusal.to_string().contains(&format!("`{TERM}.models`")),
        "{refusal}"
    );
}

/// A build whose planes declare nothing moves nothing: the root shapes stay for the core that
/// still reads them.
#[test]
fn arch_1_6_moves_nothing_without_declarations() {
    let dir = Dir::new();
    let path = dir.deployment(SOURCE);
    let mut facts = Facts::of_process(Vec::new(), vec!["protocol".to_owned()]);
    facts.env = no_env;
    let planned = plan(&Inputs::new(&path, &facts, &accept)).expect("plans");
    let doc: Value = yaml::from_str(planned.planned()).expect("parses");
    for root in ["models", "rate_card", "per_request_fee", "oauth_as"] {
        assert!(
            doc.get(root).is_some(),
            "{root} kept:\n{}",
            planned.planned()
        );
    }
}

/// E16-C1: a 1.5.5 card field or ledger column the plane declares no class for refuses the
/// upgrade naming it; the price and the counts are never dropped and never zeroed.
#[test]
fn undeclared_legacy_column_refused() {
    let dir = Dir::new();
    let path = dir.deployment(SOURCE);
    let without_output: Vec<(&str, &str)> = LEGACY
        .iter()
        .copied()
        .filter(|(from, _)| !from.contains("output"))
        .collect();
    let facts = declared(&without_output);
    let refusal = plan(&Inputs::new(&path, &facts, &accept)).expect_err("undeclared field");
    assert_eq!(refusal.word(), "CONFIG", "{refusal}");
    assert!(
        refusal
            .to_string()
            .contains("`rate_card.gemini.output_utok`"),
        "{refusal}"
    );

    let columns = LegacyColumns {
        term: TERM,
        columns: &without_output,
    };
    for output in [0, 5] {
        let refused = units::of_units("gemini", &counts(1, 3, output, 0, 0), &columns)
            .expect_err("undeclared column");
        assert_eq!(refused.word(), "UNKNOWN", "{refused}");
        assert!(refused.to_string().contains("`tokens_output`"), "{refused}");
    }
}

fn counts(requests: u64, input: u64, output: u64, read: u64, write: u64) -> Units {
    Units {
        requests,
        billable_requests: requests,
        tokens_input: input,
        tokens_output: output,
        tokens_cache_read: read,
        tokens_cache_write: write,
    }
}

#[test]
fn arch_1_6_moves_a_1_5_5_ledger_round_trips_with_identical_totals() {
    let columns: Vec<(&str, &str)> = LEGACY
        .iter()
        .copied()
        .filter(|(from, _)| from.starts_with("tokens_"))
        .collect();
    let legacy = LegacyColumns {
        term: TERM,
        columns: &columns,
    };
    let metering = [
        Metering {
            bucket: "b1".to_owned(),
            key_id: "k1".to_owned(),
            provider: "vertex".to_owned(),
            model: "gemini".to_owned(),
            key_group_at_use: "g".to_owned(),
            pricing_version: "v1".to_owned(),
            units: counts(3, 1_250_000_000, 2_000_000, 7_000_000, 0),
        },
        Metering {
            bucket: "b1".to_owned(),
            key_id: "k2".to_owned(),
            provider: "vertex".to_owned(),
            model: "flash".to_owned(),
            key_group_at_use: "g".to_owned(),
            pricing_version: "v1".to_owned(),
            units: counts(1, u64::MAX / 4, 1, 0, 9_000_000),
        },
    ];
    let usage = UsageCell {
        bucket: "b1".to_owned(),
        window_start: 1_700_000_000,
        headless: false,
        head: counts(4, 0, 0, 0, 0),
        models: vec![
            ("gemini".to_owned(), counts(3, 5, 6, 7, 8)),
            ("flash".to_owned(), counts(1, 1, 0, 0, 2)),
        ],
    };
    let mut rows: Vec<UnitCounts> = metering
        .iter()
        .map(|row| units::of_metering(row, &legacy).expect("converts"))
        .collect();
    rows.extend(units::of_usage(&usage, &legacy).expect("converts"));

    // Every lane is qualified with its plane; request counts are carried whole.
    for (row, lane) in rows.iter().zip(["gemini", "flash", "gemini", "flash"]) {
        assert_eq!(row.lane, units::qualified(TERM, lane));
        assert_ne!(row.lane, lane);
    }
    assert_eq!(
        rows.iter().map(|row| row.requests).sum::<u64>(),
        3 + 1 + 3 + 1
    );

    // The per-unit totals equal the 1.5.5 per-column totals, exactly.
    let sources: Vec<Units> = metering
        .iter()
        .map(|row| row.units)
        .chain(usage.models.iter().map(|(_, units)| *units))
        .collect();
    let column = |pick: fn(&Units) -> u64| -> u64 { sources.iter().map(pick).sum() };
    let totals = units::totals(&rows).expect("totals");
    let total = |unit: &str| {
        totals
            .iter()
            .find(|(name, _)| name == unit)
            .map_or(0, |(_, count)| *count)
    };
    assert_eq!(total("input"), column(|u| u.tokens_input));
    assert_eq!(total("output"), column(|u| u.tokens_output));
    assert_eq!(total("cache_read"), column(|u| u.tokens_cache_read));
    assert_eq!(total("cache_write"), column(|u| u.tokens_cache_write));
}
