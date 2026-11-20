// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ARCH-PLAN E16 red-first: every 1.5.5 shape core used to own moves through a generic mechanism
//! driven by what the installed plugins declare, and nothing else. A 1.5.5 config with `models:`,
//! `limits` keys, a root `rate_card:` and `per_request_fee:`, `oauth_as:` and a jwt-bearer provider
//! migrates to the D1b (the plane's block), D3a (`units.<class>` under the plane's card, the fee
//! under `fees`), D7 (an auth instance) and D2 (an outbound binding named by the provider) shapes;
//! a 1.5.5 ledger converts to `(lane, unit, count)` rows with identical totals.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::yaml::{self, Value, ValueExt};
use busbar_migrate::records::units::{self, LegacyColumns, UnitCounts};
use busbar_migrate::records::{Metering, Units, UsageCell};
use busbar_migrate::{plan, Adopted, Facts, Inputs, Instance, Mark, Moves, Target};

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

/// The term the stand-in LLM plane declares, and the auth word its oauth image answers to.
const TERM: &str = "pools";
const AS_WORD: &str = "oauth-as";
const JWT_OWNER: &str = "outbound-jwt";

/// What a build whose plane declares `pools` and adopts `models` and a limits key, whose auth image
/// adopts `oauth_as`, and whose outbound auth plugin declares `jwt-bearer`, hands the upgrade.
fn declared() -> Facts {
    let mut facts = Facts::of_process(Vec::new(), vec!["protocol".to_owned()]);
    facts.env = no_env;
    facts.moves = Moves {
        terms: vec![TERM.to_owned()],
        adopted: vec![
            Adopted {
                from: vec!["models".to_owned()],
                to: Target::Block {
                    term: TERM.to_owned(),
                },
            },
            Adopted {
                from: vec!["limits".to_owned(), "default_max_tokens".to_owned()],
                to: Target::Block {
                    term: TERM.to_owned(),
                },
            },
            Adopted {
                from: vec!["oauth_as".to_owned()],
                to: Target::Instance(Instance {
                    name: AS_WORD.to_owned(),
                    module: AS_WORD.to_owned(),
                    key: None,
                    chain: true,
                    routes: Vec::new(),
                }),
            },
        ],
        card_term: Some(TERM.to_owned()),
        outbound_styles: Some(vec![(JWT_OWNER.to_owned(), vec!["jwt-bearer".to_owned()])]),
        ..Moves::default()
    };
    facts
}

fn at<'v>(doc: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(doc, |value, key| value.get(*key))
}

#[test]
fn arch_1_6_moves_a_1_5_5_config_to_the_plugin_owned_shapes() {
    let dir = Dir::new();
    let path = dir.deployment(SOURCE);
    let facts = declared();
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

    // D3a: the card and the fee sit under the plane's block; every tier is a unit, priced as on
    // 1.5.5 (omitted cache_read at 0, omitted cache_write at the input rate).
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

    // D7: `oauth_as:` is an auth instance of the image that adopts it, in the data chain.
    assert!(doc.get("oauth_as").is_none());
    assert_eq!(
        at(&doc, &["identity-providers", AS_WORD, "module"]).and_then(Value::as_str),
        Some(AS_WORD)
    );
    assert_eq!(
        at(&doc, &["identity-providers", AS_WORD, "settings", "issuer"]).and_then(Value::as_str),
        Some("https://gw.example.com")
    );
    let chain: Vec<&str> = at(&doc, &["auth", "chain"])
        .and_then(ValueExt::as_sequence)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(chain, ["keys", AS_WORD]);

    // D2: the provider names an outbound binding; the binding carries the style, the credential
    // reference as written and the forwarded keys; its credential slot is marked, never read.
    let binding = "vertex-outbound";
    assert_eq!(
        at(&doc, &["providers", "vertex", "auth"]).and_then(Value::as_str),
        Some(binding)
    );
    assert!(at(&doc, &["providers", "vertex", "api_key"]).is_none());
    assert!(at(&doc, &["providers", "vertex", "scope"]).is_none());
    let instance = at(&doc, &["identity-providers", binding]).expect("the binding");
    assert_eq!(
        instance.get("module").and_then(Value::as_str),
        Some(JWT_OWNER)
    );
    assert_eq!(
        at(instance, &["settings", "style"]).and_then(Value::as_str),
        Some("jwt-bearer")
    );
    assert_eq!(
        at(instance, &["settings", "credential", "env"]).and_then(Value::as_str),
        Some("VERTEX_SA")
    );
    assert_eq!(
        at(instance, &["settings", "settings", "scope"]).and_then(Value::as_str),
        Some("https://www.googleapis.com/auth/cloud-platform")
    );
    assert_eq!(
        planned.legacy_marks(),
        [Mark {
            instance: vec!["auth".to_owned(), binding.to_owned()],
            pointer: "/credential".to_owned(),
        }]
    );
    assert!(
        !planned.report().join("\n").contains("VERTEX_SA"),
        "no reference or value is reported"
    );
}

/// A destination an operator already uses is never overwritten: a pool named like an adopted root
/// refuses CONFIG naming the path, and nothing is planned.
#[test]
fn arch_1_6_moves_never_overwrite_an_occupied_destination() {
    let dir = Dir::new();
    let path = dir.deployment(&format!(
        "{SOURCE}pools:\n  models:\n    members: [gemini]\n"
    ));
    let facts = declared();
    let refusal = plan(&Inputs::new(&path, &facts, &accept)).expect_err("occupied destination");
    assert_eq!(refusal.word(), "CONFIG", "{refusal}");
    assert!(refusal.to_string().contains("`pools.models`"), "{refusal}");
}

/// A build whose plugins declare nothing moves nothing: the root shapes stay for the core that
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
    assert_eq!(
        at(&doc, &["providers", "vertex", "auth"]).and_then(Value::as_str),
        Some("jwt-bearer")
    );
}

/// The plane's legacy column map: its four 1.5.5 count columns and the units it declares for them.
const COLUMNS: [(&str, &str); 4] = [
    ("tokens_input", "input"),
    ("tokens_output", "output"),
    ("tokens_cache_read", "cache_read"),
    ("tokens_cache_write", "cache_write"),
];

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
    let legacy = LegacyColumns {
        term: TERM,
        columns: &COLUMNS,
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

    // A count in a column the plane's map does not name is refused, never dropped.
    let partial = LegacyColumns {
        term: TERM,
        columns: &COLUMNS[..3],
    };
    let refused = units::of_metering(&metering[1], &partial).expect_err("unmapped count");
    assert_eq!(refused.word(), "UNKNOWN", "{refused}");
}
