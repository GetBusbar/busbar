// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R-final-rates: the 1.5.5 rate card fields are read by the upgrade alone. Each real 1.5.5 corpus
//! case that prices lanes (`corpus/1.5.5/rate_card`, `rate_card_zero_write`, `overlay_rate_card`)
//! is planned with a plane that declares its 1.5.5 field names (`D_LEGACY_CLASS`, made-up classes
//! here: the upgrade takes every class from the declaration), and every lane comes out as `units`
//! only, each class at the exact integer rate 1.5.5 billed: an omitted tier at 0, and an absent or
//! zero `cache_write_utok` at the input rate (1.5.5's "no separate write tariff"). The planned
//! entries parse as the 1.6.0 rate card entry and price the same nanos.

#[path = "support/recovery.rs"]
mod recovery;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::yaml::{self, Value, ValueExt as _};
use busbar_kernel::config::RateEntryCfg;
use busbar_kernel_ledger::cost::UnitRate;
use busbar_migrate::{plan, Facts, Inputs, LegacyPlane, LegacyReach, Moves};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// The plane's root term.
const TERM: &str = "widgetry";

/// The plane's `D_LEGACY_CLASS` rows for the four 1.5.5 rate card fields.
const LEGACY: [(&str, &str); 4] = [
    ("input_utok", "widgets_in"),
    ("output_utok", "widgets_out"),
    ("cache_read_utok", "widget_reads"),
    ("cache_write_utok", "widget_writes"),
];

/// The plane's `D_LEGACY_CLASS` rows that qualify each 1.5.5 rate field by the 1.5.5 protocol of the
/// lane (`<field>.<protocol>`): the class 1.5.5 billed that field's tokens in on that protocol. They
/// mirror the llm plane's truth table (pm/designs/UNITS-CACHE-WRITE.md) over this plane's made-up
/// classes; the words are opaque to the upgrade, which only applies the rows.
const PROTOCOL_ROWS: [(&str, &str); 24] = [
    ("input_utok.anthropic", "widgets_in"),
    ("output_utok.anthropic", "widgets_out"),
    ("cache_read_utok.anthropic", "widget_reads"),
    ("cache_write_utok.anthropic", "widget_writes"),
    ("input_utok.bedrock", "widgets_in"),
    ("output_utok.bedrock", "widgets_out"),
    ("cache_read_utok.bedrock", "widget_reads"),
    ("cache_write_utok.bedrock", "widget_writes"),
    ("input_utok.openai", "widgets_in"),
    ("output_utok.openai", "widgets_out"),
    ("cache_read_utok.openai", "widget_reads"),
    ("cache_write_utok.openai", "widgets_in"),
    ("input_utok.responses", "widgets_in"),
    ("output_utok.responses", "widgets_out"),
    ("cache_read_utok.responses", "widget_reads"),
    ("cache_write_utok.responses", "widgets_in"),
    ("input_utok.gemini", "widgets_in"),
    ("output_utok.gemini", "widgets_out"),
    ("cache_read_utok.gemini", "widget_reads"),
    ("cache_write_utok.gemini", "widget_writes"),
    ("input_utok.cohere", "widgets_in"),
    ("output_utok.cohere", "widgets_out"),
    ("cache_read_utok.cohere", "widgets_in"),
    ("cache_write_utok.cohere", "widget_writes"),
];

/// The cache-write TTL slices the plane bills as open units (1.5.5 knew none).
const TTL_UNITS: [&str; 2] = ["cache_write_30m", "cache_write_12h"];

/// An open unit the plane bills that 1.5.5 did not know (1.5.5 billed it at nothing).
const OPEN_UNIT: &str = "widget_lookups";

/// A scratch deployment directory holding a copy of one corpus case, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn of_case(case: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-migrate-rate-units-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("corpus")
            .join("1.5.5")
            .join(case);
        for file in ["config.yaml", "providers.yaml", "busbar-overlay.json"] {
            let from = source.join(file);
            if from.exists() {
                std::fs::copy(&from, dir.join(file)).expect("copy the case file");
            }
        }
        Self(dir)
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

fn facts() -> Facts {
    facts_with(&PROTOCOL_ROWS)
}

/// The facts of a plane that declares the four 1.5.5 rate fields and `rows` of protocol-qualified ones.
fn facts_with(rows: &[(&str, &str)]) -> Facts {
    let catalog_keys = busbar_kernel::config::providers::catalog_written_keys()
        .chain([
            "error_map",
            "max_output_key",
            "anthropic_adaptive_thinking",
            "native_structured_output",
            "model_capabilities",
        ])
        .map(str::to_owned)
        .collect();
    let mut facts = Facts::of_process(
        [OPEN_UNIT]
            .iter()
            .chain(TTL_UNITS.iter())
            .map(|unit| (*unit).to_owned())
            .collect(),
        catalog_keys,
        "BUSBAR_PROVIDERS",
    );
    facts.env = no_env;
    facts.resolver = busbar_migrate::Resolver::new(|_| Vec::new());
    facts.recovery_key_file = Some(recovery::key());
    facts.moves = Moves {
        terms: vec![TERM.to_owned()],
        legacy: Some(LegacyPlane {
            term: TERM.to_owned(),
            classes: LEGACY
                .iter()
                .chain(rows.iter())
                .map(|(from, class)| ((*from).to_owned(), (*class).to_owned()))
                .collect(),
        }),
        // Where the plane declares its 1.5.5 routed entries sit (`D_ADOPTS_ROOT`), as a real plane
        // states them: the lane's provider, and so its 1.5.5 protocol, is read from `models`.
        reach: Some(LegacyReach {
            term: TERM.to_owned(),
            kind: "widget".to_owned(),
            routed: vec![vec!["models".to_owned()]],
        }),
        ..Moves::default()
    };
    facts
}

/// Whether any mapping key anywhere in `value` is a 1.5.5 rate card field name.
fn names_a_legacy_field(value: &Value) -> bool {
    if let Some(map) = value.as_mapping() {
        return map.iter().any(|(key, value)| {
            key.as_str()
                .is_some_and(|key| LEGACY.iter().any(|(field, _)| *field == key))
                || names_a_legacy_field(value)
        });
    }
    value
        .as_sequence()
        .is_some_and(|items| items.iter().any(names_a_legacy_field))
}

/// The case planned with the plane's declaration: its one lane `test-model`, as the 1.6.0 entry.
fn planned_lane(case: &str) -> (RateEntryCfg, Vec<String>) {
    planned_in(case, Dir::of_case(case))
}

/// The refusal planning `dir` (a copied case) ends in; panics if it plans.
fn refused_in(what: &str, dir: Dir) -> busbar_migrate::Refusal {
    refused_with(what, dir, &facts())
}

/// The refusal planning `dir` with `facts` ends in; panics if it plans.
fn refused_with(what: &str, dir: Dir, facts: &Facts) -> busbar_migrate::Refusal {
    match plan(&Inputs::new(&dir.0.join("config.yaml"), facts, &accept)) {
        Ok(planned) => panic!(
            "`{what}` must refuse the upgrade, never round or drop the rate:\n{}",
            planned.planned()
        ),
        Err(refusal) => refusal,
    }
}

fn planned_in(case: &str, dir: Dir) -> (RateEntryCfg, Vec<String>) {
    let facts = facts();
    let planned = plan(&Inputs::new(&dir.0.join("config.yaml"), &facts, &accept))
        .unwrap_or_else(|refusal| panic!("`{case}` upgrades: {refusal}"));
    let doc: Value = yaml::from_str(planned.planned()).expect("the planned document parses");
    assert!(
        !names_a_legacy_field(&doc),
        "`{case}`: no 1.5.5 rate card field survives the upgrade:\n{}",
        planned.planned()
    );
    assert!(
        doc.get("rate_card").is_none(),
        "`{case}`: the root card moved"
    );
    let lane = doc
        .get(TERM)
        .and_then(|block| block.get("rate_card"))
        .and_then(|card| card.get("test-model"))
        .cloned()
        .unwrap_or_else(|| panic!("`{case}`: the lane moved:\n{}", planned.planned()));
    let entry: RateEntryCfg = yaml::from_value(lane)
        .unwrap_or_else(|e| panic!("`{case}`: the planned entry is a 1.6.0 rate card entry: {e}"));
    let lines = planned.changes().iter().map(|c| c.line()).collect();
    (entry, lines)
}

fn micros(text: &str) -> UnitRate {
    yaml::from_str(&format!("\"{text}\"\n")).expect("an exact rate")
}

fn assert_prices(case: &str, entry: &RateEntryCfg, want: [(&str, &str); 4]) {
    for (class, rate) in want {
        assert_eq!(
            entry.units.get(class),
            Some(&micros(rate)),
            "`{case}`: {class} at {rate} micro-units per unit, as 1.5.5 billed it"
        );
    }
}

#[test]
fn a_1_5_5_rate_card_becomes_units_at_the_figures_1_5_5_billed() {
    let (entry, _) = planned_lane("rate_card");
    // `{ input_utok: 3.0, output_utok: 15.0 }` on `protocol: anthropic`, which reported cache
    // writes as their own count: cache_read omitted (0), cache_write omitted (0, as 1.5.5 billed it).
    assert_prices(
        "rate_card",
        &entry,
        [
            ("widgets_in", "3"),
            ("widgets_out", "15"),
            ("widget_reads", "0"),
            ("widget_writes", "0"),
        ],
    );
    assert_eq!(entry.units.get(OPEN_UNIT), Some(&micros("0")));
    assert_eq!(entry.class_rates().get("widgets_out"), Some(Some(15_000)));
}

/// RULING (c): `rate_card_zero_write`'s `cache_write_utok: 0` is on `protocol: anthropic`, where 1.5.5
/// billed cache writes at that 0 (its comment's "inside the input" is the OpenAI Chat case): the
/// write rate converts to 0, by the plane's row for that protocol, and the conversion is reported.
/// (Was `a_zero_cache_write_rate_is_the_input_rate_never_free`, whose claim the ruling overturned.)
#[test]
fn a_zero_cache_write_rate_converts_by_the_lane_protocol() {
    let (entry, lines) = planned_lane("rate_card_zero_write");
    // `{ input_utok: 2.5, output_utok: 10, cache_write_utok: 0 }`.
    assert_prices(
        "rate_card_zero_write",
        &entry,
        [
            ("widgets_in", "2.5"),
            ("widgets_out", "10"),
            ("widget_reads", "0"),
            ("widget_writes", "0"),
        ],
    );
    assert_eq!(entry.class_rates().get("widget_writes"), Some(Some(0)));
    assert!(
        lines.iter().any(|line| line
            .contains("rate_card.test-model: converted for the lane's 1.5.5 protocol `anthropic`")
            && line.contains("widget_writes: cache_write_utok 0 -> 0")),
        "the conversion is reported: {lines:?}"
    );
}

#[test]
fn an_overlay_rate_card_converts_like_the_file_it_replaces() {
    let (entry, _) = planned_lane("overlay_rate_card");
    // The overlay's `root.rate_card`: 2.5 / 10.0 / 0.0 and a zero write rate, on `anthropic`.
    assert_prices(
        "overlay_rate_card",
        &entry,
        [
            ("widgets_in", "2.5"),
            ("widgets_out", "10"),
            ("widget_reads", "0"),
            ("widget_writes", "0"),
        ],
    );
}

/// What `entry` bills, once converted, for 50 input, 9 output and 20 cache-write units (in
/// millions), in minor units: the converted card priced by core.
fn billed(entry: &RateEntryCfg) -> i64 {
    use busbar_kernel_ledger::cost::{price_ledger, whole, History, LedgerEntry};
    let card = std::collections::BTreeMap::from([("test-model".to_owned(), entry.clone())]);
    let cost = busbar_kernel::cost::CostBasis::resolve_parts(
        Some(&card),
        0,
        &std::collections::BTreeMap::new(),
    );
    let row = LedgerEntry::new("test-model", 0)
        .with_count("widgets_in", whole(50_000_000))
        .with_count("widgets_out", whole(9_000_000))
        .with_count("widget_writes", whole(20_000_000));
    price_ledger(&[row], &History::opening(cost.rate_card().clone(), 0))
        .and_then(|money| money.minor_i64())
        .expect("the converted card prices every unit it is billed")
}

/// Every 1.5.5 spelling of a lane's write rate converts by the lane's 1.5.5 protocol, and the
/// converted card bills exactly what 1.5.5 billed the same call (50 input, 9 output, 20 cache-write,
/// in millions, as 1.6.0 counts it). On the protocol that reported writes as their own count
/// (`anthropic`) an omitted, `null` or `0` rate is 0 (50 x 2.5 + 9 x 10 = 215 units) and a stated
/// rate is used as written (+ 20 x 3.125 = 277.5 units). On the protocol that counted them inside the
/// input (`openai`), 1.5.5 billed (50 + 20) x 2.5 + 9 x 10 = 265 units whatever the lane stated, so
/// every spelling converts to the input rate. (Was
/// `a_1_5_5_write_rate_converts_to_the_rate_1_5_5_billed_writes_at`, which priced every protocol at the
/// input rate; RULING (c).)
#[test]
fn a_1_5_5_write_rate_converts_by_the_lane_protocol_the_plane_declares() {
    for (protocol, entry, write, minor) in [
        (
            "anthropic",
            "{ input_utok: 2.5, output_utok: 10 }",
            "0",
            21_500,
        ),
        (
            "anthropic",
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: null }",
            "0",
            21_500,
        ),
        (
            "anthropic",
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: 0 }",
            "0",
            21_500,
        ),
        (
            "anthropic",
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: 3.125 }",
            "3.125",
            27_750,
        ),
        (
            "openai",
            "{ input_utok: 2.5, output_utok: 10 }",
            "2.5",
            26_500,
        ),
        (
            "openai",
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: null }",
            "2.5",
            26_500,
        ),
        (
            "openai",
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: 0 }",
            "2.5",
            26_500,
        ),
        (
            "openai",
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: 3.125 }",
            "2.5",
            26_500,
        ),
    ] {
        let what = format!("{protocol} {entry}");
        let (converted, _) = planned_in(&what, case_with(entry, &speaking(protocol)));
        assert_prices(
            &what,
            &converted,
            [
                ("widgets_in", "2.5"),
                ("widgets_out", "10"),
                ("widget_reads", "0"),
                ("widget_writes", write),
            ],
        );
        assert_eq!(billed(&converted), minor, "`{what}` bills as 1.5.5 did");
    }
}

/// PRECISION: a 1.5.5 rate finer than one nano-unit (`0.0005` micro-units per unit is half a
/// nano-unit; `1.0001` is a tenth of one past a whole micro-unit) is REFUSED by the upgrade, naming
/// the lane and the field, never rounded to 0 or to 1 nano-unit and never dropped; nothing is
/// planned. Each of the four fields, written in config.yaml, and the same rate where a 1.5.5
/// operator's admin-API edit kept it: the overlay file's `root.rate_card`.
#[test]
fn a_1_5_5_rate_finer_than_one_nano_unit_refuses_the_upgrade_naming_lane_and_field() {
    let assert_names = |what: &str, refusal: busbar_migrate::Refusal, field: &str| {
        let text = refusal.to_string();
        assert_eq!(refusal.word(), "CONFIG", "`{what}`: {text}");
        assert!(
            text.contains(&format!("`rate_card.test-model.{field}`"))
                && text.contains("cannot hold exactly"),
            "`{what}`: the refusal names the lane and field: {text}"
        );
    };
    for (entry, field) in [
        ("{ input_utok: 0.0005, output_utok: 10 }", "input_utok"),
        ("{ input_utok: 2.5, output_utok: 0.0005 }", "output_utok"),
        (
            "{ input_utok: 2.5, output_utok: 10, cache_read_utok: 0.0005 }",
            "cache_read_utok",
        ),
        (
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: 0.0005 }",
            "cache_write_utok",
        ),
        (
            "{ input_utok: 2.5, output_utok: 10, cache_read_utok: 1.0001 }",
            "cache_read_utok",
        ),
    ] {
        let dir = Dir::of_case("rate_card");
        let config = dir.0.join("config.yaml");
        let text = std::fs::read_to_string(&config).expect("the case config");
        let lane = "test-model: { input_utok: 3.0, output_utok: 15.0 }";
        assert!(
            text.contains(lane),
            "the case still prices its lane as written here"
        );
        std::fs::write(&config, text.replace(lane, &format!("test-model: {entry}")))
            .expect("write the lane");
        assert_names(entry, refused_in(entry, dir), field);
    }

    let dir = Dir::of_case("overlay_rate_card");
    let overlay = dir.0.join("busbar-overlay.json");
    let text = std::fs::read_to_string(&overlay).expect("the case overlay");
    let rate = "\"input_utok\": 2.5,";
    assert!(
        text.contains(rate),
        "the case overlay still prices its lane as written here"
    );
    std::fs::write(&overlay, text.replace(rate, "\"input_utok\": 0.0005,"))
        .expect("write the overlay lane");
    assert_names(
        "overlay root.rate_card",
        refused_in("overlay root.rate_card", dir),
        "input_utok",
    );
}

/// The `rate_card` case with its one lane written as `entry` (1.5.5 YAML) and its one provider's
/// catalog entry written as `catalog` (1.5.5 `providers.yaml` text), in a scratch copy.
fn case_with(entry: &str, catalog: &str) -> Dir {
    let dir = Dir::of_case("rate_card");
    let config = dir.0.join("config.yaml");
    let text = std::fs::read_to_string(&config).expect("the case config");
    let lane = "test-model: { input_utok: 3.0, output_utok: 15.0 }";
    assert!(
        text.contains(lane),
        "the case still prices its lane as written here"
    );
    std::fs::write(&config, text.replace(lane, &format!("test-model: {entry}")))
        .expect("write the lane");
    std::fs::write(dir.0.join("providers.yaml"), catalog).expect("write the catalog");
    dir
}

/// The catalog entry of the case's one provider, `mock`, speaking `protocol`.
fn speaking(protocol: &str) -> String {
    format!("mock:\n  protocol: {protocol}\n  base_url: \"http://127.0.0.1:9\"\n")
}

/// What the converted `entry` bills, in micro-units, for the per-class counts of one 1.6.0 request
/// (whole units): the converted card priced by core.
fn billed_micros(entry: &RateEntryCfg, counts: &[(&str, u64)]) -> i64 {
    use busbar_kernel_ledger::cost::{price_ledger, whole, History, LedgerEntry};
    let card = std::collections::BTreeMap::from([("test-model".to_owned(), entry.clone())]);
    let cost = busbar_kernel::cost::CostBasis::resolve_parts(
        Some(&card),
        0,
        &std::collections::BTreeMap::new(),
    );
    let row = counts
        .iter()
        .fold(LedgerEntry::new("test-model", 0), |row, (class, count)| {
            row.with_count(*class, whole(*count))
        });
    price_ledger(&[row], &History::opening(cost.rate_card().clone(), 0))
        .and_then(|money| money.micros_i64())
        .expect("the converted card prices every unit it is billed")
}

/// The golden card of `money.reserved-tier|absent|*` (testing/shadow-oracle/cells.json): no cache rate.
const GOLDEN_CARD: &str = "{ input_utok: 1000000, output_utok: 2000000 }";

/// GOLDEN `money.reserved-tier__absent__anthropic-cache` (testing/shadow-oracle/golden/1.5.5): the
/// lane's provider speaks the protocol that reported cache writes as their own count (v1.5.5
/// proto/anthropic/reader.rs `cache_creation_input_tokens`), and 1.5.5 billed them at the omitted
/// write rate, 0 (v1.5.5 cost.rs `nanos(r.cache_write_utok)`): 10 input, 5 output, 50 cache-read and
/// 20 cache-write tokens charged `spend_micros` 20000000. The upgraded card bills the same 1.6.0
/// counts (the four classes, each its own) to the same micro-amount: the omitted write rate converts
/// to 0, never to the input rate, and the conversion is reported with the lane's figures.
#[test]
fn the_anthropic_cache_golden_bills_20000000_micros_after_the_upgrade() {
    let (entry, lines) = planned_in(
        "anthropic-cache",
        case_with(GOLDEN_CARD, &speaking("anthropic")),
    );
    assert_prices(
        "anthropic-cache",
        &entry,
        [
            ("widgets_in", "1000000"),
            ("widgets_out", "2000000"),
            ("widget_reads", "0"),
            ("widget_writes", "0"),
        ],
    );
    assert_eq!(
        billed_micros(
            &entry,
            &[
                ("widgets_in", 10),
                ("widgets_out", 5),
                ("widget_reads", 50),
                ("widget_writes", 20),
            ],
        ),
        20_000_000,
        "the 1.5.5 golden's spend_micros"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("rate_card.test-model")
                && line.contains("`anthropic`")
                && line.contains("cache_write_utok omitted -> 0")),
        "the converted card is reported with its figures before and after: {lines:?}"
    );
}

/// The other protocol: 1.5.5 counted OpenAI Chat cache writes inside the input (v1.5.5
/// proto/openai_chat/reader.rs: `input_tokens = prompt_tokens - cached_tokens`,
/// `cache_creation_input_tokens: None`), so a prompt of 80 (50 cached, 20 written) and 5 output
/// billed (80 - 50) x 1 + 5 x 2 = 40 units on the golden card. 1.6.0 counts those 20 under their own
/// class and takes them out of the input (10), so the omitted write rate converts to the input rate
/// and the same traffic bills 40000000 micro-units again.
#[test]
fn an_openai_chat_lane_bills_cache_writes_at_the_input_rate_it_billed_on_1_5_5() {
    let (entry, lines) = planned_in("openai-cache", case_with(GOLDEN_CARD, &speaking("openai")));
    assert_prices(
        "openai-cache",
        &entry,
        [
            ("widgets_in", "1000000"),
            ("widgets_out", "2000000"),
            ("widget_reads", "0"),
            ("widget_writes", "1000000"),
        ],
    );
    assert_eq!(
        billed_micros(
            &entry,
            &[
                ("widgets_in", 10),
                ("widgets_out", 5),
                ("widget_reads", 50),
                ("widget_writes", 20),
            ],
        ),
        40_000_000,
        "what 1.5.5 billed the same traffic"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("rate_card.test-model") && line.contains("`openai`")),
        "the converted card is reported: {lines:?}"
    );
}

/// A lane whose 1.5.5 protocol the plane's map does not name FAILS the upgrade, naming the lane,
/// the protocol and the remedy: an omitted, `null`, zero or stated rate alike, since 1.5.5 may have
/// billed those tokens in another tier there (RULING (c), condition C2). The rate is never guessed.
/// (The red commit used `gemini`, which the fixture plane did not name then and names now, and
/// kept a stated rate as written; the protocol is now a word no row names, and a stated rate
/// refuses too.)
#[test]
fn an_omitted_write_rate_on_a_protocol_the_plane_does_not_name_fails_the_upgrade() {
    for entry in [
        GOLDEN_CARD,
        "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: null }",
        "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: 0 }",
        "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: 3.125 }",
    ] {
        let refusal = refused_in(entry, case_with(entry, &speaking("unnamed-wire")));
        let text = refusal.to_string();
        assert_eq!(refusal.word(), "CONFIG", "`{entry}`: {text}");
        assert!(
            text.contains("`rate_card.test-model.")
                && text.contains("`unnamed-wire`")
                && text.contains("a 1.5.5 `protocol` the plane names"),
            "`{entry}`: the refusal names the lane, the protocol and the remedy: {text}"
        );
    }
}

/// A lane whose 1.5.5 protocol cannot be read (its provider's catalog entry states none and
/// config.yaml none) FAILS the upgrade naming the lane and the remedy: never guessed.
#[test]
fn an_omitted_write_rate_on_a_lane_with_no_readable_protocol_fails_the_upgrade() {
    let refusal = refused_in(
        "no protocol",
        case_with(GOLDEN_CARD, "mock:\n  base_url: \"http://127.0.0.1:9\"\n"),
    );
    let text = refusal.to_string();
    assert_eq!(refusal.word(), "CONFIG", "{text}");
    assert!(
        text.contains("`rate_card.test-model.")
            && text.contains("cannot be read")
            && text.contains("a 1.5.5 `protocol` the plane names"),
        "the refusal names the lane and the remedy: {text}"
    );
}

/// CONDITION C1 (under-billing impossible, whatever plane release is admitted): a lane that omits a
/// 1.5.5 rate field the plane maps to a class, from a plane that states NO protocol-qualified row for
/// that field at all, REFUSES the upgrade naming the lane, the field and the remedy; it is never
/// written at 0 (an `openai` lane's omitted write rate would bill its writes free) and never at the
/// input rate (an `anthropic` lane's would double its bill). A stated figure is kept as written.
#[test]
fn an_omitted_rate_the_plane_qualifies_by_no_protocol_refuses_the_upgrade() {
    let unqualified: Vec<(&str, &str)> = PROTOCOL_ROWS
        .iter()
        .copied()
        .filter(|(from, _)| !from.starts_with("cache_write_utok."))
        .collect();
    let facts = facts_with(&unqualified);
    for protocol in ["anthropic", "openai"] {
        for entry in [
            GOLDEN_CARD,
            "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: null }",
            "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: 0 }",
        ] {
            let what = format!("{protocol} {entry}");
            let refusal = refused_with(&what, case_with(entry, &speaking(protocol)), &facts);
            let text = refusal.to_string();
            assert_eq!(refusal.word(), "CONFIG", "`{what}`: {text}");
            assert!(
                text.contains("`rate_card.test-model.cache_write_utok`")
                    && text.contains("states for no 1.5.5 protocol")
                    && text.contains("admit the release of that plane that states them"),
                "`{what}`: the refusal names the lane, the field and the remedy: {text}"
            );
        }
    }
    let planned = plan(&Inputs::new(
        &case_with(
            "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: 1250000 }",
            &speaking("anthropic"),
        )
        .0
        .join("config.yaml"),
        &facts,
        &accept,
    ));
    if let Err(refusal) = planned {
        panic!("a stated figure is kept as written: {refusal}");
    }
}

/// CONDITION C2: a lane on the protocol that billed cache writes inside the input (`openai`) that
/// STATED a non-zero `cache_write_utok`: 1.5.5 never applied that figure there (its Chat reader set
/// no cache-write count), so the same traffic (prompt 80 of which 50 cached and 20 written, 5 output)
/// billed (80 - 50) x 1 + 5 x 2 = 40 units. The upgrade converts the write rate to the input rate,
/// so the bill is unchanged (40000000 micros), and reports the stated figure with the 1.6.0 spelling
/// that applies it.
#[test]
fn a_stated_write_rate_1_5_5_never_applied_converts_to_the_input_rate_and_is_reported() {
    let (entry, lines) = planned_in(
        "openai stated",
        case_with(
            "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: 1250000 }",
            &speaking("openai"),
        ),
    );
    assert_eq!(entry.units.get("widget_writes"), Some(&micros("1000000")));
    assert_eq!(
        billed_micros(
            &entry,
            &[
                ("widgets_in", 10),
                ("widgets_out", 5),
                ("widget_reads", 50),
                ("widget_writes", 20),
            ],
        ),
        40_000_000
    );
    assert!(
        lines.iter().any(|line| line
            .contains("WARNING rate_card.test-model.cache_write_utok: the stated 1250000")
            && line.contains("never applied by 1.5.5")
            && line.contains("`widgetry.rate_card.test-model.units.widget_writes: \"1250000\"`")),
        "the stated figure and how to apply it in 1.6.0 are reported: {lines:?}"
    );
}

/// One cell of the golden table: the tokens of one tier on one 1.5.5 protocol, as 1.5.5 counted
/// them (its four tiers) and as 1.6.0 counts the same traffic (the plane's classes).
struct Cell {
    protocol: &'static str,
    tier: &'static str,
    /// `(1.5.5 tier, tokens)`: `input`, `output`, `cache_read`, `cache_write`.
    counted_1_5_5: (&'static str, u64),
    /// `(class, tokens)` in the fixture plane's classes.
    counted_1_6: (&'static str, u64),
}

/// CONDITION C3, THE GOLDEN TABLE (protocol x tier), each cell derived from the v1.5.5 reader of that
/// protocol and the 1.6.0 plane's usage table (pm/designs/UNITS-CACHE-WRITE.md cites both):
/// - input and output: their own tier on every protocol, both releases.
/// - cache_read: its own tier, except `cohere`, whose 1.5.5 reader read no cached count
///   (`input = tokens.input_tokens`) while 1.6.0 counts `usage.cached_tokens` apart: inside input.
/// - cache_write: its own tier on `anthropic`/`bedrock`; inside input on `openai`/`responses`
///   (1.6.0 counts it apart); inside input on `gemini`/`cohere` in both releases (no write count).
/// - the TTL slices `cache_write_30m`/`cache_write_12h`: only `openai`/`responses` meter them; 1.5.5
///   billed them inside input.
///
/// Every cell bills the same micro-amount after the upgrade, for a card with no cache rate and a card
/// stating both.
#[test]
fn every_protocol_and_tier_bills_the_same_micro_amount_after_the_upgrade() {
    const N: u64 = 20;
    let mut cells: Vec<Cell> = Vec::new();
    for protocol in [
        "anthropic",
        "bedrock",
        "openai",
        "responses",
        "gemini",
        "cohere",
    ] {
        let inside_input_writes = matches!(protocol, "openai" | "responses");
        cells.push(Cell {
            protocol,
            tier: "input",
            counted_1_5_5: ("input", N),
            counted_1_6: ("widgets_in", N),
        });
        cells.push(Cell {
            protocol,
            tier: "output",
            counted_1_5_5: ("output", N),
            counted_1_6: ("widgets_out", N),
        });
        cells.push(Cell {
            protocol,
            tier: "cache_read",
            counted_1_5_5: if protocol == "cohere" {
                ("input", N)
            } else {
                ("cache_read", N)
            },
            counted_1_6: ("widget_reads", N),
        });
        cells.push(Cell {
            protocol,
            tier: "cache_write",
            counted_1_5_5: match protocol {
                "anthropic" | "bedrock" => ("cache_write", N),
                _ => ("input", N),
            },
            counted_1_6: match protocol {
                "gemini" | "cohere" => ("widgets_in", N),
                _ => ("widget_writes", N),
            },
        });
        if inside_input_writes {
            for unit in TTL_UNITS {
                cells.push(Cell {
                    protocol,
                    tier: unit,
                    counted_1_5_5: ("input", N),
                    counted_1_6: (unit, N),
                });
            }
        }
    }
    // (1.5.5 card, its input, output, cache_read and cache_write figures in micro-units; 0 = omitted)
    let cards: [(&str, [u64; 4]); 2] = [
        (GOLDEN_CARD, [1_000_000, 2_000_000, 0, 0]),
        (
            "{ input_utok: 1000000, output_utok: 2000000, cache_read_utok: 500000, \
             cache_write_utok: 1250000 }",
            [1_000_000, 2_000_000, 500_000, 1_250_000],
        ),
    ];
    for (card, figures) in cards {
        for protocol in [
            "anthropic",
            "bedrock",
            "openai",
            "responses",
            "gemini",
            "cohere",
        ] {
            let (entry, _) = planned_in(
                &format!("{protocol} {card}"),
                case_with(card, &speaking(protocol)),
            );
            for cell in cells.iter().filter(|cell| cell.protocol == protocol) {
                let (tier, tokens) = cell.counted_1_5_5;
                let figure = match tier {
                    "input" => figures[0],
                    "output" => figures[1],
                    "cache_read" => figures[2],
                    _ => figures[3],
                };
                let billed_1_5_5 = i64::try_from(tokens * figure).expect("fits");
                assert_eq!(
                    billed_micros(&entry, &[cell.counted_1_6]),
                    billed_1_5_5,
                    "{protocol} x {}: {tokens} tokens 1.5.5 billed as `{tier}` on `{card}`",
                    cell.tier
                );
            }
        }
    }
}
