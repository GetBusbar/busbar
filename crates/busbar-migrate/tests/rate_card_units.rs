// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R-final-rates: the 1.5.5 rate card fields are read by the upgrade alone. Each real 1.5.5 corpus
//! case that prices lanes (`corpus/1.5.5/rate_card`, `rate_card_zero_write`, `overlay_rate_card`)
//! is planned with a plane that declares its 1.5.5 field names (`D_LEGACY_CLASS`, made-up classes
//! here: the upgrade takes every class from the declaration), and every lane comes out as `units`
//! only, each class at the exact integer rate 1.5.5 billed: an omitted tier at 0, and an absent or
//! zero `cache_write_utok` at the input rate (1.5.5's "no separate write tariff"). The planned
//! entries parse as the 1.6.0 rate card entry and price the same nanos.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::yaml::{self, Value, ValueExt as _};
use busbar_kernel::config::RateEntryCfg;
use busbar_kernel_ledger::cost::UnitRate;
use busbar_migrate::{plan, Facts, Inputs, LegacyPlane, Moves};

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

/// The plane's `D_LEGACY_CLASS` rows that qualify a 1.5.5 rate field by the 1.5.5 protocol of the lane
/// (`<field>.<protocol>`): the class 1.5.5 billed that field's tokens in on that protocol. Here one
/// protocol counted cache writes on their own (billed at the write rate, 0 when omitted) and one
/// counted them inside the input; the words are opaque to the upgrade, which applies the rows.
const PROTOCOL_ROWS: [(&str, &str); 2] = [
    ("cache_write_utok.anthropic", "widget_writes"),
    ("cache_write_utok.openai", "widgets_in"),
];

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
    let mut facts = Facts::of_process(vec![OPEN_UNIT.to_owned()], catalog_keys, "BUSBAR_PROVIDERS");
    facts.env = no_env;
    facts.moves = Moves {
        terms: vec![TERM.to_owned()],
        legacy: Some(LegacyPlane {
            term: TERM.to_owned(),
            classes: LEGACY
                .iter()
                .chain(PROTOCOL_ROWS.iter())
                .map(|(from, class)| ((*from).to_owned(), (*class).to_owned()))
                .collect(),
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

/// The `rate_card` case with its one lane written as `entry` (1.5.5 YAML), planned.
fn planned_entry(entry: &str) -> (RateEntryCfg, Vec<String>) {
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
    planned_in(entry, dir)
}

/// The refusal planning `dir` (a copied case) ends in; panics if it plans.
fn refused_in(what: &str, dir: Dir) -> busbar_migrate::Refusal {
    let facts = facts();
    match plan(&Inputs::new(&dir.0.join("config.yaml"), &facts, &accept)) {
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
    // `{ input_utok: 3.0, output_utok: 15.0 }`: cache_read omitted (0), cache_write absent (input).
    assert_prices(
        "rate_card",
        &entry,
        [
            ("widgets_in", "3"),
            ("widgets_out", "15"),
            ("widget_reads", "0"),
            ("widget_writes", "3"),
        ],
    );
    assert_eq!(entry.units.get(OPEN_UNIT), Some(&micros("0")));
    assert_eq!(entry.class_rates().get("widgets_out"), Some(Some(15_000)));
}

#[test]
fn a_zero_cache_write_rate_is_the_input_rate_never_free() {
    let (entry, lines) = planned_lane("rate_card_zero_write");
    // `{ input_utok: 2.5, output_utok: 10, cache_write_utok: 0 }`.
    assert_prices(
        "rate_card_zero_write",
        &entry,
        [
            ("widgets_in", "2.5"),
            ("widgets_out", "10"),
            ("widget_reads", "0"),
            ("widget_writes", "2.5"),
        ],
    );
    assert_eq!(entry.class_rates().get("widget_writes"), Some(Some(2_500)));
    assert!(
        lines
            .iter()
            .any(|line| line.contains("cache_write_utok: 0 removed")),
        "the removal is reported: {lines:?}"
    );
}

#[test]
fn an_overlay_rate_card_converts_like_the_file_it_replaces() {
    let (entry, _) = planned_lane("overlay_rate_card");
    // The overlay's `root.rate_card`: 2.5 / 10.0 / 0.0 and a zero write rate.
    assert_prices(
        "overlay_rate_card",
        &entry,
        [
            ("widgets_in", "2.5"),
            ("widgets_out", "10"),
            ("widget_reads", "0"),
            ("widget_writes", "2.5"),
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
    price_ledger(&[row], &History::opening(cost.card().clone(), 0))
        .and_then(|money| money.minor_i64())
        .expect("the converted card prices every unit it is billed")
}

/// Every 1.5.5 spelling of a lane's write rate converts to the rate 1.5.5 billed writes at, and
/// the converted card bills exactly what 1.5.5 billed (moved from the kernel's
/// `omitted_cache_write_rate_prices_at_input`, same figures): an omitted, `null` or `0`
/// `cache_write_utok` is "no separate write tariff" and writes price at the input rate ((50 + 20) x
/// 2.5 + 9 x 10 = 265 units); a stated rate is used as written (50 x 2.5 + 20 x 3.125 + 9 x 10 =
/// 277.5 units). A deliberately free write unit is spelled `units: { <unit>: 0 }` in 1.6.0 (the
/// kernel's `the_cache_write_unit_prices_at_the_rate_the_entry_writes`); 1.5.5's root card had no
/// spelling for it.
#[test]
fn a_1_5_5_write_rate_converts_to_the_rate_1_5_5_billed_writes_at() {
    for (entry, write, minor) in [
        ("{ input_utok: 2.5, output_utok: 10 }", "2.5", 26_500),
        (
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: null }",
            "2.5",
            26_500,
        ),
        (
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: 0 }",
            "2.5",
            26_500,
        ),
        (
            "{ input_utok: 2.5, output_utok: 10, cache_write_utok: 3.125 }",
            "3.125",
            27_750,
        ),
    ] {
        let (converted, _) = planned_entry(entry);
        assert_prices(
            entry,
            &converted,
            [
                ("widgets_in", "2.5"),
                ("widgets_out", "10"),
                ("widget_reads", "0"),
                ("widget_writes", write),
            ],
        );
        assert_eq!(billed(&converted), minor, "`{entry}` bills as 1.5.5 did");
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
    price_ledger(&[row], &History::opening(cost.card().clone(), 0))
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

/// An omitted, `null` or zero write rate on a lane whose 1.5.5 protocol the plane's map does not
/// name FAILS the upgrade, naming the lane, the protocol and the remedy: the rate is never guessed.
#[test]
fn an_omitted_write_rate_on_a_protocol_the_plane_does_not_name_fails_the_upgrade() {
    for entry in [
        GOLDEN_CARD,
        "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: null }",
        "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: 0 }",
    ] {
        let refusal = refused_in(entry, case_with(entry, &speaking("gemini")));
        let text = refusal.to_string();
        assert_eq!(refusal.word(), "CONFIG", "`{entry}`: {text}");
        assert!(
            text.contains("`rate_card.test-model.cache_write_utok`")
                && text.contains("`gemini`")
                && text.contains("state a non-zero `cache_write_utok`"),
            "`{entry}`: the refusal names the lane, the protocol and the remedy: {text}"
        );
    }
    // A stated rate is converted as written, whatever the protocol.
    let (entry, _) = planned_in(
        "stated",
        case_with(
            "{ input_utok: 1000000, output_utok: 2000000, cache_write_utok: 3.125 }",
            &speaking("gemini"),
        ),
    );
    assert_eq!(entry.units.get("widget_writes"), Some(&micros("3.125")));
}

/// A lane that omits its write rate and whose 1.5.5 protocol cannot be read (its provider's catalog
/// entry states none and config.yaml none) FAILS the upgrade naming the lane: never guessed.
#[test]
fn an_omitted_write_rate_on_a_lane_with_no_readable_protocol_fails_the_upgrade() {
    let refusal = refused_in(
        "no protocol",
        case_with(GOLDEN_CARD, "mock:\n  base_url: \"http://127.0.0.1:9\"\n"),
    );
    let text = refusal.to_string();
    assert_eq!(refusal.word(), "CONFIG", "{text}");
    assert!(
        text.contains("`rate_card.test-model.cache_write_utok`")
            && text.contains("state a non-zero `cache_write_utok`"),
        "the refusal names the lane and the remedy: {text}"
    );
}
