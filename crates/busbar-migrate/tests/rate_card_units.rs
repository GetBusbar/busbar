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
    let dir = Dir::of_case(case);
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
