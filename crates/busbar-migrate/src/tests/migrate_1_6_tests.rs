// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 -> 1 step's own passes (1d), on the tree: what each converts and the line it reports.

use busbar_contract::yaml::{self, Value, ValueExt};

use super::*;
use crate::scratch::{facts, OPEN_CHAIN_1_5_5, OPEN_CHAIN_LINES};

/// Run the passes on `source` (no template slots: R and I are the same document).
fn passes(source: &str, facts: &Facts) -> Result<(Value, Vec<String>), Refusal> {
    let resolved: Value = yaml::from_str(source).expect("fixture parses");
    let mut after = resolved.clone();
    let mut report = Vec::new();
    run(
        after.as_mapping_mut().expect("a mapping"),
        &resolved,
        facts,
        &mut report,
    )?;
    Ok((after, report))
}

fn value(text: &str) -> Value {
    yaml::from_str(text).unwrap()
}

/// `source`, a 1.5.5 config with no `auth:` block whose keys the schema all orders after `auth`,
/// as the passes leave it otherwise unchanged: the open chain and its reach (MIG-155-SHAPES) first,
/// at the schema's position.
fn with_open_chain(source: &str) -> Value {
    value(&format!("{OPEN_CHAIN_1_5_5}{source}"))
}

#[test]
fn the_overlay_selector_is_dropped_and_the_lock_kept() {
    for locked in [false, true] {
        for selector in ["false", "true", "{file: /old/overlay.json}", "{}", "null"] {
            let (after, report) = passes(
                &format!("config: {{locked: {locked}, overlay: {selector}}}\n"),
                &facts(),
            )
            .unwrap();
            let config = after.at("config");
            assert!(config.get("overlay").is_none(), "{selector}");
            assert_eq!(config.at("locked").as_bool(), Some(locked));
            assert_eq!(report[1..], OPEN_CHAIN_LINES, "{report:?}");
        }
    }
    let (after, _) = passes("config: {overlay: false, unknown: retained}\n", &facts()).unwrap();
    assert!(
        after.at("config").get("locked").is_none(),
        "no lock invented"
    );
    assert_eq!(after.at("config").at("unknown").as_str(), Some("retained"));
}

#[test]
fn a_zero_cache_write_rate_is_unfolded_into_input() {
    let (after, report) = passes(
        "rate_card:\n  claude: {input_utok: 3, cache_write_utok: 0}\n  opus: {input_utok: 5, \
         cache_write_utok: 7}\n",
        &facts(),
    )
    .unwrap();
    assert!(after
        .at("rate_card")
        .at("claude")
        .get("cache_write_utok")
        .is_none());
    assert_eq!(
        after
            .at("rate_card")
            .at("opus")
            .at("cache_write_utok")
            .as_u64(),
        Some(7)
    );
    assert_eq!(
        report[..1],
        [
            "rate_card.claude.cache_write_utok: 0 removed (1.5.5 spelling of 'no separate write \
          tariff'); cache writes price at input_utok"
        ]
    );
    assert_eq!(report[1..], OPEN_CHAIN_LINES, "{report:?}");
}

#[test]
fn a_metadata_entry_naming_no_host_is_removed_and_reported() {
    let (after, report) = passes(
        "security:\n  blocked_metadata_hosts: ['169.254.169.254', 'db.1', 'metadata.corp']\n",
        &facts(),
    )
    .unwrap();
    assert_eq!(
        after.at("security").at("blocked_metadata_hosts"),
        &value("['169.254.169.254', 'metadata.corp']")
    );
    let lines: Vec<_> = report
        .iter()
        .filter(|line| line.starts_with("security.blocked_metadata_hosts: removed entry 'db.1'"))
        .collect();
    assert_eq!(lines.len(), 1, "{report:?}");
    assert!(lines[0].contains("never matched any destination on 1.5.5"));
}

/// (x)(1): the open units from the facts are priced at 0, the cache-write TTL units at the lane's
/// write rate; a plane lane is left alone; a lane already pricing a unit keeps its price.
#[test]
fn the_open_units_are_priced() {
    let facts = Facts {
        open_units: vec!["web_search".into()],
        ..facts()
    };
    let (after, report) = passes(
        "rate_card:\n  claude: {input_utok: 3, output_utok: 15}\n  \
         opus: {input_utok: 5, units: {web_search: 2}}\n",
        &facts,
    )
    .unwrap();
    assert_eq!(
        after.at("rate_card").at("claude").at("units"),
        &value("{web_search: 0}")
    );
    assert_eq!(
        after.at("rate_card").at("opus").at("units"),
        &value("{web_search: 2}")
    );
    assert_eq!(report[1..], OPEN_CHAIN_LINES, "{report:?}");
    let (after, report) = passes(
        "rate_card:\n  claude: {input_utok: 3}\n",
        &crate::scratch::facts(),
    )
    .unwrap();
    assert!(after.at("rate_card").at("claude").get("units").is_none());
    assert_eq!(report, OPEN_CHAIN_LINES);
}

#[test]
fn a_provider_1_5_5_admitted_ungoverned_gains_the_ungoverned_binding() {
    let (after, report) = passes(
        "identity-providers:\n  corp: { module: header, settings: {} }\n  sso: { module: oidc }\n\
         auth:\n  chain: [keys, corp, sso]\n  \
         role_bindings:\n    sso:\n      eng: { allowed_pools: [fast] }\n",
        &facts(),
    )
    .unwrap();
    let bindings = after.at("auth").at("role_bindings");
    assert!(
        bindings.at("keys").is_null(),
        "the signed-key verifier needs no binding"
    );
    // The added binding keeps 1.5.5's every-pool reach (deny by default, ARCH-DECISIONS §7).
    let every_pool = value("{allowed_pools: ['*']}");
    assert_eq!(bindings.at("corp").at("*"), &every_pool);
    assert_eq!(bindings.at("sso").at("*"), &every_pool);
    assert_eq!(
        bindings.at("sso").at("eng").at("allowed_pools"),
        &value("[fast]"),
        "an operator's own binding is kept as written"
    );
    assert!(report.iter().any(
        |line| line.starts_with("auth.role_bindings.corp.\"*\": added")
            && line.contains("every principal it identifies")
    ));
    assert!(report.iter().any(
        |line| line.starts_with("auth.role_bindings.sso.\"*\": added")
            && line.contains("asserts no roles")
    ));
    // Run again over its own output: nothing more is added.
    let (again, report) = passes(&yaml::to_string(&after).unwrap(), &facts()).unwrap();
    assert!(yaml::same_tree(&again, &after));
    assert!(report.is_empty(), "{report:?}");
}

#[test]
fn trust_optins_migrate_only_when_intent_is_unambiguous() {
    for unsigned in [false, true] {
        for third_party in [false, true] {
            let source = format!("plugins: {{trust: {{allow_unsigned: {unsigned}, allow_third_party: {third_party}}}}}");
            let result = passes(&source, &facts());
            if unsigned != third_party {
                assert!(
                    result.is_err(),
                    "one opt-in must require an explicit decision"
                );
            } else {
                let (after, report) = result.unwrap();
                let trust = after.at("plugins").at("trust");
                assert_eq!(trust.at("allow_untrusted").as_bool(), Some(unsigned));
                assert!(trust.get("allow_unsigned").is_none());
                assert!(trust.get("allow_third_party").is_none());
                assert!(report.iter().any(|line| line.contains("allow_untrusted")));
            }
        }
    }
}

#[test]
fn ambiguous_trust_and_unscoped_publishers_refuse_without_mutation() {
    for source in [
        "plugins: {trust: {allow_unsigned: false, allow_untrusted: false}}",
        "plugins: {trust: {allow_third_party: true}}",
        "plugins: {trust: {publishers: [{name: vendor, public_key: deadbeef}]}}",
    ] {
        let resolved = value(source);
        let mut after = resolved.clone();
        assert!(run(
            after.as_mapping_mut().unwrap(),
            &resolved,
            &facts(),
            &mut Vec::new()
        )
        .is_err());
        assert_eq!(after, resolved, "refusal preserves input: {source}");
    }
}

#[test]
fn explicit_scoped_publisher_policy_needs_no_migration() {
    let source = "plugins: {trust: {allow_untrusted: false, publishers: [{name: vendor, plugins: [example], keys: [{public_key: deadbeef}]}]}}";
    let (after, _) = passes(source, &facts()).unwrap();
    assert_eq!(after, with_open_chain(source));
}

/// The three BUSBAR-3411 lines' common shape: one line, every removed path, no entry value.
fn carve_out_lines(report: &[String]) -> Vec<&String> {
    report
        .iter()
        .filter(|line| line.starts_with("BUSBAR-3411:"))
        .collect()
}

/// BUSBAR-3411 (owner-signed removal plus warning): the retired metadata carve-outs are removed
/// whatever they hold, in ONE line that names every removed path and never an entry's value.
#[test]
fn the_retired_metadata_carve_outs_are_removed_in_one_value_free_line() {
    let (after, report) = passes(
        "security:\n  blocked_metadata_hosts: ['10.9.9.9']\n  \
         allow_metadata_hosts: ['169.254.169.254', 'imds.corp']\n  allow_all_metadata: true\n\
         providers:\n  gemini:\n    allow_metadata_hosts: ['169.254.170.2']\n  \
         other:\n    allow_metadata_hosts: []\n  third:\n    allow_metadata_hosts: null\n",
        &facts(),
    )
    .unwrap();
    assert!(after.at("security").get("allow_metadata_hosts").is_none());
    assert!(after.at("security").get("allow_all_metadata").is_none());
    assert_eq!(
        after
            .at("security")
            .at("blocked_metadata_hosts")
            .at(0_usize),
        &Value::from("10.9.9.9")
    );
    for provider in ["gemini", "other", "third"] {
        assert!(after
            .at("providers")
            .at(provider)
            .get("allow_metadata_hosts")
            .is_none());
    }
    let lines = carve_out_lines(&report);
    assert_eq!(lines.len(), 1, "one line for every path: {report:?}");
    for path in [
        "security.allow_metadata_hosts",
        "security.allow_all_metadata",
        "providers.gemini.allow_metadata_hosts",
        "providers.other.allow_metadata_hosts",
        "providers.third.allow_metadata_hosts",
    ] {
        assert!(lines[0].contains(path), "{path}: {}", lines[0]);
    }
    for value in ["169.254.169.254", "imds.corp", "169.254.170.2", "10.9.9.9"] {
        assert!(
            !report
                .iter()
                .any(|line| line.contains(value) && line.starts_with("BUSBAR-3411")),
            "an entry value is echoed: {value}"
        );
    }
}

/// The check comes first among the passes, so its line leads the 1d lines.
#[test]
fn the_carve_out_line_comes_before_the_other_passes_lines() {
    let (_, report) = passes(
        "security:\n  blocked_metadata_hosts: ['']\n  allow_metadata_hosts: ['x']\n",
        &facts(),
    )
    .unwrap();
    let carve = report
        .iter()
        .position(|line| line.starts_with("BUSBAR-3411:"))
        .expect("the carve-out line");
    let others: Vec<usize> = report
        .iter()
        .enumerate()
        .filter(|(_, line)| !line.starts_with("BUSBAR-3411:"))
        .map(|(i, _)| i)
        .collect();
    assert!(others.iter().all(|i| *i > carve), "{report:?}");
}

/// A provider name is operator text: a control character in it is escaped in the line.
#[test]
fn a_control_character_in_a_provider_name_is_escaped() {
    let (_, report) = passes(
        "providers:\n  \"bad\\e[31mname\":\n    allow_metadata_hosts: ['169.254.169.254']\n",
        &facts(),
    )
    .unwrap();
    let lines = carve_out_lines(&report);
    assert_eq!(lines.len(), 1, "{report:?}");
    assert!(!lines[0].contains('\u{1b}'), "a raw ESC reached the log");
    assert!(lines[0].contains("bad"), "{}", lines[0]);
}

/// The shipped 1.5.0 example config (three empty carve-out keys) migrates end to end.
#[test]
fn the_shipped_clean_config_migrates_and_drops_its_empty_carve_outs() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../dist/default/tests/fixtures/clean-config-1.5.0.yaml"
    ))
    .expect("the shipped fixture");
    let (after, report) = passes(&text, &facts()).expect("the shipped config migrates");
    assert!(after.at("security").get("allow_metadata_hosts").is_none());
    assert!(after.at("security").get("allow_all_metadata").is_none());
    let lines = carve_out_lines(&report);
    assert_eq!(lines.len(), 1, "{report:?}");
}

/// UD-34 (owner): a 1.5.5 `route_policy: true` is carried as written, an env reference included:
/// 1.6.0 serves the opt-in headers, so the upgrade neither refuses nor drops the operator's
/// setting, and says nothing about it.
#[test]
fn route_policy_true_is_carried_as_written() {
    // An env reference is quoted: a bare `${..}` cannot stand in a YAML flow mapping (d85176ae4b).
    for on in ["true", "\"${ROUTE_HEADERS}\""] {
        let source =
            format!("advanced:\n  response_headers: {{server_timing: true, route_policy: {on}}}\n");
        let resolved = value(&source.replace("\"${ROUTE_HEADERS}\"", "true"));
        let mut after = value(&source);
        let mut report = Vec::new();
        run(
            after.as_mapping_mut().expect("a mapping"),
            &resolved,
            &facts(),
            &mut report,
        )
        .expect("route_policy: true migrates");
        assert_eq!(
            after,
            with_open_chain(&source),
            "nothing is rewritten beside the open chain: {report:?}"
        );
        assert!(
            !report.iter().any(|line| line.contains("route_policy")),
            "{report:?}"
        );
    }
}

/// The shipped 1.5.5 rate-card fixture: one lane pricing tokens only (`input_utok: 3.0`,
/// `output_utok: 15.0`), no `units:`.
const RATE_CARD_1_5_5: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../dist/default/tests/fixtures/upgrade_1_5_5/rate_card.yaml"
);

/// The fixture's lane.
const LANE: &str = "test-model";

/// The root term of the plane that declares the 1.5.5 rate card field names (`D_LEGACY_CLASS`).
const TERM: &str = "widgetry";

/// The fallback plane's open units as the boot's facts name them: the two cache-write TTL units and
/// one other open unit; and the plane that declares the 1.5.5 rate card field names, so the upgrade
/// converts the card to that plane's units (1.6.0 core reads no 1.5.5 rate field).
fn open_unit_facts() -> Facts {
    Facts {
        open_units: vec![
            "web_search".into(),
            WRITE_TIER_UNITS[0].into(),
            WRITE_TIER_UNITS[1].into(),
        ],
        moves: crate::Moves {
            terms: vec![TERM.to_owned()],
            legacy: Some(crate::LegacyPlane {
                term: TERM.to_owned(),
                classes: [
                    ("input_utok", "input"),
                    ("output_utok", "output"),
                    ("cache_read_utok", "cache_read"),
                    ("cache_write_utok", "cache_write"),
                ]
                .into_iter()
                .map(|(from, class)| (from.to_owned(), class.to_owned()))
                .collect(),
            }),
            ..crate::Moves::default()
        },
        ..facts()
    }
}

/// `source` through this step's passes and then the moves the upgrade runs after them: the 1.5.5
/// card converted to the legacy plane's units, as the first boot converts it.
fn passes_and_moves(source: &str, facts: &Facts) -> Result<(Value, Vec<String>), Refusal> {
    let (mut after, mut report) = passes(source, facts)?;
    crate::moves::run(
        after.as_mapping_mut().expect("a mapping"),
        &facts.moves,
        &mut report,
    )?;
    Ok((after, report))
}

/// The converted document's card (the legacy plane's `rate_card:`) typed as the boot types it
/// (`RateEntryCfg`: `units` only, an unknown key refused, every rate read exactly).
fn typed_card(
    document: &Value,
) -> Result<std::collections::BTreeMap<String, busbar_kernel::config::RateEntryCfg>, String> {
    yaml::from_value(document.at(TERM).at("rate_card").clone()).map_err(|error| error.to_string())
}

/// What the kernel's one cost function bills `counts` on `lane` of `card`, in nano-units.
fn billed(
    card: &std::collections::BTreeMap<String, busbar_kernel::config::RateEntryCfg>,
    counts: &[(&str, u64)],
) -> u128 {
    let model = busbar_kernel::cost::CostModel::resolve_parts(
        Some(card),
        0,
        &std::collections::BTreeMap::new(),
    );
    let counts = counts
        .iter()
        .map(|(class, n)| ((*class).to_owned(), busbar_kernel_ledger::cost::whole(*n)))
        .collect();
    model
        .price_counts_nanos(LANE, &counts)
        .unwrap_or_else(|| panic!("{LANE} prices {counts:?}"))
}

/// A Chat call of 100 prompt tokens of which 20 were cache writes, and 9 output tokens, as 1.5.5
/// metered it: the write inside one `cache_write` count.
const WRITE_1_5_5: [(&str, u64); 3] = [("input", 80), ("cache_write", 20), ("output", 9)];

/// The same call as 1.6.0 meters a partitioned write: 8 written at the 30-minute TTL, 12 at the
/// 12-hour TTL.
const WRITE_PARTITIONED: [(&str, u64); 4] = [
    ("input", 80),
    ("cache_write_30m", 8),
    ("cache_write_12h", 12),
    ("output", 9),
];

/// Plan the shipped 1.5.5 fixture as the first boot plans it (`plan`), with a strict parse that
/// types the planned card; the planned document and its report.
fn plan_fixture(source: &str) -> (Value, Vec<String>) {
    let scratch = crate::scratch::Scratch::new();
    scratch.file(
        "providers.yaml",
        "mock:\n  protocol: anthropic\n  base_url: \"https://mock.example\"\n",
    );
    let path = scratch.config(source);
    let facts = open_unit_facts();
    let check = |text: &str, _: Option<&str>| -> Result<(), String> {
        typed_card(&yaml::from_str(text).map_err(|error| error.to_string())?).map(drop)
    };
    let plan = crate::plan(&crate::Inputs::new(&path, &facts, &check))
        .unwrap_or_else(|refusal| panic!("the 1.5.5 fixture plans: {refusal}"));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        source,
        "planning writes nothing"
    );
    (
        yaml::from_str(plan.planned()).expect("the planned document parses"),
        plan.report().to_vec(),
    )
}

/// E:82 (MONEY). A 1.5.5 card with no `units:` gains the open units: the two cache-write TTL units
/// at the entry's resolved write rate (here its input rate, 3) as an exact UnitRate, every other
/// added unit at 0; its 1.5.5 rate fields become the legacy plane's units at the same figures (the
/// write rate it left out at its input rate); and the migrated card bills a partitioned write, and
/// the write as 1.5.5 metered it, exactly what 1.5.5 billed (1.6.0 core no longer reads the 1.5.5
/// card itself, so 1.5.5's figure is stated: 80 x 3 + 20 x 3 + 9 x 15 = 435 micro-units).
#[test]
fn a_1_5_5_rate_card_without_units_migrates_to_one_that_bills_the_same() {
    let source = std::fs::read_to_string(RATE_CARD_1_5_5).expect("the shipped 1.5.5 fixture");
    assert!(
        value(&source)
            .at("rate_card")
            .at(LANE)
            .get("units")
            .is_none(),
        "the fixture states no units"
    );
    let (planned, report) = plan_fixture(&source);
    let entry = planned.at(TERM).at("rate_card").at(LANE);
    assert!(
        entry.get("input_utok").is_none() && entry.get("output_utok").is_none(),
        "no 1.5.5 rate field survives: {entry:?}"
    );
    let units = entry.at("units").as_mapping().expect("units were added");
    assert_eq!(
        units.len(),
        4 + 3,
        "the four legacy classes and every open unit, no other: {units:?}"
    );
    assert_eq!(
        entry.at("units").at("input"),
        &value("3"),
        "token prices kept"
    );
    assert_eq!(
        entry.at("units").at("output"),
        &value("15"),
        "token prices kept"
    );
    assert_eq!(
        entry.at("units").at("cache_read"),
        &value("0"),
        "an omitted tier at 0"
    );
    assert_eq!(
        entry.at("units").at("cache_write"),
        &value("3"),
        "the omitted write rate at the input rate"
    );
    let after = typed_card(&planned).expect("the migrated card types as the boot types it");
    for unit in WRITE_TIER_UNITS {
        assert_eq!(entry.at("units").at(unit), &value("3"), "{unit}");
        assert_eq!(
            after[LANE].units[unit],
            busbar_kernel_ledger::cost::UnitRate::from_nanos(3_000),
            "{unit} is the exact write rate"
        );
    }
    assert_eq!(entry.at("units").at("web_search"), &value("0"));
    assert_eq!(
        after[LANE].units["web_search"],
        busbar_kernel_ledger::cost::UnitRate::from_nanos(0)
    );
    assert!(
        report.iter().any(|line| line
            == "rate_card.test-model.units: added cache_write_30m, cache_write_12h at 3 (the \
                entry's cache_write_utok, else input_utok; 1.5.5 billed cache writes inside \
                input, never at 0)"),
        "{report:?}"
    );
    assert!(
        report.iter().any(|line| line.starts_with(
            "rate_card.test-model.units: added web_search at 0 (1.6.0 requires every billable unit"
        )),
        "{report:?}"
    );

    // 80 x 3 + 20 x 3 + 9 x 15 = 435 micro-units, in nano-units: 1.5.5's figure, to the nano.
    let billed_1_5_5 = 435_000;
    assert_eq!(billed(&after, &WRITE_1_5_5), billed_1_5_5);
    assert_eq!(billed(&after, &WRITE_PARTITIONED), billed_1_5_5);
    // An open unit 1.5.5 billed at nothing still bills nothing.
    let mut searched = WRITE_PARTITIONED.to_vec();
    searched.push(("web_search", 4));
    assert_eq!(billed(&after, &searched), billed_1_5_5);
}

/// E:85 (MONEY). The first boot's plan stamps the 1.5.5 card, adds the TTL write units, and a
/// partitioned Chat cache write (8 at 30m, 12 at 12h) bills at the write rate, never 0.
#[test]
fn first_boot_migrates_ttl_write_units_and_bills_the_partitioned_write() {
    let source = std::fs::read_to_string(RATE_CARD_1_5_5).expect("the shipped 1.5.5 fixture");
    let (planned, _) = plan_fixture(&source);
    assert_eq!(
        planned.at("config_version").as_u64(),
        Some(busbar_contract::upgrade::CONFIG_FORMAT),
        "the first boot stamps the document it runs"
    );
    let card = typed_card(&planned).expect("the planned card types");
    for unit in WRITE_TIER_UNITS {
        assert_eq!(
            planned
                .at(TERM)
                .at("rate_card")
                .at(LANE)
                .at("units")
                .at(unit),
            &value("3")
        );
    }
    // Each TTL part bills at the write rate (3 micro-units a token), never at 0.
    assert_eq!(billed(&card, &[("cache_write_30m", 8)]), 8 * 3_000);
    assert_eq!(billed(&card, &[("cache_write_12h", 12)]), 12 * 3_000);
    // 80 x 3 + (8 + 12) x 3 + 9 x 15 = 435 micro-units.
    assert_eq!(billed(&card, &WRITE_PARTITIONED), 435_000);
}

/// E:86 (MONEY). The migrated TTL write units take the entry's write rate: its input rate when the
/// entry states no write rate, an explicit write rate as an exact decimal string; and a
/// partitioned write, and the write as 1.5.5 metered it, bill at that rate (the card converted to
/// the legacy plane's units as the first boot converts it; 1.6.0 core reads no 1.5.5 rate field).
#[test]
fn migrated_ttl_write_units_price_at_the_write_rate() {
    let (after, report) = passes_and_moves(
        "rate_card:\n  test-model: {input_utok: 3.0, output_utok: 15.0, cache_write_utok: 3.75}\n  \
         other: {input_utok: 2.5, output_utok: 10}\n",
        &open_unit_facts(),
    )
    .unwrap();
    let card = typed_card(&after).expect("the migrated card types as the boot types it");
    for (lane, text, nanos) in [(LANE, "'3.75'", 3_750), ("other", "'2.5'", 2_500)] {
        for unit in WRITE_TIER_UNITS {
            assert_eq!(
                after.at(TERM).at("rate_card").at(lane).at("units").at(unit),
                &value(text),
                "{lane}.{unit} is an exact decimal string"
            );
            assert_eq!(
                card[lane].units[unit],
                busbar_kernel_ledger::cost::UnitRate::from_nanos(nanos),
                "{lane}.{unit}"
            );
        }
    }
    for (lane, shown, source) in [
        (LANE, "3.75", "cache_write_utok"),
        ("other", "2.5", "input_utok"),
    ] {
        assert!(
            report.iter().any(|line| line.starts_with(&format!(
                "rate_card.{lane}.units: added cache_write_30m, cache_write_12h at {shown} "
            ))),
            "{lane}'s write units name their rate ({source}): {report:?}"
        );
    }
    // 80 x 3 + 20 x 3.75 + 9 x 15 = 450 micro-units: the explicit write rate, as 1.5.5 billed it.
    assert_eq!(billed(&card, &WRITE_PARTITIONED), 450_000);
    assert_eq!(billed(&card, &WRITE_1_5_5), 450_000);
}

/// UD-33: a 1.5.5 `advanced.worker_threads` is carried unchanged; the `0` 1.5.5 ignored is removed
/// and reported, so 1.6.0 (which refuses 0) runs the default count as 1.5.5 did.
#[test]
fn worker_threads_is_carried_and_a_zero_is_removed() {
    let (after, report) = passes("advanced:\n  worker_threads: 3\n", &facts()).unwrap();
    assert_eq!(
        after.at("advanced").at("worker_threads").as_u64(),
        Some(3),
        "{report:?}"
    );
    assert!(
        !report.iter().any(|line| line.contains("worker_threads")),
        "{report:?}"
    );

    let (after, report) = passes("advanced:\n  worker_threads: 0\n", &facts()).unwrap();
    assert!(
        after.at("advanced").get("worker_threads").is_none(),
        "{report:?}"
    );
    assert!(
        report
            .iter()
            .any(|line| line.starts_with("advanced.worker_threads: 0 removed")),
        "{report:?}"
    );
}

/// UD-34 (owner): `route_policy: false` (no header, the 1.5.5 default) is carried as written beside
/// `server_timing`, and nothing is reported for it.
#[test]
fn route_policy_false_is_carried_as_written() {
    let (after, report) = passes(
        "advanced:\n  response_headers: {server_timing: true, route_policy: false}\n",
        &facts(),
    )
    .unwrap();
    let headers = after.at("advanced").at("response_headers");
    assert_eq!(
        headers.at("route_policy").as_bool(),
        Some(false),
        "{report:?}"
    );
    assert_eq!(headers.at("server_timing").as_bool(), Some(true));
    assert!(
        !report.iter().any(|line| line.contains("route_policy")),
        "{report:?}"
    );
}

/// KR-I9: 1.5.5's `browser_login.client_id`/`client_secret` move, as written, into the
/// definition's `settings`; the (now empty) `browser_login` block stays, since it is the button.
#[test]
fn the_login_client_moves_from_browser_login_into_settings() {
    let (after, report) = passes(
        "identity-providers:\n  sso:\n    module: oidc\n    settings: { issuer: \"https://idp.example\" }\n    \
         browser_login: { client_id: busbar-web, client_secret: { env: SSO_SECRET }, max_failures: 3 }\n  \
         bare:\n    module: oidc\n    browser_login: { client_secret: { file: /run/secrets/s } }\n  \
         headless:\n    module: oidc\n",
        &facts(),
    )
    .unwrap();
    let sso = after.at("identity-providers").at("sso");
    assert_eq!(
        sso.at("settings").at("client_id").as_str(),
        Some("busbar-web")
    );
    assert_eq!(
        sso.at("settings").at("client_secret"),
        &value("{ env: SSO_SECRET }")
    );
    assert_eq!(
        sso.at("settings").at("issuer").as_str(),
        Some("https://idp.example")
    );
    assert_eq!(sso.at("browser_login"), &value("{ max_failures: 3 }"));
    let bare = after.at("identity-providers").at("bare");
    assert_eq!(
        bare.at("settings"),
        &value("{ client_secret: { file: /run/secrets/s } }")
    );
    assert_eq!(bare.at("browser_login"), &value("{}"), "the button stays");
    assert!(after
        .at("identity-providers")
        .at("headless")
        .get("browser_login")
        .is_none());
    assert_eq!(report[3..], OPEN_CHAIN_LINES, "{report:?}");
    assert!(report
        .iter()
        .any(|l| l.contains("identity-providers.sso.browser_login.client_secret moved")));
    assert!(
        !report.iter().any(|l| l.contains("SSO_SECRET")),
        "a report names keys, never a value: {report:?}"
    );
}

/// The same value already under `settings` is kept; a different one is refused, naming the key and
/// never either value.
#[test]
fn a_login_client_that_differs_from_settings_is_refused() {
    let (after, _) = passes(
        "identity-providers:\n  sso:\n    module: oidc\n    settings: { client_id: busbar-web }\n    \
         browser_login: { client_id: busbar-web }\n",
        &facts(),
    )
    .unwrap();
    let sso = after.at("identity-providers").at("sso");
    assert_eq!(sso.at("settings"), &value("{ client_id: busbar-web }"));
    assert_eq!(sso.at("browser_login"), &value("{}"));
    let Err(Refusal::Config(err)) = passes(
        "identity-providers:\n  sso:\n    module: oidc\n    settings: { client_secret: { env: NEW_ONE } }\n    \
         browser_login: { client_secret: { env: OLD_ONE } }\n",
        &facts(),
    ) else {
        panic!("two different login client secrets must be refused");
    };
    assert!(
        err.contains("identity-providers.sso") && err.contains("client_secret"),
        "{err}"
    );
    assert!(
        !err.contains("NEW_ONE") && !err.contains("OLD_ONE"),
        "{err}"
    );
}

/// A 1.5.5 tool server's section, pinned by `pin`, with `tools_allow` as written.
fn pinned_tool_section(pin: &str, tools_allow: &str) -> String {
    format!(
        "tools:\n  hooks: [audit]\n  acme:\n    url: https://tools.example/mcp\n    pin: \
         {pin}\n    tools_allow:\n{tools_allow}"
    )
}

/// A 1.5.5 tool server's section with an authenticity root, with `tools_allow` as written.
fn tool_section(tools_allow: &str) -> String {
    pinned_tool_section(
        "{mechanism: cert_spki, key: \"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}",
        tools_allow,
    )
}

#[test]
fn a_1_5_5_tool_approval_at_an_unpinned_server_approves_nothing_after() {
    let digest = format!("sha256:{}", "ab".repeat(32));
    let (after, report) = passes(
        &pinned_tool_section(
            "{mechanism: unpinned}",
            &format!("      search: {{schema_hash: \"{digest}\"}}\n"),
        ),
        &facts(),
    )
    .unwrap();
    assert!(
        after.get("trust").is_none(),
        "1.5.5 approved nothing at a registration with no root: {after:?}"
    );
    assert!(after
        .at("tools")
        .at("acme")
        .at("tools_allow")
        .at("search")
        .get("schema_hash")
        .is_none());
    assert!(
        report
            .iter()
            .any(|line| line.contains("tools.acme.tools_allow.search") && line.contains("root")),
        "{report:?}"
    );
}

#[test]
fn a_1_5_5_tool_approval_moves_to_core_trust_items() {
    let digest = format!("sha256:{}", "ab".repeat(32));
    let (after, report) = passes(
        &tool_section(&format!(
            "      search: {{schema_hash: \"{digest}\", description: Search.}}\n      send: {{}}\n      \
             blank: {{schema_hash: \"\"}}\n      odd: {{schema_hash: \"md5:1\"}}\n"
        )),
        &facts(),
    )
    .unwrap();
    let items = after.at("trust").at("tools").at("acme").at("items");
    assert_eq!(
        items.at("search").as_str(),
        Some(digest.as_str()),
        "{after:?}"
    );
    for unapproved in ["send", "blank", "odd"] {
        assert!(
            items.get(unapproved).is_none(),
            "{unapproved} approves nothing"
        );
    }
    let allow = after.at("tools").at("acme").at("tools_allow");
    for tool in ["search", "blank", "odd"] {
        assert!(
            allow.at(tool).get("schema_hash").is_none(),
            "{tool}: {after:?}"
        );
    }
    assert_eq!(
        allow.at("search").at("description").as_str(),
        Some("Search.")
    );
    assert!(allow.get("send").is_some(), "an allowed tool stays allowed");
    assert!(after.at("trust").at("tools").get("hooks").is_none());
    assert_eq!(
        report
            .iter()
            .filter(|line| line.contains("trust.tools.acme.items.search"))
            .count(),
        1,
        "{report:?}"
    );
    assert!(
        report
            .iter()
            .any(|line| line.contains("tools.acme.tools_allow.odd")),
        "{report:?}"
    );
    assert!(
        report.iter().all(|line| !line.contains(&digest)),
        "the report names places, never a digest: {report:?}"
    );
}

#[test]
fn a_held_trust_approval_is_kept_over_the_1_5_5_digest() {
    let digest = format!("sha256:{}", "ab".repeat(32));
    let held = format!("sha256:{}", "cd".repeat(32));
    let (after, report) = passes(
        &format!(
            "{}trust:\n  tools:\n    acme:\n      items: {{search: \"{held}\"}}\n",
            tool_section(&format!("      search: {{schema_hash: \"{digest}\"}}\n"))
        ),
        &facts(),
    )
    .unwrap();
    assert_eq!(
        after
            .at("trust")
            .at("tools")
            .at("acme")
            .at("items")
            .at("search")
            .as_str(),
        Some(held.as_str()),
        "the operator's approval in core's trust is never overwritten"
    );
    assert!(after
        .at("tools")
        .at("acme")
        .at("tools_allow")
        .at("search")
        .get("schema_hash")
        .is_none());
    assert_eq!(
        report
            .iter()
            .filter(|line| line.contains("trust.tools.acme.items.search"))
            .count(),
        1,
        "{report:?}"
    );
}

#[test]
fn a_current_tools_section_is_the_planes_and_moves_nothing() {
    let current = format!(
        "tools:\n  format: 2\n  servers:\n    acme:\n      tools_allow:\n        search: \
         {{schema_hash: \"sha256:{}\"}}\n",
        "ab".repeat(32)
    );
    let (after, report) = passes(&current, &facts()).unwrap();
    assert_eq!(after, with_open_chain(&current));
    assert!(
        report.iter().all(|line| !line.contains("trust.tools")),
        "{report:?}"
    );
}

// CORE-MIGRATE-UPSTREAM-AUTH: 1.5.x MCP registration upstream auth (`token_exchange:` + `aud:`, `oauth:`)
// becomes core's `auth: {token_exchange | connection}` form, with every refusal the mcp plane enforced.

/// A 1.5.5 `tools:` section holding one registration `fs` written as the flow-map body `def`, and
/// `section` (more section members, flow-map body) beside it.
fn tool_server(section: &str, def: &str) -> String {
    format!("tools: {{{section}fs: {{{def}}}}}\n")
}

const TX_URL: &str = r#"url: "https://mcp.example.com/mcp", pin: {mechanism: unpinned}"#;
const TX_AUD: &str = r#"aud: "https://mcp.example.com""#;
const TX: &str = r#"token_exchange: {token_url: "https://as.example.com/token", subject_token: {module: env, settings: {key: BUSBAR_TOKEN}}}"#;
const OAUTH: &str = r#"oauth: {issuer: "https://login.example.com", resource: "https://mcp.example.com", client_id: busbar, redirect_uri: "https://gw.example.com/connect/callback", authorization_endpoint: "https://login.example.com/authorize", token_endpoint: "https://login.example.com/token", scopes: [repo, "read:user"]}"#;

/// The refusal text of migrating `source`; panics when it migrates.
fn refused(source: &str) -> String {
    match passes(source, &facts()) {
        Err(Refusal::Config(err)) => err,
        other => panic!("{source}: must be refused, got {other:?}"),
    }
}

#[test]
fn a_1_5_5_token_exchange_registration_migrates_to_cores_auth_form() {
    let (after, report) = passes(
        &tool_server("", &format!("{TX_URL}, {TX_AUD}, {TX}")),
        &facts(),
    )
    .unwrap();
    let fs = after.at("tools").at("fs");
    // The same form the mcp plane's `an_older_token_exchange_registration_hands_its_exchange_to_core`
    // hands core: the exchange as written, `aud` as its resource.
    assert_eq!(
        fs.at("auth"),
        &value(
            r#"{token_exchange: {token_url: "https://as.example.com/token", subject_token: {module: env, settings: {key: BUSBAR_TOKEN}}, resource: "https://mcp.example.com"}}"#
        ),
        "{after:?}"
    );
    assert!(
        fs.get("token_exchange").is_none() && fs.get("aud").is_none(),
        "{after:?}"
    );
    assert_eq!(fs.at("url").as_str(), Some("https://mcp.example.com/mcp"));
    assert_eq!(fs.at("pin").at("mechanism").as_str(), Some("unpinned"));
    assert!(
        report
            .iter()
            .any(|line| line.contains("tools.fs.auth.token_exchange")),
        "{report:?}"
    );
    // A stated subject token type is carried, and a loopback http token endpoint is what the plane admitted.
    let typed = r#"token_exchange: {token_url: "http://127.0.0.1:9000/token", subject_token: {env: BUSBAR_TOKEN}, subject_token_type: "urn:ietf:params:oauth:token-type:jwt"}"#;
    let (after, _) = passes(
        &tool_server("", &format!("{TX_URL}, {TX_AUD}, {typed}")),
        &facts(),
    )
    .unwrap();
    assert_eq!(
        after.at("tools").at("fs").at("auth"),
        &value(
            r#"{token_exchange: {token_url: "http://127.0.0.1:9000/token", subject_token: {env: BUSBAR_TOKEN}, subject_token_type: "urn:ietf:params:oauth:token-type:jwt", resource: "https://mcp.example.com"}}"#
        )
    );
}

#[test]
fn a_1_5_5_oauth_registration_migrates_to_cores_connection_form() {
    for (section, own) in [
        ("", "upstream_credentials: connection, "),
        ("upstream_credentials: connection, ", ""),
    ] {
        let (after, report) = passes(
            &tool_server(section, &format!("{own}{TX_URL}, {TX_AUD}, {OAUTH}")),
            &facts(),
        )
        .unwrap();
        let fs = after.at("tools").at("fs");
        let oauth = value(&format!("{{{OAUTH}}}"));
        assert_eq!(
            fs.at("auth").at("connection"),
            oauth.at("oauth"),
            "{after:?}"
        );
        assert_eq!(fs.at("auth").as_mapping().map(Vec::len), Some(1));
        assert!(
            fs.get("oauth").is_none() && fs.get("aud").is_none(),
            "{after:?}"
        );
        assert!(
            report
                .iter()
                .any(|line| line.contains("tools.fs.auth.connection")),
            "{report:?}"
        );
    }
}

#[test]
fn every_1_5_5_upstream_auth_refusal_fires_in_core() {
    let connection = "upstream_credentials: connection";
    let cases: Vec<(String, &str)> = vec![
        // token_exchange: the token URL receives busbar's own subject token.
        (
            tool_server(
                "",
                &format!(
                    r#"{TX_URL}, {TX_AUD}, token_exchange: {{token_url: "http://as.example.com/token", subject_token: {{env: T}}}}"#
                ),
            ),
            "token_exchange.token_url",
        ),
        (
            tool_server("", &format!("{TX_URL}, {TX}")),
            "requires `aud:`",
        ),
        (
            tool_server("", &format!(r#"{TX_URL}, aud: "mcp.example.com", {TX}"#)),
            "resource indicator",
        ),
        (
            tool_server(
                "",
                &format!(r#"{TX_URL}, aud: "https://user@mcp.example.com", {TX}"#),
            ),
            "resource indicator",
        ),
        (
            tool_server(
                "",
                &format!(
                    r#"transport: stdio, command: /bin/fs, pin: {{mechanism: unpinned}}, {TX_AUD}, {TX}"#
                ),
            ),
            "no carrier",
        ),
        (
            tool_server(
                "",
                &format!(
                    r#"{TX_URL}, {TX_AUD}, token_exchange: {{token_url: "https://as.example.com/token"}}"#
                ),
            ),
            "subject_token",
        ),
        // oauth: only with an effective `connection`.
        (
            tool_server("", &format!("{TX_URL}, {OAUTH}")),
            "`oauth:` requires effective `upstream_credentials: connection`",
        ),
        (
            tool_server("upstream_credentials: own, ", &format!("{TX_URL}, {OAUTH}")),
            "`oauth:` requires effective `upstream_credentials: connection`",
        ),
        (
            tool_server("", &format!("{connection}, {TX_URL}")),
            "requires `oauth:`",
        ),
        (
            tool_server(
                "",
                &format!(
                    r#"{connection}, url: "http://mcp.example.com/mcp", pin: {{mechanism: unpinned}}, {OAUTH}"#
                ),
            ),
            "requires an HTTPS endpoint",
        ),
        (
            tool_server(
                "",
                &format!("{connection}, {TX_URL}, {TX_AUD}, {TX}, {OAUTH}"),
            ),
            "cannot be combined with `token_exchange:`",
        ),
        // oauth: secure endpoints, a valid binding and scope tokens.
        (
            tool_server(
                "",
                &format!(
                    "{connection}, {TX_URL}, {}",
                    OAUTH.replace(
                        "https://login.example.com/token",
                        "http://login.example.com/token"
                    )
                ),
            ),
            "invalid `oauth:`",
        ),
        (
            tool_server(
                "",
                &format!(
                    "{connection}, {TX_URL}, {}",
                    OAUTH.replace(
                        "https://login.example.com/authorize",
                        "https://user:pw@login.example.com/authorize"
                    )
                ),
            ),
            "invalid `oauth:`",
        ),
        (
            tool_server(
                "",
                &format!(
                    "{connection}, {TX_URL}, {}",
                    OAUTH.replace(
                        r#"issuer: "https://login.example.com""#,
                        r#"issuer: "https://login.example.com?tenant=a""#
                    )
                ),
            ),
            "invalid `oauth:`",
        ),
        (
            tool_server(
                "",
                &format!(
                    "{connection}, {TX_URL}, {}",
                    OAUTH.replace(
                        "https://gw.example.com/connect",
                        "http://gw.example.com/connect"
                    )
                ),
            ),
            "invalid `oauth:`",
        ),
        (
            tool_server(
                "",
                &format!(
                    "{connection}, {TX_URL}, {}",
                    OAUTH.replace("client_id: busbar", r#"client_id: """#)
                ),
            ),
            "invalid `oauth:`",
        ),
        (
            tool_server(
                "",
                &format!(
                    "{connection}, {TX_URL}, {}",
                    OAUTH.replace(r#""read:user""#, r#""read user""#)
                ),
            ),
            "invalid `oauth:`",
        ),
        (
            tool_server(
                "",
                &format!(r#"{connection}, {TX_URL}, aud: "https://other.example.com", {OAUTH}"#),
            ),
            "`aud:` must exactly match `oauth.resource:`",
        ),
        // passthrough: never on a registration, never as the section default.
        (
            tool_server("", &format!("upstream_credentials: passthrough, {TX_URL}")),
            "`upstream_credentials: passthrough` is refused",
        ),
        (
            tool_server(
                "",
                &format!("upstream_credentials: passthrough, {TX_URL}, {TX_AUD}, {TX}"),
            ),
            "contradicts this registration's `token_exchange:`",
        ),
        (
            tool_server(
                "upstream_credentials: passthrough, ",
                &format!("{TX_URL}, {TX_AUD}, {TX}"),
            ),
            "`tools.upstream_credentials: passthrough` is refused",
        ),
        // The credential is written once.
        (
            tool_server(
                "",
                &format!(r#"{TX_URL}, {TX_AUD}, {TX}, auth: {{bearer: {{env: B}}}}"#),
            ),
            "written once",
        ),
    ];
    for (source, expected) in &cases {
        let err = refused(source);
        assert!(err.contains(expected), "{source}\n=> {err}");
        assert!(
            err.contains("tools."),
            "{source}: the refusal names its place: {err}"
        );
        for secret in ["as.example.com", "login.example.com/token", "BUSBAR_TOKEN"] {
            assert!(
                !err.contains(secret),
                "{source}: no value is repeated: {err}"
            );
        }
    }
    // The section default names every registration it would lend the caller's credential to.
    let err = refused(&tool_server(
        "upstream_credentials: passthrough, ",
        &format!("{TX_URL}, {TX_AUD}, {TX}"),
    ));
    assert!(
        err.contains("`tools.fs`") && err.contains("override the `token_exchange:`"),
        "{err}"
    );
}

#[test]
fn a_1_5_5_registration_without_upstream_auth_is_left_to_its_plane() {
    for def in [
        TX_URL.to_owned(),
        format!("{TX_URL}, {TX_AUD}"),
        format!("upstream_credentials: own, {TX_URL}"),
    ] {
        let source = tool_server("hooks: [audit], ", &def);
        let (after, report) = passes(&source, &facts()).unwrap();
        assert_eq!(after, with_open_chain(&source), "{source}");
        assert_eq!(report, OPEN_CHAIN_LINES, "{report:?}");
    }
    // A current section is the plane's, as written.
    let current = format!("tools: {{format: 2, servers: {{fs: {{{TX_URL}, {TX_AUD}, {TX}}}}}}}\n");
    let (after, _) = passes(&current, &facts()).unwrap();
    assert_eq!(after, with_open_chain(&current));
}
