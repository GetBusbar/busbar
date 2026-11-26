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
        &Value::Null,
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

/// RULING (c): core no longer reads a 1.5.5 `cache_write_utok: 0` as "price writes at the input
/// rate" (true for one 1.5.5 protocol and false for another). With no plane converting the card by
/// the lanes' 1.5.5 protocols the pass leaves every figure as written; the conversion is the legacy
/// plane's rows (`convert_by_protocol`). (Was `a_zero_cache_write_rate_is_unfolded_into_input`.)
#[test]
fn a_zero_cache_write_rate_is_kept_as_written_when_no_plane_converts_it() {
    let (after, report) = passes(
        "rate_card:\n  claude: {input_utok: 3, cache_write_utok: 0}\n  opus: {input_utok: 5, \
         cache_write_utok: 7}\n",
        &facts(),
    )
    .unwrap();
    assert_eq!(
        after
            .at("rate_card")
            .at("claude")
            .at("cache_write_utok")
            .as_u64(),
        Some(0)
    );
    assert_eq!(
        after
            .at("rate_card")
            .at("opus")
            .at("cache_write_utok")
            .as_u64(),
        Some(7)
    );
    assert_eq!(report, OPEN_CHAIN_LINES, "{report:?}");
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
            &Value::Null,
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
            &Value::Null,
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
                .chain(protocol_rows())
                .collect(),
            }),
            // Where the plane declares its 1.5.5 routed entries sit (`D_ADOPTS_ROOT`), as a real
            // plane states them: the lane's provider, and so its 1.5.5 protocol, is read from
            // `models`.
            reach: Some(crate::LegacyReach {
                term: TERM.to_owned(),
                kind: "widget".to_owned(),
                routed: vec![vec!["models".to_owned()]],
            }),
            ..crate::Moves::default()
        },
        ..facts()
    }
}

/// The legacy plane's protocol-qualified rows (`<field>.<protocol>`), as the llm plane states them
/// (pm/designs/UNITS-CACHE-WRITE.md): the class 1.5.5 billed each rate field's tokens in, per 1.5.5
/// protocol word. Opaque words to the pass.
fn protocol_rows() -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for protocol in [
        "anthropic",
        "bedrock",
        "openai",
        "responses",
        "gemini",
        "cohere",
    ] {
        let inside_input_writes = matches!(protocol, "openai" | "responses");
        for (field, class) in [
            ("input_utok", "input"),
            ("output_utok", "output"),
            (
                "cache_read_utok",
                if protocol == "cohere" {
                    "input"
                } else {
                    "cache_read"
                },
            ),
            (
                "cache_write_utok",
                if inside_input_writes {
                    "input"
                } else {
                    "cache_write"
                },
            ),
        ] {
            rows.push((format!("{field}.{protocol}"), class.to_owned()));
        }
    }
    rows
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
    let basis = busbar_kernel::cost::CostBasis::resolve_parts(
        Some(card),
        0,
        &std::collections::BTreeMap::new(),
    );
    let counts = counts
        .iter()
        .map(|(class, n)| ((*class).to_owned(), busbar_kernel_ledger::cost::whole(*n)))
        .collect();
    basis
        .price_counts_nanos(LANE, &counts)
        .unwrap_or_else(|| panic!("{LANE} prices {counts:?}"))
}

/// A Chat call of 100 prompt tokens of which 20 were cache writes, and 9 output tokens, as 1.6.0
/// meters an unpartitioned write: one `cache_write` count beside the input. (1.5.5 metered the same
/// call as 100 input: its Chat reader set no write count, v1.5.5 proto/openai_chat/reader.rs.)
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
        "mock:\n  protocol: openai\n  base_url: \"https://mock.example\"\n",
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
                entry's cache_write_utok, as converted for the lane's 1.5.5 protocol, else \
                input_utok)"),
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
        "providers:\n  own: {protocol: anthropic}\n  chat: {protocol: openai}\nmodels:\n  \
         test-model: {provider: own}\n  other: {provider: chat}\nrate_card:\n  \
         test-model: {input_utok: 3.0, output_utok: 15.0, cache_write_utok: 3.75}\n  \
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
        "identity-providers:\n  sso:\n    module: idp-ref\n    settings: { issuer: \"https://idp.example\" }\n    \
         browser_login: { client_id: busbar-web, client_secret: { env: SSO_SECRET }, max_failures: 3 }\n  \
         bare:\n    module: idp-ref\n    browser_login: { client_secret: { file: /run/secrets/s } }\n  \
         headless:\n    module: idp-ref\n",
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

/// v40654 (busbar `an_issuer_only_1_5_5_hosted_login_document_boots_whole_with_its_login_unserved`):
/// an issuer-only 1.5.5 hosted login (no `authorization_endpoint` among its flow `settings`) whose
/// `browser_login.client_secret` names a file at a path longer than the emitter's 80-column fold is
/// written by the patch writer with every authored byte of `settings` kept and the moved secret
/// reference on the flow mapping's one line. The facade's emitter folds such a string into a `>-`
/// block scalar, which a flow mapping cannot hold; the writer refused VERIFY at
/// `identity-providers.corp.settings.client_secret.file`.
#[test]
fn an_issuer_only_hosted_login_with_a_long_secret_path_is_written_keeping_its_text() {
    let secret = format!(
        "/var/lib/busbar/{}/oidc-client-secret",
        "deployment-".repeat(8)
    );
    assert!(secret.len() > 80, "the path is past the emitter's fold");
    let settings = "{ issuer: \"https://idp.example\", audience: corp-client, token_endpoint: \
                    \"https://idp.example/token\", jwks_url: \"https://idp.example/jwks\" }";
    let source = format!(
        "public_url: \"https://busbar.example.com\"\n\
         identity-providers:\n  \
           corp:\n    \
             module: idp-ref\n    \
             settings: {settings}\n    \
             browser_login: {{ client_id: corp-client, client_secret: {{ file: \"{secret}\" }} }}\n\
         auth:\n  \
           chain: [keys]\n  \
           signing_key: {{ file: /var/lib/busbar/signing.key }}\n"
    );
    let before: Value = yaml::from_str(&source).expect("fixture parses");
    let (after, _) = passes(&source, &facts()).expect("the passes accept it");
    let corp = after.at("identity-providers").at("corp");
    assert_eq!(
        corp.at("settings").at("client_secret").at("file").as_str(),
        Some(secret.as_str())
    );
    let written = crate::patch::rewrite(&source, &before, &after, "config.yaml")
        .unwrap_or_else(|refusal| panic!("the patch writer keeps the authored text: {refusal}"));
    let reread: Value = yaml::from_str(&written).expect("the written document parses");
    assert!(yaml::same_tree(&reread, &after), "{written}");
    let line = written
        .lines()
        .find(|line| line.trim_start().starts_with("settings:"))
        .unwrap_or_else(|| panic!("settings stays one flow line: {written}"));
    for entry in [
        "issuer: \"https://idp.example\"",
        "audience: corp-client",
        "token_endpoint: \"https://idp.example/token\"",
        "jwks_url: \"https://idp.example/jwks\"",
    ] {
        assert!(
            line.contains(entry),
            "the authored settings entry `{entry}` is kept byte for byte: {line}"
        );
    }
    assert!(
        line.contains("client_secret: {file: ") && line.contains(&secret),
        "the moved secret reference is on the flow line: {line}"
    );
    assert!(
        written.contains("  signing_key: { file: /var/lib/busbar/signing.key }\n"),
        "an untouched line is copied: {written}"
    );
}

/// Conformance job 160581 (h2, evidence-audit-trail): a 1.5.5 config.yaml written as one JSON
/// object (JSON is YAML; the core suites' rigs write theirs so) was refused at boot, BUSBAR-9007
/// VERIFY "could not keep config.yaml's authored text at `(the document)`". RULES A6 (migrate,
/// never refuse): the passes' tree is written by the patch writer in flow style and stamped, and
/// the written document reads back as the stamp followed by the planned tree.
#[test]
fn a_1_5_5_config_written_as_one_json_object_is_upgraded_and_stamped() {
    let providers_file = format!("/tmp/{}/subject/providers.yaml", "conformance.".repeat(8));
    assert!(
        providers_file.len() > 80,
        "the path is past the emitter's fold"
    );
    let source = format!(
        "{{\n  \"listen\": \"127.0.0.1:41001\",\n  \"admin_listen\": \"127.0.0.1:41002\",\n  \
         \"store\": {{\n    \"module\": \"memory\"\n  }},\n  \"providers\": {{}},\n  \"models\": {{}},\n  \
         \"auth\": {{\n    \"chain\": [],\n    \"admin_auth\": []\n  }},\n  \
         \"providers_file\": \"{providers_file}\"\n}}\n"
    );
    let before: Value = yaml::from_str(&source).expect("fixture parses");
    let (after, _) = passes(&source, &facts()).expect("the passes accept it");
    let written =
        crate::patch::rewrite(&source, &before, &after, "config.yaml").unwrap_or_else(|refusal| {
            panic!("a JSON config.yaml is migrated, never refused: {refusal}")
        });
    assert!(
        yaml::same_tree(&yaml::from_str::<Value>(&written).expect("parses"), &after),
        "{written}"
    );
    let stamped = crate::patch::stamp(&written, 1).unwrap_or_else(|refusal| {
        panic!("a JSON config.yaml is stamped, never refused: {refusal}")
    });
    let reread: Value = yaml::from_str(&stamped).expect("the stamped document parses");
    let (first, rest) = reread
        .as_mapping()
        .and_then(|pairs| pairs.split_first())
        .expect("a mapping with the stamp");
    assert_eq!(first.0.as_str(), Some("config_version"), "{stamped}");
    assert!(
        yaml::same_tree(&Value::Map(rest.to_vec()), &after),
        "{stamped}"
    );
}

/// The same value already under `settings` is kept; a different one is refused, naming the key and
/// never either value.
#[test]
fn a_login_client_that_differs_from_settings_is_refused() {
    let (after, _) = passes(
        "identity-providers:\n  sso:\n    module: idp-ref\n    settings: { client_id: busbar-web }\n    \
         browser_login: { client_id: busbar-web }\n",
        &facts(),
    )
    .unwrap();
    let sso = after.at("identity-providers").at("sso");
    assert_eq!(sso.at("settings"), &value("{ client_id: busbar-web }"));
    assert_eq!(sso.at("browser_login"), &value("{}"));
    let Err(Refusal::Config(err)) = passes(
        "identity-providers:\n  sso:\n    module: idp-ref\n    settings: { client_secret: { env: NEW_ONE } }\n    \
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

/// BYOK-MODEL rule 3 (red): 1.5.5's open front door written `auth.chain: []` (its BYOK recipe with
/// `upstream_credentials: passthrough`) upgrades to `auth.chain: [anonymous]`, and the anonymous
/// binding the upgrade writes carries the caller-credential grant (`allow_caller_credential: ["*"]`)
/// beside the 1.5.5 reach, with one BUSBAR-8014 line. Idempotent over its own output.
#[test]
fn a_1_5_5_empty_chain_upgrades_to_anonymous_carrying_the_caller_credential_grant() {
    let (after, report) = passes(
        "auth:\n  chain: []\npools:\n  fast: { upstream_credentials: passthrough, members: [] }\n",
        &facts(),
    )
    .unwrap();
    assert_eq!(after.at("auth").at("chain"), &value("[anonymous]"));
    let binding = after.at("auth").at("role_bindings").at("anonymous").at("*");
    assert_eq!(
        binding.at(busbar_kernel::config::auth::ALLOW_CALLER_CREDENTIAL),
        &value("['*']"),
        "the open relay's binding carries the grant: {binding:?}"
    );
    assert!(
        report.iter().any(|line| line.starts_with("BUSBAR-8014")),
        "{report:?}"
    );
    let (again, report) = passes(&yaml::to_string(&after).unwrap(), &facts()).unwrap();
    assert!(yaml::same_tree(&again, &after));
    assert!(report.is_empty(), "{report:?}");
}

/// Control: a chain naming any member is the operator's and is kept as written, with no grant.
#[test]
fn a_1_5_5_chain_naming_a_member_gains_no_caller_credential_grant() {
    let (after, _) = passes(
        "identity-providers:\n  corp: { module: header, settings: {} }\nauth:\n  chain: [corp]\n",
        &facts(),
    )
    .unwrap();
    assert_eq!(after.at("auth").at("chain"), &value("[corp]"));
    assert!(after
        .at("auth")
        .at("role_bindings")
        .at("corp")
        .at("*")
        .at(busbar_kernel::config::auth::ALLOW_CALLER_CREDENTIAL)
        .is_null());
}

/// B3 (BYOK-MODEL, designer 2A-sec 15:40; the 15:02 ruling): every 1.5.5 spelling of the empty chain
/// (no `auth:` block, a bare `chain:`, `chain: []`) is the same open relay and upgrades by ONE
/// predicate to `chain: [anonymous]`, and the migrator writes `allow_caller_credential: ["*"]` ONLY
/// when the config has a passthrough member (a config with none gains no grant: a set added later
/// would be open to anonymous callers with no decision by the operator).
#[test]
fn every_1_5_5_empty_chain_spelling_upgrades_alike_and_the_grant_follows_a_passthrough_member() {
    let spellings = [
        ("no auth block", ""),
        ("bare chain", "auth:\n  chain:\n"),
        ("empty chain", "auth:\n  chain: []\n"),
    ];
    let members = [
        (true, "pools:\n  fast: { upstream_credentials: passthrough, members: [] }\n"),
        (
            true,
            "pools:\n  upstream_credentials: passthrough\n  fast: { members: [] }\n",
        ),
        (false, "pools:\n  fast: { members: [] }\n"),
        (
            false,
            "pools:\n  upstream_credentials: passthrough\n  fast: { upstream_credentials: own, members: [] }\n",
        ),
    ];
    for (spelling, auth) in spellings {
        for (passthrough, pools) in members {
            let (after, report) = passes(&format!("{auth}{pools}"), &facts()).unwrap();
            let case = format!("{spelling}, passthrough member {passthrough}");
            assert_eq!(
                after.at("auth").at("chain"),
                &value("[anonymous]"),
                "{case}"
            );
            let binding = after.at("auth").at("role_bindings").at("anonymous").at("*");
            assert_eq!(
                binding.at("allowed_pools"),
                &value("['*']"),
                "{case}: the 1.5.5 reach is kept: {binding:?}"
            );
            let grant = binding.at(busbar_kernel::config::auth::ALLOW_CALLER_CREDENTIAL);
            if passthrough {
                assert_eq!(grant, &value("['*']"), "{case}: {binding:?}");
            } else {
                assert!(
                    grant.is_null(),
                    "{case}: no passthrough member, no grant: {binding:?}"
                );
            }
            assert_eq!(
                report
                    .iter()
                    .filter(|line| line.starts_with("BUSBAR-8014"))
                    .count(),
                1,
                "{case}: {report:?}"
            );
        }
    }
}

/// U1, U2, U4 (designer 2A-sec 15:58): an `auth:` block with no `chain:` key (the admin-token-only 1.5.5 config)
/// is the same open relay, upgraded by the ONE predicate: with a passthrough member its binding carries the grant,
/// without one it does not; either way exactly ONE BUSBAR-8014 line, which names the passthrough forwarding and
/// the grant only when it wrote the grant.
#[test]
fn an_admin_token_only_1_5_5_config_gets_the_grant_only_with_a_passthrough_member() {
    for (passthrough, pools) in [
        (
            true,
            "pools:\n  fast: { upstream_credentials: passthrough, members: [] }\n",
        ),
        (false, "pools:\n  fast: { members: [] }\n"),
    ] {
        let (after, report) =
            passes(&format!("auth:\n  admin_auth: [corp]\n{pools}"), &facts()).unwrap();
        assert_eq!(after.at("auth").at("chain"), &value("[anonymous]"));
        let grant = after
            .at("auth")
            .at("role_bindings")
            .at("anonymous")
            .at("*")
            .at(busbar_kernel::config::auth::ALLOW_CALLER_CREDENTIAL);
        let lines: Vec<&String> = report
            .iter()
            .filter(|line| line.starts_with("BUSBAR-8014"))
            .collect();
        assert_eq!(lines.len(), 1, "{report:?}");
        if passthrough {
            assert_eq!(grant, &value("['*']"), "{after:?}");
            assert!(lines[0].contains("allow_caller_credential"), "{}", lines[0]);
        } else {
            assert!(
                grant.is_null(),
                "no passthrough member, no grant: {after:?}"
            );
            assert!(
                !lines[0].contains("allow_caller_credential"),
                "{}",
                lines[0]
            );
        }
    }
}

/// U3 (designer 2A-sec 15:58): the all-pools default `passthrough` overridden by every real pool is no passthrough
/// member, whatever other mapping the `pools:` block holds: only a 1.5.5 pool (a mapping stating `members`, not a
/// section knob) is read, so no grant is written.
#[test]
fn a_passthrough_default_every_pool_overrides_is_no_passthrough_member() {
    let read = |pools: &str| -> Value { yaml::from_str(pools).unwrap() };
    assert!(!has_passthrough_member(&read(
        "pools:\n  upstream_credentials: passthrough\n  fast: { upstream_credentials: own, members: [] }\n  stray: { weight: 1 }\n"
    )));
    assert!(
        has_passthrough_member(&read(
            "pools:\n  upstream_credentials: passthrough\n  fast: { members: [] }\n"
        )),
        "control: a pool inheriting the default"
    );
}

/// U1 (designer 2A, UPGRADE-EMPTY-CHAIN 82f189d91b): the one predicate every 1.5.5 empty-chain
/// spelling goes through. `Some` = the upgrade writes `chain: [anonymous]` and names the spelling;
/// `None` = the document is left as written (a chain that names a member, or an `auth` shape 1.5.5
/// never read, which the 1.6 reader refuses). A stamped 1.6 document never reaches this step, so
/// its empty chain stays refused by the reader (see the mcp_open_front_door tests).
#[test]
fn open_chain_spelling_answers_for_every_shape_of_the_data_chain() {
    let table: &[(&str, Option<&str>)] = &[
        // The 1.5.5 spellings of an empty data chain.
        ("listen: x\n", Some("no `auth:` block")),
        ("auth: null\n", Some("no `auth:` block")),
        ("auth: ~\n", Some("no `auth:` block")),
        ("auth:\n", Some("no `auth:` block")),
        ("auth: {}\n", Some("an `auth:` block with no `chain:`")),
        (
            "auth:\n  admin_auth: [corp]\n",
            Some("an `auth:` block with no `chain:`"),
        ),
        (
            "auth:\n  chain:\n",
            Some("`auth.chain:` written with no value"),
        ),
        (
            "auth:\n  chain: ~\n",
            Some("`auth.chain:` written with no value"),
        ),
        (
            "auth:\n  chain: null\n",
            Some("`auth.chain:` written with no value"),
        ),
        ("auth:\n  chain: []\n", Some("`auth.chain: []`")),
        ("auth: {chain: []}\n", Some("`auth.chain: []`")),
        (
            "auth:\n  admin_auth: [corp]\n  chain: []\n",
            Some("`auth.chain: []`"),
        ),
        // A chain naming a member is not empty: nothing is written.
        ("auth:\n  chain: [anonymous]\n", None),
        ("auth:\n  chain: [corp]\n", None),
        ("auth:\n  chain: [corp, anonymous]\n", None),
        // Shapes 1.5.5 never read as a chain: left as written for the strict reader to refuse.
        ("auth: []\n", None),
        ("auth: anonymous\n", None),
        ("auth: 3\n", None),
        ("auth:\n  chain: anonymous\n", None),
        ("auth:\n  chain: {}\n", None),
    ];
    for (source, expected) in table {
        let resolved: Value = yaml::from_str(source).expect("fixture parses");
        assert_eq!(
            open_chain_spelling(&resolved),
            *expected,
            "spelling of {source:?}"
        );
    }
}

/// FINISH-g4 round 4 (3): 1.5.5 built a hosted login's redirect from top-level `public_url:` and
/// refused a `browser_login` without it (v1.5.5 crates/busbar/src/config_validate/mod.rs:1098);
/// 1.6.0 reads the same key, so the upgrade carries it as written beside the kept `browser_login`
/// block (MIGRATOR-AT-BOOT, P155-04), and writes none where 1.5.5 had none.
#[test]
fn a_hosted_login_keeps_its_public_url_and_its_browser_login() {
    let hosted = "identity-providers:\n  sso:\n    module: idp-ref\n    settings: { issuer: \"https://idp.example\" }\n    \
                  browser_login: { client_id: busbar-web }\n";
    let (after, report) = passes(
        &format!("public_url: \"https://busbar.example.com\"\n{hosted}"),
        &facts(),
    )
    .unwrap();
    assert_eq!(
        after.at("public_url").as_str(),
        Some("https://busbar.example.com"),
        "{report:?}"
    );
    assert_eq!(
        after.at("identity-providers").at("sso").at("browser_login"),
        &value("{}"),
        "the button stays"
    );
    assert!(
        !report.iter().any(|line| line.contains("public_url")),
        "carried as written, no change line: {report:?}"
    );
    let (after, _) = passes(hosted, &facts()).unwrap();
    assert!(
        after.get("public_url").is_none(),
        "no public_url is invented for a document 1.5.5 itself refused"
    );
}

/// Designer 1A review 21:51 r3: a TTL write unit the migrator leaves unpriced (its write rate is
/// not an exact rate) is a price-required class a present card leaves unpriced, which boot refuses
/// (BUSBAR-3118, INTERFACE-MOVE row 10): the report line names that refusal.
#[test]
fn a_write_rate_that_is_not_exact_leaves_its_units_unpriced_and_names_the_boot_refusal() {
    let facts = Facts {
        open_units: WRITE_TIER_UNITS
            .iter()
            .map(|unit| (*unit).to_owned())
            .collect(),
        ..facts()
    };
    let (after, report) = passes(
        "rate_card:\n  claude: {input_utok: 3, cache_write_utok: 0.0000001}\n",
        &facts,
    )
    .unwrap();
    for unit in WRITE_TIER_UNITS {
        assert!(
            after
                .at("rate_card")
                .at("claude")
                .get("units")
                .and_then(|units| units.get(unit))
                .is_none(),
            "{unit} is left unpriced, never guessed: {after:?}"
        );
    }
    let line = report
        .iter()
        .find(|line| line.contains("left unpriced"))
        .unwrap_or_else(|| panic!("the unpriced units are reported: {report:?}"));
    assert_eq!(
        line,
        "rate_card.claude.units: cache_write_30m, cache_write_12h left unpriced: cache_write_utok \
         is not an exact rate; boot refuses this rate card (BUSBAR-3118, a price-required class \
         left unpriced) until each is priced",
    );
}
