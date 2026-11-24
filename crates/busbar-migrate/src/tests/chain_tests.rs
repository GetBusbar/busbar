// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 -> 1 conversion as the plan and the chain give it: a format-0 file is stamped once
//! and its passes are typed changes, the kept copy is named for its start, a 1.5.5 root no
//! installed plugin takes is named with its remedy, never dropped, and a 1.x config is refused
//! UNSUPPORTED in the words 1.5.5's markers give.

use busbar_contract::yaml::{self, Value, ValueExt};

use crate::scratch::{accept, facts, Scratch};
use crate::{
    chain, plan, write, Action, Adopted, Change, Facts, Grammar, Inputs, LegacyPlane, Moves,
    Refusal, Written,
};

/// What one chain gave.
#[derive(Debug)]
struct Ran {
    text: String,
    changes: Vec<Change>,
}

/// Chain `source` (format 0, beside an empty providers.yaml).
fn run(source: &str, facts: &Facts) -> Result<Ran, Refusal> {
    let scratch = Scratch::new();
    let path = scratch.deployment(source);
    let mut report = Vec::new();
    let chained = chain(&path, source, 0, facts, None, &mut report)?;
    Ok(Ran {
        text: chained.text,
        changes: chained.changes,
    })
}

fn doc(text: &str) -> Value {
    yaml::from_str(text).unwrap_or_else(|error| panic!("parses: {error}\n{text}"))
}

#[test]
fn a_format_0_file_is_stamped_once_and_its_passes_are_typed_changes() {
    let source = include_str!("golden/store_less.1.5.5.yaml");
    let ran = run(source, &facts()).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(
        ran.text.matches("config_version").count(),
        1,
        "stamped once:\n{}",
        ran.text
    );
    assert_eq!(
        busbar_contract::upgrade::config_version(&ran.text),
        Ok(1),
        "{}",
        ran.text
    );
    assert!(
        doc(&ran.text).get("store").is_some(),
        "the store 1.5.5 implied is written:\n{}",
        ran.text
    );
    assert!(
        ran.changes.iter().any(|c| c.step == Grammar::Format(0)),
        "the step's lines are typed changes: {:?}",
        ran.changes
    );
}

#[test]
fn the_backup_is_named_for_its_start() {
    let scratch = Scratch::new();
    let source = "listen: 127.0.0.1:8080\n";
    let path = scratch.deployment(source);
    let planned =
        plan(&Inputs::new(&path, &facts(), &accept)).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(
        planned.backup_path(),
        path.with_file_name("config.yaml.1.5.5")
    );
    assert_eq!(write(&planned, &accept), Ok(Written::Stamped));
    assert_eq!(
        std::fs::read_to_string(path.with_file_name("config.yaml.1.5.5")).unwrap(),
        source,
        "the unstamped start is kept byte-identical under its old name"
    );
    assert_eq!(
        super::backup_of(&path, 1),
        path.with_file_name("config.yaml.v1"),
        "a stamped start is kept as .v<N>"
    );
}

#[test]
fn an_unadopted_legacy_root_is_named_with_its_remedy() {
    let scratch = Scratch::new();
    let path = scratch.deployment("listen: 127.0.0.1:8080\nlegacy_widgets:\n  a: 1\n");
    let mut listed = facts();
    listed.moves.modules = Some(Vec::new());
    let planned =
        plan(&Inputs::new(&path, &listed, &accept)).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert!(
        doc(planned.planned()).get("legacy_widgets").is_some(),
        "never dropped:\n{}",
        planned.planned()
    );
    let line = planned
        .warnings()
        .iter()
        .find(|line| line.starts_with("`legacy_widgets`: "))
        .unwrap_or_else(|| panic!("named: {:?}", planned.warnings()))
        .clone();
    assert!(
        line.contains("install the plugin that adopts `legacy_widgets`"),
        "{line}"
    );
    assert!(planned
        .changes()
        .iter()
        .any(|c| c.path == ["legacy_widgets"] && c.action == Action::Report));

    // The strict parse refuses the section: its refusal carries the remedy.
    let refuse = |_: &str, _: Option<&str>| Err("unknown field `legacy_widgets`".to_owned());
    let refusal = plan(&Inputs::new(&path, &listed, &refuse)).expect_err("strict parse");
    assert!(refusal.to_string().contains(&line), "{refusal}");

    // A plugin that adopts it moves it, and nothing is named.
    let mut adopting = listed.clone();
    adopting.moves.terms = vec!["widgets".to_owned()];
    adopting.moves.adopted = vec![Adopted {
        from: vec!["legacy_widgets".to_owned()],
        term: "widgets".to_owned(),
        into: vec!["legacy".to_owned()],
    }];
    let planned =
        plan(&Inputs::new(&path, &adopting, &accept)).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert!(
        planned
            .warnings()
            .iter()
            .all(|line| !line.contains("widgets")),
        "{:?}",
        planned.warnings()
    );

    // A boot that cannot list its plugins names nothing (as for a module word).
    let planned =
        plan(&Inputs::new(&path, &facts(), &accept)).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert!(planned
        .warnings()
        .iter()
        .all(|line| !line.contains("legacy_widgets")));
}

/// Money (found by G3-FACTS): a plane that declares its legacy names AND adopts the 1.5.5 root
/// card and fee gets them through the typed price pass, every lane field a declared class, never
/// moved raw with its 1.5.5 field names.
/// The lane states every tier: this plane qualifies no field by protocol, so an omitted one would
/// refuse (RULING (c), condition C1: never written at 0 or at another tier's rate).
#[test]
fn an_adopted_root_card_is_still_priced_by_the_legacy_map() {
    let scratch = Scratch::new();
    let path = scratch.deployment(
        "listen: 127.0.0.1:8080\nrate_card:\n  example:\n    input_utok: 1.25\n    \
         output_utok: 10\n    cache_read_utok: 0.125\n    cache_write_utok: 1.5\nper_request_fee: \
         2\nstore:\n  module: memory\n",
    );
    let adopt = |from: &[&str], into: &[&str]| Adopted {
        from: from.iter().map(|s| (*s).to_owned()).collect(),
        term: "xyz".to_owned(),
        into: into.iter().map(|s| (*s).to_owned()).collect(),
    };
    let mut declared = facts();
    declared.moves = Moves {
        terms: vec!["xyz".to_owned()],
        adopted: vec![
            adopt(&["rate_card"], &["rate_card"]),
            adopt(&["per_request_fee"], &["fees", "per_request"]),
        ],
        legacy: Some(LegacyPlane {
            term: "xyz".to_owned(),
            classes: vec![
                ("input_utok".to_owned(), "input".to_owned()),
                ("output_utok".to_owned(), "output".to_owned()),
                ("cache_read_utok".to_owned(), "cache_read".to_owned()),
                ("cache_write_utok".to_owned(), "cache_write".to_owned()),
            ],
        }),
        ..facts().moves
    };
    let planned =
        plan(&Inputs::new(&path, &declared, &accept)).unwrap_or_else(|refusal| panic!("{refusal}"));
    let written = doc(planned.planned());
    assert!(written.get("rate_card").is_none(), "{}", planned.planned());
    let lane = written
        .get("xyz")
        .and_then(|block| block.get("rate_card"))
        .and_then(|card| card.get("example"))
        .unwrap_or_else(|| panic!("the lane moved:\n{}", planned.planned()));
    assert!(
        lane.get("input_utok").is_none() && lane.get("output_utok").is_none(),
        "no 1.5.5 field name is carried unpriced:\n{}",
        planned.planned()
    );
    let units = lane.get("units").expect("the lane's units");
    assert!(units.get("input").is_some() && units.get("output").is_some());
    assert_eq!(
        written
            .get("xyz")
            .and_then(|block| block.get("fees"))
            .and_then(|fees| fees.get("per_request"))
            .and_then(ValueExt::as_u64),
        Some(2)
    );
}

/// The 1.x shape: a 1.4 install whose pool member names its model `target:`, which 1.5.5's own boot
/// refused. With no step from it, the 1.x config is refused UNSUPPORTED: the markers 1.5.5
/// reported, then `UPGRADE_FIRST`, through the plan and through the chain alike; nothing is
/// written.
const FIXTURE_1_X: &str = include_str!("golden/store_less.1.x.yaml");

/// The same install as 1.5.5 ran it: the one key renamed in place, every other byte kept.
fn fixture_as_1_5_5() -> String {
    FIXTURE_1_X.replace("- target: claude", "- model: claude")
}

#[test]
fn a_1_x_config_no_step_reads_is_refused_in_the_same_words() {
    let expected = format!(
        "UNSUPPORTED: config.yaml was written for a busbar older than 1.5.5: 1.5.5 itself refused \
         to boot it, and 1.6.0 upgrades only a config 1.5.5 ran. 1.x markers found:\n  - \
         `pools.fast.members[].target:` (renamed to model)\n{}",
        crate::UPGRADE_FIRST
    );
    let refusal = run(FIXTURE_1_X, &facts()).expect_err("no step from the 1.x shape");
    assert_eq!(refusal.to_string(), expected);

    let scratch = Scratch::new();
    let path = scratch.deployment(FIXTURE_1_X);
    let never = |_: &str, _: Option<&str>| -> Result<(), String> { panic!("refused first") };
    let refusal = plan(&Inputs::new(&path, &facts(), &never)).expect_err("the plan refuses it");
    assert_eq!(refusal.to_string(), expected);
    assert_eq!(scratch.names(), ["config.yaml", "providers.yaml"]);
}

/// The same install as 1.5.5 ran it is not the 1.x shape: it converts, its other bytes kept.
#[test]
fn the_install_1_5_5_ran_is_not_refused_as_the_1_x_shape() {
    let ran = run(&fixture_as_1_5_5(), &facts()).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert!(ran.text.contains("- model: claude"), "{}", ran.text);
    assert!(!ran.text.contains("- target:"), "{}", ran.text);
}
