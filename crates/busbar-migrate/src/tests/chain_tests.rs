// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MG-1 (MIGRATION FRAMEWORK M2, M5, M8) red-first: the chain is general. Step 0 (1.5.5 -> 1) runs
//! as it always has; a test-only step 1 -> 2, whose op table renames one core key, proves that a
//! format-0 file runs both steps and is stamped once, a format-1 file runs only the second with its
//! stamp replaced, skipping equals stepping byte for byte, an edit no change claims refuses VERIFY
//! (proof four), an op never overwrites an occupied destination, the kept copy is named for its
//! start, and a 1.5.5 root no installed plugin takes is named with its remedy, never dropped.

use busbar_contract::yaml::{self, Value, ValueExt};

use crate::ops::Op;
use crate::scratch::{accept, facts, Scratch};
use crate::steps::{Ladder, Step, Work, STEPS};
use crate::templates::Template;
use crate::{
    chain, plan, write, Action, Adopted, Change, Facts, Grammar, Inputs, LegacyPlane, Moves, Owner,
    Refusal, Written,
};

/// The test-only step's table: one core key renamed.
const RENAME: &[Op] = &[Op::Move {
    from: "admin_listen",
    to: "admin_address",
}];

/// A typed pass that changes nothing.
fn unchanged(text: &str, _: &mut Work<'_>) -> Result<String, Refusal> {
    Ok(text.to_owned())
}

/// The test-only step 1 -> 2.
const SECOND: Step = Step {
    from: Grammar::Format(1),
    to: Grammar::Format(2),
    ops: RENAME,
    run: unchanged,
};

const TWO: [Step; 2] = [STEPS[0], SECOND];

/// Step 0 and the test-only step, to format 2.
fn to_two() -> Ladder<'static> {
    Ladder {
        steps: &TWO,
        target: 2,
    }
}

/// What one chain gave.
struct Ran {
    text: String,
    changes: Vec<Change>,
    report: Vec<String>,
}

/// Chain `source` (format `from`, beside an empty providers.yaml) up `ladder`.
fn run(ladder: Ladder<'_>, source: &str, from: u64, facts: &Facts) -> Result<Ran, Refusal> {
    let scratch = Scratch::new();
    let path = scratch.deployment(source);
    let mut report = Vec::new();
    let chained = chain(ladder, &path, source, from, facts, None, &mut report)?;
    Ok(Ran {
        text: chained.text,
        changes: chained.changes,
        report,
    })
}

fn doc(text: &str) -> Value {
    yaml::from_str(text).unwrap_or_else(|error| panic!("parses: {error}\n{text}"))
}

#[test]
fn a_format_0_file_runs_both_steps_and_is_stamped_once() {
    let source = include_str!("golden/store_less.1.5.5.yaml");
    let ran = run(to_two(), source, 0, &facts()).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(
        ran.text.matches("config_version").count(),
        1,
        "stamped once:\n{}",
        ran.text
    );
    assert_eq!(
        busbar_contract::upgrade::config_version(&ran.text),
        Ok(2),
        "{}",
        ran.text
    );
    let written = doc(&ran.text);
    assert_eq!(
        written.get("admin_address").and_then(Value::as_str),
        Some("127.0.0.1:8081"),
        "step 1 renamed the key, its value as written:\n{}",
        ran.text
    );
    assert!(written.get("admin_listen").is_none(), "{}", ran.text);
    assert!(
        written.get("store").is_some(),
        "step 0 ran: the store 1.5.5 implied is written:\n{}",
        ran.text
    );
    let second: Vec<&Change> = ran
        .changes
        .iter()
        .filter(|c| c.step == Grammar::Format(1))
        .collect();
    assert_eq!(second.len(), 1, "{:?}", ran.changes);
    assert_eq!(second[0].action, Action::Move);
    assert_eq!(second[0].path, ["admin_listen"]);
    assert_eq!(
        second[0].to.as_deref(),
        Some(&["admin_address".to_owned()][..])
    );
    assert!(ran.report.contains(&second[0].line()), "{:?}", ran.report);
    assert!(
        ran.changes.iter().any(|c| c.step == Grammar::Format(0)),
        "step 0's lines are typed changes too: {:?}",
        ran.changes
    );
}

#[test]
fn a_format_1_file_runs_only_the_second_and_its_stamp_is_replaced() {
    let source = "# a 1.6.0 file\nconfig_version: 1 # the stamp\nlisten: x\nadmin_listen: here\n";
    let ran = run(to_two(), source, 1, &facts()).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(
        ran.text,
        "# a 1.6.0 file\nconfig_version: 2 # the stamp\nlisten: x\nadmin_address: here\n"
    );
    assert_eq!(
        ran.changes.len(),
        1,
        "only the second step ran: {:?}",
        ran.changes
    );
    assert_eq!(ran.changes[0].step, Grammar::Format(1));
    assert_eq!(ran.report, vec![ran.changes[0].line()]);
}

#[test]
fn skipping_equals_stepping() {
    let fleet = Facts {
        open_units: vec!["web_search".to_owned()],
        ..facts()
    };
    for (name, source, facts) in [
        (
            "store_less",
            include_str!("golden/store_less.1.5.5.yaml"),
            facts(),
        ),
        ("fleet", include_str!("golden/fleet.1.5.5.yaml"), fleet),
    ] {
        let direct = run(to_two(), source, 0, &facts)
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"))
            .text;
        let shipped = Ladder {
            steps: &STEPS,
            target: 1,
        };
        let first = run(shipped, source, 0, &facts)
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"))
            .text;
        let then = run(to_two(), &first, 1, &facts)
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"))
            .text;
        assert_eq!(direct, then, "{name}: 0 -> 2 equals 0 -> 1 then 1 -> 2");
    }
}

/// A typed pass that removes `listen` and records nothing.
fn silent(text: &str, work: &mut Work<'_>) -> Result<String, Refusal> {
    let template = Template::read(text, work.facts.env, "config.yaml")?;
    let mut after = template.tree().clone();
    if let Value::Map(root) = &mut after {
        crate::migrate_1_6::remove_kept(root, "listen");
    }
    work.rewrite(text, &template, &after)
}

/// The same edit, claimed by its typed change.
fn claimed(text: &str, work: &mut Work<'_>) -> Result<String, Refusal> {
    work.record(Change {
        step: Grammar::Format(1),
        path: vec!["listen".to_owned()],
        action: Action::Remove,
        to: None,
        owner: Owner::Core,
        note: "a test removal".to_owned(),
    });
    silent(text, work)
}

#[test]
fn an_edit_no_change_claims_refuses_verify() {
    let source = "config_version: 1\nlisten: x\nadmin_listen: y\n";
    let steps = [
        STEPS[0],
        Step {
            from: Grammar::Format(1),
            to: Grammar::Format(2),
            ops: &[],
            run: silent,
        },
    ];
    let refusal = run(
        Ladder {
            steps: &steps,
            target: 2,
        },
        source,
        1,
        &facts(),
    )
    .err()
    .expect("an edit no change claims");
    assert_eq!(refusal.word(), "VERIFY", "{refusal}");
    assert!(refusal.to_string().contains("`listen`"), "{refusal}");

    let steps = [
        STEPS[0],
        Step {
            from: Grammar::Format(1),
            to: Grammar::Format(2),
            ops: &[],
            run: claimed,
        },
    ];
    let ran = run(
        Ladder {
            steps: &steps,
            target: 2,
        },
        source,
        1,
        &facts(),
    )
    .unwrap_or_else(|refusal| panic!("a claimed edit: {refusal}"));
    assert_eq!(ran.text, "config_version: 2\nadmin_listen: y\n");
    assert_eq!(ran.report, ["`listen` removed: a test removal"]);
}

#[test]
fn an_op_never_overwrites_an_occupied_destination() {
    let refusal = run(
        to_two(),
        "config_version: 1\nadmin_listen: y\nadmin_address: z\n",
        1,
        &facts(),
    )
    .err()
    .expect("occupied");
    assert_eq!(refusal.word(), "CONFIG", "{refusal}");
    assert!(refusal.to_string().contains("`admin_address`"), "{refusal}");

    // An absent source does nothing.
    let ran = run(to_two(), "config_version: 1\nlisten: x\n", 1, &facts())
        .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(ran.text, "config_version: 2\nlisten: x\n");
    assert!(ran.changes.is_empty(), "{:?}", ran.changes);

    // One `*`: each key of that mapping, and the first occupied destination refuses.
    const EACH: &[Op] = &[Op::Move {
        from: "groups.*.members",
        to: "groups.*.entries",
    }];
    let steps = [
        STEPS[0],
        Step {
            from: Grammar::Format(1),
            to: Grammar::Format(2),
            ops: EACH,
            run: unchanged,
        },
    ];
    let each = Ladder {
        steps: &steps,
        target: 2,
    };
    let ran = run(
        each,
        "config_version: 1\ngroups:\n  a:\n    members: [x]\n  b:\n    members: [y]\n",
        1,
        &facts(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"));
    let written = doc(&ran.text);
    for (group, member) in [("a", "x"), ("b", "y")] {
        let entry = written
            .get("groups")
            .and_then(|groups| groups.get(group))
            .unwrap_or_else(|| panic!("{group} kept:\n{}", ran.text));
        assert!(entry.get("members").is_none(), "{}", ran.text);
        assert_eq!(
            entry
                .get("entries")
                .and_then(Value::as_sequence)
                .and_then(|entries| entries.first())
                .and_then(Value::as_str),
            Some(member),
            "{}",
            ran.text
        );
    }
    assert_eq!(ran.changes.len(), 2, "{:?}", ran.changes);
    let refusal = run(
        each,
        "config_version: 1\ngroups:\n  a:\n    members: [x]\n    entries: [q]\n",
        1,
        &facts(),
    )
    .err()
    .expect("occupied under the star");
    assert_eq!(refusal.word(), "CONFIG", "{refusal}");
    assert!(
        refusal.to_string().contains("`groups.a.entries`"),
        "{refusal}"
    );
}

#[test]
fn an_op_removes_refuses_and_reports_by_path() {
    const TABLE: &[Op] = &[
        Op::Remove {
            path: "old",
            because: "it means nothing in format 2",
        },
        Op::Report {
            path: "kept",
            text: "kept as written; review it",
        },
    ];
    let steps = [
        STEPS[0],
        Step {
            from: Grammar::Format(1),
            to: Grammar::Format(2),
            ops: TABLE,
            run: unchanged,
        },
    ];
    let ladder = Ladder {
        steps: &steps,
        target: 2,
    };
    let ran = run(ladder, "config_version: 1\nold: 1\nkept: 2\n", 1, &facts())
        .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(ran.text, "config_version: 2\nkept: 2\n");
    assert_eq!(
        ran.report,
        [
            "`old` removed: it means nothing in format 2",
            "`kept`: kept as written; review it"
        ]
    );

    const REFUSE: &[Op] = &[Op::Refuse {
        path: "gone",
        text: "format 2 has no such setting; remove it",
    }];
    let steps = [
        STEPS[0],
        Step {
            from: Grammar::Format(1),
            to: Grammar::Format(2),
            ops: REFUSE,
            run: unchanged,
        },
    ];
    let ladder = Ladder {
        steps: &steps,
        target: 2,
    };
    let refusal = run(ladder, "config_version: 1\ngone: 1\n", 1, &facts())
        .err()
        .expect("refused");
    assert_eq!(
        refusal.to_string(),
        "CONFIG: `gone`: format 2 has no such setting; remove it; nothing was written"
    );
    assert!(run(ladder, "config_version: 1\nhere: 1\n", 1, &facts()).is_ok());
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
    let refusal = plan(&Inputs::new(&path, &listed, &refuse))
        .err()
        .expect("strict parse");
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
        ..Moves::default()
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

/// MIGRATE-ARCH-CHAIN: the shape 1.5.5's own boot refused as a 1.x config, by its name.
const OLDER: Grammar = Grammar::Shape("1.x");

/// The test-only 1.x fixture (a 1.4 install whose pool member names its model `target:`).
const FIXTURE_1_X: &str = include_str!("golden/store_less.1.x.yaml");

/// The same install as 1.5.5 ran it: the one key renamed in place, every other byte kept.
fn fixture_as_1_5_5() -> String {
    FIXTURE_1_X.replace("- target: claude", "- model: claude")
}

/// The test-only step 1.x -> format 0: each pool member's `target:` is named `model:` in place,
/// one typed change per member, written by the patch writer under proof four.
fn target_is_model(text: &str, work: &mut Work<'_>) -> Result<String, Refusal> {
    let template = Template::read(text, work.facts.env, "config.yaml")?;
    let mut after = template.tree().clone();
    let mut renamed = Vec::new();
    if let Some(Value::Map(pools)) = after.get_mut("pools") {
        for (pool, entry) in pools.iter_mut() {
            let Some(Value::Array(members)) = entry.get_mut("members") else {
                continue;
            };
            for (at, member) in members.iter_mut().enumerate() {
                let Some(fields) = member.as_mapping_mut() else {
                    continue;
                };
                for (key, _) in fields.iter_mut() {
                    if key.as_str() == Some("target") {
                        *key = Value::from("model");
                        let path = |last: &str| {
                            vec![
                                "pools".to_owned(),
                                pool.as_str().unwrap_or("?").to_owned(),
                                "members".to_owned(),
                                at.to_string(),
                                last.to_owned(),
                            ]
                        };
                        renamed.push((path("target"), path("model")));
                    }
                }
            }
        }
    }
    for (from, to) in renamed {
        work.record(Change {
            step: OLDER,
            path: from,
            action: Action::Move,
            to: Some(to),
            owner: Owner::Core,
            note: "a pool member names its model `model:` from 1.5.0".to_owned(),
        });
    }
    work.rewrite(text, &template, &after)
}

/// The test-only step from the 1.x shape to format 0.
const FROM_1_X: Step = Step {
    from: OLDER,
    to: Grammar::Format(0),
    ops: &[],
    run: target_is_model,
};

const FROM_1_X_THEN_SHIPPED: [Step; 2] = [FROM_1_X, STEPS[0]];

/// Run one step alone over `source`, as the chain runs it.
fn step_alone(step: Step, source: &str, facts: &Facts) -> Result<(String, Vec<Change>), Refusal> {
    let scratch = Scratch::new();
    let path = scratch.deployment(source);
    let mut report = Vec::new();
    let mut work = Work {
        path: &path,
        facts,
        overlay: None,
        report: &mut report,
        catalog: None,
        marks: Vec::new(),
        secrets: Vec::new(),
        step: step.from,
        changes: Vec::new(),
        typed: Vec::new(),
    };
    let text = step.apply(source, &mut work)?;
    Ok((text, work.changes))
}

/// MIGRATE-ARCH-CHAIN red-first: a 1.x config (older than 1.5.5) reaches format 1 by composition
/// once a step from its shape is registered: the 1.x step writes the 1.5.5 shape over the
/// operator's text, then 1.5.5's step runs as it always has, and the result is byte for byte the
/// two steps taken one at a time. The operator's comments survive both steps, both steps' changes
/// are typed and reported in order, and the file is stamped once.
#[test]
fn a_1_x_config_composes_through_its_step_then_the_1_5_5_step() {
    let ladder = Ladder {
        steps: &FROM_1_X_THEN_SHIPPED,
        target: 1,
    };
    let ran = run(ladder, FIXTURE_1_X, 0, &facts()).unwrap_or_else(|refusal| panic!("{refusal}"));

    let (as_1_5_5, first) =
        step_alone(FROM_1_X, FIXTURE_1_X, &facts()).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(
        as_1_5_5,
        fixture_as_1_5_5(),
        "the 1.x step keeps every other byte"
    );
    assert_eq!(first.len(), 1, "{first:?}");
    let shipped = Ladder {
        steps: &STEPS,
        target: 1,
    };
    let stepped =
        run(shipped, &as_1_5_5, 0, &facts()).unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(
        ran.text, stepped.text,
        "1.x -> 1 equals 1.x -> 1.5.5 then 1.5.5 -> 1"
    );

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
    for comment in [
        "# busbar 1.4, the default install",
        "# from providers.yaml",
        "# the one member",
    ] {
        assert!(ran.text.contains(comment), "{comment} kept:\n{}", ran.text);
    }
    assert!(!ran.text.contains("- target:"), "{}", ran.text);

    let older: Vec<&Change> = ran.changes.iter().filter(|c| c.step == OLDER).collect();
    assert_eq!(older.len(), 1, "{:?}", ran.changes);
    assert_eq!(older[0].action, Action::Move);
    assert_eq!(older[0].path, ["pools", "fast", "members", "0", "target"]);
    assert!(
        ran.changes.iter().any(|c| c.step == Grammar::Format(0)),
        "the 1.5.5 step ran after it: {:?}",
        ran.changes
    );
    assert_eq!(
        ran.changes.first().map(|c| c.step),
        Some(OLDER),
        "the 1.x step's change comes first: {:?}",
        ran.changes
    );
    assert_eq!(
        ran.report.first(),
        Some(&older[0].line()),
        "the report names the 1.x change first: {:?}",
        ran.report
    );
}

/// MIGRATE-ARCH-CHAIN: with no step registered from the 1.x shape (the shipped chain), the 1.x
/// config is refused exactly as before: UNSUPPORTED, the markers 1.5.5 reported, then
/// `UPGRADE_FIRST`, through the plan and through the chain alike; nothing is written.
#[test]
fn a_1_x_config_no_step_reads_is_refused_in_the_same_words() {
    let expected = format!(
        "UNSUPPORTED: config.yaml was written for a busbar older than 1.5.5: 1.5.5 itself refused \
         to boot it, and 1.6.0 upgrades only a config 1.5.5 ran. 1.x markers found:\n  - \
         `pools.fast.members[].target:` (renamed to model)\n{}",
        crate::UPGRADE_FIRST
    );
    let shipped = Ladder {
        steps: &STEPS,
        target: 1,
    };
    let refusal = run(shipped, FIXTURE_1_X, 0, &facts())
        .err()
        .expect("no step from the 1.x shape");
    assert_eq!(refusal.to_string(), expected);

    let scratch = Scratch::new();
    let path = scratch.deployment(FIXTURE_1_X);
    let never = |_: &str, _: Option<&str>| -> Result<(), String> { panic!("refused first") };
    let refusal = plan(&Inputs::new(&path, &facts(), &never))
        .err()
        .expect("the plan refuses it");
    assert_eq!(refusal.to_string(), expected);
    assert_eq!(scratch.names(), ["config.yaml", "providers.yaml"]);
}

/// MIGRATE-ARCH-CHAIN: version detection is one place. A stamped file is its stamp's format and
/// its shape is never read (a 1.x marker under a stamp is the strict parse's to refuse); an
/// unstamped file is format 0 unless a registered shape finds its markers.
#[test]
fn version_detection_names_each_grammar() {
    let boot = facts();
    let grammar = |text: &str, stamped: u64| {
        crate::version::detect(text, stamped, &boot)
            .unwrap_or_else(|refusal| panic!("{refusal}"))
            .grammar
    };
    assert_eq!(grammar(FIXTURE_1_X, 0), OLDER);
    assert_eq!(grammar(&fixture_as_1_5_5(), 0), Grammar::Format(0));
    assert_eq!(
        grammar("config_version: 1\ngovernance: {}\n", 1),
        Grammar::Format(1)
    );
    assert_eq!(
        crate::version::SHAPES
            .iter()
            .map(|shape| shape.name)
            .collect::<Vec<_>>(),
        ["1.x"]
    );
}
