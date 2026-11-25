// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The boundary moves on the tree: each moves exactly what an installed plane declares, refuses
//! rather than overwrite, and prices only by the plane's legacy map.

use busbar_contract::yaml::{self, Value, ValueExt};

use super::*;

fn doc(text: &str) -> Value {
    yaml::from_str(text).expect("fixture parses")
}

fn moved(source: &str, moves: &Moves) -> Result<(Value, Vec<String>), Refusal> {
    let mut after = doc(source);
    let mut report = Vec::new();
    run(
        after.as_mapping_mut().expect("a mapping"),
        moves,
        &mut report,
    )?;
    Ok((after, report))
}

fn at<'v>(value: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(value, |value, key| value.get(*key))
}

fn adopted(from: &[&str], term: &str, into: &[&str]) -> Adopted {
    Adopted {
        from: from.iter().map(|s| (*s).to_owned()).collect(),
        term: term.to_owned(),
        into: into.iter().map(|s| (*s).to_owned()).collect(),
    }
}

/// A plane `xyz` whose legacy names map to its classes `a` and `b`.
fn legacy() -> LegacyPlane {
    LegacyPlane {
        term: "xyz".to_owned(),
        classes: vec![
            ("a_utok".to_owned(), "a".to_owned()),
            ("b_utok".to_owned(), "b".to_owned()),
            ("input_utok".to_owned(), "in".to_owned()),
            ("cache_write_utok".to_owned(), "w".to_owned()),
        ],
    }
}

#[test]
fn nothing_declared_moves_nothing() {
    let source =
        "models: {m: {provider: p}}\nrate_card: {m: {input_utok: 1}}\nper_request_fee: 3\n";
    let (after, report) = moved(source, &Moves::default()).unwrap();
    assert_eq!(after, doc(source));
    assert!(report.is_empty());
}

#[test]
fn an_adopted_root_moves_to_its_declared_place_and_an_emptied_parent_goes() {
    let moves = Moves {
        adopted: vec![
            adopted(&["models"], "xyz", &["models"]),
            adopted(&["limits", "budgets"], "xyz", &["limits", "effort"]),
        ],
        ..Moves::default()
    };
    let (after, report) = moved(
        "models: {m: {provider: p}}\nlimits: {budgets: {low: 1}}\nxyz: {other: 1}\n",
        &moves,
    )
    .unwrap();
    assert!(after.get("models").is_none() && after.get("limits").is_none());
    assert_eq!(
        at(&after, &["xyz", "models", "m", "provider"]).and_then(Value::as_str),
        Some("p")
    );
    assert_eq!(
        at(&after, &["xyz", "limits", "effort", "low"]).and_then(ValueExt::as_u64),
        Some(1)
    );
    assert_eq!(
        at(&after, &["xyz", "other"]).and_then(ValueExt::as_u64),
        Some(1)
    );
    assert_eq!(report.len(), 2, "{report:?}");
}

#[test]
fn an_occupied_destination_refuses_and_names_it() {
    let moves = Moves {
        adopted: vec![adopted(&["models"], "xyz", &["models"])],
        ..Moves::default()
    };
    let refusal = moved("models: {m: {}}\nxyz: {models: {members: [a]}}\n", &moves).unwrap_err();
    assert_eq!(refusal.word(), "CONFIG");
    assert!(refusal.to_string().contains("`xyz.models`"), "{refusal}");
}

#[test]
fn the_card_moves_by_the_declared_map_with_every_class_explicit_and_exact() {
    let moves = Moves {
        legacy: Some(legacy()),
        ..Moves::default()
    };
    let (after, report) = moved(
        "rate_card:\n  m: {a_utok: 3, input_utok: 2, units: {open: 2}}\n  \
         n: {b_utok: 4, cache_write_utok: 5}\nper_request_fee: 7\n",
        &moves,
    )
    .unwrap();
    assert!(after.get("rate_card").is_none() && after.get("per_request_fee").is_none());
    let exact = |n: i32| crate::migrate_1_6::exact_rate(&Value::from(n)).map(|(v, _)| v);
    let m = at(&after, &["xyz", "rate_card", "m", "units"]).expect("m");
    assert_eq!(m.get("a").cloned(), exact(3));
    assert_eq!(m.get("in").cloned(), exact(2));
    assert_eq!(
        m.get("w").cloned(),
        Some(Value::from(0)),
        "an omitted write rate is 0 here: the move converts by the map alone and defaults no field \
         from another (a protocol-qualified conversion is the 1d pass's, before the move)"
    );
    assert_eq!(m.get("b").cloned(), Some(Value::from(0)), "omitted at 0");
    assert_eq!(
        m.get("open").cloned(),
        Some(Value::from(2)),
        "open classes kept"
    );
    assert!(at(&after, &["xyz", "rate_card", "m", "a_utok"]).is_none());
    let n = at(&after, &["xyz", "rate_card", "n", "units"]).expect("n");
    assert_eq!(n.get("w").cloned(), exact(5));
    assert_eq!(n.get("in").cloned(), Some(Value::from(0)));
    assert_eq!(
        at(&after, &["xyz", "fees", "per_request"]).and_then(ValueExt::as_u64),
        Some(7)
    );
    // The card line, the fee line and one line per class written at 0 (a, b, in, w: INTERFACE-MOVE
    // row 10, RULING lane 1A money, 24 Nov 20:5x, item 3).
    assert_eq!(report.len(), 6, "{report:?}");
}

/// INTERFACE-MOVE row 10 (RULING, lane 1A money, 24 Nov 20:5x, item 3): 1.6.0 refuses a present card
/// that leaves a price-required class unpriced, so the upgrade states an explicit 0 for each class a
/// 1.5.5 lane left unstated (1.5.5 billed it at nothing: the same money), ONE report line per class,
/// naming the class and the lanes it was written on.
#[test]
fn each_class_a_1_5_5_lane_left_unstated_is_written_at_0_with_one_report_line_per_class() {
    let moves = Moves {
        legacy: Some(legacy()),
        ..Moves::default()
    };
    let (after, report) = moved(
        "rate_card:\n  m: {a_utok: 3, input_utok: 2}\n  n: {b_utok: 4, cache_write_utok: 5}\n  \
         o: {a_utok: 1, b_utok: 1, input_utok: 1, cache_write_utok: 1}\n",
        &moves,
    )
    .unwrap();
    for (lane, class) in [("m", "b"), ("m", "w"), ("n", "a"), ("n", "in")] {
        assert_eq!(
            at(&after, &["xyz", "rate_card", lane, "units", class]).cloned(),
            Some(Value::from(0)),
            "{lane}.{class} is stated at 0"
        );
    }
    let zeroed: Vec<&String> = report
        .iter()
        .filter(|line| line.contains("written at 0"))
        .collect();
    assert_eq!(zeroed.len(), 4, "one line per class: {report:?}");
    for (class, lanes) in [("a", "n"), ("b", "m"), ("in", "n"), ("w", "m")] {
        let head = format!("`xyz.rate_card` units.{class}: written at 0 on lane(s) {lanes} ");
        assert!(
            zeroed.iter().any(|line| line.starts_with(&head)),
            "{head}...: {report:?}"
        );
    }
}

/// UPG-FIX-2: a plane's legacy map names its 1.5.5 fee (`per_request_fee`) as its fee class, as
/// a plane declares it. The fee is priced by `fees`, never by a card lane: the moved card holds no
/// fee class (a card naming one is refused BUSBAR-3118 at boot), and the fee figure moves exactly.
/// Lane `m` omits its write rate: the retired rule "an omitted write rate defaults to the input
/// rate" was replaced by ruling UNITS-CACHE-WRITE-RATE (c), exact per protocol, so the move writes
/// the field's own class at 0; the full upgrade refuses this shape under C1 before the move runs
/// (`an_omitted_rate_the_plane_qualifies_by_no_protocol_refuses_the_upgrade`, and
/// `the_full_upgrade_refuses_the_fee_fixture_under_c1_before_the_move` for this fixture).
#[test]
fn the_moved_card_prices_no_fee_class_and_the_fee_moves_exactly() {
    let mut plane = legacy();
    plane.classes.extend([
        (
            "per_request_fee".to_owned(),
            busbar_contract::plane::PER_REQUEST.to_owned(),
        ),
        (
            "per_session_fee".to_owned(),
            busbar_contract::plane::PER_SESSION.to_owned(),
        ),
    ]);
    let moves = Moves {
        legacy: Some(plane),
        ..Moves::default()
    };
    let (after, _) = moved(
        "rate_card:\n  m: {a_utok: 3, input_utok: 2}\n  n: {b_utok: 4}\nper_request_fee: 7\n",
        &moves,
    )
    .unwrap();
    let exact = |n: i32| crate::migrate_1_6::exact_rate(&Value::from(n)).map(|(v, _)| v);
    for lane in ["m", "n"] {
        let units = at(&after, &["xyz", "rate_card", lane, "units"]).expect("lane units");
        for fee in [
            busbar_contract::plane::PER_REQUEST,
            busbar_contract::plane::PER_SESSION,
        ] {
            assert!(
                units.get(fee).is_none(),
                "lane {lane} must not price the fee class {fee}: {units:?}"
            );
        }
    }
    let m = at(&after, &["xyz", "rate_card", "m", "units"]).expect("m");
    assert_eq!(m.get("a").cloned(), exact(3));
    assert_eq!(m.get("in").cloned(), exact(2));
    assert_eq!(
        m.get("w").cloned(),
        Some(Value::from(0)),
        "an omitted write rate is its own class at 0 (ruling UNITS-CACHE-WRITE-RATE (c), exact per \
         protocol, retired the input-rate default); the full upgrade refuses this shape under C1 \
         before the move runs"
    );
    assert_eq!(m.get("b").cloned(), Some(Value::from(0)));
    let n = at(&after, &["xyz", "rate_card", "n", "units"]).expect("n");
    assert_eq!(n.get("b").cloned(), exact(4));
    assert_eq!(n.get("a").cloned(), Some(Value::from(0)));
    assert_eq!(
        at(&after, &["xyz", "fees", "per_request"]).and_then(ValueExt::as_u64),
        Some(7)
    );
}

/// CONDITION C1, through the full plan entry (the order the move step's own 0 above relies on): the
/// fee test's plane and card, as a whole 1.5.5 config, REFUSE the upgrade before the move runs. The
/// plane maps `cache_write_utok` to its class `w` and states no protocol-qualified row for it, and
/// lane `m` omits it, so the 1d pass (`convert_by_protocol`, run before `moves::run` in steps)
/// refuses naming the lane and the field, and nothing is written: the move's `w: 0` is never
/// reached by an upgrade (ruling UNITS-CACHE-WRITE-RATE (c), exact per protocol).
#[test]
fn the_full_upgrade_refuses_the_fee_fixture_under_c1_before_the_move() {
    let mut plane = legacy();
    plane.classes.extend([
        (
            "per_request_fee".to_owned(),
            busbar_contract::plane::PER_REQUEST.to_owned(),
        ),
        (
            "per_session_fee".to_owned(),
            busbar_contract::plane::PER_SESSION.to_owned(),
        ),
    ]);
    let mut facts = crate::scratch::facts();
    facts.moves = Moves {
        legacy: Some(plane),
        reach: Some(crate::LegacyReach {
            term: "xyz".to_owned(),
            kind: "pool".to_owned(),
            routed: vec![vec!["models".to_owned()]],
        }),
        ..Moves::default()
    };
    let scratch = crate::scratch::Scratch::new();
    scratch.file(
        "providers.yaml",
        "mock:\n  protocol: anthropic\n  base_url: \"https://mock.example\"\n",
    );
    let source = "listen: \"127.0.0.1:0\"\nstore: { module: memory }\nproviders:\n  mock:\n    \
                  api_key: { env: MOCK_KEY }\nmodels:\n  m:\n    provider: mock\n  n:\n    \
                  provider: mock\nrate_card:\n  m: {a_utok: 3, input_utok: 2}\n  n: {b_utok: 4}\n\
                  per_request_fee: 7\n";
    let path = scratch.config(source);
    let before = scratch.names();
    let accept = |_: &str, _: Option<&str>| -> Result<(), String> { Ok(()) };
    let refusal = match crate::plan(&crate::Inputs::new(&path, &facts, &accept)) {
        Ok(planned) => panic!(
            "an omitted write rate the plane qualifies by no protocol must refuse the upgrade, \
             never move at 0:\n{}",
            planned.planned()
        ),
        Err(refusal) => refusal,
    };
    let text = refusal.to_string();
    assert_eq!(refusal.word(), "CONFIG", "{text}");
    assert!(
        text.contains("`rate_card.m.cache_write_utok`")
            && text.contains("states for no 1.5.5 protocol"),
        "the C1 refusal names the lane and the field: {text}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        source,
        "the refused upgrade writes nothing"
    );
    assert_eq!(
        scratch.names(),
        before,
        "the refused upgrade leaves no file"
    );
}

#[test]
fn an_undeclared_card_field_a_class_priced_twice_or_a_templated_rate_refuses() {
    let moves = Moves {
        legacy: Some(legacy()),
        ..Moves::default()
    };
    let undeclared = moved("rate_card: {m: {c_utok: 3}}\n", &moves).unwrap_err();
    assert!(
        undeclared.to_string().contains("`rate_card.m.c_utok`"),
        "{undeclared}"
    );
    let twice = moved("rate_card: {m: {a_utok: 3, units: {a: 3}}}\n", &moves).unwrap_err();
    assert!(twice.to_string().contains("twice"), "{twice}");
    let templated = moved("rate_card: {m: {a_utok: \"${RATE}\"}}\n", &moves).unwrap_err();
    assert_eq!(templated.word(), "CONFIG", "{templated}");
}

#[test]
fn a_bare_declared_word_becomes_a_structured_strategy_unless_it_names_a_hook() {
    let moves = Moves {
        terms: vec!["xyz".to_owned()],
        strategy_words: vec!["cheapest".to_owned(), "mine".to_owned()],
        ..Moves::default()
    };
    let (after, report) = moved(
        "hooks: {mine: {module: h, kind: gate}}\nxyz:\n  hooks: [cheapest]\n  p: {hooks: [cheapest, mine, g]}\n",
        &moves,
    )
    .unwrap();
    let hooks = at(&after, &["xyz", "p", "hooks"])
        .and_then(ValueExt::as_sequence)
        .unwrap();
    assert_eq!(hooks[0], doc("{strategy: cheapest}"));
    assert_eq!(
        hooks[1].as_str(),
        Some("mine"),
        "a defined hook keeps its name"
    );
    assert_eq!(hooks[2].as_str(), Some("g"));
    assert_eq!(
        at(&after, &["xyz", "hooks"]),
        Some(&doc("[cheapest]")),
        "the block's attach list is not a pool"
    );
    assert_eq!(report.len(), 1, "{report:?}");
}

#[test]
fn the_chained_keys_instance_gains_its_carriers() {
    let moves = Moves {
        keys_carriers: Some(KeysCarriers {
            instance: "keys".to_owned(),
            module: "keys".to_owned(),
            carriers: vec!["authorization".to_owned(), "x-corp-key".to_owned()],
        }),
        ..Moves::default()
    };
    let (after, _) = moved("auth: {chain: [keys]}\n", &moves).unwrap();
    assert_eq!(
        at(
            &after,
            &["identity-providers", "keys", "settings", "carriers"]
        ),
        Some(&doc("[authorization, x-corp-key]"))
    );
    let (unchained, report) = moved("auth: {chain: [sso]}\n", &moves).unwrap();
    assert!(unchained.get("identity-providers").is_none() && report.is_empty());
    let kept = "auth: {chain: [keys]}\nidentity-providers: {keys: {module: keys, settings: {carriers: [authorization]}}}\n";
    let (stated, _) = moved(kept, &moves).unwrap();
    assert_eq!(stated, doc(kept), "stated carriers are kept as written");
}

/// The plane `xyz` keeps its groups at the top of its block and its registrations under `models`.
fn group_paths() -> GroupPaths {
    GroupPaths {
        term: "xyz".to_owned(),
        groups: vec!["/*".to_owned()],
        upstreams: vec!["/models/*".to_owned()],
        legacy_member_key: Some("model".to_owned()),
    }
}

/// ROOT-TERM-CUT (E16's member rewrite): a 1.5.5 member `{model: x, ..}` is written `{name: x, ..}` in
/// place, its other settings as written; a bare name, a member already in the one shape, a
/// registration and core's reserved words are left alone.
#[test]
fn a_model_member_is_written_in_the_one_member_shape() {
    let moves = Moves {
        groups: vec![group_paths()],
        ..Moves::default()
    };
    let source = "xyz:\n  models:\n    m1: {provider: p}\n    m2: {provider: p}\n  hooks: [h]\n  \
                  smart:\n    members:\n      - {model: m1, weight: 8}\n      - m2\n      - {name: m1, \
                  tier: 2}\n";
    let (after, report) = moved(source, &moves).unwrap();
    let members = at(&after, &["xyz", "smart", "members"]).expect("the members stay");
    assert_eq!(
        members,
        &doc("[{name: m1, weight: 8}, m2, {name: m1, tier: 2}]"),
        "only the `model:` key is renamed, in place"
    );
    assert_eq!(
        at(&after, &["xyz", "models"]),
        at(&doc(source), &["xyz", "models"])
    );
    assert_eq!(
        at(&after, &["xyz", "hooks"]),
        at(&doc(source), &["xyz", "hooks"])
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(report[0].starts_with("xyz.smart.members: "), "{report:?}");
}

/// ROOT-TERM-CUT: a group the one reader refuses is never a boot refusal after an upgrade: migrate
/// removes it with a warning naming it and why, and every other group is kept.
#[test]
fn a_malformed_group_is_dropped_with_a_warning_and_never_refused() {
    let moves = Moves {
        groups: vec![group_paths()],
        ..Moves::default()
    };
    for (written, why) in [
        ("members: not-a-list", "is no list"),
        ("members: [{weight: 3}, m2]", "member 0 names no entry"),
        ("members: [{name: m1, tier: -1}, m2]", "tier"),
    ] {
        let source = format!(
            "xyz:\n  models:\n    m1: {{provider: p}}\n    m2: {{provider: p}}\n  bad:\n    {written}\n  \
             good:\n    members: [m1, m2]\n"
        );
        let (after, report) = moved(&source, &moves)
            .unwrap_or_else(|refusal| panic!("{written}: refused: {refusal:?}"));
        assert!(
            at(&after, &["xyz", "bad"]).is_none(),
            "{written}: the group is removed"
        );
        assert_eq!(
            at(&after, &["xyz", "good", "members"]),
            Some(&doc("[m1, m2]")),
            "{written}: the other group is kept"
        );
        let warned: Vec<&String> = report
            .iter()
            .filter(|line| line.starts_with("WARNING"))
            .collect();
        assert_eq!(warned.len(), 1, "{written}: {report:?}");
        assert!(
            warned[0].contains("xyz.bad") && warned[0].contains(why),
            "{written}: the warning names the group and why: {warned:?}"
        );
        // The migrated block is one the boot's reader takes whole.
        let block = at(&after, &["xyz"]).expect("the block").clone();
        busbar_kernel::plane_driver::request_admission::declared_groups(
            &block,
            &["/*"],
            &["/models/*"],
        )
        .unwrap_or_else(|why| panic!("{written}: the migrated block is still refused: {why}"));
    }
}

/// A plane that declares no group path keeps its groups under its block's reserved `pools:`, the
/// pointer the boot hands in for it (`root::migrate::moves_of`); only those are rewritten.
#[test]
fn a_plane_with_no_group_path_has_its_reserved_pools_rewritten() {
    let moves = Moves {
        groups: vec![GroupPaths {
            term: "tools".to_owned(),
            groups: vec!["/pools/*".to_owned()],
            upstreams: vec!["/servers/*".to_owned()],
            legacy_member_key: Some("model".to_owned()),
        }],
        ..Moves::default()
    };
    let source = "tools:\n  servers:\n    a: {url: \"https://a.example\"}\n  pools:\n    p:\n      members: \
                  [{model: a}, b]\n  other:\n    members: [{model: a}]\n";
    let (after, _) = moved(source, &moves).unwrap();
    assert_eq!(
        at(&after, &["tools", "pools", "p", "members"]),
        Some(&doc("[{name: a}, b]"))
    );
    assert_eq!(
        at(&after, &["tools", "other"]),
        at(&doc(source), &["tools", "other"]),
        "outside the group path nothing is touched"
    );
}

/// ROOT-TERM-CUT G5: a 1.5.5 member's word `tier:` is its hook label (docs/configuration.md), so its
/// group is kept as written: the upgrade never removes a pool 1.5.5 served for its tier.
#[test]
fn a_word_tier_keeps_its_group() {
    let moves = Moves {
        groups: vec![group_paths()],
        ..Moves::default()
    };
    let source = "xyz:\n  models:\n    m1: {provider: p}\n    m2: {provider: p}\n  smart:\n    \
                  members: [{model: m1, tier: large}, {model: m2, tier: small}]\n";
    let (after, report) = moved(source, &moves).unwrap();
    assert_eq!(
        at(&after, &["xyz", "smart", "members"]),
        Some(&doc("[{name: m1, tier: large}, {name: m2, tier: small}]")),
        "the group is kept, its tiers as written"
    );
    assert!(
        !report.iter().any(|line| line.starts_with("WARNING")),
        "{report:?}"
    );
}

/// UD-56: every 1.5.5 routing and money setting of a pool and its members (weight, failover,
/// on_exhausted, a per-member passthrough) and of a model (context_max, attempt_timeout_ms,
/// max_concurrent, max_requests) moves with its block as written: the move renames the member key
/// and nothing else, so the group reader and the provider catalog read what 1.5.5 applied.
#[test]
fn a_1_5_5_pool_keeps_every_routing_and_money_setting_through_the_move() {
    let moves = Moves {
        adopted: vec![
            adopted(&["models"], "xyz", &["models"]),
            adopted(&["pools"], "xyz", &["pools"]),
        ],
        groups: vec![GroupPaths {
            term: "xyz".to_owned(),
            groups: vec!["/pools/*".to_owned()],
            upstreams: vec!["/models/*".to_owned()],
            legacy_member_key: Some("model".to_owned()),
        }],
        ..Moves::default()
    };
    let members = "{m1: {provider: p, context_max: 200000, attempt_timeout_ms: 9000, \
                  max_concurrent: 4, max_requests: 1000}, m2: {provider: p}}";
    let set = "{failover: {timeout_secs: 5, max_hops: 2, exclusions: [m2]}, \
                on_exhausted: {mode: least_bad}, \
                members: [{model: m1, weight: 3, tier: large, passthrough: [x-trace]}, \
                {model: m2, weight: 1, tier: 1}]}";
    let source = format!("models: {members}\npools:\n  main: {set}\n");
    let (after, report) = moved(&source, &moves).unwrap();
    assert_eq!(at(&after, &["xyz", "models"]), Some(&doc(members)));
    let mut expected = doc(set);
    for member in expected
        .get_mut("members")
        .and_then(Value::as_array_mut)
        .expect("members")
    {
        for (key, _) in member.as_map_mut().expect("a member") {
            if key.as_str() == Some("model") {
                *key = Value::from("name");
            }
        }
    }
    assert_eq!(
        at(&after, &["xyz", "pools", "main"]),
        Some(&expected),
        "only the member key is renamed"
    );
    assert!(
        !report.iter().any(|line| line.starts_with("WARNING")),
        "{report:?}"
    );
}
