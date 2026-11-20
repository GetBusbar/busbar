// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The boundary moves on the tree: each moves exactly what an installed plugin declares, and refuses
//! rather than overwrite.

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

fn block(from: &[&str], term: &str) -> Adopted {
    Adopted {
        from: from.iter().map(|s| (*s).to_owned()).collect(),
        to: Target::Block {
            term: term.to_owned(),
        },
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
fn an_adopted_root_moves_into_the_plane_block_and_an_emptied_parent_goes() {
    let moves = Moves {
        adopted: vec![
            block(&["models"], "xyz"),
            block(&["limits", "reasoning_effort_budgets"], "xyz"),
        ],
        ..Moves::default()
    };
    let (after, report) = moved(
        "models: {m: {provider: p}}\nlimits: {reasoning_effort_budgets: {low: 1}}\nxyz: {other: 1}\n",
        &moves,
    )
    .unwrap();
    assert!(after.get("models").is_none() && after.get("limits").is_none());
    assert_eq!(
        at(&after, &["xyz", "models", "m", "provider"]).and_then(Value::as_str),
        Some("p")
    );
    assert_eq!(
        at(
            &after,
            &["xyz", "limits", "reasoning_effort_budgets", "low"]
        )
        .and_then(ValueExt::as_u64),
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
        adopted: vec![block(&["models"], "xyz")],
        ..Moves::default()
    };
    let refusal = moved("models: {m: {}}\nxyz: {models: {members: [a]}}\n", &moves).unwrap_err();
    assert_eq!(refusal.word(), "CONFIG");
    assert!(refusal.to_string().contains("`xyz.models`"), "{refusal}");
}

#[test]
fn an_adopted_block_becomes_an_auth_instance_bound_to_a_route_and_the_chain() {
    let moves = Moves {
        adopted: vec![Adopted {
            from: vec!["signing".to_owned()],
            to: Target::Instance(Instance {
                name: "sig".to_owned(),
                module: "sig-module".to_owned(),
                key: Some("secret".to_owned()),
                chain: false,
                routes: vec![("xyz".to_owned(), "hook".to_owned())],
            }),
        }],
        ..Moves::default()
    };
    let (after, _) = moved("signing: {env: SECRET}\nauth: {chain: [keys]}\n", &moves).unwrap();
    assert!(after.get("signing").is_none());
    assert_eq!(
        at(&after, &["identity-providers", "sig", "module"]).and_then(Value::as_str),
        Some("sig-module")
    );
    assert_eq!(
        at(
            &after,
            &["identity-providers", "sig", "settings", "secret", "env"]
        )
        .and_then(Value::as_str),
        Some("SECRET")
    );
    let bound: Vec<&str> = at(&after, &["xyz", "routes", "hook", "auth_instances"])
        .and_then(ValueExt::as_sequence)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(bound, ["sig"]);
    let chain: Vec<&str> = at(&after, &["auth", "chain"])
        .and_then(ValueExt::as_sequence)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(chain, ["keys"], "not chained unless declared");
}

#[test]
fn a_whole_block_instance_refuses_when_the_instance_exists() {
    let moves = Moves {
        adopted: vec![Adopted {
            from: vec!["oauth_as".to_owned()],
            to: Target::Instance(Instance {
                name: "as".to_owned(),
                module: "as".to_owned(),
                key: None,
                chain: true,
                routes: Vec::new(),
            }),
        }],
        ..Moves::default()
    };
    let refusal = moved(
        "oauth_as: {issuer: x}\nidentity-providers: {as: {module: other}}\n",
        &moves,
    )
    .unwrap_err();
    assert!(
        refusal.to_string().contains("`identity-providers.as`"),
        "{refusal}"
    );
}

#[test]
fn the_card_moves_with_every_tier_explicit_and_exact() {
    let moves = Moves {
        card_term: Some("xyz".to_owned()),
        ..Moves::default()
    };
    let (after, report) = moved(
        "rate_card:\n  m: {input_utok: 3, output_utok: 15, units: {web_search: 2}}\n  \
         n: {input_utok: 2, cache_write_utok: 4}\nper_request_fee: 7\n",
        &moves,
    )
    .unwrap();
    assert!(after.get("rate_card").is_none() && after.get("per_request_fee").is_none());
    let m = at(&after, &["xyz", "rate_card", "m", "units"]).expect("m");
    let rate = |units: &Value, class: &str| units.get(class).cloned();
    assert_eq!(
        rate(m, "input"),
        crate::migrate_1_6::exact_rate(&Value::from(3)).map(|(v, _)| v)
    );
    assert_eq!(
        rate(m, "output"),
        crate::migrate_1_6::exact_rate(&Value::from(15)).map(|(v, _)| v)
    );
    assert_eq!(rate(m, "cache_read"), Some(Value::from(0)));
    assert_eq!(
        rate(m, "cache_write"),
        rate(m, "input"),
        "omitted write prices at input"
    );
    assert_eq!(
        rate(m, "web_search"),
        Some(Value::from(2)),
        "open classes kept"
    );
    assert!(at(&after, &["xyz", "rate_card", "m", "input_utok"]).is_none());
    let n = at(&after, &["xyz", "rate_card", "n", "units"]).expect("n");
    assert_eq!(
        rate(n, "cache_write"),
        crate::migrate_1_6::exact_rate(&Value::from(4)).map(|(v, _)| v)
    );
    assert_eq!(rate(n, "output"), Some(Value::from(0)));
    assert_eq!(
        at(&after, &["xyz", "fees", "per_request"]).and_then(ValueExt::as_u64),
        Some(7)
    );
    assert_eq!(report.len(), 2, "{report:?}");
}

#[test]
fn a_class_priced_twice_or_a_templated_rate_refuses() {
    let moves = Moves {
        card_term: Some("xyz".to_owned()),
        ..Moves::default()
    };
    let twice = moved(
        "rate_card: {m: {input_utok: 3, units: {input: 3}}}\n",
        &moves,
    )
    .unwrap_err();
    assert!(twice.to_string().contains("twice"), "{twice}");
    let templated = moved("rate_card: {m: {input_utok: \"${RATE}\"}}\n", &moves).unwrap_err();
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
