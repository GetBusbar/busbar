// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `node.id`: the operator's stable node identity, judged as rc1 judges it (BUSBAR-1058) and read by boot.

const BASE: &str = "config_version: 1\nlisten: \"127.0.0.1:0\"\nauth: {chain: [anonymous]}\n";

fn settled(node: &str) -> crate::Settled {
    crate::load::read(&format!("{BASE}{node}")).expect("settles")
}

#[test]
fn a_named_node_is_read_and_an_absent_one_is_none() {
    let named = settled("node: {id: edge-1}\n");
    assert!(named.refusals.is_empty(), "{:?}", named.refusals);
    assert_eq!(named.node_id().as_deref(), Some("edge-1"));
    assert_eq!(settled("").node_id(), None);
}

#[test]
fn a_node_id_outside_its_grammar_is_refused_as_rc1_words_it() {
    let refused = settled("node: {id: Edge_1}\n").refusals;
    assert_eq!(
        refused,
        [
            "BUSBAR-1058: node.id \"Edge_1\" is not a node id: it takes 1 to 63 characters of lowercase letters, \
             digits and `-`, starting and ending with a letter or a digit. See \
             https://getbusbar.com/docs/1.6/errors/BUSBAR-1058"
        ]
    );
    let reserved = settled("node: {id: nid-a}\n").refusals;
    assert!(reserved.is_empty(), "{reserved:?}");
    let generated = settled("node: {id: node_1}\n").refusals;
    assert!(
        generated.first().is_some_and(
            |line| line.starts_with("BUSBAR-1058: node.id \"node_1\" starts with `node_`")
        ),
        "{generated:?}"
    );
    for (id, valid) in [
        ("a", true),
        ("-a", false),
        ("a-", false),
        (&"a".repeat(64)[..], false),
    ] {
        let refused = settled(&format!("node: {{id: \"{id}\"}}\n")).refusals;
        assert_eq!(refused.is_empty(), valid, "{id}: {refused:?}");
    }
}

#[test]
fn a_node_block_names_only_its_id() {
    let refused = settled("node: {name: x}\n").refusals;
    assert_eq!(refused, ["node: unknown field `name`, expected `id`"]);
}

#[test]
fn a_scalar_node_id_is_read_as_its_text_and_a_collection_is_serdes_type_refusal() {
    // rc1 reads `node.id` as a string: a plain scalar is its text (YAML 1.2 core, no `no_schema`), then judged.
    let numeric = settled("node: {id: 5}\n");
    assert!(numeric.refusals.is_empty(), "{:?}", numeric.refusals);
    assert_eq!(numeric.node_id().as_deref(), Some("5"));
    assert_eq!(
        settled("node: {id: true}\n").node_id().as_deref(),
        Some("true")
    );
    assert_eq!(settled("node: {id: ~}\n").node_id(), None);
    assert!(settled("node: {id: ~}\n").refusals.is_empty());
    assert_eq!(
        settled("node: {id: {a: b}}\n").refusals,
        ["node.id: invalid type: map, expected a string"]
    );
    assert_eq!(
        settled("node: {id: [a]}\n").refusals,
        ["node.id: invalid type: sequence, expected a string"]
    );
}
