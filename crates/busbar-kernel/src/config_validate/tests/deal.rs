// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use serde_json::json;

fn doc(text: &str) -> Document {
    Document::parse(text.to_owned()).expect("the document parses")
}

/// Deal a seat that binds and encodes cleanly.
fn deal(d: &Document, seat: Seat<'_>) -> Option<Section> {
    d.deal(seat).expect("the seat deals")
}

/// The blob a dealt section lends, read back under the test kernel seal.
fn blob(s: &Section) -> serde_json::Value {
    serde_json::from_slice(s.settings.expose(&crate::seal::lend())).expect("the blob is JSON")
}

/// Bind the planes these tests deal for: `tools`, whose member sets sit under its declared `pools`
/// key (`/pools/*`), and `pools`, whose member sets sit at its block's top (`/*`). A set key is
/// core's in a block because the block's plane declared it there.
fn bind_set_planes() {
    use crate::test_hooks::member_sets::{bind, Described};
    let words = busbar_contract::member_set::MemberSetWords {
        set: "pool",
        sets: "pools",
        member: "model",
        members: "models",
    };
    bind(&[
        Described {
            key: "tools",
            fallback: false,
            root_term: "tools",
            words,
            scope_kinds: &[],
            member_paths: &[],
            member_set_paths: &["/pools/*"],
        },
        Described {
            key: "pools",
            fallback: false,
            root_term: "pools",
            words,
            scope_kinds: &[],
            member_paths: &["/models/*"],
            member_set_paths: &["/*"],
        },
    ]);
}

fn verbs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

const DOC: &str = "\
listen: 0.0.0.0:8080
store:
  module: memory
  settings:
    p: 1
hooks:
  h1:
    module: m
    settings:
      k: 1
  h2:
    module: m
    settings:
      k: 2
tools:
  t1:
    url: a
agents:
  a1:
    url: b
";

#[test]
fn red_a_section_reaches_only_its_plugin() {
    let d = doc(DOC);
    let tools = deal(&d, Seat::Verbs(&verbs(&["tools"]))).expect("dealt");
    assert_eq!(blob(&tools), json!({"tools": {"t1": {"url": "a"}}}));
    assert_eq!(tools.at, vec![verbs(&["tools"])]);

    let both = deal(&d, Seat::Verbs(&verbs(&["agents", "unwritten"]))).expect("dealt");
    assert_eq!(blob(&both), json!({"agents": {"a1": {"url": "b"}}}));
    assert!(deal(&d, Seat::Verbs(&verbs(&["unwritten"]))).is_none());

    let h1 = deal(&d, Seat::Instance(Kind::Hook, "h1")).expect("dealt");
    assert_eq!(blob(&h1), json!({"k": 1}));
    assert_eq!(h1.at, vec![verbs(&["hooks", "h1", "settings"])]);
    let store = deal(&d, Seat::Instance(Kind::Store, "store")).expect("dealt");
    assert_eq!(blob(&store), json!({"p": 1}));
    assert!(deal(&d, Seat::Instance(Kind::Hook, "h3")).is_none());
    assert!(deal(&d, Seat::Instance(Kind::Transport, "t")).is_none());
}

#[test]
fn red_a_reserved_key_is_stripped() {
    let d = doc("\
tools:
  hooks: [g]
  upstream_credentials: own
  rate_card: {x: 1}
  fees: {per_request: 1}
  work: {max_live: 4}
  t1:
    url: a
    keep: 1
    breaker: {trip: 3}
    on_exhausted: reject
    gates: [g]
    hooks: [h]
    affinity: {header_name: x}
    tier: big
    repeatable: [read]
    timeout: 10s
    upstream_credentials: passthrough
");
    let s = deal(&d, Seat::Verbs(&verbs(&["tools"]))).expect("dealt");
    assert_eq!(blob(&s), json!({"tools": {"t1": {"url": "a", "keep": 1}}}));
    let mut paths: Vec<String> = s.reserved.iter().map(|(p, _)| p.join(".")).collect();
    paths.sort();
    let mut want = vec![
        "tools.hooks",
        "tools.upstream_credentials",
        "tools.rate_card",
        "tools.fees",
        "tools.work",
        "tools.t1.breaker",
        "tools.t1.on_exhausted",
        "tools.t1.gates",
        "tools.t1.hooks",
        "tools.t1.affinity",
        "tools.t1.tier",
        "tools.t1.repeatable",
        "tools.t1.timeout",
        "tools.t1.upstream_credentials",
    ];
    want.sort();
    assert_eq!(paths, want);

    assert!(s
        .reserved
        .contains(&(verbs(&["tools", "t1", "tier"]), json!("big"))));
    assert!(!is_reserved("url"));
}

#[test]
fn red_a_refusal_names_its_position() {
    let d = doc(DOC);
    let tools = deal(&d, Seat::Verbs(&verbs(&["tools"]))).expect("dealt");
    assert_eq!(d.refuse(&tools, "bad"), "tools: bad at line 16 column 3");
    assert_eq!(
        d.refusal(&verbs(&["tools", "t1"]), "nope"),
        "tools.t1: nope at line 17 column 5"
    );
    assert_eq!(
        d.position(&verbs(&["hooks", "h2", "settings", "k"])),
        Some(Position {
            line: 14,
            column: 10
        })
    );

    assert_eq!(d.position(&verbs(&["tools", "t9"])), None);
    assert_eq!(d.refusal(&verbs(&["tools", "t9"]), "r"), "tools.t9: r");

    type Root = std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    >;
    let text = "tools:\n  t1:\n    url: [1]\n";
    let library = busbar_contract::yaml::from_str::<Root>(text).expect_err("refused");
    let at = library.location().expect("the library places its refusal");
    // The refusal keeps 1.5.5's wording and sits where the library's own typed read does.
    assert_eq!(
        doc(text).refusal(
            &verbs(&["tools", "t1", "url"]),
            "invalid type: sequence, expected a string"
        ),
        format!(
            "tools.t1.url: invalid type: sequence, expected a string at line {} column {}",
            at.line(),
            at.column()
        )
    );
}

#[test]
fn a_rewrite_keeps_the_operators_positions() {
    let mut d = doc(DOC);
    let root = d.value_mut().as_object_mut().expect("a mapping");
    assert!(root.remove("listen").is_some());
    root.insert("rewritten".into(), json!(true));
    let tools = deal(&d, Seat::Verbs(&verbs(&["tools"]))).expect("dealt");
    assert_eq!(d.refuse(&tools, "bad"), "tools: bad at line 16 column 3");
}

fn paths(s: &Section) -> Vec<String> {
    let mut p: Vec<String> = s.reserved.iter().map(|(p, _)| p.join(".")).collect();
    p.sort();
    p
}

#[test]
fn red_each_exact_depth_is_stripped_and_recorded_at_its_path() {
    bind_set_planes();
    let d = doc("\
tools:
  work: {max_live: 4}
  pools:
    p1:
      members: [{name: t1, tier: big, keep: 1}, t2]
      breaker: {trip: 3}
      repeatable: [read]
      member_granted: true
  t1:
    url: a
    tier: small
");
    let s = deal(&d, Seat::Verbs(&verbs(&["tools"]))).expect("dealt");
    assert_eq!(blob(&s), json!({"tools": {"t1": {"url": "a"}}}));
    assert_eq!(
        paths(&s),
        [
            "tools.pools",
            "tools.pools.p1.breaker",
            "tools.pools.p1.members.0.tier",
            "tools.pools.p1.repeatable",
            "tools.t1.tier",
            "tools.work",
        ]
    );

    assert!(s.reserved.contains(&(
        verbs(&["tools", "pools", "p1", "members", "0", "tier"]),
        json!("big")
    )));
    assert!(s
        .reserved
        .iter()
        .any(|(p, v)| p == &verbs(&["tools", "pools"])
            && v.pointer("/p1/member_granted") == Some(&json!(true))));
    assert!(
        is_reserved_in("tools", "pools"),
        "the set key `tools` declared is reserved in its block"
    );
    assert!(
        !is_reserved("pools") && !is_reserved_in("streams", "pools"),
        "a set key is reserved only in the block of the plane that declared it"
    );
}

#[test]
fn a_reserved_word_below_the_exact_depths_is_not_stripped() {
    bind_set_planes();
    let d = doc("\
tools:
  t1:
    url: a
    opts: {tier: x, breaker: {trip: 1}}
  pools:
    p1:
      members: [{name: t1, meta: {tier: deep}}]
      shape: {work: 1}
");
    let s = deal(&d, Seat::Verbs(&verbs(&["tools"]))).expect("dealt");
    assert_eq!(
        blob(&s),
        json!({"tools": {"t1": {"url": "a", "opts": {"tier": "x", "breaker": {"trip": 1}}}}})
    );
    assert_eq!(paths(&s), ["tools.pools"]);
}

#[test]
fn red_root_pools_named_after_a_knob_are_pools_and_cross() {
    bind_set_planes();
    let d = doc("\
pools:
  hooks: [g]
  upstream_credentials: own
  tier:
    members: [{model: m, tier: large}]
    breaker: {base_cooldown_secs: 3}
  work:
    members: [{model: m}]
    affinity: {header_name: x-s}
  breaker:
    members: [{model: m}]
  rate_card:
    members: [{model: m}]
    on_exhausted: reject
");
    let s = deal(&d, Seat::Verbs(&verbs(&["pools"]))).expect("dealt");
    assert_eq!(
        blob(&s),
        json!({"pools": {
            "tier": {"members": [{"model": "m"}]},
            "work": {"members": [{"model": "m"}]},
            "breaker": {"members": [{"model": "m"}]},
            "rate_card": {"members": [{"model": "m"}]},
        }})
    );
    assert_eq!(
        paths(&s),
        [
            "pools.hooks",
            "pools.rate_card.on_exhausted",
            "pools.tier.breaker",
            "pools.tier.members.0.tier",
            "pools.upstream_credentials",
            "pools.work.affinity",
        ]
    );
}

#[test]
fn red_a_value_plainly_not_its_knob_names_an_entry() {
    let y =
        |t: &str| busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(t).expect("yaml");
    for (key, entry) in [
        ("hooks", "{url: a}"),
        ("upstream_credentials", "{url: a}"),
        ("tier", "{url: a}"),
        ("gates", "{url: a}"),
        ("repeatable", "{url: a}"),
        ("breaker", "{url: a}"),
        ("on_exhausted", "{url: a}"),
        ("affinity", "{url: a}"),
        ("work", "{url: a}"),
        ("fees", "{url: a}"),
        ("rate_card", "{url: a}"),
        ("timeout", "{url: a}"),
    ] {
        assert!(names_an_entry(key, &y(entry)), "{key}: {entry}");
    }
    for (key, knob) in [
        ("hooks", "[a]"),
        ("upstream_credentials", "own"),
        ("tier", "big"),
        (
            "breaker",
            "{base_cooldown_secs: 1, max_cooldown_secs: 2, trip: {}}",
        ),
        ("on_exhausted", "reject"),
        ("on_exhausted", "{queue: {max_ms: 1}}"),
        ("affinity", "{mode: session, header_name: x}"),
        ("work", "{max_live: 2, retain_s: 3}"),
        ("fees", "{per_request: 1}"),
        ("rate_card", "{lane: {units: {widgets: 1}}}"),
        ("timeout", "10s"),
        ("hooks", "a"),
        ("work", "5"),
        ("url", "{url: a}"),
        (
            "usage_observations",
            "{m1: {accounting_namespace: ns, classes: [calls], reserve_nanos: 1}}",
        ),
    ] {
        assert!(!names_an_entry(key, &y(knob)), "{key}: {knob}");
    }
    // A member-set key is judged as named member sets in the block of the plane that declared it.
    bind_set_planes();
    assert!(names_an_entry_in("tools", "pools", &y("{url: a}")));
    assert!(!names_an_entry_in(
        "tools",
        "pools",
        &y("{p: {members: [a]}}")
    ));
}

/// NEEDS 572: `usage_observations` is a map of member -> policy (busbar_contract::section::
/// usage_observation_policies), never a list: the documented block is read as the knob, and a value
/// that is not that map names an entry (BUSBAR-3101).
#[test]
fn usage_observations_is_read_as_its_policy_map() {
    let y =
        |t: &str| busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(t).expect("yaml");
    let key = busbar_contract::section::USAGE_OBSERVATIONS_KEY;
    assert!(!names_an_entry(
        key,
        &y("{m1: {accounting_namespace: ns, classes: [calls], reserve_nanos: 1}}")
    ));
    assert!(names_an_entry(key, &y("{url: a}")));
    assert!(names_an_entry(key, &y("{m1: {url: a}}")));
}

#[test]
fn the_knob_field_lists_are_the_kernel_types_own() {
    fn expected<T: serde::de::DeserializeOwned + std::fmt::Debug>(knob: &str) -> String {
        busbar_contract::yaml::from_str::<T>("zz: 1")
            .expect_err(knob)
            .to_string()
    }
    assert!(expected::<crate::config::sets::BreakerCfg>("breaker")
        .contains("expected one of `base_cooldown_secs`, `max_cooldown_secs`, `trip`"));
    assert!(expected::<crate::config::sets::AffinityCfg>("affinity")
        .contains("expected `mode` or `header_name`"));
    assert!(expected::<crate::config::PlaneFeesCfg>("fees")
        .contains("expected `per_request` or `per_session`"));
}

#[test]
fn the_reserved_name_refusal_is_the_coded_generic_sentence() {
    use busbar_contract::diagnostic::CONFIG_RESERVED_NAME;
    use busbar_contract::section::{reserved_name, reserved_name_refusal};
    for (section, noun, name) in [("pools", "pool", "hooks"), ("tools", "tool", "breaker")] {
        let coded = reserved_name(noun, name, section);
        assert_eq!(coded.code(), CONFIG_RESERVED_NAME.code);
        assert_eq!(
            coded.detail(),
            format!("a {noun} may not be named `{name}` (reserved in `{section}:`)")
        );
        assert_eq!(
            reserved_name_refusal(section, noun, name),
            coded.to_string()
        );
    }
}
