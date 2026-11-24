// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::test_hooks::member_sets::{bind, Described};
use busbar_contract::member_set::MemberSetWords;

/// A plane declaring scope kind `pool`, as the llm plane's image does (test code may spell its words):
/// root term `pools`, its member sets directly in its block.
const POOLS_PLANE: Described = Described {
    key: "llm",
    fallback: true,
    root_term: "pools",
    words: MemberSetWords {
        set: "pool",
        sets: "pools",
        member: "model",
        members: "models",
    },
    scope_kinds: &["pool"],
    member_paths: &["/models/*"],
    member_set_paths: &["/*"],
};

/// The proof plane: root term `fleet`, its member sets at `/convoys/*`, scope kind `convoy`.
const FLEET_PLANE: Described = Described {
    key: "fleet",
    fallback: false,
    root_term: "fleet",
    words: MemberSetWords {
        set: "convoy",
        sets: "convoys",
        member: "truck",
        members: "trucks",
    },
    scope_kinds: &["convoy"],
    member_paths: &["/trucks/*"],
    member_set_paths: &["/convoys/*"],
};

#[test]
fn missing_parent_suggestion_preserves_yaml_group_names() {
    for parent in ["#archive", "team: blue", "first\nsecond", "true"] {
        let child = GroupCfg {
            parent: Some(parent.to_owned()),
            ..GroupCfg::default()
        };
        let groups = BTreeMap::from([("child".to_owned(), child)]);
        let mut errors = Vec::new();
        validate_groups(&groups, &|_| false, &mut errors);
        assert_eq!(errors.len(), 1);
        let (_, suggestion) = errors[0]
            .split_once("Paste this under groups and set its limits:\n\n")
            .expect("missing-parent diagnostic contains a suggestion");
        let mut document = String::from("groups:\n");
        for line in suggestion
            .lines()
            .take_while(|line| line.starts_with("    "))
        {
            document.push_str(line);
            document.push('\n');
        }
        let parsed: BTreeMap<String, BTreeMap<String, GroupCfg>> =
            busbar_contract::yaml::from_str(&document).expect("suggestion parses under groups");
        let suggested = &parsed["groups"];
        assert_eq!(suggested.len(), 1);
        let limits = &suggested[parent].limits;
        assert_eq!(limits.len(), 1);
        assert_eq!(limits[0].metric, LimitMetric::Requests);
        assert_eq!(limits[0].amount, 0);
        assert_eq!(limits[0].per, Some(LimitWindow::Minute));
    }
}

#[test]
fn group_yaml_round_trips_exactly() {
    let src = "\
parent: team-payments
enabled: true
limits:
  - { budget: 1000, per: month }
  - { requests: 500, per: minute }
  - { tokens: 20000000, per: day }
  - { concurrent: 5 }
child_default:
  limits:
    - { budget: 2000, per: month }
";
    let g1: GroupCfg = busbar_contract::yaml::from_str(src).expect("parse group");
    assert!(
        g1.child_default
            .as_ref()
            .is_some_and(|c| c.limits.len() == 1),
        "child_default template parses"
    );

    let out = busbar_contract::yaml::to_string(&g1).expect("serialize group");
    let g2: GroupCfg = busbar_contract::yaml::from_str(&out).expect("re-parse serialized group");
    assert_eq!(
        g1, g2,
        "group must survive a serialize/deserialize round-trip"
    );

    assert!(
        out.contains("budget: 1000"),
        "budget metric key preserved: {out}"
    );
    assert!(out.contains("per: month"), "window preserved: {out}");
    assert!(
        out.contains("concurrent: 5"),
        "windowless concurrent preserved: {out}"
    );
    assert!(
        !out.contains("per: null"),
        "concurrent must not emit a null `per`: {out}"
    );
    assert!(
        out.contains("child_default"),
        "child_default preserved: {out}"
    );
}

#[test]
fn group_without_child_default_omits_it() {
    let g: GroupCfg =
        busbar_contract::yaml::from_str("limits: [ { budget: 10, per: day } ]").unwrap();
    let out = busbar_contract::yaml::to_string(&g).unwrap();
    assert!(
        !out.contains("child_default"),
        "no spurious child_default key: {out}"
    );

    assert_eq!(
        GroupCfg {
            limits: g.limits.clone(),
            ..Default::default()
        },
        g,
        "Default-based construction equals the parsed bare group"
    );
}

#[test]
fn limit_serialize_shape_matches_deserialize() {
    let concurrent: LimitCfg = busbar_contract::yaml::from_str("{ concurrent: 3 }").unwrap();
    assert_eq!(
        busbar_contract::yaml::to_string(&concurrent)
            .unwrap()
            .trim(),
        "concurrent: 3"
    );

    let budget: LimitCfg = busbar_contract::yaml::from_str("{ budget: 5000, per: month }").unwrap();
    let out = busbar_contract::yaml::to_string(&budget).unwrap();
    let back: LimitCfg = busbar_contract::yaml::from_str(&out).unwrap();
    assert_eq!(budget, back);
}

#[test]
fn every_limit_metric_serde_round_trips() {
    fn spelling(m: LimitMetric) -> &'static str {
        match m {
            LimitMetric::Requests => "requests",
            LimitMetric::Unit(_) => "tokens",
            LimitMetric::Budget => "budget",
            LimitMetric::Concurrent => "concurrent",
        }
    }
    let all = [
        LimitMetric::Requests,
        LimitMetric::Unit("tokens"),
        LimitMetric::Budget,
        LimitMetric::Concurrent,
    ];
    for m in all {
        let key = spelling(m);

        assert_eq!(m.as_str(), key, "as_str spelling for {m:?}");

        let src = if m == LimitMetric::Concurrent {
            format!("{{ {key}: 7 }}")
        } else {
            format!("{{ {key}: 7, per: minute }}")
        };
        let parsed: LimitCfg =
            busbar_contract::yaml::from_str(&src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        assert_eq!(parsed.metric, m, "deserialize `{key}` -> variant");

        let out = busbar_contract::yaml::to_string(&parsed).expect("serialize");
        let back: LimitCfg = busbar_contract::yaml::from_str(&out).expect("re-parse");
        assert_eq!(parsed, back, "round-trip for `{key}`");
        assert!(
            out.contains(key),
            "serialized form keeps the metric key `{key}`: {out}"
        );
    }
}

#[test]
fn limit_pool_and_downgrade_to_wire_shape_is_byte_identical_to_pre_generalization() {
    bind(&[POOLS_PLANE]);
    let l: LimitCfg = busbar_contract::yaml::from_str(
        "{ budget: 5000, per: month, pool: frontier, on_exhaust: downgrade, \
             downgrade_to: value }",
    )
    .expect("pool + downgrade_to parse");
    assert_eq!(l.scope, Some(ScopeRef::of("pool", "frontier")));
    assert_eq!(l.downgrade_to, Some(ScopeRef::of("pool", "value")));

    let out = busbar_contract::yaml::to_string(&l).expect("serializes");
    assert!(
        out.contains("pool: frontier"),
        "wire key stays the bare `pool: <name>`, no {{kind, value}} wrapper: {out}"
    );
    assert!(
        out.contains("downgrade_to: value"),
        "wire key stays the bare `downgrade_to: <name>`, no {{kind, value}} wrapper: {out}"
    );
    assert!(
        !out.contains("kind") && !out.contains("value:"),
        "no ScopeRef {{kind, value}} shape may leak onto the wire: {out}"
    );

    let back: LimitCfg = busbar_contract::yaml::from_str(&out).expect("reparses");
    assert_eq!(
        back, l,
        "round-trip must be byte-for-byte behaviorally exact"
    );
}

fn tree() -> BTreeMap<String, GroupCfg> {
    busbar_contract::yaml::from_str(
        "
acme:
  limits: [ { budget: 5000000, per: month } ]
  child_default: { limits: [ { budget: 500, per: month } ] }
engineering:
  parent: acme
  child_default: { limits: [ { budget: 2000, per: month } ] }
accounting:
  parent: acme
isolated:
  limits: [ { requests: 10, per: minute } ]
",
    )
    .expect("tree parses")
}

#[test]
fn resolve_child_default_walks_to_nearest_ancestor() {
    let g = tree();

    assert_eq!(
        resolve_child_default(&g, "engineering").unwrap().limits[0].amount,
        2000
    );

    assert_eq!(
        resolve_child_default(&g, "accounting").unwrap().limits[0].amount,
        500
    );

    assert!(resolve_child_default(&g, "isolated").is_none());

    assert!(resolve_child_default(&g, "nonexistent").is_none());
}

#[test]
fn provision_child_builds_leaf_from_nearest_default() {
    let g = tree();

    let eng = provision_child(&g, "engineering");
    assert_eq!(eng.parent.as_deref(), Some("engineering"));
    assert_eq!(eng.limits.len(), 1);
    assert_eq!(eng.limits[0].metric, LimitMetric::Budget);
    assert_eq!(eng.limits[0].amount, 2000);
    assert!(
        eng.child_default.is_none(),
        "a provisioned leaf is not itself a template source"
    );
    assert!(eng.enabled, "a provisioned leaf is enabled");

    let acct = provision_child(&g, "accounting");
    assert_eq!(acct.parent.as_deref(), Some("accounting"));
    assert_eq!(acct.limits[0].amount, 500);

    let iso = provision_child(&g, "isolated");
    assert_eq!(iso.parent.as_deref(), Some("isolated"));
    assert!(
        iso.limits.is_empty(),
        "inherit-only leaf carries no own limits"
    );

    let unknown = provision_child(&g, "nope");
    assert_eq!(unknown.parent.as_deref(), Some("nope"));
    assert!(unknown.limits.is_empty());
}

#[test]
fn distinct_groups_cannot_share_a_generated_enforcement_identity() {
    bind(&[POOLS_PLANE]);
    let mut groups: BTreeMap<String, GroupCfg> = busbar_contract::yaml::from_str(
        r#"
a:
  limits:
    - { requests: 2, per: day, pool: 'x@day' }
    - { tokens: 9, per: day, pool: 'x@day' }
'a@day#pool:x':
  limits: [{ budget: 4, per: day }]
"#,
    )
    .unwrap();
    let mut errors = Vec::new();
    validate_groups(&groups, &|p| p == "x@day", &mut errors);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("group:a@day#pool:x@day"), "{errors:?}");

    let other = groups.remove("a@day#pool:x").unwrap();
    groups.insert("a@day#pool:other".into(), other);
    errors.clear();
    validate_groups(&groups, &|p| p == "x@day", &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    let cost = crate::cost::CostBasis::resolve_parts(None, 0, &groups);
    let bucket = &cost.group_named("a").unwrap().buckets[0];
    assert_eq!(bucket.bucket_id, "group:a@day#pool:x@day");
    assert_eq!(cost.group_named("a").unwrap().buckets.len(), 1);
}

/// A key of group `group`, reaching every group bucket its chain names.
fn group_key(group: &str) -> busbar_contract::records::VirtualKey {
    busbar_contract::records::VirtualKey {
        id: "k".into(),
        enabled: true,
        group: Some(group.into()),
        ..Default::default()
    }
}

#[test]
fn a_limit_scoped_by_a_declared_kind_parses_validates_and_charges_only_its_set() {
    // The proof plane declares kind `convoy`; core spells no kind, so its limit loads with no
    // core change and its bucket is that convoy's alone.
    bind(&[FLEET_PLANE]);
    let groups: BTreeMap<String, GroupCfg> = busbar_contract::yaml::from_str(
        "haulers:\n  limits:\n    - { requests: 2, per: minute, convoy: north }\n    - { requests: 50, per: hour }\n",
    )
    .expect("a limit scoped by a declared kind parses");
    let limit = &groups["haulers"].limits[0];
    assert_eq!(limit.scope, Some(ScopeRef::of("convoy", "north")));
    let out = busbar_contract::yaml::to_string(limit).expect("serializes");
    assert!(
        out.contains("convoy: north"),
        "the wire key is the scope's own kind: {out}"
    );

    let mut errors = Vec::new();
    validate_groups(&groups, &|set| set == "north", &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    errors.clear();
    validate_groups(&groups, &|set| set == "south", &mut errors);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("`convoy: north`") && errors[0].contains("no such convoy exists"),
        "the refusal is in the plane's words: {errors:?}"
    );
    // Existence is judged under the limit's own kind: a set `north` of a plane declaring another
    // kind is not one a `convoy:` limit can name.
    errors.clear();
    validate_groups_in(
        &groups,
        &|kind, set| kind == "convoy" && set == "north",
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    errors.clear();
    validate_groups_in(
        &groups,
        &|kind, set| kind == "pool" && set == "north",
        &mut errors,
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("`convoy: north`") && errors[0].contains("no such convoy exists"),
        "{errors:?}"
    );

    let cost = crate::cost::CostBasis::resolve_parts(None, 0, &groups);
    let key = group_key("haulers");
    let chain = cost.chain_for(&key).expect("the group resolves");
    let buckets: Vec<_> = chain
        .iter()
        .filter(|bucket| bucket.group_name == Some("haulers"))
        .collect();
    assert_eq!(buckets.len(), 2, "{buckets:?}");
    let scoped = buckets
        .iter()
        .find(|bucket| bucket.scope.is_some())
        .expect("the convoy bucket");
    assert_eq!(scoped.bucket_id, "group:haulers@minute#convoy:north");
    assert!(
        scoped.applies_to("fleet", "north"),
        "a request walked on north charges the north bucket"
    );
    assert!(
        !scoped.applies_to("fleet", "south"),
        "a request walked on south never charges the north bucket"
    );
    let wide = buckets
        .iter()
        .find(|bucket| bucket.scope.is_none())
        .expect("the group-wide bucket");
    assert!(
        wide.applies_to("fleet", "north") && wide.applies_to("fleet", "south"),
        "a group-wide limit charges every request"
    );
}

#[test]
fn an_undeclared_scope_key_is_refused_naming_the_declared_kinds() {
    bind(&[POOLS_PLANE, FLEET_PLANE]);
    let got = match busbar_contract::yaml::from_str::<LimitCfg>(
        "{ requests: 2, per: minute, depot: north }",
    ) {
        Ok(ok) => panic!("an undeclared scope key parsed: {ok:?}"),
        Err(e) => e.to_string(),
    };
    assert!(got.contains("unknown field `depot`"), "{got}");
    assert!(
        got.contains("`pool`") && got.contains("`convoy`"),
        "the refusal lists every declared scope kind: {got}"
    );
}

#[test]
fn a_pool_limit_loads_to_todays_bucket_with_the_pool_plane_bound() {
    bind(&[POOLS_PLANE]);
    let groups: BTreeMap<String, GroupCfg> = busbar_contract::yaml::from_str(
        "team:\n  limits:\n    - { budget: 5000, per: month, pool: frontier, on_exhaust: downgrade, downgrade_to: value }\n",
    )
    .expect("a pool limit parses");
    let limit = &groups["team"].limits[0];
    assert_eq!(limit.scope, Some(ScopeRef::of("pool", "frontier")));
    assert_eq!(limit.downgrade_to, Some(ScopeRef::of("pool", "value")));
    let mut errors = Vec::new();
    validate_groups(
        &groups,
        &|set| set == "frontier" || set == "value",
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    errors.clear();
    validate_groups_in(
        &groups,
        &|kind, set| kind == "pool" && set == "frontier",
        &mut errors,
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("`downgrade_to: value`") && errors[0].contains("no such pool"),
        "downgrade_to names a set of the limit's own kind: {errors:?}"
    );

    let cost = crate::cost::CostBasis::resolve_parts(None, 0, &groups);
    let key = group_key("team");
    let chain = cost.chain_for(&key).expect("the group resolves");
    let bucket = chain
        .iter()
        .find(|bucket| bucket.group_name == Some("team"))
        .expect("the pool bucket");
    assert_eq!(bucket.bucket_id, "group:team@month#pool:frontier");
    assert!(bucket.applies_to("llm", "frontier"));
    assert!(!bucket.applies_to("llm", "value"));
    // An unqualified lane is the fallback plane's (core's own member set table): judged the same.
    assert!(bucket.applies_to("", "frontier"));
}

/// MONEY: two planes each hold a member set named `north` (the pool plane `llm`, the proof plane
/// `fleet`). A limit scoped `convoy: north` is judged under the serving plane's declared kinds, so it
/// checks and charges only requests the convoy plane served on `north`, never the pool plane's
/// `north`; and `pool: north` the other way round. An unqualified lane (and an instance no registry
/// row is) is core's table, judged under the fallback plane's (`llm`) kinds. A group-wide limit
/// charges all.
#[test]
fn a_scoped_limit_charges_only_the_plane_declaring_its_kind_when_two_planes_share_a_set_name() {
    bind(&[POOLS_PLANE, FLEET_PLANE]);
    let groups: BTreeMap<String, GroupCfg> = busbar_contract::yaml::from_str(
        "haulers:\n  limits:\n    - { requests: 2, per: minute, convoy: north }\n    - { requests: 3, per: minute, pool: north }\n    - { requests: 50, per: hour }\n",
    )
    .expect("limits scoped by two declared kinds parse");
    let mut errors = Vec::new();
    validate_groups_in(&groups, &|_, set| set == "north", &mut errors);
    assert!(errors.is_empty(), "{errors:?}");

    let cost = crate::cost::CostBasis::resolve_parts(None, 0, &groups);
    let key = group_key("haulers");
    let chain = cost.chain_for(&key).expect("the group resolves");
    let bucket = |id: &str| {
        chain
            .iter()
            .find(|bucket| bucket.bucket_id == id)
            .unwrap_or_else(|| panic!("bucket {id}"))
    };
    let convoy = bucket("group:haulers@minute#convoy:north");
    let pool = bucket("group:haulers@minute#pool:north");
    assert!(
        convoy.applies_to("fleet", "north"),
        "the convoy plane's north charges the convoy limit"
    );
    assert!(
        !convoy.applies_to("llm", "north"),
        "the pool plane's north never charges the convoy limit"
    );
    assert!(
        !convoy.applies_to("", "north"),
        "an unqualified lane is the fallback (pool) plane's"
    );
    assert!(pool.applies_to("llm", "north") && pool.applies_to("", "north"));
    assert!(
        !pool.applies_to("fleet", "north"),
        "the convoy plane's north never charges the pool limit"
    );
    assert!(
        !convoy.applies_to("elsewhere", "north") && pool.applies_to("elsewhere", "north"),
        "an instance no registry row is, is judged as core's table (the fallback plane's kinds)"
    );
    let wide = chain
        .iter()
        .find(|bucket| bucket.group_name == Some("haulers") && bucket.scope.is_none())
        .expect("the group-wide bucket");
    assert!(wide.applies_to("fleet", "north") && wide.applies_to("llm", "north"));
}
