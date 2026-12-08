// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE ROOT TERM PER PLANE (ARCH-PLAN D1, D1a, D1b; ARCH-DECISIONS §1; DESIGN-REVIEW M5). At boot each
//! plane states one root config term and core hands that block to the plane. Core owns exactly the
//! words of ONE list, `busbar_contract::section::PLANE_RESERVED_WORDS`, which equals the two tables of
//! `docs/configuration.md`: each is taken off the plane's bag into core's lifted view. Every other key
//! reaches the plane unchanged and in order, and core reads none of them. Core's own document names no
//! plane key: no `models`, `pools`, `rate_card` or `per_request_fee` section of its own, and no
//! plane-only limit. `providers_file` stays core's: it names the connection library's document (D2),
//! which the upgrade writes. `limits.request_body_max_bytes` stays core's inbound body cap (security).
//! The `issuer` root is OAUTH-CORE's (`no_core_oauth_root.rs`).

use super::*;
use crate::config::grammar::{Item, ItemKind, Standing};
use busbar_contract::section::PLANE_RESERVED_WORDS;
use busbar_contract::yaml::{MappingExt as _, ValueExt as _};

/// A grammar whose admitted planes state `terms` as their root terms.
fn grammar(terms: &[&str]) -> Grammar {
    Grammar::new(Default::default(), Default::default(), Vec::new()).with_items(
        terms
            .iter()
            .map(|term| Item {
                kind: ItemKind::Section,
                name: (*term).to_owned(),
                module: format!("stub-{term}"),
                image: "linked".to_owned(),
                standing: Standing::Counts,
            })
            .collect(),
    )
}

fn yaml(text: &str) -> busbar_contract::yaml::Value {
    busbar_contract::yaml::from_str(text).expect("test yaml")
}

fn indented(block: &str) -> String {
    block.lines().map(|line| format!("  {line}\n")).collect()
}

/// The keys of a mapping, in order.
fn keys(value: &busbar_contract::yaml::Value) -> Vec<String> {
    value
        .as_mapping()
        .expect("a mapping")
        .keys()
        .map(|key| key.as_str().expect("a text key").to_owned())
        .collect()
}

/// The backticked names in the first column of the markdown table under `heading`.
fn documented_words(doc: &str, heading: &str) -> Vec<String> {
    let mut lines = doc
        .lines()
        .skip_while(|line| line.trim() != heading)
        .skip(1);
    let mut words = Vec::new();
    let mut in_table = false;
    for line in lines.by_ref() {
        let line = line.trim();
        if let Some(row) = line.strip_prefix('|') {
            in_table = true;
            let cell = row.split('|').next().unwrap_or("").trim();
            if let Some(word) = cell.strip_prefix('`').and_then(|c| c.strip_suffix('`')) {
                words.push(word.to_owned());
            }
        } else if in_table {
            break;
        }
    }
    assert!(!words.is_empty(), "no table under `{heading}`");
    words
}

/// The words core lifted off `term`'s block into its own view.
fn lifted(deploy: &DeployCfg, term: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    if deploy.plane_rate_cards.contains_key(term) {
        out.push("rate_card");
    }
    if deploy.plane_fees.contains_key(term) {
        out.push("fees");
    }
    if deploy.plane_expected_units.contains_key(term) {
        out.push("expected_units");
    }
    if deploy.plane_routes.contains_key(term) {
        out.push("routes");
    }
    if deploy.plane_insecure_transport.contains_key(term) {
        out.push("insecure_transport");
    }
    if let Some(words) = deploy.plane_reserved.get(term) {
        for word in crate::config::prepass::section_core_words(term) {
            if words.get(word).is_some() {
                out.push(word);
            }
        }
    }
    out
}

/// The plane's own keys, including words core used to read itself (`models`, `limits`,
/// `canonical_uri`).
const PLANE_KEYS: &str = "\
greeting: hi
models:
  m1: { provider: p1, weight: 3 }
canonical_uri: https://plane.example
limits:
  default_max_tokens: 8
  reasoning_effort_budgets: { low: 1 }
nested:
  list: [1, two, { three: 3 }]
  deep: { a: { b: { c: d } } }
";

/// Every top-level reserved word, each in a shape core accepts. The pool and member settings
/// (`breaker`, `on_exhausted`, `affinity`, `gates`, `tier`, `repeatable`, `timeout`) ride inside
/// `pools` and the registrations, which core consumes with them.
const RESERVED_BLOCK: &str = "\
hooks: [h]
upstream_credentials: own
routes: { '1': { auth_instances: [a] } }
pools: { p: { members: [m1], breaker: { trip: 3 }, gates: [g] } }
work: { max_live: 4, retain_s: 60 }
rate_card: { srv: { units: { calls: 3 } } }
fees: { per_request: 3 }
expected_units: { calls: 2 }
insecure_transport: { accept: plaintext, reason: lab }
";

/// Core's top-level words in every plane block. The member-set key (`pools` in [`RESERVED_BLOCK`]) is
/// no word of these: it is core's in a block because that block's plane declared it ([`DECLARED_SET_KEY`]).
const TOP_LEVEL_RESERVED: [&str; 8] = [
    "hooks",
    "upstream_credentials",
    "routes",
    "work",
    "rate_card",
    "fees",
    "expected_units",
    "insecure_transport",
];

/// The member-set key the test plane `xyz` declares (`D_GROUP_PATH` `/pools/*`), spelled by the test.
const DECLARED_SET_KEY: &str = "pools";

/// Bind the plane `xyz` as declaring its member sets under [`DECLARED_SET_KEY`].
fn bind_xyz() {
    crate::test_hooks::member_sets::bind(&[crate::test_hooks::member_sets::Described {
        key: "xyz",
        fallback: false,
        root_term: "xyz",
        words: busbar_contract::member_set::MemberSetWords::CORE,
        scope_kinds: &[],
        member_paths: &[],
        member_set_paths: &["/pools/*"],
    }]);
}

#[test]
fn the_reserved_word_list_is_the_documented_tables() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/configuration.md"
    ))
    .expect("docs/configuration.md");
    let mut documented = documented_words(&doc, "### Reserved at the top of every plane section");
    documented.extend(documented_words(&doc, "### Reserved settings Busbar owns"));
    assert_eq!(
        PLANE_RESERVED_WORDS,
        documented.iter().map(String::as_str).collect::<Vec<_>>(),
        "the one reserved-word list and the documented tables must be the same words"
    );
    for word in TOP_LEVEL_RESERVED {
        assert!(PLANE_RESERVED_WORDS.contains(&word), "{word}");
    }
}

#[test]
fn every_unreserved_key_reaches_the_plane_unchanged_and_in_order() {
    bind_xyz();
    // Reserved words interleaved with the plane's own keys: the order of the plane's keys survives.
    let mut plane_entries = Vec::<String>::new();
    for line in PLANE_KEYS.lines() {
        match plane_entries.last_mut() {
            Some(entry) if line.starts_with(' ') => entry.push_str(&format!("{line}\n")),
            _ => plane_entries.push(format!("{line}\n")),
        }
    }
    let mut reserved = RESERVED_BLOCK.lines();
    let mut block = String::new();
    for entry in &plane_entries {
        if let Some(word) = reserved.next() {
            block.push_str(&format!("{word}\n"));
        }
        block.push_str(entry);
    }
    for word in reserved {
        block.push_str(&format!("{word}\n"));
    }
    let text = format!("xyz:\n{}", indented(&block));
    let deploy = deploy_from_yaml_str(&text, &grammar(&["xyz"]))
        .expect("a block under a declared root term parses");
    let bag = deploy
        .door_sections()
        .remove("xyz")
        .expect("the plane receives its block");
    assert_eq!(bag, yaml(PLANE_KEYS), "the plane's keys reach it unchanged");
    assert_eq!(keys(&bag), keys(&yaml(PLANE_KEYS)), "and in order");
    for word in PLANE_RESERVED_WORDS {
        assert!(
            bag.get(*word).is_none(),
            "core's `{word}` never reaches the plane's bag"
        );
    }
    let lifted = lifted(&deploy, "xyz");
    for word in TOP_LEVEL_RESERVED {
        assert!(
            lifted.contains(&word),
            "core's `{word}` is in core's lifted view: {lifted:?}"
        );
    }
    assert!(
        bag.get(DECLARED_SET_KEY).is_none() && lifted.contains(&DECLARED_SET_KEY),
        "the set key the plane declared is core's: lifted off its bag into core's view: {lifted:?}"
    );
    // Core reads no other key: not even the audience a plane's block used to carry (D6). The only
    // audience reader, `recognizer::plane_audiences`, takes the settled `routes.<id>.audience` map and
    // no plane block, so `canonical_uri` in the bag (asserted above to reach the plane untouched)
    // yields no audience: with no route audience written there is none.
    let resolved =
        crate::config::min3::parse_min3(&deploy).expect("the lifted plane settings parse");
    assert!(
        recognizer::plane_audiences(&resolved.route_audiences, |_| true).is_empty(),
        "core read `canonical_uri` out of the plane's block"
    );
}

#[test]
fn the_term_pools_receives_its_plane_keys_with_models_and_limits() {
    // D1a/D1b: a plane states `pools`; `models` and its limits are keys inside that block.
    let block = format!("{PLANE_KEYS}main:\n  members: [m1]\n");
    let text = format!("pools:\n{}", indented(&block));
    let deploy = deploy_from_yaml_str(&text, &grammar(&["pools"]))
        .expect("`pools:` under a plane that states it parses as that plane's block");
    assert_eq!(deploy.door_sections().get("pools"), Some(&yaml(&block)));
}

#[test]
fn the_core_document_names_no_plane_key() {
    for key in [
        "models",
        "pools",
        "rate_card",
        "per_request_fee",
        "mcp",
        "tools",
        "agents",
        "streams",
        "decisions",
    ] {
        assert!(
            !recognizer::is_core_key(key),
            "`{key}` is a plane's root term or a key inside one, never a core section"
        );
    }
    let limits = grammar_fields::struct_keys(<LimitsCfg as serde::Deserialize>::deserialize);
    assert!(!limits.is_empty(), "the probe reads the `limits:` keys");
    for key in ["default_max_tokens", "reasoning_effort_budgets"] {
        assert!(
            !limits.contains(&key),
            "`limits.{key}` belongs inside the plane's own block"
        );
    }
}

/// A plane stating dialects, as its admitted image states them: `member_paths` is its
/// D_UPSTREAM_PATH, `group_paths` its D_GROUP_PATH.
fn provider_plane(
    instance: &str,
    member_paths: &[&str],
    group_paths: &[&str],
) -> crate::plane_driver::provider_catalog::ProviderPlane {
    crate::plane_driver::provider_catalog::ProviderPlane {
        instance: instance.to_owned(),
        image: format!("stub-{instance}"),
        protocols: ["wire-a".to_owned()].into(),
        schema: r#"{"type":"object","properties":{},"additionalProperties":false}"#.into(),
        member_paths: member_paths.iter().map(|p| (*p).to_owned()).collect(),
        group_paths: group_paths.iter().map(|p| (*p).to_owned()).collect(),
        words: busbar_contract::member_set::MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "model",
            members: "models",
        },
        want_keys: vec!["context_max".into()],
        settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
        caller_carriers: Vec::new(),
    }
}

#[test]
fn a_planes_own_members_feed_its_catalog_alone() {
    // ROOT-TERM-CUT G4 (CM-1): a plane that states dialects keeps its members where it declares
    // them in its own block; core reads each with its member grammar, and its groups with its
    // group grammar, and serves them on that plane only. No core section names them.
    let grammar = grammar(&["dec", "other"]);
    let definitions = crate::config::providers::catalog_from_str(
        "p:\n  protocol: wire-a\n  base_url: https://upstream.example/api\n",
        &grammar,
    )
    .expect("catalog core grammar");
    let deploy = deploy_from_yaml_str(
        "providers:\n  p:\n    api_key: {module: fixture-secret, settings: {slot: lane-key}}\n\
         dec:\n  models:\n    m1: { provider: p, upstream_model: wire-1, max_requests: 3 }\n    \
         m2: { provider: p }\n  pools:\n    both:\n      members: [m1, {name: m2, weight: 4}]\n\
         other: {}\n",
        &grammar,
    )
    .expect("a plane block with its own members parses");
    let planes = [
        provider_plane("dec", &["/models/*"], &["/pools/*"]),
        provider_plane("other", &[], &[]),
    ];
    let resolved = resolve_with_provider_planes(&deploy, &definitions, &planes)
        .unwrap_or_else(|errors| panic!("{errors:?}"));
    let plan = &resolved.catalogs["dec"];
    let direct = plan
        .select("m1")
        .expect("the plane's own member routes on it");
    let target = plan.target(direct, "dec\u{1f}m1").expect("its target");
    assert_eq!(
        (&*target.wire_name, &*target.protocol),
        ("wire-1", "wire-a")
    );
    assert_eq!(target.max_requests, 3, "core's member key is the member's");
    let both = plan
        .select("both")
        .expect("the plane's own group routes on it");
    assert!(plan.target(both, "dec\u{1f}m1").is_some());
    assert!(plan.target(both, "dec\u{1f}m2").is_some());
    let other = &resolved.catalogs["other"];
    assert!(
        other.select("m1").is_none() && other.select("both").is_none(),
        "another plane speaking the same dialect never serves this plane's members"
    );
}

#[test]
fn a_planes_own_member_naming_a_dialect_it_does_not_state_is_refused() {
    let grammar = grammar(&["dec"]);
    let definitions = crate::config::providers::catalog_from_str(
        "p:\n  protocol: wire-z\n  base_url: https://upstream.example/api\n",
        &grammar,
    )
    .expect("catalog core grammar");
    let deploy = deploy_from_yaml_str(
        "providers:\n  p:\n    api_key: {module: fixture-secret, settings: {slot: lane-key}}\n\
         dec:\n  models:\n    m1: { provider: p }\n",
        &grammar,
    )
    .expect("parses");
    let errors = resolve_with_provider_planes(
        &deploy,
        &definitions,
        &[provider_plane("dec", &["/models/*"], &[])],
    )
    .err()
    .expect("a member whose dialect its plane does not state is refused")
    .join("\n");
    assert!(
        errors.contains("dec.models.m1"),
        "the refusal names the member: {errors}"
    );
}

#[test]
fn a_word_tier_is_a_label_and_never_a_refusal() {
    // ROOT-TERM-CUT G5: docs/configuration.md defines a member's `tier` as the operator's label,
    // given to hooks and inert for the walk (the 1.5.5 meaning, which 1.5.5 wrote as a word). An
    // unsigned integer tier is also the member's walk rung; a word is none.
    use crate::plane_driver::request_admission::declared_groups;
    let block = yaml(
        "pools:\n  g:\n    members: [{name: a, tier: large}, {name: b, tier: small}, c]\n  \
         h:\n    members: [{name: a, tier: 2}, {name: b, tier: overflow}]\n",
    );
    let groups = declared_groups(&block, &["/pools/*"], &[])
        .unwrap_or_else(|why| panic!("a word tier is a label, so the group reads: {why}"));
    assert_eq!(groups["g"].member_set.members, ["a", "b", "c"]);
    assert_eq!(
        groups["g"].tiers,
        [0, 1, 2],
        "no rung written: the written order"
    );
    assert_eq!(
        groups["h"].tiers,
        [2, 0],
        "an integer tier is the member's rung; a word is none"
    );
}

/// Aikido 1074606979 (#106), on the path boot and every apply take: a section's
/// `upstream_credentials` default is core's word, lifted off the plane's bag and judged at resolve.
/// A word that names no mode (a typo of `connection`) is refused, never read as `own`. On a plane
/// whose catalog serves no member (the agents and tools planes state no member path) any mode but
/// `own` would be honoured by nothing, so it is refused: a caller's busbar key is never forwarded
/// to a third-party agent. On a plane whose catalog serves members, `passthrough` is a feature.
#[test]
fn section_upstream_credentials_default_is_judged_at_resolve() {
    const KEY: &str = "upstream_credentials";
    let planes = [
        provider_plane("agents", &[], &[]),
        provider_plane("tools", &[], &[]),
        provider_plane("dec", &["/models/*"], &[]),
    ];
    let resolve = |section: &str, mode: &str| {
        let deploy = deploy_from_yaml_str(
            &format!("{section}:\n  {KEY}: {mode}\n"),
            &grammar(&["agents", "tools", "dec"]),
        )
        .expect("a section default is lifted off the plane's bag, never refused by the read");
        resolve_quietly_with_provider_planes(&deploy, &std::collections::HashMap::new(), &planes)
            .map(drop)
            .map_err(|errors| errors.join("\n"))
    };
    let refused = |section: &str, mode: &str| {
        resolve(section, mode)
            .err()
            .unwrap_or_else(|| panic!("`{section}.{KEY}: {mode}` must be refused"))
    };

    for section in ["agents", "tools"] {
        for typo in ["conection", "borrowed"] {
            let errors = refused(section, typo);
            assert!(
                errors.contains(&format!(
                    "`{section}.{KEY}` must be `own`, `passthrough` or `connection`"
                )),
                "a section default that names no mode is refused: {errors}"
            );
        }
        // SEC-01: `passthrough` is refused for what it would send (the caller's busbar credential to a
        // third-party upstream), naming the place and the remedy.
        let errors = refused(section, "passthrough");
        assert!(
            errors.contains(&format!(
                "`{section}.{KEY}: passthrough` would send the caller's credential to this plane's upstream"
            )) && errors.contains("Use `own`"),
            "on a plane no catalog serves, `passthrough` is refused with the remedy: {errors}"
        );
        let errors = refused(section, "connection");
        assert!(
            errors.contains(&format!("`{section}.{KEY}`"))
                && errors.contains("honoured by nothing"),
            "on a plane no catalog serves, a `connection` default is refused: {errors}"
        );
        resolve(section, "own")
            .unwrap_or_else(|errors| panic!("`{section}.{KEY}: own` is accepted: {errors}"));
    }

    let errors = refused("dec", "conection");
    assert!(
        errors.contains(&format!(
            "the reserved `dec.{KEY}:` all-dec default must be `own` or `passthrough`: \
             unknown variant `conection`, expected `own` or `passthrough`"
        )),
        "a catalog plane's unknown default is refused by its catalog: {errors}"
    );
    assert!(
        !errors.contains("honoured by nothing"),
        "a catalog plane's default is the catalog's to judge: {errors}"
    );
    for mode in ["own", "passthrough"] {
        resolve("dec", mode).unwrap_or_else(|errors| {
            panic!(
                "`dec.{KEY}: {mode}` is accepted on a plane whose catalog serves members: {errors}"
            )
        });
    }
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

/// `usage_observations` is parsed and then unused, so a setting that is accepted and does nothing
/// is refused at load (RULE PM-DECIDES-1124 item 12). The key name stays reserved.
#[test]
fn usage_observations_in_a_plane_block_is_refused_at_load_with_its_remedy() {
    bind_xyz();
    let text = "xyz:\n  greeting: hi\n  usage_observations:\n    m1: { accounting_namespace: ns, \
                classes: [calls], reserve_nanos: 1 }\n";
    let error = deploy_from_yaml_str(text, &grammar(&["xyz"]))
        .expect_err("a config that sets usage_observations is refused")
        .to_string();
    assert!(error.contains("BUSBAR-3171"), "{error}");
    assert!(error.contains("xyz.usage_observations"), "{error}");
    assert!(error.contains("not supported in 1.6.0"), "{error}");
    assert!(
        error.contains("remove the key; usage is recorded by the ordinary metering path"),
        "{error}"
    );
    assert!(
        PLANE_RESERVED_WORDS.contains(&"usage_observations"),
        "the key name stays reserved so it is never mistaken for a member set"
    );
    deploy_from_yaml_str("xyz:\n  greeting: hi\n", &grammar(&["xyz"]))
        .expect("the same block without the key loads");
}

/// THREAT_MODEL T6: `expected_units` has no default. A plane block that does not set it lifts no
/// expectation, so the plane opens with none and its requests reserve nothing; one that sets it
/// lifts exactly what it wrote.
#[test]
fn a_plane_block_without_expected_units_lifts_no_expectation() {
    bind_xyz();
    let without = deploy_from_yaml_str("xyz:\n  greeting: hi\n", &grammar(&["xyz"]))
        .expect("a block without the key loads");
    assert!(
        without.plane_expected_units.is_empty(),
        "no expectation is assumed: {:?}",
        without.plane_expected_units
    );
    let with = deploy_from_yaml_str(
        "xyz:\n  greeting: hi\n  expected_units: { calls: 2 }\n",
        &grammar(&["xyz"]),
    )
    .expect("a block with the key loads");
    assert_eq!(
        with.plane_expected_units
            .get("xyz")
            .and_then(|expected| expected.get("calls"))
            .copied(),
        Some(2.0),
        "the operator's expectation, as written"
    );
}
