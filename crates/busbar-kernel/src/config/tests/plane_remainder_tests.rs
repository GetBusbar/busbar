// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::config::*;
use std::collections::HashMap;

fn strip_from_document(
    text: &str,
    observed: &mut Vec<busbar_contract::yaml::Value>,
) -> Result<DeployCfg, busbar_contract::yaml::Error> {
    struct Section<'a>(&'static str, &'static str, &'a mut Lifted);
    impl<'de> DeserializeSeed<'de> for Section<'_> {
        type Value = busbar_contract::yaml::Value;
        fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
            plane_remainder_in(self.0, self.1, "card thing", de, self.2)
        }
    }
    struct Document<'a>(&'a mut Vec<busbar_contract::yaml::Value>);
    impl<'de> Visitor<'de> for Document<'_> {
        type Value = DeployCfg;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("the plane card test document")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut lifted = Lifted::default();
            let mut deploy = crate::config::tests::base_deploy();
            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    "tools" => {
                        let section =
                            map.next_value_seed(Section("tools", "card-plane", &mut lifted))?;
                        self.0.push(section);
                    }
                    // ROOT-TERM-CUT: the 1.5.5 root fee belongs to the plane whose `pools:` block carries it.
                    "pools" => {
                        let section = map.next_value_seed(Section(
                            crate::tests::POOLS,
                            crate::tests::LLM,
                            &mut lifted,
                        ))?;
                        self.0.push(section);
                    }
                    _ => {
                        let _: serde::de::IgnoredAny = map.next_value()?;
                    }
                }
            }
            lifted.install(&mut deploy);
            Ok(deploy)
        }
    }
    busbar_contract::yaml::with_deserializer(text, |d| {
        serde::Deserializer::deserialize_map(d, Document(observed))
    })
}

#[test]
fn a_plane_sections_rate_card_is_lifted_off_before_the_plane_sees_it() {
    let mut observed = Vec::new();
    observed.clear();
    let deploy = strip_from_document(
        "providers: {}\ntools:\n  srv: { url: \"https://x.example/srv\" }\n  \
         rate_card:\n    srv_read: { units: { tool_calls: 3 } }\n",
        &mut observed,
    )
    .expect("a plane section with a card parses");

    let saw = observed.clone();
    assert_eq!(saw.len(), 1, "the plane parsed its section once: {saw:?}");
    let blob = busbar_contract::yaml::to_string(&saw[0]).unwrap();
    assert!(
        !blob.contains("rate_card") && !blob.contains("tool_calls") && blob.contains("srv"),
        "the plane got its own settings and not a byte of its card: {blob}"
    );
    let card = &deploy.plane_rate_cards["card-plane"];
    assert_eq!(
        card["srv_read"].units["tool_calls"].nanos_per_unit(),
        3_000,
        "the card is filed under the plane's registry key, exact"
    );

    let root = resolve(&deploy, &HashMap::new()).expect("resolves");
    let composed = root.rate_card.expect("a plane card present");
    let lane = format!(
        "card-plane{}srv_read",
        busbar_kernel_ledger::cost::PLANE_LANE_SEP
    );
    assert!(composed.contains_key(&lane), "{composed:?}");
    assert!(
        !busbar_kernel_ledger::cost::flat_rate_card_present(
            composed
                .keys()
                .map(|k| busbar_kernel_ledger::cost::split_plane_lane(k).0)
        ),
        "no top-level `rate_card:`: the flat plane stays billing OFF beside another plane's card"
    );
}

#[test]
fn a_plane_sections_fees_are_lifted_off_before_the_plane_sees_them() {
    let mut observed = Vec::new();
    use busbar_kernel_ledger::cost::PlaneFees;
    observed.clear();
    let deploy = strip_from_document(
        "providers: {}\npools:\n  fees: { per_request: 5 }\ntools:\n  \
         srv: { url: \"https://x.example/srv\" }\n  fees: { per_request: 3, per_session: 40 }\n",
        &mut observed,
    )
    .expect("a plane section with fees parses");
    let saw = observed.clone();
    assert_eq!(saw.len(), 2, "each plane parsed its section once: {saw:?}");
    let blob = busbar_contract::yaml::to_string(&saw[1]).unwrap();
    assert!(
        !blob.contains("fees") && !blob.contains("per_request") && blob.contains("srv"),
        "the plane got its own settings and not a byte of its fees: {blob}"
    );
    let llm_fee = PlaneFees {
        per_request: 5,
        per_session: 0,
    };
    let fees = PlaneFees {
        per_request: 3,
        per_session: 40,
    };
    assert_eq!(deploy.plane_fees.get("card-plane"), Some(&fees));
    let root = resolve(&deploy, &HashMap::new()).expect("resolves");
    assert_eq!(root.plane_fees.get("card-plane"), Some(&fees));
    assert_eq!(
        root.plane_fees.get(crate::tests::LLM),
        Some(&llm_fee),
        "the pools plane's fee is untouched"
    );
    assert_eq!(root.rate_card, None, "fees alone switch no card on");

    for bad in ["{ per_call: 1 }", "{ per_request: -1 }", "3"] {
        observed.clear();
        let err = strip_from_document(
            &format!("providers: {{}}\ntools:\n  fees: {bad}\n"),
            &mut observed,
        )
        .expect_err("a malformed `fees` is refused");
        assert!(err.to_string().contains("tools.fees"), "{bad}: {err}");
        assert!(
            observed.is_empty(),
            "the refused section never reached the plane"
        );
    }
}

/// E:131 (MONEY). An admin config apply's body is read by the apply's own reader
/// (`deploy_from_deserializer` over the JSON `config`, under the read's grammar admitting two plane
/// instances), resolved, and priced as the applied generation's App prices it
/// (`CostBasis::resolve_parts(..).with_plane_fees(..)`). A body moving one plane's `fees:` moves that
/// plane's fee and nothing else: the other plane's fees and the flat fee stay, the card's changed
/// fields name that plane alone, and the plane's own section never carries its fees. ROOT-TERM-CUT:
/// the 1.5.5 flat fee belongs to the plane under `pools:` (`pools.fees.per_request`), one plane fee among them.
#[test]
fn config_apply_accepts_a_plane_section_and_moves_that_planes_own_fee() {
    use crate::config::grammar::{Item, ItemKind, Standing};
    use busbar_contract::yaml::ValueExt as _;
    use busbar_kernel_ledger::cost::PlaneFees;
    const MOVED: &str = "fee-plane";
    const KEPT: &str = "other-plane";
    const FLAT: i64 = 5;
    let grammar = Grammar::new(Default::default(), Default::default(), Vec::new())
        .with_items(
            [MOVED, KEPT, crate::tests::LLM]
                .iter()
                .map(|name| Item {
                    kind: ItemKind::Section,
                    name: (*name).to_owned(),
                    module: format!("module-{name}"),
                    image: "linked".to_owned(),
                    standing: Standing::Counts,
                })
                .collect(),
        )
        .with_section_keys([(crate::tests::POOLS.to_owned(), crate::tests::LLM.to_owned())]);
    let applied = |moved_fee: i64| {
        let body = busbar_contract::json::json!({
            "providers": {},
            (crate::tests::POOLS): {"fees": {"per_request": FLAT}},
            (MOVED): {"srv": {"url": "https://x.example/srv"}, "fees": {"per_request": moved_fee}},
            (KEPT): {
                "peer": {"url": "https://y.example/peer"},
                "fees": {"per_request": 2, "per_session": 11}
            },
        });
        let deploy = deploy_from_deserializer(&body, &grammar)
            .unwrap_or_else(|e| panic!("the apply body carrying plane sections parses: {e}"));
        let cfg = resolve(&deploy, &HashMap::new()).expect("the applied document resolves");
        // No flat fee is left to hand the card: every fee is a plane's.
        let cost = crate::cost::CostBasis::resolve_parts(cfg.rate_card.as_ref(), 0, &cfg.groups)
            .with_plane_fees(&cfg.plane_fees);
        (deploy, cfg, cost)
    };
    let (_, running, running_cost) = applied(3);
    let (deploy, next, next_cost) = applied(7);

    for (plane, section) in &deploy.instance_sections {
        assert!(
            section.get("fees").is_none(),
            "{plane}: the plane's own section never carries its fees: {section:?}"
        );
    }
    assert_eq!(
        next.plane_fees.get(MOVED),
        Some(&PlaneFees {
            per_request: 7,
            per_session: 0
        })
    );
    assert_eq!(
        next.plane_fees.get(KEPT),
        Some(&PlaneFees {
            per_request: 2,
            per_session: 11
        })
    );
    assert_eq!(
        running_cost.request_fee_on(MOVED, busbar_kernel_ledger::cost::FeeUnits::REQUEST),
        3
    );
    assert_eq!(
        next_cost.request_fee_on(MOVED, busbar_kernel_ledger::cost::FeeUnits::REQUEST),
        7,
        "the applied App charges the plane its own applied fee"
    );
    for cost in [&running_cost, &next_cost] {
        assert_eq!(
            cost.request_fee_on(KEPT, busbar_kernel_ledger::cost::FeeUnits::REQUEST),
            2,
            "no other plane's fee moves"
        );
        assert_eq!(
            cost.request_fee_on(
                crate::tests::LLM,
                busbar_kernel_ledger::cost::FeeUnits::REQUEST
            ),
            FLAT,
            "the pools plane's (the 1.5.5 flat) fee does not move"
        );
    }
    assert_eq!(
        crate::config::rate_card::RateCardFields::of_root(&running)
            .differing_fields(&crate::config::rate_card::RateCardFields::of_root(&next)),
        [format!("planes.{MOVED}.fees")],
        "the apply's card change names that plane's fees alone"
    );
}

#[test]
fn a_plane_entry_named_after_a_reserved_key_is_refused_at_its_position() {
    // `pools` is core's in the tools block because the tools plane declares its member sets at
    // `/pools/*` (core spells no set key of its own): bind that declaration, as the deal tests do.
    crate::test_hooks::member_sets::bind(&[crate::test_hooks::member_sets::Described {
        key: "card-plane",
        fallback: false,
        root_term: "tools",
        words: busbar_contract::member_set::MemberSetWords::CORE,
        scope_kinds: &[],
        member_paths: &[],
        member_set_paths: &["/pools/*"],
    }]);
    let mut observed = Vec::new();
    use busbar_contract::section::reserved_name_refusal;
    let head = "providers: {}\ntools:\n  srv: { url: \"https://x.example/srv\" }\n";
    for key in [
        "breaker",
        "on_exhausted",
        "gates",
        "affinity",
        "tier",
        "repeatable",
        "work",
        "pools",
        "hooks",
        "upstream_credentials",
        "fees",
        "rate_card",
    ] {
        observed.clear();
        let err = strip_from_document(
            &format!("{head}  {key}:\n    url: \"https://y.example/\"\n"),
            &mut observed,
        )
        .expect_err(key);
        assert_eq!(
            err.to_string(),
            format!(
                "tools.{key}: {} at line 5 column 5",
                reserved_name_refusal("tools", "card thing", key)
            )
        );
        assert!(
            observed.is_empty(),
            "the refused section never reached the plane"
        );
    }
    observed.clear();
    strip_from_document(
        &format!(
            "{head}  hooks: [h]\n  upstream_credentials: own\n  tier: big\n  gates: [g]\n  \
         repeatable: [read]\n  breaker: {{ base_cooldown_secs: 3 }}\n  on_exhausted: reject\n  \
         affinity: {{ header_name: x-s }}\n  work: {{ max_live: 2, retain_s: 3 }}\n  \
         fees: {{ per_request: 1 }}\n  pools:\n    p1: {{ members: [srv] }}\n"
        ),
        &mut observed,
    )
    .expect("every reserved knob, well-shaped, loads");
    let saw = busbar_contract::yaml::to_string(&observed[0]).unwrap();
    assert!(saw.contains("srv") && !saw.contains("fees"), "{saw}");
}

/// BUSBAR-3118 names "a negative per-request fee" among its causes (docs/errors/1.6/BUSBAR-3118.md):
/// a plane section's negative fee is refused with that code, naming the fee and its page, before
/// the plane sees its section.
#[test]
fn a_negative_plane_fee_is_refused_as_busbar_3118() {
    for (fees, name) in [
        ("{ per_request: -1 }", "per_request"),
        ("{ per_session: -5 }", "per_session"),
    ] {
        let mut observed = Vec::new();
        let err = strip_from_document(
            &format!("providers: {{}}\ntools:\n  fees: {fees}\n"),
            &mut observed,
        )
        .expect_err("a negative fee is refused")
        .to_string();
        assert!(err.contains("BUSBAR-3118"), "{fees}: coded 3118: {err}");
        assert!(
            err.contains("https://getbusbar.com/docs/1.6/errors/BUSBAR-3118"),
            "{fees}: links the 3118 page: {err}"
        );
        assert!(
            err.contains(&format!("tools.fees.{name}")) && err.contains("never negative"),
            "{fees}: names the fee and the rule: {err}"
        );
        assert!(
            observed.is_empty(),
            "the refused section never reached the plane"
        );
    }
}
