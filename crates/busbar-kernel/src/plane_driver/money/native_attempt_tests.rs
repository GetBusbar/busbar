// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// Pure factual staging tests. These values are not selected/send authority and do not mint
// PreparedRateAttempt. The composed invocation/Open tests exercise that separate boundary.
use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::Count;
use busbar_plugin_abi::plane::UNIT_COUNT;
use busbar_ports::codec::fallback_usage::{
    AttemptEnd, AttemptUsage, Completeness, Declaration, UsageSource,
};
use busbar_ports::codec::fallback_wire::words::FB_ATTEMPT_USAGE;
use busbar_ports::plane::UsageClass;

use crate::governance::unit_checkpoint::partitions::{
    AttemptPartition, Finality, TargetKind, Transport, UsagePartition, UsageSource as StoredSource,
};

use super::stage_attempt_facts;

fn classes() -> Vec<UsageClass> {
    vec![
        UsageClass {
            class: "tokens.in".into(),
            unit: UNIT_COUNT,
            expected_units: None,
        },
        UsageClass {
            class: "session.work".into(),
            unit: UNIT_COUNT,
            expected_units: None,
        },
    ]
}

fn attempt() -> AttemptPartition {
    AttemptPartition {
        preparation: 3,
        dispatch: Some(2),
        kind: TargetKind::Lane,
        instance: "models".into(),
        selected_set: "models\u{1f}fallback".into(),
        resource: Some("provider-model".into()),
        usage: UsagePartition {
            lane: "models\u{1f}m0".into(),
            provider: Some("provider".into()),
            classes: BTreeMap::new(),
        },
        transport: Transport::Committed,
        finality: Finality::Live,
    }
}

fn report(source: UsageSource, amount: u64) -> AttemptUsage<'static> {
    AttemptUsage {
        attempt: 3,
        class: "tokens.in",
        amount,
        scale: 0,
        source,
    }
}

#[test]
fn corrections_replace_sources_without_lowering_rate_highwater() {
    let classes = classes();
    let attempt_classes = vec!["tokens.in".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = BTreeSet::from([busbar_contract::kept::Text::fixed("tokens.in")]);
    let before = attempt();
    let staged = stage_attempt_facts(
        &before,
        &physical,
        declaration,
        &[
            report(UsageSource::Estimated, 20),
            report(UsageSource::Floor, 10),
            report(UsageSource::Reported, 12),
            report(UsageSource::Reported, 8),
        ],
        None,
    )
    .unwrap();
    let facts = &staged.partition.usage.classes["tokens.in"];
    let selected = facts.selected().unwrap();
    assert_eq!(selected.source, StoredSource::Reported);
    assert_eq!(selected.count, Count::from(8));
    assert_eq!(facts.estimated, Some(Count::from(20)));
    assert_eq!(facts.floor, Some(Count::from(10)));
    assert_eq!(facts.rate_high_water, Count::from(20));
    assert!(before.usage.classes.is_empty());

    let repeated = stage_attempt_facts(
        &staged.partition,
        &physical,
        declaration,
        &[report(UsageSource::Reported, 8)],
        None,
    )
    .unwrap();
    assert_eq!(repeated.partition, staged.partition);
}

#[test]
fn reported_only_correction_preserves_the_previous_peak() {
    let classes = classes();
    let attempt_classes = vec!["tokens.in".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = BTreeSet::from([busbar_contract::kept::Text::fixed("tokens.in")]);
    let peak = stage_attempt_facts(
        &attempt(),
        &physical,
        declaration,
        &[report(UsageSource::Reported, 20)],
        None,
    )
    .unwrap();
    let corrected = stage_attempt_facts(
        &peak.partition,
        &physical,
        declaration,
        &[report(UsageSource::Reported, 8)],
        None,
    )
    .unwrap();
    let facts = &corrected.partition.usage.classes["tokens.in"];
    assert_eq!(facts.reported, Some(Count::from(8)));
    assert_eq!(facts.estimated, None);
    assert_eq!(facts.floor, None);
    assert_eq!(facts.rate_high_water, Count::from(20));
}

#[test]
fn complete_requires_reported_coverage_for_every_physical_class() {
    let mut classes = classes();
    classes.push(UsageClass {
        class: "tokens.out".into(),
        unit: UNIT_COUNT,
        expected_units: None,
    });
    let attempt_classes = vec!["tokens.in".into(), "tokens.out".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = ["tokens.in", "tokens.out"]
        .into_iter()
        .map(Into::into)
        .collect();
    for second in [
        None,
        Some(UsageSource::Floor),
        Some(UsageSource::Estimated),
        Some(UsageSource::Reported),
    ] {
        let mut reports = vec![report(UsageSource::Reported, 7)];
        if let Some(source) = second {
            reports.push(AttemptUsage {
                class: "tokens.out",
                ..report(source, 0)
            });
        }
        let before = attempt();
        let staged = stage_attempt_facts(
            &before,
            &physical,
            declaration,
            &reports,
            Some(AttemptEnd {
                attempt: 3,
                completeness: Completeness::Complete,
            }),
        );
        if second == Some(UsageSource::Reported) {
            assert_eq!(staged.unwrap().partition.finality, Finality::Complete);
        } else {
            assert!(
                staged.is_err(),
                "one reported class cannot complete the other"
            );
        }
        assert_eq!(before, attempt());
    }
}

#[test]
fn stale_attempt_end_cannot_seal_valid_current_usage() {
    let classes = classes();
    let attempt_classes = vec!["tokens.in".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = BTreeSet::from([busbar_contract::kept::Text::fixed("tokens.in")]);
    for completeness in [
        Completeness::Complete,
        Completeness::Partial,
        Completeness::Unknown,
    ] {
        let before = attempt();
        assert!(stage_attempt_facts(
            &before,
            &physical,
            declaration,
            &[report(UsageSource::Reported, 7)],
            Some(AttemptEnd {
                attempt: 2,
                completeness
            })
        )
        .is_err());
        assert_eq!(before, attempt());
    }
}

#[test]
fn explicit_reported_zero_can_complete_without_falling_back_to_floor() {
    let classes = classes();
    let attempt_classes = vec!["tokens.in".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = BTreeSet::from([busbar_contract::kept::Text::fixed("tokens.in")]);
    let staged = stage_attempt_facts(
        &attempt(),
        &physical,
        declaration,
        &[
            report(UsageSource::Floor, 16),
            report(UsageSource::Reported, 0),
        ],
        Some(AttemptEnd {
            attempt: 3,
            completeness: Completeness::Complete,
        }),
    )
    .unwrap();
    let facts = &staged.partition.usage.classes["tokens.in"];
    assert_eq!(facts.selected().unwrap().count, Count::ZERO);
    assert_eq!(facts.selected().unwrap().source, StoredSource::Reported);
    assert_eq!(facts.rate_high_water, Count::from(16));
    assert_eq!(staged.partition.finality, Finality::Complete);
}

#[test]
fn floor_or_estimate_does_not_prove_complete_coverage() {
    let classes = classes();
    let attempt_classes = vec!["tokens.in".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = BTreeSet::from([busbar_contract::kept::Text::fixed("tokens.in")]);
    for source in [UsageSource::Estimated, UsageSource::Floor] {
        let before = attempt();
        assert!(stage_attempt_facts(
            &before,
            &physical,
            declaration,
            &[report(source, 0)],
            Some(AttemptEnd {
                attempt: 3,
                completeness: Completeness::Complete,
            }),
        )
        .is_err());
        assert!(before.usage.classes.is_empty());
        assert_eq!(before.finality, Finality::Live);
    }
}

#[test]
fn wrong_preparation_or_session_class_refuses_the_entire_batch() {
    let classes = classes();
    let attempt_classes = vec!["tokens.in".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = BTreeSet::from([busbar_contract::kept::Text::fixed("tokens.in")]);
    let good = report(UsageSource::Reported, 7);
    for bad in [
        AttemptUsage { attempt: 2, ..good }, // Dispatch ordinal is not preparation ordinal.
        AttemptUsage {
            class: "session.work",
            ..good
        },
        AttemptUsage { scale: 10, ..good },
    ] {
        let before = attempt();
        assert!(stage_attempt_facts(&before, &physical, declaration, &[good, bad], None).is_err());
        assert_eq!(before, attempt());
    }
}

#[test]
fn prepared_no_send_and_sealed_attempts_cannot_accept_usage() {
    let classes = classes();
    let attempt_classes = vec!["tokens.in".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = BTreeSet::from([busbar_contract::kept::Text::fixed("tokens.in")]);
    for (transport, finality) in [
        (Transport::Prepared, Finality::Live),
        (Transport::NoSend, Finality::Unknown),
        (Transport::Committed, Finality::Complete),
        (Transport::Committed, Finality::Partial),
        (Transport::Committed, Finality::Unknown),
    ] {
        let mut before = attempt();
        before.transport = transport;
        before.finality = finality;
        let original = before.clone();
        assert!(stage_attempt_facts(
            &before,
            &physical,
            declaration,
            &[report(UsageSource::Reported, 7)],
            None,
        )
        .is_err());
        assert_eq!(before, original);
    }
}

#[test]
fn accepted_fractional_usage_preserves_existing_half_even_rounding_signal() {
    let classes = classes();
    let attempt_classes = vec!["tokens.in".into()];
    let declaration = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes).unwrap();
    let physical = BTreeSet::from([busbar_contract::kept::Text::fixed("tokens.in")]);
    for (amount, expected) in [(25, 2), (35, 4)] {
        let staged = stage_attempt_facts(
            &attempt(),
            &physical,
            declaration,
            &[AttemptUsage {
                amount,
                scale: 7,
                ..report(UsageSource::Reported, 0)
            }],
            None,
        )
        .unwrap();
        assert_eq!(
            staged.partition.usage.classes["tokens.in"].reported,
            Some(Count::from_micros(expected))
        );
        assert!(staged.rounded);
    }
}

#[test]
fn preparation_gaps_are_valid_but_live_or_exhausted_predecessors_are_not() {
    let mut prior = attempt();
    assert!(!super::preparation_follows(7, &[prior.clone()], 4));
    prior.finality = Finality::Partial;
    assert!(super::preparation_follows(7, &[prior.clone()], 5));
    assert!(!super::preparation_follows(7, &[prior.clone()], 3));
    assert!(!super::preparation_follows(7, &[prior.clone()], 8));
    prior.transport = Transport::NoSend;
    prior.dispatch = None;
    prior.finality = Finality::Unknown;
    assert!(super::preparation_follows(7, &[prior], 7));
    assert!(!super::preparation_follows(7, &[], 0));
}

#[test]
fn rate_observation_keeps_peak_and_requires_reported_coverage_including_zero() {
    use crate::governance::unit_checkpoint::partitions::ClassFacts;
    let mut partition = attempt();
    partition.usage.classes.insert(
        "tokens.in".into(),
        ClassFacts {
            reported: Some(Count::from(8)),
            floor: Some(Count::from(16)),
            estimated: Some(Count::from(20)),
            rate_high_water: Count::from(20),
        },
    );
    partition.usage.classes.insert(
        "tokens.zero".into(),
        ClassFacts {
            reported: Some(Count::ZERO),
            ..Default::default()
        },
    );
    partition.usage.classes.insert(
        "tokens.floor".into(),
        ClassFacts {
            floor: Some(Count::from(5)),
            rate_high_water: Count::from(5),
            ..Default::default()
        },
    );
    let classes: Vec<busbar_contract::kept::Text> =
        ["tokens.in", "tokens.zero", "tokens.floor", "tokens.missing"]
            .into_iter()
            .map(Into::into)
            .collect();
    let mut before = attempt();
    before.usage.classes.insert(
        "tokens.in".into(),
        ClassFacts {
            reported: Some(Count::from(8)),
            rate_high_water: Count::from(8),
            ..Default::default()
        },
    );
    let view = super::effective_counts(&classes, &before, &partition);
    // Each class carries the high-water its attempt had already counted before the batch.
    assert_eq!(view.0[0].counted, Count::from(8));
    assert_eq!(view.0[1].counted, Count::ZERO);
    assert_eq!(view.0[2].counted, Count::ZERO);
    assert_eq!(view.0[3].counted, Count::ZERO);
    assert_eq!(view.0[0].quantity, Some(Count::from(20)));
    assert!(view.0[0].authoritative);
    assert_eq!(view.0[1].quantity, Some(Count::ZERO));
    assert!(view.0[1].authoritative);
    assert_eq!(view.0[2].quantity, Some(Count::from(5)));
    assert!(!view.0[2].authoritative);
    assert_eq!(view.0[3].quantity, None);
    assert!(!view.0[3].authoritative);
}

#[test]
fn spill_member_scope_does_not_replace_original_request_pool() {
    let grants = crate::plane_driver::request_admission::MemberGrants::from([
        ("seat\u{1f}p".into(), ["seat\u{1f}a".into()].into()),
        ("seat\u{1f}q".into(), ["seat\u{1f}b".into()].into()),
    ]);
    assert!(super::member_granted(&grants, "seat\u{1f}q", "seat\u{1f}b"));
    assert!(!super::member_granted(
        &grants,
        "seat\u{1f}q",
        "seat\u{1f}a"
    ));
    assert!(!super::member_granted(
        &grants,
        "seat\u{1f}other",
        "seat\u{1f}b"
    ));
}

#[tokio::test]
async fn fallback_partition_set_stays_in_the_request_instance() {
    use crate::host_services::{
        InvocationContext, KernelServices, Nest, NestDone, NestRoute, ServingGeneration,
    };
    use crate::host_units::UnitRecord;
    use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes};
    use busbar_contract::{kinds::codes::KindCode, records::VirtualKey, services::Caller};
    use std::sync::Arc;
    struct NoChildren;
    impl NestRoute for NoChildren {
        fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
            panic!("no children")
        }
    }
    struct Post;
    impl super::super::EndPost for Post {
        fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    }
    let core = Arc::new(KernelServices::new());
    let caller = Caller::for_test(Arc::from("seat"), KindCode::Plane);
    let _lease = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        106,
        &caller,
        UnitRecord {
            principal: Some(Arc::new(VirtualKey {
                id: "fallback-payer".into(),
                enabled: true,
                ..Default::default()
            })),
            depth: 0,
            delegate: None,
        }
    ));
    let generation = Arc::new(ServingGeneration::try_new(core, Arc::new(NoChildren)).unwrap());
    let context = InvocationContext::new(generation, caller, 106).unwrap();
    let routes = RequestRoutes::new("seat", None, None, None).unwrap();
    let request = RequestAllocation::new(
        context,
        Arc::new(crate::cost::CostBasis::resolve_parts(
            None,
            0,
            &Default::default(),
        )),
        100,
    )
    .unwrap()
    .local(&routes)
    .unwrap()
    .begin()
    .unwrap();
    let gov = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = super::super::PlaneMoney::new(gov, Arc::new(Post));
    let admitted = money
        .admit_existing(
            request,
            Arc::from([]),
            super::super::FeeRefund::CallerStatus,
        )
        .unwrap();
    let request_set = super::shared_name(admitted.member_set());
    let fallback = "4:seat:pool:8:fallback";
    let selected = super::partition_set(&admitted, &request_set, fallback);
    assert_eq!(selected.as_str(), format!("seat\u{1f}{fallback}"));
    assert_ne!(selected, request_set);
}
