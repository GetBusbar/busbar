// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 2B-UNITS U2 at the ledger: every count is an entry under its unit's NAME, the first named
//! count cap's included, so the record never depends on the order a bucket lists its caps. Made-up
//! unit names only.

use super::*;

const WIDGETS: &str = "bfleet_widget_points";
const GADGETS: &str = "bfleet_gadget_points";
const BUCKET: &str = "group:bf-named@day";

/// A count cap of `cap` on the unit `count`, beside `units`.
fn counting<'a>(count: &'static str, cap: u128, units: &'a [(&'static str, u128)]) -> Capped<'a> {
    Capped {
        caps: Caps {
            requests: None,
            tokens_micros: Some(cap),
            spend: None,
        },
        count,
        units,
    }
}

/// An ask of exactly `count` of the count figure and `units` of each further unit.
fn exactly(count: u128, units: &[u128]) -> Ask {
    let figures = Figures {
        tokens_micros: count,
        units: units.iter().copied().collect(),
        ..Figures::default()
    };
    Ask {
        need: figures.clone(),
        want: figures,
    }
}

/// The record's stored bytes on `(bucket, window)`.
async fn stored(store: &FleetCapStore, bucket: &str, window: u64) -> Vec<u8> {
    store
        .read(&address(bucket, window))
        .await
        .unwrap()
        .0
        .map(|bytes| bytes.expose(&crate::seal::lend()).clone())
        .expect("the record exists")
}

#[tokio::test]
async fn an_exhausted_claim_names_its_own_unit() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    let gadgets = [(GADGETS, 10)];
    let capped = counting(WIDGETS, 10, &gadgets);
    let (claimed, _) = store
        .claim_named(BUCKET, 1, capped, &exactly(10, &[0]), &Figures::default())
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(exactly(10, &[0]).want));
    assert_eq!(
        store
            .claim_named(BUCKET, 1, capped, &exactly(1, &[0]), &Figures::default())
            .await
            .unwrap()
            .0,
        Claimed::Exhausted(WIDGETS),
        "the count cap is refused under its unit's name, never as `tokens`"
    );
    let (claimed, _) = store
        .claim_named(BUCKET, 1, capped, &exactly(0, &[10]), &Figures::default())
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(exactly(0, &[10]).want));
    assert_eq!(
        store
            .claim_named(BUCKET, 1, capped, &exactly(0, &[1]), &Figures::default())
            .await
            .unwrap()
            .0,
        Claimed::Exhausted(GADGETS)
    );
}

/// The ledger's half of `a_reordered_unit_cap_list_never_grants_past_either_cap`: written under
/// (widgets, gadgets), claimed under (gadgets, widgets). Each unit keeps its own entry: widgets
/// stays spent, gadgets continues from its own figure.
#[tokio::test]
async fn a_reordered_cap_list_reads_each_entry_by_its_unit_name() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    let gadgets_after = [(GADGETS, 10)];
    let widgets_first = counting(WIDGETS, 10, &gadgets_after);
    let (claimed, _) = store
        .claim_named(
            BUCKET,
            2,
            widgets_first,
            &exactly(10, &[3]),
            &Figures::default(),
        )
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(exactly(10, &[3]).want));

    let widgets_after = [(WIDGETS, 10)];
    let gadgets_first = counting(GADGETS, 10, &widgets_after);
    let (claimed, room) = store
        .claim_named(
            BUCKET,
            2,
            gadgets_first,
            &exactly(1, &[1]),
            &Figures::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        claimed,
        Claimed::Exhausted(WIDGETS),
        "widgets were spent under the old order and stay spent under the new one"
    );
    assert_eq!(room.tokens_micros, 7, "gadgets continue from their own 3");
    assert_eq!(room.units[0], 0);
    let (claimed, room) = store
        .claim_named(
            BUCKET,
            2,
            gadgets_first,
            &exactly(7, &[0]),
            &Figures::default(),
        )
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(exactly(7, &[0]).want));
    assert_eq!(room.tokens_micros, 0);
    assert_eq!(
        store.granted_unit(BUCKET, 2, WIDGETS).await.unwrap(),
        Some(10)
    );
    assert_eq!(
        store.granted_unit(BUCKET, 2, GADGETS).await.unwrap(),
        Some(10)
    );

    // Replacing the first cap: a unit never capped before opens at its own floor, not at the
    // figure of the cap that was listed first.
    let none: [(&str, u128); 0] = [];
    let sprockets = counting("bfleet_sprocket_points", 10, &none);
    let (claimed, room) = store
        .claim_named(
            BUCKET,
            2,
            sprockets,
            &exactly(1, &[]),
            &Figures {
                tokens_micros: 2,
                ..Figures::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(exactly(1, &[]).want));
    assert_eq!(
        room.tokens_micros, 7,
        "two counted before the cap, one granted"
    );
}

/// The stored layout, version 1 (FORMATS: fleet caps are born in 1.6.0): requests, spend, and one
/// `{unit, granted}` entry per capped unit, the first count cap's included; nothing positional. A
/// member this node does not know, or another version, is refused; the pre-release builds' version
/// 3 (the dev layout of this one) as a pre-release record.
#[tokio::test]
async fn a_version_1_record_holds_every_count_under_its_unit_name() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    let gadgets = [(GADGETS, 10)];
    store
        .claim_named(
            BUCKET,
            3,
            counting(WIDGETS, 10, &gadgets),
            &exactly(4, &[2]),
            &Figures::default(),
        )
        .await
        .unwrap();
    let bytes = stored(&store, BUCKET, 3).await;
    let record = busbar_contract::json::parse::<RecordIn>(&bytes).expect("a version-1 record");
    assert_eq!(record.version, 1);
    assert_eq!(
        record.units,
        vec![
            UnitEntry {
                unit: Box::from(WIDGETS),
                granted: 4,
            },
            UnitEntry {
                unit: Box::from(GADGETS),
                granted: 2,
            },
        ]
    );
    assert_eq!((record.requests, record.spend), (0, 0));
    assert!(matches!(
        Record::decode(br#"{"version":1,"requests":0,"spend":0,"units":[],"count":9}"#),
        Err(Error::Corrupt)
    ));
    assert!(matches!(
        Record::decode(br#"{"version":3,"requests":0,"spend":0,"units":[]}"#),
        Err(Error::PreRelease)
    ));
    assert!(matches!(
        Record::decode(br#"{"version":4,"requests":0,"spend":0,"units":[]}"#),
        Err(Error::Corrupt)
    ));
}

/// The decoder of a pre-release (version 2) node, as that node read a record: version 2 with its
/// positional `count`, else the single-figure `granted`; anything else refused, so that node
/// grants nothing over it. Answers (requests, count, spend, named entries).
fn v2_node_reads(bytes: &[u8]) -> Option<(u64, u128, u128, usize)> {
    #[derive(Deserialize)]
    struct V2 {
        version: u32,
        requests: u64,
        count: u128,
        spend: u128,
        units: Vec<serde::de::IgnoredAny>,
    }
    #[derive(Deserialize)]
    struct Single {
        granted: SingleFigures,
    }
    #[derive(Deserialize)]
    struct SingleFigures {
        requests: u64,
        tokens_micros: u128,
        spend: u128,
    }
    if let Ok(record) = busbar_contract::json::parse::<V2>(bytes) {
        return (record.version == 2).then_some((
            record.requests,
            record.count,
            record.spend,
            record.units.len(),
        ));
    }
    let single = busbar_contract::json::parse::<Single>(bytes).ok()?;
    Some((
        single.granted.requests,
        single.granted.tokens_micros,
        single.granted.spend,
        0,
    ))
}

#[tokio::test]
async fn a_v2_node_grants_nothing_over_a_current_record() {
    // The replica reads what a version-2 node wrote, so its refusal below is not vacuous.
    assert_eq!(
        v2_node_reads(
            br#"{"version":2,"requests":1,"count":2,"spend":3,"units":[{"unit":"x","granted":1}]}"#
        ),
        Some((1, 2, 3, 1))
    );
    assert_eq!(
        v2_node_reads(br#"{"granted":{"requests":1,"tokens_micros":2,"spend":3}}"#),
        Some((1, 2, 3, 0))
    );
    let store = FleetCapStore::new(crate::real_store::core().await);
    let none: [(&str, u128); 0] = [];
    // Even a record with no further named unit: the first cap's count is an entry by name.
    for (window, units) in [(4, &none[..]), (5, &[(GADGETS, 10)][..])] {
        let extra: Vec<u128> = units.iter().map(|_| 1).collect();
        store
            .claim_named(
                BUCKET,
                window,
                counting(WIDGETS, 10, units),
                &exactly(5, &extra),
                &Figures::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            v2_node_reads(&stored(&store, BUCKET, window).await),
            None,
            "a version-2 node cannot decode a current (version-1) record, so it grants nothing over it"
        );
    }
}

// B5a (designer's review of U2, blocking point 1): no two caps may read and write ONE entry.

#[tokio::test]
async fn a_unit_named_like_the_unnamed_count_cannot_share_its_entry() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    let caps = Caps {
        requests: None,
        tokens_micros: Some(10),
        spend: None,
    };
    // A caller that does not name its count spends the whole cap of 10.
    assert_eq!(
        store
            .claim(BUCKET, 6, caps, exactly(10, &[]), Figures::default())
            .await
            .unwrap(),
        Claimed::Granted(exactly(10, &[]).want)
    );
    // A unit really NAMED `count` (the unit grammar admits the word) is a different unit: it
    // starts from its own entry, never from the unnamed count's 10.
    let none: [(&str, u128); 0] = [];
    let (claimed, room) = store
        .claim_named(
            BUCKET,
            6,
            counting("count", 10, &none),
            &exactly(1, &[]),
            &Figures::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        claimed,
        Claimed::Granted(exactly(1, &[]).want),
        "the unit named `count` has its own entry"
    );
    assert_eq!(room.tokens_micros, 9);
    assert_eq!(
        store.granted_unit(BUCKET, 6, "count").await.unwrap(),
        Some(1)
    );
    assert_eq!(
        store
            .granted(BUCKET, 6)
            .await
            .unwrap()
            .map(|f| f.tokens_micros),
        Some(10),
        "the unnamed count's entry is untouched"
    );
}

#[tokio::test]
async fn a_unit_listed_twice_is_refused() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    // The count's unit again among the further units, and one further unit listed twice.
    let again = [(WIDGETS, 5)];
    let twice = [(GADGETS, 5), (GADGETS, 3)];
    for (window, capped, ask) in [
        (7, counting(WIDGETS, 10, &again), exactly(1, &[1])),
        (8, counting(WIDGETS, 10, &twice), exactly(1, &[1, 1])),
    ] {
        assert!(
            store
                .claim_named(BUCKET, window, capped, &ask, &Figures::default())
                .await
                .is_err(),
            "a cap list naming one unit twice is refused at the claim (fail closed)"
        );
        assert!(
            store
                .release_named(
                    BUCKET,
                    window,
                    capped.count,
                    capped.units,
                    &ask.want,
                    &Figures::default()
                )
                .await
                .is_err(),
            "and at the release"
        );
        let renewals = [Renewal {
            bucket: BUCKET,
            window,
            capped,
            ask: ask.clone(),
            floor: Figures::default(),
        }];
        let answers = store.renew(&renewals).await.unwrap();
        assert!(answers[0].is_err(), "and at the tick's renewal");
        assert!(
            store
                .read(&address(BUCKET, window))
                .await
                .unwrap()
                .0
                .is_none(),
            "nothing is written for a refused cap list"
        );
    }
}

// B5a (blocking point 2): a pre-release record on a LIFETIME window never rolls, so its bucket
// would be refused for ever. The boot refusal of pre-release stores (BUSBAR-9029) counts it.

#[tokio::test]
async fn a_pre_release_record_on_a_lifetime_window_is_found_for_the_boot_refusal() {
    let core = crate::real_store::core().await;
    let store = FleetCapStore::new(core.clone());
    assert_eq!(pre_release_fleet_records(&core).await.unwrap(), 0);
    // A lifetime ("total") window is 0 for ever.
    let lifetime = crate::governance::budget_window("total", 4_000_000_000);
    assert_eq!(lifetime, crate::governance::budget_window("total", 1));
    for (bucket, bytes) in [
        (
            "group:bf-old-single@total",
            &br#"{"granted":{"requests":0,"tokens_micros":3,"spend":0}}"#[..],
        ),
        (
            "group:bf-old-v2@total",
            &br#"{"version":2,"requests":0,"count":3,"spend":0,"units":[]}"#[..],
        ),
    ] {
        assert!(store
            .put_bytes(address(bucket, lifetime), None, bytes.to_vec())
            .await
            .unwrap());
    }
    // A current record is not counted.
    let none: [(&str, u128); 0] = [];
    store
        .claim_named(
            "group:bf-new@total",
            lifetime,
            counting(WIDGETS, 10, &none),
            &exactly(1, &[]),
            &Figures::default(),
        )
        .await
        .unwrap();
    // The lifetime bucket's own refusal never ends: its window never rolls.
    assert!(matches!(
        store
            .claim_named(
                "group:bf-old-v2@total",
                lifetime,
                counting(WIDGETS, 10, &none),
                &exactly(1, &[]),
                &Figures::default(),
            )
            .await,
        Err(Error::PreRelease)
    ));
    assert_eq!(
        pre_release_fleet_records(&core).await.unwrap(),
        2,
        "every pre-release fleet cap record is found, so boot can refuse the store"
    );
}

// M10 COLD PATH (dark until the switch): the tick's renewal is ONE candidate of its own, fleet cap
// rows only; a conflict re-reads and decides again on those rows alone.

/// A renewal asking at least `need`, ideally `want`, of the count figure of the unit `count`.
fn renewal<'a>(
    bucket: &'a str,
    count: &'static str,
    units: &'a [(&'static str, u128)],
    need: u128,
    want: u128,
) -> Renewal<'a> {
    Renewal {
        bucket,
        window: 1,
        capped: counting(count, 10, units),
        ask: Ask {
            need: exactly(need, &[]).need,
            want: exactly(want, &[]).want,
        },
        floor: Figures::default(),
    }
}

#[tokio::test]
async fn a_renewal_conflict_rereads_and_retries_without_touching_the_line_batch() {
    let core = crate::real_store::core().await;
    let (node, other) = (
        FleetCapStore::new(core.clone()),
        FleetCapStore::new(core.clone()),
    );
    let none: [(&str, u128); 0] = [];
    let renewals = [
        renewal("group:bf-tick-w@day", WIDGETS, &none, 1, 4),
        renewal("group:bf-tick-g@day", GADGETS, &none, 1, 3),
    ];

    // The plan holds one conditional row per renewing bucket-window and nothing else: no line,
    // no audit head, no money cell rides it.
    let plan = plan_renewals(&renewals, node.observe(&renewals).await.unwrap()).unwrap();
    assert_eq!((plan.predicates.len(), plan.mutations.len()), (2, 2));
    for predicate in &plan.predicates {
        assert_eq!(predicate.address.namespace, NS.0, "a fleet cap row only");
        assert!(matches!(predicate.expected, ExpectedValue::Absent));
    }
    for mutation in &plan.mutations {
        match mutation {
            Mutation::Put { address, .. } => {
                assert_eq!(address.namespace, NS.0, "a fleet cap row only");
            }
            other => panic!("a renewal only puts fleet cap records, not {other:?}"),
        }
    }

    // Another node is granted widgets after this node read the records.
    let stale = node.observe(&renewals).await.unwrap();
    let (claimed, _) = other
        .claim_named(
            "group:bf-tick-w@day",
            1,
            counting(WIDGETS, 10, &none),
            &exactly(8, &[]),
            &Figures::default(),
        )
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(exactly(8, &[]).want));
    assert!(
        node.renew_once(&renewals, stale).await.unwrap().is_none(),
        "a renewal planned on a record another node changed conflicts"
    );
    assert_eq!(
        node.granted_unit("group:bf-tick-g@day", 1, GADGETS)
            .await
            .unwrap(),
        None,
        "a conflicting renewal applies nothing, not even its other rows (one atomic candidate)"
    );

    // The renewal re-reads and decides again: widgets has 2 left of the 4 wanted, gadgets 3.
    let answers = node.renew(&renewals).await.unwrap();
    assert_eq!(answers.len(), 2);
    match &answers[0] {
        Ok((Claimed::Granted(granted), room)) => {
            assert_eq!(granted.tokens_micros, 2, "only what is left under the cap");
            assert_eq!(room.tokens_micros, 0);
        }
        other => panic!("widgets renewed on the fresh record, not {other:?}"),
    }
    match &answers[1] {
        Ok((Claimed::Granted(granted), _)) => assert_eq!(granted.tokens_micros, 3),
        other => panic!("gadgets renewed, not {other:?}"),
    }
    assert_eq!(
        node.granted_unit("group:bf-tick-w@day", 1, WIDGETS)
            .await
            .unwrap(),
        Some(10),
        "the fleet never grants past the cap"
    );
    assert_eq!(
        node.granted_unit("group:bf-tick-g@day", 1, GADGETS)
            .await
            .unwrap(),
        Some(3)
    );

    // A pre-release record refuses its own bucket only: the other renewal is still planned.
    assert!(node
        .put_bytes(
            address("group:bf-tick-old@day", 1),
            None,
            br#"{"granted":{"requests":0,"tokens_micros":0,"spend":0}}"#.to_vec(),
        )
        .await
        .unwrap());
    let mixed = [
        renewal("group:bf-tick-old@day", WIDGETS, &none, 1, 1),
        renewal("group:bf-tick-new@day", WIDGETS, &none, 1, 1),
    ];
    let answers = node.renew(&mixed).await.unwrap();
    assert!(matches!(answers[0], Err(Error::PreRelease)));
    assert!(matches!(answers[1], Ok((Claimed::Granted(_), _))));
}

// F1/F3 (2B-UNITS U2 end state): fleet caps are expressed in money and plane-declared units only.
// The ledger and the governance that leases from it keep no figure, field or slot of a unit core
// would know by name: every count is one of the bucket's named units, the first included.

/// The non-test source of the fleet cap ledger and of its governance, as compiled.
const FLEET_CAP_SOURCES: [(&str, &str); 3] = [
    ("persistence/fleet_caps.rs", include_str!("fleet_caps.rs")),
    (
        "governance/fleet_cap.rs",
        include_str!("../governance/fleet_cap.rs"),
    ),
    (
        "cold/governance/fleet_cap.rs",
        include_str!("../cold/governance/fleet_cap.rs"),
    ),
];

#[test]
fn fleet_caps_count_no_unit_core_names() {
    for (file, source) in FLEET_CAP_SOURCES {
        for (line, text) in source.lines().enumerate() {
            assert!(
                !text.to_ascii_lowercase().contains("token"),
                "{file}:{}: a fleet cap counts money and plane-declared units only, never a unit \
                 core names: {text}",
                line + 1
            );
        }
    }
}
