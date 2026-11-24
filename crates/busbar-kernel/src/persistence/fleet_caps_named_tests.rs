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

/// The stored layout, version 3: requests, spend, and one `{unit, granted}` entry per capped
/// unit, the first count cap's included; nothing positional. A member this node does not know
/// is refused.
#[tokio::test]
async fn a_version_3_record_holds_every_count_under_its_unit_name() {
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
    let record = busbar_contract::json::parse::<RecordIn>(&bytes).expect("a version-3 record");
    assert_eq!(record.version, 3);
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
        Record::decode(br#"{"version":3,"requests":0,"spend":0,"units":[],"count":9}"#),
        Err(Error::Corrupt)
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
async fn a_v2_node_grants_nothing_over_a_v3_record() {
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
            "a version-2 node cannot decode a version-3 record, so it grants nothing over it"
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
                .release_named(BUCKET, window, capped.count, capped.units, &ask.want)
                .await
                .is_err(),
            "and at the release"
        );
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
