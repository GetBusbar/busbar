// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn requests(n: u64) -> Figures {
    Figures {
        requests: n,
        ..Figures::default()
    }
}

fn ask(need: u64, want: u64) -> Ask {
    Ask {
        need: requests(need),
        want: requests(want),
    }
}

const CAPS: Caps = Caps {
    requests: Some(10),
    tokens_micros: None,
    spend: None,
};

#[tokio::test]
async fn concurrent_claims_never_grant_past_the_cap() {
    let store = crate::real_store::core().await;
    let (a, b) = (FleetCapStore::new(store.clone()), FleetCapStore::new(store));
    let mut total = 0;
    for _ in 0..8 {
        let (x, y) = tokio::join!(
            a.claim("group:g@day", 7, CAPS, ask(1, 3), Figures::default()),
            b.claim("group:g@day", 7, CAPS, ask(1, 3), Figures::default()),
        );
        for claimed in [x, y] {
            if let Ok(Claimed::Granted(granted)) = claimed {
                total += granted.requests;
            }
        }
    }
    assert_eq!(
        total, 10,
        "every grant fits under the cap, and the cap is reached"
    );
    assert_eq!(
        a.granted("group:g@day", 7).await.unwrap(),
        Some(requests(10))
    );
    assert_eq!(
        a.claim("group:g@day", 7, CAPS, ask(1, 1), Figures::default())
            .await
            .unwrap(),
        Claimed::Exhausted("requests")
    );
}

#[tokio::test]
async fn a_new_record_opens_at_the_floor_and_a_short_room_grants_only_what_fits() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    assert_eq!(
        store
            .claim("group:g@day", 1, CAPS, ask(1, 5), requests(7))
            .await
            .unwrap(),
        Claimed::Granted(requests(3)),
        "seven already spent before any grant: three remain, so only those three are granted"
    );
    assert_eq!(
        store
            .claim("group:g@day", 1, CAPS, ask(1, 1), requests(0))
            .await
            .unwrap(),
        Claimed::Exhausted("requests")
    );
    store.release("group:g@day", 1, requests(2)).await.unwrap();
    assert_eq!(
        store
            .claim("group:g@day", 1, CAPS, ask(2, 2), requests(0))
            .await
            .unwrap(),
        Claimed::Granted(requests(2)),
        "returned credit can be granted again"
    );
    assert_eq!(
        store.granted("group:g@day", 2).await.unwrap(),
        None,
        "each window keeps its own record"
    );
}

// NAMED UNITS: each further named unit is one entry of the record, granted, refused and returned
// under its own name. Made-up names only.

const UNIT: &str = "bfleet_widget_points";
const UNITS: [(&str, u128); 1] = [(UNIT, 10)];
const NO_CAPS: Caps = Caps {
    requests: None,
    tokens_micros: None,
    spend: None,
};

fn unit_figures(n: u128) -> Figures {
    Figures {
        units: UnitFigures::from_elem(n, 1),
        ..Figures::default()
    }
}

fn unit_ask(need: u128, want: u128) -> Ask {
    Ask {
        need: unit_figures(need),
        want: unit_figures(want),
    }
}

/// The record's stored bytes on `(bucket, window)`.
async fn stored_bytes(store: &FleetCapStore, bucket: &str, window: u64) -> Option<Vec<u8>> {
    store
        .read(&address(bucket, window))
        .await
        .unwrap()
        .0
        .map(|bytes| bytes.expose(&crate::seal::lend()).clone())
}

#[tokio::test]
async fn concurrent_claims_never_grant_a_named_unit_past_its_cap() {
    let store = crate::real_store::core().await;
    let (a, b) = (FleetCapStore::new(store.clone()), FleetCapStore::new(store));
    let mut total = 0;
    for _ in 0..8 {
        let (x, y) = tokio::join!(
            a.claim_units(
                "group:bf@day",
                7,
                NO_CAPS,
                &UNITS,
                &unit_ask(1, 3),
                &Figures::default()
            ),
            b.claim_units(
                "group:bf@day",
                7,
                NO_CAPS,
                &UNITS,
                &unit_ask(1, 3),
                &Figures::default()
            ),
        );
        for claimed in [x, y] {
            if let Ok((Claimed::Granted(granted), _)) = claimed {
                total += granted.units[0];
            }
        }
    }
    assert_eq!(
        total, 10,
        "every grant of the named unit fits under its cap, and the cap is reached"
    );
    assert_eq!(
        a.granted_unit("group:bf@day", 7, UNIT).await.unwrap(),
        Some(10)
    );
    assert_eq!(
        a.claim_units(
            "group:bf@day",
            7,
            NO_CAPS,
            &UNITS,
            &unit_ask(1, 1),
            &Figures::default()
        )
        .await
        .unwrap()
        .0,
        Claimed::Exhausted(UNIT),
        "the refusal names the unit"
    );
}

#[tokio::test]
async fn a_named_unit_entry_opens_at_its_floor_and_returned_credit_is_granted_again() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    let (claimed, room) = store
        .claim_units(
            "group:bf@day",
            1,
            NO_CAPS,
            &UNITS,
            &unit_ask(1, 5),
            &unit_figures(7),
        )
        .await
        .unwrap();
    assert_eq!(
        claimed,
        Claimed::Granted(unit_figures(3)),
        "seven already counted before any grant: three remain, so only those three are granted"
    );
    assert_eq!(room, unit_figures(0));
    store
        .release_units("group:bf@day", 1, &UNITS, &unit_figures(2))
        .await
        .unwrap();
    assert_eq!(
        store.granted_unit("group:bf@day", 1, UNIT).await.unwrap(),
        Some(8)
    );
    assert_eq!(
        store
            .claim_units(
                "group:bf@day",
                1,
                NO_CAPS,
                &UNITS,
                &unit_ask(2, 2),
                &Figures::default()
            )
            .await
            .unwrap()
            .0,
        Claimed::Granted(unit_figures(2)),
        "returned credit can be granted again"
    );
}

#[tokio::test]
async fn a_stored_single_figure_record_reads_as_the_first_count_caps_entry() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    // The bytes a node of the release before named entries writes.
    let old = br#"{"granted":{"requests":3,"tokens_micros":40,"spend":5}}"#.to_vec();
    assert!(store
        .put_bytes(address("group:bf-old@day", 1), None, old.clone())
        .await
        .unwrap());
    assert_eq!(
        store.granted("group:bf-old@day", 1).await.unwrap(),
        Some(Figures {
            requests: 3,
            tokens_micros: 40,
            spend: 5,
            units: UnitFigures::new(),
        }),
        "the one count figure is read as the first count cap's entry"
    );
    // The first count cap continues from the stored figure: 60 of 100 remain.
    let first = Caps {
        requests: None,
        tokens_micros: Some(100),
        spend: None,
    };
    let count = |n: u128| Figures {
        tokens_micros: n,
        ..Figures::default()
    };
    let (claimed, room) = store
        .claim_units(
            "group:bf-old@day",
            1,
            first,
            &[],
            &Ask {
                need: count(10),
                want: count(10),
            },
            &Figures::default(),
        )
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(count(10)));
    assert_eq!(room.tokens_micros, 50);
    // With no named entry the record is still written in the single-figure format: a node of the
    // older release reads it as before.
    let bytes = stored_bytes(&store, "group:bf-old@day", 1).await.unwrap();
    assert!(busbar_contract::json::parse::<SingleRecord>(&bytes).is_ok());

    // A further named unit the record lacks opens at the floor; the record now carries a named
    // entry, which the older release cannot decode (it grants nothing over it, never writes it
    // back without the entry).
    let (claimed, _) = store
        .claim_units(
            "group:bf-old@day",
            1,
            first,
            &UNITS,
            &unit_ask(1, 1),
            &unit_figures(4),
        )
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(unit_figures(1)));
    assert_eq!(
        store
            .granted_unit("group:bf-old@day", 1, UNIT)
            .await
            .unwrap(),
        Some(5)
    );
    assert_eq!(
        store.granted("group:bf-old@day", 1).await.unwrap(),
        Some(Figures {
            requests: 3,
            tokens_micros: 50,
            spend: 5,
            units: UnitFigures::new(),
        }),
        "the other figures are kept as they were"
    );
    let bytes = stored_bytes(&store, "group:bf-old@day", 1).await.unwrap();
    assert!(busbar_contract::json::parse::<SingleRecord>(&bytes).is_err());
}

#[tokio::test]
async fn a_record_of_an_unknown_version_grants_nothing() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    let future = br#"{"version":3,"requests":0,"count":0,"spend":0,"units":[]}"#.to_vec();
    assert!(store
        .put_bytes(address("group:bf-new@day", 1), None, future)
        .await
        .unwrap());
    assert!(matches!(
        store
            .claim_units(
                "group:bf-new@day",
                1,
                NO_CAPS,
                &UNITS,
                &unit_ask(1, 1),
                &Figures::default()
            )
            .await,
        Err(Error::Corrupt)
    ));
}
