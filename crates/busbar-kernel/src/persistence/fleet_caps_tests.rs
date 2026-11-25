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

/// The record's stored bytes on `(bucket, window)`, as stored: read raw, never decoded, so the
/// bytes of a record no claim can read (a pre-release one) are read too.
async fn stored_bytes(store: &FleetCapStore, bucket: &str, window: u64) -> Option<Vec<u8>> {
    store
        .read_values(vec![address(bucket, window)])
        .await
        .unwrap()
        .pop()
        .flatten()
        .map(|bytes| bytes.expose(&crate::seal::lend()).clone())
}

#[tokio::test]
async fn concurrent_claims_never_grant_a_named_unit_past_its_cap() {
    let store = crate::real_store::core().await;
    let (a, b) = (FleetCapStore::new(store.clone()), FleetCapStore::new(store));
    let mut total = 0;
    let ask = unit_ask(1, 3);
    let figures = Figures::default();
    for _ in 0..8 {
        let (x, y) = tokio::join!(
            a.claim_units("group:bf@day", 7, NO_CAPS, &UNITS, &ask, &figures),
            b.claim_units("group:bf@day", 7, NO_CAPS, &UNITS, &ask, &figures),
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

/// FORMATS (VERSIONS-ARE-155-PLUS-ONE): fleet caps are born in 1.6.0, so the record a claim writes
/// is version 1, kept in a namespace no pre-release build wrote (`busbar.fleetcaps`); nothing is
/// written where the pre-release builds kept theirs (`busbar.fleetcap1`).
#[tokio::test]
async fn a_claim_writes_a_version_one_record_in_a_namespace_no_pre_release_build_wrote() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    let (claimed, _) = store
        .claim_units(
            "group:bf-fresh@day",
            1,
            NO_CAPS,
            &UNITS,
            &unit_ask(1, 1),
            &Figures::default(),
        )
        .await
        .unwrap();
    assert_eq!(claimed, Claimed::Granted(unit_figures(1)));
    let key = address("group:bf-fresh@day", 1).key;
    let mut read = store
        .read_values(vec![
            Address {
                namespace: *b"busbar.fleetcaps",
                key: key.clone(),
            },
            Address {
                namespace: *b"busbar.fleetcap1",
                key,
            },
        ])
        .await
        .unwrap()
        .into_iter()
        .map(|value| value.map(|bytes| bytes.expose(&crate::seal::lend()).clone()));
    let (fresh, retired) = (read.next().flatten(), read.next().flatten());
    assert!(
        fresh.is_some(),
        "the record is in the namespace no pre-release build wrote"
    );
    assert_eq!(
        retired, None,
        "nothing is written where the pre-release builds kept their records"
    );
    assert_eq!(
        busbar_contract::json::parse::<RecordIn>(&fresh.unwrap_or_default())
            .map(|record| record.version)
            .ok(),
        Some(1)
    );
}

/// 2B-UNITS U2: the two pre-release (1.6.0-dev) formats held the first count cap's figure in a
/// slot no unit name is attached to. Such a record cannot be attributed, so it grants and returns
/// nothing and is left as it was: its bucket is refused for the rest of its window (the ruling on
/// pre-release records). The next window is a new record, written by unit name.
#[tokio::test]
async fn a_stored_pre_release_record_refuses_its_bucket_for_the_window() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    let first = Caps {
        requests: None,
        tokens_micros: Some(100),
        spend: None,
    };
    let ask = Ask {
        need: Figures {
            tokens_micros: 10,
            units: UnitFigures::from_elem(1, 1),
            ..Figures::default()
        },
        want: Figures {
            tokens_micros: 10,
            units: UnitFigures::from_elem(1, 1),
            ..Figures::default()
        },
    };
    let formats: [(&str, &[u8]); 2] = [
        (
            "group:bf-old@day",
            br#"{"granted":{"requests":3,"tokens_micros":40,"spend":5}}"#,
        ),
        (
            "group:bf-v2@day",
            br#"{"version":2,"requests":3,"count":40,"spend":5,"units":[{"unit":"bfleet_widget_points","granted":4}]}"#,
        ),
    ];
    for (bucket, old) in formats {
        assert!(store
            .put_bytes(address(bucket, 1), None, old.to_vec())
            .await
            .unwrap());
        assert!(matches!(
            store.granted(bucket, 1).await,
            Err(Error::PreRelease)
        ));
        assert!(
            matches!(
                store
                    .claim_units(bucket, 1, first, &UNITS, &ask, &Figures::default())
                    .await,
                Err(Error::PreRelease)
            ),
            "nothing is granted over a record whose count no unit name is attached to"
        );
        assert!(matches!(
            store
                .release_units(bucket, 1, &UNITS, &unit_figures(1))
                .await,
            Err(Error::PreRelease)
        ));
        assert_eq!(
            stored_bytes(&store, bucket, 1).await.as_deref(),
            Some(old),
            "the pre-release record is left as it was"
        );
        let (claimed, _) = store
            .claim_units(bucket, 2, first, &UNITS, &ask, &Figures::default())
            .await
            .unwrap();
        assert_eq!(
            claimed,
            Claimed::Granted(ask.want.clone()),
            "the next window is a new record"
        );
        let bytes = stored_bytes(&store, bucket, 2).await.unwrap();
        assert_eq!(
            busbar_contract::json::parse::<RecordIn>(&bytes)
                .expect("written by unit name")
                .version,
            RECORD_VERSION
        );
    }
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

/// FC-r6: the one floored return. The record holds seven requests and the window has counted nine
/// (work a claim's floor has yet to bring in): a return of three owed with that floor leaves nine
/// (a plain subtraction would leave four, below what the window has counted), and a return whose
/// floor is under the record less what is owed gives it all back.
#[tokio::test]
async fn a_floored_return_never_lowers_an_entry_below_its_floor() {
    let store = FleetCapStore::new(crate::real_store::core().await);
    assert_eq!(
        store
            .claim("group:g@day", 3, CAPS, ask(1, 7), requests(0))
            .await
            .unwrap(),
        Claimed::Granted(requests(7))
    );
    store
        .release_named(
            "group:g@day",
            3,
            UNNAMED_COUNT,
            &[],
            &requests(3),
            &requests(9),
        )
        .await
        .unwrap();
    assert_eq!(
        store.granted("group:g@day", 3).await.unwrap(),
        Some(requests(9)),
        "a return never takes the entry below its floor"
    );
    store
        .release_named(
            "group:g@day",
            3,
            UNNAMED_COUNT,
            &[],
            &requests(4),
            &requests(2),
        )
        .await
        .unwrap();
    assert_eq!(
        store.granted("group:g@day", 3).await.unwrap(),
        Some(requests(5)),
        "above its floor the whole return is given back"
    );
}
