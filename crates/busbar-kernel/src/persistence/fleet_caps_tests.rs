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
        Claimed::Granted(requests(1)),
        "seven already spent before any grant: three remain, so only the need is granted"
    );
    assert_eq!(
        store
            .claim("group:g@day", 1, CAPS, ask(2, 2), requests(0))
            .await
            .unwrap(),
        Claimed::Granted(requests(2))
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
