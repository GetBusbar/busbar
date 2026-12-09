// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The published reasons `/readyz` names (`ProbeState::readiness`, `AppHandle::readiness`): each is the registered
//! diagnostic, stated with the time its condition began.

use std::sync::Arc;

use crate::endpoints::{NotReady, ProbeState};
use crate::inbound::native::tests::{app, app_with};
use crate::persistence::journal::{BufferBudget, RuntimeJournal};
use crate::state::AppHandle;

fn reasons(not_ready: &[NotReady], code: u16) -> Vec<NotReady> {
    not_ready
        .iter()
        .filter(|reason| reason.diagnostic.code == code)
        .copied()
        .collect()
}

/// BUSBAR-1015: an app that keeps governed money (a governance runtime) while the process holds no durability
/// journal is not ready, with the reason stated from the time the probes were bound.
#[tokio::test]
async fn a_governed_app_without_a_journal_is_not_ready_with_busbar_1015() {
    let governance = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let app = app_with(Some(governance));
    let before = crate::store::now_ms();
    let probes = ProbeState::new(None);
    let after = crate::store::now_ms();
    let found = reasons(&probes.readiness(&app), 1015);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        (before..=after).contains(&found[0].since_ms),
        "the condition began when the probes were bound: {} not in {before}..={after}",
        found[0].since_ms
    );

    let ungoverned = crate::inbound::native::tests::app();
    assert!(
        reasons(&probes.readiness(&ungoverned), 1015).is_empty(),
        "an app that governs no money needs no journal"
    );
}

/// BUSBAR-1016: a journal that refuses money (here, one whose staging is closed) makes the node not ready, with
/// the reason stated from the time the journal's own refusal began.
#[tokio::test]
async fn a_journal_that_refuses_money_makes_the_node_not_ready_with_busbar_1016() {
    let backend = Arc::new(crate::persistence::test_backend::Backend::default());
    let store = Arc::new(crate::persistence::test_backend::attach(backend).await);
    let journal = RuntimeJournal::open(
        store,
        7,
        BufferBudget {
            records: 4,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let app = app();
    let probes = ProbeState::new(Some(journal.clone()));
    assert!(
        reasons(&probes.readiness(&app), 1016).is_empty(),
        "a journal that admits money is no reason"
    );
    journal.stop_staging().unwrap();
    let since = journal
        .refuses_money_since_ms()
        .expect("a journal with closed staging refuses money");
    let found = reasons(&probes.readiness(&app), 1016);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].since_ms, since);
}

/// BUSBAR-9028: an app whose readiness probes were never bound is not ready, and says so under 9028 from the time
/// its handle was made.
#[tokio::test]
async fn an_app_whose_probes_were_never_bound_is_not_ready_with_busbar_9028() {
    let app = app();
    let before = crate::store::now_ms();
    let handle = AppHandle::new(app.clone());
    let after = crate::store::now_ms();
    assert!(handle.probes().is_none());
    let found = reasons(&handle.readiness(&app), 9028);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!((before..=after).contains(&found[0].since_ms));

    handle
        .set_probes(Arc::new(ProbeState::new(None)))
        .is_ok()
        .then_some(())
        .expect("the first binding stands");
    assert!(
        reasons(&handle.readiness(&app), 9028).is_empty(),
        "bound probes are no longer unbound"
    );
}
