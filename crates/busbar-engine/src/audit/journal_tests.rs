// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[test]
fn plane_store_stage_restores_on_cancellation_and_unwind() {
    use std::future::Future;
    let core = super::JournalCore::default();
    let outer = super::PlaneStage::enter(&core.plane_stage, 1);
    let mut pending = Box::pin(core.plane_store_io(std::future::pending::<()>()));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(pending.as_mut().poll(&mut cx).is_pending());
    assert_eq!(core.plane_stage.load(super::Ordering::Acquire), 2);
    drop(pending);
    assert_eq!(core.plane_stage.load(super::Ordering::Acquire), 1);
    drop(outer);
    assert_eq!(core.plane_stage.load(super::Ordering::Acquire), 0);
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _outer = super::PlaneStage::enter(&core.plane_stage, 1);
        let _inner = super::PlaneStage::enter(&core.plane_stage, 2);
        panic!("test stage unwinding");
    }));
    assert!(failed.is_err());
    assert_eq!(core.plane_stage.load(super::Ordering::Acquire), 0);
}
