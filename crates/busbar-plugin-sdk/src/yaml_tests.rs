// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side tests of the path a tracked read mirrors.

use super::*;

fn paused() -> Option<usize> {
    HOPS.with_borrow(|hops| hops.as_ref().map(|hops| hops.paused))
}

/// A read that unwinds gives the read it was nested in its own hops back.
#[test]
fn a_read_that_panics_leaves_the_outer_reads_hops() {
    use std::panic::catch_unwind;
    {
        let _outer = Mirror::begin();
        HOPS.with_borrow_mut(|hops| {
            if let Some(hops) = hops {
                hops.paused = 7;
            }
        });
        let text =
            catch_unwind(|| with_deserializer::<(), _>("a: 1", |_| panic!("a reader's bug")));
        assert!(text.is_err());
        assert_eq!(paused(), Some(7));
        let tree = catch_unwind(|| {
            with_value_deserializer::<(), _>(Value::Bool(true), |_| panic!("a reader's bug"))
        });
        assert!(tree.is_err());
        assert_eq!(paused(), Some(7));
    }
    assert_eq!(paused(), None);
}
