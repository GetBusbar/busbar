// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The node's tail book: a handed tail is held (unsaved) until a commit takes it; a refused tail is
//! counted and carries nothing; without a bound money commit nothing is attached.

use busbar_kernel::governance::batch::seam::{Built, TailEvent};
use busbar_kernel::governance::batch::{CellKey, MoneyTail, Segment};

use super::TailBook;

fn tail(bucket: &str, requests: i128) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: bucket.into(),
            window: 0,
            segment: Segment::Requests,
        },
        requests,
    )
    .expect("a small tail");
    tail
}

#[test]
fn a_handed_tail_is_unsaved_until_a_commit_takes_it() {
    let book = TailBook::default();
    assert!(!book.attached(), "no money commit is bound by default");
    assert!(!book.holds());
    book.hand(Built {
        event: TailEvent::Alone,
        tail: Ok(tail("widgets", 1)),
    });
    assert!(book.holds(), "a handed tail is money not yet committed");
}

#[test]
fn a_refused_tail_is_counted_and_carries_nothing() {
    let book = TailBook::default();
    book.hand(Built {
        event: TailEvent::Alone,
        tail: Err(busbar_kernel::governance::batch::TailError::TooLarge),
    });
    assert_eq!(book.refused(), 1);
    assert!(!book.holds());
}

#[test]
fn an_empty_tail_is_not_held() {
    let book = TailBook::default();
    book.hand(Built {
        event: TailEvent::UnitEnd { unit: 3 },
        tail: Ok(MoneyTail::new()),
    });
    assert!(!book.holds());
}
