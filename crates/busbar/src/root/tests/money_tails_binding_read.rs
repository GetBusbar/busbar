// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BINDING READ'S FLAG (designer w1, SWITCH record format open check): a binding read that
//! panics, is aborted or is dropped mid-await must clear its `reading` flag, or the node never
//! reads bindings again (unknown riders never resolve). Each test makes the first read end
//! abnormally, then asserts the flag is clear and that a SECOND read goes out and answers.

use std::collections::BTreeMap;
use std::sync::PoisonError;
use std::time::Duration;

use super::{Answer, TailBook};

/// Long enough that no read here ends by its own timeout.
const WAIT: Duration = Duration::from_secs(600);

fn reading(book: &TailBook) -> bool {
    book.lookup
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .reading
}

fn answered(book: &TailBook) -> Option<Answer> {
    book.lookup
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .answered
        .clone()
}

/// The injected failing read: it panics inside the read's own task.
fn panics() -> Result<Answer, String> {
    panic!("injected: the binding read panics")
}

/// After the first read ended abnormally: the flag is clear, nothing was answered, and the next
/// tick's read goes out and its answer is kept (exactly once).
async fn a_second_read_goes_out(book: &TailBook) {
    assert!(
        !reading(book),
        "a binding read that ended abnormally left `reading` set: no binding read is ever sent again"
    );
    assert_eq!(
        answered(book),
        None,
        "a read that never answered kept an answer"
    );
    let second = book
        .send_read(WAIT, async { Ok::<Answer, String>(BTreeMap::new()) })
        .expect("the next tick's binding read must go out");
    second.await.expect("the second binding read answers");
    assert!(!reading(book), "an answered read leaves `reading` set");
    assert_eq!(
        answered(book),
        Some(BTreeMap::new()),
        "the second read's answer is kept for the next tick"
    );
}

#[tokio::test]
async fn a_binding_read_that_panics_clears_its_reading_flag() {
    let book = TailBook::default();
    let first = book
        .send_read(WAIT, async { panics() })
        .expect("the first binding read goes out");
    assert!(
        book.send_read(WAIT, async { Ok::<Answer, String>(BTreeMap::new()) })
            .is_none(),
        "one binding read at a time"
    );
    let joined = first.await;
    assert!(
        joined.as_ref().is_err_and(tokio::task::JoinError::is_panic),
        "the injected read panicked its task"
    );
    a_second_read_goes_out(&book).await;
}

#[tokio::test]
async fn a_binding_read_aborted_mid_await_clears_its_reading_flag() {
    let book = TailBook::default();
    let first = book
        .send_read(WAIT, std::future::pending::<Result<Answer, String>>())
        .expect("the first binding read goes out");
    // Let the read start and park on its await, then abort it there (runtime shutdown and a
    // dropped task take the same exit: the task's future is dropped).
    tokio::task::yield_now().await;
    assert!(reading(&book), "the parked read is out");
    first.abort();
    let joined = first.await;
    assert!(
        joined
            .as_ref()
            .is_err_and(tokio::task::JoinError::is_cancelled),
        "the parked read was aborted"
    );
    a_second_read_goes_out(&book).await;
}
