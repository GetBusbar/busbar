// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-CANCEL-BILL (ABI-MIN3-INTERFACE §14): Latest-total LEDGER rows (micros) and the §12.4 cancel table.
//!
//! W1-K8A: the arm runs on the kernel's own decider (`plane_driver::usage`, IF §12.4) with the facts the
//! driver keeps (`far_end_answered`, `streamed`). Rule 4 (the budget hold released once on its own path)
//! is the driver's release path and is not decided here.

use busbar_contract::caps::ReasonCode;
use busbar_kernel::plane_driver::usage::{bill, Bill, Ending, SessionUsage, CANCEL_RULES};
use busbar_ports::plane::UsageClass;

/// A session whose plane described one class, `tokens` (NEEDS 142: every session declares its classes).
fn tokens_session() -> SessionUsage {
    SessionUsage::declared(std::sync::Arc::from([UsageClass {
        class: "tokens".into(),
        expected_units: None,
    }]))
}

fn posted(bill: &Bill<'_>) -> Option<Vec<u64>> {
    match bill {
        Bill::Usage(kept) => Some(kept.iter().map(|r| r.amount).collect()),
        Bill::Estimate | Bill::Nothing => None,
    }
}

fn cancel(far_end_answered: bool, streamed: bool) -> Ending {
    Ending::Cancel {
        cause: ReasonCode::ClientGone,
        far_end_answered,
        streamed,
    }
}

#[test]
fn latest_total_ledger_rows_and_the_cancel_table() {
    // LEDGER answered on four pieces as running totals 10, 25, 45 and a correction down to 40 (in micros): the
    // latest total stands, a lower one lowers the bill.
    let mut session = tokens_session();
    for total in [10_000_000, 25_000_000, 45_000_000, 40_000_000] {
        session.ledger("tokens", total).unwrap();
    }
    assert_eq!(
        posted(&bill(Ending::End, &session)),
        Some(vec![40_000_000]),
        "end posts the latest total, 40 (the correction below 45)"
    );
    assert_eq!(
        posted(&bill(cancel(true, true), &session)),
        Some(vec![40_000_000]),
        "client gone after streaming posts 40"
    );
    assert_eq!(
        bill(cancel(false, false), &session),
        Bill::Nothing,
        "cancelled before any upstream head: nothing, and no estimate"
    );
    assert_eq!(
        bill(cancel(true, false), &session),
        Bill::Nothing,
        "cancelled after the head, before a byte reached the client: 0"
    );
    assert_eq!(
        posted(&bill(Ending::Failed, &session)),
        Some(vec![40_000_000]),
        "a plane FAULT bills exactly the usage the session accepted (40), once, never an estimate"
    );
    // A report the session refuses is never kept, so it is never billed: the failed session still bills 40.
    assert!(
        session.ledger("BAD CLASS", 999_000_000).is_err(),
        "a report with an invalid class is refused"
    );
    assert_eq!(
        posted(&bill(Ending::Failed, &session)),
        Some(vec![40_000_000]),
        "the refused report adds nothing to what a failed session bills"
    );

    // A session that was stated nothing keeps nothing, so a cancel never has an estimate to post.
    let estimated = tokens_session();
    assert_eq!(
        bill(cancel(true, true), &estimated),
        Bill::Nothing,
        "nothing was kept, so a cancel posts nothing"
    );

    // The four rule texts, byte-equal to the 1.5.5 contract module's numbered headings (its plane
    // module's cancel table, `//! N. RULE:`), pinned here so the check outlives that module.
    const PINNED_1_5_5: [&str; 4] = [
        "1. A TRANSLATE-ABORT IS NEVER BILLED:",
        "2. ONLY FAR-END-REPORTED USAGE IS BILLED:",
        "3. A NON-STREAMED PARTIAL BILLS ZERO:",
        "4. THE BUDGET REFUND IS A SEPARATE ACT:",
    ];
    for (n, rule) in CANCEL_RULES.iter().enumerate() {
        assert_eq!(
            format!("{}. {rule}:", n + 1),
            PINNED_1_5_5[n],
            "rule {} differs from the 1.5.5 text",
            n + 1
        );
    }
}
