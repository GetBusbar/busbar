// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SDK rc.2 money ruling: ONE generic ledger record `{thing, total_micros}` every kind may state, declared in the
//! generic describe; the plane kind carries no money words (USAGE, USAGE_UNREAD, EXPECT, D_USAGE_CLASS,
//! D_UNIT_SUM are retired, never reused). Hooks keep their price context (CostTermRec).

use crate::records::{LedgerRec, ledger, tag};
use crate::{hook, plane};

#[test]
fn the_ledger_is_generic_and_numbered() {
    assert_eq!(
        (
            tag::D_LEDGER,
            tag::D_LEDGER_SUM,
            tag::LEDGER,
            tag::LEDGER_UNREAD
        ),
        (0x0050, 0x0051, 0x0061, 0x0062)
    );
    assert_eq!(core::mem::size_of::<LedgerRec>(), 8);
    assert_eq!(ledger::MICROS, 1_000_000);
    assert_eq!((ledger::LU_UNREADABLE, ledger::LU_TRUNCATED), (1, 2));
}

/// Core reads both ledger answers at the top level of an answer (core's side: feature `host`).
#[cfg(feature = "host")]
#[test]
fn both_ledger_answers_are_top_level_records() {
    for answer in [tag::LEDGER, tag::LEDGER_UNREAD] {
        assert_eq!(crate::host_side::answer::top_level(answer), Ok(()));
    }
}

#[test]
fn a_thing_is_opaque_text_in_the_old_class_grammar() {
    for ok in ["tokens.out", "connections", "cache_write_30m:a.b", "a"] {
        assert!(ledger::valid_thing(ok), "{ok}");
    }
    let long = "a".repeat(ledger::THING_MAX + 1);
    for bad in ["", "Tokens", "tokens out", "t\u{e9}", long.as_str()] {
        assert!(!ledger::valid_thing(bad), "{bad:?}");
    }
}

#[test]
fn the_plane_kind_states_no_money() {
    // USAGE, USAGE_UNREAD, EXPECT, D_USAGE_CLASS, D_UNIT_SUM: retired, never reused.
    for retired in [0x0118_u16, 0x0202, 0x013A, 0x0183, 0x01C8] {
        assert!(
            plane::RETIRED_TAGS.contains(&retired),
            "{retired:#06x} is on the plane's retired list"
        );
        assert!(
            !plane::tag::LIST.contains(&retired),
            "{retired:#06x} is no live plane record"
        );
    }
    // RUN_USAGE stays: the attribution of an answer's LEDGER rows to a run (plane-only WORK).
    assert!(plane::tag::LIST.contains(&plane::tag::RUN_USAGE));
}

#[test]
fn hooks_keep_their_price_context() {
    let term = hook::CostTermRec {
        price_per_unit: 1.5,
        expected_units: 2.0,
        flags: hook::COST_UNPRICED,
        _r: 0,
    };
    assert_eq!(core::mem::size_of_val(&term), 24);
}
