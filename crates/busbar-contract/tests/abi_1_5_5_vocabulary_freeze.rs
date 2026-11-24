// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The owner's freeze rule for release 1.6.0 over the plugin vocabularies that live in this crate: every
//! number 1.5.5 gave a name (an export stream's number, an export field's projection bit, a hook signal's
//! bit) keeps that name. A 1.5.5 name may be retired, but its number is never given to another name and the
//! name never moves; 1.6.0 adds names only at numbers 1.5.5 did not use. The 1.5.5 table is
//! busbar-plugin-abi's `tests/fixtures/abi-1.5.5.tsv` (extracted once from the v1.5.5 source), which that
//! crate's `tests/abi_1_5_5_freeze.rs` also reads for the ABI versions, kind words and log levels.

use busbar_contract::abi::export::ExportField;
use busbar_contract::export_stream::ExportStream;
use busbar_contract::signal::Signal;

const TABLE: &str = include_str!("../../busbar-plugin-abi/tests/fixtures/abi-1.5.5.tsv");

/// The fixture's numbered rows of `table`.
fn numbered(table: &str) -> Vec<(&'static str, i64)> {
    let rows: Vec<(&'static str, i64)> = TABLE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let (Some(t), Some(name), Some(number), None) =
                (cols.next(), cols.next(), cols.next(), cols.next())
            else {
                panic!("expected three TSV columns: {line:?}");
            };
            assert!(
                !t.is_empty() && !name.is_empty() && !number.is_empty(),
                "empty column: {line:?}"
            );
            (t == table).then(|| {
                let number = number
                    .parse()
                    .unwrap_or_else(|_| panic!("{table} {name}: {number:?} is a number"));
                (name, number)
            })
        })
        .collect();
    assert!(!rows.is_empty(), "the fixture has a {table} table");
    rows
}

/// Every 1.5.5 `(name, number)` is in `now` with the same number, and no other name in `now` holds a number
/// 1.5.5 gave.
fn assert_frozen(table: &str, now: &[(&str, i64)]) {
    let was = numbered(table);
    for &(name, number) in &was {
        let held = now.iter().find(|(n, _)| *n == name).map(|&(_, v)| v);
        assert_eq!(
            held,
            Some(number),
            "{table} {name} was {number} in 1.5.5; a 1.5.5 number is never renumbered or dropped"
        );
    }
    for &(name, number) in now {
        if let Some(&(old, _)) = was.iter().find(|&&(_, v)| v == number) {
            assert_eq!(
                name, old,
                "{table} {number} was {old} in 1.5.5; {name} reuses it: give {name} the next free number"
            );
        }
    }
}

#[test]
fn the_1_5_5_export_streams_keep_their_numbers() {
    let by_position: Vec<(&str, i64)> = ExportStream::ALL
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_token(), i as i64))
        .collect();
    assert_frozen("stream", &by_position);
    let by_discriminant: Vec<(&str, i64)> = ExportStream::ALL
        .iter()
        .map(|&s| (s.as_token(), i64::from(s as u8)))
        .collect();
    assert_frozen("stream", &by_discriminant);
}

#[test]
fn the_1_5_5_export_fields_keep_their_bits() {
    let now: Vec<(&str, i64)> = ExportField::ALL
        .iter()
        .map(|&f| (f.as_token(), i64::from(f.bit())))
        .collect();
    assert_frozen("field", &now);
}

#[test]
fn the_1_5_5_hook_signals_keep_their_bits() {
    // A retired signal (`response_tokens_out`) keeps its place in `Signal::ALL`, so its bit stays taken.
    let now: Vec<(&str, i64)> = Signal::ALL
        .iter()
        .map(|&s| (s.name(), i64::from(s.bit())))
        .collect();
    assert_frozen("signal", &now);
}
