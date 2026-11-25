// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 to 1.6.0 mapping of the wire names that live in this crate: the hook signals, the hook
//! rewrite reply keys, the hook budget-bucket keys, the export streams and the export fields.
//!
//! 1.6.0 is a breaking release and core names kinds, never a plugin, so some 1.5.5 names moved. This test
//! replaces the old rule that a 1.5.5 name never moves with a rule that nothing is dropped: the committed
//! data table `busbar-plugin-abi/tests/fixtures/abi-1.5.5-to-1.6.0.tsv` gives every row of
//! `abi-1.5.5.tsv` (signal, stream, field) exactly one 1.6.0 row, and every 1.6.0 name it states exists in
//! the 1.6.0 ABI at the stated number. A name removed from core is a row that says so (`-` and a note),
//! never an absent row. The table is data: keeping an old name would be a change to the table, and this test
//! then checks it against the code. It is published in `docs/migration-1.6.md` and
//! `docs/migration-1.6.md#plugin-authors-rebuild-against-the-160-sdk`.

use std::collections::HashSet;

use busbar_contract::export_calls::codes::ExportField;
use busbar_contract::export_stream::ExportStream;
use busbar_contract::hook_wire::reply::{parse_rewrite, REWRITE_REPLY_KEYS};
use busbar_contract::hooks::BudgetBucketState;
use busbar_contract::json::json;
use busbar_contract::signal::Signal;

const WAS: &str = include_str!("../../busbar-plugin-abi/tests/fixtures/abi-1.5.5.tsv");
const MAP: &str = include_str!("../../busbar-plugin-abi/tests/fixtures/abi-1.5.5-to-1.6.0.tsv");

/// The 1.5.5 rewrite reply keys at their position in the reply (1.5.5 `hook_wire/reply.rs`). They are JSON
/// keys, not rows of the binary ABI fixture, so the table that is the 1.5.5 record lives here.
const WAS_REWRITE_REPLY_KEYS: [(&str, &str); 2] = [("messages", "0"), ("tools", "1")];

/// The 1.5.5 keys of one budget bucket of the hook routing context (`context.budget[]`, 1.5.5
/// `crates/api/src/hooks.rs` `BudgetBucketState`), at their position in the bucket object. JSON keys,
/// not rows of the binary ABI fixture, so the table that is the 1.5.5 record lives here.
const WAS_BUDGET_BUCKET_KEYS: [(&str, &str); 7] = [
    ("bucket_id", "0"),
    ("budget_group", "1"),
    ("pool", "2"),
    ("spend_micros_at_current_rate", "3"),
    ("remaining_micros", "4"),
    ("window_start", "5"),
    ("budget_period", "6"),
];

/// A budget bucket carrying every key a bucket could carry, under its 1.5.5 name and its 1.6.0 name:
/// read into the 1.6.0 type and written back, it shows the keys 1.6.0 serializes, in their order.
const BUDGET_BUCKET_PROBE: &str = r#"{"bucket_id":"b","budget_group":"g","pool":"s","member_set":"s","spend_micros_at_current_rate":1,"remaining_micros":2,"window_start":3,"budget_period":"day","unit":"u","used":4,"remaining":5}"#;

/// The 1.6.0 budget-bucket keys, each at its position in the serialized bucket object.
fn budget_bucket_keys() -> Vec<(&'static str, i64)> {
    use busbar_contract::json::JsonContainerTrait as _;
    let bucket: BudgetBucketState =
        busbar_contract::json::parse_str(BUDGET_BUCKET_PROBE).expect("the probe reads as a bucket");
    let text = busbar_contract::json::to_string(&bucket).expect("a bucket serializes");
    let value = busbar_contract::json::parse_value(text.as_bytes()).expect("its JSON");
    let mut keys: Vec<(usize, String)> = value
        .as_object()
        .expect("a bucket is an object")
        .iter()
        .map(|(key, _)| {
            let at = text
                .find(&format!("\"{key}\":"))
                .expect("every key is in the text");
            (at, key.to_owned())
        })
        .collect();
    keys.sort();
    keys.into_iter()
        .zip(0_i64..)
        .map(|((_, key), position)| {
            let key: &'static str = key.leak();
            (key, position)
        })
        .collect()
}

/// One mapping row.
struct Row {
    kind: &'static str,
    was: &'static str,
    now: &'static str,
    number: &'static str,
    note: &'static str,
}

fn data_lines(text: &'static str) -> impl Iterator<Item = &'static str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

fn mapping() -> Vec<Row> {
    data_lines(MAP)
        .map(|line| {
            let cols: Vec<&'static str> = line.split('\t').collect();
            assert_eq!(cols.len(), 5, "five columns: {line:?}");
            Row {
                kind: cols[0],
                was: cols[1],
                now: cols[2],
                number: cols[3],
                note: cols[4],
            }
        })
        .collect()
}

/// The 1.5.5 fixture's `(mapping kind, name, number)` rows of the three vocabularies.
fn was() -> Vec<(&'static str, &'static str, &'static str)> {
    data_lines(WAS)
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let (Some(table), Some(name), Some(number), None) =
                (cols.next(), cols.next(), cols.next(), cols.next())
            else {
                panic!("expected three TSV columns: {line:?}");
            };
            assert!(
                !table.is_empty() && !name.is_empty() && !number.is_empty(),
                "empty column: {line:?}"
            );
            let kind = match table {
                "signal" => "hook-signal",
                "stream" => "export-stream",
                "field" => "export-field",
                _ => return None,
            };
            Some((kind, name, number))
        })
        .chain(
            WAS_REWRITE_REPLY_KEYS
                .iter()
                .map(|&(name, number)| ("hook-reply", name, number)),
        )
        .chain(
            WAS_BUDGET_BUCKET_KEYS
                .iter()
                .map(|&(name, number)| ("hook-budget", name, number)),
        )
        .collect()
}

/// The 1.6.0 `(name, number)` of every entry of one vocabulary.
fn now(kind: &str) -> Vec<(&'static str, i64)> {
    match kind {
        "hook-signal" => Signal::ALL
            .iter()
            .map(|&s| (s.name(), i64::from(s.bit())))
            .collect(),
        "export-stream" => ExportStream::ALL
            .iter()
            .map(|&s| (s.as_token(), i64::from(s as u8)))
            .collect(),
        "export-field" => ExportField::ALL
            .iter()
            .map(|&f| (f.as_token(), i64::from(f.bit())))
            .collect(),
        "hook-reply" => REWRITE_REPLY_KEYS
            .iter()
            .zip(0_i64..)
            .map(|(&key, position)| (key, position))
            .collect(),
        "hook-budget" => budget_bucket_keys(),
        other => panic!("no vocabulary {other}"),
    }
}

#[test]
fn every_1_5_5_name_has_exactly_one_1_6_0_row_and_nothing_else_is_there() {
    let rows = mapping();
    let was = was();
    assert!(!was.is_empty());
    for &(kind, name, _) in &was {
        let held = rows
            .iter()
            .filter(|row| row.kind == kind && row.was == name)
            .count();
        assert_eq!(held, 1, "{kind} {name} has exactly one 1.6.0 row");
    }
    for row in &rows {
        assert!(
            was.iter()
                .any(|&(kind, name, _)| kind == row.kind && name == row.was),
            "{} {} is no 1.5.5 name: the table maps 1.5.5 names only",
            row.kind,
            row.was
        );
    }
    assert_eq!(rows.len(), was.len());
}

#[test]
fn every_1_6_0_name_in_the_table_exists_in_the_1_6_0_abi_at_its_number() {
    for row in mapping() {
        let live = now(row.kind);
        if row.now == "-" {
            assert_eq!(
                row.number, "-",
                "{} {}: removed has no number",
                row.kind, row.was
            );
            assert!(
                row.note.starts_with("removed"),
                "{} {}: a removed name says so and why: {:?}",
                row.kind,
                row.was,
                row.note
            );
            assert!(
                !live.iter().any(|&(name, _)| name == row.was),
                "{} {} is removed from core but still defined",
                row.kind,
                row.was
            );
            continue;
        }
        let number: i64 = row
            .number
            .parse()
            .unwrap_or_else(|_| panic!("{} {}: {:?} is a number", row.kind, row.was, row.number));
        assert_eq!(
            live.iter()
                .find(|&&(name, _)| name == row.now)
                .map(|&(_, n)| n),
            Some(number),
            "{} {} -> {} must exist in the 1.6.0 ABI at {number}",
            row.kind,
            row.was,
            row.now
        );
        if row.now != row.was {
            assert!(
                !live.iter().any(|&(name, _)| name == row.was),
                "{} {} was renamed to {} but the old name is still defined",
                row.kind,
                row.was,
                row.now
            );
        }
    }
}

#[test]
fn a_1_6_0_name_is_the_target_of_one_row_and_a_stream_or_field_keeps_its_number() {
    let rows = mapping();
    let was = was();
    let mut seen = HashSet::new();
    for row in &rows {
        if row.now == "-" {
            continue;
        }
        assert!(
            seen.insert((row.kind, row.now)),
            "{} {} is the 1.6.0 name of two 1.5.5 names",
            row.kind,
            row.now
        );
        if row.kind != "hook-signal" {
            let old = was
                .iter()
                .find(|&&(kind, name, _)| kind == row.kind && name == row.was)
                .map(|&(_, _, number)| number);
            assert_eq!(
                old,
                Some(row.number),
                "{} {}: a stream's number and a field's bit never move",
                row.kind,
                row.was
            );
        }
    }
}

#[test]
fn only_the_hook_signals_after_the_removed_one_move_their_bit() {
    let rows = mapping();
    let mut removed_before = 0;
    let mut by_old: Vec<&Row> = rows.iter().filter(|r| r.kind == "hook-signal").collect();
    by_old.sort_by_key(|row| {
        was()
            .iter()
            .find(|&&(kind, name, _)| kind == "hook-signal" && name == row.was)
            .map(|&(_, _, number)| number.parse::<i64>().unwrap())
            .unwrap()
    });
    for (old_bit, row) in by_old.iter().enumerate() {
        if row.now == "-" {
            removed_before += 1;
            continue;
        }
        assert_eq!(
            row.number.parse::<usize>().unwrap(),
            old_bit - removed_before,
            "hook-signal {}: the catalog is append-only apart from the removed names",
            row.was
        );
    }
}

#[test]
fn every_number_and_bit_in_the_table_is_the_one_in_the_1_5_5_fixture_and_no_two_old_names_share_a_new_one(
) {
    let rows = mapping();
    let was = was();
    // A stream's number and a field's bit are the 1.5.5 fixture's, exactly; a signal's bit is its
    // 1.5.5 position less the removed signals before it (checked in the test below).
    let mut by_new: Vec<(&str, &str, &str)> = Vec::new();
    for row in &rows {
        let old_number = was
            .iter()
            .find(|&&(kind, name, _)| kind == row.kind && name == row.was)
            .map(|&(_, _, number)| number)
            .unwrap_or_else(|| panic!("{} {} is a 1.5.5 name", row.kind, row.was));
        if row.now == "-" {
            continue;
        }
        if row.kind != "hook-signal" {
            assert_eq!(
                row.number, old_number,
                "{} {}: the table's number is the fixture's",
                row.kind, row.was
            );
        }
        by_new.push((row.kind, row.now, row.was));
    }
    for (index, &(kind, new, old)) in by_new.iter().enumerate() {
        if let Some(&(_, _, other)) = by_new[index + 1..]
            .iter()
            .find(|&&(k, n, _)| k == kind && n == new)
        {
            panic!("{kind}: `{old}` and `{other}` both map to `{new}`");
        }
    }
    // Numbers are unique within one vocabulary too: two names never share a position.
    for kind in [
        "hook-signal",
        "hook-reply",
        "hook-budget",
        "export-stream",
        "export-field",
    ] {
        let mut numbers: Vec<&str> = rows
            .iter()
            .filter(|r| r.kind == kind && r.now != "-")
            .map(|r| r.number)
            .collect();
        let held = numbers.len();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), held, "{kind}: a number is held by two names");
    }
}

#[test]
fn a_rewrite_reply_carrying_a_renamed_1_5_5_key_is_refused_not_ignored() {
    let renamed: Vec<Row> = mapping()
        .into_iter()
        .filter(|row| row.kind == "hook-reply" && row.now != row.was)
        .collect();
    assert!(!renamed.is_empty());
    for row in renamed {
        for held in [json!([]), json!(null), json!([{}])] {
            let mut reply = json!({"messages": [{}]});
            reply[row.was] = held.clone();
            assert!(
                parse_rewrite(&reply).is_none(),
                "hook-reply {} -> {}: a reply carrying the 1.5.5 key ({held}) is refused",
                row.was,
                row.now
            );
            if row.now != "-" {
                reply[row.now] = json!([]);
                assert!(
                    parse_rewrite(&reply).is_none(),
                    "hook-reply {}: the old key beside the new one is refused",
                    row.was
                );
            }
        }
    }
    assert!(parse_rewrite(&json!({"messages": [{}], "definitions": []})).is_some());
}
