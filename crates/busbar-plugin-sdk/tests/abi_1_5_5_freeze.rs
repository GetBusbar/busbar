// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The owner's ABI rules for release 1.6.0, checked against 1.5.5's plugin ABI as
//! `tests/fixtures/abi-1.5.5.tsv` records it (extracted once from the v1.5.5 source; never edited):
//!
//! 1. ABI-VERSION: each contract's first number is exactly its 1.5.5 number plus one: one move for the whole
//!    release, however many changes it carries. A kind 1.5.5 did not have starts at 1. The release line is
//!    `first.0`.
//! 2. Freeze: every number 1.5.5 gave a name keeps that name. A 1.5.5 name may be retired (its number then
//!    stays unused), but its number is never given to another name and the name never moves to another number.
//!
//! busbar-contract's `tests/abi_1_5_5_wire_mapping.rs` checks the vocabularies that live there (export streams and
//! fields, hook signals) against the same fixture and `tests/fixtures/abi-1.5.5-to-1.6.0.tsv`: 1.6.0 renamed some
//! of those names, so there a 1.5.5 name has exactly one 1.6.0 row instead of keeping its spelling. The export
//! stream numbers below are checked here under their 1.6.0 names, read back to 1.5.5's through that table.

use busbar_plugin_sdk as abi;

use abi::host::level;
use abi::types::KindCode;
use abi::versions;

const TABLE: &str = include_str!("fixtures/abi-1.5.5.tsv");
const MAPPING: &str = include_str!("fixtures/abi-1.5.5-to-1.6.0.tsv");

/// The 1.5.5 name of the 1.6.0 export stream `now`, per the mapping table.
fn stream_was(now: &str) -> &'static str {
    MAPPING
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let (kind, was, new) = (cols.next()?, cols.next()?, cols.next()?);
            (kind == "export-stream" && new == now).then_some(was)
        })
        .next()
        .unwrap_or_else(|| panic!("export stream {now} is in the mapping table"))
}

/// The `(name, number)` rows of one table of the fixture.
fn rows(table: &str) -> Vec<(&'static str, &'static str)> {
    TABLE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let (t, name, number) = (cols.next()?, cols.next()?, cols.next()?);
            assert!(cols.next().is_none(), "three columns: {line:?}");
            (t == table).then_some((name, number))
        })
        .collect()
}

/// The fixture's numbered rows of `table`.
fn numbered(table: &str) -> Vec<(&'static str, i64)> {
    let rows = rows(table);
    assert!(!rows.is_empty(), "the fixture has a {table} table");
    rows.into_iter()
        .map(|(name, n)| {
            let n = n
                .parse()
                .unwrap_or_else(|_| panic!("{table} {name}: {n:?} is a number"));
            (name, n)
        })
        .collect()
}

/// Rule 2 over one table: every 1.5.5 `(name, number)` is in `now` with the same number unless `retired` names
/// it, and no other name in `now` holds a number 1.5.5 gave.
fn assert_frozen(table: &str, now: &[(&str, i64)], retired: &[&str]) {
    let was = numbered(table);
    for &(name, number) in &was {
        let held = now.iter().find(|(n, _)| *n == name).map(|&(_, v)| v);
        if retired.contains(&name) {
            assert_eq!(
                held, None,
                "{table} {name} is listed as retired but is still defined"
            );
        } else {
            assert_eq!(
                held,
                Some(number),
                "{table} {name} was {number} in 1.5.5; a 1.5.5 number is never renumbered"
            );
        }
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

fn kinds() -> Vec<KindCode> {
    (1..).map_while(KindCode::from_raw).collect()
}

fn kind_named(word: &str) -> Option<KindCode> {
    kinds().into_iter().find(|kind| kind.word() == word)
}

#[test]
fn the_release_moves_each_abi_version_exactly_once_from_1_5_5() {
    let was = numbered("version");
    for &(contract, number) in &was {
        let now = if contract == "core" {
            versions::CORE
        } else {
            let kind = kind_named(contract)
                .unwrap_or_else(|| panic!("1.5.5's kind {contract} is still a kind"));
            versions::abi_of(kind)
        };
        assert_eq!(
            i64::from(now),
            number + 1,
            "{contract} was {number} in 1.5.5, so 1.6.0 speaks exactly {}: one move per release",
            number + 1
        );
    }
    for kind in kinds() {
        if !was.iter().any(|&(contract, _)| contract == kind.word()) {
            assert_eq!(
                versions::abi_of(kind),
                1,
                "{} is new in 1.6.0, so its first number is 1",
                kind.word()
            );
        }
        assert_eq!(
            versions::minor_of(kind),
            0,
            "{}'s 1.6.0 line is first.0",
            kind.word()
        );
    }
    // Core 1.6.0 speaks 2.3: REC_SEALED (2.1, PM ABI ruling, 2 Dec), host CBC/PBKDF2 algorithms (2.2, owner,
    // rc1 stage 2), and AnswerSlab (2.3, owner ruling OWNER-ANSWERSLAB-ABI-2026-12-22), each added over the
    // line before it; the first number stays 2.
    assert_eq!(versions::CORE_MINOR, 3, "core's 1.6.0 line is first.3");
    assert_eq!(versions::CORE_CONTRACT.speaks.first, versions::CORE);
    for (kind, module) in [
        (
            abi::kinds::store::store::KIND,
            abi::kinds::store::store::ABI,
        ),
        (abi::secret::KIND, abi::secret::ABI),
        (abi::auth::KIND, abi::auth::ABI),
        (abi::hook::KIND, abi::hook::ABI),
        (abi::export::KIND, abi::export::ABI),
        (abi::plane::KIND, abi::plane::ABI),
        (abi::transport::KIND, abi::transport::ABI),
    ] {
        assert_eq!(module, versions::abi_of(kind), "{}", kind.word());
    }
}

#[test]
fn every_1_5_5_kind_word_is_still_that_kind() {
    for (word, _) in rows("kind") {
        assert!(
            kind_named(word).is_some(),
            "1.5.5's kind word {word} names a kind in 1.6.0"
        );
    }
}

#[test]
fn the_1_5_5_log_levels_keep_their_numbers() {
    let now = [
        ("error", i64::from(level::ERROR)),
        ("warn", i64::from(level::WARN)),
        ("info", i64::from(level::INFO)),
        ("debug", i64::from(level::DEBUG)),
        ("trace", i64::from(level::TRACE)),
    ];
    // 1.6.0 has no OFF: a sink is simply not given. 0 stays unused.
    assert_frozen("level", &now, &["off"]);
}

#[test]
fn the_1_5_5_export_streams_keep_their_numbers() {
    let now = [
        ("metrics", i64::from(abi::export::STREAM_METRICS)),
        ("logs", i64::from(abi::export::STREAM_LOGS)),
        ("traces", i64::from(abi::export::STREAM_TRACES)),
        ("costs", i64::from(abi::export::STREAM_COSTS)),
        ("routing", i64::from(abi::export::STREAM_ROUTING)),
        ("events", i64::from(abi::export::STREAM_EVENTS)),
        ("identity", i64::from(abi::export::STREAM_IDENTITY)),
        ("content", i64::from(abi::export::STREAM_CONTENT)),
    ];
    // "content" is new in 1.6.0 and has no 1.5.5 name.
    let now: Vec<(&str, i64)> = now
        .iter()
        .map(|&(name, number)| {
            (
                if name == "content" {
                    name
                } else {
                    stream_was(name)
                },
                number,
            )
        })
        .collect();
    // F10: 1.5.5's prompts (7) and completions (8) are retired, their numbers held by no stream.
    assert_eq!(abi::export::RETIRED_STREAMS, &[7, 8]);
    assert_frozen("stream", &now, &["prompts", "completions"]);
}

/// 1.5.5's status codes were what its `busbar_call` returned. 1.6.0 exports none of 1.5.5's entry symbols (an
/// image is the one `busbar_plugin` symbol), so a 1.6.0 engine never reads a 1.5.5 status: its own statuses are
/// a new namespace, and a 1.5.5 image is refused before any call.
#[test]
fn no_1_5_5_entry_symbol_is_reused() {
    let symbol = abi::plugin::SYMBOL
        .strip_suffix(b"\0")
        .expect("the symbol is NUL-terminated");
    let old = rows("symbol");
    assert!(old.iter().any(|&(name, _)| name == "busbar_call"));
    for (name, _) in old {
        assert_ne!(
            symbol,
            name.as_bytes(),
            "1.6.0's entry symbol must not reuse 1.5.5's {name}"
        );
    }
    assert_eq!(numbered("status").len(), 5);
}
