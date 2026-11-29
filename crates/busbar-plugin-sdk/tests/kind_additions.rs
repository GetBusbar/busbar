// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-kind additions pin (INTERFACE-MOVE row 24, designer 2A R1, 15:28; designer 2A-move Z6). Beside each
//! kind's `<kind> <ABI> 0x<FP>` line, `crates/busbar-plugin-sdk/abi.pin` carries one
//! `<kind>.added revision=<REVISION> floor=<MIN_REVISION> minor=<MINOR> 0x<ADDITIONS_FP>` line: the kind's
//! interface revision, the lowest revision the engine admits, the contract's second number, and the hash of its
//! ADDED items (names, numbers, `since` and `absent`). So an accidental addition, a moved `since`, a flip of
//! `absent = strict` to `not_stated`, a raised floor or a moved second number fails here until the pin moves
//! with it, exactly as a change to a BASE item fails `kind_fingerprints.rs`.

use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::{auth, export, hook, plane, secret, store, transport, versions};

/// One pinned additions line: (kind word, revision, floor, second number, additions hash).
type Pinned<'a> = (&'a str, u32, u32, u32, u64);

/// The one form of an additions pin line:
/// `<kind>.added revision=<REVISION> floor=<MIN_REVISION> minor=<MINOR> 0x<ADDITIONS_FP>`, each number in
/// decimal, the hash as 16 lower-case hex digits, one space between fields.
fn additions_line(word: &str, revision: u32, floor: u32, minor: u32, fp: u64) -> String {
    format!("{word}.added revision={revision} floor={floor} minor={minor} 0x{fp:016x}")
}

/// One decimal field `<key>=<digits>`: no sign, no leading zero.
fn number(field: &str, key: &str) -> Option<u32> {
    let digits = field.strip_prefix(key)?.strip_prefix('=')?;
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    digits.parse().ok()
}

/// Reads one additions pin line. Any other line, and any other form of this one (a sign, a leading zero, a
/// missing or reordered field, upper-case or short hex, an extra field), is `None`.
fn parse_additions_line(line: &str) -> Option<Pinned<'_>> {
    let mut fields = line.split(' ');
    let word = fields.next()?.strip_suffix(".added")?;
    let revision = number(fields.next()?, "revision")?;
    let floor = number(fields.next()?, "floor")?;
    let minor = number(fields.next()?, "minor")?;
    let hex = fields.next()?.strip_prefix("0x")?;
    if fields.next().is_some()
        || word.is_empty()
        || hex.len() != 16
        || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    Some((
        word,
        revision,
        floor,
        minor,
        u64::from_str_radix(hex, 16).ok()?,
    ))
}

/// Every additions line of `crates/busbar-plugin-sdk/abi.pin`: a line whose first field ends in `.added` must parse.
fn pinned_additions() -> Vec<(String, u32, u32, u32, u64)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/abi.pin");
    let pin = std::fs::read_to_string(path).expect("crates/busbar-plugin-sdk/abi.pin is readable");
    pin.lines()
        .filter(|line| {
            line.split(' ')
                .next()
                .is_some_and(|first| first.ends_with(".added"))
        })
        .map(|line| {
            let (word, revision, floor, minor, fp) =
                parse_additions_line(line).unwrap_or_else(|| {
                    panic!(
                        "crates/busbar-plugin-sdk/abi.pin: {line:?} is not `<kind>.added revision=<n> floor=<n> minor=<n> 0x<16 hex>`"
                    )
                });
            (word.to_owned(), revision, floor, minor, fp)
        })
        .collect()
}

/// The code's value of every kind: (KIND, REVISION, ADDITIONS_FP).
fn code_additions() -> [(KindCode, u32, u64); 7] {
    [
        (store::KIND, store::REVISION, store::ADDITIONS_FP),
        (secret::KIND, secret::REVISION, secret::ADDITIONS_FP),
        (auth::KIND, auth::REVISION, auth::ADDITIONS_FP),
        (hook::KIND, hook::REVISION, hook::ADDITIONS_FP),
        (export::KIND, export::REVISION, export::ADDITIONS_FP),
        (plane::KIND, plane::REVISION, plane::ADDITIONS_FP),
        (
            transport::KIND,
            transport::REVISION,
            transport::ADDITIONS_FP,
        ),
    ]
}

#[test]
fn the_additions_pin_line_has_one_form() {
    let line = additions_line("plane", 3, 2, 1, 0x00ab_cdef_0123_4567);
    assert_eq!(
        line,
        "plane.added revision=3 floor=2 minor=1 0x00abcdef01234567"
    );
    assert_eq!(
        parse_additions_line(&line),
        Some(("plane", 3, 2, 1, 0x00ab_cdef_0123_4567))
    );
    for other in [
        "plane 1 0x2f231dfbd518ed11",
        "generic 2 0x4e5578754a73faf0",
        "generic.minor 0",
        "rustc 1.98.0",
        "plane.added 1 0x00abcdef01234567",
        ".added revision=1 floor=1 minor=0 0x00abcdef01234567",
        "plane.added revision=+1 floor=1 minor=0 0x00abcdef01234567",
        "plane.added revision=01 floor=1 minor=0 0x00abcdef01234567",
        "plane.added revision= floor=1 minor=0 0x00abcdef01234567",
        "plane.added floor=1 revision=1 minor=0 0x00abcdef01234567",
        "plane.added revision=1 minor=0 0x00abcdef01234567",
        "plane.added revision=1 floor=1 0x00abcdef01234567",
        "plane.added revision=1 floor=1 minor=0 0x00ABCDEF01234567",
        "plane.added revision=1 floor=1 minor=0 0xabcdef01234567",
        "plane.added revision=1 floor=1 minor=0 00abcdef01234567",
        "plane.added revision=1 floor=1 minor=0 0x00abcdef01234567 x",
        "plane.added  revision=1 floor=1 minor=0 0x00abcdef01234567",
        "plane.added revision=1 floor=1 minor=0",
    ] {
        assert_eq!(parse_additions_line(other), None, "{other:?}");
    }
}

/// d2A R1, Z6: each kind's REVISION, floor (`versions::min_revision_of`), second number (`MINOR`) and
/// ADDITIONS_FP equal its `.added` line in `crates/busbar-plugin-sdk/abi.pin`, exactly one line per kind, and no line names a kind
/// this source does not have.
#[test]
fn every_kinds_revision_and_additions_hash_are_pinned() {
    let pinned = pinned_additions();
    for (kind, revision, fp) in code_additions() {
        let word = kind.word();
        assert_eq!(
            revision,
            versions::revision_of(kind),
            "{word}::REVISION is versions::revision_of"
        );
        let floor = versions::min_revision_of(kind);
        let minor = versions::minor_of(kind);
        let want = additions_line(word, revision, floor, minor, fp);
        let lines: Vec<_> = pinned.iter().filter(|p| p.0 == word).collect();
        assert_eq!(
            lines.len(),
            1,
            "crates/busbar-plugin-sdk/abi.pin must hold exactly one line: {want}"
        );
        assert_eq!(
            (lines[0].1, lines[0].2, lines[0].3, lines[0].4),
            (revision, floor, minor, fp),
            "crates/busbar-plugin-sdk/abi.pin must pin {word}'s revision, floor, second number and additions hash; set the line to: \
             {want}"
        );
    }
    for (word, _, _, _, _) in &pinned {
        assert!(
            code_additions().iter().any(|c| c.0.word() == word.as_str()),
            "crates/busbar-plugin-sdk/abi.pin names an additions line for {word:?}, which is not a kind"
        );
    }
}

/// Z5 (designer 2A-move 15:52): `code_additions` is hand-written; it is every `KindCode`, in order, so a new
/// kind with no entry (and so no `.added` line demanded) fails.
#[test]
fn code_additions_is_every_kind_code() {
    let codes: Vec<KindCode> = code_additions().iter().map(|kind| kind.0).collect();
    assert_eq!(
        codes,
        KindCode::ALL,
        "every KindCode, in order, has its additions line demanded"
    );
}
