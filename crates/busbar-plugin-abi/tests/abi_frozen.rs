// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE FREEZE (INTERFACE-MOVE, freeze test): after the one interface move the plugin interface is frozen.
//! `ci/abi.frozen` is the pin the move ended at, and `ci/abi.pin` must stay byte-equal to it: a change to any
//! fingerprinted block moves the code's fingerprint, the pin tests (`fingerprint.rs`, `kind_fingerprints.rs`)
//! then ask for the pin to move, and this test refuses the pin moving away from the frozen file. Moving both is
//! an interface change: the `abi-frozen` repository check (tools/ci-checks) fails a pushed range whose commit
//! changes `ci/abi.frozen` without an `Owner-Ruling: <inbox id>` trailer.
//!
//! Row 24 (designer 2A, join gate R1): the pin also carries, per kind, its interface REVISION and its ADDITIONS
//! hash (`<kind>.added revision=<REVISION> floor=<MIN_REVISION> minor=<MINOR> 0x<ADDITIONS_FP>`; Z6 added the
//! floor and the second number), so an accidental addition, an absence reading flipped from strict to
//! not-stated, a raised floor or a moved second number moves a pinned value and fails here.

use busbar_plugin_abi as abi;

use abi::fp::CORE_FP;
use abi::types::KindCode;
use abi::versions::{self, CORE};
use abi::{auth, export, hook, plane, secret, store, transport};

fn read(name: &str) -> String {
    let path = format!("{}/../../ci/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("ci/{name} is readable: {error}"))
}

/// Every kind, in the pin's order (= `KindCode::ALL`, Z5): (word, KIND, ABI, FP, REVISION, ADDITIONS_FP).
const KINDS: [(&str, KindCode, u32, u64, u32, u64); 7] = [
    (
        "store",
        store::KIND,
        store::ABI,
        store::FP,
        store::REVISION,
        store::ADDITIONS_FP,
    ),
    (
        "secret",
        secret::KIND,
        secret::ABI,
        secret::FP,
        secret::REVISION,
        secret::ADDITIONS_FP,
    ),
    (
        "auth",
        auth::KIND,
        auth::ABI,
        auth::FP,
        auth::REVISION,
        auth::ADDITIONS_FP,
    ),
    (
        "hook",
        hook::KIND,
        hook::ABI,
        hook::FP,
        hook::REVISION,
        hook::ADDITIONS_FP,
    ),
    (
        "export",
        export::KIND,
        export::ABI,
        export::FP,
        export::REVISION,
        export::ADDITIONS_FP,
    ),
    (
        "plane",
        plane::KIND,
        plane::ABI,
        plane::FP,
        plane::REVISION,
        plane::ADDITIONS_FP,
    ),
    (
        "transport",
        transport::KIND,
        transport::ABI,
        transport::FP,
        transport::REVISION,
        transport::ADDITIONS_FP,
    ),
];

/// One kind's `.added` line (row 24, Z6): its interface revision, its floor (the lowest revision the engine
/// admits), its contract's second number, and its additions hash.
fn added_line(word: &str, kind: KindCode, revision: u32, additions: u64) -> String {
    let floor = versions::min_revision_of(kind);
    let minor = versions::minor_of(kind);
    format!("{word}.added revision={revision} floor={floor} minor={minor} 0x{additions:016x}")
}

/// The pin the code computes, line for line: the mechanism and the core's second number, every kind's
/// fingerprint, every kind's `.added` line (revision, floor, second number, additions hash), every vocabulary's
/// fingerprint (Z2), then the toolchain line: rust-toolchain.toml's channel (Z6: checked, never copied from the
/// pin; `stringify!` spelling, and so every fingerprint, is the toolchain's).
fn computed() -> String {
    let mut want = format!("mechanism {CORE} 0x{CORE_FP:016x}\n");
    want.push_str(&format!("mechanism.minor {}\n", versions::CORE_MINOR));
    for (word, _, abi, fp, _, _) in KINDS {
        want.push_str(&format!("{word} {abi} 0x{fp:016x}\n"));
    }
    for (word, kind, _, _, revision, additions) in KINDS {
        want.push_str(&added_line(word, kind, revision, additions));
        want.push('\n');
    }
    for (name, fp) in abi::vocab::PINNED {
        want.push_str(&format!("vocab.{name} 0x{fp:016x}\n"));
    }
    want.push_str(&format!("rustc {}\n", toolchain()));
    want
}

/// The freeze: the pin is the frozen file, byte for byte.
#[test]
fn the_pin_is_the_frozen_interface() {
    assert_eq!(
        read("abi.pin"),
        read("abi.frozen"),
        "ci/abi.pin moved away from ci/abi.frozen: the plugin interface is frozen; an interface change moves \
         both in a commit carrying `Owner-Ruling: <inbox id>`"
    );
}

/// The whole pin is what the code computes (prints the complete file to write into ci/abi.pin AND
/// ci/abi.frozen when it is not).
#[test]
fn the_pin_states_every_fingerprint_revision_and_additions_hash() {
    let pin = read("abi.pin");
    let want = computed();
    assert_eq!(
        pin, want,
        "ci/abi.pin must be the computed pin; write the right-hand side into ci/abi.pin and ci/abi.frozen \
         (one commit, with an Owner-Ruling trailer)"
    );
}

/// Every kind's revision is 1 after the move and states its additions hash (row 24: all current items are BASE).
#[test]
fn every_kind_is_at_revision_one_with_its_additions_hash_pinned() {
    let pin = read("abi.pin");
    for (word, kind, _, _, revision, additions) in KINDS {
        assert_eq!(
            revision, 1,
            "{word}: every kind's revision is 1 after the move"
        );
        let line = added_line(word, kind, revision, additions);
        assert!(
            pin.lines().any(|have| have == line),
            "ci/abi.pin has no `{line}` line"
        );
    }
}

/// Z2 (designer 2A-move 15:52): a kind's `USES_*` const hashes the PATH of a vocabulary's fingerprint, not its
/// value, so editing a vocabulary moved no kind fingerprint. Each vocabulary's own fingerprint is pinned on a
/// `vocab.<name> 0x<FP>` line.
#[test]
fn every_vocabulary_fingerprint_is_pinned() {
    use abi::vocab;
    let pin = read("abi.pin");
    for (name, fp) in [
        ("head1", vocab::head1::FP),
        ("identity1", vocab::identity1::FP),
        ("conversation1", vocab::conversation1::FP),
        ("net1", vocab::net1::FP),
        ("route1", vocab::route1::FP),
    ] {
        let line = format!("vocab.{name} 0x{fp:016x}");
        assert!(
            pin.lines().any(|have| have == line),
            "ci/abi.pin has no `{line}` line"
        );
        assert!(
            vocab::PINNED.contains(&(name, fp)),
            "vocab::PINNED names {name}"
        );
    }
}

/// `vocab::PINNED` is every `vocab!` module of src/vocab.rs, in declaration order: a new vocabulary without
/// its pin line fails here (read from the source, so the list cannot drift from the modules).
#[test]
fn every_vocabulary_module_is_in_the_pinned_list() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/vocab.rs");
    let source = std::fs::read_to_string(path).expect("src/vocab.rs is readable");
    let mut module = None;
    let mut found: Vec<&str> = Vec::new();
    for line in source.lines() {
        if let Some(rest) = line.strip_prefix("pub mod ") {
            module = rest.split([' ', '{']).next();
        } else if line.trim_start().starts_with("vocab! {") {
            let name = module.expect("a vocab! body sits in a top-level module");
            assert!(!found.contains(&name), "{name}: one vocab! body per module");
            found.push(name);
        }
    }
    assert!(found.contains(&"route1"), "the scan finds a known module");
    let pinned: Vec<&str> = abi::vocab::PINNED.iter().map(|(name, _)| *name).collect();
    assert_eq!(pinned, found, "vocab::PINNED is every vocabulary module");
}

/// Z5 (designer 2A-move 15:52): KINDS is a hand-written list; it is tied to `KindCode`, so a new kind with no
/// pin line fails here. `KindCode::ALL` is every code (`from_raw` names no other, and the match below lists
/// every variant with no wildcard, so a new variant does not compile until it is placed), and KINDS is ALL in
/// order, each row its own kind's module (its `KIND`, `ABI` and `REVISION`).
#[test]
fn kinds_is_every_kind_code_in_order() {
    let raw = |kind: KindCode| -> u32 {
        match kind {
            KindCode::Store => 1,
            KindCode::Secret => 2,
            KindCode::Auth => 3,
            KindCode::Hook => 4,
            KindCode::Export => 5,
            KindCode::Plane => 6,
            KindCode::Transport => 7,
        }
    };
    let named: Vec<KindCode> = (0..=255u32).filter_map(KindCode::from_raw).collect();
    assert_eq!(
        named,
        KindCode::ALL,
        "KindCode::ALL is every code from_raw names"
    );
    for kind in KindCode::ALL {
        assert_eq!(kind as u32, raw(kind), "{}", kind.word());
    }
    assert_eq!(
        KINDS.len(),
        KindCode::ALL.len(),
        "KINDS has one row per KindCode"
    );
    for (row, kind) in KINDS.iter().zip(KindCode::ALL) {
        let (word, code, abi, _, revision, _) = *row;
        assert_eq!(
            (word, code),
            (kind.word(), kind),
            "KINDS is KindCode::ALL in order"
        );
        assert_eq!(abi, versions::abi_of(kind), "{word}::ABI");
        assert_eq!(revision, versions::revision_of(kind), "{word}::REVISION");
    }
    // Every kind-shaped line of the pin (a first field with no `.`, not the mechanism or toolchain line)
    // names a KindCode.
    let pin = read("abi.pin");
    for line in pin.lines() {
        let first = line.split(' ').next().unwrap_or("");
        if !first.contains('.') && first != "mechanism" && !line.starts_with("rustc ") {
            assert!(
                KindCode::ALL.iter().any(|kind| kind.word() == first),
                "ci/abi.pin line {line:?} names no kind"
            );
        }
    }
}

/// The repository's pinned toolchain: `channel = "<version>"` in rust-toolchain.toml (the one CI builds with).
fn toolchain() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rust-toolchain.toml");
    let text = std::fs::read_to_string(path).expect("rust-toolchain.toml is readable");
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("channel"))
        .expect("rust-toolchain.toml has a channel line");
    line.split('"')
        .nth(1)
        .expect("the channel is a quoted version")
        .to_owned()
}

/// Z6 (designer 2A-move 15:52): each kind's floor (`versions::min_revision_of`: raising one refuses old
/// images) and its second number (`MINOR`) are on its `.added` line, the core's second number (`CORE_MINOR`)
/// on the `mechanism.minor` line, and the toolchain line is the repository's pinned toolchain
/// (rust-toolchain.toml), checked, not copied from the pin. Independent of the hash values.
#[test]
fn every_floor_and_second_number_is_pinned_and_the_toolchain_line_is_checked() {
    let pin = read("abi.pin");
    for (word, kind, _, _, revision, _) in KINDS {
        let floor = versions::min_revision_of(kind);
        let minor = versions::minor_of(kind);
        let head = format!("{word}.added revision={revision} floor={floor} minor={minor} 0x");
        assert!(
            pin.lines().any(|line| line.starts_with(&head)),
            "ci/abi.pin has no `{head}<ADDITIONS_FP>` line"
        );
    }
    let core = format!("mechanism.minor {}", versions::CORE_MINOR);
    assert!(
        pin.lines().any(|line| line == core),
        "ci/abi.pin has no `{core}` line"
    );
    let rustc = format!("rustc {}", toolchain());
    assert!(
        pin.lines().any(|line| line == rustc),
        "ci/abi.pin's toolchain line is not `{rustc}` (rust-toolchain.toml)"
    );
}
