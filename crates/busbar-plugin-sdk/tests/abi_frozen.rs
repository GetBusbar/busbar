// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE FREEZE (INTERFACE-MOVE, freeze test): after the one interface move the plugin interface is frozen.
//! `crates/busbar-plugin-sdk/abi.frozen` is the pin the move ended at, and `crates/busbar-plugin-sdk/abi.pin` must stay byte-equal to it: a change to any
//! fingerprinted block moves the code's fingerprint, the pin tests (`fingerprint.rs`, `kind_fingerprints.rs`)
//! then ask for the pin to move, and this test refuses the pin moving away from the frozen file. Moving both is
//! an interface change: the `abi-frozen` repository check (tools/ci-checks) fails a pushed range whose commit
//! changes `crates/busbar-plugin-sdk/abi.frozen` without an `Owner-Ruling: <inbox id>` trailer.
//!
//! Row 24 (designer 2A, join gate R1): the pin also carries, per kind, its interface REVISION and its ADDITIONS
//! hash (`<kind>.added revision=<REVISION> floor=<MIN_REVISION> minor=<MINOR> 0x<ADDITIONS_FP>`; Z6 added the
//! floor and the second number), so an accidental addition, an absence reading flipped from strict to
//! not-stated, a raised floor or a moved second number moves a pinned value and fails here.

use busbar_plugin_sdk as abi;

use abi::fp::GENERIC_FP;
use abi::types::KindCode;
use abi::versions::{self, CORE};
use abi::{auth, export, hook, plane, secret, store, transport};

fn read(name: &str) -> String {
    let path = format!("{}/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{name} is readable: {error}"))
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

/// The core's BASE fingerprint: core 2.0's, the frozen first line of the core contract and its released line
/// (`pins/core.pin`, held equal by plugin-loader's released tests). A core second number above 0 only adds to the
/// generic section (`tests/abi_1_6_0_growth.rs`), so this never moves within core 2, while GENERIC_FP is the
/// fingerprint of the second number the source speaks.
const CORE_BASE: u64 = 0xb80f_d700_4d6e_c6ba;

/// The pin the code computes, line for line: the generic contract's frozen line (`generic`, the BASE: the
/// released `<CORE>.0` fingerprint), the core's revision line (`generic.minor`: the second number the source
/// speaks and its fingerprint, GENERIC_FP), every kind's fingerprint, every kind's `.added` line (revision,
/// floor, second number, additions hash). Every fingerprint is the FNV of a canonical section
/// (SDK-CRATE-DESIGN §4): the shared vocabularies are in the generic section (one alphabet, no line of their
/// own), and no toolchain line is needed (no fingerprint depends on how the compiler spells tokens).
fn computed() -> String {
    let mut want = format!("generic {CORE} 0x{CORE_BASE:016x}\n");
    // Every earlier core second number this source still stamps (core 2.1: stamping follows use), then the one it
    // speaks, each at its own fingerprint.
    for line in versions::CORE_CONTRACT.stamped {
        want.push_str(&format!(
            "generic.minor {} 0x{:016x}\n",
            line.version.second, line.wire
        ));
    }
    want.push_str(&format!(
        "generic.minor {} 0x{GENERIC_FP:016x}\n",
        versions::CORE_MINOR
    ));
    for (word, _, abi, fp, _, _) in KINDS {
        want.push_str(&format!("{word} {abi} 0x{fp:016x}\n"));
    }
    for (word, kind, _, _, revision, additions) in KINDS {
        want.push_str(&added_line(word, kind, revision, additions));
        want.push('\n');
    }
    want
}

/// The freeze: the pin is the frozen file, byte for byte, but for the core revision lines (`generic.minor <n>`) the
/// source added above the frozen file's (core 2.2, owner, rc1 stage 2: the frozen file stays byte-identical and the
/// pin gains the line). Those appended lines are consecutive second numbers, the last the one the source speaks; with
/// them taken out the pin is the frozen file. Nothing else may differ.
#[test]
fn the_pin_is_the_frozen_interface() {
    let frozen = read("abi.frozen");
    let minor_of = |line: &str| -> Option<u32> {
        line.strip_prefix("generic.minor ")?
            .split(' ')
            .next()?
            .parse()
            .ok()
    };
    let frozen_top = frozen.lines().filter_map(minor_of).max().unwrap_or(0);
    let pin = read("abi.pin");
    let added: Vec<u32> = pin
        .lines()
        .filter_map(minor_of)
        .filter(|&minor| minor > frozen_top)
        .collect();
    let want: Vec<u32> = (frozen_top + 1..=versions::CORE_MINOR).collect();
    assert_eq!(
        added, want,
        "abi.pin's core revision lines above abi.frozen's are each second number up to the one the source speaks"
    );
    let less_added: String = pin
        .lines()
        .filter(|line| minor_of(line).is_none_or(|minor| minor <= frozen_top))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(
        less_added, frozen,
        "crates/busbar-plugin-sdk/abi.pin moved away from crates/busbar-plugin-sdk/abi.frozen: the plugin interface is frozen; an interface change moves \
         both in a commit carrying `Owner-Ruling: <inbox id>`"
    );
}

/// The whole pin is what the code computes (prints the complete file to write into crates/busbar-plugin-sdk/abi.pin AND
/// crates/busbar-plugin-sdk/abi.frozen when it is not).
#[test]
fn the_pin_states_every_fingerprint_revision_and_additions_hash() {
    let pin = read("abi.pin");
    let want = computed();
    assert_eq!(
        pin, want,
        "crates/busbar-plugin-sdk/abi.pin must be the computed pin; write the right-hand side into crates/busbar-plugin-sdk/abi.pin and crates/busbar-plugin-sdk/abi.frozen \
         (one commit, with an Owner-Ruling trailer)"
    );
}

/// Every kind states its `.added` line: revision, floor, second number and additions hash (row 24). The revision
/// is whatever the pin line carries (Z8: no `revision == 1` special case; ADDED starts at 2 in kind!).
#[test]
fn every_kind_states_its_additions_line() {
    let pin = read("abi.pin");
    for (word, kind, _, _, revision, additions) in KINDS {
        let line = added_line(word, kind, revision, additions);
        assert!(
            pin.lines().any(|have| have == line),
            "crates/busbar-plugin-sdk/abi.pin has no `{line}` line"
        );
    }
}

/// Z2, one alphabet: a kind names the vocabulary it uses (its `USES_*` line renders the name, never a value),
/// and every vocabulary is part of the generic section, so a vocabulary edit moves GENERIC_FP (the pinned
/// `generic` line) and no kind fingerprint. A vocabulary has no pin line of its own.
#[test]
fn every_vocabulary_is_generic() {
    use abi::vocab;
    let pin = read("abi.pin");
    assert!(
        !pin.lines().any(|line| line.starts_with("vocab.")),
        "a vocabulary has no pin line"
    );
    for (name, fp) in [
        ("head1", vocab::head1::FP),
        ("identity1", vocab::identity1::FP),
        ("conversation1", vocab::conversation1::FP),
        ("net1", vocab::net1::FP),
        ("route1", vocab::route1::FP),
    ] {
        assert_eq!(fp, GENERIC_FP, "{name} is covered by GENERIC_FP");
        let prefix = format!("BBC_GENERIC_VOCAB_{}_", name.to_uppercase());
        assert!(abi::fp::section::GENERIC.contains(&prefix), "{prefix}");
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
    // Every kind-shaped line of the pin (a first field with no `.`, not the generic line)
    // names a KindCode.
    let pin = read("abi.pin");
    for line in pin.lines() {
        let first = line.split(' ').next().unwrap_or("");
        if !first.contains('.') && first != "generic" {
            assert!(
                KindCode::ALL.iter().any(|kind| kind.word() == first),
                "crates/busbar-plugin-sdk/abi.pin line {line:?} names no kind"
            );
        }
    }
}

/// Z6 (designer 2A-move 15:52): each kind's floor (`versions::min_revision_of`: raising one refuses old
/// images) and its second number (`MINOR`) are on its `.added` line, the core's second number (`CORE_MINOR`)
/// on the `generic.minor` line (with its fingerprint), and no toolchain line is left (a fingerprint is a
/// section's FNV, whatever rustc builds it). Independent of the hash values.
#[test]
fn every_floor_and_second_number_is_pinned_and_no_toolchain_line_is() {
    let pin = read("abi.pin");
    for (word, kind, _, _, revision, _) in KINDS {
        let floor = versions::min_revision_of(kind);
        let minor = versions::minor_of(kind);
        let head = format!("{word}.added revision={revision} floor={floor} minor={minor} 0x");
        assert!(
            pin.lines().any(|line| line.starts_with(&head)),
            "crates/busbar-plugin-sdk/abi.pin has no `{head}<ADDITIONS_FP>` line"
        );
    }
    let core = format!("generic.minor {} 0x", versions::CORE_MINOR);
    assert!(
        pin.lines().any(|line| line.starts_with(&core)),
        "crates/busbar-plugin-sdk/abi.pin has no `{core}<GENERIC_FP>` line"
    );
    assert!(
        !pin.lines().any(|line| line.starts_with("rustc ")),
        "abi.pin carries no toolchain line: no fingerprint depends on the toolchain"
    );
}
