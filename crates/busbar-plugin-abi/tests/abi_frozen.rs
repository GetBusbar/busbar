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
//! hash (`<kind>.added <REVISION> 0x<ADDITIONS_FP>`), so an accidental addition, or an absence reading flipped
//! from strict to not-stated, moves a pinned value and fails here.

use busbar_plugin_abi as abi;

use abi::fp::CORE_FP;
use abi::versions::CORE;
use abi::{auth, export, hook, plane, secret, store, transport};

fn read(name: &str) -> String {
    let path = format!("{}/../../ci/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("ci/{name} is readable: {error}"))
}

/// Every kind, in the pin's order: (word, ABI, FP, REVISION, ADDITIONS_FP).
const KINDS: [(&str, u32, u64, u32, u64); 7] = [
    (
        "store",
        store::ABI,
        store::FP,
        store::REVISION,
        store::ADDITIONS_FP,
    ),
    (
        "secret",
        secret::ABI,
        secret::FP,
        secret::REVISION,
        secret::ADDITIONS_FP,
    ),
    (
        "auth",
        auth::ABI,
        auth::FP,
        auth::REVISION,
        auth::ADDITIONS_FP,
    ),
    (
        "hook",
        hook::ABI,
        hook::FP,
        hook::REVISION,
        hook::ADDITIONS_FP,
    ),
    (
        "export",
        export::ABI,
        export::FP,
        export::REVISION,
        export::ADDITIONS_FP,
    ),
    (
        "plane",
        plane::ABI,
        plane::FP,
        plane::REVISION,
        plane::ADDITIONS_FP,
    ),
    (
        "transport",
        transport::ABI,
        transport::FP,
        transport::REVISION,
        transport::ADDITIONS_FP,
    ),
];

/// The pin the code computes, line for line: the mechanism, every kind's fingerprint, every kind's revision and
/// additions hash, every vocabulary's fingerprint (Z2), then the pin's own rustc line (a toolchain pin, not
/// computed).
fn computed(pin: &str) -> String {
    let mut want = format!("mechanism {CORE} 0x{CORE_FP:016x}\n");
    for (word, abi, fp, _, _) in KINDS {
        want.push_str(&format!("{word} {abi} 0x{fp:016x}\n"));
    }
    for (word, _, _, revision, additions) in KINDS {
        want.push_str(&format!("{word}.added {revision} 0x{additions:016x}\n"));
    }
    for (name, fp) in abi::vocab::PINNED {
        want.push_str(&format!("vocab.{name} 0x{fp:016x}\n"));
    }
    if let Some(rustc) = pin.lines().find(|line| line.starts_with("rustc ")) {
        want.push_str(rustc);
        want.push('\n');
    }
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
    let want = computed(&pin);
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
    for (word, _, _, revision, additions) in KINDS {
        assert_eq!(
            revision, 1,
            "{word}: every kind's revision is 1 after the move"
        );
        let line = format!("{word}.added {revision} 0x{additions:016x}");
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
