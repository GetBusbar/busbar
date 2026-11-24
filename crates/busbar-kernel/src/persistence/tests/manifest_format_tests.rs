// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §6a: admission classifies the manifest's record format, it does not just
//! refuse. `decode` still admits only a current manifest.

use super::*;

fn manifest(format: [u32; 4], tail: u32) -> Vec<u8> {
    let mut bytes = Manifest {
        dataset: DatasetId([1; 16]),
        registrar: WriterAuthority {
            writer_epoch: 1,
            writer: [2; 16],
            execution_epoch: 1,
        },
        format: RECORD_FORMAT,
    }
    .encode()
    .to_vec();
    for (at, f) in [8, 12, 16, 20].into_iter().zip(format) {
        bytes[at..at + 4].copy_from_slice(&f.to_le_bytes());
    }
    bytes[72..76].copy_from_slice(&tail.to_le_bytes());
    bytes
}

#[test]
fn the_manifest_is_classified_by_its_format_and_tail() {
    let none = |_: u32| false;
    let from_one = |f: u32| f == 1;
    let current = RECORD_FORMAT;
    // 3: THE MONEY SWITCH (doctor ruling, SW-FLIPK: the format-2 pin moves to the store marker).
    assert_eq!(current, 3);
    assert_eq!(classify(&manifest([current; 4], 0), none), Format::Current);
    // A newer format or migration target is refused before any write.
    assert_eq!(classify(&manifest([4; 4], 0), none), Format::Newer);
    assert_eq!(classify(&manifest([3; 4], 4), none), Format::Newer);
    // An older format: Older with a step, UNSUPPORTED without.
    assert_eq!(classify(&manifest([0; 4], 0), none), Format::Unsupported);
    assert_eq!(classify(&manifest([0; 4], 0), |f| f == 0), Format::Older(0));
    assert_eq!(
        classify(&manifest([0; 4], 1), |f| f == 0),
        Format::Migrating { from: 0, to: 1 }
    );
    assert_eq!(classify(&manifest([1; 4], 0), from_one), Format::Older(1));
    assert_eq!(
        classify(&manifest([1; 4], 2), from_one),
        Format::Migrating { from: 1, to: 2 }
    );
    // A pre-switch store (format 2) is Older to this build, and its manifest-only step resumes.
    let from_two = |f: u32| f == 2;
    assert_eq!(classify(&manifest([2; 4], 0), from_two), Format::Older(2));
    assert_eq!(
        classify(&manifest([2; 4], 3), from_two),
        Format::Migrating { from: 2, to: 3 }
    );
    // The four copies disagree, or the reserved tail is not zero: Corrupt.
    assert_eq!(classify(&manifest([1, 1, 2, 1], 0), none), Format::Corrupt);
    let mut reserved = manifest([1; 4], 0);
    reserved[79] = 1;
    assert_eq!(classify(&reserved, none), Format::Corrupt);
    assert_eq!(classify(&[0; 79], none), Format::Corrupt);
    let mut magic = manifest([1; 4], 0);
    magic[0] = b'X';
    assert_eq!(classify(&magic, none), Format::Unsupported);
}

#[test]
fn decode_still_admits_only_a_current_manifest() {
    assert!(Manifest::decode(&manifest([3; 4], 0)).is_ok());
    for bytes in [
        manifest([1; 4], 0),
        manifest([2; 4], 0),
        manifest([4; 4], 0),
        manifest([2; 4], 3),
        manifest([1; 4], 2),
        manifest([0; 4], 0),
    ] {
        assert_eq!(
            Manifest::decode(&bytes).map(drop),
            Err(Error::UnsupportedFormat)
        );
    }
}

/// THE MONEY SWITCH's store marker (designer 1A point 1, SW-FLIPK): a store this build opened
/// names record format 3. A build at format 2 (every build before the switch) classifies it
/// `Newer` and its admission refuses it before any write (`Error::UnsupportedFormat`; store kit
/// f4), so an old binary can never read or re-write the frozen shared cells beside the node rows.
/// The boot reports that refusal as `Store format admission refused: NEWER: ...` under
/// BUSBAR-9007 (boot-fatal-error, main's `die`). This build converts a format-2 store by the
/// manifest-only 2 -> 3 step; a 1.5.5 store is imported at the current format directly.
#[test]
fn a_format_two_build_refuses_a_switched_store_as_newer_under_busbar_9007() {
    assert_eq!(RECORD_FORMAT, 3);
    let switched = manifest([RECORD_FORMAT; 4], 0);
    // The pre-switch build (writes 2, its chain 1 -> 2): Newer, whatever its chain holds.
    assert_eq!(classify_as(&switched, 2, |f| f == 1), Format::Newer);
    assert_eq!(classify_as(&switched, 2, |_| true), Format::Newer);
    // A 2 -> 3 step this build began is Newer to it as well: it never resumes or reverts it.
    assert_eq!(
        classify_as(&manifest([2; 4], 3), 2, |_| true),
        Format::Newer
    );
    // Its own stores stay Current to it (the rule is the same function).
    assert_eq!(
        classify_as(&manifest([2; 4], 0), 2, |_| false),
        Format::Current
    );
    // This build: the switched store is Current; a pre-switch store is Older and converted.
    assert_eq!(classify(&switched, |_| false), Format::Current);
    assert_eq!(
        classify(&manifest([2; 4], 0), |f| f == 1 || f == 2),
        Format::Older(2)
    );
    // The code the boot reports the refusal under.
    let refused = crate::diagnostics::BOOT_FATAL_ERROR.coded(
        "Store format admission refused: NEWER: a newer busbar wrote or began migrating this \
         store's records; run that version; nothing was written",
    );
    assert_eq!(refused.code(), 9007);
    assert!(refused
        .to_string()
        .starts_with("BUSBAR-9007: Store format admission refused: NEWER"));
}
