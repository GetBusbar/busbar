// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The fingerprint and versions (ABI-MIN3-INTERFACE §7.3, §7.5): `fp` is FNV-1a 64 over the non-whitespace
//! bytes, `fp_parts` folds parts with a 0xFF separator, and `GENERIC_FP` (the FNV of the generic section) is the value
//! `crates/busbar-plugin-sdk/abi.pin` pins on its `generic` line, so any token or doc change inside a block fails here until the pin
//! is moved in the same MR.

use busbar_plugin_sdk as abi;

use abi::fp::{GENERIC_FP, fp, fp_parts};
use abi::versions::{CORE, CORE_MINOR, ENGINE};

#[test]
fn fp_is_fnv1a_64_over_the_non_whitespace_bytes() {
    assert_eq!(fp(b""), 0xcbf2_9ce4_8422_2325);
    // The published FNV-1a 64 vectors.
    assert_eq!(fp(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fp(b"foobar"), 0x8594_4171_f739_67e8);
    // ASCII whitespace is skipped (r10 layout::ident), so formatting never moves a fingerprint.
    assert_eq!(fp(b" f o\to\nb\ra\x0Cr "), fp(b"foobar"));
}

#[test]
fn fp_parts_separates_its_parts() {
    assert_eq!(fp_parts(&[]), fp(b""));
    assert_eq!(fp_parts(&[b"foobar"]), fp(b"foobar"));
    assert_ne!(fp_parts(&[b"foo", b"bar"]), fp(b"foobar"));
    assert_ne!(fp_parts(&[b"foo", b"bar"]), fp_parts(&[b"fo", b"obar"]));
    assert_eq!(fp_parts(&[b"foo", b"bar"]), fp(b"foo\xFFbar"));
}

/// The FP pin test (W1-A1): GENERIC_FP, the fingerprint of the core second number the source speaks, is pinned on
/// `crates/busbar-plugin-sdk/abi.pin`'s `generic.minor <CORE_MINOR>` line (the `generic` line is the frozen BASE,
/// core <CORE>.0), and it is computed from the blocks, never the wave-0 stub value 0.
#[test]
fn the_core_fingerprint_is_pinned_in_ci_abi_pin() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/abi.pin");
    let pin = std::fs::read_to_string(path).expect("crates/busbar-plugin-sdk/abi.pin is readable");
    // One revision line per core second number above 0 (core 2.1, then 2.2): the one for the number the source
    // speaks pins GENERIC_FP.
    let at = format!("generic.minor {CORE_MINOR} ");
    let line = pin
        .lines()
        .find(|line| line.starts_with(&at))
        .expect("crates/busbar-plugin-sdk/abi.pin has a generic.minor line for the second number the source speaks");
    let want = format!("generic.minor {CORE_MINOR} 0x{GENERIC_FP:016x}");
    assert_eq!(
        line, want,
        "crates/busbar-plugin-sdk/abi.pin must pin GENERIC_FP; move the pin with the block"
    );
    assert_ne!(
        GENERIC_FP, 0,
        "GENERIC_FP is the FNV of the generic section"
    );
    let base = format!("generic {CORE} 0x");
    assert!(
        pin.lines().any(|line| line.starts_with(&base)),
        "crates/busbar-plugin-sdk/abi.pin keeps the frozen `{base}<BASE>` line"
    );
}

/// `ENGINE` is this crate's release triple: the wire carries major, minor and patch only, so a pre-release
/// suffix on the package version (`-rc.N`, which pulled plugins pin exactly) names the same engine.
#[test]
fn the_engine_version_is_this_crate_version() {
    let version = format!("{}.{}.{}", ENGINE.major, ENGINE.minor, ENGINE.patch);
    let package = env!("CARGO_PKG_VERSION");
    let release = package
        .split_once('-')
        .map_or(package, |(release, _)| release);
    assert_eq!(version, release);
    assert_eq!(ENGINE._reserved, 0);
}
