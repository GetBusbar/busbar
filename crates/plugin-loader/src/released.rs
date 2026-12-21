// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Released contract version pins compiled in from `pins/<contract>.pin`.
//!
//! Each pin line is `<first>.<second> 0x<16 lower-case hex digits>` in ascending version order.
//! Malformed pins or `0x0` placeholder fingerprints fail the build at compile time.

use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::{contract_of, Contract, Line, Version, CORE_CONTRACT};

macro_rules! pin {
    ($word:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../pins/",
            $word,
            ".pin"
        ))
    };
}

macro_rules! released {
    ($name:ident, $word:literal) => {
        pub const $name: &[Line] = {
            const TEXT: &str = pin!($word);
            const LINES: [Line; count(TEXT)] = parse(TEXT);
            &LINES
        };
    };
}

released!(CORE, "core");
released!(STORE, "store");
released!(SECRET, "secret");
released!(AUTH, "auth");
released!(HOOK, "hook");
released!(EXPORT, "export");
released!(PLANE, "plane");
released!(TRANSPORT, "transport");

/// Returns the compiled-in released lines for `kind`.
pub const fn of(kind: KindCode) -> &'static [Line] {
    match kind {
        KindCode::Store => STORE,
        KindCode::Secret => SECRET,
        KindCode::Auth => AUTH,
        KindCode::Hook => HOOK,
        KindCode::Export => EXPORT,
        KindCode::Plane => PLANE,
        KindCode::Transport => TRANSPORT,
    }
}

/// Returns the core contract paired with its compiled-in released lines.
pub const fn core() -> Contract {
    Contract {
        released: CORE,
        ..CORE_CONTRACT
    }
}

/// Returns `kind`'s contract paired with its compiled-in released lines.
pub const fn kind(kind: KindCode, wire: u64) -> Contract {
    Contract {
        released: of(kind),
        ..contract_of(kind, wire)
    }
}

/// Returns true if `contract`'s current version and wire fingerprint appear in its released pins.
pub const fn speaks_a_released_line(contract: &Contract) -> bool {
    let mut i = 0;
    while i < contract.released.len() {
        let line = contract.released[i];
        if line.version.first == contract.speaks.first
            && line.version.second == contract.speaks.second
            && line.wire == contract.wire
        {
            return true;
        }
        i += 1;
    }
    false
}

// Release-engine builds for `rc` or `final` must speak a pinned line for every contract.
const fn binds(kind: Option<&str>) -> bool {
    match kind {
        Some(kind) => same(kind.as_bytes(), b"rc") || same(kind.as_bytes(), b"final"),
        None => false,
    }
}

const fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

// Fail `release-engine` rc/final builds at compile time if any contract speaks an unpinned version.
const _: () = {
    if cfg!(feature = "release-engine") && binds(option_env!("RELEASE_KIND")) {
        assert!(
            speaks_a_released_line(&core()),
            "release-engine rc/final build: the core contract this source speaks is not a released line in pins/core.pin"
        );
        let kinds = [
            KindCode::Store,
            KindCode::Secret,
            KindCode::Auth,
            KindCode::Hook,
            KindCode::Export,
            KindCode::Plane,
            KindCode::Transport,
        ];
        let mut i = 0;
        while i < kinds.len() {
            assert!(
                speaks_a_released_line(&kind(kinds[i], crate::admit::kind_fp(kinds[i]))),
                "release-engine rc/final build: a kind contract this source speaks is not a released line in pins/<kind>.pin"
            );
            i += 1;
        }
    }
};

const fn count(text: &str) -> usize {
    let bytes = text.as_bytes();
    assert!(
        bytes.is_empty() || bytes[bytes.len() - 1] == b'\n',
        "a pin file ends in a newline"
    );
    let mut n = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            n += 1;
        }
        i += 1;
    }
    n
}

const fn decimal(bytes: &[u8], mut at: usize, end: u8) -> (u32, usize) {
    let start = at;
    let mut value: u32 = 0;
    while at < bytes.len() && bytes[at] != end {
        let digit = bytes[at];
        assert!(digit.is_ascii_digit(), "a pin version is decimal");
        assert!(
            at == start || bytes[start] != b'0',
            "a pin version number has no leading zero"
        );
        value = match value.checked_mul(10) {
            Some(v) => match v.checked_add((digit - b'0') as u32) {
                Some(v) => v,
                None => panic!("a pin version number fits u32"),
            },
            None => panic!("a pin version number fits u32"),
        };
        at += 1;
    }
    assert!(
        at > start && at < bytes.len(),
        "a pin line is `<first>.<second> 0x<16 hex>`"
    );
    (value, at)
}

const fn parse<const N: usize>(text: &str) -> [Line; N] {
    let bytes = text.as_bytes();
    let mut out = [Line {
        version: Version {
            first: 0,
            second: 0,
        },
        wire: 0,
    }; N];
    let mut at = 0;
    let mut n = 0;
    while n < N {
        let (first, dot) = decimal(bytes, at, b'.');
        let (second, space) = decimal(bytes, dot + 1, b' ');
        assert!(
            space + 19 < bytes.len()
                && bytes[space + 1] == b'0'
                && bytes[space + 2] == b'x'
                && bytes[space + 19] == b'\n',
            "a pin line is `<first>.<second> 0x<16 hex>`"
        );
        let mut wire: u64 = 0;
        let mut i = space + 3;
        while i < space + 19 {
            let nibble = match bytes[i] {
                b'0'..=b'9' => bytes[i] - b'0',
                b'a'..=b'f' => bytes[i] - b'a' + 10,
                _ => panic!("a pin fingerprint is 16 lower-case hex digits"),
            };
            wire = (wire << 4) | nibble as u64;
            i += 1;
        }
        assert!(
            wire != 0,
            "a pin fingerprint is never 0x0 (the move pin commit's placeholder): run scripts/release/released-pins.sh at the real crates/busbar-plugin-sdk/abi.frozen"
        );
        let version = Version { first, second };
        if n > 0 {
            let last = out[n - 1].version;
            assert!(
                first > last.first || (first == last.first && second > last.second),
                "pin lines are in ascending version order, one line per version"
            );
        }
        out[n] = Line { version, wire };
        at = space + 20;
        n += 1;
    }
    assert!(at == bytes.len(), "a pin file holds only pin lines");
    out
}

#[cfg(test)]
#[path = "tests/released_tests.rs"]
mod tests;
