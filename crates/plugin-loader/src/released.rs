// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The released lines (RELEASE-ENGINE; designer 2B-console 15:51, designer 2A-move 15:55): what an engine built
//! for release (`release-engine`) admits. Each contract's lock file `pins/<contract>.pin` at the repository root
//! (`core` and the seven kind words) is compiled in here, once, at build: this module is its one form, and
//! admission (`admit::checked`) reads the contracts only through `core()` and `kind()`.
//!
//! A pin line is `<first>.<second> 0x<16 lower-case hex digits>`: a released version and the wire fingerprint a
//! stamp of that version carries. Lines are in ascending version order and are only ever appended
//! (`scripts/release/released-pins.sh` writes them from `ci/abi.frozen`, never a typed value; the `abi-frozen`
//! repository check refuses a commit that edits or removes a released line without an `Owner-Ruling` trailer).
//! A malformed pin file fails the build.

use busbar_plugin_abi::types::KindCode;
use busbar_plugin_abi::versions::{contract_of, Contract, Line, CORE_CONTRACT};

// RED: no fill step yet (the state on dev: every released table is empty); the fix compiles pins/ in.
pub const CORE: &[Line] = &[];
pub const STORE: &[Line] = &[];
pub const SECRET: &[Line] = &[];
pub const AUTH: &[Line] = &[];
pub const HOOK: &[Line] = &[];
pub const EXPORT: &[Line] = &[];
pub const PLANE: &[Line] = &[];
pub const TRANSPORT: &[Line] = &[];

/// `kind`'s released lines.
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

/// The core contract as this engine admits it: what the source speaks, with its released lines.
pub const fn core() -> Contract {
    Contract {
        released: CORE,
        ..CORE_CONTRACT
    }
}

/// `kind`'s contract with fingerprint `wire` as this engine admits it, with its released lines.
pub const fn kind(kind: KindCode, wire: u64) -> Contract {
    Contract {
        released: of(kind),
        ..contract_of(kind, wire)
    }
}

/// Whether `contract`'s own version, with its own fingerprint, is one of its released lines: what an engine
/// built for release must hold of every contract it speaks, or it would refuse its own plugins.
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

#[cfg(test)]
#[path = "tests/released_tests.rs"]
#[deny(unsafe_code)]
mod tests;
