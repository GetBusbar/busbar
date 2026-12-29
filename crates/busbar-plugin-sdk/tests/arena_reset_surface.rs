// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! No safe consumer of feature `host` can name `reset_arena`: a reset zeroes and reuses the memory a live
//! `&[u8]` loan of `Host::scoped` still points to, so only the sdk's own entry lifecycle may ask for one.
//!
//! A name in a block's glob import wins over the same name outside the block, and a glob brings in only what
//! is visible here. So each `reset_arena` below is the sdk's exactly when this crate could call it, and this
//! file's stand-in when it could not.

/// What this file's stand-in answers; the sdk's answers `()`.
struct StandIn;

trait Answer {
    const NAMES_THE_SDK: bool;
}
impl Answer for () {
    const NAMES_THE_SDK: bool = true;
}
impl Answer for StandIn {
    const NAMES_THE_SDK: bool = false;
}

#[allow(dead_code)]
fn reset_arena() -> StandIn {
    StandIn
}

/// Whether `f` is the sdk's function; it is never called.
fn names_the_sdk<R: Answer>(_f: impl Fn() -> R) -> bool {
    R::NAMES_THE_SDK
}

#[test]
fn no_safe_consumer_can_name_the_arena_reset() {
    let host_vt = {
        #[allow(unused_imports)]
        use busbar_plugin_sdk::host_side::host_vt::*;
        names_the_sdk(reset_arena)
    };
    let host_side = {
        #[allow(unused_imports)]
        use busbar_plugin_sdk::host_side::*;
        names_the_sdk(reset_arena)
    };
    let host = {
        #[allow(unused_imports)]
        use busbar_plugin_sdk::host::*;
        names_the_sdk(reset_arena)
    };
    assert_eq!(
        (host_vt, host_side, host),
        (false, false, false),
        "reset_arena is callable outside the sdk"
    );
}
