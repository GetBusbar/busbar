// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests of admission items the loader keeps crate-private.

use super::*;
use busbar_plugin_sdk::stamp::{emit, Spec};

static STAMP: busbar_plugin_sdk::ffi::StampBytes = emit(&Spec {
    kind: KindCode::Secret,
    kind_abi: busbar_plugin_sdk::versions::SECRET,
    kind_minor: busbar_plugin_sdk::versions::SECRET_MINOR,
    layout: busbar_plugin_sdk::secret::FP,
    out_of_process: false,
    engine_min: None,
    engine_max: None,
    name: "busbar-admit-fixture",
    version: "1.6.0",
    build_id: None,
    crypto: "host",
});

const STUB: CryptoFacts = CryptoFacts {
    external_plugins: false,
    backend: "stub",
    plugin_host: false,
};

#[test]
fn fips_strict_flag_controls_external_crypto_admission() {
    let mut stamp = scan::stamp(&STAMP.0).expect("registered stamp");
    stamp.crypto.fill(0);
    stamp.crypto[..8].copy_from_slice(b"external");
    let refusal = checked(&stamp, &STUB, true).expect_err("fips_strict=true refuses external");
    assert_eq!(refusal.code, RefusalCode::Crypto);
    assert!(
        checked(&stamp, &STUB, false).is_ok(),
        "explicit fips_strict=false must admit external crypto even on non-external-plugins backend"
    );
}
