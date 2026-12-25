// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plugins.trust.fips_strict` as the configuration reader settles it under each backend. The test
//! lives here because this crate may depend on both the reader and the verifier's test seam.

use busbar_artifact_verifier::sign::{is_fips_active, FipsBackend};

fn fips_strict(text: &str) -> bool {
    busbar_config::load::read(text)
        .expect("settles")
        .plugins
        .fips_strict
}

#[test]
fn an_absent_fips_strict_is_true_on_a_fips_backend() {
    for text in [
        "auth: {chain: [anonymous]}\n",
        "plugins: {enabled: true}\n",
        "plugins: {trust: {fips_strict: null}}\n",
    ] {
        assert!(!is_fips_active());
        assert!(!fips_strict(text), "without a FIPS backend: {text}");
        let _fips = FipsBackend::link();
        assert!(fips_strict(text), "on a FIPS backend: {text}");
    }
    let _fips = FipsBackend::link();
    assert!(!fips_strict("plugins: {trust: {fips_strict: false}}\n"));
}
