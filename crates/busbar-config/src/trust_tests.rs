// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A `trust:` approval's root key is judged at load as rc1's `root_key` judges it: a point on the curve.

use super::*;

#[test]
fn a_root_key_off_the_curve_is_refused_at_load() {
    let at = "trust.agents.billing";
    let off = document(
        "root: { mechanism: jws_issuer_key, key: \"MCowBQYDK2VwAyEA//////////////////////////////////////////8=\" }\n",
    )
    .expect("a mapping");
    let refused = approval_shape(at, &off).expect_err("no curve point");
    assert!(
        refused.contains("is not an Ed25519 public key"),
        "{refused}"
    );
    let on = document(
        "root: { mechanism: jws_issuer_key, key: \"MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=\" }\n",
    )
    .expect("a mapping");
    assert!(approval_shape(at, &on).is_ok());
}
