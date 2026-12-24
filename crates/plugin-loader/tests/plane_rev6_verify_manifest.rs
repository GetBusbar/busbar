// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_loader::adapters::plane::{decode_describe, DescribeInvalid};
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::Records;

#[test]
fn fb_verify_manifest_requires_m_probe() {
    let err = decode_describe(Records::new(&[]), 0, p::FB_VERIFY_MANIFEST)
        .expect_err("FB_VERIFY_MANIFEST without M_PROBE must be refused");
    assert_eq!(err, DescribeInvalid("describe.verify_manifest"));

    let ok = decode_describe(Records::new(&[]), p::M_PROBE, p::FB_VERIFY_MANIFEST)
        .expect("FB_VERIFY_MANIFEST with M_PROBE is admitted");
    assert!(ok.verify_manifest);
}
