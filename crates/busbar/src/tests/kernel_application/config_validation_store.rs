// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_kernel::config_validate::validate;

/// UD-09 (owner; RULES D12, G): config is literal. A config with no `store:` block has no store and is
/// not refused for its absence; only a feature that keeps records needs one
/// (`config_validate::storeless_refusals`).
#[test]
fn a_config_without_a_store_block_is_not_refused_for_its_absence() {
    // The shared fixture reads its document under the linked grammar, as boot does.
    let mut cfg = crate::distribution::config_validation_application::Doc::new().cfg();
    assert!(
        validate(&cfg).is_ok(),
        "the fixture validates with its store: {:?}",
        validate(&cfg)
    );
    cfg.store = None;
    assert!(
        validate(&cfg).is_ok(),
        "the same config with no store: block validates: no store named is no store"
    );
    assert!(
        busbar_kernel::config_validate::storeless_refusals(&cfg).is_empty(),
        "nothing in it keeps records"
    );
}
