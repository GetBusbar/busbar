// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared plugin-side helpers that moved here from busbar-contract (owner: "ABI just for core<->plugin
//! comms, but shared code in 1/x libs"), reached by their sdk path, the one a plugin names. The modules
//! without a third-party dependency, always present.

use busbar_plugin_sdk::bounded::SlabBytes;
use busbar_plugin_sdk::upstream::{Disposition, StatusClass};

#[test]
fn the_upstream_status_table_reads_by_its_tokens() {
    assert_eq!(
        StatusClass::parse("rate_limit"),
        Some(StatusClass::RateLimit)
    );
    assert_eq!(StatusClass::Auth.disposition(), Disposition::HardDown);
    assert_eq!(Disposition::ContextLength.label(), "context_length");
    assert_eq!(StatusClass::ALL.len(), 9);
}

#[test]
fn a_slab_window_compares_by_its_visible_bytes() {
    let buffer = std::sync::Arc::<[u8]>::from([17, 2, 3, 91]);
    assert_eq!(SlabBytes::window(buffer, 1, 3), SlabBytes::from(vec![2, 3]));
}

#[test]
fn the_duration_grammar_reads_n_and_a_unit() {
    assert_eq!(
        busbar_plugin_sdk::duration::parse_duration_secs("7d"),
        Ok(604_800)
    );
    assert!(busbar_plugin_sdk::duration::parse_duration_secs("7").is_err());
}

#[test]
fn the_audit_and_plane_words_keep_their_spellings() {
    assert_eq!(
        busbar_plugin_sdk::audit_vocab::REASON_TASK_CREATED,
        "task_created"
    );
    assert_eq!(busbar_plugin_sdk::audit_vocab::OUTCOME_REFUSED, "refused");
    assert_eq!(busbar_plugin_sdk::plane_words::PER_SESSION, "per_session");
    assert_eq!(busbar_plugin_sdk::plane_words::PER_REQUEST, "per_request");
    assert_eq!(busbar_plugin_sdk::plane_words::MEMBER_NAME_KEY, "name");
    assert!(busbar_plugin_sdk::plane_words::metric_labels::pair_ok(
        "member_label",
        "model"
    ));
}
