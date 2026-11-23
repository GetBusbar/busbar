// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MUTATION-HARDENING: `crates/busbar-contract/src/hooks.rs` and

use busbar_contract::hooks::{CallerIdentity, PromptProjection, RoutingDecision};
use busbar_contract::operation::{OpShape, OpVerb};
use std::collections::HashSet;

#[test]
fn from_ranked_empty_input_is_abstain() {
    let valid: HashSet<usize> = [0, 1, 2].into_iter().collect();
    assert_eq!(
        RoutingDecision::from_ranked(Vec::<usize>::new(), &valid),
        RoutingDecision::Abstain
    );
}

#[test]
fn from_ranked_drops_unknown_idxs_not_in_valid() {
    let valid: HashSet<usize> = [0, 1].into_iter().collect();
    assert_eq!(
        RoutingDecision::from_ranked(vec![5, 0, 9, 1], &valid),
        RoutingDecision::Prefer(vec![0, 1])
    );
}

/// If EVERY raw idx is unknown, the result coerces to `Abstain` (not `Prefer(vec![])`) — a policy
#[test]
fn from_ranked_all_unknown_coerces_to_abstain() {
    let valid: HashSet<usize> = [0, 1].into_iter().collect();
    assert_eq!(
        RoutingDecision::from_ranked(vec![7, 8, 9], &valid),
        RoutingDecision::Abstain
    );
}

/// Dedup keeps FIRST-SEEN order, not last-seen and not sorted.
#[test]
fn from_ranked_dedups_preserving_first_seen_order() {
    let valid: HashSet<usize> = [0, 1, 2].into_iter().collect();
    assert_eq!(
        RoutingDecision::from_ranked(vec![2, 0, 2, 1, 0], &valid),
        RoutingDecision::Prefer(vec![2, 0, 1])
    );
}

#[test]
fn from_ranked_preserves_a_clean_subset_order() {
    let valid: HashSet<usize> = [0, 1, 2, 3].into_iter().collect();
    assert_eq!(
        RoutingDecision::from_ranked(vec![3, 1], &valid),
        RoutingDecision::Prefer(vec![3, 1])
    );
}

#[test]
fn op_shape_may_stream_only_invoke() {
    for shape in OpShape::ALL {
        let expected = matches!(shape, OpShape::Invoke);
        assert_eq!(
            shape.may_stream(),
            expected,
            "{shape:?} may_stream mismatch"
        );
    }
}

#[test]
fn op_shape_as_str_is_stable_and_distinct() {
    let strs: Vec<&str> = OpShape::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        strs,
        vec![
            "invoke",
            "catalogue",
            "fetch",
            "task",
            "subscribe",
            "control"
        ]
    );
    let unique: HashSet<&str> = strs.iter().copied().collect();
    assert_eq!(
        unique.len(),
        strs.len(),
        "every shape's word must be distinct"
    );
}

#[test]
fn operation_invoke_class_verbs_are_all_invoke_shape_with_their_published_name() {
    let cases = [
        (OpVerb::declared(OpShape::Invoke, "chat"), "chat"),
        (
            OpVerb::declared(OpShape::Invoke, "embeddings"),
            "embeddings",
        ),
        (
            OpVerb::declared(OpShape::Invoke, "moderation"),
            "moderation",
        ),
        (OpVerb::declared(OpShape::Invoke, "image"), "image"),
        (
            OpVerb::declared(OpShape::Invoke, "transcription"),
            "transcription",
        ),
        (OpVerb::declared(OpShape::Invoke, "speech"), "speech"),
        (OpVerb::declared(OpShape::Invoke, "rerank"), "rerank"),
    ];
    for (op, name) in cases {
        assert_eq!(op.shape(), OpShape::Invoke, "{name} must be Invoke-shaped");
        assert_eq!(op.name(), name);
    }
}

#[test]
fn operation_protocol_surface_verbs_carry_the_shapes_own_word() {
    let cases = [
        (OpVerb::INVOKE, OpShape::Invoke, "invoke"),
        (OpVerb::CATALOGUE, OpShape::Catalogue, "catalogue"),
        (OpVerb::FETCH, OpShape::Fetch, "fetch"),
        (OpVerb::TASK, OpShape::Task, "task"),
        (OpVerb::SUBSCRIBE, OpShape::Subscribe, "subscribe"),
        (OpVerb::CONTROL, OpShape::Control, "control"),
    ];
    for (op, shape, name) in cases {
        assert_eq!(op.shape(), shape);
        assert_eq!(op.name(), name);
    }
}

#[test]
fn operation_all_lists_exactly_the_six_protocol_surface_verbs_in_order() {
    assert_eq!(
        OpVerb::ALL,
        &[
            OpVerb::INVOKE,
            OpVerb::CATALOGUE,
            OpVerb::FETCH,
            OpVerb::TASK,
            OpVerb::SUBSCRIBE,
            OpVerb::CONTROL,
        ]
    );
}

/// `PromptProjection`'s `Debug` must actually WRITE the shape summary (system char count, message
#[test]
fn prompt_projection_debug_writes_shape_not_empty_and_never_the_text() {
    let proj = PromptProjection {
        system: Some(std::borrow::Cow::Borrowed("you are a helpful assistant")),
        messages: vec![
            (
                std::borrow::Cow::Borrowed("user"),
                std::borrow::Cow::Borrowed("what is the capital of France"),
            ),
            (
                std::borrow::Cow::Borrowed("assistant"),
                std::borrow::Cow::Borrowed("Paris"),
            ),
        ],
    };
    let dbg = format!("{proj:?}");
    assert!(!dbg.is_empty(), "a no-op Debug body must be caught");
    assert!(dbg.contains("system_chars"), "{dbg}");
    assert!(dbg.contains("message_count"), "{dbg}");
    assert!(
        dbg.contains("message_count: 2"),
        "message_count must reflect the real count: {dbg}"
    );
    assert!(
        !dbg.contains("capital of France")
            && !dbg.contains("Paris")
            && !dbg.contains("you are a helpful assistant"),
        "prompt text must never appear in Debug: {dbg}"
    );
}

/// `CallerIdentity`'s `Debug` shows the operator-facing key fields but redacts the end-user PII —
#[test]
fn caller_identity_debug_writes_key_fields_and_redacts_user() {
    let id = CallerIdentity {
        key_id: Some("vk_1".to_string()),
        key_name: Some("prod-key".to_string()),
        user: Some("alice@example.com".to_string()),
    };
    let dbg = format!("{id:?}");
    assert!(!dbg.is_empty());
    assert!(dbg.contains("vk_1"), "{dbg}");
    assert!(dbg.contains("prod-key"), "{dbg}");
    assert!(!dbg.contains("alice@example.com"), "{dbg}");
    assert!(dbg.contains("redacted"), "{dbg}");
}

/// A `restrict` with any non-string tag is malformed and fails closed, not narrowed.
#[test]
fn parse_restrict_refuses_a_non_string_tag() {
    use busbar_contract::hook_wire::parse_restrict;
    assert!(parse_restrict(&busbar_contract::json::json!({"tags_any": ["gpu", 7]})).is_none());
    assert!(parse_restrict(&busbar_contract::json::json!({"tags_any": ["gpu", " b "]})).is_some());
}
