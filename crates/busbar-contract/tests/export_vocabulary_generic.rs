// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! F10 (2B-KNOWN-GAPS): core's export field vocabulary holds kind words only. The fields that carried
//! one plane's record shape (the upstream `provider`, the in/out unit split of a model call, the
//! request items, the response content and the reason a response ended) are retired from core: no
//! token, no default set, no producer. A plane states such a value as its own declared fact, which
//! reaches a sink as `attr.<name>` (the unit's label facts), `attributes` (its sealed record
//! attributes) or `usage` (its sealed class counts), never under a name core defines. A retired
//! field's bit stays unused: every kept field keeps its 1.5.5 bit.

use busbar_contract::export_calls::codes::ExportField;
use busbar_contract::export_stream::ExportStream;

/// The retired field tokens, with the bit each held (never given to another field).
const RETIRED: [(&str, u32); 6] = [
    ("provider", 6),
    ("units_in", 20),
    ("units_out", 21),
    ("request_items", 37),
    ("content", 38),
    ("end_reason", 39),
];

#[test]
fn no_field_core_defines_names_one_planes_record_shape() {
    for (token, _) in RETIRED {
        assert_eq!(
            ExportField::from_token(token),
            None,
            "`{token}` is a plane's word: a plane states it as its own declared fact"
        );
        assert!(
            ExportField::ALL.iter().all(|f| f.as_token() != token),
            "`{token}` is still in the catalog"
        );
    }
}

#[test]
fn a_retired_bit_is_never_reused_and_every_kept_field_keeps_its_bit() {
    for (token, bit) in RETIRED {
        assert!(
            ExportField::ALL.iter().all(|f| f.bit() != bit),
            "bit {bit} ({token}, retired) is held by another field"
        );
    }
    for (field, bit) in [
        (ExportField::CorrelationId, 0),
        (ExportField::MemberServed, 5),
        (ExportField::Outcome, 7),
        (ExportField::Member, 19),
        (ExportField::CostCents, 22),
        (ExportField::Resource, 36),
        (ExportField::DeploymentId, 40),
        (ExportField::NodeId, 41),
        (ExportField::ContentRef, 42),
        (ExportField::Attributes, 43),
        (ExportField::Usage, 44),
    ] {
        assert_eq!(field.bit(), bit, "{field:?} keeps its bit");
    }
    let mut bits: Vec<u32> = ExportField::ALL.iter().map(|f| f.bit()).collect();
    let held = bits.len();
    bits.sort_unstable();
    bits.dedup();
    assert_eq!(bits.len(), held, "no two fields share a bit");
    assert!(
        bits.iter().all(|bit| *bit < 64),
        "a projection mask is one u64"
    );
}

#[test]
fn no_stream_default_set_names_a_retired_field_and_costs_carries_the_sealed_usage() {
    for stream in ExportStream::ALL {
        for field in stream.default_fields().iter().chain(stream.pinned_fields()) {
            assert!(
                RETIRED.iter().all(|(token, _)| field.as_token() != *token),
                "{stream:?} names the retired {field:?}"
            );
        }
    }
    let costs = ExportStream::Costs.default_fields();
    assert!(costs.contains(&ExportField::Usage), "{costs:?}");
    assert!(costs.contains(&ExportField::CostCents), "{costs:?}");
}

/// F10 (PM ruling): the content streams 7 and 8 are deleted from core's stream vocabulary. No token
/// names them, no stream holds their number, and every kept stream keeps its 1.5.5 number (the
/// discriminant is the stream's id, never its position in `ALL`).
#[test]
fn the_retired_content_streams_have_no_token_and_no_number() {
    for token in [
        "request_content",
        "response_content",
        "prompts",
        "completions",
    ] {
        assert_eq!(ExportStream::from_token(token), None, "{token}");
        assert!(
            !ExportStream::vocabulary().contains(token),
            "{token} is in the vocabulary"
        );
    }
    let ids: Vec<u8> = ExportStream::ALL.iter().map(|s| *s as u8).collect();
    assert_eq!(ids, [0, 1, 2, 3, 4, 5, 6, 9]);
    assert_eq!(
        ExportStream::from_token("content"),
        Some(ExportStream::Content)
    );
}
