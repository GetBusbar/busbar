// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_METRIC_LABEL (D287): the metric words a plane owns on core's series (the member-set and member
//! label keys, the producer drive's name, each family's help text). The loader keeps each `(slot, word)`
//! pair as written and refuses a slot core does not name, a slot stated twice, an empty or oversized
//! word, and a label-key word that is not a valid metric label name.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};

const BAD: DescribeInvalid = DescribeInvalid("describe.metric_label");

fn route(r: &mut Reply) {
    let rec = p::RouteRec {
        route: 1,
        methods: 1 << 2,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/{*rest}").unwrap();
    let caller = p::RouteCallerRec {
        route: 1,
        class: p::CALLER_HOLDER,
    };
    r.put_pod(t::D_ROUTE_CALLER, &caller).unwrap();
    let mut admission = Vec::new();
    for word in [1u32, 2, 2, 1] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"pool");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
}

/// One D_METRIC_LABEL body: the nested ML_SLOT and ML_WORD texts.
fn pair(slot: &str, word: &str) -> Vec<u8> {
    let mut body = Reply::new();
    body.put_text(t::ML_SLOT, slot).unwrap();
    body.put_text(t::ML_WORD, word).unwrap();
    body.as_bytes().to_vec()
}

fn describe(bodies: &[Vec<u8>]) -> Result<PlaneDescribe, DescribeInvalid> {
    let mut r = Reply::new();
    route(&mut r);
    for body in bodies {
        r.put(t::D_METRIC_LABEL, body).unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

fn kept(d: &PlaneDescribe) -> Vec<(&str, &str)> {
    d.metric_labels
        .iter()
        .map(|(s, w)| (s.as_ref(), w.as_ref()))
        .collect()
}

#[test]
fn stated_metric_words_are_kept_in_order() {
    let d = describe(&[
        pair("member_set_label", "pool"),
        pair("member_label", "model"),
        pair("producer_drive", "LlmProducerDrive"),
        pair(
            "help.busbar_member_set_queued",
            "Requests waiting for a member of the pool",
        ),
    ])
    .expect("the metric words load");
    assert_eq!(
        kept(&d),
        [
            ("member_set_label", "pool"),
            ("member_label", "model"),
            ("producer_drive", "LlmProducerDrive"),
            (
                "help.busbar_member_set_queued",
                "Requests waiting for a member of the pool"
            ),
        ]
    );
}

#[test]
fn a_describe_without_metric_words_loads_with_none() {
    assert!(describe(&[]).unwrap().metric_labels.is_empty());
}

#[test]
fn a_slot_stated_twice_is_refused() {
    let twice = [
        pair("member_set_label", "pool"),
        pair("member_set_label", "set"),
    ];
    assert_eq!(describe(&twice).unwrap_err(), BAD);
}

#[test]
fn a_pair_off_the_grammar_is_refused() {
    let long_word = "w".repeat(1025);
    let long_slot = format!("help.{}", "a".repeat(124));
    for (slot, word) in [
        ("member_set", "pool"),
        ("", "pool"),
        ("help.", "text"),
        ("help.9lives", "text"),
        ("help.busbar-x", "text"),
        (long_slot.as_str(), "text"),
        ("member_set_label", ""),
        ("member_set_label", "po ol"),
        ("member_set_label", "__pool"),
        ("member_label", "9model"),
        ("producer_drive", "Example-Drive"),
        ("help.busbar_member_set_queued", "line\nbreak"),
        ("help.busbar_member_set_queued", long_word.as_str()),
    ] {
        assert_eq!(
            describe(&[pair(slot, word)]).unwrap_err(),
            BAD,
            "{slot:?} {word:?}"
        );
    }
}

#[test]
fn public_help_family_recognizes_exactly_the_loader_help_slots() {
    use busbar_contract::plane::metric_labels::{help_family, HELP_PREFIX, MAX_SLOT};

    let longest = "a".repeat(MAX_SLOT - HELP_PREFIX.len());
    let longest_slot = format!("{HELP_PREFIX}{longest}");
    let oversized = format!("{longest_slot}x");
    for (slot, expected) in [
        ("help.:queue_2", Some(":queue_2")),
        (longest_slot.as_str(), Some(longest.as_str())),
        (oversized.as_str(), None),
        ("help.", None),
        ("help.9queue", None),
        ("help.a.b", None),
        ("unknown", None),
    ] {
        assert_eq!(help_family(slot), expected, "{slot:?}");
        assert_eq!(
            describe(&[pair(slot, "text")]).is_ok(),
            expected.is_some(),
            "{slot:?}"
        );
    }
}

#[test]
fn a_pair_missing_its_word_or_carrying_more_is_refused() {
    let mut slot_only = Reply::new();
    slot_only.put_text(t::ML_SLOT, "member_label").unwrap();
    let mut extra = Reply::new();
    extra.put_text(t::ML_SLOT, "member_label").unwrap();
    extra.put_text(t::ML_WORD, "model").unwrap();
    extra.put_text(t::ML_WORD, "model").unwrap();
    let mut swapped = Reply::new();
    swapped.put_text(t::ML_WORD, "model").unwrap();
    swapped.put_text(t::ML_SLOT, "member_label").unwrap();
    for body in [slot_only, extra, swapped] {
        assert_eq!(describe(&[body.as_bytes().to_vec()]).unwrap_err(), BAD);
    }
}
