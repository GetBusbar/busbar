// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PUSH-CORE: a push's outcome is reported under the plane's own reference, and only a well-formed one.

use busbar_plugin_abi::plane::tag as plane;
use busbar_plugin_abi::plane::{PUSH_DELIVERED, PUSH_EXPIRED, PUSH_FAILED, PUSH_REFUSED};
use busbar_plugin_abi::records::{tag as g, Records, Reply, U32Rec, Writer};

use super::{action, outcome_arg, reference, MAX_REF};

fn push(reference: Option<&str>) -> Vec<u8> {
    let mut recs = Reply::new();
    recs.put_text(g::H_METHOD, "POST").unwrap();
    recs.put_text(plane::PUSH_URL, "https://callback.example/event")
        .unwrap();
    if let Some(reference) = reference {
        recs.put_text(plane::PUSH_REF, reference).unwrap();
    }
    recs.put(plane::BODY, b"event").unwrap();
    recs.as_bytes().to_vec()
}

#[test]
fn the_plane_reference_is_read_from_the_tail_and_bounded() {
    assert_eq!(reference(&push(Some("task-7"))).as_deref(), Some("task-7"));
    assert_eq!(reference(&push(None)), None);
    assert_eq!(
        reference(&push(Some(""))),
        None,
        "an empty reference is none"
    );
    let long = "x".repeat(MAX_REF + 1);
    assert_eq!(reference(&push(Some(&long))), None, "over the bound");
    let edge = "y".repeat(MAX_REF);
    assert_eq!(
        reference(&push(Some(&edge))).as_deref(),
        Some(edge.as_str())
    );
}

#[test]
fn every_outcome_has_its_own_audit_word() {
    let words = [PUSH_DELIVERED, PUSH_REFUSED, PUSH_FAILED, PUSH_EXPIRED].map(action);
    assert_eq!(
        words,
        [
            "plane_push_delivered",
            "plane_push_refused",
            "plane_push_failed",
            "plane_push_expired"
        ]
    );
}

#[test]
fn the_plane_is_handed_the_outcome_then_its_reference() {
    let arg = outcome_arg("task-7", PUSH_FAILED);
    let recs: Vec<_> = Records::new(arg.as_bytes()).map(Result::unwrap).collect();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].pod::<U32Rec>().unwrap().value, PUSH_FAILED);
    assert_eq!(recs[1].text().unwrap(), "task-7");
}
