// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PUSH-CORE: the operator CA a plane names for a push (`PUSH_TRUST`) is resolved against that instance's bound
//! settings when the push is queued, and the queued tail no longer carries the handle.

use std::sync::Arc;

use busbar_contract::crypto::testing::rcgen;
use busbar_contract::json::json;
use busbar_contract::secret_ref::Sugars;
use busbar_plugin_abi::plane::tag as plane;
use busbar_plugin_abi::records::{tag, Records, Reply, U32Rec, Writer};

use super::pinned;
use crate::plugin_config::{Binder, ConfigBinder};
use crate::plugin_records::RecordsDenied;

/// A self-signed CA, as an operator writes it at `agents.push.ca`.
fn ca() -> (String, Vec<u8>) {
    let key = rcgen::KeyPair::generate().expect("a key");
    let mut params = rcgen::CertificateParams::new(vec!["Push Root".to_owned()])
        .expect("certificate parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2045, 1, 1);
    let cert = params.self_signed(&key).expect("the certificate");
    (cert.pem(), cert.der().to_vec())
}

/// Instance 9's settings (the `agents:` section's bag) with `pem` bound at `/push/ca`: the plane reads `{"$trust": 1}`.
fn bound(pem: &str) -> Binder {
    let binder = Binder::new(Arc::new(Sugars::default()), Vec::new());
    let settings =
        busbar_contract::json::to_vec(&json!({"format": 2, "push": {"ca": pem}})).unwrap();
    binder
        .bind(9, &settings, &[], &["/push/ca"], &[], &[])
        .expect("the CA binds");
    binder
}

fn push(trust: &[Option<u32>]) -> Vec<u8> {
    let mut recs = Reply::new();
    recs.put_text(tag::H_METHOD, "POST").unwrap();
    recs.put_text(plane::PUSH_URL, "https://callback.example/event")
        .unwrap();
    for handle in trust.iter().flatten() {
        recs.put_pod(
            plane::PUSH_TRUST,
            &U32Rec {
                value: *handle,
                _r: 0,
            },
        )
        .unwrap();
    }
    recs.put(plane::BODY, b"event").unwrap();
    recs.as_bytes().to_vec()
}

fn tags(recs: &[u8]) -> Vec<u16> {
    Records::new(recs).map(|rec| rec.unwrap().tag).collect()
}

#[test]
fn a_named_ca_is_resolved_for_its_instance_and_taken_out_of_the_tail() {
    let (pem, der) = ca();
    let binder = bound(&pem);
    let who = crate::push::tests::caller("p", "agents", 9);
    let (kept, anchor) =
        pinned(&binder, &who, &push(&[Some(1)])).expect("the CA is the instance's");
    assert_eq!(anchor.expect("pinned").der, vec![der]);
    assert_eq!(
        tags(kept.as_bytes()),
        [tag::H_METHOD, plane::PUSH_URL, plane::BODY],
        "the handle never reaches the queue"
    );
}

#[test]
fn a_push_naming_no_ca_keeps_the_public_roots() {
    let binder = bound(&ca().0);
    let who = crate::push::tests::caller("p", "agents", 9);
    let recs = push(&[None]);
    let (kept, anchor) = pinned(&binder, &who, &recs).expect("no CA named");
    assert!(anchor.is_none());
    assert_eq!(kept.as_bytes(), recs.as_slice());
}

#[test]
fn a_handle_the_instance_does_not_hold_queues_nothing() {
    let binder = bound(&ca().0);
    let mine = crate::push::tests::caller("p", "agents", 9);
    let other = crate::push::tests::caller("p", "other", 10);
    for (who, recs) in [
        (&mine, push(&[Some(2)])),
        (&other, push(&[Some(1)])),
        (&mine, push(&[Some(1), Some(1)])),
    ] {
        assert_eq!(
            pinned(&binder, who, &recs).err(),
            Some(RecordsDenied::Invalid),
            "never a fallback to the public roots"
        );
    }
}
