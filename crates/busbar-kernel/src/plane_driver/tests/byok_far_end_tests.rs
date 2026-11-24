// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK-MODEL, PHASE B ONLY (the far end). These tests are RED until phase B: the far end still refuses
//! every Caller-source attempt on a native binding (SEC-01's request-path shape, `far_end.rs`, owned by
//! phase B) and passes no admitted head to the one resolution point. Phase B makes them green by lending
//! the unit's admitted head to `NativeBinding::credential` (and filling [`with_admitted_head`]), deleting
//! the request-path passthrough flags. Not `#[ignore]`d on purpose; phase B owns this file.
//!
//! Also owed by phase B (no API exists for them in phase A): a caller without `allow_caller_credential`
//! refused before the head is read (rule 3, at the walk); the 401-class refusal with its published code,
//! one sentence naming the carrier, no Retry-After, nothing charged (rule 7); the breaker row "Caller
//! source + upstream auth refusal = not a member fault" and no probe assembled (rule 6); usage and audit
//! rows with source=caller and a keyed fingerprint (rule 8).

use super::*;
use crate::auth_bindings::native::{
    NativeBinding, NativeBindingSpec, NativeRouteBindings, SelectedCredential, SelectedRouteKey,
};
use crate::auth_bindings::native_tests::NativePort;
use crate::custody::{CredCache, CredPolicy};

/// PHASE B: the unit carries its admitted head to the far end. Phase A has no such field: this returns
/// `route` unchanged, so the tests below are red.
fn with_admitted_head(route: UnitRoute, _head: &http::HeaderMap) -> UnitRoute {
    route
}

fn admitted() -> http::HeaderMap {
    let mut head = http::HeaderMap::new();
    head.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer bbk_busbar-virtual-key"),
    );
    head.insert(
        http::HeaderName::from_static("x-api-key"),
        http::HeaderValue::from_static("sk-provider-own-key"),
    );
    head
}

/// A Caller source on `x-api-key`, as assembly fixes it under a `keys` chain.
fn caller_source() -> crate::auth_bindings::caller_source::UpstreamCredentialSource {
    crate::auth_bindings::caller_source::UpstreamCredentialSource::Caller(
        crate::auth_bindings::caller_source::choose_carrier(
            &[
                busbar_ports::auth::DeclaredCarrier {
                    place: busbar_ports::auth::CarrierPlace::Header,
                    field: "authorization".into(),
                    scheme: Some("Bearer".into()),
                    proof: false,
                },
                busbar_ports::auth::DeclaredCarrier {
                    place: busbar_ports::auth::CarrierPlace::Header,
                    field: "x-api-key".into(),
                    scheme: None,
                    proof: false,
                },
            ],
            &["authorization"],
        )
        .unwrap(),
    )
}

/// `rig`'s destinations bound to Caller-source native bindings (one port each), members marked as the
/// seat marks a Caller-source member.
fn caller_rig(answers: &[(&'static str, Script)]) -> (Rig, Vec<Arc<NativePort>>) {
    let mut rig = rig(answers, OnExhausted::Status503, None);
    rig.table.secured.store(true, Ordering::SeqCst);
    rig.egress
        .member_sets
        .get_mut(POOL)
        .unwrap()
        .edit_members(|members| members.iter_mut().for_each(|m| m.passthrough = true));
    rig.egress.passthrough_admitted = true;
    let cache = Arc::new(CredCache::new(
        CredPolicy::DEFAULT,
        |_, _| crate::retry::Retry::Stop,
        |_, _| {},
    ));
    let mut ports = Vec::new();
    for index in 0..answers.len() {
        let port = Arc::new(NativePort {
            bearer: true,
            passthrough: true,
            ..NativePort::default()
        });
        let destination = DestinationId::new(index as u64 + 1);
        let name = format!("m{index}");
        let binding = Arc::new(
            NativeBinding::new(
                NativeBindingSpec {
                    key: SelectedRouteKey {
                        plane: "plane".into(),
                        member_set: "p".into(),
                        member: name.clone().into(),
                    },
                    destination,
                    upstream: "provider".into(),
                    auth_instance: 31,
                    credential_namespace: index as u64 + 1,
                    style_flags: busbar_plugin_abi::auth::STYLE_PER_REQUEST,
                    source: caller_source(),
                    cache_max_s: None,
                },
                port.clone(),
                Arc::clone(&cache),
            )
            .unwrap(),
        );
        rig.egress.routes.get_mut(&destination).unwrap().auth = Some(AuthBinding::Native(
            NativeRouteBindings::new([(
                "p".into(),
                name.into(),
                destination,
                SelectedCredential::Required(binding),
            )])
            .unwrap(),
        ));
        ports.push(port);
    }
    (rig, ports)
}

/// PHASE B (rule 5): a Caller-source member is sent, lent exactly the value of the carrier assembly fixed,
/// read from the admitted head at the one resolution point; the Busbar key in `authorization` (the gate's
/// carrier) is never lent and never reaches the upstream.
#[tokio::test]
async fn phase_b_a_caller_source_member_is_sent_with_the_fixed_carrier_value_only() {
    let (rig, ports) = caller_rig(&[("a.test", Script::Answer(200, None, vec![b"ok"]))]);
    let t = token();
    let far = rig.egress.unit(with_admitted_head(route(), &admitted()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        far.send(&t, request()).await,
        "the Caller-source attempt is sent"
    );
    let _ = drain(&far, &t).await;
    assert_eq!(
        *ports[0].lent.lock().unwrap(),
        vec![vec![b"sk-provider-own-key".to_vec()]]
    );
}

/// PHASE B (rule 4 at use): failover inside a one-provider Caller set reads and lends the key once per
/// attempt, to the same provider; nothing is cached across attempts.
#[tokio::test]
async fn phase_b_failover_inside_a_one_provider_caller_set_lends_the_key_once_per_attempt() {
    let (rig, ports) = caller_rig(&[
        ("a.test", Script::Answer(503, None, vec![b"down"])),
        ("b.test", Script::Answer(200, None, vec![b"ok"])),
    ]);
    let t = token();
    let far = rig.egress.unit(with_admitted_head(route(), &admitted()));
    for attempt in 1..=2 {
        assert!(matches!(far.member(&t, attempt).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        let _ = drain(&far, &t).await;
    }
    for port in ports {
        assert_eq!(
            *port.lent.lock().unwrap(),
            vec![vec![b"sk-provider-own-key".to_vec()]]
        );
    }
}
