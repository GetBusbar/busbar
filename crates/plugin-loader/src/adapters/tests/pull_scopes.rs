// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUG-NEEDS-2 r44 (OP-E4): pull scopes are declared by core's metric producers and handed to the exporter at
//! open (D_SCOPES_PATH), so an export image names no scope id or path of its own.

use crate::adapters::export::decode_describe;
use crate::instance::Described;
use busbar_contract::secure::SecureJson;
use busbar_plugin_sdk::export::{tag, M_DELIVER, M_RENDER, STREAM_METRICS};
use busbar_plugin_sdk::records::{Records, Reply, Writer as _};
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::export::PRODUCER_SCOPES;

fn pull_describe(extra: impl FnOnce(&mut Reply)) -> Reply {
    let mut r = Reply::new();
    r.put(tag::D_STREAMS, &[STREAM_METRICS as u8]).unwrap();
    r.put_text(tag::D_SCOPES_PATH, "/scopes").unwrap();
    extra(&mut r);
    r
}

#[test]
fn an_export_stating_d_scopes_path_serves_every_producer_scope() {
    let r = pull_describe(|_| {});
    let described = decode_describe(Records::new(r.as_bytes()), M_RENDER, 0).expect("accepted");
    let served: Vec<(u32, &str)> = described
        .scopes
        .iter()
        .map(|s| (s.scope, s.path.as_ref()))
        .collect();
    let declared: Vec<(u32, &str)> = PRODUCER_SCOPES.iter().map(|s| (s.scope, s.path)).collect();
    assert!(!declared.is_empty(), "core's producers declare scopes");
    assert_eq!(served, declared);
}

#[test]
fn d_scopes_path_is_refused_beside_d_scope_without_render_or_twice() {
    let beside = pull_describe(|r| {
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(b"/metrics");
        r.put(tag::D_SCOPE, &body).unwrap();
    });
    assert!(decode_describe(Records::new(beside.as_bytes()), M_RENDER, 0).is_err());
    let plain = pull_describe(|_| {});
    assert!(decode_describe(Records::new(plain.as_bytes()), M_DELIVER, 0).is_err());
    let twice = pull_describe(|r| r.put_text(tag::D_SCOPES_PATH, "/again").unwrap());
    assert!(decode_describe(Records::new(twice.as_bytes()), M_RENDER, 0).is_err());
}

fn export_image() -> Described {
    Described {
        kind: KindCode::Export,
        methods: M_RENDER,
        facts: 0,
        items: vec![(tag::D_SCOPES_PATH, b"/scopes".to_vec())],
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    }
}

#[test]
fn core_writes_the_producer_scopes_at_d_scopes_path() {
    let mut v = SecureJson::parse(br#"{"listen":"x"}"#).unwrap();
    export_image()
        .write_core_values(&mut v, None, &[], &[], None, "prom")
        .expect("written");
    for (i, s) in PRODUCER_SCOPES.iter().enumerate() {
        let at = |member: &str| v.pointer(&format!("/scopes/{i}/{member}"));
        assert_eq!(
            at("scope").and_then(|n| n.as_u64()),
            Some(u64::from(s.scope))
        );
        assert_eq!(
            at("path").and_then(|p| p.as_text()).map(|p| p.expose()),
            Some(s.path)
        );
    }
    assert!(v
        .pointer(&format!("/scopes/{}", PRODUCER_SCOPES.len()))
        .is_none());
}

#[test]
fn the_operator_may_not_write_the_scopes_position() {
    let mut v = SecureJson::parse(br#"{"scopes":[{"scope":9,"path":"/elsewhere"}]}"#).unwrap();
    assert!(export_image()
        .write_core_values(&mut v, None, &[], &[], None, "prom")
        .is_err());
}
