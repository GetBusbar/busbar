// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_artifact_verifier::metadata::{
    rendering::{read, write, Read, ReadBlob, ReadFamily, ReadMeasurementClass, ReadNeed},
    settings_schema::statement_schema,
    BLOB_ABSENT, BLOB_JSON,
};
use busbar_plugin_sdk::types::KindCode;
use zerocopy::FromZeros;

const SCHEMA: &str = r#"{"type":"object","properties":{"path":{"type":"string"}}}"#;

fn stamp(kind: KindCode, name: &str, version: &str) -> Stamp {
    let mut stamp = Stamp::new_zeroed();
    stamp.kind = kind as u32;
    stamp.kind_abi = 7;
    stamp.name[..name.len()].copy_from_slice(name.as_bytes());
    stamp.version[..version.len()].copy_from_slice(version.as_bytes());
    stamp
}

fn described(kind: KindCode, schema: Option<&str>) -> Described {
    Described {
        kind,
        methods: 0,
        facts: 0,
        items: Vec::new(),
        schema: schema.map(Into::into),
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    }
}

#[test]
fn a_native_statement_states_the_stamps_identity_and_the_describes_schema() {
    let bytes = render(
        &stamp(KindCode::Store, "busbar-store-native", "1.2.3"),
        &described(KindCode::Store, Some(SCHEMA)),
    )
    .expect("a native image's facts render");
    let stated = read(&bytes).expect("the rendering reads back");
    assert_eq!(
        stated.mechanism_version,
        busbar_artifact_verifier::metadata::versions::MECHANISM.raw()
    );
    assert_eq!(stated.kind, KindCode::Store as u32);
    assert_eq!(stated.kind_abi, 7);
    assert_eq!(stated.name, "busbar-store-native");
    assert_eq!(stated.version, "1.2.3");
    assert!(stated.sections.is_empty());
    assert!(stated.claims.is_empty());
    assert!(stated.needs.is_empty());
    assert_eq!(stated.kind_tail_size, 0);
    assert!(stated.kind_tail.is_empty());
    assert_eq!(
        statement_schema(&stated.settings_schema),
        Ok(Some(SCHEMA.to_owned()))
    );
}

#[test]
fn a_manifest_carrying_the_native_statement_states_its_schema_authoritatively() {
    let bytes = render(
        &stamp(KindCode::Secret, "busbar-secret-native", "0.9.0"),
        &described(KindCode::Secret, Some(SCHEMA)),
    )
    .expect("renders");
    let manifest = crate::sign::Manifest {
        name: "busbar-secret-native".into(),
        statement: Some(hex::encode(&bytes)),
        settings_schema: Some(r#"{"type":"boolean"}"#.into()),
        ..crate::sign::Manifest::default()
    };
    let stated = manifest
        .stated()
        .expect("the signed statement reads")
        .expect("the manifest states one");
    assert_eq!(stated.name, "busbar-secret-native");
    assert_eq!(manifest.settings_schema_text(), Ok(Some(SCHEMA.to_owned())));
}

#[test]
fn a_describe_without_a_schema_renders_an_absent_schema() {
    let bytes = render(
        &stamp(KindCode::Hook, "busbar-hook-native", "1.0.0"),
        &described(KindCode::Hook, None),
    )
    .expect("renders");
    let stated = read(&bytes).expect("reads back");
    assert_eq!(stated.settings_schema.fmt, BLOB_ABSENT);
    assert_eq!(statement_schema(&stated.settings_schema), Ok(None));

    let mut manifest = crate::sign::Manifest {
        statement: Some(hex::encode(bytes)),
        ..crate::sign::Manifest::default()
    };
    assert_eq!(manifest.settings_schema_text(), Ok(None));

    manifest.settings_schema = Some(SCHEMA.into());
    assert_eq!(manifest.settings_schema_text(), Ok(Some(SCHEMA.to_owned())));
}

#[test]
fn a_manifest_without_a_statement_uses_the_legacy_schema() {
    let manifest = crate::sign::Manifest {
        settings_schema: Some(SCHEMA.into()),
        ..crate::sign::Manifest::default()
    };
    assert_eq!(manifest.settings_schema_text(), Ok(Some(SCHEMA.to_owned())));
}

#[test]
fn a_statement_schema_rejects_empty_json_and_malformed_absence() {
    for (fmt, flags, bytes) in [
        (BLOB_JSON, 0, b"".as_slice()),
        (BLOB_ABSENT, 1, b"".as_slice()),
        (BLOB_ABSENT, 0, b"{}".as_slice()),
    ] {
        let blob = ReadBlob {
            fmt,
            flags,
            bytes: bytes.to_vec(),
        };
        assert!(statement_schema(&blob).is_err(), "{blob:?}");
    }
}

#[test]
fn a_statement_preserves_the_original_boolean_schema_text() {
    let schema = " true\n";
    let bytes = render(
        &stamp(KindCode::Store, "busbar-store-native", "1.2.3"),
        &described(KindCode::Store, Some(schema)),
    )
    .expect("renders");
    let manifest = crate::sign::Manifest {
        statement: Some(hex::encode(bytes)),
        ..crate::sign::Manifest::default()
    };
    assert_eq!(manifest.settings_schema_text(), Ok(Some(schema.to_owned())));
}

#[test]
fn a_stamp_and_a_describe_of_different_kinds_do_not_render() {
    let refused = render(
        &stamp(KindCode::Store, "busbar-store-native", "1.2.3"),
        &described(KindCode::Plane, Some(SCHEMA)),
    )
    .expect_err("not one image's facts");
    assert!(refused.contains("is not its describe's kind"), "{refused}");
}

/// Every field set, so a writer that drops, reorders or misencodes one fails the round trip.
fn every_fact() -> Read {
    let blob = |fmt: u32, bytes: &[u8]| ReadBlob {
        fmt,
        flags: 0,
        bytes: bytes.to_vec(),
    };
    Read {
        mechanism_version: busbar_artifact_verifier::metadata::versions::MECHANISM.raw(),
        kind: KindCode::Plane as u32,
        kind_abi: 3,
        max_inflight: 16,
        name: "busbar-plane-x".into(),
        version: "2.0.1".into(),
        families: vec![ReadFamily {
            name: "x_total".into(),
            help: "help".into(),
            unit: "requests".into(),
            label_keys: vec!["route".into(), "code".into()],
            kind: 2,
        }],
        diag_ids: vec!["BUSBAR-0001".into()],
        kind_tail_size: 24,
        kind_tail: vec![1, 2, 3, 4],
        extensions: blob(busbar_artifact_verifier::metadata::BLOB_JSON, b"{}"),
        secret_refs: vec!["/key".into()],
        settings_schema: blob(
            busbar_artifact_verifier::metadata::BLOB_JSON,
            SCHEMA.as_bytes(),
        ),
        marks: 0x0102_0304_0506_0708,
        mark_words: vec![(1, "word".into())],
        rewrites: vec![(2, "from".into(), "to".into())],
        sections: vec![("section".into(), 5)],
        needs: vec![ReadNeed {
            direction: 1,
            egress_class: 2,
            transport: "https".into(),
            auth: "bearer".into(),
            target_from: "/url".into(),
            trust_from: "/tls".into(),
            details: blob(busbar_artifact_verifier::metadata::BLOB_JSON, b"[]"),
            keep_response_headers: vec!["etag".into()],
            timeout_ms: 1500,
            keep_mode: 1,
            deny_response_headers: vec!["set-cookie".into()],
        }],
        target_from: "/target".into(),
        trust_from: "/trust".into(),
        answers: vec!["answer".into()],
        claims: vec!["x".into()],
        measurement_classes: vec![ReadMeasurementClass {
            class: "tokens.in".into(),
            family: "tokens".into(),
        }],
    }
}

#[test]
fn the_rendering_writer_is_the_readers_exact_inverse() {
    let facts = every_fact();
    let bytes = write(&facts).expect("every fact writes");
    assert_eq!(read(&bytes), Ok(facts));
}

#[test]
fn the_rendering_writer_refuses_other_mechanism_versions() {
    let mut facts = every_fact();
    let current = facts.mechanism_version;
    for version in [current - 1, current + 1] {
        facts.mechanism_version = version;
        assert_eq!(write(&facts).map_err(|e| e.what), Err("mechanism_version"));
    }
}

#[test]
fn the_rendering_writer_refuses_measurement_classes_the_reader_refuses() {
    let mut facts = every_fact();
    facts.measurement_classes.push(ReadMeasurementClass {
        class: "tokens.in".into(),
        family: "tokens".into(),
    });
    assert_eq!(
        write(&facts).map_err(|e| e.what),
        Err("measurement_classes")
    );
}
