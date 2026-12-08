// SPDX-License-Identifier: Apache-2.0
use super::*;

/// A measurement checkpoint's evidence as every build since measurements arrived wrote it, read
/// back through the store's own JSON reader. A request-origin one carries numbers (`unit`, each
/// target's `window`) inside the `kind`-tagged origin; a restart must read them.
#[test]
fn stored_request_origin_evidence_decodes_on_restart() {
    let digest = vec!["113"; 32].join(",");
    let request = format!(
        concat!(
            r#"{{"version":1,"plugin_kind":"hook","namespace":"busbar.measurement","#,
            r#""statement_digest":[{digest}],"classes":["work","input"],"#,
            r#""origin":{{"kind":"Request","principal":"original-user","group":"original-group","#,
            r#""targets":[{{"bucket":"original-user","window":0,"group":"original-group"}}],"#,
            r#""unit":73}},"slot":0,"reported_revision":1}}"#
        ),
        digest = digest
    );
    let read: MeasurementEvidence = busbar_contract::json::parse(request.as_bytes())
        .expect("a stored request-origin measurement decodes");
    assert_eq!(
        read.origin,
        Origin::Request {
            principal: "original-user".into(),
            group: "original-group".into(),
            targets: vec![UnitTarget {
                bucket: "original-user".into(),
                window: 0,
                group: Some("original-group".into()),
            }],
            unit: 73,
        }
    );
    assert_eq!(read.reported_revision, 1);
    let written = busbar_contract::json::to_vec(&read).unwrap();
    assert_eq!(
        written,
        request.as_bytes(),
        "written byte for byte as before"
    );
    let again: MeasurementEvidence = busbar_contract::json::parse(&written).unwrap();
    assert_eq!(again, read);

    let system = format!(
        concat!(
            r#"{{"version":1,"plugin_kind":"store","namespace":"busbar.measurement","#,
            r#""statement_digest":[{digest}],"classes":["work"],"#,
            r#""origin":{{"kind":"System"}},"slot":2,"reported_revision":0}}"#
        ),
        digest = digest
    );
    let read: MeasurementEvidence = busbar_contract::json::parse(system.as_bytes()).unwrap();
    assert_eq!(read.origin, Origin::System);
    assert_eq!(
        busbar_contract::json::to_vec(&read).unwrap(),
        system.as_bytes()
    );

    for refused in [
        r#"{"kind":"System","unit":1}"#,
        r#"{"kind":"System","principal":null}"#,
        r#"{"kind":"Request","principal":"p","group":"g","targets":[]}"#,
        r#"{"kind":"Request","principal":"p","group":"g","targets":[],"unit":1,"extra":0}"#,
        r#"{"kind":"Other"}"#,
        r#"{"unit":1}"#,
    ] {
        assert!(
            busbar_contract::json::parse::<Origin>(refused.as_bytes()).is_err(),
            "{refused}"
        );
    }
}

fn system_evidence(classes: Vec<String>, reported_revision: u64) -> MeasurementEvidence {
    MeasurementEvidence {
        version: 1,
        plugin_kind: "hook".into(),
        namespace: "busbar.measurement".into(),
        statement_digest: [1; 32],
        classes,
        origin: Origin::System,
        slot: 0,
        reported_revision,
    }
}

/// The checkpoint a system-origin `evidence` is valid against (no units reported).
fn system_checkpoint(evidence: &MeasurementEvidence) -> UnitCheckpoint {
    UnitCheckpoint {
        id: [1; 16],
        revision: 1,
        unit: 0,
        principal: system_identity(&evidence.plugin_kind, &evidence.namespace),
        group: String::new(),
        arrived: 0,
        budget_by_arrival_day: true,
        lane: measurement_lane(&evidence.plugin_kind, &evidence.namespace).to_string(),
        provider: None,
        era_at: 0,
        era_entry: None,
        units: std::collections::BTreeMap::new(),
        targets: Vec::new(),
        metered: false,
        ended: false,
        audit: None,
        measurement: None,
        unread: None,
    }
}

fn judged(evidence: &MeasurementEvidence) -> Result<(), Refusal> {
    evidence.validate(&system_checkpoint(evidence))
}

fn class_names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("class-{i}")).collect()
}

#[test]
fn the_fixture_evidence_is_valid() {
    assert_eq!(judged(&system_evidence(class_names(1), 1)), Ok(()));
}

/// One measurement names at most 64 usage classes: 64 are valid, 65 are refused.
#[test]
fn max_measured_classes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_MEASURED_CLASSES, 64);
    assert_eq!(judged(&system_evidence(class_names(64), 1)), Ok(()));
    assert_eq!(
        judged(&system_evidence(class_names(65), 1)),
        Err(Refusal::Malformed)
    );
}

/// A class name is at most 256 bytes: 256 is valid, 257 is refused.
#[test]
fn max_class_text_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_CLASS_TEXT, 256);
    assert_eq!(judged(&system_evidence(vec!["c".repeat(256)], 1)), Ok(()));
    assert_eq!(
        judged(&system_evidence(vec!["c".repeat(257)], 1)),
        Err(Refusal::Malformed)
    );
}

/// A measurement reports at most 4096 revisions: revision 4096 is valid, 4097 is refused.
#[test]
fn max_revisions_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_REVISIONS, 4096);
    assert_eq!(judged(&system_evidence(class_names(1), 4096)), Ok(()));
    assert_eq!(
        judged(&system_evidence(class_names(1), 4097)),
        Err(Refusal::Malformed)
    );
}

/// Text fields (principal, group, bucket) are at most 1024 bytes: 1024 is admitted, 1025 is refused.
#[test]
fn max_text_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_TEXT, 1024);
    let seal = KernelSeal::acquire_for_kernel();
    let request = |principal: String, group: String| {
        MeasurementContext::request(
            &seal,
            1,
            principal,
            group,
            Vec::new(),
            0,
            RawRateEra::legacy(0),
        )
        .map(|_| ())
    };
    assert_eq!(request("p".repeat(1024), String::new()), Ok(()));
    assert_eq!(
        request("p".repeat(1025), String::new()),
        Err(Refusal::Malformed)
    );
    assert_eq!(request("p".into(), "g".repeat(1024)), Ok(()));
    assert_eq!(
        request("p".into(), "g".repeat(1025)),
        Err(Refusal::Malformed)
    );
}

/// The runtime holds at most 256 operations: a capacity of 256 is admitted, 257 is refused.
#[tokio::test]
async fn max_operations_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_OPERATIONS, 256);
    let seal = KernelSeal::acquire_for_kernel();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("native Store constructs"),
    );
    assert!(MeasurementRuntime::new(&seal, Arc::clone(&gov), 256).is_ok());
    assert_eq!(
        MeasurementRuntime::new(&seal, Arc::clone(&gov), 257).err(),
        Some(Refusal::Malformed)
    );
    assert_eq!(
        MeasurementRuntime::new(&seal, gov, 0).err(),
        Some(Refusal::Malformed)
    );
}

/// LIM-MAX_MEASURED_CLASSES: a measurement naming exactly MAX_MEASURED_CLASSES classes is valid.
#[test]
fn lim_max_measured_classes_at_limit_accepted() {
    assert_eq!(
        judged(&system_evidence(class_names(MAX_MEASURED_CLASSES), 1)),
        Ok(())
    );
}

/// LIM-MAX_MEASURED_CLASSES: a measurement naming MAX_MEASURED_CLASSES + 1 classes is refused.
#[test]
fn lim_max_measured_classes_over_limit_refused() {
    assert_eq!(
        judged(&system_evidence(class_names(MAX_MEASURED_CLASSES + 1), 1)),
        Err(Refusal::Malformed)
    );
}

/// LIM-MAX_CLASS_TEXT: a class name of exactly MAX_CLASS_TEXT bytes is valid.
#[test]
fn lim_max_class_text_at_limit_accepted() {
    assert_eq!(
        judged(&system_evidence(vec!["c".repeat(MAX_CLASS_TEXT)], 1)),
        Ok(())
    );
}

/// LIM-MAX_CLASS_TEXT: a class name of MAX_CLASS_TEXT + 1 bytes is refused.
#[test]
fn lim_max_class_text_over_limit_refused() {
    assert_eq!(
        judged(&system_evidence(vec!["c".repeat(MAX_CLASS_TEXT + 1)], 1)),
        Err(Refusal::Malformed)
    );
}
