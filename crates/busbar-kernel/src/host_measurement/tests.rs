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
