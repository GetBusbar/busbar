// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A stored unit checkpoint carrying the retired selected `partitions` (a pre-release record: no
//! released build wrote one) is refused BY NAME when read: never misread, never silently dropped,
//! and never a bare unknown-field error. The same record without them still reads.

use busbar_contract::json;

use crate::governance::unit_checkpoint::UnitCheckpoint;

/// A selected checkpoint as a pre-release build stored it (the bytes the selected suite pinned
/// at a3456db589), up to its partitions.
const STORED_HEAD: &str = r#"{"id":[162,162,162,162,162,162,162,162,162,162,162,162,162,162,162,162],"revision":1,"unit":17,"principal":"race-principal","group":"","arrived":1700000000,"lane":"","provider":null,"era_at":42,"era_entry":null,"units":{},"targets":[{"bucket":"race-principal","window":0,"group":null}],"metered":true,"ended":true,"terminal":null,"audit":[123,125]"#;
const STORED_PARTITIONS: &str = r#","partitions":{"version":1,"request_set":"plane\u001fpool","routing_generation":0,"attempt_limit":3,"declared_classes":["work"],"attempt_classes":["work"],"physical_classes":["work"],"session_origin":{"instance":"plane","lane":"plane\u001f","provider":null},"fee":{"state":"not_owner","basis":{"lane":null,"era":{"effective_from":42,"entry_id":null}}},"session":null,"attempts":[{"preparation":1,"dispatch":1,"kind":"lane","instance":"plane","selected_set":"plane\u001fpool","resource":"A","usage":{"lane":"plane\u001fA","provider":"provider-A","classes":{"work":{"reported":12,"floor":null,"estimated":null,"rate_high_water":12}}},"transport":"committed","finality":"complete"}],"far_end_answered":true,"caller_bytes_committed":true,"disposition":"end","final_target":1}"#;

#[test]
fn a_record_carrying_selected_fields_is_refused_by_name() {
    let stored = format!("{STORED_HEAD}{STORED_PARTITIONS}}}");
    let read = json::parse_str::<UnitCheckpoint>(&stored);
    let Err(error) = read else {
        panic!("a stored checkpoint carrying selected partitions was read, not refused");
    };
    let message = error.to_string();
    assert!(
        message.contains(
            "a unit checkpoint carrying selected partitions (pre-release record) is refused"
        ),
        "the refusal does not name the retired selected partitions: {message}"
    );
}

#[test]
fn the_same_record_without_selected_fields_still_reads() {
    let stored = format!("{STORED_HEAD}}}");
    let read: UnitCheckpoint =
        json::parse_str(&stored).expect("an ordinary stored checkpoint reads");
    assert_eq!(read.unit, 17);
    assert_eq!(read.revision, 1);
    assert!(read.ended && read.metered);
    assert_eq!(&*read.audit.expect("its audit facts are read"), b"{}");
}
