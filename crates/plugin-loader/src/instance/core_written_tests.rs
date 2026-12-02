// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PUBLIC-URL-ECHO-PERSISTED (F1, 19:06 supplement R3): the write of core's values and their restore out of a
//! settled answer walk ONE list ([`CORE_WRITTEN`]). For every position on it, an image of its kind that declares
//! it gets core's value written there, and an answer that echoes that value back is written back without it.

use super::*;

const URL: &str = "https://gateway.example";

fn image(kind: KindCode, wanted: u16) -> Described {
    Described {
        kind,
        methods: 0,
        facts: 0,
        items: vec![(wanted, b"/at".to_vec())],
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    }
}

fn route_auth() -> json::Value {
    json::parse_value(br#"{"1":[{"instance":"keys","carriers":[]}]}"#).expect("facts")
}

#[test]
fn every_core_written_position_is_written_and_restored_from_the_one_list() {
    let facts = route_auth();
    for (kind, wanted, what, _) in CORE_WRITTEN {
        let described = image(kind, wanted);
        let operator = SecureJson::parse(br#"{"label":"kept"}"#).expect("operator bag");
        let mut bag = operator.clone();
        described
            .write_core_values(&mut bag, Some(URL), &[], &[], Some(&facts), "x")
            .unwrap_or_else(|e| panic!("core writes its {what}: {e:?}"));
        assert!(
            bag.pointer("/at").is_some(),
            "the write walks the list: core's {what} is written at the declared position"
        );
        // The instance answers CONFIG with its bag as received: core's value echoed.
        let mut settled = bag;
        let restored = described
            .restore_core_values(&mut settled, Some(&operator), Some(URL), Some(&facts), "x")
            .unwrap_or_else(|e| panic!("an echo of core's {what} is not refused: {e:?}"));
        assert!(
            settled.pointer("/at").is_none(),
            "the restore walks the same list: core's {what} is never written back ({kind:?})"
        );
        assert!(restored, "the restore reports the change ({what})");
        assert!(
            settled.view().same(operator.view()),
            "the write-back is the operator's bag"
        );
    }
}

#[test]
fn another_value_at_a_core_written_position_is_refused_naming_the_pointer() {
    let facts = route_auth();
    for (kind, wanted, what, _) in CORE_WRITTEN {
        let described = image(kind, wanted);
        let mut settled =
            SecureJson::parse(br#"{"at":"https://elsewhere.example"}"#).expect("settled");
        let refused = described.restore_core_values(
            &mut settled,
            Some(&SecureJson::parse(b"{}").expect("operator bag")),
            Some(URL),
            Some(&facts),
            "x",
        );
        let text = match refused {
            Err(OpenError::Config { text, .. }) => text,
            other => panic!("another value at core's {what} must refuse CONFIG: {other:?}"),
        };
        assert!(
            text.contains(&format!("open CONFIG changed core's {what} at /at")),
            "the refusal names the pointer: {text}"
        );
        assert!(
            !text.contains("elsewhere.example") && !text.contains(URL),
            "the refusal never echoes a value: {text}"
        );
    }
}
