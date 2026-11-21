// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Metadata injection never claims an auth row, and the
//! operator judged from an admitted row remains authoritative (OPERATOR-FROM-ADMITTED-AUTH §3.3).

use crate::operator::{self, Judged, OperatorBinding, OperatorWords};

#[test]
fn explicit_metadata_keeps_auth_unanswered_until_a_judged_operator_overrides_it() {
    assert_eq!(operator::words(), OperatorWords::default());
    let metadata = OperatorWords {
        provider: "fixture-operator",
        principal_id: "fixture-principal",
        ..OperatorWords::default()
    };
    operator::install_test_words(metadata);
    assert_eq!(operator::words(), metadata);
    assert!(!operator::answered(metadata.provider));

    operator::install_operator(OperatorBinding::Bound(Judged {
        words: Ok(Some(busbar_contract::auth_calls::OperatorClaim {
            provider: "linked-operator".into(),
            canonical: "linked-canonical".into(),
            principal: "linked-principal".into(),
            first_party: true,
            version: "1.6.0".into(),
            signer: "busbar".into(),
        })),
        inert: Vec::new(),
    }));
    let actual = OperatorWords {
        provider: "linked-operator",
        principal_id: "linked-principal",
        canonical: "linked-canonical",
        first_party: true,
    };
    assert_eq!(operator::words(), actual);
    assert!(operator::answered(actual.provider));
    assert!(operator::answered("linked-canonical"));
    assert!(!operator::answered(metadata.provider));
    operator::install_test_words(metadata);
    assert_eq!(operator::words(), actual);
}
