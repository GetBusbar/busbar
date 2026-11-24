// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn each_refusal_names_its_status_kind_and_reason() {
    let na = VerifyRefusal::NotAuthorized;
    assert_eq!(
        (na.status(), na.kind()),
        (403, busbar_contract::protocol::KIND_PERMISSION)
    );
    assert_eq!(na.reason(), ReasonCode::MemberSetNotPermitted);
    let nr = VerifyRefusal::NoRate {
        name: "m",
        noun: "model",
    };
    assert_eq!(
        (nr.status(), nr.kind()),
        (400, busbar_contract::protocol::KIND_INVALID_REQUEST)
    );
    assert_eq!(nr.message(), "no configured rate for model 'm'");
    assert_eq!(nr.reason(), ReasonCode::NoRate);
}
