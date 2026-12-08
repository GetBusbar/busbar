// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An admission refusal of a plugin upload or rollback answers the route's declared reason
//! (taxonomy: `POST /plugins` Conflict/UntrustedUpload and Conflict/NameCollision,
//! `POST /plugins/rollback` Conflict/NotLoadable), on the wire as the operator reads it.

use busbar_contract::json::{parse_value, Value};
use busbar_kernel::admission::Refusal;

use super::{rollback_refused, upload_refused};
use crate::v1::contract::AdminError;

const UNSIGNED: &str = "plugin rejected by the trust policy: manifest carries no signature; set \
                        plugins.trust.allow_untrusted=true only to permit unverified code";

async fn wire(error: AdminError) -> (u16, Value) {
    use http_body_util::BodyExt;
    let response = crate::v1::json::err_json(&error);
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, parse_value(&bytes).expect("the error body is JSON"))
}

#[tokio::test]
async fn an_upload_the_trust_policy_refuses_answers_untrusted_upload() {
    let (status, body) = wire(upload_refused(Refusal::Untrusted(UNSIGNED.into()))).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "conflict", "{body}");
    assert_eq!(body["error"]["reason"], "untrusted_upload", "{body}");
    assert_eq!(
        body["error"]["message"], UNSIGNED,
        "the released text: {body}"
    );

    // Every other upload refusal keeps its own reason.
    let (status, body) = wire(upload_refused(Refusal::Validation("bad".into()))).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["reason"], "not_loadable", "{body}");
    let (status, body) = wire(upload_refused(Refusal::Conflict("set".into()))).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["reason"], "state_conflict", "{body}");
}

#[tokio::test]
async fn an_upload_whose_name_collides_answers_name_collision() {
    let text = "plugin name/alias conflict: uploaded 'a' collides with installed 'b'";
    let (status, body) = wire(upload_refused(Refusal::Collision(text.into()))).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "conflict", "{body}");
    assert_eq!(body["error"]["reason"], "name_collision", "{body}");
    assert_eq!(body["error"]["message"], text, "{body}");
}

#[tokio::test]
async fn an_untrusted_rollback_target_answers_not_loadable() {
    let text = "rollback target `old.tar.gz` is not loadable under the trust policy";
    let (status, body) = wire(rollback_refused(Refusal::Untrusted(text.into()))).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "conflict", "{body}");
    assert_eq!(body["error"]["reason"], "not_loadable", "{body}");
    assert_eq!(body["error"]["message"], text, "{body}");

    // A rollback's other refusals are unchanged: a malformed archive is a bare 400.
    let (status, body) = wire(rollback_refused(Refusal::Validation("bad".into()))).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["reason"], "malformed_body", "{body}");
}
