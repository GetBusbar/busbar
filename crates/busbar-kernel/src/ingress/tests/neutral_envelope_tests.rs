// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E04 (BOUNDARY-AUDIT KA-F19 / KR-B14): core speaks no plane's wire. A refusal core writes itself, on a path a
//! plane mounts as on a fallback path, is core's neutral envelope `{"error":{"message":..,"type":..}}`; a plane's
//! own protocol envelope is the plane's to render on its routes (`render(RENDER_REFUSAL)`, D_REFUSAL_ENVELOPE).

use super::*;
use busbar_contract::json::Value;

#[tokio::test]
async fn a_refusal_on_a_mounted_path_is_cores_neutral_envelope() {
    for ingress in [
        Ingress::Mounted("any-plane"),
        Ingress::Fallback(None),
        Ingress::Fallback(Some("any-dialect")),
    ] {
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::NOT_FOUND,
            StatusCode::PAYLOAD_TOO_LARGE,
        ] {
            let r = native_error(
                ingress,
                status,
                busbar_contract::protocol::KIND_AUTHENTICATION,
                "no",
            );
            assert_eq!(r.status(), status, "{ingress:?}");
            let bytes = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            let body: Value = busbar_contract::json::parse_value(&bytes).expect("a JSON body");
            assert_eq!(body["error"]["message"], "no", "{ingress:?}: {body}");
            assert_eq!(
                body["error"]["type"],
                busbar_contract::protocol::KIND_AUTHENTICATION,
                "{ingress:?}: {body}"
            );
            assert_eq!(
                body["jsonrpc"],
                Value::new(),
                "{ingress:?}: no plane wire: {body}"
            );
            assert_eq!(
                body["id"],
                Value::new(),
                "{ingress:?}: no plane wire: {body}"
            );
        }
    }
}
