// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Integration tests for the JSON facade's axum responder.
use busbar_plugin_sdk::json;
use serde::Serialize;

#[cfg(feature = "json-axum")]
fn read_body(response: axum_core::response::Response) -> Vec<u8> {
    use futures::StreamExt;

    let chunks =
        futures::executor::block_on(response.into_body().into_data_stream().collect::<Vec<_>>());
    chunks
        .into_iter()
        .flat_map(|chunk| chunk.expect("body chunk").to_vec())
        .collect()
}

/// `json::Body` answers the writer's bytes as `application/json` (status from the tuple, as axum's
/// `Json`); no serde_json, no axum `json` feature.
#[cfg(feature = "json-axum")]
#[test]
fn body_bytes_and_content_type_pinned() {
    use axum_core::response::IntoResponse;
    use http::StatusCode;
    use http::header::CONTENT_TYPE;

    #[derive(Serialize)]
    struct Answer {
        b: u64,
        a: &'static str,
    }

    let content_type = |response: &axum_core::response::Response| {
        let types: Vec<Vec<u8>> = response
            .headers()
            .get_all(CONTENT_TYPE)
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
        types
    };
    let response = json::Body(Answer { b: 2, a: "x\"y" }).into_response();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(content_type(&response), [b"application/json".to_vec()]);
    assert_eq!(read_body(response), br#"{"b":2,"a":"x\"y"}"#);

    let exact = json::parse_value(br#"{"n":18446744073709551617}"#).expect("parsed");
    let response = (StatusCode::UNAUTHORIZED, json::Body(exact)).into_response();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(content_type(&response), [b"application/json".to_vec()]);
    assert_eq!(read_body(response), br#"{"n":18446744073709551617}"#);
}

#[cfg(feature = "json-axum")]
#[test]
fn serialization_failure_returns_generic_plain_text() {
    use axum_core::response::IntoResponse;
    use http::StatusCode;
    use http::header::CONTENT_TYPE;

    struct Refused;

    impl Serialize for Refused {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("serializer diagnostic marker"))
        }
    }

    let response = json::Body(Refused).into_response();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response.headers()[CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(read_body(response), b"Internal Server Error");
}
