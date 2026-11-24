// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::PlaneAnswer;

#[tokio::test]
async fn unary_materialises_status_headers_and_body_byte_for_byte() {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    headers.insert("x-busbar-plane", "neutral".parse().unwrap());
    let body = axum::body::Bytes::from_static(b"{\"ok\":true}");
    let answer = PlaneAnswer::Unary(
        axum::http::StatusCode::ACCEPTED,
        headers.clone(),
        body.clone(),
    );

    let resp = answer.into_response();
    assert_eq!(resp.status(), axum::http::StatusCode::ACCEPTED);
    assert_eq!(resp.headers(), &headers);
    let got = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body drains");
    assert_eq!(got, body);
}

#[tokio::test]
async fn live_is_handed_through_untouched() {
    let chunks = futures::stream::iter([
        Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"str")),
        Ok(axum::body::Bytes::from_static(b"eam")),
    ]);
    let mut live = axum::response::Response::new(axum::body::Body::from_stream(chunks));
    *live.status_mut() = axum::http::StatusCode::CREATED;
    live.headers_mut()
        .insert("x-busbar-plane", "live".parse().unwrap());
    let headers = live.headers().clone();

    let resp = PlaneAnswer::Live(live).into_response();
    assert_eq!(resp.status(), axum::http::StatusCode::CREATED);
    assert_eq!(resp.headers(), &headers);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("stream body drains");
    assert_eq!(body, axum::body::Bytes::from_static(b"stream"));
}
