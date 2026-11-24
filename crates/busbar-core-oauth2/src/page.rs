// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared HTML response for authorization and hosted login. Consent, device and login
//! pages refuse to render in frames, including same-origin frames.

use axum::http::{header, HeaderValue};
use axum::response::{Html, IntoResponse, Response};

/// An HTML page that disallows framing from every origin.
pub(crate) struct Page<T>(pub(crate) T);

impl<T> IntoResponse for Page<T>
where
    Html<T>: IntoResponse,
{
    fn into_response(self) -> Response {
        let mut response = Html(self.0).into_response();
        let headers = response.headers_mut();
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("frame-ancestors 'none'"),
        );
        response
    }
}
