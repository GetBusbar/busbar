// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn residual_wire_format_for_path(path: &str) -> Option<&'static str> {
    let _ = path;
    None
}

pub fn residual_default_wire_format() -> Option<&'static str> {
    None
}

pub fn vendor_auth_failure_message(proto: &str) -> &'static str {
    let _ = proto;
    "authentication failed"
}

pub fn quota_exceeded_status(proto: &str) -> u16 {
    let _ = proto;
    429
}

pub fn auth_failure_status_and_kind(proto: &str) -> (u16, &'static str) {
    let _ = proto;
    (401, busbar_contract::protocol::KIND_AUTHENTICATION)
}

/// The agnostic error envelope, `{"error":{"message":..,"type":..}}`, borrowed from its parts.
#[derive(serde::Serialize)]
pub struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(serde::Serialize)]
struct ErrorBody<'a> {
    message: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
}

pub fn error_parts<'a>(
    proto: &str,
    status: u16,
    kind: &'a str,
    message: &'a str,
) -> (ErrorEnvelope<'a>, Vec<(String, Vec<u8>)>) {
    let _ = (proto, status);
    (
        ErrorEnvelope {
            error: ErrorBody { message, kind },
        },
        Vec::new(),
    )
}
