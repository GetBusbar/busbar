// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::io::Read as _;
use std::sync::LazyLock;

pub(super) const OPENAPI_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/openapi.json.gz"));

/// Only retain the full document if requested. Building the verb index needs a temporary copy.
pub(super) static OPENAPI: LazyLock<String> = LazyLock::new(document);

pub(super) fn document() -> String {
    let mut text = String::with_capacity(env!("OPENAPI_BYTES").parse().expect("build-time length"));
    flate2::read::GzDecoder::new(OPENAPI_GZ)
        .read_to_string(&mut text)
        .expect("valid embedded OpenAPI document");
    text
}
