// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use axum::http::StatusCode;
use axum::response::Response;

use crate::plane_driver::dispatch::Ingress;

pub fn envelope_wire_format(ingress: Ingress) -> &'static str {
    ingress
        .shaping_wire_format()
        .or_else(crate::ingress::protocols::residual_default_wire_format)
        .unwrap_or("")
}

/// A refusal core writes itself, on a path a plane mounts as on a fallback path: core's neutral envelope
/// (`protocols::ErrorEnvelope`). Core speaks no plane's wire; a plane renders its own protocol's refusals on its
/// routes (`render(RENDER_REFUSAL)`, D_REFUSAL_ENVELOPE). The envelope is the same whichever path it answers, so
/// no plane is asked anything to write it.
pub(crate) fn native_error(
    _ingress: Ingress,
    status: StatusCode,
    kind: &str,
    message: &str,
) -> Response {
    crate::ingress::ingress_error("", status, kind, message)
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/neutral_envelope_tests.rs"]
mod neutral_envelope_tests;
