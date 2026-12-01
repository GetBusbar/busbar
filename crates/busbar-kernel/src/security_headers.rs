// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The standard security response headers (`telemetry.response_headers`: HSTS over TLS, `nosniff`).
//! Their values are made once at boot, here, off the request path; an answer only refers to them
//! ([`SecurityHeaders::stamp`]). The router re-exports the API (`crate::router`).

use crate::router::HeaderText;

const HEADER_STRICT_TRANSPORT_SECURITY: &str = "strict-transport-security";
const HEADER_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

/// The standard security headers of `telemetry.response_headers` (`strict_transport_security`,
/// `content_type_options`), their values made once at boot so an answer only refers to them.
///
/// Stamped on EVERY answer the native listener hands its transport, whatever produced it (a
/// plane's or an upstream's answer, core's refusal, an admin answer), at the one place each
/// answer's head is composed (`send_http` in the binary's native listener). A header the answer
/// already carries is never replaced. `Strict-Transport-Security` only goes out over TLS
/// (RFC 6797 §7.2); a `101` handover's head is left as it is.
#[derive(Debug, Clone)]
pub struct SecurityHeaders {
    /// The whole `Strict-Transport-Security` value; `None` = not sent.
    hsts: Option<axum::http::HeaderValue>,
    nosniff: bool,
}

impl SecurityHeaders {
    /// The policy `cfg` states. Boot-time: its HSTS value is written here, once.
    #[must_use]
    pub fn of(cfg: &crate::config::ResponseHeadersCfg) -> Self {
        Self {
            hsts: hsts_value(&cfg.strict_transport_security),
            nosniff: cfg.content_type_options,
        }
    }

    /// Stamp the headers this policy sends on one answer's head: `tls` = the answer goes out on a
    /// TLS connection. Only names the head does not already carry are added.
    pub fn stamp(
        &self,
        status: axum::http::StatusCode,
        headers: &mut axum::http::HeaderMap,
        tls: bool,
    ) {
        if status == axum::http::StatusCode::SWITCHING_PROTOCOLS {
            return;
        }
        if let (true, Some(hsts)) = (tls, self.hsts.as_ref()) {
            if let axum::http::header::Entry::Vacant(slot) = headers.entry(
                axum::http::HeaderName::from_static(HEADER_STRICT_TRANSPORT_SECURITY),
            ) {
                slot.insert(hsts.clone());
            }
        }
        if self.nosniff {
            if let axum::http::header::Entry::Vacant(slot) = headers.entry(
                axum::http::HeaderName::from_static(HEADER_X_CONTENT_TYPE_OPTIONS),
            ) {
                slot.insert(axum::http::HeaderValue::from_static("nosniff"));
            }
        }
    }
}

/// The `Strict-Transport-Security` value `sts` states, `None` when it is switched off. `max-age=`
/// plus at most 20 digits, `; includeSubDomains` and `; preload` fit the fixed buffer.
fn hsts_value(sts: &crate::config::StrictTransportSecurityCfg) -> Option<axum::http::HeaderValue> {
    if !sts.enabled {
        return None;
    }
    let mut value = HeaderText::default();
    std::fmt::Write::write_fmt(
        &mut value,
        format_args!(
            "max-age={}{}{}",
            sts.max_age,
            if sts.include_subdomains {
                "; includeSubDomains"
            } else {
                ""
            },
            if sts.preload { "; preload" } else { "" }
        ),
    )
    .ok()?;
    axum::http::HeaderValue::from_str(value.as_str()).ok()
}

static SECURITY_HEADERS: std::sync::OnceLock<SecurityHeaders> = std::sync::OnceLock::new();

/// Set once at boot from `telemetry.response_headers` (restart-to-apply), before any listener
/// serves: the policy [`stamp_security_headers`] applies for the life of the process.
pub fn configure_security_headers(cfg: &crate::config::ResponseHeadersCfg) {
    let _ = SECURITY_HEADERS.set(SecurityHeaders::of(cfg));
}

/// Stamp the process's security headers ([`configure_security_headers`]; never configured = the
/// defaults: HSTS `max-age=31536000` over TLS, `nosniff`) on one answer's head.
pub fn stamp_security_headers(
    status: axum::http::StatusCode,
    headers: &mut axum::http::HeaderMap,
    tls: bool,
) {
    SECURITY_HEADERS
        .get_or_init(|| SecurityHeaders::of(&crate::config::ResponseHeadersCfg::default()))
        .stamp(status, headers, tls);
}
