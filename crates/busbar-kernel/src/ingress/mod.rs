// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;
use std::time::Instant;

use axum::{extract::OriginalUri, http::StatusCode, response::Response};

use crate::state::App;

/// `, scope '<kind>:<p>'` when a limit is scoped to one member group, nothing otherwise: the grant grammar's
/// `<kind>:<value>` form with core's member set table kind ([`crate::endpoints::core_table_kind()`]), so the text
/// names a scope and no plane.
struct LimitScope<'a>(&'a Option<busbar_contract::kept::Text>);

impl std::fmt::Display for LimitScope<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(p) => write!(f, ", scope '{}:{p}'", crate::endpoints::core_table_kind()),
            None => Ok(()),
        }
    }
}

/// ` of <unit>` when a budget counts a unit of the one list, nothing for money: the money text is
/// unchanged.
struct BudgetOf(Option<&'static str>);

impl std::fmt::Display for BudgetOf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(unit) => write!(f, " of {unit}"),
            None => Ok(()),
        }
    }
}

/// The client-facing text of a limit refusal, written straight into its destination.
struct RefusalText<'a>(&'a crate::governance::LimitBlocked);

impl std::fmt::Display for RefusalText<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::governance::LimitBlocked;
        match self.0 {
            LimitBlocked::Limit {
                group,
                metric: "concurrent",
                ..
            } => write!(
                f,
                "Too many concurrent requests (group '{group}' is at its in-flight \
                     limit). Please retry shortly."
            ),
            LimitBlocked::Limit {
                group,
                metric: "budget",
                window,
                scope: limit_scope,
                of,
                ..
            } => write!(
                f,
                "You have exceeded your current quota (group '{group}' budget{} per {}{} \
                     exhausted). Please check your plan and billing details.",
                BudgetOf(*of),
                window.unwrap_or("total"),
                LimitScope(limit_scope),
            ),
            LimitBlocked::Limit {
                group,
                metric: "unpriced_class",
                ..
            } => write!(
                f,
                "usage cannot be priced (unpriced_class): the rate card in force names no price for this \
                     request's route (group '{group}' has a spend budget). Please contact your \
                     administrator."
            ),
            LimitBlocked::Limit {
                group,
                metric,
                window,
                scope: limit_scope,
                ..
            } => write!(
                f,
                "Rate limit exceeded (group '{group}': {metric} per {}{}). Please retry \
                     after the indicated time.",
                window.unwrap_or("total"),
                LimitScope(limit_scope),
            ),
            LimitBlocked::Disabled(group) => write!(
                f,
                "Your API key does not currently have access to this resource (group \
                     '{group}' is disabled)."
            ),
            LimitBlocked::MissingGroup(group) => write!(
                f,
                "Your quota configuration is incomplete (group '{group}' is not \
                     configured). Please contact your administrator."
            ),
            LimitBlocked::AccountingUnavailable => f.write_str(
                "usage accounting is unavailable, so the request cannot be admitted now. Please \
                     retry shortly.",
            ),
            LimitBlocked::Draining => {
                f.write_str("gateway is shutting down; retry on another instance")
            }
        }
    }
}

#[must_use]
pub fn limit_refusal(
    proto: &str,
    blocked: &crate::governance::LimitBlocked,
) -> (StatusCode, &'static str, String, Option<u64>) {
    use crate::governance::LimitBlocked;
    let quota_status = || {
        StatusCode::from_u16(protocols::quota_exceeded_status(proto))
            .ok()
            .unwrap_or(StatusCode::TOO_MANY_REQUESTS)
    };
    let (status, kind, retry_after) = match blocked {
        // Unpriced usage for a principal with a spend budget: a configuration conflict no retry
        // clears.
        LimitBlocked::Limit {
            metric: "unpriced_class",
            ..
        } => (
            StatusCode::CONFLICT,
            busbar_contract::protocol::KIND_INVALID_REQUEST,
            None,
        ),
        LimitBlocked::Limit {
            metric: "concurrent",
            ..
        } => (
            StatusCode::TOO_MANY_REQUESTS,
            busbar_contract::protocol::KIND_RATE_LIMIT,
            None,
        ),
        LimitBlocked::Limit {
            metric: "budget",
            retry_after,
            ..
        } => (
            quota_status(),
            busbar_contract::protocol::KIND_INSUFFICIENT_QUOTA,
            *retry_after,
        ),
        LimitBlocked::Limit { retry_after, .. } => (
            StatusCode::TOO_MANY_REQUESTS,
            busbar_contract::protocol::KIND_RATE_LIMIT,
            *retry_after,
        ),
        LimitBlocked::Disabled(_) => (
            StatusCode::FORBIDDEN,
            busbar_contract::protocol::KIND_PERMISSION,
            None,
        ),
        LimitBlocked::MissingGroup(_) => (
            quota_status(),
            busbar_contract::protocol::KIND_INSUFFICIENT_QUOTA,
            None,
        ),
        // An outage of the accounting store: 503, never the quota refusal of a missing group.
        // The client's reason is the documented `durability_unavailable` (the root's
        // `blocked_client` maps this limit to `ReasonCode::DurabilityUnavailable`, an
        // F_UNAVAILABLE failure); there is no `durability_unavailable` error kind, and a plane
        // reads a 503 failure by its status as `overloaded`, so this kind is what reaches the
        // wire, as for `Draining`.
        LimitBlocked::AccountingUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            busbar_contract::protocol::KIND_OVERLOADED,
            None,
        ),
        LimitBlocked::Draining => (
            StatusCode::SERVICE_UNAVAILABLE,
            busbar_contract::protocol::KIND_OVERLOADED,
            None,
        ),
    };
    let message = crate::cold::host::ingress_refusal_text(&RefusalText(blocked));
    (status, kind, message, retry_after)
}

/// An admitted unit's terminal. It moves NO MONEY (designer full read 23:15, area 1 CHANGE): a
/// non-2xx's fee refund is never applied here. The door's own refund (`refund_charge` here, then
/// the charge's +1 in another tail) was two tails with the refund handed first, and nothing in
/// production reached it; the admission's give-backs ride the admission's ONE tail, applied by its
/// last fee participant (`plane_driver::money`, SW-SEG). `_charged` is kept for the API's callers
/// and is never read.
pub fn finish_admitted(
    app: &Arc<App>,
    _gov: &crate::governance::GovCtx,
    ingress_protocol: &str,
    member_set: &str,
    started: Instant,
    _charged_at: u64,
    resp: Response,
    _charged: Option<&crate::governance::FeeCharge>,
) -> Response {
    finish_inner(app, ingress_protocol, member_set, started, resp)
}

pub fn finish_rejected(
    app: &Arc<App>,
    _gov: &crate::governance::GovCtx,
    ingress_protocol: &str,
    member_set: &str,
    started: Instant,
    _charged_at: u64,
    resp: Response,
) -> Response {
    finish_inner(app, ingress_protocol, member_set, started, resp)
}

fn finish_inner(
    app: &Arc<App>,
    ingress_protocol: &str,
    member_set: &str,
    started: Instant,
    resp: Response,
) -> Response {
    let outcome = crate::telemetry::outcome_of(resp.status().as_u16());

    let elapsed = crate::store::elapsed(started);
    crate::telemetry::request_finished(
        app,
        crate::plane_driver::dispatch::fallback_key(),
        ingress_protocol,
        member_set,
        outcome,
        elapsed.as_secs_f64(),
    );

    if app
        .export_projections
        .wants_stream(busbar_contract::export_stream::ExportStream::Logs)
    {
        export_request_log(
            &app.exports,
            ingress_protocol,
            member_set,
            outcome,
            elapsed.as_millis() as u64,
        );
    }

    resp
}

/// The request-log export record, dated by the wall clock when a sink wants it.
fn export_request_log(
    exports: &crate::export::plugin::Exports,
    ingress_protocol: &str,
    member_set: &str,
    outcome: &str,
    latency_ms: u64,
) {
    crate::export::deliver_request_log(
        exports,
        ingress_protocol,
        &crate::export::RequestLogFacts {
            correlation_id: None,
            ts: busbar_kernel::store::now(),
            ingress_protocol: Some(ingress_protocol),
            member_set: Some(member_set),
            outcome,
            latency_ms,
            labels: &[],
            sealed: None,
        },
    );
}

/// An ingress refusal in the wire format `proto` names: written out of line, only when refused.
pub fn ingress_error(proto: &str, status: StatusCode, kind: &str, message: &str) -> Response {
    crate::cold::ingress_error(proto, status, kind, message)
}

pub mod protocols;
pub mod replay;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/terminal_tests.rs"]
mod terminal_tests;

pub mod native;

pub mod dispatch;

pub mod observe;

pub(crate) use dispatch::protocol_dispatch;

#[cfg(test)]
pub fn percent_decode(s: &str) -> String {
    String::from_utf8_lossy(&busbar_contract::net::percent_decoded_bytes(s)).into_owned()
}
