// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::verify_step`'s off-path code: a seat's Verify, made once as the composition
//! root composes the seat's walk (`busbar::root::plane_seats`), never per request. Every walk of
//! the seat shares what it made. And a refusal's durable row, written only when Verify refuses.

use std::sync::Arc;

use crate::plane_driver::verify_step::{SeatVerify, Unverified, AUDIT_DESTINATION_UNVERIFIED};
use crate::trust::book::TrustBook;
use crate::trust::plane_book::TrustAudit;

/// The principal of a `destination_unverified` row: the kernel refused, not the caller.
const UNVERIFIED_PRINCIPAL: &str = "kernel";

impl SeatVerify {
    /// The Verify of plane instance `plane` over the kernel's trust judge `book`.
    #[must_use]
    pub fn new(book: Option<Arc<TrustBook>>, plane: &str) -> Self {
        Self {
            book,
            audit: Arc::new(TrustAudit::tracing()),
            plane: Arc::from(plane),
        }
    }
}

/// Verify refused `subject` of plane instance `plane` for `why`: one `destination_unverified` row,
/// outcome rejected, on the kernel's audit chain the operator reads (`GET /audit`), for a subject
/// the trust book holds and distrusts only. It is a unit row, queued or held in order and never
/// dropped (PERF-1-AUDIT C.2). Core text only: the instance, the destination name the book holds
/// (a name the operator configured) and the static why; never approval material or a byte of the
/// request.
#[cold]
pub(crate) fn unverified_row(plane: &str, subject: &str, why: Unverified) {
    unverified_into(unit_row, plane, subject, why);
}

/// [`unverified_row`], writing its row's resource to `sink`. An unregistered subject (no record
/// names it) is whatever the request named: never-dropped rows of caller text would be unbounded,
/// and a full outbox refuses traffic, so its refusal stays the log line `judged` writes
/// (2A-sec a1).
pub(crate) fn unverified_into(sink: fn(&str), plane: &str, subject: &str, why: Unverified) {
    if !matches!(why, Unverified::Distrusted(_)) {
        return;
    }
    sink(&format!(
        "plane={plane} destination={subject} why={}",
        why.word()
    ));
}

/// The `destination_unverified` row on `resource`: outcome rejected, principal kernel.
fn unit_row(resource: &str) {
    crate::audit::auditlog::emit_unit_row_now(
        AUDIT_DESTINATION_UNVERIFIED,
        resource,
        crate::audit_ring::OUTCOME_REJECTED,
        UNVERIFIED_PRINCIPAL,
    );
}
