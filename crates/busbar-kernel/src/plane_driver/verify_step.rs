// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE-PATH step 2, VERIFY: the destination a request is routed to is verified against what the
//! operator approved, for every plane alike (ARCH-PLAN D0, E11). Core runs it on every routed
//! destination; a plane neither opts in nor out, and core never asks which plane it is.
//!
//! The approval record is keyed by (plane instance, subject); the subject is the plane-defined
//! destination name, opaque to core beyond equality. Two records approve a destination:
//! - THE TRUST BOOK (`trust::book`), for a destination whose plane declares trust keys: a sighted
//!   document the operator approved, whole or by item. When the book holds the subject, the book
//!   decides: a configured registration never outranks the operator's distrust.
//! - CORE CONFIG: a destination the operator wrote (`upstreams.<name>`, a providers-library
//!   entry or an inline registration) is operator-approved with origin config. Origin config
//!   approves THE DESTINATION ONLY: its URL host and the TLS anchors or pins written with it
//!   (`tls.trust`, `tls.pin_spki`), checked by the connector at dial before any request byte (a
//!   mismatch, a key off its pin, a certificate not naming the host or one chaining to no root the destination trusts, is `R_NOT_TRUSTED`, recorded
//!   once as the connector's `egress.tls_verification_failed` and logged `upstream_untrusted`:
//!   `far_end::AUDIT_UPSTREAM_UNTRUSTED`). The identity is always the
//!   configured anchor or pin, never a leaf certificate observed at an earlier dial, so an
//!   ordinary renewal under the same anchor keeps serving. It approves no item: on a plane that
//!   declares a checked kind the subject is held by the book, which decides as above, and the
//!   plane's items keep needing the operator's book approval (DESIGN-REVIEW E11-C1).
//!
//! A subject neither record names is refused: Verify fails closed. A sighting probe (`TGT_SIGHT`)
//! to a counterparty the book holds but has not approved is let through: it fetches only the
//! published document the operator approves from, and carries no caller's request. The same holds
//! for the operator's own sighting fetch (W_SIGHT, walked only on an operator egress with
//! `TGT_SIGHT` and plain HTTP exchanges, `port_egress`); an operator FORWARD without it is
//! judged as any other walk and is never a sighting.
//!
//! Every refusal is `R_NOT_TRUSTED`, the same answer for every plane, and is audited
//! [`AUDIT_DESTINATION_UNVERIFIED`].

use std::sync::Arc;

use busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED;
use busbar_plugin_sdk::plane::{
    DISTRUST_CHANGED, DISTRUST_NOT_APPROVED, DISTRUST_QUARANTINED, DISTRUST_UNKNOWN,
    DISTRUST_UNKNOWN_ITEM, DISTRUST_UNSIGHTED, TGT_SIGHT,
};

use crate::trust::book::{Distrust, TrustBook};
use crate::trust::plane_book::TrustAudit;
use crate::upstreams::Upstreams;

/// Audit action: a routed destination was not verified; the detail is [`Unverified::word`]. Logged
/// (`busbar::audit`); a refusal of a subject the trust book holds ([`Unverified::Distrusted`]) is
/// also written as one row on the kernel's audit chain the operator reads
/// (`GET /api/v1/admin/audit?action=destination_unverified`). An unregistered subject is caller
/// text and stays the log line.
pub const AUDIT_DESTINATION_UNVERIFIED: &str = "destination_unverified";

/// Which approval verified a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The trust book: the operator approved the destination, whole or by item.
    Approved,
    /// Core config: the operator wrote the destination; the connector checks its identity at dial.
    Config,
    /// A sighting probe to a counterparty the book holds but has not approved.
    Sighting,
}

/// Why a routed destination was not verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unverified {
    /// No approval record names the destination.
    Unregistered,
    /// The trust book refuses it.
    Distrusted(Distrust),
}

impl Unverified {
    /// The refusal every plane answers alike.
    #[must_use]
    pub const fn code(self) -> u32 {
        R_NOT_TRUSTED
    }

    /// The `DISTRUST_*` number the refusal carries (IF §12.14): what the plane renders and the
    /// operator reads. A subject no record names is `DISTRUST_UNKNOWN`.
    #[must_use]
    pub const fn distrust(self) -> u32 {
        match self {
            Self::Unregistered | Self::Distrusted(Distrust::Unknown) => DISTRUST_UNKNOWN,
            Self::Distrusted(Distrust::Unsighted) => DISTRUST_UNSIGHTED,
            Self::Distrusted(Distrust::Quarantined) => DISTRUST_QUARANTINED,
            Self::Distrusted(Distrust::NotApproved) => DISTRUST_NOT_APPROVED,
            Self::Distrusted(Distrust::Changed) => DISTRUST_CHANGED,
            Self::Distrusted(Distrust::UnknownItem) => DISTRUST_UNKNOWN_ITEM,
        }
    }

    /// The audit detail.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unregistered => "unregistered",
            Self::Distrusted(Distrust::Unknown) => "unknown",
            Self::Distrusted(Distrust::Unsighted) => "unsighted",
            Self::Distrusted(Distrust::Quarantined) => "quarantined",
            Self::Distrusted(Distrust::NotApproved) => "not_approved",
            Self::Distrusted(Distrust::Changed) => "changed",
            Self::Distrusted(Distrust::UnknownItem) => "unknown_item",
        }
    }
}

/// THE VERIFY STEP for one routed destination: `subject` of plane instance `plane`, attempted with
/// the target's TGT_* `flags`. `Ok` names the approval that verified it; a refusal is audited.
pub fn verify(
    book: &TrustBook,
    upstreams: &dyn Upstreams,
    audit: &TrustAudit,
    plane: &str,
    subject: &str,
    flags: u32,
) -> Result<Origin, Unverified> {
    judged(
        book.verify_destination(plane, subject),
        || upstreams.get(subject).is_some(),
        audit,
        plane,
        subject,
        flags,
    )
}

/// The one judgement: `held` is the trust book's answer for the subject, `configured` whether core
/// config names it. A refusal is audited.
fn judged(
    held: Result<(), Distrust>,
    configured: impl FnOnce() -> bool,
    audit: &TrustAudit,
    plane: &str,
    subject: &str,
    flags: u32,
) -> Result<Origin, Unverified> {
    let verdict = match held {
        Ok(()) => Ok(Origin::Approved),
        Err(Distrust::Unknown) if configured() => Ok(Origin::Config),
        Err(Distrust::Unknown) => Err(Unverified::Unregistered),
        Err(_) if flags & TGT_SIGHT != 0 => Ok(Origin::Sighting),
        Err(why) => Err(Unverified::Distrusted(why)),
    };
    if let Err(why) = verdict {
        audit.record(AUDIT_DESTINATION_UNVERIFIED, plane, subject, why.word());
        // The durable row: only for a subject the trust book holds (2A-sec a1), one per (plane,
        // subject, why) per window with its repeat count (a2).
        crate::off_path::plane_verify_step::unverified_row(plane, subject, why);
    }
    verdict
}

/// ONE PLANE INSTANCE'S VERIFY, as its seat's member walk runs it on every member it has in hand,
/// before any byte of the request is sent to it. The walk holds only members its seat composed
/// from the operator's config (its registrations, and the members of its groups or of its
/// provider catalog): a member in hand is a destination core config names. So origin config
/// approves it unless the trust book holds the subject, and then the book decides, as [`verify`]
/// does. A member the book does not hold (every member of a plane that declares no trust keys) is
/// never refused by this step.
#[derive(Clone)]
pub struct SeatVerify {
    /// The kernel's trust judge. `None` = no durable trust record is attached: no book holds a
    /// subject, so none is decided by one.
    pub(crate) book: Option<Arc<TrustBook>>,
    pub(crate) audit: Arc<TrustAudit>,
    pub(crate) plane: Arc<str>,
}

impl SeatVerify {
    /// THE VERIFY STEP for `subject`, a member the seat composed from config, attempted with the
    /// target's TGT_* `flags`.
    pub fn member(&self, subject: &str, flags: u32) -> Result<Origin, Unverified> {
        let held = self.book.as_deref().map_or(Err(Distrust::Unknown), |book| {
            book.verify_destination(&self.plane, subject)
        });
        // The walk reached the subject through the seat's composed targets: config names it.
        judged(held, || true, &self.audit, &self.plane, subject, flags)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/verify_step_tests.rs"]
mod tests;
