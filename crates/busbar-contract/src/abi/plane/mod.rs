// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE VOCABULARY CORE STILL READS from the old plane ABI: its version, its cancel
//! dispositions and billing rule, its claim flags, its record-chain framing and retention rule,
//! its wire refusal codes and their classes, and the neutral unit counts. The plane protocol
//! itself is defined in `busbar-plugin-abi`.
//!
//! CANCEL BILLING — the four 1.5.5 rules, pinned . The lifecycle `cancel`
//! answers a disposition ([`CANCEL_OK_PARTIAL`], [`CANCEL_FAILED`], [`CANCEL_ABORTED`]) and the
//! kernel bills from it by [`cancel_bills_reported_units`]:
//!
//! 1. A TRANSLATE-ABORT IS NEVER BILLED: a unit the plane aborted before the far end answered is
//!    [`CANCEL_ABORTED`], and bills nothing.
//! 2. ONLY FAR-END-REPORTED USAGE IS BILLED: of the cumulative units the last piece reported, only
//!    those whose source bills ([`units_bill`]: [`UNITS_REPORTED`], and [`UNITS_FLOOR`] for a
//!    delivered reply whose usage could not be read) count; [`UNITS_ESTIMATED`] never bills.
//! 3. A NON-STREAMED PARTIAL BILLS ZERO: [`CANCEL_OK_PARTIAL`] bills the reported units only when
//!    the reply was streamed to the caller; a cut whole-body reply bills `0`, unless the plane
//!    said done. A plane that said done (a READY answer that closed the unit) has stated its final
//!    usage, so that reply is not a partial, and whatever cancel follows bills the stated units.
//! 4. THE BUDGET REFUND IS A SEPARATE ACT: whatever the disposition, the kernel releases the unit's
//!    budget hold on its own path; cancel billing never folds the refund in and never returns it.
//!
//! [`CANCEL_FAILED`] bills nothing, except after the plane said done (rule 3).

pub mod check;
pub mod collections;
pub use collections::{CollectionMode, RecordCollection};

/// The plane vocabulary's old path: its definitions live in [`crate::plane::codes`]. This
/// re-export goes when `abi/` does.
pub use crate::plane::codes::{
    cancel_bills_reported_units, class_of, reason_of, wire_code, RecordChain, RecordRetention,
    RefusalClass, RefusalCode, CANCEL_ABORTED, CANCEL_FAILED, CANCEL_OK_PARTIAL,
    CHAIN_DIGESTS_SCOPE, CHAIN_LENGTH_PREFIXED, CHAIN_PIPE_SEPARATED, CLAIM_EXACT, CLAIM_PATTERN,
};

/// The plane kind's initial released ABI; v1.5.5 had no plane kind ABI.
/// Admission also requires the current layout fingerprint.
pub const ABI_VERSION: u32 = crate::abi::versions::PLANE.raw();

// Neutral wire quantities remain source-compatible for existing planes.
pub use crate::abi::measurement::{
    units_bill, UnitCount, UNITS_ESTIMATED, UNITS_ESTIMATED_MICROS, UNITS_FLOOR,
    UNITS_FLOOR_MICROS, UNITS_REPORTED, UNITS_REPORTED_MICROS,
};
