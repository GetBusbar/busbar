// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// THE NEUTRAL PLANE-VERB ERROR — the typed shapes a plane's `resolve`/`look` ever
/// produce (a validation refusal with or without its named condition). A plane never produces a
/// `Forbidden`/`Scope` answer: authorization is enforced by the admin auth middleware BEFORE the
/// handler runs, so a verb only ever refuses with a missing registration, an operator-configuration
/// problem, temporary unavailability, or an internal failure. Core maps each variant back onto its
/// frozen `AdminError` at the
/// boundary (`NotFound` → `not_found`, `Validation` and `ValidationOf` → `Validation`, `Internal` →
/// `Internal`, `Unavailable` → `Unavailable`), so no plane names `AdminError` and `Scope` stays wholly core.
#[derive(Debug, Clone)]
pub enum PlaneVerbError {
    /// The registration is missing (either half a plane needs is absent). Carries no message: the core
    /// boundary reconstructs the frozen `"<subject_noun> `<name>`"` phrasing from the plane decl and
    /// the request name, so the not-found wording stays in one place and cannot drift per plane.
    NotFound,
    /// The request is structurally invalid or the operator configuration makes the look impossible —
    /// core's `invalid_request` (400). The string is the human message, carried verbatim.
    Validation(String),
    /// A [`PlaneVerbError::Validation`] whose condition the plane named, so core frames it
    /// condition-tagged (an operation declaring two validation conditions is witnessed only by an
    /// emission that says which one it is).
    ValidationOf(String, PlaneAdminCond),
    /// An internal failure — core's `internal` (500). The string is diagnostic only; the wire message
    /// is core's generic one (details never leave the process).
    Internal(String),
    /// A temporarily unavailable plane dependency (503). No backend detail crosses the boundary.
    Unavailable,
}

pub fn registered<T>(lookup: impl FnOnce() -> Option<T>) -> Result<T, PlaneVerbError> {
    lookup().ok_or(PlaneVerbError::NotFound)
}

/// THE CONDITION TAGS a plane attaches to a validation refusal ([`PlaneVerbError::ValidationOf`]) —
/// the neutral subset the planes actually emit. Core maps each onto its frozen `taxonomy::Cond` so the
/// class-level drift test witnesses the declaration at CONDITION granularity.
#[derive(Debug, Clone, Copy)]
pub enum PlaneAdminCond {
    /// The request body did not parse as the verb's expected shape → core's `Cond::MalformedBody`.
    MalformedBody,
    /// The request contradicts the operator's configured state → core's `Cond::InvalidConfig`.
    InvalidConfig,
}
