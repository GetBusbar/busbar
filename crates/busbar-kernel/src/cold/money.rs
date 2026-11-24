// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `money` cold code (LINT-BANS): refusal text and first-sight paths its request-path modules call
//! out of line. Every fn is `#[cold]` or `#[inline(never)]`; none holds a while/loop or sweeps a
//! parameter (BP17).

/// `plane_driver::port_money`: the audited resource of a usage class a plane reported that was
/// dropped (never declared) or rounded past micro-units: `unit:<unit> class:<class>`.
#[cold]
pub(crate) fn usage_class_resource(unit: u64, class: &str) -> String {
    format!("unit:{unit} class:{class}")
}

/// `plane_driver::port_money::refused`: the audited resource of a refused report that named a
/// class the plane never declared: `unit:<unit> plane:<plane> class:<class>`.
#[cold]
pub(crate) fn undeclared_class_resource(unit: u64, plane: &str, class: &str) -> String {
    format!("unit:{unit} plane:{plane} class:{class}")
}

/// `plane_driver::port_money::unread`: the head of an unread report's audited resource,
/// `unit:<unit> lane:<lane> reason:<reason>`; the caller writes what was stated after it.
#[cold]
pub(crate) fn unread_resource(unit: u64, lane: &str, reason: &str) -> String {
    format!("unit:{unit} lane:{lane} reason:{reason}")
}

/// `plane_driver::money`: the audited resource of a live session that ran past an
/// `on_exhaustion: finish` budget limit: `unit:<unit> limit:<limit> overshoot_micros:<micros>`.
#[cold]
pub(crate) fn budget_overshoot_resource(unit: u64, limit: &str, overshoot_micros: u64) -> String {
    format!("unit:{unit} limit:{limit} overshoot_micros:{overshoot_micros}")
}

/// `plane_driver::money`: the audited resource of a live session that ran past an
/// `on_exhaustion: finish` budget of a unit: `unit:<unit> limit:<limit> of:<name>
/// overshoot:<count>`, the overshoot in the unit's own count, exact decimal.
#[cold]
pub(crate) fn unit_budget_overshoot_resource(
    unit: u64,
    limit: &str,
    of: &str,
    overshoot: busbar_contract::Count,
) -> String {
    format!("unit:{unit} limit:{limit} of:{of} overshoot:{overshoot}")
}
