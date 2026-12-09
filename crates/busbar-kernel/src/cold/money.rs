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

/// The unit the last BUSBAR-2061 was said for ([`bounded_facts`]): a unit whose every checkpoint
/// is bounded warns once, not once per checkpoint.
static BOUNDED_FACTS_UNIT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

/// `plane_driver::money::captured_facts`: the bounded record kept in place of a unit's captured
/// audit facts `facts` that are over `MAX_AUDIT_BYTES` (`kind` `oversize`) or that the root failed
/// to serialize (`unserializable`: `facts` are the bytes it wrote before the failure):
/// `{"<kind>":true,"bytes":<len>,"sha256":"<hex>"}`, the size and SHA-256 of all of `facts`, hashed
/// in place. Says BUSBAR-2061 once per unit (the same unit again in a row is said at debug).
#[cold]
pub(crate) fn bounded_facts(unit: u64, kind: &'static str, facts: &[u8]) -> Vec<u8> {
    let bytes = facts.len();
    let sha256 = hex::encode(crate::hashing::Sha256::digest(facts));
    if BOUNDED_FACTS_UNIT.swap(unit, std::sync::atomic::Ordering::Relaxed) == unit {
        crate::diagnostics::diag_debug!(
            crate::diagnostics::AUDIT_FACTS_BOUNDED,
            unit,
            kind,
            bytes,
            "captured audit facts kept as a bounded record"
        );
    } else {
        crate::diagnostics::diag_warn!(
            crate::diagnostics::AUDIT_FACTS_BOUNDED,
            unit,
            kind,
            bytes,
            "captured audit facts kept as a bounded record of their size and SHA-256 (said once per unit)"
        );
    }
    format!("{{\"{kind}\":true,\"bytes\":{bytes},\"sha256\":\"{sha256}\"}}").into_bytes()
}
