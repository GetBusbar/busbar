// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver` cold code (LINT-BANS): refusal text and first-sight paths its request-path modules call
//! out of line. Every fn is `#[cold]` or `#[inline(never)]`; none holds a while/loop or sweeps a
//! parameter (BP17).

// --- plane_driver::port_egress ---

/// `plane_driver::port_egress`: the audit row of one operator egress (`admin.egress` on
/// `<instance>:<named>`), applied when the named member answered, rejected when nothing was
/// reached. Spelled once per operator egress, never on a customer request.
#[cold]
pub(crate) fn operator_egress_audit(instance: &str, named: &str, reached: bool, principal: &str) {
    crate::audit_ring::AUDIT.record_by(
        "admin.egress",
        &format!("{instance}:{named}"),
        if reached {
            crate::audit_ring::OUTCOME_APPLIED
        } else {
            crate::audit_ring::OUTCOME_REJECTED
        },
        principal,
    );
}

// --- plane_driver::port_session ---

/// `plane_driver::port_session`: the resource of a degraded audit row for a usage class whose
/// count was rounded (`unit:<unit> class:<class>`), spelled only when a count rounds.
#[cold]
pub(crate) fn rounded_class_resource(unit: u64, class: &str) -> Box<str> {
    format!("unit:{unit} class:{class}").into_boxed_str()
}

// --- plane_driver::stated_audit ---

/// `plane_driver::stated_audit`: the audit gate's subject of a rejected row a plane stated, its resource and
/// the principal it is written under (an identical pair is one subject), spelled only for a stated rejected row.
#[inline(never)]
pub(crate) fn stated_audit_subject(resource: &str, principal: &str) -> String {
    format!("{resource}\u{1f}{principal}")
}

/// `plane_driver::stated_audit`: the row counting the stated rejected rows one of an instance's two gates
/// suppressed, written once their minute has passed. The login limiter's form (`auth::login_limits`
/// `auth.login_throttled.suppressed`): the resource is the count's decimal text alone and the principal names
/// the limiter, here `plane-audit-limiter/<instance>/<budget>` ([`crate::plane_driver::stated_audit::limiter_principal`]).
#[cold]
pub(crate) fn stated_audit_suppressed(
    sink: &dyn crate::plane_driver::AuditSink,
    instance: &str,
    budget: &'static str,
    count: u64,
) {
    sink.record(
        crate::plane_driver::stated_audit::ACTION_STATED_SUPPRESSED,
        &count.to_string(),
        busbar_contract::vocab::OUTCOME_REJECTED,
        &crate::plane_driver::stated_audit::limiter_principal(instance, budget),
    );
}

// --- plane_driver::registry ---

/// `plane_driver::registry::install_described_planes`: the start refusal of two admitted planes
/// that both declare the 1.5.5 count columns.
#[cold]
pub(crate) fn two_fallback_planes(first: &str, second: &str) -> String {
    format!(
        "CONFIG: two admitted planes declare the 1.5.5 count columns (`{first}` and \
         `{second}`); the unqualified 1.5.5 lanes can belong to only one"
    )
}
