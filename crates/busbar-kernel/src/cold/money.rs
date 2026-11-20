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

/// `plane_driver::port_admin::admin_conflict`: the refusal of a candidate in which two seated
/// planes' admin routes are at an equal precedence, naming both, as the operator reads it.
#[cold]
pub(crate) fn admin_route_conflict(
    first: &crate::guest::Line,
    second: &crate::guest::Line,
) -> String {
    format!(
        "the admin listener: admin route conflict between {} and {}; one operator request would \
         reach only the first. Disable one of the two plane instances",
        AdminLine(first),
        AdminLine(second)
    )
}

/// One side of [`admin_route_conflict`]: `plane `<instance>` <VERB|VERB> <path>`.
struct AdminLine<'a>(&'a crate::guest::Line);

impl std::fmt::Display for AdminLine<'_> {
    #[cold]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::guest::Claimant;
        let line = self.0;
        let instance = match &line.claimant {
            Claimant::Plane(instance) => instance.as_str(),
            Claimant::Need(instance, _) | Claimant::Clean(instance) => instance.as_str(),
        };
        write!(f, "plane `{instance}` ")?;
        let methods = line.route.methods;
        ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
            .into_iter()
            .filter(|verb| methods & busbar_contract::route::method_bit(verb) != 0)
            .enumerate()
            .try_for_each(|(at, verb)| {
                if at > 0 {
                    f.write_str("|")?;
                }
                f.write_str(verb)
            })?;
        write!(f, " {}", line.route.path)
    }
}
