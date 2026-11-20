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

/// `plane_driver::registry::published_keys_for`: the published key of every plane that declares a
/// signing domain, by plane key, made once at start.
#[cold]
pub(crate) fn published_keys(
    decls: &[&'static crate::plane_driver::registry::PlaneDecl],
    publish: impl Fn(&str, &str) -> Option<crate::plane_driver::registry::PublishedKey>,
) -> std::collections::BTreeMap<&'static str, crate::plane_driver::registry::PublishedKey> {
    decls
        .iter()
        .filter_map(|d| {
            let domain = d.signing_domain?;
            let prefix = d.signing_kid_prefix?;
            Some((d.key, publish(domain, prefix)?))
        })
        .collect()
}

/// `plane_driver::registry::described_plane`: the fee units core counts (`per_request`,
/// `per_session`) among a described plane's declared classes, leaked as its row's own, once per
/// admitted plane image at start.
#[cold]
pub(crate) fn described_fee_units(classes: &[(&str, &str)]) -> &'static [&'static str] {
    use busbar_contract::plane::{PER_REQUEST, PER_SESSION};
    [PER_REQUEST, PER_SESSION]
        .into_iter()
        .filter(|unit| classes.iter().any(|(class, _)| class == unit))
        .collect::<Vec<_>>()
        .leak()
}

/// `plane_driver::registry::described_plane`: a described plane's declared classes as its row's
/// billable classes, leaked once per admitted plane image at start.
#[cold]
pub(crate) fn described_billable_classes(
    classes: &[(&str, &str)],
) -> &'static [busbar_contract::plane::BillableClass] {
    use crate::plane_driver::registry::leaked;
    classes
        .iter()
        .map(|(class, family)| busbar_contract::plane::BillableClass {
            class: leaked(class),
            family: leaked(family),
        })
        .collect::<Vec<_>>()
        .leak()
}

/// `plane_driver::registry::described_plane`: a described plane's scope kinds, leaked as its row's
/// own, once per admitted plane image at start.
#[cold]
pub(crate) fn described_scope_kinds(kinds: &[&str]) -> &'static [&'static str] {
    kinds
        .iter()
        .map(|kind| crate::plane_driver::registry::leaked(kind))
        .collect::<Vec<_>>()
        .leak()
}

// --- plane_driver::request_admission ---

/// `plane_driver::request_admission`: `members` of `instance` by their qualified names
/// (`<instance><sep><member>`), in order, each shared text: made once, as the routes are built.
#[inline(never)]
pub(crate) fn qualified_lanes<'m>(
    instance: &str,
    members: impl Iterator<Item = &'m str>,
) -> std::sync::Arc<[busbar_contract::kept::Text]> {
    use crate::governance::PLANE_LANE_SEP;
    members
        .map(|member| {
            busbar_contract::kept::Text::from(std::sync::Arc::<str>::from(format!(
                "{instance}{PLANE_LANE_SEP}{member}"
            )))
        })
        .collect()
}

/// `plane_driver::request_admission::RequestRoutes::new`: the catalog's walks, in its pools'
/// order, each with its members' qualified names: made once, as the routes are built.
#[cold]
pub(crate) fn catalog_lanes(
    instance: &str,
    plan: &crate::plane_driver::provider_catalog::CatalogPlan,
) -> Vec<(
    busbar_contract::kept::Text,
    std::sync::Arc<[busbar_contract::kept::Text]>,
)> {
    plan.pools()
        .iter()
        .map(|(walk, pool)| {
            let members = pool.config.members.iter().map(|member| member.name());
            (
                busbar_contract::kept::Text::from(std::sync::Arc::<str>::from(walk.as_str())),
                qualified_lanes(instance, members),
            )
        })
        .collect()
}

/// `plane_driver::request_admission::RequestRoutes::new`: each registered member's own one-lane
/// walk, index for index with the registration pool's lanes: made once, as the routes are built.
#[cold]
pub(crate) fn member_lanes(
    lanes: &[busbar_contract::kept::Text],
) -> Vec<std::sync::Arc<[busbar_contract::kept::Text]>> {
    lanes
        .iter()
        .map(|lane| std::sync::Arc::from([lane.clone()]))
        .collect()
}
