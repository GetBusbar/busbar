// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A SCOPED CAP MUST BE ABLE TO COUNT (GENERIC-UNITS, fail closed). Core derives no sum of its
//! own: a limit or budget naming unit U counts, on a lane, only what that lane's own plane
//! declared as U (`governance::units::counts_toward`). A limit or budget naming U and a member-set
//! scope counts only the lanes of the plane that holds that member set, so when
//! that plane declares no U the cap could never count: it is refused here (validate, boot and
//! every config apply), naming the plane, the scope and the unit, and listing what the plane
//! does ledger. An unscoped cap is not judged per plane: a group may admit a plane that
//! legitimately ledgers none of U; that U is declared by some admitted plane is the limit
//! grammar's rule at parse (`LimitMetric::from_key`, the `of:` reader).

use std::collections::BTreeMap;

use crate::config::groups::LimitMetric;
use crate::config::{GrammarField, GroupCfg, LimitCfg, RootCfg};
use crate::diagnostics::coded;
use crate::governance::units;

/// Refuse every scoped unit limit or unit budget of `cfg.groups` (each group's own limits and its
/// `child_default` template) whose scope's plane declares no such unit.
pub(super) fn judge_scoped_units(cfg: &RootCfg, errors: &mut Vec<String>) {
    judge_groups(&cfg.groups, &cfg.grammar, errors);
}

/// The same judgment over a group tree and the planes' catalogs it is scoped by, for a group
/// change made outside a configuration document (an operator's group change, a mint's
/// auto-provisioned group): the running generation's groups and its own `grammar`.
pub(crate) fn judge_groups(
    groups: &BTreeMap<String, GroupCfg>,
    grammar: &GrammarField,
    errors: &mut Vec<String>,
) {
    for (name, group) in groups {
        let own = group.limits.iter().map(|limit| (limit, "limits"));
        let template = group.child_default.iter().flat_map(|cd| {
            cd.limits
                .iter()
                .map(|limit| (limit, "child_default.limits"))
        });
        for (limit, field) in own.chain(template) {
            let (Some(scope), Some(unit)) = (&limit.scope, unit_of(limit)) else {
                continue;
            };
            let (kind, scope) = (scope.kind.as_str(), scope.value.as_str());
            for plane in super::member_sets::named_group_owners(grammar, kind, scope) {
                if ledgers(plane, unit) {
                    continue;
                }
                errors.push(
                    coded::config_group_invalid(format!(
                        "groups.{name}.{field}: `{unit}` is not a unit plane `{plane}` ledgers, \
                         so this limit on `{scope}` could never count; the units of that plane \
                         are: {units}",
                        units = units_of(plane)
                    ))
                    .into(),
                );
            }
        }
    }
}

/// The unit a limit counts by: a unit limit's metric, or a unit budget's `of:`. `None` for
/// requests, money and the in-flight gauge.
fn unit_of(limit: &LimitCfg) -> Option<&'static str> {
    match limit.metric {
        LimitMetric::Unit(unit) => Some(unit),
        LimitMetric::Budget => limit.of,
        LimitMetric::Requests | LimitMetric::Concurrent => None,
    }
}

/// Whether a count on a lane of plane `plane` can count toward `unit`: a sum of that plane named
/// `unit`, or a class of that plane named `unit` when that plane declares no sum of the name (a
/// sum another plane declares under the name does not stop it: exactly
/// `units::counts_toward`'s two cases, judged per lane).
fn ledgers(plane: &str, unit: &str) -> bool {
    let own_sum = units::declared_sums()
        .iter()
        .any(|sum| *sum.plane == *plane && *sum.name == *unit);
    own_sum || classes_of(plane).any(|class| class == unit)
}

/// The usage classes plane `plane` declared, as the plane registry holds them.
fn classes_of(plane: &str) -> impl Iterator<Item = &'static str> {
    crate::plane_driver::registry::plane_decl_for(plane)
        .into_iter()
        .flat_map(|decl| decl.billable_classes.iter().map(|class| class.class))
}

/// The units of plane `plane`, as a refusal lists them: its sums, then its classes, each once.
fn units_of(plane: &str) -> String {
    let mut names: Vec<&str> = Vec::new();
    let sums = units::declared_sums()
        .iter()
        .filter(|sum| *sum.plane == *plane)
        .map(|sum| &*sum.name);
    for name in sums.chain(classes_of(plane)) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}
