// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A SCOPED CAP MUST BE ABLE TO COUNT (GENERIC-UNITS, fail closed). Core derives no sum of its
//! own: a limit or budget naming unit U counts, on a lane, only what the lane's own plane declared
//! as U (a class, or a sum over its classes). A limit or budget that names U AND a member-set
//! scope (`pool:`) is therefore refused at validation when the plane that owns the scope does not
//! declare U: it could never count, and a cap that silently counts nothing is a cap that fails
//! open. The refusal names the group, the plane, the scope and the unit, and lists the units that
//! plane does declare. The same limits on a scope owned by the declaring plane validate, and an
//! unscoped (group-wide) cap on U stays admitted beside a plane that ledgers no U.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::config::{Grammar, GrammarField, RootCfg};
use crate::diagnostics::coded;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::plane_driver::provider_catalog::{
    CatalogMemberSet, CatalogPlan, ProviderCatalogs, RouteKind,
};

/// Plane A: declares the sum `widget_points` over its widgets and gadgets.
const WIDGET_PLANE: &str = "fc-scoped-widgetry";
/// Plane B: declares only `gadget_points` over its gizmos; no `widget_points`.
const GADGET_PLANE: &str = "fc-scoped-gadgetry";
/// Plane A's named member set.
const WIDGET_POOL: &str = "fc-widget-pool";
/// Plane B's named member set.
const GADGET_POOL: &str = "fc-gadget-pool";

/// Install this file's sums before any limit naming them is parsed. Installing again changes
/// nothing.
fn install() {
    let sum = |plane: &str, name: &str, classes: &[&str]| UnitSum {
        name: name.into(),
        plane: plane.into(),
        fallback: false,
        classes: classes
            .iter()
            .map(|class| Box::<str>::from(*class))
            .collect(),
    };
    install_unit_sums(vec![
        sum(WIDGET_PLANE, "widget_points", &["widgets", "gadgets"]),
        sum(GADGET_PLANE, "gadget_points", &["gizmos"]),
    ])
    .expect("this file's sums install");
}

/// Plane `instance`'s provider catalog: one named member set `pool`.
fn catalog(instance: &str, pool: &str) -> CatalogPlan {
    let walk = format!("walk:pool:{pool}");
    CatalogPlan {
        instance: instance.into(),
        image: format!("{instance}-image"),
        words: busbar_contract::member_set::MemberSetWords::CORE,
        member_sets: BTreeMap::from([(
            walk.clone(),
            CatalogMemberSet {
                kind: RouteKind::NamedMemberSet(pool.into()),
                config: Default::default(),
            },
        )]),
        selectors: BTreeMap::from([(pool.to_owned(), walk)]),
        targets: BTreeMap::new(),
    }
}

/// Register both planes, each declaring the scope kind `pool` its member set is named under: a
/// limit names a member set under a kind an admitted plane declares, and a scoped bucket charges
/// only on a plane declaring its kind, so the scope's owners are the planes that declare it.
fn bind_planes() {
    use crate::test_hooks::member_sets::{bind, Described};
    let plane = |key: &'static str| Described {
        key,
        fallback: false,
        root_term: key,
        words: busbar_contract::member_set::MemberSetWords::CORE,
        scope_kinds: &["pool"],
        member_paths: &[],
        member_set_paths: &[],
    };
    bind(&[plane(WIDGET_PLANE), plane(GADGET_PLANE)]);
}

/// A configuration admitting both planes (each with its one member set) and the `groups:` block
/// `groups`.
fn config(groups: &str) -> RootCfg {
    install();
    bind_planes();
    let deploy =
        crate::config::deploy_from_yaml_str("store: { module: memory }\n", &Grammar::empty())
            .expect("the document reads");
    let mut cfg = crate::config::resolve(&deploy, &Default::default()).expect("it resolves");
    let catalogs: ProviderCatalogs = BTreeMap::from([
        (WIDGET_PLANE.to_owned(), catalog(WIDGET_PLANE, WIDGET_POOL)),
        (GADGET_PLANE.to_owned(), catalog(GADGET_PLANE, GADGET_POOL)),
    ]);
    cfg.grammar = GrammarField::bound(Grammar::empty()).with_provider_catalogs(Arc::new(catalogs));
    cfg.groups = busbar_contract::yaml::from_str(groups).expect("the groups parse");
    cfg
}

/// The refusals the cost model's pass makes about `groups:`.
fn group_errors(cfg: &RootCfg) -> Vec<String> {
    let mut errors = Vec::new();
    super::validate_cost_model(cfg, &mut errors);
    errors.retain(|error| error.contains("groups."));
    errors
}

/// The groups block: a unit limit and a unit budget, each on `pool`.
fn scoped_on(pool: &str) -> String {
    format!(
        "team:\n  limits:\n    - {{ widget_points: 500, per: hour, pool: {pool} }}\n    \
         - {{ budget: 9000, of: widget_points, per: month, pool: {pool} }}\n"
    )
}

/// R1: a scoped limit and a scoped budget naming plane A's sum on plane B's member set are each
/// refused, naming plane B, the scope and the unit, and listing plane B's units. The scope itself
/// exists: the refusal is about the unit, never a missing pool.
#[test]
fn a_scoped_limit_and_budget_on_a_plane_that_ledgers_no_such_unit_are_refused() {
    let errors = group_errors(&config(&scoped_on(GADGET_POOL)));
    let want = coded::config_group_invalid(format!(
        "groups.team.limits: `widget_points` is not a unit plane `{GADGET_PLANE}` ledgers, so \
         this limit on `{GADGET_POOL}` could never count; the units of that plane are: \
         gadget_points"
    ))
    .to_string();
    assert_eq!(
        errors.iter().filter(|error| **error == want).count(),
        2,
        "the limit and the budget are each refused: {errors:?}"
    );
    assert!(
        !errors.iter().any(|error| error.contains("no such pool")),
        "{errors:?}"
    );
}

/// The same limits on plane A's member set validate: plane A declares the sum, so they count.
#[test]
fn the_same_scoped_limits_on_the_declaring_planes_scope_validate() {
    let errors = group_errors(&config(&scoped_on(WIDGET_POOL)));
    assert_eq!(errors, Vec::<String>::new());
}

/// A group-wide cap is not judged per plane: a deployment admitting a plane that legitimately
/// ledgers none of the unit can still cap its group by it (the unit must be declared by some
/// admitted plane, which the limit grammar refuses at parse otherwise).
#[test]
fn an_unscoped_cap_on_a_unit_beside_a_plane_that_ledgers_none_of_it_validates() {
    let errors = group_errors(&config(
        "team:\n  limits:\n    - { widget_points: 500, per: hour }\n    \
         - { budget: 9000, of: widget_points, per: month }\n",
    ));
    assert_eq!(errors, Vec::<String>::new());
}

/// THE ADMIN PATH judges the same rule: an operator group change and a mint's auto-provisioned
/// group are built from the running generation's groups and its planes' catalogs (no configuration
/// document is validated), through `judge_groups`. A scoped limit and budget naming a unit the
/// scope's plane does not ledger are each refused there with the refusal validation makes, so a
/// cap added through the admin API can no more count nothing than one written in the file.
/// Before this entry existed the admin path ran only the group grammar and admitted both.
#[test]
fn a_group_change_outside_the_document_is_judged_by_the_same_rule() {
    let cfg = config(&scoped_on(GADGET_POOL));
    let mut errors = Vec::new();
    super::scoped_units::judge_groups(&cfg.groups, &cfg.grammar, &mut errors);
    let want = coded::config_group_invalid(format!(
        "groups.team.limits: `widget_points` is not a unit plane `{GADGET_PLANE}` ledgers, so \
         this limit on `{GADGET_POOL}` could never count; the units of that plane are: \
         gadget_points"
    ))
    .to_string();
    assert_eq!(errors, vec![want.clone(), want]);

    let cfg = config(&scoped_on(WIDGET_POOL));
    let mut errors = Vec::new();
    super::scoped_units::judge_groups(&cfg.groups, &cfg.grammar, &mut errors);
    assert_eq!(errors, Vec::<String>::new());
}
