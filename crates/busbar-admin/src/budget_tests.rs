// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc1's admin mutation budget: each mutation's class (Config 10, Crud 60, PluginInspect 30 a minute), charged per
//! principal and window, its first denial in a window told apart. rc1's named-map sections are `identity-providers` and
//! `export` alone (`NAMED_MAP_SECTIONS`): no plane section keeps a named definition list.

use crate::budget::{classify, Budget, Check, Class};

#[test]
fn a_mutation_is_classed_as_rc1_classes_it() {
    for (method, path, class) in [
        ("POST", "/config/apply", Class::Config),
        ("PUT", "/admin-auth", Class::Config),
        ("DELETE", "/overlay/root", Class::Config),
        ("POST", "/restart", Class::Config),
        ("PUT", "/hooks/h/attachments/x", Class::Config),
        ("PUT", "/identity-providers/x", Class::Config),
        ("PUT", "/tools/server", Class::Crud),
        ("PUT", "/export/x", Class::Config),
        ("POST", "/ledger/amend-rate-history", Class::Config),
        ("POST", "/config/validate", Class::Crud),
        ("POST", "/plugins/inspect", Class::PluginInspect),
        ("POST", "/keys", Class::Crud),
        ("PATCH", "/groups/g", Class::Crud),
        ("POST", "/hooks", Class::Crud),
        ("PUT", "/toolsx", Class::Crud),
    ] {
        assert_eq!(classify(method, path), class, "{method} {path}");
    }
}

#[test]
fn a_principal_spends_its_class_budget_per_minute_and_its_first_denial_is_told_apart() {
    let budget = Budget::default();
    for _ in 0..10 {
        assert_eq!(budget.check("op", Class::Config, 120), Check::Admitted);
    }
    assert_eq!(
        budget.check("op", Class::Config, 125),
        Check::Denied { first: true }
    );
    assert_eq!(
        budget.check("op", Class::Config, 126),
        Check::Denied { first: false }
    );
    assert_eq!(budget.check("other", Class::Config, 126), Check::Admitted);
    assert_eq!(budget.check("op", Class::Crud, 126), Check::Admitted);
    assert_eq!(
        budget.check("op", Class::Config, 180),
        Check::Admitted,
        "the next minute restarts"
    );
    assert_eq!(
        budget.check("op", Class::Forbidden, 180),
        Check::Denied { first: true }
    );
}

/// The admin read views against their OpenAPI schemas (`KeyView.state`, `HookView`).
#[path = "views_tests.rs"]
mod views_tests;

/// The admin answers against their OpenAPI 1.6.0 schemas (whoami, plugins, restart, settings, hooks, overlay, keys,
/// operations, config tree, commit-upgrade, chain-break, reopen).
#[path = "parity_tests.rs"]
mod parity_tests;
