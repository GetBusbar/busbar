// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE section 23: `hooks.<name>.child_dispatch` is core's key in a hook definition and
//! parses into `hook_child::Grant`; the grant check refuses an unknown plane term, a target that
//! selects no route or two, and a binding that is no member of the route, each naming the hook.

use super::*;
use crate::hook_child::{check_grant, Grant, ServedGrant};

/// The hook README's configuration block, with `plane` the serving plane's root term (section 23).
const README_BLOCK: &str = "\
complexity:
  kind: gate
  module: complexity
  prompt: ro
  user: no
  signals: [request_text_complete]
  timeout_ms: 1500
  on_error: weighted
  child_dispatch:
    revision: 1
    plane: decisions
    operation: POST
    target: /classify
    target_binding: classifier
    max_input_bytes: 16384
    max_output_bytes: 65536
    max_children: 1
    timeout_ms: 1000
    max_budget_micros: 1000000
  settings:
    classifier_model: classifier
    mode: prefer
    min_confidence: 0.7
    missing_confidence: abstain
    previous_messages: 2
    max_input_bytes: 16384
    tiers:
      - label: easy
        description: Short requests requiring little reasoning
        examples: [Greet the user]
        candidates: [small]
      - label: hard
        description: Requests requiring several reasoning steps
        candidates: [large]
";

fn readme_grant() -> Grant {
    Grant {
        revision: 1,
        plane: "decisions".into(),
        operation: "POST".into(),
        target: "/classify".into(),
        target_binding: "classifier".into(),
        max_input_bytes: 16384,
        max_output_bytes: 65536,
        max_children: 1,
        timeout_ms: 1000,
        max_budget_micros: 1_000_000,
    }
}

/// Planes as declared: (root term, [(operation, target, members)]). A target is served by a route
/// whose pattern is that exact path or ends in `/*` over it.
type DeclaredRoute = (&'static str, &'static str, Vec<&'static str>);
struct Declared(Vec<(&'static str, Vec<DeclaredRoute>)>);

impl Declared {
    /// What these planes declare for `grant`, as the serving generation fills it.
    fn served(&self, grant: &Grant) -> ServedGrant {
        let term = grant.plane.as_str();
        let (operation, target) = (grant.operation.as_str(), grant.target.as_str());
        ServedGrant {
            declares_term: self.0.iter().any(|(t, _)| *t == term),
            routes: self
                .0
                .iter()
                .filter(|(t, _)| *t == term)
                .flat_map(|(_, routes)| routes.iter())
                .filter(|(verb, pattern, _)| {
                    *verb == operation
                        && (*pattern == target
                            || pattern
                                .strip_suffix("/*")
                                .is_some_and(|prefix| target.starts_with(prefix)))
                })
                .map(|(_, _, members)| members.iter().any(|m| *m == grant.target_binding))
                .collect(),
        }
    }
}

/// [`check_grant`] over what `planes` declare for `grant`.
fn check(hook: &str, grant: &Grant, planes: &Declared) -> Result<(), String> {
    check_grant(hook, grant, &planes.served(grant))
}

fn decisions() -> Declared {
    Declared(vec![
        (
            "decisions",
            vec![("POST", "/classify", vec!["classifier", "small"])],
        ),
        (
            "pools",
            vec![("POST", "/v1/chat/completions", vec!["large"])],
        ),
    ])
}

#[test]
fn need_child_the_readme_block_loads_and_its_grant_is_admitted() {
    let defs: HookDefs =
        busbar_contract::yaml::from_str(README_BLOCK).expect("the README block loads");
    let def = &defs["complexity"];
    assert_eq!(def.child_dispatch.as_ref(), Some(&readme_grant()));
    // Core's key, never the hook's settings: the settings carry no grant field.
    assert!(!def
        .settings
        .key_names()
        .iter()
        .any(|key| key == "child_dispatch"));
    let cfg = super::super::hook_cfg_from_def(def).expect("lowered");
    assert_eq!(
        cfg.child_dispatch,
        Some(readme_grant()),
        "the runtime hook keeps the grant"
    );
    check("complexity", &readme_grant(), &decisions()).expect("the README grant is admitted");
}

#[test]
fn need_child_a_hook_without_child_dispatch_has_no_grant() {
    let defs: HookDefs =
        busbar_contract::yaml::from_str("plain:\n  module: complexity\n").expect("loads");
    assert_eq!(defs["plain"].child_dispatch, None);
}

#[test]
fn need_child_an_unknown_key_in_the_grant_is_refused() {
    let block = README_BLOCK.replace(
        "    max_children: 1\n",
        "    max_children: 1\n    url: https://x\n",
    );
    assert!(busbar_contract::yaml::from_str::<HookDefs>(&block).is_err());
}

#[test]
fn need_child_an_unknown_plane_term_is_refused_naming_the_hook() {
    let grant = Grant {
        plane: "classifier".into(),
        ..readme_grant()
    };
    let err = check("complexity", &grant, &decisions()).expect_err("refused");
    assert!(err.contains("hooks.complexity.child_dispatch"), "{err}");
    assert!(err.contains("`classifier`"), "{err}");
}

#[test]
fn need_child_a_target_selecting_no_route_is_refused() {
    let grant = Grant {
        target: "/rank".into(),
        ..readme_grant()
    };
    let err = check("complexity", &grant, &decisions()).expect_err("refused");
    assert!(err.contains("hooks.complexity.child_dispatch"), "{err}");
    assert!(err.contains("selects 0 routes"), "{err}");
    // The plane's routes are its own: another plane's route never satisfies the grant.
    let other = Grant {
        target: "/v1/chat/completions".into(),
        ..readme_grant()
    };
    assert!(check("complexity", &other, &decisions()).is_err());
}

#[test]
fn need_child_a_target_selecting_two_routes_is_refused() {
    let planes = Declared(vec![(
        "decisions",
        vec![
            ("POST", "/classify", vec!["classifier"]),
            ("POST", "/*", vec!["classifier"]),
        ],
    )]);
    let err = check("complexity", &readme_grant(), &planes).expect_err("refused");
    assert!(err.contains("hooks.complexity.child_dispatch"), "{err}");
    assert!(err.contains("selects 2 routes"), "{err}");
}

#[test]
fn need_child_a_binding_that_is_no_member_is_refused() {
    let grant = Grant {
        target_binding: "large".into(),
        ..readme_grant()
    };
    let err = check("complexity", &grant, &decisions()).expect_err("refused");
    assert!(
        err.contains("hooks.complexity.child_dispatch.target_binding"),
        "{err}"
    );
    assert!(err.contains("`large`"), "{err}");
}

#[test]
fn need_child_a_grant_outside_its_bounds_is_refused_naming_the_hook() {
    for grant in [
        Grant {
            max_children: 2,
            ..readme_grant()
        },
        Grant {
            max_input_bytes: 1024 * 1024 + 1,
            ..readme_grant()
        },
        Grant {
            timeout_ms: 60_001,
            ..readme_grant()
        },
        Grant {
            revision: 0,
            ..readme_grant()
        },
    ] {
        let err = check("complexity", &grant, &decisions()).expect_err("refused");
        assert!(err.starts_with("hooks.complexity.child_dispatch"), "{err}");
    }
}
