// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MEDIA-ANSWER-FIRST (PM ruling): a session on a route that takes media sessions answers its caller before its
//! walk, and core has no stage to show a walk after the answer to hooks. A route with a media listen address on a
//! plane instance that hooks reach is therefore refused when the configuration is validated, with one named
//! diagnostic, never at call time. The same configuration without the hook binding validates.

use std::collections::HashMap;

use super::validate;
use crate::config::{Grammar, HookCfg, RootCfg};

fn gate() -> HookCfg {
    busbar_contract::json::parse_str(
        r#"{"kind":"gate","module":"image","timeout_ms":250,"prompt":"ro","on_error":"reject"}"#,
    )
    .expect("the hook definition parses")
}

/// A configuration that defines the gate `screen`, binds it to every walk when `bound`, and gives plane instance
/// `calls` route 2 a media listen address when `media`.
fn configured(bound: bool, media: bool) -> RootCfg {
    let deploy =
        crate::config::deploy_from_yaml_str("store: { module: memory }\n", &Grammar::empty())
            .expect("the document parses");
    let mut cfg = crate::config::resolve(&deploy, &HashMap::new()).expect("the document resolves");
    cfg.hooks.insert("screen".into(), gate());
    if bound {
        cfg.global_hooks = vec!["screen".into()];
    }
    if media {
        cfg.min3
            .route_media
            .insert(("calls".into(), 2), "127.0.0.1".parse().unwrap());
    }
    cfg
}

/// The lines of `cfg`'s validation that are the media-route-with-hooks refusal (BUSBAR-3174).
fn refused(cfg: &RootCfg) -> Vec<String> {
    validate(cfg)
        .err()
        .unwrap_or_default()
        .into_iter()
        .filter(|line| line.contains("BUSBAR-3174"))
        .collect()
}

#[test]
fn a_media_route_on_a_plane_that_hooks_reach_is_refused_at_validate_naming_the_plane_and_route() {
    let lines = refused(&configured(true, true));
    assert_eq!(lines.len(), 1, "one diagnostic: {lines:?}");
    assert!(
        lines[0].contains("`calls`") && lines[0].contains("route 2"),
        "it names the plane instance and the route: {}",
        lines[0]
    );
}

#[test]
fn the_same_media_route_without_the_hook_binding_and_hooks_without_a_media_route_validate() {
    assert_eq!(refused(&configured(false, true)), Vec::<String>::new());
    assert_eq!(refused(&configured(true, false)), Vec::<String>::new());
}
