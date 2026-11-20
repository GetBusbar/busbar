// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every D_DIALECT_AUTH row a plane image declares reaches the provider binding
//! (`Images::dialect_auth`, what `auth_bindings::bind_providers` reads): a keyed provider that
//! states no `auth:` binds with its plane's declared default style for the dialect, as 1.5.5
//! implied the dialect's own presentation. A row lost between the describe and the binding
//! refuses every such provider at boot (BUSBAR-9007 "declares no default style").

use busbar_plugin_abi::plane::tag::D_DIALECT_AUTH;
use busbar_plugin_abi::types::KindCode;

#[test]
fn every_declared_dialect_style_row_reaches_the_provider_binding() {
    let process = super::process().expect("the process plugin resources");
    let plugins = busbar_kernel::config::PluginsCfg {
        enabled: false,
        ..Default::default()
    };
    let files = super::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
    )
    .unwrap_or_else(|refusal| panic!("the linked images prepare: {}", refusal.0));
    let rows = files.images.dialect_auth();
    for (identity, _) in &files.aliases {
        let Some(described) = files.images.described(identity) else {
            continue;
        };
        if described.kind != KindCode::Plane {
            continue;
        }
        let declared = described
            .items
            .iter()
            .filter(|(tag, _)| *tag == D_DIALECT_AUTH)
            .count();
        let reached: Vec<&str> = rows
            .iter()
            .filter(|(id, _)| id == identity)
            .flat_map(|(_, rows)| rows.iter().map(|row| &*row.dialect))
            .collect();
        let dialects: Vec<String> = described
            .paths(busbar_plugin_abi::plane::tag::D_DIALECT)
            .map(str::to_owned)
            .collect();
        assert!(
            false,
            "PROBE {identity}: dialects {dialects:?} declared {declared} reached {reached:?} items {:?}",
            described.items.iter().map(|(tag, _)| *tag).collect::<Vec<_>>()
        );
        assert_eq!(
            reached.len(),
            declared,
            "{identity}: {declared} declared D_DIALECT_AUTH rows, {} reach the binding ({reached:?})",
            reached.len()
        );
    }
}
