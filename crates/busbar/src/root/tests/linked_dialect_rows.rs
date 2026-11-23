// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every D_PROTOCOL_AUTH item a linked plane image states reaches the provider binding
//! (`min3_provider_plan::protocol_auth`, what `auth_bindings::bind_providers` reads): a keyed provider that
//! states no `auth:` binds with the outbound binding its serving plane states for the protocol word. An item
//! lost between the describe and the binding refuses every such provider at boot ("states no outbound binding").
//! No linked plane image states a retired D_DIALECT_AUTH row any more (the loader refuses one).

use busbar_plugin_abi::plane::tag::D_PROTOCOL_AUTH;
use busbar_plugin_abi::types::KindCode;

#[test]
fn every_stated_protocol_binding_reaches_the_provider_binding() {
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
    let rows = crate::root::min3_provider_plan::protocol_auth(&files)
        .unwrap_or_else(|refusal| panic!("the linked images' protocol bindings decode: {refusal}"));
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
            .filter(|(tag, _)| *tag == D_PROTOCOL_AUTH)
            .count();
        let reached: Vec<&str> = rows
            .iter()
            .filter(|(id, _)| id == identity)
            .flat_map(|(_, rows)| rows.iter().map(|row| &*row.word))
            .collect();
        assert_eq!(
            reached.len(),
            declared,
            "{identity}: {declared} stated D_PROTOCOL_AUTH items, {} reach the binding ({reached:?})",
            reached.len()
        );
    }
}
