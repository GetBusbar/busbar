// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

pub async fn hydrate_all(app: &Arc<crate::state::App>) -> Result<(), String> {
    if let Some(governance) = app.governance.as_ref() {
        let store = governance.core_store_handle().map_err(|e| e.to_string())?;
        crate::audit::auditlog::register_and_restore(app, store.clone())
            .await
            .map_err(|e| e.to_string())?;
        app.demotion_record.set_store(store)?;
    }
    let ctx = crate::plane_driver::registry::BootCtx::for_hydrate(app);
    run_hydrate_hooks(&configured_decls(app), &ctx)
}

fn configured_decls(
    app: &crate::state::App,
) -> Vec<&'static crate::plane_driver::registry::PlaneDecl> {
    crate::plane_driver::registry::plane_decls()
        .iter()
        .copied()
        .filter(|d| app.plane_configured(d))
        .collect()
}

pub fn run_hydrate_hooks(
    decls: &[&'static crate::plane_driver::registry::PlaneDecl],
    ctx: &crate::plane_driver::registry::BootCtx,
) -> Result<(), String> {
    for decl in decls {
        if let Some(hydrate) = decl.hydrate {
            hydrate(ctx)?;
        }
    }
    Ok(())
}

pub fn start_planes(app_handle: &Arc<crate::state::AppHandle>) -> Result<(), String> {
    let app = app_handle.load();
    let decls = configured_decls(&app);
    let published = crate::plane_driver::registry::published_keys_for(&decls, |domain, prefix| {
        app.governance
            .as_ref()
            .and_then(|g| g.published_key(domain, prefix))
    });
    let ctx = crate::plane_driver::registry::BootCtx::for_start(app_handle, published);
    run_start_hooks(&decls, &ctx)
}

pub fn run_start_hooks(
    decls: &[&'static crate::plane_driver::registry::PlaneDecl],
    ctx: &crate::plane_driver::registry::BootCtx,
) -> Result<(), String> {
    for decl in decls {
        if let Some(start) = decl.start {
            start(ctx)?;
        }
    }
    Ok(())
}

pub fn generate_signing_key_hex() -> Result<String, String> {
    let signer =
        crate::governance::signing::TokenSigner::generate(crate::governance::signing::DEFAULT_KID)
            .map_err(|e| e.to_string())?;
    Ok(hex::encode(signer.secret_bytes()))
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/boot_tests.rs"]
mod boot_tests;
