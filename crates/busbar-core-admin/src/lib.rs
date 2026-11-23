// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]

// The test binary runs on the shipped allocator, so the wipe proofs (busbar_contract::canary_scan) read what
// production would leave behind in freed memory.
#[cfg(all(test, not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod admin_state;
pub mod config;
pub mod keys;
pub mod restart;
pub mod transport;
pub mod v1;

pub mod admin_codec;

pub mod governance;
pub mod idempotency;

mod metrics_text;
pub mod planeverbs;
// W2-K8P: the provisioning mount (CA-2) and the guard admin (IF §12.29).
pub mod provision;
mod recovery;
pub mod refusal;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod verb;
pub mod verbs;
pub mod versions;

pub use admin_state::{AdminState, AppAdmin};
pub use governance::{Governance, GovernanceError};
pub use refusal::{ReasonCode, Refusal, RefusalStep};
pub use verb::{
    verb_name, KernelVerb, VerbScope, AUDIT_VERBS, LEDGER_VERBS, LEGACY_VERBS, NAMED_SURFACES,
    NEW_VERBS,
};
pub use verbs::{required_scope, Verbs};

#[cfg(test)]
#[path = "tests/table_matches_openapi.rs"]
mod table_matches_openapi;

#[cfg(test)]
#[path = "tests/trust_authority_verb_list_tests.rs"]
mod trust_authority_verb_list_tests;

pub use v1::json::generation::valid_idempotency_key;
pub use v1::json::trust_inventory;
pub use v1::service::mark_start;

/// Installs the admin API document `GET /api/v1/admin/openapi.json` serves: `gz` is the
/// gzip-compressed document the composition embeds, served inflated, byte for byte. Set once, before
/// the admin listener serves: `true` when `gz` is the served document (installed by this call or
/// already), `false` when `gz` is empty or another document is already installed.
#[must_use]
pub fn install_openapi_document(gz: &'static [u8]) -> bool {
    v1::json::install_openapi_document_gz(gz)
}

pub fn install() {
    busbar_kernel::admin::seam::install_admin_mount_seam(
        busbar_kernel::admin::seam::AdminMountSeam {
            mount: seam_mount,
            record_boot: seam_record_boot,
        },
    );

    busbar_kernel::admin::seam::install_admin_verb_table(
        busbar_kernel::admin::seam::AdminVerbTable {
            rung_of: admin_codec::verbs::named_rung,
            verb_at: admin_codec::verbs::name_at,
            class_of: admin_codec::verbs::named_class,
        },
    );
}

fn seam_record_boot(app: &busbar_kernel::state::App) {
    use AppAdmin as _;
    app.record_version_at(0, "system", "boot");
}

fn seam_mount(
    router: busbar_kernel::core_routes::CoreRouter,
) -> busbar_kernel::core_routes::CoreRouter {
    use busbar_contract::route::{RouteAuth, RouteMethod};

    // `/metrics` and `/metrics/hooks` are the unprefixed Named surfaces; core encodes them itself.
    let router = router
        .route(
            "/metrics",
            RouteMethod::Get,
            RouteAuth::Admin,
            crate::v1::json::metrics::get,
        )
        .route(
            "/metrics/hooks",
            RouteMethod::Get,
            RouteAuth::Admin,
            crate::v1::json::metrics::get_hooks,
        );
    crate::transport::mount(router, &crate::v1::json::JsonV1)
}

#[cfg(any(test, feature = "test-support"))]
fn ensure_seam() {
    static SEAM_ONCE: std::sync::Once = std::sync::Once::new();
    SEAM_ONCE.call_once(install);
}

#[cfg(any(test, feature = "test-support"))]
pub fn build_router(app: std::sync::Arc<busbar_kernel::state::App>) -> axum::Router {
    ensure_seam();
    busbar_kernel::build_router(app)
}

#[cfg(any(test, feature = "test-support"))]
pub fn build_split_routers_with_limits(
    app: std::sync::Arc<busbar_kernel::state::App>,
    request_body_max_bytes: usize,
    max_inbound_concurrent: usize,
    server_timing_enabled: bool,
) -> (
    axum::Router,
    axum::Router,
    std::sync::Arc<busbar_kernel::state::AppHandle>,
) {
    ensure_seam();
    busbar_kernel::router::build_split_routers_with_limits(
        app,
        request_body_max_bytes,
        max_inbound_concurrent,
        server_timing_enabled,
    )
}

#[cfg(test)]
#[path = "tests/txn_tests.rs"]
mod txn_tests;

#[cfg(test)]
#[path = "tests/hook_route_timeout_tests.rs"]
mod hook_route_timeout_tests;

#[cfg(test)]
#[path = "tests/secret_once_tests.rs"]
mod secret_once_tests;

#[cfg(test)]
#[path = "tests/restart_scoped_law.rs"]
mod restart_scoped_law;
