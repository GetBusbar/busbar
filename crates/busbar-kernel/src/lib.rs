// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// busbar-core — the busbar engine LIBRARY. Everything a request touches lives here: the protocol
// registry and dialects, the generic plugin/plane host and its FFI seam, the admin plane and its
// transaction choke point, the config load/validate pipeline, the proxy engine, auth, governance,
// trust, audit, the durability sink, hooks, ingress, the IR, TLS termination and the router
// builders. The `busbar` BINARY is a thin composition root over this crate: argument parsing,
// config location, process lifecycle and (from step 4 of 1.6.0) protocol registration. See
// docs/code-layout.md and the split plan.
//
// VISIBILITY DOCTRINE: `pub` here is the lib/bin seam, not an API promise (`publish = false`; the
// manifest header says the same). Security-relevant internals — the audit chain's sink, the token
// signer, the durable-state statics, the trust sweeper — stay `pub(crate)` behind one boot entry
// point each; see `boot.rs`.

#![deny(unsafe_code)]
// The serving App graph (App -> PortSeat -> SeatPool -> auth bindings -> credential flights,
// and the KernelServices it reaches) is deeper than the default 128 auto-trait steps when an
// async fn proves its future Send. The graph is acyclic; the limit only admits its depth.
#![recursion_limit = "256"]

extern crate self as busbar_kernel;

#[cfg(all(test, not(target_env = "msvc")))]
pub(crate) use alloc_gate_instrument::ThreadAllocated;

// The kernel test binary runs on the shipped allocator; the allocation gates read its per-thread counter.
#[cfg(all(test, not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(test, not(target_env = "msvc")))]
#[path = "tests/alloc_gate_instrument.rs"]
mod alloc_gate_instrument;

pub mod canary;

/// DIAGNOSTIC (RSS-PER-CALL, removed before landing): the live heap each phase of the unit
/// checkpoint flush leaves behind, read through the test binary's counting allocator.
#[cfg(feature = "test-support")]
pub mod heap_probe {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::OnceLock;

    /// The test binary's live heap reading.
    pub static READ: OnceLock<fn() -> i128> = OnceLock::new();
    /// The phases, in the order of [`BY`].
    pub const PHASES: [&str; 9] = [
        "memory",
        "items",
        "P",
        "T",
        "V",
        "R.refresh",
        "R.remove",
        "R.confirm",
        "R.forget",
    ];
    static BY: [AtomicI64; 9] = [const { AtomicI64::new(0) }; 9];

    #[must_use]
    pub fn at() -> i128 {
        READ.get().map_or(0, |read| read())
    }

    /// Adds the heap grown since `from` to `phase` and returns the reading now.
    pub fn add(phase: usize, from: i128) -> i128 {
        let now = at();
        if let Some(by) = BY.get(phase) {
            by.fetch_add(i64::try_from(now - from).unwrap_or(0), Ordering::Relaxed);
        }
        now
    }

    /// Every phase's sum since the last take, and zero after.
    #[must_use]
    pub fn take() -> Vec<(&'static str, i64)> {
        PHASES
            .iter()
            .zip(BY.iter())
            .map(|(name, by)| (*name, by.swap(0, Ordering::Relaxed)))
            .collect()
    }
}
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod door;
pub mod grammar;
pub mod guest;
pub(crate) mod hashing;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod inbound;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod inflight;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod plane_driver;
pub mod probe;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod pump;
pub mod registry;
pub mod seal;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod settlement;
pub mod teller;
pub mod tick;

pub mod slice;

pub use busbar_contract::Millis;

pub type Nanos = u64;

pub trait Clock: Send + Sync {
    fn now(&self) -> Millis;
}

/// The wall clock, in milliseconds since the Unix epoch.
#[derive(Debug, Default, Clone, Copy)]
pub struct WallClock;

impl Clock for WallClock {
    fn now(&self) -> Millis {
        store::now_ms()
    }
}

pub mod admin;

pub mod audit;

pub mod audit_ring;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod auth;

pub mod boot;
// The one cold module (LINT-RULES LR-167): refusal text and rare first-sight paths the request-path
// modules beside it call out of line.
pub(crate) mod cold;
pub mod config;
pub mod config_validate;
pub mod core_routes;
pub mod core_watch;
pub mod cost;
pub mod diagnostics;
// The request-path modules' code that runs off the request path: once per configuration, generation
// or process lifecycle, never per request.
pub(crate) mod off_path;

pub mod durable;
pub mod endpoints;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod export;

pub mod failover {
    pub use crate::config::pools::CandidatePoolCfg;
}
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod governance;
pub mod hook_child;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod hooks;
pub mod host_chains;
pub mod host_disk;
pub mod host_measurement;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod host_outbound;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod host_records;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod host_records_async;
pub mod host_units;
pub mod host_work;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod ingress;

pub mod host_record_bootstrap;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod host_services;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod json;
pub mod limits;
pub mod observability;
pub mod outbox;
pub mod rt;
pub mod snapshot;

pub mod operation {
    pub use busbar_contract::operation::*;
}

pub mod admission;
#[cfg(test)]
#[path = "tests/members/mod.rs"]
mod member_tests;
#[cfg(test)]
#[path = "tests/operation_tests.rs"]
mod operation_tests;
pub mod plugin_routes;

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod ratelimit;
pub mod refresh;
pub mod retry;

pub mod persistence;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod session;
pub mod state;
pub mod store;

pub mod admin_verbs;
pub mod api;
pub mod detached;
pub mod plane_routes;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod rate_apply;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod telemetry;

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod timing;

#[cfg(any(test, feature = "test-support"))]
pub mod test_hooks;

pub mod topology;

#[cfg(test)]
#[path = "tests/billing_tests.rs"]
mod billing_tests;
#[cfg(test)]
#[path = "tests/breaker_tests.rs"]
mod breaker_tests;
#[cfg(test)]
#[path = "tests/transport_tests.rs"]
mod transport_tests;
pub mod trust;
pub mod vocabulary;

// The MIN-3 kernel contracts (ABI-MIN3-INTERFACE §12, §50), landed by W0-ABI as stubs; each wave-1 owner fills its
// own. `retry` is declared above, `auth::verdicts` and `trust::plane_book` inside their modules.
pub mod auth_bindings;
pub mod channels;
pub mod connections;
pub mod custody;
pub mod directory;
// W2-K8P: the CA-5 hold (Holds, HoldSet) and the mass-deprovision guard cell (IF §12.29).
pub mod holds;
pub mod issued;
pub mod issuer;
pub mod media;
pub mod path_claims;
pub mod plane_grants;
pub mod plugin_config;
pub mod plugin_records;
pub mod plugin_text;
pub mod port_call;
pub mod push;
pub mod recorder;
pub mod refusal;
pub mod resource_admission;
pub mod upstreams;

pub use vocabulary::{Registration, MAX_VOCABULARY};

pub mod appbuild;

pub mod preflight;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod router;
#[cfg(test)]
#[path = "tests/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/secret_never_rendered.rs"]
mod secret_never_rendered;

#[cfg(test)]
#[path = "tests/caps_tests/mod.rs"]
mod caps_tests;

pub use appbuild::{
    build_app_from_config, inert_durable_keys_banner, load_config_from_disk,
    load_config_from_disk_judged, load_config_from_disk_with_store, open_relay_banner,
    resolve_model_context_max, CommittedLimits, ConfirmedLimits, GovCredentialRotation,
    InstalledLimits, LoadedConfig, PreparedLimits, DEFAULT_CONFIG_PATH, ENV_CONFIG,
};
pub use preflight::plugins_preflight;
pub use router::{
    build_router, build_split_routers_serving, build_split_routers_serving_doors,
    build_split_routers_serving_listener, build_split_routers_with_limits, fallback_error_response,
    REQUEST_ACTIVITY_TICKS,
};

#[cfg(any(test, feature = "test-support"))]
pub use router::build_router_with_limits;

#[must_use]
pub fn base_data_core_lines(
    app: &state::App,
) -> Vec<(
    String,
    busbar_contract::route::RouteMethod,
    busbar_contract::route::RouteAuth,
)> {
    router::base_data_router(
        &crate::plugin_routes::PluginRouteTable::default(),
        &app.plane_slots,
        Vec::new(),
    )
    .1
    .routes()
    .iter()
    .map(|r| (r.path.clone(), r.method, r.auth))
    .collect()
}

/// The core routes the ADMIN listener declares, with their bars: the admin listener's counterpart
/// of [`base_data_core_lines`].
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn admin_core_lines() -> Vec<(
    String,
    busbar_contract::route::RouteMethod,
    busbar_contract::route::RouteAuth,
)> {
    off_path::router::admin_routes(&crate::plugin_routes::PluginRouteTable::default())
        .1
        .routes()
        .iter()
        .map(|r| (r.path.clone(), r.method, r.auth))
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
#[path = "tests/real_store.rs"]
pub(crate) mod real_store;

#[cfg(test)]
#[path = "tests/store_conformance_tests.rs"]
mod store_conformance_tests;

#[cfg(test)]
#[path = "tests/kind_boundary_matrix_tests.rs"]
mod kind_boundary_matrix_tests;
