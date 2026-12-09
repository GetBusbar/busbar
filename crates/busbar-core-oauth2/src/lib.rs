// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub mod cimd;
pub mod config;
pub mod consent;
pub mod crypto_provider;
/// Core's PKCE/state/nonce minting (IF §12.12 round 22, C-LOGIN-PKCE): the one definition, called by the hosted login
/// and by the caller-connection BEGIN. It lives in `busbar_kernel::connections::pkce` (this crate depends on the
/// kernel, never the reverse); this is the IF's path to it.
pub mod pkce {
    pub use busbar_kernel::connections::pkce::{
        code_challenge_s256, random_b64url, STATE_BYTES, VERIFIER_BYTES,
    };
}

// The 401 challenge of a route whose chain admits core-issued credentials.
mod challenge;
mod cold;
mod confusables;
mod hosted_login;
/// The hosted-login cookie decoder for the engine fuzz harness (feature `fuzz`, off by default).
#[cfg(feature = "fuzz")]
pub use hosted_login::fuzz_entry as hosted_login_fuzz;
// Core's issuer of OAuth grants: its build, generation hand-over and sweep; its request path is
// the marked `issuer::serve`.
pub mod issuer;
mod mount;
// The operator approval pages (admin listener): off the data listener's request path.
mod operator;
mod page;
pub mod policy;
mod sender;
mod sweep;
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
pub mod routes;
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
pub mod shared;
pub mod signer;

#[cfg(test)]
pub mod testkit;

#[cfg(test)]
#[path = "tests/capture_logs.rs"]
pub(crate) mod capture_logs;

#[cfg(test)]
#[path = "tests/always_on_tests.rs"]
mod always_on_tests;
#[cfg(test)]
#[path = "tests/challenge_tests.rs"]
mod challenge_tests;
#[cfg(test)]
#[path = "tests/config_tests.rs"]
mod config_tests;
#[cfg(test)]
#[path = "tests/device_routes_tests.rs"]
mod device_routes_tests;
#[cfg(test)]
#[path = "tests/flow_tests.rs"]
mod flow_tests;
#[cfg(test)]
#[path = "tests/mount_tests.rs"]
mod mount_tests;
#[cfg(test)]
#[path = "tests/reload_tests.rs"]
mod reload_tests;
#[cfg(test)]
#[path = "tests/store_failure_tests.rs"]
mod store_failure_tests;

pub trait Connections: 'static {
    fn table() -> Option<Table>;
}

/// One connection table as a fetch reaches it.
#[derive(Clone)]
pub struct Table {
    /// The identity this crate's needs are declared and opened under.
    pub owner: busbar_contract::conn::InstanceId,
    /// The connector the needs are declared on and the connections are opened and read through.
    pub connector: std::sync::Arc<busbar_core_connector::Connector>,
}

pub struct NoConnections;

impl Connections for NoConnections {
    fn table() -> Option<Table> {
        None
    }
}

/// Register this crate with core, once, at the composition root: the hosted login, and core's
/// issuer of OAuth grants (always linked, always built; it serves only while its preconditions
/// hold).
pub fn install<C: Connections>() {
    busbar_kernel::auth::login::seam::install(hosted_login::SEAM);
    busbar_kernel::issuer::seam::install(busbar_kernel::issuer::seam::IssuerSeam {
        input_schema: config::input_schema,
        check: config::seam_check,
        build: issuer::seam_build::<C>,
        settle: issuer::seam_settle::<C>,
        mount: mount::seam_mount,
        mount_operator: mount::seam_mount_operator,
        judge: issuer::seam_judge,
        challenge: challenge::seam_challenge,
        no_route: mount::seam_no_route,
        protects: issuer::seam_protects,
        constraint: sender::seam_constraint,
        bound: sender::seam_bound,
        proof_scheme: sender::SCHEME,
        proof_field: sender::PROOF_FIELD,
        constraint_texts: sender::TEXTS,
        serves: issuer::seam_serves,
        rewrap: issuer::seam_rewrap,
    });
    // The RFC 9728 section 3.1 well-known name this issuer publishes protected-resource metadata
    // under: its own protocol word, declared once to core, which spells none.
    busbar_kernel::auth::resource_metadata::declare(
        challenge::WELL_KNOWN
            .strip_prefix("/.well-known/")
            .unwrap_or_default(),
    );
}
