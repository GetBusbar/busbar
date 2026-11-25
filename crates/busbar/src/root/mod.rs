// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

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
pub mod adapters;
pub mod admission;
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
pub mod auth_bindings;
pub mod boot;
/// The boot's configuration reader rules and its one application build.
pub(crate) mod boot_app;
pub mod cli;
pub mod rate_card_history;
// The one cold module (LINT-RULES LR-167): refusal text and rare first-sight paths the request-path
// modules beside it call out of line.
pub(crate) mod cold;
// M10 SW-A4: a unit-end money result is never discarded (BUSBAR-8034).
pub(crate) mod connect_mount;
pub mod connector;
pub mod credentials;
pub(crate) mod export_observer;
pub(crate) mod min3_admin_auth;
pub(crate) mod min3_auth;
pub(crate) mod min3_outbound_auth;
pub(crate) mod money_result;
pub(crate) mod native_refusals;
pub(crate) mod provisioning;
pub(crate) mod provisioning_mount;
pub(crate) mod resource_metadata_mount;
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
pub mod door_steps;
pub mod durability;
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
pub mod egress_ports;
pub mod exit;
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
pub mod exports;
pub(crate) mod ingress_context;
pub mod kernel;
pub mod keyset;
pub mod linked;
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
pub(crate) mod core_watch;
pub mod listener;
pub(crate) mod listener_native;
pub(crate) mod loader;
/// `POST /api/v1/admin/{term}/{name}/approve`: the item a plane sighted at a member, approved by
/// the plane's root term and the member's name.
pub(crate) mod member_approve;
/// The migrate-on-boot seam: step 1 (the stamp) and step 5 (the write and re-exec).
pub(crate) mod migrate;
/// Migrate-on-boot steps 4 and 5S/5C: core's records step over the opened store.
pub(crate) mod migrate_records;
/// The boot's MIN-3 registry: Need handlers, image admission, the boot walk (ROOT-BOOT).
pub(crate) mod min3_boot;
/// Native lifetime custody attached to the exact published App.
pub(crate) mod min3_candidate;
pub(crate) mod min3_candidate_secrets;
pub(crate) mod min3_framers;
pub(crate) mod min3_listener_plan;
/// The datagram carrier each plane seat's RENDEZVOUS is built over, decided once per boot generation.
pub(crate) mod min3_media;
pub(crate) mod min3_physical;
pub(crate) mod min3_provider_catalog;
pub(crate) mod min3_provider_plan;
pub(crate) mod min3_selected_policy;
/// A plane instance's counterparties with the operator's `trust.<instance>.<upstream>` approvals (IF §12.14).
pub(crate) mod min3_trust;
/// K9: each MIN-3 plane seat's egress walk and channel carrier, composed at boot from the configured upstreams.
pub(crate) mod plane_seats;
/// The HTTP mount of the MIN-3 plane instances: their data routes onto `PortDriver::serve`.
pub(crate) mod port_mount;
/// `busbar --store-kit` (DES-STOREKIT r2): the kernel's store kit against one store pack; harness
/// builds only.
#[cfg(feature = "test-harness")]
#[path = "tests/store_kit_runner.rs"]
pub(crate) mod store_kit_run;
// The request-path modules' code that runs off the request path: once per configuration, generation
// or process lifecycle, never per request.
pub(crate) mod off_path;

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
pub mod plane_node;
pub mod plugin_fetch;
// PUSH-DELIVERY: core's guarded fetch for queued plane pushes.
pub mod policy;
pub mod principal_transition;
pub(crate) mod push_fetch;
// ADMIN-API-1.6 §3.5: `records.user` and `records.labels`, configured at boot.
pub(crate) mod native_operator;
pub(crate) mod native_slots;
pub(crate) mod records_capture;
pub mod registry;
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
pub(crate) mod native_secrets;
/// The launch variables 1.6.0 retired: the BUSBAR-3029 "set but ignored" notice.
// Only the Linux boot loads plugin images, so only it (and the tests) names a retired carrier.
#[cfg(any(target_os = "linux", test))]
pub(crate) mod retired_carriers;
pub(crate) mod retired_env;
pub(crate) mod secret_custody;
pub(crate) mod secret_grammar;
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
pub mod serve;
pub mod settings_public;
pub mod shutdown;
pub mod units_admin;

#[cfg(test)]
#[path = "tests/admin_plugin_admission.rs"]
mod admin_plugin_admission;

#[cfg(test)]
#[path = "tests/oracle_source_pins.rs"]
mod oracle_source_pins;

#[cfg(test)]
#[path = "tests/product_pin_aliases.rs"]
mod product_pin_aliases;

#[cfg(test)]
#[path = "tests/product_pin_former_names.rs"]
mod product_pin_former_names;

#[cfg(test)]
#[path = "tests/records_capture.rs"]
mod records_capture_tests;

#[cfg(test)]
#[path = "tests/stated_credential_fields.rs"]
mod stated_credential_fields_tests;

#[cfg(test)]
pub(crate) static PUBLISHING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
#[path = "tests/test_plugins_root.rs"]
pub(crate) mod test_plugins;

#[cfg(test)]
#[path = "tests/store_double.rs"]
pub(crate) mod store_double;

#[cfg(test)]
#[path = "tests/real_store.rs"]
pub(crate) mod real_store;
pub(crate) mod selected_report;
#[cfg(test)]
mod selected_report_tests;
