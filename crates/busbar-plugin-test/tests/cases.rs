// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The IF §14 conformance cases (ABI-MIN3-INTERFACE §14; WBS rule 10, W1-T1): one module per live case, each in
//! its own `tests/<case>.rs`, compiled into this one test binary so the cases cost one link step in CI. A case
//! file belongs to the task its ignore reasons name; that task fills and un-ignores its arms. Deleted or replaced
//! cases have no file: C-TLS-UNVERIFIED, C-CANCEL-NOHOP, C-COLD-NONBLOCK, C-TLS-REFUSED (now C-TRANSPORT) and
//! C-CARRIER-FOLD (now C-RETIRE); C-FIPS runs only in the private FIPS build, C-CONTENT-NOTEXT arrives with its
//! 1.6.x producer, and C-FIPS-GATE is an arm of C-UNAVAILABLE. X1's CI-job cases are busbar-ci-checks tests, not
//! arms here: C-DEV-EDGES (plugin_rules, rule 1b), C-NO-HOST-LINK (host_link), C-ALIAS's manifest job (fleet,
//! c-alias), C-NO-LICENCE (a) (core_src, no-licence) and C-TRANSPORT test 11 (core_src, c-transport; plugin_rules,
//! the fleet loopback lint).
//! Rule 15: no `unsafe` in any case file.
#![forbid(unsafe_code)]

/// Custom conformance registries share process-owned sinks, watchdog and instance IDs.
/// A process installs its plugin sinks once, so these cases and the suite harness borrow the one shared set.
fn process_resources() -> &'static busbar_plugin_loader::process::ProcessResources {
    busbar_plugin_loader::test_host::shared_process().expect("test process resources")
}

// W1-H1: the raw-HOST, real-guard rig of the entry-guard and arena arms.
#[path = "arena_rig.rs"]
mod arena_rig;
#[path = "bridge_fixture.rs"]
mod bridge_fixture;
#[path = "c_absent_store.rs"]
mod c_absent_store;
#[path = "c_admit_header.rs"]
mod c_admit_header;
#[path = "c_admit_unload.rs"]
mod c_admit_unload;
#[path = "c_affinity.rs"]
mod c_affinity;
#[path = "c_alias.rs"]
mod c_alias;
#[path = "c_alloc_load.rs"]
mod c_alloc_load;
#[path = "c_allow_dest.rs"]
mod c_allow_dest;
#[path = "c_alpn.rs"]
mod c_alpn;
#[path = "c_attempt.rs"]
mod c_attempt;
#[path = "c_audit.rs"]
mod c_audit;
#[path = "c_authority.rs"]
mod c_authority;
#[path = "c_auto_traits.rs"]
mod c_auto_traits;
#[path = "c_boundary_fleet.rs"]
mod c_boundary_fleet;
#[path = "c_cancel.rs"]
mod c_cancel;
#[path = "c_cancel_inflight.rs"]
mod c_cancel_inflight;
#[path = "c_cancel_migrate.rs"]
mod c_cancel_migrate;
#[path = "c_cancel_open.rs"]
mod c_cancel_open;
#[path = "c_close_log.rs"]
mod c_close_log;
#[path = "c_close_parked.rs"]
mod c_close_parked;
#[path = "c_cost_terms.rs"]
mod c_cost_terms;
#[path = "c_cred_cache.rs"]
mod c_cred_cache;
#[path = "c_crypto_await.rs"]
mod c_crypto_await;
#[path = "c_crypto_selftest.rs"]
mod c_crypto_selftest;
#[path = "c_describe_paths.rs"]
mod c_describe_paths;
#[path = "c_dialect_auth.rs"]
mod c_dialect_auth;
#[path = "c_entry_guard.rs"]
mod c_entry_guard;
#[path = "c_error_records.rs"]
mod c_error_records;
#[path = "c_errors.rs"]
mod c_errors;
#[path = "c_fail_reset.rs"]
mod c_fail_reset;
#[path = "c_fetch_status.rs"]
mod c_fetch_status;
#[path = "c_gen_wrap.rs"]
mod c_gen_wrap;
#[path = "c_header.rs"]
mod c_header;
#[path = "c_hook_projection.rs"]
mod c_hook_projection;
#[path = "c_issued_shape.rs"]
mod c_issued_shape;
#[path = "c_key_carriers.rs"]
mod c_key_carriers;
#[path = "c_leak.rs"]
mod c_leak;
#[path = "c_lend_custody.rs"]
mod c_lend_custody;
#[path = "c_lift.rs"]
mod c_lift;
#[path = "c_mcp_argguard.rs"]
mod c_mcp_argguard;
#[path = "c_migrate.rs"]
mod c_migrate;
#[path = "c_migrate_admit.rs"]
mod c_migrate_admit;
#[path = "c_migrated_marker.rs"]
mod c_migrated_marker;
#[path = "c_msg_flags.rs"]
mod c_msg_flags;
#[path = "c_need_kind.rs"]
mod c_need_kind;
#[path = "c_needfut_late.rs"]
mod c_needfut_late;
#[path = "c_needfut_shared.rs"]
mod c_needfut_shared;
#[path = "c_nested.rs"]
mod c_nested;
#[path = "c_no_licence.rs"]
mod c_no_licence;
#[path = "c_null_empty.rs"]
mod c_null_empty;
#[path = "c_opener_refuse.rs"]
mod c_opener_refuse;
#[path = "c_out_rewrite.rs"]
mod c_out_rewrite;
#[path = "c_outbound_settings.rs"]
mod c_outbound_settings;
#[path = "c_outbound_style.rs"]
mod c_outbound_style;
#[path = "c_panic.rs"]
mod c_panic;
#[path = "c_panic_cancel.rs"]
mod c_panic_cancel;
#[path = "c_panic_host.rs"]
mod c_panic_host;
#[path = "c_plane_admin.rs"]
mod c_plane_admin;
#[path = "c_plane_deferred_forward.rs"]
mod c_plane_deferred_forward;
#[path = "c_plane_describe_r10.rs"]
mod c_plane_describe_r10;
#[path = "c_provider_keys.rs"]
mod c_provider_keys;
#[path = "c_public_url.rs"]
mod c_public_url;
#[path = "c_random.rs"]
mod c_random;
#[path = "c_ref_path.rs"]
mod c_ref_path;
#[path = "c_retire.rs"]
mod c_retire;
#[path = "c_rmw.rs"]
mod c_rmw;
#[path = "c_scrub_cut.rs"]
mod c_scrub_cut;
#[path = "c_scrub_race.rs"]
mod c_scrub_race;
#[path = "c_scrub_retire.rs"]
mod c_scrub_retire;
#[path = "c_secret_ref.rs"]
mod c_secret_ref;
#[path = "c_session_drop.rs"]
mod c_session_drop;
#[path = "c_session_order.rs"]
mod c_session_order;
#[path = "c_slot_align.rs"]
mod c_slot_align;
#[path = "c_slot_reuse.rs"]
mod c_slot_reuse;
#[path = "c_slot_stale.rs"]
mod c_slot_stale;
#[path = "c_stale.rs"]
mod c_stale;
#[path = "c_stale_panic.rs"]
mod c_stale_panic;
#[path = "c_stash_reopen.rs"]
mod c_stash_reopen;
#[path = "c_store_bags.rs"]
mod c_store_bags;
#[path = "c_store_commit.rs"]
mod c_store_commit;
#[path = "c_store_info.rs"]
mod c_store_info;
#[path = "c_store_lane.rs"]
mod c_store_lane;
#[path = "c_strategy_word.rs"]
mod c_strategy_word;
#[path = "c_style_vocab.rs"]
mod c_style_vocab;
#[path = "c_sugar.rs"]
mod c_sugar;
#[path = "c_suite_export.rs"]
mod c_suite_export;
#[path = "c_suite_secret.rs"]
mod c_suite_secret;
#[path = "c_suite_transport.rs"]
mod c_suite_transport;
#[path = "c_tls_key.rs"]
mod c_tls_key;
#[path = "c_token_pad.rs"]
mod c_token_pad;
#[path = "c_token_space.rs"]
mod c_token_space;
#[path = "c_transport_close.rs"]
mod c_transport_close;
#[path = "c_transport_refuse.rs"]
mod c_transport_refuse;
#[path = "c_unavailable.rs"]
mod c_unavailable;
#[path = "c_unknown_tag.rs"]
mod c_unknown_tag;
#[path = "c_upgrade.rs"]
mod c_upgrade;
#[path = "c_upstream_auth.rs"]
mod c_upstream_auth;
// D-AUTH-VERIFY-IO: the I/O verify end to end over the reference I/O auth.
#[path = "c_verify_io.rs"]
mod c_verify_io;
#[path = "c_watch_ceiling.rs"]
mod c_watch_ceiling;
#[path = "c_watch_churn.rs"]
mod c_watch_churn;
#[path = "c_webrtc_dial.rs"]
mod c_webrtc_dial;
#[path = "c_webrtc_ice_restart.rs"]
mod c_webrtc_ice_restart;
#[path = "c_work_recovery.rs"]
mod c_work_recovery;
#[path = "c_zeroize.rs"]
mod c_zeroize;
#[path = "c_zeroize_fresh.rs"]
mod c_zeroize_fresh;
#[path = "c_zeroize_grow.rs"]
mod c_zeroize_grow;
#[path = "c_zeroize_sync.rs"]
mod c_zeroize_sync;
// W2-FU2 (ce0eea0192): /metrics/hooks series across reload; added without wiring.
#[path = "fu3-check-crypto-failed.rs"]
mod fu3_check_crypto_failed;
// W1-K10: the shared rig of its arms (C-ENTITLE, C-MINT, C-SIGN, C-CONNECT, C-MCP-CONNECT, C-LOGIN-PKCE,
// C-REPLAY, C-TRUST-VERIFY).
// Exercise the same bootstrap framing and recovery code used by the fixture images.
#[path = "fixtures/fixture_store_bootstrap.rs"]
mod fixture_store_bootstrap;
#[path = "fixtures/min3_datagram.rs"]
mod min3_datagram;
#[path = "fixtures/min3_export.rs"]
mod min3_export;
#[path = "fixtures/min3_export_fail.rs"]
mod min3_export_fail;
#[path = "fixtures/min3_export_metrics.rs"]
mod min3_export_metrics;
#[path = "fixtures/min3_second.rs"]
mod min3_second;
#[path = "fixtures/min3_secret.rs"]
mod min3_secret;
#[path = "fixtures/min3_store.rs"]
mod min3_store;
#[path = "fixtures/min3_transport.rs"]
mod min3_transport;
#[path = "fixtures/native_store.rs"]
mod native_store;
#[path = "fixtures/ref_auth.rs"]
mod ref_auth;
#[path = "fixtures/ref_auth_io.rs"]
mod ref_auth_io;
#[path = "fixtures/ref_export.rs"]
mod ref_export;
#[path = "fixtures/ref_hook.rs"]
mod ref_hook;
#[path = "fixtures/ref_secret.rs"]
mod ref_secret;
#[path = "fixtures/ref_status_fetch.rs"]
mod ref_status_fetch;

/// Every `tests/*.rs` is wired: a module of this binary or a `[[test]]` target of the manifest
/// (`autotests = false`, so an unwired file would never run).
#[test]
fn every_tests_file_is_wired() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("Cargo.toml");
    let cases = include_str!("cases.rs");
    for entry in std::fs::read_dir(dir).expect("tests/") {
        let name = entry
            .expect("entry")
            .file_name()
            .into_string()
            .expect("UTF-8 name");
        if !name.ends_with(".rs") || name == "cases.rs" {
            continue;
        }
        let module = format!("#[path = \"{name}\"]");
        let target = format!("path = \"tests/{name}\"");
        assert!(
            cases.contains(&module) || manifest.contains(&target),
            "tests/{name} is wired nowhere: add it to cases.rs or a [[test]] target"
        );
    }
}
