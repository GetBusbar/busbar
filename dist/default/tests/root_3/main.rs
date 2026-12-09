// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Root tests, group 3 of 4 (CI-SLO: the dist/default tests link in 4 binaries, not one per file;
//! each file is its own module, so a test's id is <file>::<test>). The support modules are the crate root's,
//! once per binary, where every file reached them as crate::<module>.

#[path = "../common/mod.rs"]
mod common;

#[path = "../e2e_support/mod.rs"]
mod e2e_support;

#[cfg(unix)]
#[path = "../realtime_calls/mod.rs"]
mod realtime_calls;

#[path = "../e2e_caller_only_protocols.rs"]
mod e2e_caller_only_protocols;

#[path = "../e2e_oauth_refresh_ahead.rs"]
mod e2e_oauth_refresh_ahead;

#[path = "../e2e_push_delivery.rs"]
mod e2e_push_delivery;

#[path = "../e2e_rate_card_required_class.rs"]
mod e2e_rate_card_required_class;

#[path = "../e2e_realtime_client_secret.rs"]
mod e2e_realtime_client_secret;

#[path = "../e2e_realtime_media.rs"]
mod e2e_realtime_media;

#[path = "../e2e_realtime_session.rs"]
mod e2e_realtime_session;

#[path = "../e2e_realtime_ticket.rs"]
mod e2e_realtime_ticket;

#[path = "../e2e_records_attributes.rs"]
mod e2e_records_attributes;

#[path = "../e2e_residual_envelope_cross_plane.rs"]
mod e2e_residual_envelope_cross_plane;

#[path = "../e2e_route_headers.rs"]
mod e2e_route_headers;

#[path = "../e2e_session_drain.rs"]
mod e2e_session_drain;

#[path = "../e2e_session_ends_with_its_key.rs"]
mod e2e_session_ends_with_its_key;

#[path = "../e2e_signed_webhook.rs"]
mod e2e_signed_webhook;

#[path = "../e2e_streams_own_words.rs"]
mod e2e_streams_own_words;

#[path = "../e2e_tools_implicit_upstream.rs"]
mod e2e_tools_implicit_upstream;

#[path = "../e2e_tools_library_reference.rs"]
mod e2e_tools_library_reference;

#[path = "../e2e_trust_after_reload.rs"]
mod e2e_trust_after_reload;

#[path = "../e2e_trust_reload_refused.rs"]
mod e2e_trust_reload_refused;

#[path = "../e2e_unauthenticated.rs"]
mod e2e_unauthenticated;

#[path = "../e2e_unverified_dialect.rs"]
mod e2e_unverified_dialect;

#[path = "../e2e_validate_upstream_secrets.rs"]
mod e2e_validate_upstream_secrets;

#[path = "../e2e_webrequest_hook_serves.rs"]
mod e2e_webrequest_hook_serves;

#[path = "../e2e_websocket_upgrade.rs"]
mod e2e_websocket_upgrade;

#[path = "../e2e_x_api_key_caller.rs"]
mod e2e_x_api_key_caller;

#[path = "../export_env_secrets.rs"]
mod export_env_secrets;

#[path = "../export_images.rs"]
mod export_images;

#[path = "../export_metrics.rs"]
mod export_metrics;

#[path = "../first_start_refusal_sqlite.rs"]
mod first_start_refusal_sqlite;

#[path = "../grant_names.rs"]
mod grant_names;

#[path = "../health_probe_one_per_member.rs"]
mod health_probe_one_per_member;

#[path = "../inbound_concurrency_shed.rs"]
mod inbound_concurrency_shed;

#[path = "../inbound_table.rs"]
mod inbound_table;

#[path = "../install_sh.rs"]
mod install_sh;

#[path = "../interpolated_credential_reference.rs"]
mod interpolated_credential_reference;

#[path = "../issuer_always_on.rs"]
mod issuer_always_on;

#[path = "../issuer_path_reserved.rs"]
mod issuer_path_reserved;

#[path = "../jwt_bearer_key_file_1_5_5.rs"]
mod jwt_bearer_key_file_1_5_5;

#[path = "../law7_direct_model_route.rs"]
mod law7_direct_model_route;

#[path = "../law7_unconfigured_planes.rs"]
mod law7_unconfigured_planes;

#[path = "../logs_are_written_to_stderr.rs"]
mod logs_are_written_to_stderr;

#[path = "../mcp_open_front_door.rs"]
mod mcp_open_front_door;

#[path = "../member_pin.rs"]
mod member_pin;

#[path = "../metrics_scrape.rs"]
mod metrics_scrape;

#[path = "../mig_155_shapes.rs"]
mod mig_155_shapes;

#[path = "../native_dial_answers.rs"]
mod native_dial_answers;

#[path = "../native_dial_conns.rs"]
mod native_dial_conns;
