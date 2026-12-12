// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Root tests, group 4 of 4 (CI-SLO: the dist/default tests link in 4 binaries, not one per file;
//! each file is its own module, so a test's id is <file>::<test>). The support modules are the crate root's,
//! once per binary, where every file reached them as crate::<module>.

#[path = "../common/mod.rs"]
mod common;

#[path = "../e2e_support/mod.rs"]
mod e2e_support;

#[path = "../no_data_dir_neutrality.rs"]
mod no_data_dir_neutrality;

#[path = "../no_state_persist.rs"]
mod no_state_persist;

#[path = "../one_path.rs"]
mod one_path;

#[path = "../passthrough_refused_outside_catalog_planes.rs"]
mod passthrough_refused_outside_catalog_planes;

#[path = "../plane_credential.rs"]
mod plane_credential;

#[path = "../plugin_matrix.rs"]
mod plugin_matrix;

#[path = "../provider_key_never_surfaces.rs"]
mod provider_key_never_surfaces;

#[path = "../public_url_two_boots.rs"]
mod public_url_two_boots;

#[path = "../qa_mcp_integrity.rs"]
mod qa_mcp_integrity;

#[path = "../release_graph_has_no_rcgen.rs"]
mod release_graph_has_no_rcgen;

#[path = "../retired_env_single_source.rs"]
mod retired_env_single_source;

#[path = "../role_binding_plane_scope.rs"]
mod role_binding_plane_scope;

#[path = "../root_listeners_are_the_connectors.rs"]
mod root_listeners_are_the_connectors;

#[path = "../secret_env_reference.rs"]
mod secret_env_reference;

#[path = "../secret_source_scan.rs"]
mod secret_source_scan;

#[path = "../server_timing_excludes_upstream.rs"]
mod server_timing_excludes_upstream;

#[path = "../shipped_docker_config_boots.rs"]
mod shipped_docker_config_boots;

#[path = "../shipped_sample_config_serves_the_operator.rs"]
mod shipped_sample_config_serves_the_operator;

#[path = "../signed_route_bound.rs"]
mod signed_route_bound;

#[path = "../source_classifier.rs"]
mod source_classifier;

#[path = "../store_boots_through_min3.rs"]
mod store_boots_through_min3;

#[path = "../system_hammer_pgo_configs.rs"]
mod system_hammer_pgo_configs;

#[path = "../thread_per_core_serves.rs"]
mod thread_per_core_serves;

#[path = "../tracing_init_once.rs"]
mod tracing_init_once;

#[path = "../trust_book_boot.rs"]
mod trust_book_boot;

#[path = "../upgrade_1_5_5_rewritten_fixtures.rs"]
mod upgrade_1_5_5_rewritten_fixtures;

#[path = "../upgrade_corpus.rs"]
mod upgrade_corpus;

#[path = "../upgrade_former_exporters_1_5_5.rs"]
mod upgrade_former_exporters_1_5_5;

#[path = "../upgrade_providers_env_1_5_5.rs"]
mod upgrade_providers_env_1_5_5;
