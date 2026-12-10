// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The protections over core's own production source that a customer depends on: money is

mod boot_advice;
mod buffered_numbers;
mod candidate_once;
mod config;
mod count_gate;
mod credential_typecheck;
mod dead_layers;
mod derive_once;
mod escape_scope;
mod escapes;
mod lane_qualifier;
mod limits_documented;
mod old_door_gone;
mod plane_agnostic_auth;
mod refusal_reason;
mod request_path_libraries;
mod rt_builders;
mod schema_seam;
mod seam_surface;
mod secrets;
mod security_tag_signing;
mod threat_model_paths;
mod uncounted_cap;
mod unreferenced_pub;
mod walk;
mod workflows;
