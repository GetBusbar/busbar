// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub mod contract;
pub mod json;
mod named_def_views;
mod plugin_configuration;
pub mod rate_history;
pub mod records;
pub(crate) mod secret_rule;
pub mod service;

#[cfg(feature = "openapi-schema")]
pub mod schema;

#[cfg(test)]
#[path = "tests/hook_stage_projection.rs"]
mod hook_stage_projection;

#[cfg(test)]
#[path = "tests/read_view_redaction.rs"]
mod read_view_redaction;

#[cfg(test)]
#[path = "tests/kinds_lists_root_terms.rs"]
mod kinds_lists_root_terms;

#[cfg(test)]
#[path = "tests/library_view.rs"]
mod library_view;
