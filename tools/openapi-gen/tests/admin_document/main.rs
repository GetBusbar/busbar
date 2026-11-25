// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin OpenAPI document's tests, moved out of busbar-core-admin with the generator (CS-C1):
//! the product crate names the build-time tool nowhere, not even as a dev-dependency, so its own
//! tests run in its shipped feature-off shape. Each module says the core-admin file it came from;
//! a test split in two keeps its name on both sides. This process seats no plane, so the document
//! is the kind-level one.

mod admin_grant;
mod archive_precondition;
mod audit_feed;
mod config_document;
mod document;
mod envelope_reasons;
mod generation;
mod instance_settings;
mod kinds_lists_root_terms;
mod patch;
mod spec_truth;
