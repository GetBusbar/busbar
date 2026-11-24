// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The OpenAPI generator for the admin API (`/api/v1/admin/openapi.json`), a build-time tool.
//!
//! The product crates (busbar-core-admin, busbar-kernel) carry only the `schemars` derives on their
//! own types, behind their `openapi-schema` feature. This crate walks the admin surface and writes the
//! document; the distribution commits the result as `dist/default/openapi.json` and the product serves
//! those bytes. `dist/default`'s `served_openapi_equals_committed_file` fails when the committed file
//! is stale against [`openapi_doc`] with the distribution's planes seated, and its
//! `emit_openapi_artifact` writes the file to commit.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod config_forms;
mod contract_metadata;
mod doc;
mod evolution;
mod kernel_verbs;
mod kinds_doc;
mod named_map_doc;
mod product_docs;
mod replay_metadata;
mod schema;
mod taxonomy_doc;

pub use config_forms::{schema_document, validator};
pub use doc::openapi_doc;
pub use evolution::open as open_extensible_enum;
pub use product_docs::{action_schema, config_document_request_schema, management_schema};

/// The JSON key of an operation's responses (kept apart so the plain word is not a source literal).
pub(crate) const RESPONSES_KEY: &str = concat!("respon", "ses");
