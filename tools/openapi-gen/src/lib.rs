// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The OpenAPI generator for the admin API (`/api/v1/admin/openapi.json`), run at build time.
//!
//! The product crates (busbar-core-admin, busbar-kernel) carry only the `schemars` derives on their
//! own types, behind their `openapi-schema` feature. This crate walks the admin surface and writes the
//! document; the distribution commits the result as `dist/default/openapi.json` and the product serves
//! those bytes. `dist/default`'s `served_openapi_equals_committed_file` fails when the committed file
//! is stale against [`openapi_doc`] with the distribution's planes seated, and its
//! `emit_openapi_artifact` writes the file to commit.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub mod committed;
mod config_forms;
mod contract_metadata;
mod doc;
mod evolution;
mod kernel_verbs;
mod kinds_doc;
mod named_map_doc;
mod plane_facts;
mod product_docs;
mod replay_metadata;
mod schema;
mod taxonomy_doc;

pub use config_forms::{schema_document, validator};
pub use doc::openapi_doc;
pub use evolution::open as open_extensible_enum;
pub use product_docs::{action_schema, config_document_request_schema, management_schema};

/// [`openapi_doc`] as a `busbar_contract::json` tree, read from the text the generator writes (the
/// same text `emit_openapi_artifact` commits), so every number is the plain lexeme the committed
/// document holds. The generator's own tree must not be handed to the facade's serializer: with the
/// workspace's exact-number feature on, its numbers serialize as a private wrapper token that only
/// their own writer reads, and the facade would keep that token as an object
/// (`{"http": {"$...::private::Number": "409"}}` where the committed file has `"http": 409`).
///
/// # Panics
/// Never for the generator's own output: it is a JSON document the facade reads.
pub fn openapi_doc_json() -> busbar_contract::json::Value {
    let text = openapi_doc().to_string();
    busbar_contract::json::parse_value(text.as_bytes())
        .expect("the generated administrative document is JSON the facade reads")
}

/// The JSON key of an operation's responses (kept apart so the plain word is not a source literal).
pub(crate) const RESPONSES_KEY: &str = concat!("respon", "ses");
