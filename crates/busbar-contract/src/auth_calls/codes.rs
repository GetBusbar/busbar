// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth vocabulary core keeps: styles, facts, scope fields.
//!
//! These names are core's own and are defined here: they moved out of the old plugin interface
//! folder `abi/` (`abi::auth`). Nothing here is part of the plugin interface.

/// THE REQUEST FIELD BY WHICH A PLUGIN STATES ITS PER-CALL SCOPE to the host: a field of this name
pub const SCOPE_REQUEST_FIELD: &str = "busbar-auth-scope";

/// Whether the request field `name` is [`SCOPE_REQUEST_FIELD`] (a field name compares
#[must_use]
pub fn is_scope_field(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(SCOPE_REQUEST_FIELD.as_bytes())
}

/// THE REQUEST FIELD BY WHICH A PLUGIN WAIVES ITS MEMBER'S BINDING FOR ONE REQUEST: a field of this
pub const NO_MEMBER_AUTH_FIELD: &str = "busbar-no-member-auth";

/// Whether the request field `name` is [`NO_MEMBER_AUTH_FIELD`] (a field name compares
#[must_use]
pub fn is_no_member_auth_field(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(NO_MEMBER_AUTH_FIELD.as_bytes())
}

/// The extensions blob a request's stated `scope` is lent to its auth call in: one [`EXT_SCOPE`]
#[must_use]
pub fn scope_extensions(scope: Option<&[u8]>) -> Vec<u8> {
    scope.map_or_else(Vec::new, |s| crate::extensions::encode(&[(EXT_SCOPE, s)]))
}

/// The numbers that cross the plugin boundary live once, in the sdk (`busbar_plugin_sdk::codes`).
pub use busbar_plugin_sdk::codes::auth::{
    EXT_SCOPE, STYLE_ENDPOINT_FROM_CREDENTIAL, STYLE_ENDPOINT_TOKEN_URL, STYLE_NEEDS_HEADERS,
};
