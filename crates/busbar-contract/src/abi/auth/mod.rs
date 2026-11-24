// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth kind's ABI words: its auth points, outbound style flags, request fields and scope extension.
//! [`ABI_VERSION`] gives the current generation.

/// The auth points' old path: their definitions live in [`crate::route`]. This re-export goes
/// when `abi/` does.
pub use crate::route::{
    AuthPoint, AuthPoints, POINT_FRAME, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER,
};

/// The auth ABI generation from the shared kind version table.
pub const ABI_VERSION: u32 = super::versions::AUTH.raw();

/// An outbound style's flags: `fields` needs [`FieldsIn::headers`], the exact envelope, for this style.
pub const STYLE_NEEDS_HEADERS: u32 = 2;
/// An outbound style's flags: the style sends the credential to the provider entry's token endpoint.
pub const STYLE_ENDPOINT_TOKEN_URL: u32 = 32;
/// An outbound style's flags: the style takes its token endpoint from the credential itself.
pub const STYLE_ENDPOINT_FROM_CREDENTIAL: u32 = 64;

/// `fields`' EXTENSIONS KEY ([`crate::abi::mechanism::extensions`], carried in
pub const EXT_SCOPE: &str = "scope";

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
    scope.map_or_else(Vec::new, |s| {
        crate::abi::mechanism::extensions::encode(&[(EXT_SCOPE, s)])
    })
}

pub use super::mechanism::check::SPAN_ABSENT;
