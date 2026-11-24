// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EGRESS REQUEST-PATH MODULES' OFF-PATH CODE: what they need built once per configuration (a
//! member set and its members, as the plane's member-set configuration is loaded), never per request. It sits outside
//! the request-path marker because it does not run per request; the request path only reads what
//! it built.

mod member_set;

pub(crate) use member_set::Membership;
