// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// FROZEN 1.5.5 CUSTOMER & STANDARD WIRE TEXT (BOUNDARY-DESIGN-GROUPS G10):
// Pure `const NAME: &str = "...";` table (zero logic, shape-checked by `core-boundary`
// `FROZEN_TEXT_HOME`). Changing a value is a customer-visible wire change, never a cleanup.

pub(crate) const HEADER_API_KEY: &str = "x-api-key";
pub(crate) const HEADER_GOOG_API_KEY: &str = "x-goog-api-key";
pub(crate) const HEADER_RETIRED_ADMIN: &str = "x-admin-token";

pub(crate) const WELL_KNOWN_AUTH_SERVER: &str = "/.well-known/oauth-authorization-server";
pub(crate) const WELL_KNOWN_PROTECTED_RESOURCE: &str = "/.well-known/oauth-protected-resource";
pub(crate) const WELL_KNOWN_PROTECTED_RESOURCE_PREFIX: &str =
    "/.well-known/oauth-protected-resource/";

pub(crate) const METRIC_LABEL_GROUP: &str = "pool";
pub(crate) const METRIC_LABEL_MEMBER: &str = "model";

pub(crate) const LEGACY_TERM: &str = "pools";
pub(crate) const LEGACY_INSTANCE: &str = "llm";
pub(crate) const LEGACY_TERM_B: &str = "agents";
pub(crate) const LEGACY_INSTANCE_B: &str = "a2a";
pub(crate) const LEGACY_TERM_C: &str = "tools";
pub(crate) const LEGACY_INSTANCE_C: &str = "mcp";
pub(crate) const LEGACY_TERM_D: &str = "streams";
pub(crate) const LEGACY_INSTANCE_D: &str = "streaming";

pub(crate) const LEGACY_ADOPT_ROOT: &str = "models";
pub(crate) const LEGACY_UPSTREAM_NAME_KEY: &str = "upstream_model";

pub(crate) const STATS_MEMBER_KEY: &str = "model";
pub(crate) const STATS_GROUPS_OPEN: &str = r#"],"pools":{"#;
pub(crate) const BOOT_MEMBER_NOUN: &str = "models";
pub(crate) const NO_RATE_PREFIX: &str = "no configured rate for model '";
