// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// FROZEN 1.5.5 CUSTOMER & STANDARD WIRE TEXT (BOUNDARY-DESIGN-GROUPS G10):
// Pure `const NAME: &str = "...";` table (zero logic, shape-checked by `core-boundary`
// `FROZEN_TEXT_HOME`). Changing a value is a customer-visible wire change, never a cleanup.

pub const HEADER_API_KEY: &str = "x-api-key";
pub const HEADER_GOOG_API_KEY: &str = "x-goog-api-key";
pub const HEADER_RETIRED_ADMIN: &str = "x-admin-token";

pub const WELL_KNOWN_AUTH_SERVER: &str = "/.well-known/oauth-authorization-server";
pub const WELL_KNOWN_PROTECTED_RESOURCE: &str = "/.well-known/oauth-protected-resource";
pub const WELL_KNOWN_PROTECTED_RESOURCE_PREFIX: &str = "/.well-known/oauth-protected-resource/";

pub const PROVIDER_AUTH_FIELD: &str = "oauth";

pub const METRIC_LABEL_GROUP: &str = "pool";
pub const METRIC_LABEL_MEMBER: &str = "model";

pub const LEGACY_TERM: &str = "pools";
pub const LEGACY_INSTANCE: &str = "llm";
pub const LEGACY_TERM_B: &str = "agents";
pub const LEGACY_INSTANCE_B: &str = "a2a";
pub const LEGACY_TERM_C: &str = "tools";
pub const LEGACY_INSTANCE_C: &str = "mcp";
pub const LEGACY_TERM_D: &str = "streams";
pub const LEGACY_INSTANCE_D: &str = "streaming";

pub const LEGACY_ADOPT_ROOT: &str = "models";
pub const LEGACY_UPSTREAM_NAME_KEY: &str = "upstream_model";

pub const STATS_MEMBER_KEY: &str = "model";
pub const STATS_GROUPS_OPEN: &str = r#"],"pools":{"#;
pub const BOOT_MEMBER_NOUN: &str = "models";
pub const NO_RATE_PREFIX: &str = "no configured rate for model '";
