// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane words core and a plane both spell, moved from busbar-contract (`plane`, `plane::metric_labels`,
//! `member_set`), which re-exports each: the fee units, a member's name and tier keys and the metric words.

pub mod metric_labels;

/// The fee unit a plane counts once per billable request (`fees.per_request`).
pub const PER_REQUEST: &str = "per_request";

/// The fee unit a plane counts once per opened session (`fees.per_session`).
pub const PER_SESSION: &str = "per_session";

/// The key one member names its registration by, beside the declaring plane's own member noun.
pub const MEMBER_NAME_KEY: &str = "name";

/// The key of one member's routing tier: a word (a label read by ordering hooks) or an unsigned
/// integer (a rung of the walk).
pub const MEMBER_TIER_KEY: &str = "tier";
