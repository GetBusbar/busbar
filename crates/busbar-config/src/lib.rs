// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Configuration parsing, validation, and settlement.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

macro_rules! impl_one {
    ($($tt:tt)*) => {
        $($tt)*
    };
}

mod auth;
mod cards;
mod exports;
mod hooks;
mod launch;
pub use busbar_host::errors;
pub mod load;
// The config crate owns decoding. Share the shape-checked wire table with its consumers
// without introducing an engine dependency or a second copy of the compatibility labels.
#[doc(hidden)]
#[path = "../../busbar-engine/src/frozen_customer_text.rs"]
pub mod frozen_customer_text;
mod money;
pub mod node;
pub mod open_refusal;
mod outbound;
mod planes;
mod plugins;
pub mod retired;
mod rules;
pub mod stamp;
mod strict;

pub use auth::{Binding, Ceiling, Chains, Delegated, Member, Minting, Provisioning, CALLER_GRANT};
pub use exports::{ExportConfig, ExportDest};
pub use hooks::{
    hook_of, judge_fallbacks, HookChildDispatch, HookDef, HookGrant, HookOnError, HookStage,
};
pub use launch::TlsRefs;
pub use load::{
    load, load_as, locate, read_secret_bytes, Key, Provider, SecretInstanceConfig, Settled, Source,
};
pub use money::{
    limit_refusal, parse_frozen_groups, parse_limit_groups, Group, Limit, Metric, Per, Priced,
    RateCard, MAX_GROUP_DEPTH,
};
pub use planes::{
    parse_verify_duration_ms, Approval, Breaker, BreakerTripMode, Entry, Hedge, Labels, Plane,
    RouteBlocks, StdioCommand, Walks, BREAKER, DEFAULT_RECOVERY_BACKOFF_MS, DEFAULT_VERIFY_TTL_MS,
    FAILOVER, HEDGE_MAX_BODY_BYTES, HEDGE_MAX_EXTRA,
};
pub use rules::unmappable;

#[cfg(test)]
mod breaker_parity_tests;
#[cfg(test)]
mod cards_tests;
#[cfg(test)]
mod config_parity_tests;
#[cfg(test)]
mod hedge_tests;
#[cfg(test)]
mod hooks_tests;
#[cfg(test)]
mod locked_tests;
#[cfg(test)]
mod node_tests;
#[cfg(test)]
mod open_refusal_tests;
#[cfg(test)]
mod round2_tests;
#[cfg(test)]
mod wave1_tests;
