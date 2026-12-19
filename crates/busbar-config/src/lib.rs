// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3: config text to a validated value, and every mutation (budget 7,000). RC3-DESIGN §1.1 lists its modules; each arrives with the milestone that proves it (§4.1).

#![forbid(unsafe_code)]

/// Emits each method as written, one line each (plain accessors and builders kept on one line).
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

pub use auth::{Binding, Ceiling, Chains, Delegated, Member, Minting, Provisioning, CALLER_GRANT};
pub use exports::{ExportConfig, ExportDest};
pub use hooks::{hook_of, HookChildDispatch, HookDef, HookGrant, HookOnError, HookStage};
pub use launch::TlsRefs;
pub use load::{load, load_as, locate, Key, Provider, SecretInstanceConfig, Settled, Source};
pub use money::{
    parse_frozen_groups, parse_limit_groups, Group, Limit, Metric, Per, Priced, RateCard,
};
pub use planes::{Approval, Breaker, Entry, Plane, StdioCommand, Walks, BREAKER, FAILOVER};
pub use rules::unmappable;

#[cfg(test)]
mod cards_tests;
#[cfg(test)]
mod locked_tests;
#[cfg(test)]
mod node_tests;
#[cfg(test)]
mod open_refusal_tests;
#[cfg(test)]
mod round2_tests;
