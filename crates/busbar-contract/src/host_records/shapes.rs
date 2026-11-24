// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-facing re-exports of the conditional record types in the
//! [plane SDK](crate::abi::sdk::plane::conditional).
//!
//! The host and plane plugins share these public types. Changes to their definitions also affect
//! the plugin interface.

pub use crate::abi::sdk::plane::conditional::{
    ChainMutation, ConditionalCandidate, ConditionalFailure, ConditionalResult, RecordMutation,
    RecordPredicate,
};
