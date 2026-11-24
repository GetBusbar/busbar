// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane vocabulary core keeps: refusal, route, audit, record, claim and cancel numbers and their pure readers.
//!
//! These names are core's own. Until the old plugin interface is deleted they are still defined inside `abi/`;
//! this module is their one path for every caller, and their definitions move here when `abi/` goes
//! (`K0-HOMES.md`). Nothing here is part of the plugin interface.

pub use crate::abi::plane::check::{check_tail, raw_affix_matches};
pub use crate::abi::plane::{
    cancel_bills_reported_units, class_of, CollectionMode, RecordCollection, RefusalClass,
    RefusalCode, CANCEL_ABORTED, CANCEL_FAILED, CANCEL_OK_PARTIAL, CHAIN_DIGESTS_SCOPE,
    CHAIN_LENGTH_PREFIXED, CHAIN_PIPE_SEPARATED, CLAIM_EXACT, CLAIM_PATTERN, TAIL_FALLBACK,
    TAIL_PROBES, TAIL_REFUSED_PIECE,
};
