// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RECORD COMMIT decode (IF 12.5): the nested `REC_PRED*`, then `REC_PUT*`/`REC_DEL*`, into a stack
//! array of at most `commit::MAX_OPS` operations, no heap. The driver has already bounded the
//! count; this re-checks it, since a handler never trusts a caller's framing.
//!
//! A plugin Need never carries `REC_CALLER` (a caller-bound record is plane-only, and a plugin has
//! no request subject), so the flag is `Invalid` here.

use busbar_kernel::plugin_records::CommitOp;
use busbar_plugin_sdk::host_side::needs::NeedErr;
use busbar_plugin_sdk::records::{commit, Records};

/// The most operations one commit carries.
pub const MAX_OPS: usize = commit::MAX_OPS as usize;

/// The empty slot the stack array starts from.
pub const EMPTY: CommitOp<'static> = CommitOp::Del {
    key: &[],
    caller: false,
};

/// Decode `recs` into `ops` and return how many were written.
///
/// # Errors
/// `Invalid` for an unknown tag, a bad size, a key longer than its record, a predicate kind
/// outside `PRED_*`, `REC_CALLER`, a predicate after a mutation, no operation at all, or more than
/// `MAX_OPS`.
pub fn decode<'a>(recs: Records<'a>, ops: &mut [CommitOp<'a>; MAX_OPS]) -> Result<usize, NeedErr> {
    use busbar_plugin_sdk::host_side::codec::plane::walk::CommitOpRead as R;
    // The ops are read by the sdk (`read_need_commit`); core keeps them in its fixed slots.
    let mut n = 0;
    busbar_plugin_sdk::host_side::codec::store::read_need_commit(recs, &mut |op| {
        let slot = ops.get_mut(n).ok_or(())?;
        *slot = match op {
            R::Absent { key, caller } => CommitOp::Absent { key, caller },
            R::Present { key, caller } => CommitOp::Present { key, caller },
            R::Equals { key, value, caller } => CommitOp::Equals { key, value, caller },
            R::Put {
                key,
                value,
                ttl_s,
                caller,
            } => CommitOp::Put {
                key,
                value,
                ttl_s,
                caller,
            },
            R::Del { key, caller } => CommitOp::Del { key, caller },
        };
        n += 1;
        Ok(())
    })
    .map_err(|()| NeedErr::Invalid)
}
