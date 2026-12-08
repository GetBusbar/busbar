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
    .map_err(|_| NeedErr::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::records::{tag, RecDelRec, Reply, Writer as _};

    /// The nested records of a COMMIT of `n` REC_DEL operations.
    fn dels(n: usize) -> Vec<u8> {
        let mut r = Reply::new();
        for i in 0..n {
            let key = u32::try_from(i).expect("fits").to_le_bytes();
            r.put_pod_tail(tag::REC_DEL, &RecDelRec { flags: 0, _r: 0 }, &key)
                .expect("one REC_DEL");
        }
        r.as_bytes().to_vec()
    }

    /// LIM-MAX_OPS (connector need::commit::MAX_OPS): a COMMIT of exactly MAX_OPS operations decodes
    /// into the fixed slots.
    #[test]
    fn lim_max_ops_at_limit_accepted() {
        let bytes = dels(MAX_OPS);
        let mut ops = [EMPTY; MAX_OPS];
        assert_eq!(decode(Records::new(&bytes), &mut ops).ok(), Some(MAX_OPS));
    }

    /// LIM-MAX_OPS (connector need::commit::MAX_OPS): a COMMIT of MAX_OPS + 1 operations is refused
    /// `Invalid`.
    #[test]
    fn lim_max_ops_over_limit_refused() {
        let bytes = dels(MAX_OPS + 1);
        let mut ops = [EMPTY; MAX_OPS];
        assert_eq!(
            decode(Records::new(&bytes), &mut ops).err(),
            Some(NeedErr::Invalid)
        );
    }
}
