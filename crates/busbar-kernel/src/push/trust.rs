// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A queued push's pinned roots (plane tag `PUSH_TRUST`): the operator CA a plane names for one delivery.
//!
//! The plane never holds the CA. Its settings carry the PEM at a D_TRUST_PATH position, which core's binder
//! replaced with `{"$trust": n}`; the plane states `n` in the PUSH tail. Core resolves it here, against the
//! instance that stated it, when the push is queued, and the queue keeps the resolved roots beside the row, so a
//! later delivery never re-reads a handle a reload may have renumbered. A delivery with pinned roots trusts ONLY
//! them, never the public roots beside them (owner ruling, PUSH-CORE); one without trusts the public roots.

use std::sync::Arc;

use busbar_plugin_sdk::host_side::caller::Caller;
use busbar_plugin_sdk::plane::tag as plane;
use busbar_plugin_sdk::records::{Records, Reply, U32Rec, Writer};
use busbar_ports::binder::{ConfigBinder, TrustAnchor};

use crate::plugin_records::RecordsDenied;

/// `recs` (one PUSH tail as the plane wrote it) without its `PUSH_TRUST` record, and the CA that record names,
/// resolved for the instance `who` stated it under. `Reply` wipes its buffer on drop (the tail may carry the
/// caller's credential header).
///
/// # Errors
/// [`RecordsDenied::Invalid`]: malformed records, a `PUSH_TRUST` before `PUSH_URL` or twice, or a handle the
/// instance's bound settings do not hold. Nothing is queued then: a push never falls back to the public roots
/// when the CA it named is not there.
pub fn pinned(
    binder: &dyn ConfigBinder,
    who: &Caller<'_>,
    recs: &[u8],
) -> Result<(Reply, Option<Arc<TrustAnchor>>), RecordsDenied> {
    use busbar_plugin_sdk::host_side::codec::plane::push::{trust_steps, TrustStep};
    let mut kept = Reply::new();
    let mut anchor = None;
    // The tail is read by the sdk (`trust_steps`); core resolves the handle and keeps the rest.
    trust_steps(recs, || RecordsDenied::Invalid, &mut |step| match step {
        TrustStep::Trust(handle) => {
            anchor = Some(
                binder
                    .trust(who.instance, handle)
                    .ok_or(RecordsDenied::Invalid)?,
            );
            Ok(())
        }
        TrustStep::Keep(rec) => kept
            .put(rec.tag, rec.body)
            .map_err(|_| RecordsDenied::TooLarge),
    })?;
    Ok((kept, anchor))
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "trust_tests.rs"]
mod tests;
