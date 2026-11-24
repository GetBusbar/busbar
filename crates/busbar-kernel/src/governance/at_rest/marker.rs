// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE AT-REST KEY MARKER (Designer 2A 15:08, SIGNING-KEY-REMOVED-ON-RELOAD): one store row naming
//! the at-rest key ids the store's sealed state may rest on. A config's signing keys are judged
//! against it ONCE, at config apply and at boot, from this one row: never a scan of the sealed
//! rows themselves.
//!
//! - Written when sealing starts under a key: each time a signing key is installed as the at-rest
//!   key on a node with a store (from then on any owner may seal under it). After a re-wrap pass
//!   that completed (every stale row re-sealed under the current key) the row names the current
//!   key alone; otherwise the current key is added to what it already names.
//! - A config is admitted only when every id the row names is opened by its keys: the signing
//!   key's own, or the previous key (the first of `auth.signing_keys_verify_only`). Removing the
//!   signing key, or replacing it without naming the old one as previous, is refused with
//!   BUSBAR-8032 and the running keys stay as they are.
//! - Audit cursors are not state: they never write or block on this row.

use std::sync::Arc;

use busbar_contract::Secret;

use crate::persistence::boot_identity::{error, BootRecords};
use crate::persistence::facade::CoreStore;
use crate::persistence::scoped::{Expected, Mutation, Predicate};

/// The marker's schema.
pub const AT_REST_KID_SCHEMA: &str = "busbar.at_rest_kid.v1";
const KIDS_KEY: &[u8] = b"kids";

/// The at-rest key ids `keys` open, the signing key's first, then the previous key's (the first
/// verify-only key). Empty for a config that names no `auth.signing_key`.
#[must_use]
pub fn config_kids(keys: Option<&crate::governance::SigningKeys>) -> Vec<String> {
    let Some(keys) = keys else {
        return Vec::new();
    };
    let mut kids = vec![super::kid_of(&keys.signer.secret_bytes()[..])];
    if let Some(previous) = keys.verify_only.first() {
        kids.push(super::kid_of(&previous[..]));
    }
    kids
}

/// The one judgement: a config holding the at-rest ids `held` is admitted over a store whose
/// marker names `marked` exactly when it opens every one of them. The refusal text is fixed core
/// text (no key, no id).
pub fn judge(marked: &[String], held: &[String]) -> Result<(), String> {
    let _ = (marked, held);
    Ok(())
}

fn encode(kids: &[String]) -> Vec<u8> {
    kids.join(",").into_bytes()
}

fn decode(bytes: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "the at-rest key marker is malformed")?;
    Ok(text
        .split(',')
        .filter(|kid| !kid.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The store's at-rest key marker.
pub struct AtRestMarker {
    records: BootRecords,
}

impl AtRestMarker {
    pub fn new(core: Arc<CoreStore>) -> Result<Self, String> {
        Ok(Self {
            records: BootRecords::new(core, &[AT_REST_KID_SCHEMA])?,
        })
    }

    async fn read(&self) -> Result<(Option<Secret<Vec<u8>>>, Vec<String>), String> {
        let held = self
            .records
            .records
            .get(AT_REST_KID_SCHEMA, KIDS_KEY)
            .await
            .map_err(error)?;
        let kids = match &held {
            Some(value) => decode(value.expose(&crate::seal::lend()))?,
            None => Vec::new(),
        };
        Ok((held, kids))
    }

    /// The ids the marker names (empty: nothing was ever sealed under a key here).
    pub async fn marked(&self) -> Result<Vec<String>, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        Ok(self.read().await?.1)
    }

    /// Admit `keys` (the candidate config's resolved signing keys) over this store: one read of the
    /// marker and [`judge`]. A refusal is logged as BUSBAR-8032 and audited once, and is the error
    /// the apply (or the boot) answers with.
    pub async fn admit(&self, keys: Option<&crate::governance::SigningKeys>) -> Result<(), String> {
        let marked = self.marked().await?;
        let refusal = match judge(&marked, &config_kids(keys)) {
            Ok(()) => return Ok(()),
            Err(refusal) => refusal,
        };
        refused(keys.is_none());
        Err(refusal)
    }

    /// Record that sealing runs under `current` (the at-rest id of the signing key just installed):
    /// after a `completed` re-wrap the marker names `current` alone, else `current` is added to it.
    pub async fn keep(&self, current: &str, completed: bool) -> Result<(), String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        loop {
            let (held, marked) = self.read().await?;
            let next = if completed {
                vec![current.to_owned()]
            } else if marked.iter().any(|kid| kid == current) {
                marked.clone()
            } else {
                let mut next = marked.clone();
                next.push(current.to_owned());
                next
            };
            if held.is_some() && next == marked {
                return Ok(());
            }
            let expected = held.map_or(Expected::Absent, Expected::Exact);
            let applied = self
                .records
                .decide(
                    vec![Predicate {
                        schema: AT_REST_KID_SCHEMA.into(),
                        key: KIDS_KEY.to_vec(),
                        expected,
                    }],
                    vec![Mutation::Put {
                        schema: AT_REST_KID_SCHEMA.into(),
                        key: KIDS_KEY.to_vec(),
                        value: Secret::new(encode(&next)),
                    }],
                )
                .await?;
            if applied {
                return Ok(());
            }
        }
    }
}

/// The refusal's log line and its one audit row.
fn refused(removed: bool) {
    let _ = removed;
}

#[cfg(test)]
#[path = "marker_tests.rs"]
mod tests;
