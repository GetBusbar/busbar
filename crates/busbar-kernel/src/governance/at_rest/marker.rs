// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE AT-REST KEY MARKER (Designer 2A 15:08, SIGNING-KEY-REMOVED-ON-RELOAD): one store row naming
//! the at-rest key ids the store's sealed state may rest on. A config's signing keys are judged
//! against it ONCE, at config apply and at boot, from this one row: never a scan of the sealed
//! rows themselves.
//!
//! - Written BEFORE sealing starts under a key: each time a signing key is to be installed as the
//!   at-rest key on a node with a store (from then on any owner may seal under it), the marker
//!   first names it and the previous key, and a write that fails refuses the apply or the boot
//!   (Designer 2A-sec 22:02 P1); then the keys are installed and re-wrapped. An apply names them
//!   as its build's last fallible step, and a boot that fails before it installs them restores
//!   what the marker named (Designer 2A-sec 22:17 c1): a key a failed build never installed is
//!   not left named. An apply whose built candidate is not published restores it at its config
//!   transaction's one exit (Designer 2A-sec 22:34 g2). A re-wrap pass that completed drops the previous key the config names and
//!   adds the current one; ids its keys do not open stay named (it re-sealed nothing under them).
//!   Otherwise the current key and the previous key are added to what it already names (a pending
//!   pass names its previous key again, Designer 2A-sec 21:45 F2). A pass completes only when
//!   EVERY owner of sealed state answered with nothing left on the previous key (Designer 2A-sec-A 16:17 B1, asked of the owners): the
//!   identity credential rows; the deployment keyset row (`busbar.keyset.v1`), which is the seal
//!   of the audit chain's live key certificate (the certificate is signed by keys derived from that
//!   keyset); and the issuer's kept signing key (`IssuerSeam::rewrap`).
//! - A config is admitted only when every id the row names is opened by its keys: the signing
//!   key's own, or the previous key (the first of `auth.signing_keys_verify_only`). Removing the
//!   signing key, or replacing it without naming the old one as previous, is refused with
//!   BUSBAR-8040 and the running keys stay as they are.
//! - Audit cursors are not state: they never write or block on this row.

use std::sync::Arc;

use busbar_contract::Secret;

use crate::persistence::boot_identity::{error, BootRecords};
use crate::persistence::facade::CoreStore;
use crate::persistence::scoped::{Expected, Mutation, Predicate};

/// The marker's schema.
pub const AT_REST_KID_SCHEMA: &str = "busbar.at_rest_kid.v1";
const KIDS_KEY: &[u8] = b"kids";
/// The marker's record that plain is refused ([`AtRestMarker::refuse_plain`]).
const PLAIN_REFUSED_KEY: &[u8] = b"plain_refused";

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

/// Whether a reload's candidate keys differ from the at-rest keys the node holds (Designer 2A-sec-A
/// 16:17 P4): only then is the marker read and judged.
#[must_use]
pub fn changes_key(
    held: Option<&super::AtRestKeys>,
    candidate: Option<&crate::governance::SigningKeys>,
) -> bool {
    let candidate = config_kids(candidate);
    let held = held
        .into_iter()
        .flat_map(|keys| std::iter::once(keys.kid()).chain(keys.previous_kid()));
    !held.eq(candidate.iter().map(String::as_str))
}

/// The one judgement: a config holding the at-rest ids `held` is admitted over a store whose
/// marker names `marked` exactly when it opens every one of them. The refusal text is fixed core
/// text (no key, no id).
pub fn judge(marked: &[String], held: &[String]) -> Result<(), String> {
    if marked.iter().all(|kid| held.contains(kid)) {
        return Ok(());
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "config apply and boot only (judged once per apply, never per request): one fixed refusal text"
        )
    )]
    Err(REFUSAL.to_owned())
}

/// The refusal (BUSBAR-8040 `signing-key-in-use`) and its remedy.
pub const REFUSAL: &str = "BUSBAR-8040 signing-key-in-use: this configuration removes \
     auth.signing_key, or replaces it without naming the old key as previous, while the store \
     records that the key in use was installed for sealing (state may rest under the at-rest key \
     derived from it); it is refused and the running keys are unchanged. Rotate instead: set the \
     new key as auth.signing_key with the old key first in auth.signing_keys_verify_only, apply it \
     so the sealed state is re-sealed under the new key, then remove the old key";

/// The log line of a completed rotation ([`AtRestMarker::keep`] answered `true`): what the
/// documented rotation waits for before it removes the previous key. Fixed text, no key, no id.
pub const ROTATION_COMPLETE: &str = "auth.signing_key rotation complete: every state the store \
     kept sealed under the previous key is re-sealed under the current one; the previous key may \
     now be removed from auth.signing_keys_verify_only";

fn encode(kids: &[String]) -> Vec<u8> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "config apply and boot only (never per request): the row names at most the signing key and the previous key ids per rotation"
        )
    )]
    kids.join(",").into_bytes()
}

fn decode(bytes: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "the at-rest key marker is malformed")?;
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "config apply and boot only (never per request): decodes the one marker row, which names the at-rest key ids of the configured rotations"
        )
    )]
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

    /// Whether a keyed node's boot re-seal pass ever completed over this store ([`Self::refuse_plain`]):
    /// then every later boot refuses a `v1:plain:` row from its start and never re-seals it
    /// (SA-16, F3 SECAUDIT U1). Its own key in the marker's schema, beside the ids. A record that is
    /// not the 8-byte time [`Self::refuse_plain`] writes is an error: the caller fails closed.
    pub async fn plain_refused(&self) -> Result<bool, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        let held = self
            .records
            .records
            .get(AT_REST_KID_SCHEMA, PLAIN_REFUSED_KEY);
        match held.await.map_err(error)? {
            Some(value) if value.expose(&crate::seal::lend()).len() != 8 => {
                Err("the at-rest marker's plain refusal record is malformed".into())
            }
            held => Ok(held.is_some()),
        }
    }

    /// Record, once for the store, that a keyed boot pass completed at `since` (unix seconds, big
    /// endian): written only where absent, so the first node's record stands and a later one's
    /// write is a no-op. Never removed. An error is the caller's to report; it retries at its next boot.
    pub async fn refuse_plain(&self, since: u64) -> Result<(), String> {
        #[cfg(any(test, feature = "test-support"))]
        if fault::REFUSE_WRITES.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("the at-rest marker write was refused (test fault)".into());
        }
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        let predicate = Predicate {
            schema: AT_REST_KID_SCHEMA.into(),
            key: Vec::from(PLAIN_REFUSED_KEY),
            expected: Expected::Absent,
        };
        let put = Mutation::Put {
            schema: AT_REST_KID_SCHEMA.into(),
            key: Vec::from(PLAIN_REFUSED_KEY),
            value: Secret::new(Vec::from(since.to_be_bytes())),
        };
        self.records
            .decide(vec![predicate], vec![put])
            .await
            .map(drop)
    }

    /// Admit `keys` (the candidate config's resolved signing keys) over this store: one read of the
    /// marker and [`judge`]. A refusal is logged as BUSBAR-8040 and audited once naming `principal`,
    /// who tried (Designer 2A 15:08 binding 5), and is the error the apply (or the boot) answers with.
    pub async fn admit(
        &self,
        keys: Option<&crate::governance::SigningKeys>,
        principal: &str,
    ) -> Result<(), String> {
        self.admit_into(keys, principal, ring_sink).await
    }

    /// [`Self::admit`], its refusal row handed to `sink` (the audit ring in production; a test
    /// passes its own).
    pub(crate) async fn admit_into(
        &self,
        keys: Option<&crate::governance::SigningKeys>,
        principal: &str,
        sink: RefusalSink,
    ) -> Result<(), String> {
        let marked = self.marked().await?;
        let refusal = match judge(&marked, &config_kids(keys)) {
            Ok(()) => return Ok(()),
            Err(refusal) => refusal,
        };
        refused(sink, keys.is_none(), principal);
        Err(refusal)
    }

    /// Name the keys whose at-rest ids are `kids` (`config_kids`: the signing key's, then the
    /// previous key's) BEFORE they are installed for sealing (Designer 2A-sec 22:02 P1): the new
    /// key and the previous one are added to what the marker names (as a pending pass adds them),
    /// so nothing is ever sealed under a key the marker does not name. An error is the refusal the
    /// apply or the boot answers with: the keys are then not installed. The re-seal pass and the
    /// completed [`Self::keep`] follow the install as before. Nothing is written when the marker
    /// already names the current key (Designer 2A-sec 22:17 (b)).
    ///
    /// `Some` when this call wrote the marker: what it named before and after, for
    /// [`Self::unname`] should the build fail before the keys are installed (Designer 2A-sec 22:17
    /// c1).
    pub async fn name_before_sealing(&self, kids: &[String]) -> Result<Option<Named>, String> {
        let Some((current, previous)) = kids.split_first() else {
            return Ok(None);
        };
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        loop {
            let (held, marked) = self.read().await?;
            // No write when the current key is already named (Designer 2A-sec 22:17 (b)): the
            // previous key is not named again, so a completed rotation is not reported again.
            if marked.contains(current) {
                return Ok(None);
            }
            let mut next = marked.clone();
            for kid in std::iter::once(current).chain(previous.first()) {
                if !next.contains(kid) {
                    next.push(kid.clone());
                }
            }
            let before = held.is_some().then_some(marked);
            if self.put(held, Some(next.as_slice())).await? {
                return Ok(Some(Named {
                    before,
                    after: next,
                }));
            }
        }
    }

    /// A build that named its keys ([`Self::name_before_sealing`]) and then failed before they
    /// were installed for sealing restores what the marker named before (Designer 2A-sec 22:17
    /// c1), so the unchanged running config is not refused at its next boot. Only while the
    /// marker still names exactly what that call wrote: a later write (a re-seal pass, another
    /// node's naming) is left as it is. `true` when it restored.
    pub async fn unname(&self, named: Named) -> Result<bool, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        loop {
            let (held, marked) = self.read().await?;
            if held.is_none() || marked != named.after {
                return Ok(false);
            }
            if self.put(held, named.before.as_deref()).await? {
                return Ok(true);
            }
        }
    }

    /// One compare-and-set write of the marker row over `held` (what [`Self::read`] answered):
    /// `next` the ids it names, `None` removes the row. `false` when the row moved since `held`.
    async fn put(
        &self,
        held: Option<Secret<Vec<u8>>>,
        next: Option<&[String]>,
    ) -> Result<bool, String> {
        #[cfg(any(test, feature = "test-support"))]
        if fault::REFUSE_WRITES.load(std::sync::atomic::Ordering::SeqCst) {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "config apply and boot only (never per request): one fixed key per marker write"
                )
            )]
            return Err("the at-rest key marker write was refused (test fault)".to_owned());
        }
        let expected = held.map_or(Expected::Absent, Expected::Exact);
        let mutation = match next {
            Some(next) => Mutation::Put {
                schema: AT_REST_KID_SCHEMA.into(),
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "config apply and boot only (never per request): one fixed key per marker write"
                    )
                )]
                key: KIDS_KEY.to_vec(),
                value: Secret::new(encode(next)),
            },
            None => Mutation::Delete {
                schema: AT_REST_KID_SCHEMA.into(),
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "config apply and boot only (never per request): one fixed key per marker write"
                    )
                )]
                key: KIDS_KEY.to_vec(),
            },
        };
        self.records
            .decide(
                vec![Predicate {
                    schema: AT_REST_KID_SCHEMA.into(),
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "config apply and boot only (never per request): one fixed key per marker write"
                        )
                    )]
                    key: KIDS_KEY.to_vec(),
                    expected,
                }],
                vec![mutation],
            )
            .await
    }

    /// Record that sealing runs under `current` (the at-rest id of the signing key just installed):
    /// `previous` is the id of the previous key the config names (the first verify-only key).
    /// After a `completed` re-wrap the marker drops `previous` and names `current`; an id neither
    /// key opens stays named, since this pass re-sealed nothing under it (another node's rows may
    /// rest on it). Else `current` AND `previous` are added to it: a pass still pending names its
    /// previous key again even when another node's completed pass had dropped it, since a late
    /// node may have sealed a row under it since, and this pass found one it could not re-seal
    /// (Designer 2A-sec 21:45 F2); removing that key stays refused until a pass completes.
    /// `true` when this call dropped a key from the marker: the rotation to `current` is complete
    /// and the previous key may now be removed (the log line the rotation procedure waits for,
    /// Designer 2A-sec-A 16:17 B2).
    pub async fn keep(
        &self,
        current: &str,
        previous: Option<&str>,
        completed: bool,
    ) -> Result<bool, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        loop {
            let (held, marked) = self.read().await?;
            let next = if completed {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "config apply and boot only (never per request): the marker's id list plus at most the current and previous key ids"
                    )
                )]
                let mut next: Vec<String> = marked
                    .iter()
                    .filter(|kid| Some(kid.as_str()) != previous)
                    .cloned()
                    .collect();
                if !next.iter().any(|named| named == current) {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "config apply and boot only (never per request): the marker's id list plus at most the current and previous key ids"
                        )
                    )]
                    next.push(current.to_owned());
                }
                next
            } else {
                let mut next = marked.clone();
                for kid in std::iter::once(current).chain(previous) {
                    if !next.iter().any(|named| named == kid) {
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_methods,
                                reason = "config apply and boot only (never per request): the marker's id list plus at most the current and previous key ids"
                            )
                        )]
                        next.push(kid.to_owned());
                    }
                }
                next
            };
            if held.is_some() && next == marked {
                return Ok(false);
            }
            if self.put(held, Some(next.as_slice())).await? {
                return Ok(marked.iter().any(|kid| !next.contains(kid)));
            }
        }
    }
}

/// What one [`AtRestMarker::name_before_sealing`] wrote (Designer 2A-sec 22:17 c1): the ids the
/// marker named before it (`None`: there was no marker row) and the ids it named after.
#[derive(Debug)]
pub struct Named {
    before: Option<Vec<String>>,
    after: Vec<String>,
}

/// A failing marker store, for tests (Designer 2A-sec 22:02 P1): while [`fault::REFUSE_WRITES`]
/// is set every marker write is refused before it reaches the store; reads still answer. It is
/// process-global (nextest runs each test in its own process); a test that sets it clears it.
#[cfg(any(test, feature = "test-support"))]
pub mod fault {
    /// Refuse every marker write while set.
    pub static REFUSE_WRITES: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// While set, a configuration build fails right after its governance step (after a reload
    /// judged, and a boot named, the signing keys), as any later step of the build may fail
    /// (Designer 2A-sec 22:17 c1).
    pub static FAIL_BUILD_AFTER_GOVERNANCE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
}

/// Where a refusal's one audit row goes: `(resource, principal)`, the action being [`REFUSED_ACTION`].
pub(crate) type RefusalSink = fn(&str, &str);

/// The production sink: the audit ring.
fn ring_sink(resource: &str, principal: &str) {
    crate::audit_ring::AUDIT.record_by(
        REFUSED_ACTION,
        resource,
        crate::audit_ring::OUTCOME_REJECTED,
        principal,
    );
}

/// The refusal's log line and its one audit row.
fn refused(sink: RefusalSink, removed: bool, principal: &str) {
    let change = if removed { "removed" } else { "replaced" };
    crate::diagnostics::diag_error!(
        crate::diagnostics::SIGNING_KEY_IN_USE,
        change,
        "{}",
        REFUSAL
    );
    sink(change, principal);
}

/// The audit action of a refused signing-key change.
pub const REFUSED_ACTION: &str = "config.signing_key_refused";

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "marker_tests.rs"]
mod tests;
