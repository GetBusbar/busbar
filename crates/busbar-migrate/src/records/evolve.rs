// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RECORD-FORMAT CHAIN (MIGRATE-ON-BOOT §6a, §A6a; AGREED 268; #319 r4 §7). Core's native
//! records carry one version, the kernel manifest's format. Any change to a record's layout or
//! payload codec after a release bumps [`RECORD_FORMAT`] and ships its step here.
//!
//! 1.6.0 is the first release with native records (VERSIONS-ARE-155-PLUS-ONE: a number 1.5.5 did
//! not carry starts at 1), so it has ONE record format, 1, and NO step: 1.5.5 data enters by import
//! (R0, [`super::run`], writes format 1 directly). The development builds' formats 1 and 2 and
//! their 1 -> 2 step are gone with the manifest namespace they lived in: the kernel refuses such a
//! store at boot (`busbar_contract::persistence::witness::RETIRED_FORMAT_NAMESPACE`).
//!
//! The seam stays for the next release's first step: it runs under the manifest's `migrating_to`
//! tail and a cursor record beside the manifest, opened by the kernel's admission atomically with
//! a dataset epoch advance and a fresh migration owner (r4 §6), and ends with one final
//! publication (the owner's `finalize`, applied through [`published`]). Nothing serves while the
//! tail is nonzero (r4 §5), and the operational full-fleet stop keeps every reader away (r4 §3).

use busbar_contract::persistence::NamespaceId;

use super::{Candidate, Committed, RecordStore, Refusal, StoreFail};

/// The record format this busbar reads and writes (the kernel manifest's).
pub const RECORD_FORMAT: u32 = 1;

/// Whether this busbar has a step from format `from` (admission's Older/Migrating test): none in
/// 1.6.0, the first release with native records.
#[must_use]
pub fn has_step(_from: u32) -> bool {
    false
}

/// The cursor record's key, beside the manifest.
pub const CURSOR_KEY: &[u8] = b"step";

/// The kernel manifest, as the seam reads it: where it lives, its bytes and its two numbers.
pub struct Manifest<'a> {
    /// Its namespace.
    pub ns: NamespaceId,
    /// Its key.
    pub key: &'a [u8],
    /// Its bytes as read.
    pub bytes: &'a [u8],
    /// The format its rows are at.
    pub format: u32,
    /// The format a step under way converts them to (0 = none).
    pub migrating_to: u32,
}

/// The cursor the step from `from` starts at: what the kernel's opening writes for it
/// (#319 r4 §6). `None`: no step reads any format in 1.6.0.
#[must_use]
pub fn initial_cursor(_from: u32) -> Option<Vec<u8>> {
    None
}

fn newer() -> Refusal {
    Refusal::Newer(
        "a newer busbar wrote or began migrating this store's records; run that version".to_owned(),
    )
}

/// The record-format step's last commit. The migration owner publishes it.
#[derive(Debug)]
pub struct Publication {
    /// The step's completion: exact on the manifest and the cursor, the cursor deleted, its
    /// evidence.
    pub candidate: Candidate,
    /// The format the manifest is published at, with a zero tail.
    pub format: u32,
    /// The rows the step converted.
    pub rows: u64,
}

/// How the owner's final publication ended, read exactly as the step read it.
///
/// # Errors
/// The store's failure (the outcome is then unknown; the next boot reinspects), or the
/// publication losing its predicates or being refused.
pub fn published(outcome: Result<Committed, StoreFail>, rows: u64) -> Result<u64, Refusal> {
    settle(outcome?, "the record-format publication")?;
    Ok(rows)
}

/// Run the step from the manifest's format. `Ok(None)` for a current manifest (no read made).
/// 1.6.0 has no step, so every other manifest is refused before any read or write.
///
/// # Errors
/// NEWER for a format or tail above [`RECORD_FORMAT`]; UNSUPPORTED for any other format (no step
/// reads it).
#[cold]
#[inline(never)]
pub fn evolve(
    _store: &dyn RecordStore,
    manifest: &Manifest<'_>,
) -> Result<Option<Publication>, Refusal> {
    let (format, tail) = (manifest.format, manifest.migrating_to);
    if format == RECORD_FORMAT && tail == 0 {
        return Ok(None);
    }
    if format > RECORD_FORMAT || tail > RECORD_FORMAT {
        return Err(newer());
    }
    Err(Refusal::Unsupported(format!(
        "these records are at format {format}, which this busbar does not convert; upgrade \
         through the release that last read this store first"
    )))
}

/// An outcome that must have applied: a lost predicate or a fence is VERIFY (another owner, or the
/// manifest moved), a refusal is STORE; nothing of the commit was written either way.
fn settle(outcome: Committed, what: &str) -> Result<(), Refusal> {
    match outcome {
        Committed::Applied => Ok(()),
        lost => Err(unapplied(lost, what)),
    }
}

/// The refusal for an outcome that applied nothing.
fn unapplied(outcome: Committed, what: &str) -> Refusal {
    match outcome {
        Committed::Conflict => Refusal::Verify(format!(
            "{what} lost its predicates (another owner, or the manifest moved); nothing of it was \
             written"
        )),
        other => other.unapplied(what),
    }
}
