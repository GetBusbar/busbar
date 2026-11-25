// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RECORD-FORMAT STEP (MIGRATE-ON-BOOT §6a, §A6a; AGREED 268; #319 r4 §7). Core's native
//! records carry one version, the kernel manifest's format. Any change to a record's layout or
//! payload codec bumps [`RECORD_FORMAT`] and ships its step here. Format 2 accepts existing budget
//! rows as historical totals with an unknown accrual day, so the one step, 1 -> 2, rewrites no row:
//! it advances the manifest only. R0 ([`super::run`]) writes the current format directly.
//!
//! The step runs under the manifest's `migrating_to` tail and a cursor record beside the manifest:
//! - the opening (manifest (1, 0) -> (1, 2), the step's initial cursor), which is the kernel's
//!   admission's, atomically with a dataset epoch advance and a fresh migration owner (r4 §6);
//! - one zero-payload completion, the final publication (the owner's `finalize`, applied through
//!   [`published`]): (2, 0) under a fresh registrar and an advanced dataset epoch, the cursor
//!   deleted, carrying its RECORDS_EVOLVED.
//!
//! Nothing serves while the tail is nonzero (r4 §5), and the operational full-fleet stop keeps
//! every reader away (r4 §3).

use busbar_contract::persistence::cells::{self, Cell};
use busbar_contract::persistence::NamespaceId;
use busbar_contract::secure::SecureVec;

use super::{Audit, Candidate, Committed, RecordStore, Refusal, StoreFail};

/// The record format this busbar reads and writes (the kernel manifest's).
pub const RECORD_FORMAT: u32 = 2;

/// The one format a step reads (1 -> [`RECORD_FORMAT`]).
const FROM: u32 = RECORD_FORMAT - 1;

/// Whether this busbar has a step from format `from` (admission's Older/Migrating test).
#[must_use]
pub fn has_step(from: u32) -> bool {
    from == FROM
}

/// The cursor record's key, beside the manifest.
pub const CURSOR_KEY: &[u8] = b"step";

/// The cursor codec's version (r4 §7.3).
const CURSOR_VERSION: i64 = 1;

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

fn malformed() -> Refusal {
    Refusal::Verify("the record-format step's cursor is malformed".to_owned())
}

/// The step's cursor: it names no namespace, so it is the canonical empty-step cursor
/// `[Int(1), Int(0), Int(0), Blob(""), Blob("")]` (r4 §7.3).
fn cursor() -> Vec<u8> {
    cells::value(&[
        Cell::Int(CURSOR_VERSION),
        Cell::Int(0),
        Cell::Int(0),
        Cell::Blob(&[]),
        Cell::Blob(&[]),
    ])
}

/// The step's cursor exactly as [`cursor`] writes it; anything else (the prototype three-cell
/// cursor, another version, a namespace position or counts) is VERIFY.
fn check_cursor(bytes: &[u8]) -> Result<(), Refusal> {
    let decoded = cells::decode(bytes).map_err(|_| malformed())?;
    let [Cell::Int(CURSOR_VERSION), Cell::Int(0), Cell::Int(0), Cell::Blob(last), Cell::Blob(counts)] =
        decoded.as_slice()
    else {
        return Err(malformed());
    };
    if !last.is_empty() || !counts.is_empty() {
        return Err(malformed());
    }
    Ok(())
}

/// The cursor the step from `from` starts at: what the kernel's opening writes for it
/// (#319 r4 §6). `None` when no step reads `from`.
#[must_use]
pub fn initial_cursor(from: u32) -> Option<Vec<u8>> {
    (from == FROM).then(cursor)
}

fn newer() -> Refusal {
    Refusal::Newer(
        "a newer busbar wrote or began migrating this store's records; run that version".to_owned(),
    )
}

/// The record-format step's last commit. The migration owner publishes it.
#[derive(Debug)]
pub struct Publication {
    /// The step's zero-payload completion: exact on the manifest and the cursor, the cursor
    /// deleted, its evidence.
    pub candidate: Candidate,
    /// The format the manifest is published at, with a zero tail.
    pub format: u32,
    /// The rows the step converted (none: it is manifest-only).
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

/// Run the 1 -> 2 step from the manifest's format. `Ok(None)` for a current manifest (no read
/// made); otherwise its zero-payload completion, to be published by the migration owner. The
/// kernel's admission opened the step (or claimed it from a stalled owner) before this runs: the
/// manifest's tail is nonzero and `store` commits under the migration owner.
///
/// # Errors
/// NEWER for a format or tail above [`RECORD_FORMAT`]; UNSUPPORTED for a format no step reads;
/// VERIFY when the step was not opened or the cursor is missing or malformed; STORE when the store
/// refuses the read.
#[cold]
#[inline(never)]
pub fn evolve(
    store: &dyn RecordStore,
    manifest: &Manifest<'_>,
) -> Result<Option<Publication>, Refusal> {
    let (format, tail) = (manifest.format, manifest.migrating_to);
    if format == RECORD_FORMAT && tail == 0 {
        return Ok(None);
    }
    if format > RECORD_FORMAT || tail > RECORD_FORMAT {
        return Err(newer());
    }
    let unsupported = |f: u32| {
        Refusal::Unsupported(format!(
            "these records are at format {f}, which this busbar does not convert; upgrade \
             through the release that last read this store first"
        ))
    };
    if format < FROM {
        return Err(unsupported(format));
    }
    if tail == 0 {
        return Err(Refusal::Verify(format!(
            "the records are at format {format} and no step is open: the store's admission opens \
             it (advancing the dataset epoch) before conversion; nothing was written"
        )));
    }
    if format != FROM || tail != format + 1 {
        return Err(unsupported(format));
    }
    let found = store.read(manifest.ns, CURSOR_KEY)?.ok_or_else(|| {
        Refusal::Verify(format!(
            "the records are migrating from format {format} but the step's cursor is missing"
        ))
    })?;
    check_cursor(&found)?;
    // The step's one zero-payload completion, with its evidence: the kernel adds the fresh
    // registrar, the dataset epoch and the Current manifest to it, in one transaction (r4 §9).
    let mut c = Candidate::default();
    c.exact.push((
        manifest.ns,
        manifest.key.to_vec(),
        SecureVec::from(manifest.bytes.to_vec()),
    ));
    c.exact.push((manifest.ns, CURSOR_KEY.to_vec(), found));
    c.audit.push(Audit::RecordsEvolved {
        from: format,
        to: format + 1,
        rows: 0,
    });
    c.delete.push((manifest.ns, CURSOR_KEY.to_vec()));
    Ok(Some(Publication {
        candidate: c,
        format: RECORD_FORMAT,
        rows: 0,
    }))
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
