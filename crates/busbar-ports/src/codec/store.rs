// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Store request encoders and answer decoders (IF §8.8). The records are written and read by the SDK
//! (`busbar_plugin_sdk::host_side::codec::store`), which knows bytes and plain values; this file maps the
//! persistence types onto them and what the SDK read back onto the persistence types. Each decoder is a thin
//! call over a function of `Records`, so the grammar is testable without a driver.

use busbar_contract::persistence::{
    self as owned, control, BackendInfo, ClockObservation, CommitKey, DatasetId, Decision,
    Durability, ExpectedValue, Mutation, Page, Predicate, PreparedCandidate, Read, ReadResult,
    Scan,
};
use busbar_contract::plugin::KernelSeal;
use busbar_contract::Secret;
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::codec::store::{self as sdk, Condition, Observed};
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::kinds::store::store as wire;
use busbar_plugin_sdk::records::{Full, RecErr, Records, Writer};

fn time(guard: Option<owned::TimeGuard>) -> Option<sdk::TimeGuard> {
    guard.map(|guard| sdk::TimeGuard {
        not_before: guard.not_before,
        before: guard.before,
    })
}

pub fn encode_read(w: &mut impl Writer, r: &Read) -> Result<(), Full> {
    sdk::encode_read(
        w,
        r.dataset.0,
        time(r.time),
        r.addresses
            .iter()
            .map(|address| (address.namespace, address.key.as_slice())),
    )
}

fn scan_request(s: &Scan) -> sdk::ScanRequest<'_> {
    sdk::ScanRequest {
        dataset: s.dataset.0,
        namespace: s.namespace.0,
        prefix: &s.prefix,
        after: s.after.as_deref(),
        generation: s.generation,
        allow_change: s.allow_change,
        max_items: s.max_items,
        max_bytes: s.max_bytes,
    }
}

pub fn encode_scan(w: &mut impl Writer, s: &Scan) -> Result<(), Full> {
    sdk::encode_scan(w, &scan_request(s))
}

/// One FENCE or PREDICATE as the SDK writes it.
fn condition<'a>(p: &'a Predicate, seal: &(dyn KernelSeal + Send + Sync)) -> Condition<'a> {
    Condition {
        namespace: p.address.namespace,
        key: p.address.key.as_slice(),
        expected: match &p.expected {
            ExpectedValue::Absent => None,
            ExpectedValue::Exact(value) => Some(value.expose(seal).as_slice()),
        },
    }
}

/// One MUTATION as the SDK writes it.
fn mutation<'a>(m: &'a Mutation, seal: &(dyn KernelSeal + Send + Sync)) -> sdk::Mutation<'a> {
    match m {
        Mutation::Put { address, value } => sdk::Mutation::Put {
            namespace: address.namespace,
            key: address.key.as_slice(),
            value: value.expose(seal).as_slice(),
        },
        Mutation::Delete(address) => sdk::Mutation::Delete {
            namespace: address.namespace,
            key: address.key.as_slice(),
        },
        Mutation::DeleteRange {
            namespace,
            prefix,
            exact_key_length,
        } => sdk::Mutation::DeleteRange {
            namespace: namespace.0,
            prefix: prefix.as_slice(),
            exact_key_length: *exact_key_length,
        },
    }
}

/// Round 30: CAND_HEAD carries `key`'s slot and seq; the FENCE records are `control::fences(c)` (N9).
pub fn encode_candidate(
    w: &mut impl Writer,
    c: &PreparedCandidate,
    key: &CommitKey,
    seal: &(dyn KernelSeal + Send + Sync),
) -> Result<(), Full> {
    let candidate = c.candidate();
    let (slot, seq) = key.wire();
    let head = sdk::CandidateHead {
        id: wire::AttemptId {
            dataset: candidate.id.dataset.0,
            writer: candidate.id.writer,
            operation: candidate.id.operation,
            writer_epoch: candidate.id.writer_epoch,
            execution_epoch: candidate.id.execution_epoch,
        },
        codec: candidate.codec,
        slot,
        seq,
        time: time(candidate.time),
    };
    let fences = control::fences(c);
    sdk::encode_candidate(
        w,
        &head,
        fences.iter().map(|fence| condition(fence, seal)),
        candidate
            .predicates
            .iter()
            .map(|predicate| condition(predicate, seal)),
        candidate.mutations.iter().map(|m| mutation(m, seal)),
        candidate.result.expose(seal),
    )
}

/// The `clock` request: the dataset's 16 bytes, as they are (ABI-MIN3-INTERFACE §8.8 "Authoritative UTC for
/// `dataset` (16 bytes). Answer: CLOCK."). CLOCK is the answer's record only; a request in a CLOCK record is
/// refused by every MIN-3 store ("a dataset is 16 bytes").
pub fn encode_dataset(w: &mut HostOut, d: &DatasetId) -> Result<(), Full> {
    sdk::encode_dataset(w, &d.0)
}

pub fn decode_read(a: &Answer<'_>, n: usize) -> Result<ReadResult, RecErr> {
    read_values(a.records(), n)
}

/// A `scan` answer: the page, or SCAN_STALE (the continued scan's generation changed).
pub enum ScanOutcome {
    Page(Page),
    Stale,
}

/// Rows carry no namespace on the wire: the L3 adapter passes the request's namespace, and SCAN_STALE (the
/// continued scan's generation changed) is an outcome, not a malformed answer.
pub fn decode_scan(a: &Answer<'_>, request: &Scan) -> Result<ScanOutcome, RecErr> {
    scan_outcome(a.records(), request)
}

/// A COMMITTED answer: a decision about the candidate, or the store's capacity refusal.
pub enum CommitVerdict {
    /// Codes 1..=6: the store evaluated the candidate.
    Decided(Decision),
    /// Code 7: the store rolled back because its database is at capacity; nothing committed. It is a
    /// refusal, never a success and never a stale slot.
    CapacityRefused {
        /// The clock authority the store named; the host admits the refusal only from its own.
        authority: [u8; 16],
    },
}

/// Round 30: COMMITTED code 1..=6 -> `Decision::{Applied, ConditionConflict, TimeGuardFailed{observed_at},
/// OpIdConflict, Fenced, Stale}` (f6e2cf05d7 persistence.rs:442-459); core supplies Applied's result from its own
/// candidate (N5); code 0 or ≥ 7 is RecErr::Size. Code 7 is not a decision: use `decode_commit_verdict`.
pub fn decode_decision(a: &Answer<'_>) -> Result<Decision, RecErr> {
    decision(a.records())
}

/// COMMITTED code 1..=7: the decision, or `CapacityRefused` for code 7; any other code is RecErr::Size.
pub fn decode_commit_verdict(a: &Answer<'_>) -> Result<CommitVerdict, RecErr> {
    commit_verdict(a.records())
}

pub fn decode_clock(a: &Answer<'_>) -> Result<ClockObservation, RecErr> {
    clock(a.records())
}

/// Round 6: the `info` answer (exactly one INFO) as the kernel's BackendInfo; an unknown DUR_* is RecErr::Size.
pub fn decode_info(a: &Answer<'_>) -> Result<BackendInfo, RecErr> {
    info(a.records())
}

fn observation(observed: Observed) -> ClockObservation {
    ClockObservation {
        authority: observed.authority,
        unix_seconds: observed.unix_seconds,
    }
}

fn read_values(recs: Records<'_>, n: usize) -> Result<ReadResult, RecErr> {
    Ok(match sdk::read_values(recs, n)? {
        sdk::ReadOut::Values {
            observed_at,
            values,
        } => ReadResult::Values {
            observed_at: observation(observed_at),
            values: values
                .into_iter()
                .map(|value| value.map(|value| Secret::new(value.into_vec())))
                .collect(),
        },
        sdk::ReadOut::TimeGuardFailed { observed_at } => ReadResult::TimeGuardFailed {
            observed_at: observation(observed_at),
        },
    })
}

fn scan_outcome(recs: Records<'_>, request: &Scan) -> Result<ScanOutcome, RecErr> {
    Ok(match sdk::scan_outcome(recs, &scan_request(request))? {
        sdk::ScanOut::Stale => ScanOutcome::Stale,
        sdk::ScanOut::Page {
            generation,
            rows,
            next,
        } => ScanOutcome::Page(Page {
            generation,
            rows: rows
                .into_iter()
                .map(|(key, value)| {
                    (
                        owned::Address {
                            namespace: request.namespace.0,
                            key,
                        },
                        Secret::new(value.into_vec()),
                    )
                })
                .collect(),
            next,
        }),
    })
}

fn commit_verdict(recs: Records<'_>) -> Result<CommitVerdict, RecErr> {
    Ok(CommitVerdict::Decided(match sdk::commit_verdict(recs)? {
        sdk::Verdict::Applied => Decision::Applied(Secret::default()),
        sdk::Verdict::ConditionConflict => Decision::ConditionConflict,
        sdk::Verdict::TimeGuardFailed { observed_at } => Decision::TimeGuardFailed {
            observed_at: observation(observed_at),
        },
        sdk::Verdict::OpIdConflict => Decision::OpIdConflict,
        sdk::Verdict::Fenced => Decision::Fenced,
        sdk::Verdict::Stale => Decision::Stale,
        sdk::Verdict::CapacityRefused { authority } => {
            return Ok(CommitVerdict::CapacityRefused { authority })
        }
    }))
}

fn decision(recs: Records<'_>) -> Result<Decision, RecErr> {
    match commit_verdict(recs)? {
        CommitVerdict::Decided(decision) => Ok(decision),
        CommitVerdict::CapacityRefused { .. } => Err(RecErr::Size),
    }
}

fn clock(recs: Records<'_>) -> Result<ClockObservation, RecErr> {
    sdk::clock(recs).map(observation)
}

fn info(recs: Records<'_>) -> Result<BackendInfo, RecErr> {
    let info = sdk::info(recs)?;
    Ok(BackendInfo {
        dataset: DatasetId(info.dataset),
        atomic_domain: info.atomic_domain,
        clock_authority: info.clock_authority,
        physical_version: info.physical_version,
        durability: match info.durability {
            sdk::Durability::Ephemeral => Durability::Ephemeral,
            sdk::Durability::Local => Durability::Local,
            sdk::Durability::Quorum => Durability::Quorum,
        },
    })
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
