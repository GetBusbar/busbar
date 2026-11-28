// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the store kind's records (see [`super`]): the request records core sends (read, scan,
//! candidate, clock) and the answer readers (read, scan, commit, clock, info). Every request is a records buffer in
//! the layout of `kinds::store::store`; every answer is read from the records of an OK `Answer`. What a reader
//! returns is plain: core maps it onto the persistence types and decides what it means.

use zeroize::Zeroize;

use crate::host_side::answer::Answer;
use crate::host_side::out_bufs::HostOut;
use crate::kinds::store::store as wire;
use crate::records::{Full, Pod, Rec, RecErr, Records, Writer, tag};

/// An optional UTC interval: `not_before` inclusive, `before` exclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeGuard {
    pub not_before: Option<u64>,
    pub before: Option<u64>,
}

/// The wire guard of an optional UTC interval; zero = unguarded.
fn guard(time: Option<TimeGuard>) -> wire::TimeGuard {
    let time = time.unwrap_or(TimeGuard {
        not_before: None,
        before: None,
    });
    wire::TimeGuard {
        flags: if time.not_before.is_some() {
            wire::TIME_NOT_BEFORE
        } else {
            0
        } | if time.before.is_some() {
            wire::TIME_BEFORE
        } else {
            0
        },
        _r: 0,
        not_before: time.not_before.unwrap_or(0),
        before: time.before.unwrap_or(0),
    }
}

fn len32(bytes: &[u8]) -> Result<u32, Full> {
    u32::try_from(bytes.len()).map_err(|_| Full)
}

/// Write head, key and value directly into one atomic record.
fn keyed(
    w: &mut impl Writer,
    record: u16,
    head: &impl Pod,
    key: &[u8],
    value: &[u8],
) -> Result<(), Full> {
    w.put_parts(record, &[head.as_bytes(), key, value])
}

/// A `read` request: READ_HEAD, then one ADDRESS per `(namespace, key)`.
pub fn encode_read<'a>(
    w: &mut impl Writer,
    dataset: [u8; 16],
    time: Option<TimeGuard>,
    addresses: impl IntoIterator<Item = ([u8; 16], &'a [u8])>,
) -> Result<(), Full> {
    let head = wire::ReadHead {
        dataset,
        guard: guard(time),
    };
    w.put_pod(wire::tag::READ_HEAD, &head)?;
    for (namespace, key) in addresses {
        let rec = wire::AddressRec { namespace };
        w.put_pod_tail(wire::tag::ADDRESS, &rec, key)?;
    }
    Ok(())
}

/// A `scan` request, and what a `scan` answer is judged against.
#[derive(Clone, Copy, Debug)]
pub struct ScanRequest<'a> {
    pub dataset: [u8; 16],
    pub namespace: [u8; 16],
    pub prefix: &'a [u8],
    pub after: Option<&'a [u8]>,
    pub generation: Option<u64>,
    pub allow_change: bool,
    pub max_items: usize,
    pub max_bytes: usize,
}

pub fn encode_scan(w: &mut impl Writer, s: &ScanRequest<'_>) -> Result<(), Full> {
    let flags = if s.after.is_some() {
        wire::SCAN_FLAG_AFTER
    } else {
        0
    } | if s.generation.is_some() {
        wire::SCAN_FLAG_GENERATION
    } else {
        0
    } | if s.allow_change {
        wire::SCAN_FLAG_ALLOW_CHANGE
    } else {
        0
    };
    let head = wire::ScanHead {
        dataset: s.dataset,
        namespace: s.namespace,
        flags,
        max_rows: u32::try_from(s.max_items).unwrap_or(u32::MAX),
        generation: s.generation.unwrap_or(0),
        max_bytes: u64::try_from(s.max_bytes).unwrap_or(u64::MAX),
    };
    w.put_pod(wire::tag::SCAN_HEAD, &head)?;
    w.put(wire::tag::SCAN_PREFIX, s.prefix)?;
    if let Some(after) = s.after {
        w.put(wire::tag::SCAN_AFTER, after)?;
    }
    Ok(())
}

/// One FENCE or PREDICATE: the address and what must be there (`expected` None = absent).
#[derive(Clone, Copy, Debug)]
pub struct Condition<'a> {
    pub namespace: [u8; 16],
    pub key: &'a [u8],
    pub expected: Option<&'a [u8]>,
}

/// One MUTATION; a DeleteRange carries its prefix as the key and its length in `exact_length`.
#[derive(Clone, Copy, Debug)]
pub enum Mutation<'a> {
    Put {
        namespace: [u8; 16],
        key: &'a [u8],
        value: &'a [u8],
    },
    Delete {
        namespace: [u8; 16],
        key: &'a [u8],
    },
    DeleteRange {
        namespace: [u8; 16],
        prefix: &'a [u8],
        exact_key_length: u64,
    },
}

/// The head of a `commit` request: the attempt, its candidate codec, the slot and sequence, the time guard.
#[derive(Clone, Copy, Debug)]
pub struct CandidateHead {
    pub id: wire::AttemptId,
    pub codec: u32,
    pub slot: u32,
    pub seq: u64,
    pub time: Option<TimeGuard>,
}

/// One FENCE or PREDICATE record.
fn condition(w: &mut impl Writer, record: u16, c: &Condition<'_>) -> Result<(), Full> {
    let none: &[u8] = &[];
    let (kind, expected): (u32, &[u8]) = match c.expected {
        None => (wire::PREDICATE_ABSENT, none),
        Some(value) => (wire::PREDICATE_EXACT, value),
    };
    let head = wire::PredicateRec {
        namespace: c.namespace,
        tag: kind,
        key_len: len32(c.key)?,
    };
    keyed(w, record, &head, c.key, expected)
}

/// One MUTATION record.
fn mutation(w: &mut impl Writer, m: &Mutation<'_>) -> Result<(), Full> {
    let none: &[u8] = &[];
    let (kind, namespace, key, value, exact_length): (u32, [u8; 16], &[u8], &[u8], u64) = match *m {
        Mutation::Put {
            namespace,
            key,
            value,
        } => (wire::MUTATION_PUT, namespace, key, value, 0),
        Mutation::Delete { namespace, key } => (wire::MUTATION_DELETE, namespace, key, none, 0),
        Mutation::DeleteRange {
            namespace,
            prefix,
            exact_key_length,
        } => (
            wire::MUTATION_DELETE_RANGE,
            namespace,
            prefix,
            none,
            exact_key_length,
        ),
    };
    let head = wire::MutationRec {
        namespace,
        tag: kind,
        key_len: len32(key)?,
        exact_length,
    };
    keyed(w, wire::tag::MUTATION, &head, key, value)
}

/// Round 30: a `commit` request: CAND_HEAD (the slot and seq), the FENCE records, the PREDICATE records, the
/// MUTATION records, then the RESULT.
pub fn encode_candidate<'a>(
    w: &mut impl Writer,
    head: &CandidateHead,
    fences: impl IntoIterator<Item = Condition<'a>>,
    predicates: impl IntoIterator<Item = Condition<'a>>,
    mutations: impl IntoIterator<Item = Mutation<'a>>,
    result: &[u8],
) -> Result<(), Full> {
    let head = wire::CandHead {
        id: head.id,
        codec: head.codec,
        slot: head.slot,
        seq: head.seq,
        guard: guard(head.time),
    };
    w.put_pod(wire::tag::CAND_HEAD, &head)?;
    for fence in fences {
        condition(w, wire::tag::FENCE, &fence)?;
    }
    for predicate in predicates {
        condition(w, wire::tag::PREDICATE, &predicate)?;
    }
    for m in mutations {
        mutation(w, &m)?;
    }
    w.put(wire::tag::RESULT, result)
}

/// The `clock` request: the dataset's 16 bytes, as they are (ABI-MIN3-INTERFACE §8.8 "Authoritative UTC for
/// `dataset` (16 bytes). Answer: CLOCK."). CLOCK is the answer's record only; a request in a CLOCK record is
/// refused by every MIN-3 store ("a dataset is 16 bytes").
pub fn encode_dataset(w: &mut HostOut, dataset: &[u8; 16]) -> Result<(), Full> {
    w.put_bytes(dataset)
}

/// Bytes a store answered that may be a secret: wiped when dropped, so an answer refused half way leaves nothing.
/// [`Wiping::into_vec`] hands the bytes on without a copy.
pub struct Wiping(Vec<u8>);

impl Wiping {
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, moved out (nothing is left to wipe here).
    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for Wiping {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A store-authoritative observation: the authority's identity (never all zero) and its UTC seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    pub authority: [u8; 16],
    pub unix_seconds: u64,
}

/// A `read` answer: the values in request order (None = absent), or the failed time guard.
pub enum ReadOut {
    Values {
        observed_at: Observed,
        values: Vec<Option<Wiping>>,
    },
    TimeGuardFailed {
        observed_at: Observed,
    },
}

/// A `scan` answer: the page (rows are key and value), or SCAN_STALE (the continued scan's generation changed).
pub enum ScanOut {
    Page {
        generation: u64,
        rows: Vec<(Vec<u8>, Wiping)>,
        next: Option<Vec<u8>>,
    },
    Stale,
}

/// A COMMITTED answer: codes 1..=6 the store's decision, code 7 its capacity refusal.
pub enum Verdict {
    Applied,
    ConditionConflict,
    TimeGuardFailed {
        observed_at: Observed,
    },
    OpIdConflict,
    Fenced,
    Stale,
    /// Code 7: the store rolled back because its database is at capacity; nothing committed. `authority` is the
    /// clock authority the store named.
    CapacityRefused {
        authority: [u8; 16],
    },
}

/// The effective acknowledgement guarantee of an `info` answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    Ephemeral,
    Local,
    Quorum,
}

/// The `info` answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub dataset: [u8; 16],
    pub atomic_domain: [u8; 16],
    pub clock_authority: [u8; 16],
    pub physical_version: u32,
    pub durability: Durability,
}

pub fn decode_read(a: &Answer<'_>, n: usize) -> Result<ReadOut, RecErr> {
    read_values(a.records(), n)
}

/// Rows carry no namespace on the wire, and SCAN_STALE (the continued scan's generation changed) is an outcome, not
/// a malformed answer.
pub fn decode_scan(a: &Answer<'_>, request: &ScanRequest<'_>) -> Result<ScanOut, RecErr> {
    scan_outcome(a.records(), request)
}

/// COMMITTED code 1..=7: the decision, or `CapacityRefused` for code 7; any other code is RecErr::Size.
pub fn decode_commit_verdict(a: &Answer<'_>) -> Result<Verdict, RecErr> {
    commit_verdict(a.records())
}

pub fn decode_clock(a: &Answer<'_>) -> Result<Observed, RecErr> {
    clock(a.records())
}

/// Round 6: the `info` answer (exactly one INFO); an unknown DUR_* is RecErr::Size.
pub fn decode_info(a: &Answer<'_>) -> Result<Info, RecErr> {
    info(a.records())
}

/// The next record, skipping the generic `METRIC` records any answer may carry (`decode_metrics` reads them).
fn next<'a>(recs: &mut Records<'a>) -> Result<Option<Rec<'a>>, RecErr> {
    loop {
        match recs.next_rec().transpose()? {
            Some(rec) if matches!(rec.tag, tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD) => {}
            other => return Ok(other),
        }
    }
}

/// The next record, which must carry `want`.
fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>, RecErr> {
    let rec = next(recs)?.ok_or(RecErr::Truncated)?;
    if rec.tag == want {
        Ok(rec)
    } else {
        Err(RecErr::Unknown(rec.tag))
    }
}

/// Nothing may follow.
fn end(recs: &mut Records<'_>) -> Result<(), RecErr> {
    match next(recs)? {
        None => Ok(()),
        Some(rec) => Err(RecErr::Unknown(rec.tag)),
    }
}

/// A store-authoritative observation: its authority identity is registered, so never all zero.
fn observed(authority: [u8; 16], unix_seconds: u64) -> Result<Observed, RecErr> {
    if authority == [0; 16] {
        return Err(RecErr::Size);
    }
    Ok(Observed {
        authority,
        unix_seconds,
    })
}

fn reserved(r: u32) -> Result<(), RecErr> {
    if r == 0 {
        Ok(())
    } else {
        Err(RecErr::Reserved)
    }
}

pub fn read_values(mut recs: Records<'_>, n: usize) -> Result<ReadOut, RecErr> {
    let done = one(&mut recs, wire::tag::READ_DONE)?.pod::<wire::ReadDone>()?;
    reserved(done._r)?;
    let observed_at = observed(done.authority, done.observed_at)?;
    match done.code {
        wire::READ_VALUES => {
            let mut values = Vec::new();
            for _ in 0..n {
                let rec = one(&mut recs, wire::tag::VALUE)?;
                let (head, tail) = rec.pod_tail::<wire::ValueRec>()?;
                reserved(head._r)?;
                values.push(match head.found {
                    0 if tail.is_empty() => None,
                    1 => Some(Wiping(tail.to_vec())),
                    _ => return Err(RecErr::Size),
                });
            }
            end(&mut recs)?;
            Ok(ReadOut::Values {
                observed_at,
                values,
            })
        }
        wire::READ_TIME_GUARD_FAILED => {
            end(&mut recs)?;
            Ok(ReadOut::TimeGuardFailed { observed_at })
        }
        _ => Err(RecErr::Size),
    }
}

pub fn scan_outcome(mut recs: Records<'_>, request: &ScanRequest<'_>) -> Result<ScanOut, RecErr> {
    let done = one(&mut recs, wire::tag::SCAN_DONE)?.pod::<wire::ScanDone>()?;
    match done.code {
        wire::SCAN_STALE => {
            end(&mut recs)?;
            return Ok(ScanOut::Stale);
        }
        wire::SCAN_PAGE => {}
        _ => return Err(RecErr::Size),
    }
    if done.continuation != wire::SCAN_EXHAUSTED && done.continuation != wire::SCAN_CONTINUE {
        return Err(RecErr::Size);
    }
    if !request.allow_change && request.generation.is_some_and(|n| n != done.generation) {
        return Err(RecErr::Size);
    }
    // Match the limit actually sent on the wire, including saturation for unlimited callers.
    let max_rows = request.max_items.min(u32::MAX as usize);
    let mut payload_bytes = 0usize;
    let mut rows: Vec<(Vec<u8>, Wiping)> = Vec::new();
    let mut next_key = None;
    while let Some(rec) = next(&mut recs)? {
        match rec.tag {
            wire::tag::ROW => {
                let (head, tail) = rec.pod_tail::<wire::RowRec>()?;
                reserved(head._r)?;
                let key_len = usize::try_from(head.key_len).map_err(|_| RecErr::Size)?;
                let (key, value) = tail.split_at_checked(key_len).ok_or(RecErr::Size)?;
                payload_bytes = payload_bytes.checked_add(tail.len()).ok_or(RecErr::Size)?;
                if rows.len() >= max_rows
                    || payload_bytes > request.max_bytes
                    || !key.starts_with(request.prefix)
                    || request.after.is_some_and(|after| key <= after)
                {
                    return Err(RecErr::Size);
                }
                if rows.last().is_some_and(|(last, _)| last.as_slice() >= key) {
                    return Err(RecErr::Size);
                }
                rows.push((key.to_vec(), Wiping(value.to_vec())));
            }
            wire::tag::NEXT => {
                next_key = Some(rec.body);
                end(&mut recs)?;
                break;
            }
            other => return Err(RecErr::Unknown(other)),
        }
    }
    let following = if done.continuation == wire::SCAN_CONTINUE {
        let named = next_key.ok_or(RecErr::Truncated)?;
        let (last, _) = rows
            .last()
            .filter(|(last, _)| last.as_slice() == named)
            .ok_or(RecErr::Size)?;
        // Only copy the already bounded row key after validating the borrowed cursor.
        Some(last.clone())
    } else if next_key.is_some() {
        return Err(RecErr::Size);
    } else {
        None
    };
    Ok(ScanOut::Page {
        generation: done.generation,
        rows,
        next: following,
    })
}

pub fn commit_verdict(mut recs: Records<'_>) -> Result<Verdict, RecErr> {
    let done = one(&mut recs, wire::tag::COMMITTED)?.pod::<wire::Committed>()?;
    end(&mut recs)?;
    reserved(done._r)?;
    let observed_at = observed(done.authority, done.observed_at)?;
    Ok(match done.code {
        wire::COMMIT_APPLIED => Verdict::Applied,
        wire::COMMIT_CONDITION_CONFLICT => Verdict::ConditionConflict,
        wire::COMMIT_TIME_GUARD_FAILED => Verdict::TimeGuardFailed { observed_at },
        wire::COMMIT_OPID_CONFLICT => Verdict::OpIdConflict,
        wire::COMMIT_FENCED => Verdict::Fenced,
        wire::COMMIT_STALE => Verdict::Stale,
        wire::COMMIT_CAPACITY_REFUSED => Verdict::CapacityRefused {
            authority: done.authority,
        },
        _ => return Err(RecErr::Size),
    })
}

pub fn clock(mut recs: Records<'_>) -> Result<Observed, RecErr> {
    let rec = one(&mut recs, wire::tag::CLOCK)?.pod::<wire::ClockRec>()?;
    end(&mut recs)?;
    observed(rec.authority, rec.observed_at)
}

pub fn info(mut recs: Records<'_>) -> Result<Info, RecErr> {
    let rec = one(&mut recs, wire::tag::INFO)?.pod::<wire::InfoRec>()?;
    end(&mut recs)?;
    let durability = match rec.durability {
        wire::DUR_EPHEMERAL => Durability::Ephemeral,
        wire::DUR_LOCAL => Durability::Local,
        wire::DUR_QUORUM => Durability::Quorum,
        _ => return Err(RecErr::Size),
    };
    Ok(Info {
        dataset: rec.dataset,
        atomic_domain: rec.atomic_domain,
        clock_authority: rec.clock_authority,
        physical_version: rec.physical_version,
        durability,
    })
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;

/// A COMMIT Need's ops (IF §6.3), in order, handed to `f`: no REC_CALLER (a Need is never caller-scoped), a REC_DEL
/// `_r` of 0, predicates only before the first write, at least one op. `f` may refuse (its slots are full); any
/// refusal is `Err`, the host's NeedErr::Invalid. Answers how many ops were handed over.
pub fn read_need_commit<'o>(
    recs: Records<'o>,
    f: &mut dyn FnMut(super::plane::walk::CommitOpRead<'o>) -> Result<(), ()>,
) -> Result<usize, crate::host_side::codec::Invalid> {
    use super::plane::walk::CommitOpRead as Op;
    use crate::records::{RecDelRec, RecPredRec, RecPutRec, commit, tag as g};
    let split = |tail: &'o [u8], key_len: u32| -> Result<(&'o [u8], &'o [u8]), ()> {
        let at = usize::try_from(key_len).map_err(|_| ())?;
        tail.split_at_checked(at).ok_or(())
    };
    let mut n = 0;
    let mut mutating = false;
    for rec in recs {
        let rec = rec.map_err(|_| crate::host_side::codec::Invalid)?;
        let op = match rec.tag {
            g::REC_PRED if !mutating => {
                let (head, tail) = rec
                    .pod_tail::<RecPredRec>()
                    .map_err(|_| crate::host_side::codec::Invalid)?;
                let (key, value) = split(tail, head.key_len)?;
                if head.flags & commit::REC_CALLER != 0 {
                    return Err(crate::host_side::codec::Invalid);
                }
                match head.flags & commit::PRED_MASK {
                    commit::PRED_ABSENT if value.is_empty() => Op::Absent { key, caller: false },
                    commit::PRED_PRESENT if value.is_empty() => Op::Present { key, caller: false },
                    commit::PRED_EQUALS => Op::Equals {
                        key,
                        value,
                        caller: false,
                    },
                    _ => return Err(crate::host_side::codec::Invalid),
                }
            }
            g::REC_PUT => {
                mutating = true;
                let (head, tail) = rec
                    .pod_tail::<RecPutRec>()
                    .map_err(|_| crate::host_side::codec::Invalid)?;
                let (key, value) = split(tail, head.key_len)?;
                if head.flags & commit::REC_CALLER != 0 {
                    return Err(crate::host_side::codec::Invalid);
                }
                Op::Put {
                    key,
                    value,
                    ttl_s: head.ttl_s,
                    caller: false,
                }
            }
            g::REC_DEL => {
                mutating = true;
                let (head, key) = rec
                    .pod_tail::<RecDelRec>()
                    .map_err(|_| crate::host_side::codec::Invalid)?;
                if head.flags & commit::REC_CALLER != 0 || head._r != 0 {
                    return Err(crate::host_side::codec::Invalid);
                }
                Op::Del { key, caller: false }
            }
            _ => return Err(crate::host_side::codec::Invalid),
        };
        f(op)?;
        n += 1;
    }
    if n == 0 {
        return Err(crate::host_side::codec::Invalid);
    }
    Ok(n)
}
