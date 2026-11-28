// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side answers and the one METRIC decoder (IF §10.2, §12.17; W1-H1).
//!
//! An `Answer` exists only for a validated terminal answer: `Answer::parse` (and `OwnedAnswer::new`, which
//! keeps the validated layout beside its buffer) walks the records once and refuses anything the generic
//! layer can already judge. OK: a framing error is FAULT BadRecords; FAIL, NEED, NEED_RES, ERROR, the retired
//! 0x000A, a TOKEN anywhere but first in a session opener's answer (`parse_opener`; anywhere at all in any
//! other call's, P079B), a DIRECTORY-only nested tag at top level, an undefined generic tag and
//! any tag above the kind range are FAULT UnknownTag (kind tags 0x0100..=0x4FFF pass to the kind decoder; 0x5000 and up is never used).
//! REFUSED/FAILED: exactly FAIL, at most one ERROR directly after it, then (FAILED only) at most two FACTs with
//! distinct keys in `FAIL_FACT_KEYS`; anything else is FAULT BadRecords. NEED is not an answer
//! (NeedOutsideAsync), FAULT is the shim's caught panic or broken contract (Panic) and any other status is
//! BadStatus.
//!
//! PERF-ANSWER-ONE-WALK: `Answer::deferred` (and `deferred_opener`) judges the status and a REFUSED/FAILED tail
//! as above but leaves an OK answer's per-record check ([`top_level`]) to the kind decoder's own walk, so the
//! records are walked once. Such an answer is an [`Unwalked`], not an `Answer`: it has no `records()`, and its
//! records are reached only by [`Unwalked::walk`], whose decoder applies [`top_level`] to every record; on any
//! refusal of the decoder's the envelope's whole check runs first and its refusal (charged to the instance)
//! outranks, exactly as if the envelope had walked first. Only the plane adapter defers.

use zerocopy::FromBytes;

use crate::fail::{FAIL_FACT_KEYS, FAIL_TEXT_WIRE_MAX, FaultReason};
use crate::host_side::out_bufs::HostOut;
use crate::records::{
    FactRec, FailRec, LedgerRec, MetricObs, RecErr, RecHead, Records, U32Rec, ledger, tag,
};
use crate::types::Status;

/// Where a validated answer's parts lie in its bytes (offsets let an `OwnedAnswer` re-borrow without walking the records again).
#[derive(Clone, Copy, Debug, Default)]
struct Layout {
    /// OK: where the records start (after a leading TOKEN). REFUSED/FAILED: the end (no records).
    at: usize,
    /// REFUSED/FAILED: (code, text start, text length).
    fail: Option<(u32, usize, usize)>,
    error: u32,
    facts: [Option<u64>; 2],
    has_metrics: bool,
    /// Whether any LEDGER or LEDGER_UNREAD record stands in the answer ([`decode_ledger`]).
    has_ledger: bool,
}

/// The bytes one record takes: head, body, zero padding to 8.
fn record_size(body: usize) -> usize {
    size_of::<RecHead>() + body.div_ceil(8) * 8
}

/// Whether a generic tag (below the kind range) may stand at the top level of an OK answer. Kind tags
/// (0x0100..=0x4FFF) are the kind decoder's; FAIL/NEED/NEED_RES/ERROR, 0x000A and the DIRECTORY nested tags
/// never stand there; TOKEN only first (a session opener's).
fn ok_generic(t: u16) -> bool {
    matches!(
        t,
        tag::TEXT
            | tag::FACT
            | tag::FACT_TEXT
            | tag::PAIR
            | tag::INSTANCE
            | tag::CONFIG
            | tag::CORE_CFG
            | tag::H_METHOD..=tag::H_BODY_LEN
            | tag::CONVERSATION
            | tag::D_METHODS..=tag::D_ENDPOINT_PATH
            | tag::D_LEDGER
            | tag::D_LEDGER_SUM
            | tag::ID_SUBJECT..=tag::ID_CLAIM
            | tag::METRIC
            | tag::LEDGER
            | tag::LEDGER_UNREAD
            | tag::REC_PRED..=tag::REC_DEL
            | tag::ENDPOINT
            | tag::BOOT_LINE
            | tag::HEALTH
    )
}

/// Whose answer is validated: a session opener's may lead with the session TOKEN (§6.4 step 7); any other
/// call's (a plain or session call, a session end, an async chain's final answer) names no session, so a
/// TOKEN there is a context the host never handed it (a forged context): FAULT UnknownTag(TOKEN).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Caller {
    Opener,
    Other,
}

/// The envelope's rule for one record of an OK answer, the leading TOKEN of a session opener's answer apart
/// (`records()` never yields that one): a generic tag an OK answer may carry, or a kind tag. A deferred answer's
/// kind decoder applies it to every record it walks.
pub fn top_level(t: u16) -> Result<(), FaultReason> {
    match t {
        // The kind ranges (interface revision D.2): 0x0100..=0x01FF, extended to 0x4FFF. Which of
        // them a kind declares, and which it has retired, is the kind decoder's to judge.
        tag::METRIC | 0x0100..=0x4FFF => Ok(()),
        t if t < 0x0100 && !tag::RETIRED.contains(&t) && ok_generic(t) => Ok(()),
        t => Err(FaultReason::UnknownTag(t)),
    }
}

fn layout_ok(bytes: &[u8], caller: Caller) -> Result<Layout, FaultReason> {
    let mut layout = Layout::default();
    for (i, rec) in Records::new(bytes).enumerate() {
        let rec = rec.map_err(FaultReason::BadRecords)?;
        match rec.tag {
            tag::TOKEN if i == 0 && caller == Caller::Opener => {
                layout.at = record_size(rec.body.len())
            }
            t => {
                top_level(t)?;
                layout.has_metrics |= t == tag::METRIC;
                layout.has_ledger |= matches!(t, tag::LEDGER | tag::LEDGER_UNREAD);
            }
        }
    }
    Ok(layout)
}

fn layout_fail(status: Status, bytes: &[u8]) -> Result<Layout, FaultReason> {
    let failed = status == Status::FAILED;
    let mut recs = Records::new(bytes);
    let Some(first) = recs.next() else {
        return Err(FaultReason::MissingFail);
    };
    let first = first.map_err(FaultReason::BadRecords)?;
    if first.tag != tag::FAIL {
        let fail_later = recs.any(|rec| rec.is_ok_and(|rec| rec.tag == tag::FAIL));
        return Err(if fail_later {
            FaultReason::BadRecords(RecErr::Unknown(first.tag))
        } else {
            FaultReason::MissingFail
        });
    }
    let (head, text) = first
        .pod_tail::<FailRec>()
        .map_err(FaultReason::BadRecords)?;
    if head.status != status.0 {
        return Err(FaultReason::BadStatus(head.status));
    }
    if text.len() > FAIL_TEXT_WIRE_MAX {
        return Err(FaultReason::BadRecords(RecErr::Size));
    }
    core::str::from_utf8(text).map_err(|_| FaultReason::BadRecords(RecErr::Utf8))?;
    let start = text.as_ptr().addr() - bytes.as_ptr().addr();
    let mut layout = Layout {
        at: bytes.len(),
        fail: Some((head.code, start, text.len())),
        error: 0,
        facts: [None; 2],
        has_metrics: false,
        has_ledger: false,
    };
    let mut seen_error = false;
    let mut seen_fact = false;
    for rec in recs {
        let rec = rec.map_err(FaultReason::BadRecords)?;
        let out_of_place = FaultReason::BadRecords(RecErr::Unknown(rec.tag));
        match rec.tag {
            tag::ERROR if !seen_error && !seen_fact => {
                let error = rec.pod::<U32Rec>().map_err(FaultReason::BadRecords)?;
                if error._r != 0 {
                    return Err(FaultReason::BadRecords(RecErr::Reserved));
                }
                layout.error = error.value;
                seen_error = true;
            }
            tag::FACT if failed => {
                let fact = rec.pod::<FactRec>().map_err(FaultReason::BadRecords)?;
                if fact._r != 0 {
                    return Err(FaultReason::BadRecords(RecErr::Reserved));
                }
                let slot = FAIL_FACT_KEYS
                    .iter()
                    .position(|&key| key == fact.key)
                    .and_then(|at| layout.facts.get_mut(at))
                    .ok_or(out_of_place)?;
                if slot.replace(fact.value).is_some() {
                    return Err(out_of_place);
                }
                seen_fact = true;
            }
            _ => return Err(out_of_place),
        }
    }
    Ok(layout)
}

fn layout(status: Status, bytes: &[u8], caller: Caller) -> Result<Layout, FaultReason> {
    match status {
        Status::OK => layout_ok(bytes, caller),
        Status::REFUSED | Status::FAILED => layout_fail(status, bytes),
        Status::NEED => Err(FaultReason::NeedOutsideAsync),
        Status::FAULT => Err(FaultReason::Panic),
        Status(other) => Err(FaultReason::BadStatus(other)),
    }
}

pub struct Answer<'o> {
    pub status: Status,
    recs: Records<'o>,
    fail: Option<(u32, &'o str)>,
    error: u32,
    facts: [Option<u64>; 2],
    has_metrics: bool,
    has_ledger: bool,
}

/// What `Answer::deferred` answers: an answer the envelope judged whole (any status but OK), or an OK answer whose
/// records it left to the kind decoder's one walk.
pub enum DeferredAnswer<'o> {
    Walked(Answer<'o>),
    Unwalked(Unwalked<'o>),
}

/// An OK answer whose records the envelope has not walked (PERF-ANSWER-ONE-WALK). It is not an `Answer`: it has no
/// `records()`. Its records (a session opener's leading TOKEN kept out) are reached only inside [`Unwalked::walk`],
/// which consumes it and answers the envelope's refusal of the whole answer before the decoder's own.
pub struct Unwalked<'o> {
    /// The answer as the plugin wrote it, a leading TOKEN included.
    whole: &'o [u8],
    caller: Caller,
    /// Where the records start: after an opener's leading TOKEN, else 0.
    at: usize,
}

/// Why an [`Unwalked`] answer was refused: `Envelope` is the generic answer check (charged to the instance as the
/// call layer charges it), `Decode` the kind decoder's own refusal of an answer the envelope passes whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Envelope(FaultReason),
    Decode(FaultReason),
}

impl<'o> Unwalked<'o> {
    /// The one walk: `decode` walks the records, applying [`top_level`] to each. On its refusal the envelope's
    /// whole check runs (refusal path only) and its refusal, if any, outranks the decoder's.
    pub fn walk<T>(
        self,
        decode: impl FnOnce(Records<'o>) -> Result<T, FaultReason>,
    ) -> Result<T, Refusal> {
        let recs = Records::new(self.whole.get(self.at..).unwrap_or(&[]));
        match decode(recs) {
            Ok(done) => {
                // Test builds re-walk: a decoder that passed a record the envelope refuses is a bug here.
                debug_assert_eq!(
                    layout_ok(self.whole, self.caller).err(),
                    None,
                    "a deferred answer's decoder passed what the envelope refuses"
                );
                Ok(done)
            }
            Err(decode) => Err(self.refusal(decode)),
        }
    }

    /// The envelope's refusal of this answer, if any: its whole check, run now (a walk; for refusal paths only).
    pub fn envelope_fault(&self) -> Option<FaultReason> {
        layout_ok(self.whole, self.caller).err()
    }

    #[cold]
    fn refusal(&self, decode: FaultReason) -> Refusal {
        match self.envelope_fault() {
            Some(envelope) => Refusal::Envelope(envelope),
            None => Refusal::Decode(decode),
        }
    }
}

impl<'o> Answer<'o> {
    /// Validates a terminal answer (module doc) and borrows it. Every proxy and the driver build answers here.
    /// The answer of a call that opens no session: a TOKEN anywhere, first included, is FAULT UnknownTag (a
    /// forged context, P079B). A session opener's answer is `parse_opener`'s.
    pub fn parse(status: Status, bytes: &'o [u8]) -> Result<Answer<'o>, FaultReason> {
        Ok(Answer::at(
            status,
            bytes,
            layout(status, bytes, Caller::Other)?,
        ))
    }

    /// Validates a session opener's terminal answer (§6.4 step 7): as `parse`, but its OK answer may lead with
    /// the session TOKEN (busbar-ffi's `open_sessionN` reads it; `records()` excludes it).
    pub fn parse_opener(status: Status, bytes: &'o [u8]) -> Result<Answer<'o>, FaultReason> {
        Ok(Answer::at(
            status,
            bytes,
            layout(status, bytes, Caller::Opener)?,
        ))
    }

    /// As `parse`, except that an OK answer's records are not walked here: it is an [`Unwalked`], whose one walk
    /// is the kind decoder's (module doc). Any other status is judged whole, as `parse` judges it.
    pub fn deferred(status: Status, bytes: &'o [u8]) -> Result<DeferredAnswer<'o>, FaultReason> {
        Answer::defer(status, bytes, Caller::Other)
    }

    /// `deferred` for a session opener's answer: a leading session TOKEN is kept out of the walk, as
    /// `parse_opener` keeps it out of `records()`.
    pub fn deferred_opener(
        status: Status,
        bytes: &'o [u8],
    ) -> Result<DeferredAnswer<'o>, FaultReason> {
        Answer::defer(status, bytes, Caller::Opener)
    }

    fn defer(
        status: Status,
        bytes: &'o [u8],
        caller: Caller,
    ) -> Result<DeferredAnswer<'o>, FaultReason> {
        if status != Status::OK {
            let answer = Answer::at(status, bytes, layout(status, bytes, caller)?);
            return Ok(DeferredAnswer::Walked(answer));
        }
        // Only the first record is read: a leading TOKEN of an opener's answer is the session's. A first
        // record that does not frame stays in the walk, which meets it.
        let at = match Records::new(bytes).next() {
            Some(Ok(first)) if first.tag == tag::TOKEN && caller == Caller::Opener => {
                record_size(first.body.len())
            }
            _ => 0,
        };
        Ok(DeferredAnswer::Unwalked(Unwalked {
            whole: bytes,
            caller,
            at,
        }))
    }

    fn at(status: Status, bytes: &'o [u8], layout: Layout) -> Answer<'o> {
        let fail = layout.fail.map(|(code, start, len)| {
            let text = bytes
                .get(start..start + len)
                .and_then(|text| core::str::from_utf8(text).ok())
                .unwrap_or("");
            (code, text)
        });
        Answer {
            status,
            recs: Records::new(bytes.get(layout.at..).unwrap_or(&[])),
            fail,
            error: layout.error,
            facts: layout.facts,
            has_metrics: layout.has_metrics,
            has_ledger: layout.has_ledger,
        }
    }

    /// OK: the answer records, excluding a leading TOKEN record. REFUSED/FAILED: empty (the answer is exactly
    /// one FAIL record, §6.4 step 2; round 21: on FAILED, followed by ≤ 2 FACT records with distinct keys in
    /// `FAIL_FACT_KEYS`, validated when the answer is built; any other record next to FAIL is FAULT BadRecords).
    /// Round 34: the validated tail is FAIL, at most one ERROR directly after it (REFUSED or FAILED), then the
    /// FAILED-only FACTs; a second ERROR or one after a FACT is FAULT BadRecords, and ERROR in an OK or NEED
    /// answer is FAULT UnknownTag (§3).
    pub fn records(&self) -> Records<'o> {
        self.recs
    }
    /// Round 21: a fact a FAILED answer carried after FAIL (`FACT_RETRY_AFTER_S`, `FACT_BACKEND_STATUS`); None
    /// for OK, REFUSED, or when absent. Read by the one `PortError::Failed` builder every adapter uses.
    pub fn fail_fact(&self, key: u32) -> Option<u64> {
        let at = FAIL_FACT_KEYS.iter().position(|&known| known == key)?;
        self.facts.get(at).copied().flatten()
    }
    /// Round 34: the ERROR number a REFUSED or FAILED answer carried after FAIL, as the raw `u32` it arrived as
    /// (0 = none, also for OK). Never narrowed here: the shared `PortError`/`OpenError` builder resolves it
    /// through the image's `ErrorBook` (§11.2), which treats anything above 9999 as not declared.
    pub fn fail_error(&self) -> u32 {
        self.error
    }
    /// (code, text) for REFUSED or FAILED. The text is re-validated as UTF-8 and is **not cut** by the host
    /// (round 15: it is ≤ `FAIL_TEXT_WIRE_MAX`, the shim's wire bound). It is the plugin's raw text: adapters pass
    /// it through `scrub::fail_text` (§12.16: scrub, mask a trailing partial needle, then cut to 512) before it
    /// becomes a `PortError` text, a log line or an audit field; no core path cuts it before that call.
    pub fn fail(&self) -> Option<(u32, &'o str)> {
        self.fail
    }
    // W1-H1: `pub(crate) fn session_token(&self) -> Option<Token>` (IF §10.2: the session token a session
    // opener answered with, bit 63 checked; read only by the §10.4 session-handle constructor) is not written:
    // busbar-ffi's `Instance::open_sessionN` reads the leading session TOKEN itself and hands back the `Session`
    // (UNSAFE-MIN §2.2), and a crate-private fn with no caller is dead code. `parse_opener` already accepts a
    // leading TOKEN and keeps it out of `records()`.
    pub fn is_ok(&self) -> bool {
        self.status == Status::OK
    }
}

/// An async answer: owns its pooled buffer.
pub struct OwnedAnswer {
    status: Status,
    buf: HostOut,
    layout: Layout,
}
impl OwnedAnswer {
    /// Validates the terminal answer in `buf` (as `Answer::parse`: an async chain opens no session, so a TOKEN
    /// in its final answer is FAULT UnknownTag) and keeps it; on a FAULT the buffer drops (zeroed, released).
    pub fn new(status: Status, buf: HostOut) -> Result<OwnedAnswer, FaultReason> {
        let layout = layout(status, buf.bytes(), Caller::Other)?;
        Ok(OwnedAnswer {
            status,
            buf,
            layout,
        })
    }
    pub fn answer(&self) -> Answer<'_> {
        Answer::at(self.status, self.buf.bytes(), self.layout)
    }
}

/// One decoded METRIC observation of an answer (§3 `MetricObs` plus its PAIR* label values, keys as declared).
/// W1-H1 freezes the shape the W0 stub left open (with K8's recorder as its one consumer): the Pod fields as
/// they arrived (K8 drops undeclared ids and non-finite values, §3) and the label values, already checked.
#[derive(Clone, Copy)]
pub struct MetricObsIn<'a> {
    pub id: u32,
    pub op: u32,
    pub value: f64,
    labels: Records<'a>,
}
impl<'a> MetricObsIn<'a> {
    /// The label values, in declared-key order (each a nested PAIR with an empty name and a UTF-8 value).
    pub fn labels(&self) -> impl Iterator<Item = &'a str> + 'a {
        self.labels
            .filter_map(Result::ok)
            .filter_map(|rec| rec.pair().ok())
            .filter_map(|(_, value)| core::str::from_utf8(value).ok())
    }
}

/// One METRIC body, checked: Pod `MetricObs`, then only nested PAIRs with an empty name and a UTF-8 value.
pub fn decode_metric(body: &[u8]) -> Result<MetricObsIn<'_>, RecErr> {
    let (obs, tail) = MetricObs::read_from_prefix(body).map_err(|_| RecErr::Size)?;
    let labels = Records::new(tail);
    for rec in labels {
        let rec = rec?;
        if rec.tag != tag::PAIR {
            return Err(RecErr::Unknown(rec.tag));
        }
        let (name, value) = rec.pair()?;
        if !name.is_empty() {
            return Err(RecErr::Reserved);
        }
        core::str::from_utf8(value).map_err(|_| RecErr::Utf8)?;
    }
    Ok(MetricObsIn {
        id: obs.id,
        op: obs.op,
        value: obs.value,
        labels,
    })
}

/// The one decoder of the generic METRIC records of every kind's answer, into core's recorder (§12.17, §8.8);
/// no adapter decodes them itself. All or nothing: every METRIC record is checked before the first is handed
/// to `f`, so a malformed one (FAULT BadRecords, the plugin broke the §3 shape) records nothing. REFUSED and
/// FAILED answers carry no records, so they record nothing.
pub fn decode_metrics(
    answer: &Answer<'_>,
    f: &mut impl FnMut(MetricObsIn<'_>),
) -> Result<(), FaultReason> {
    if !answer.has_metrics {
        return Ok(());
    }
    let metrics = || {
        answer
            .records()
            .filter_map(Result::ok)
            .filter(|rec| rec.tag == tag::METRIC)
    };
    for rec in metrics() {
        decode_metric(rec.body).map_err(FaultReason::BadRecords)?;
    }
    for rec in metrics() {
        f(decode_metric(rec.body).map_err(FaultReason::BadRecords)?);
    }
    Ok(())
}

/// One LEDGER row as core reads it (SDK rc.2, generic part): `count` more of `thing` for the answer's request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerIn<'a> {
    pub thing: &'a str,
    pub count: u64,
}

/// One LEDGER body, checked: Pod `LedgerRec` with `flags` within `ledger::LF_KNOWN`, then the thing (`ledger::valid_thing`). Whether the
/// thing is one the image declared (D_LEDGER) is the caller's to judge: it holds the declaration.
pub fn decode_ledger_row(body: &[u8]) -> Result<LedgerIn<'_>, RecErr> {
    let (row, thing) = LedgerRec::read_from_prefix(body).map_err(|_| RecErr::Size)?;
    if row.flags & !ledger::LF_KNOWN != 0 {
        return Err(RecErr::Reserved);
    }
    let thing = core::str::from_utf8(thing).map_err(|_| RecErr::Utf8)?;
    if !ledger::valid_thing(thing) {
        return Err(RecErr::Utf8);
    }
    Ok(LedgerIn {
        thing,
        count: row.count,
    })
}

/// One D_LEDGER describe body, checked (SDK rc.2, any kind): Pod `LedgerDeclRec` (flags within `ledger::LD_*`,
/// `_r` 0), then the thing (`ledger::valid_thing`). Answers (flags, thing). Uniqueness and the count bound are
/// the describe reader's (it holds the list).
pub fn decode_ledger_decl(body: &[u8]) -> Result<(u32, &str), RecErr> {
    let (decl, thing) =
        crate::records::LedgerDeclRec::read_from_prefix(body).map_err(|_| RecErr::Size)?;
    if decl.flags & !ledger::LD_PRICE_OPTIONAL != 0 || decl._r != 0 {
        return Err(RecErr::Reserved);
    }
    let thing = core::str::from_utf8(thing).map_err(|_| RecErr::Utf8)?;
    if !ledger::valid_thing(thing) {
        return Err(RecErr::Utf8);
    }
    Ok((decl.flags, thing))
}

/// One LEDGER_UNREAD body, checked: exactly one reason byte of the wire set (`ledger::LU_*`).
pub fn decode_ledger_unread(body: &[u8]) -> Result<u8, RecErr> {
    match *body {
        [reason @ (ledger::LU_UNREADABLE | ledger::LU_TRUNCATED)] => Ok(reason),
        [_] => Err(RecErr::Reserved),
        _ => Err(RecErr::Size),
    }
}

/// The one decoder of the generic LEDGER and LEDGER_UNREAD records of every kind's answer (SDK rc.2): each row
/// is handed to `f` in answer order; the answer's LEDGER_UNREAD reason, if it states one, is returned. All or
/// nothing: every ledger record is checked first (a malformed row, an unknown reason or a second LEDGER_UNREAD
/// is FAULT BadRecords and nothing is handed on). REFUSED and FAILED answers carry no records.
pub fn decode_ledger(
    answer: &Answer<'_>,
    f: &mut impl FnMut(LedgerIn<'_>),
) -> Result<Option<u8>, FaultReason> {
    if !answer.has_ledger {
        return Ok(None);
    }
    let records = || {
        answer
            .records()
            .filter_map(Result::ok)
            .filter(|rec| matches!(rec.tag, tag::LEDGER | tag::LEDGER_UNREAD))
    };
    let mut unread = None;
    for rec in records() {
        if rec.tag == tag::LEDGER {
            decode_ledger_row(rec.body).map_err(FaultReason::BadRecords)?;
        } else {
            let reason = decode_ledger_unread(rec.body).map_err(FaultReason::BadRecords)?;
            if unread.replace(reason).is_some() {
                return Err(FaultReason::BadRecords(RecErr::Unknown(tag::LEDGER_UNREAD)));
            }
        }
    }
    for rec in records().filter(|rec| rec.tag == tag::LEDGER) {
        f(decode_ledger_row(rec.body).map_err(FaultReason::BadRecords)?);
    }
    Ok(unread)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fail::fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S};
    use crate::host_side::out_bufs::BufQueues;
    use crate::records::{Reply, TokenRec, Writer};
    use zerocopy::IntoBytes;

    fn fail(status: Status, code: u32, text: &str) -> Reply {
        let mut r = Reply::new();
        r.put_pod_tail(
            tag::FAIL,
            &FailRec {
                status: status.0,
                code,
            },
            text.as_bytes(),
        )
        .expect("fail");
        r
    }
    fn error(r: &mut Reply, value: u32) {
        r.put_pod(tag::ERROR, &U32Rec { value, _r: 0 })
            .expect("error");
    }
    fn fact(r: &mut Reply, key: u32, value: u64) {
        r.put_fact(key, value).expect("fact");
    }

    #[test]
    fn an_ok_answer_hides_a_leading_token_and_hands_kind_records_through() {
        let mut r = Reply::new();
        r.put_pod(
            tag::TOKEN,
            &TokenRec {
                token: (1 << 63) | 5,
            },
        )
        .expect("token");
        r.put(tag::TEXT, b"hello").expect("text");
        r.put(0x0150, b"kind record").expect("kind");
        let a = Answer::parse_opener(Status::OK, r.as_bytes()).expect("valid");
        assert!(a.is_ok());
        let tags: Vec<u16> = a.records().map(|rec| rec.expect("framed").tag).collect();
        assert_eq!(tags, [tag::TEXT, 0x0150]);
        assert_eq!(
            (a.fail(), a.fail_error(), a.fail_fact(FACT_RETRY_AFTER_S)),
            (None, 0, None)
        );
    }

    /// PERF-ANSWER-ONE-WALK, condition 1: `top_level` (the per-record rule the one walk applies) is, for every
    /// one of the 65536 tags, the rule `layout_ok` applied before it was factored out (origin/dev 0e1670de4a,
    /// copied below verbatim: the arms after the opener's leading TOKEN). The old three-walk judge kept in the
    /// plugin-loader test build (`adapters/plane_old_judge.rs`) judges its envelope with `Answer::parse`, so this
    /// pins that reference to the old envelope too.
    #[test]
    fn top_level_is_the_old_per_record_rule_for_every_tag() {
        fn old(t: u16) -> Result<(), FaultReason> {
            match t {
                tag::METRIC => Ok(()),
                0x0100..=0x4FFF => Ok(()),
                t if t < 0x0100 && !tag::RETIRED.contains(&t) && ok_generic(t) => Ok(()),
                t => Err(FaultReason::UnknownTag(t)),
            }
        }
        for t in 0..=u16::MAX {
            assert_eq!(top_level(t), old(t), "{t:#06x}");
        }
    }

    /// PERF-ANSWER-ONE-WALK, condition 5: a deferred OK answer is an `Unwalked`, not an `Answer`; its records
    /// (a session opener's leading TOKEN kept out) are reached only by its one walk, which answers the envelope's
    /// refusal of the whole answer before the decoder's own; any other status is judged whole up front.
    #[test]
    fn a_deferred_ok_answer_is_unwalked_and_only_its_walk_reaches_the_records() {
        let tags = |recs: Records<'_>| {
            recs.map(|rec| rec.map(|rec| rec.tag))
                .collect::<Result<Vec<u16>, RecErr>>()
                .map_err(FaultReason::BadRecords)
        };
        let mut opener = Reply::new();
        opener
            .put_pod(
                tag::TOKEN,
                &TokenRec {
                    token: (1 << 63) | 5,
                },
            )
            .expect("token");
        opener.put(tag::TEXT, b"hello").expect("text");
        opener.put(0x0150, b"kind record").expect("kind");
        let Ok(DeferredAnswer::Unwalked(unwalked)) =
            Answer::deferred_opener(Status::OK, opener.as_bytes())
        else {
            panic!("a deferred OK answer is unwalked");
        };
        assert_eq!(
            unwalked.walk(tags),
            Ok(vec![tag::TEXT, 0x0150]),
            "the session TOKEN stays out of the walk"
        );
        // The same bytes outside an opener: the TOKEN is a forged context, and the envelope says so first.
        let Ok(DeferredAnswer::Unwalked(unwalked)) =
            Answer::deferred(Status::OK, opener.as_bytes())
        else {
            panic!("a deferred OK answer is unwalked");
        };
        assert_eq!(
            unwalked.walk(|_| Err::<(), _>(FaultReason::UnknownTag(0x0150))),
            Err(Refusal::Envelope(FaultReason::UnknownTag(tag::TOKEN)))
        );
        // An envelope fault after the decoder's refusal still outranks it.
        let mut late = Reply::new();
        late.put(0x0150, b"x").expect("kind");
        late.put(tag::ERROR, b"").expect("error");
        let Ok(DeferredAnswer::Unwalked(unwalked)) = Answer::deferred(Status::OK, late.as_bytes())
        else {
            panic!("a deferred OK answer is unwalked");
        };
        assert_eq!(
            unwalked.walk(|_| Err::<(), _>(FaultReason::UnknownTag(0x0150))),
            Err(Refusal::Envelope(FaultReason::UnknownTag(tag::ERROR)))
        );
        // A whole envelope: the decoder's refusal is the decoder's.
        let mut whole = Reply::new();
        whole.put(0x0150, b"x").expect("kind");
        let Ok(DeferredAnswer::Unwalked(unwalked)) = Answer::deferred(Status::OK, whole.as_bytes())
        else {
            panic!("a deferred OK answer is unwalked");
        };
        assert_eq!(
            unwalked.walk(|_| Err::<(), _>(FaultReason::UnknownTag(0x0150))),
            Err(Refusal::Decode(FaultReason::UnknownTag(0x0150)))
        );
        // REFUSED is judged whole now, as `parse` judges it.
        let refused = fail(Status::REFUSED, 1, "no");
        assert!(matches!(
            Answer::deferred(Status::REFUSED, refused.as_bytes()),
            Ok(DeferredAnswer::Walked(answer)) if answer.fail() == Some((1, "no"))
        ));
        assert!(matches!(
            Answer::deferred(Status::REFUSED, &[]),
            Err(FaultReason::MissingFail)
        ));
        assert!(matches!(
            Answer::deferred(Status::NEED, &[]),
            Err(FaultReason::NeedOutsideAsync)
        ));
    }

    #[test]
    fn a_leading_token_outside_a_session_opener_faults_unknown_tag() {
        // P079B: only a session opener names a session; anywhere else a leading TOKEN is a forged context.
        let forged = || {
            let mut r = Reply::new();
            r.put_pod(
                tag::TOKEN,
                &TokenRec {
                    token: (1 << 63) | 5,
                },
            )
            .expect("token");
            r.put(tag::TEXT, b"hello").expect("text");
            r
        };
        let r = forged();
        assert_eq!(
            Answer::parse(Status::OK, r.as_bytes()).err(),
            Some(FaultReason::UnknownTag(tag::TOKEN)),
            "a sync call that opens nothing"
        );
        assert!(Answer::parse_opener(Status::OK, r.as_bytes()).is_ok());
        let mut buf = BufQueues::global().acquire(1 << 20);
        crate::records::RawWrite::room(&mut buf, r.len()).expect("room");
        crate::records::RawWrite::append(&mut buf, r.as_bytes());
        assert_eq!(
            OwnedAnswer::new(Status::OK, buf).err(),
            Some(FaultReason::UnknownTag(tag::TOKEN)),
            "an async chain's final answer"
        );
    }

    #[test]
    fn a_describe_answer_may_declare_plane_upstream_registration_paths() {
        // D_UPSTREAM_PATH is the plane's own describe item (plane 1.0; the generic 0x004D is retired).
        let mut r = Reply::new();
        r.put_text(crate::plane::tag::D_UPSTREAM_PATH, "/upstreams/*")
            .expect("path");
        assert!(Answer::parse(Status::OK, r.as_bytes()).is_ok());
        let mut old = Reply::new();
        old.put_text(0x004D, "/upstreams/*").expect("path");
        assert!(
            Answer::parse(Status::OK, old.as_bytes()).is_err(),
            "a retired number is a fault"
        );
    }

    #[test]
    fn an_ok_answer_with_a_record_out_of_place_faults_unknown_tag() {
        for bad in [
            tag::FAIL,
            tag::NEED,
            tag::NEED_RES,
            tag::ERROR,
            0x000A,
            0x0000,
            0x0070,
            0x0099,
            0x0048,
            0x004D,
            0x5000,
            0xFFFF,
        ] {
            let mut r = Reply::new();
            r.put(tag::TEXT, b"x").expect("text");
            r.put(bad, &[0u8; 16]).expect("bad");
            assert_eq!(
                Answer::parse(Status::OK, r.as_bytes()).err(),
                Some(FaultReason::UnknownTag(bad)),
                "tag {bad:#06x}"
            );
        }
        let mut r = Reply::new();
        r.put(tag::TEXT, b"x").expect("text");
        r.put_pod(tag::TOKEN, &TokenRec { token: 7 })
            .expect("token");
        assert_eq!(
            Answer::parse(Status::OK, r.as_bytes()).err(),
            Some(FaultReason::UnknownTag(tag::TOKEN)),
            "a TOKEN that is not first"
        );
        assert!(matches!(
            Answer::parse(Status::OK, &[1, 0, 0, 0, 9, 0, 0, 0]).err(),
            Some(FaultReason::BadRecords(_))
        ));
    }

    #[test]
    fn the_fail_tail_accepted_forms() {
        let r = fail(Status::REFUSED, 4, "denied");
        let a = Answer::parse(Status::REFUSED, r.as_bytes()).expect("plain refusal");
        assert_eq!(a.fail(), Some((4, "denied")));
        assert_eq!(a.records().count(), 0, "REFUSED has no records");
        let mut r = fail(Status::REFUSED, 4, "denied");
        error(&mut r, 7070);
        let a = Answer::parse(Status::REFUSED, r.as_bytes()).expect("refusal with error");
        assert_eq!(a.fail_error(), 7070);
        assert_eq!(
            a.fail_fact(FACT_RETRY_AFTER_S),
            None,
            "facts are FAILED-only"
        );
        let mut r = fail(Status::FAILED, 7, "the backend said 503");
        error(&mut r, 65_607);
        fact(&mut r, FACT_RETRY_AFTER_S, 30);
        fact(&mut r, FACT_BACKEND_STATUS, 503);
        let a = Answer::parse(Status::FAILED, r.as_bytes()).expect("the full tail");
        assert_eq!(a.fail_error(), 65_607, "raw, never narrowed");
        assert_eq!(a.fail_fact(FACT_RETRY_AFTER_S), Some(30));
        assert_eq!(a.fail_fact(FACT_BACKEND_STATUS), Some(503));
        assert_eq!(a.fail_fact(99), None);
        let mut r = fail(Status::FAILED, 7, "");
        fact(&mut r, FACT_BACKEND_STATUS, 500);
        let a = Answer::parse(Status::FAILED, r.as_bytes()).expect("facts without error");
        assert_eq!(
            (a.fail_error(), a.fail_fact(FACT_BACKEND_STATUS)),
            (0, Some(500))
        );
    }

    #[test]
    fn the_fail_tail_rejected_forms() {
        let bad = |status: Status, build: &dyn Fn(&mut Reply)| {
            let mut r = fail(status, 1, "x");
            build(&mut r);
            Answer::parse(status, r.as_bytes()).err()
        };
        let out_of_place = |t: u16| Some(FaultReason::BadRecords(RecErr::Unknown(t)));
        assert_eq!(
            bad(Status::FAILED, &|r| {
                fact(r, FACT_RETRY_AFTER_S, 1);
                error(r, 5);
            }),
            out_of_place(tag::ERROR),
            "ERROR after a FACT"
        );
        assert_eq!(
            bad(Status::FAILED, &|r| {
                error(r, 5);
                error(r, 6);
            }),
            out_of_place(tag::ERROR),
            "a second ERROR"
        );
        assert_eq!(
            bad(Status::REFUSED, &|r| fact(r, FACT_RETRY_AFTER_S, 1)),
            out_of_place(tag::FACT),
            "a FACT on REFUSED"
        );
        assert_eq!(
            bad(Status::FAILED, &|r| {
                fact(r, FACT_RETRY_AFTER_S, 1);
                fact(r, FACT_RETRY_AFTER_S, 2);
            }),
            out_of_place(tag::FACT),
            "a repeated fact key"
        );
        assert_eq!(
            bad(Status::FAILED, &|r| fact(r, 3, 1)),
            out_of_place(tag::FACT),
            "a key outside FAIL_FACT_KEYS"
        );
        assert_eq!(
            bad(Status::FAILED, &|r| r.put(tag::TEXT, b"t").expect("text")),
            out_of_place(tag::TEXT),
            "any other record"
        );
        assert_eq!(
            Answer::parse(Status::REFUSED, &[]).err(),
            Some(FaultReason::MissingFail)
        );
        let mut r = Reply::new();
        r.put(tag::TEXT, b"t").expect("text");
        assert_eq!(
            Answer::parse(Status::REFUSED, r.as_bytes()).err(),
            Some(FaultReason::MissingFail)
        );
        r.put_pod(tag::FAIL, &FailRec { status: 1, code: 1 })
            .expect("fail");
        assert_eq!(
            Answer::parse(Status::REFUSED, r.as_bytes()).err(),
            out_of_place(tag::TEXT),
            "FAIL not first"
        );
        let r = fail(Status::FAILED, 1, "x");
        assert_eq!(
            Answer::parse(Status::REFUSED, r.as_bytes()).err(),
            Some(FaultReason::BadStatus(Status::FAILED.0)),
            "the FAIL record disagrees with the status"
        );
        let mut r = Reply::new();
        r.put_pod_tail(tag::FAIL, &FailRec { status: 1, code: 1 }, &[0xFF, 0xFE])
            .expect("fail");
        assert_eq!(
            Answer::parse(Status::REFUSED, r.as_bytes()).err(),
            Some(FaultReason::BadRecords(RecErr::Utf8))
        );
        let long = "x".repeat(FAIL_TEXT_WIRE_MAX + 1);
        let r = fail(Status::REFUSED, 1, &long);
        assert_eq!(
            Answer::parse(Status::REFUSED, r.as_bytes()).err(),
            Some(FaultReason::BadRecords(RecErr::Size))
        );
    }

    #[test]
    fn statuses_that_are_not_terminal_answers() {
        assert_eq!(
            Answer::parse(Status::NEED, &[]).err(),
            Some(FaultReason::NeedOutsideAsync)
        );
        assert_eq!(
            Answer::parse(Status::FAULT, &[]).err(),
            Some(FaultReason::Panic)
        );
        assert_eq!(
            Answer::parse(Status(9), &[]).err(),
            Some(FaultReason::BadStatus(9))
        );
    }

    #[test]
    fn an_owned_answer_reborrows_its_validated_layout() {
        let mut buf = BufQueues::global().acquire(1 << 20);
        let r = {
            let mut r = fail(Status::FAILED, 7, "down");
            error(&mut r, 42);
            fact(&mut r, FACT_RETRY_AFTER_S, 9);
            r
        };
        crate::records::RawWrite::room(&mut buf, r.len()).expect("room");
        crate::records::RawWrite::append(&mut buf, r.as_bytes());
        let owned = OwnedAnswer::new(Status::FAILED, buf).expect("valid");
        let a = owned.answer();
        assert_eq!(a.fail(), Some((7, "down")));
        assert_eq!(
            (a.fail_error(), a.fail_fact(FACT_RETRY_AFTER_S)),
            (42, Some(9))
        );
        let bad = BufQueues::global().acquire(1 << 20);
        assert_eq!(
            OwnedAnswer::new(Status::REFUSED, bad).err(),
            Some(FaultReason::MissingFail)
        );
    }

    #[test]
    fn metrics_are_decoded_all_or_nothing() {
        let mut r = Reply::new();
        r.put_metric(1, 1, 2.0, &["a", "b"]).expect("metric");
        r.put(tag::TEXT, b"other").expect("text");
        r.put_metric(2, 2, 3.5, &[]).expect("metric");
        let a = Answer::parse(Status::OK, r.as_bytes()).expect("valid");
        let mut seen = Vec::new();
        decode_metrics(&a, &mut |m| {
            seen.push((
                m.id,
                m.op,
                m.value,
                m.labels().map(str::to_owned).collect::<Vec<_>>(),
            ))
        })
        .expect("well formed");
        assert_eq!(
            seen,
            [
                (1, 1, 2.0, vec![String::from("a"), String::from("b")]),
                (2, 2, 3.5, Vec::new())
            ]
        );
        let mut r = Reply::new();
        r.put_metric(1, 1, 2.0, &["ok"]).expect("metric");
        r.put_nested(tag::METRIC, |n| {
            n.put(
                tag::TEXT,
                MetricObs {
                    id: 2,
                    op: 1,
                    value: 1.0,
                }
                .as_bytes(),
            )
        })
        .expect("malformed metric");
        let a = Answer::parse(Status::OK, r.as_bytes()).expect("framing is fine");
        let mut calls = 0;
        assert!(decode_metrics(&a, &mut |_| calls += 1).is_err());
        assert_eq!(calls, 0, "nothing recorded when one METRIC is malformed");
        let refused = fail(Status::REFUSED, 1, "no");
        let a = Answer::parse(Status::REFUSED, refused.as_bytes()).expect("valid");
        assert_eq!(decode_metrics(&a, &mut |_| calls += 1), Ok(()));
        assert_eq!(calls, 0);
    }

    /// SDK rc.2 money ruling: LEDGER rows are generic (any kind, any OK answer), additive per answer, read once
    /// and all or nothing; LEDGER_UNREAD is one reason byte, at most once per answer.
    #[test]
    fn ledger_rows_are_decoded_all_or_nothing() {
        use crate::records::{LedgerRec, ledger};
        let mut r = Reply::new();
        r.put_ledger("tokens.out", 7).expect("ledger");
        r.put(tag::TEXT, b"other").expect("text");
        r.put_ledger("tokens.out", 5).expect("ledger");
        r.put_ledger("connections", 1).expect("ledger");
        let a = Answer::parse(Status::OK, r.as_bytes()).expect("valid");
        let mut seen = Vec::new();
        let unread = decode_ledger(&a, &mut |row| seen.push((row.thing.to_owned(), row.count)))
            .expect("well formed");
        assert_eq!(unread, None);
        assert_eq!(
            seen,
            [
                (String::from("tokens.out"), 7),
                (String::from("tokens.out"), 5),
                (String::from("connections"), 1)
            ]
        );

        let mut r = Reply::new();
        r.put_ledger("tokens.out", 3).expect("ledger");
        r.put_ledger_unread(ledger::LU_TRUNCATED).expect("unread");
        let a = Answer::parse(Status::OK, r.as_bytes()).expect("valid");
        let mut calls = 0;
        assert_eq!(
            decode_ledger(&a, &mut |_| calls += 1),
            Ok(Some(ledger::LU_TRUNCATED))
        );
        assert_eq!(calls, 1);

        // Malformed: a nonzero reserved word, a thing outside the grammar, an unknown reason, two LEDGER_UNREAD.
        let bad_r = {
            let mut r = Reply::new();
            r.put_ledger("ok", 1).expect("ledger");
            r.put_pod_tail(tag::LEDGER, &LedgerRec { count: 1, flags: 1 }, b"ok")
                .expect("raw");
            r
        };
        let bad_thing = {
            let mut r = Reply::new();
            r.put_ledger("ok", 1).expect("ledger");
            r.put_pod_tail(tag::LEDGER, &LedgerRec { count: 1, flags: 0 }, b"Not Ok")
                .expect("raw");
            r
        };
        let bad_reason = {
            let mut r = Reply::new();
            r.put(tag::LEDGER_UNREAD, &[9]).expect("raw");
            r
        };
        let twice = {
            let mut r = Reply::new();
            r.put_ledger_unread(ledger::LU_UNREADABLE).expect("unread");
            r.put_ledger_unread(ledger::LU_UNREADABLE).expect("unread");
            r
        };
        for bad in [bad_r, bad_thing, bad_reason, twice] {
            let a = Answer::parse(Status::OK, bad.as_bytes()).expect("framing is fine");
            let mut taken = 0;
            assert!(decode_ledger(&a, &mut |_| taken += 1).is_err());
            assert_eq!(
                taken, 0,
                "nothing is taken when one ledger record is malformed"
            );
        }

        let refused = fail(Status::REFUSED, 1, "no");
        let a = Answer::parse(Status::REFUSED, refused.as_bytes()).expect("valid");
        assert_eq!(decode_ledger(&a, &mut |_| calls += 1), Ok(None));
        assert_eq!(calls, 1);
    }
}
