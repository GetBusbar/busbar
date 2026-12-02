// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane answer's record readers (IF §8.6): the byte-level checks of one record and the shapes whose bytes
//! are read here into plain values (TRUST, I_ISSUE_FOR_RESOURCE, CHANNEL, DEMUX, COMMIT). Core's walk calls them
//! and maps what they read onto its own items; the refusal set is the interface's, one `RecErr` each.

use crate::plane::{self as p, tag as t};
use crate::records::{
    Rec, RecDelRec, RecErr, RecPredRec, RecPutRec, Records, Writer, commit, tag as g,
};

const DX_BITS: u32 = p::DX_RESIGHT | p::DX_OUTSTANDING | p::DX_BROADCAST | p::DX_FINAL;

/// DATA-PUSH-HELD-TARGET: whether a PUSH record is the held push (its nested tail opens with PUSH_REF). An
/// addressed push opens with H_METHOD. A record too short to tell is not held; its own decode refuses it.
pub fn held_push(rec: &Rec<'_>) -> bool {
    rec.tag == t::PUSH
        && rec
            .pod_tail::<p::PushRec>()
            .ok()
            .and_then(|(_, tail)| Records::new(tail).next())
            .and_then(Result::ok)
            .is_some_and(|first| first.tag == t::PUSH_REF)
}

pub fn check(ok: bool) -> Result<(), RecErr> {
    if ok { Ok(()) } else { Err(RecErr::Size) }
}

pub fn utf8(b: &[u8]) -> Result<&str, RecErr> {
    core::str::from_utf8(b).map_err(|_| RecErr::Utf8)
}

/// A usage class or audit action: `[a-z0-9_.:]{1,64}`.
pub fn class_text(b: &[u8]) -> Result<&str, RecErr> {
    let ok = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.:".contains(c);
    check((1..=64).contains(&b.len()) && b.iter().all(ok))?;
    utf8(b)
}

pub fn digest(b: &[u8]) -> Result<[u8; 32], RecErr> {
    b.try_into().map_err(|_| RecErr::Size)
}

/// `key_len` bytes of key, then the value.
pub fn split(tail: &[u8], key_len: u32) -> Result<(&[u8], &[u8]), RecErr> {
    let n = usize::try_from(key_len).map_err(|_| RecErr::Size)?;
    tail.split_at_checked(n).ok_or(RecErr::Size)
}

/// The bytes one record takes: head, body, zero padding to 8 (§3).
pub fn size(len: usize) -> usize {
    (8 + len).next_multiple_of(8)
}

/// Records in a fixed order, each tag between `min` and `max` times.
pub fn order(recs: Records<'_>, grammar: &[(u16, usize, usize)]) -> Result<(), RecErr> {
    let mut at = 0;
    let mut n = 0;
    for rec in recs {
        let rec = rec?;
        while at < grammar.len() && (grammar[at].0 != rec.tag || n == grammar[at].2) {
            check(n >= grammar[at].1)?;
            at += 1;
            n = 0;
        }
        check(at < grammar.len())?;
        n += 1;
    }
    for (i, rule) in grammar.iter().enumerate().skip(at) {
        check(rule.1 <= if i == at { n } else { 0 })?;
    }
    Ok(())
}

/// A cursor over a record's nested tail, for the optional-then-repeated shapes of §8.6.
pub struct Nested<'o> {
    bytes: &'o [u8],
}

impl<'o> Nested<'o> {
    pub fn new(bytes: &'o [u8]) -> Self {
        Self { bytes }
    }

    /// The next record if it has `tag` (consumed), else None.
    pub fn one(&mut self, tag: u16) -> Result<Option<&'o [u8]>, RecErr> {
        match Records::new(self.bytes).next() {
            Some(rec) => {
                let rec = rec?;
                if rec.tag != tag {
                    return Ok(None);
                }
                self.bytes = &self.bytes[size(rec.body.len())..];
                Ok(Some(rec.body))
            }
            None => Ok(None),
        }
    }

    /// An optional text record of at least `min` bytes.
    pub fn text(&mut self, tag: u16, min: usize) -> Result<Option<&'o str>, RecErr> {
        self.one(tag)?
            .map(|b| {
                check(b.len() >= min)?;
                utf8(b)
            })
            .transpose()
    }

    /// A required text record of 1..=max bytes.
    pub fn bounded(&mut self, tag: u16, max: usize) -> Result<&'o str, RecErr> {
        let text = self.text(tag, 1)?.ok_or(RecErr::Size)?;
        check(text.len() <= max)?;
        Ok(text)
    }

    /// The records left.
    pub fn rest(&self) -> Records<'o> {
        Records::new(self.bytes)
    }

    pub fn done(&self) -> Result<(), RecErr> {
        check(self.bytes.is_empty())
    }
}

/// One TRUST record as read ([`read_trust`]). `Query` is SERVES or STATE (`op` says which; an `item` only on
/// SERVES); `Verify` is TRUST_VERIFY.
pub enum TrustRead<'o> {
    Verify {
        check: u32,
        party: &'o str,
        payload: &'o [u8],
        signatures: &'o [u8],
    },
    Query {
        check: u32,
        op: u32,
        party: &'o str,
        item: Option<(&'o str, Option<[u8; 32]>)>,
    },
}

/// One I_ISSUE_FOR_RESOURCE record as read ([`read_issue`]).
pub struct IssueRead<'o> {
    pub check: u32,
    pub flags: u32,
    pub ttl_s: u64,
    pub resource: &'o str,
    pub record: Option<&'o [u8]>,
}

/// One CHANNEL record as read ([`read_channel`]). `carrier` is the number the plugin stated (CARRIER_DEFAULT
/// for a held request, which `held` says; the number core maps it to is core's); `head` is H_METHOD/H_PATH/PAIR*
/// for a held request, empty otherwise.
pub struct ChanRead<'o> {
    pub exchange: u32,
    pub held: bool,
    pub carrier: u32,
    pub flags: u32,
    pub framing: u32,
    pub key: &'o str,
    pub head: Records<'o>,
}

/// TRUST: SERVES (TR_PARTY, TR_ITEM?), STATE (TR_PARTY), VERIFY (TR_PARTY, TR_PAYLOAD, TR_SIGNATURES).
pub fn read_trust<'o>(rec: &Rec<'o>) -> Result<TrustRead<'o>, RecErr> {
    let (tr, tail) = rec.pod_tail::<p::TrustRec>()?;
    let mut n = Nested::new(tail);
    let party = n.text(t::TR_PARTY, 1)?.ok_or(RecErr::Size)?;
    let out = match tr.op {
        p::TRUST_VERIFY => TrustRead::Verify {
            check: tr.check,
            party,
            payload: n.one(t::TR_PAYLOAD)?.ok_or(RecErr::Size)?,
            signatures: n.one(t::TR_SIGNATURES)?.ok_or(RecErr::Size)?,
        },
        p::TRUST_SERVES | p::TRUST_STATE => {
            let item = match n.rest().next() {
                Some(r) if tr.op == p::TRUST_SERVES => {
                    let r = r?;
                    check(r.tag == t::TR_ITEM)?;
                    let (name, d) = r.pair()?;
                    n.bytes = &n.bytes[size(r.body.len())..];
                    Some((name, (!d.is_empty()).then(|| digest(d)).transpose()?))
                }
                _ => None,
            };
            TrustRead::Query {
                check: tr.check,
                op: tr.op,
                party,
                item,
            }
        }
        _ => return Err(RecErr::Size),
    };
    n.done()?;
    Ok(out)
}

/// I_ISSUE_FOR_RESOURCE: IssueRec, then nested IR_RESOURCE (TEXT `<kind>:<value>`, ≤ 256 bytes, both halves
/// non-empty) and IR_RECORD? (≤ MAX_ISSUED_RECORD), nothing else; `flags` ⊆ ISSUE_ONCE. Whether the caller may
/// hold a credential for the resource is core's judgement when it resolves the intent, not the adapter's.
pub fn read_issue<'o>(rec: &Rec<'o>) -> Result<IssueRead<'o>, RecErr> {
    let (i, tail) = rec.pod_tail::<p::IssueRec>()?;
    check(i.flags & !p::ISSUE_ONCE == 0)?;
    let mut n = Nested::new(tail);
    let resource = n.bounded(t::IR_RESOURCE, 256)?;
    check(
        resource
            .split_once(':')
            .is_some_and(|(kind, value)| !kind.is_empty() && !value.is_empty()),
    )?;
    let record = n.one(t::IR_RECORD)?;
    check(record.is_none_or(|r| r.len() as u64 <= p::MAX_ISSUED_RECORD))?;
    n.done()?;
    Ok(IssueRead {
        check: i.check,
        flags: i.flags,
        ttl_s: i.ttl_s,
        resource,
        record,
    })
}

/// CHANNEL: ChanRec, then nested TEXT key (1..=128 bytes) and, for a held request (CARRIER_DEFAULT), the head
/// H_METHOD, H_PATH, PAIR*.
///
/// IF reading: §8.6 says "ChanRec + key, then head records"; the key is the first nested record so the head can
/// follow it in the same body.
///
/// E01 phase 2: a held request names no protocol carrier number. CARRIER_DEFAULT with a head is the member's own
/// request/reply carrier: core's held-request channel (`core_carrier::HTTP`). 1.6.0: a plane stating a retired
/// carrier number (1..=3) is refused, like any number other than CARRIER_DEFAULT and CARRIER_STDIO.
pub fn read_channel<'o>(rec: &Rec<'o>) -> Result<ChanRead<'o>, RecErr> {
    let (c, tail) = rec.pod_tail::<p::ChanRec>()?;
    let held = c.carrier == p::CARRIER_DEFAULT;
    check(c.carrier == p::CARRIER_STDIO || held)?;
    check(
        c.flags & !(p::CH_PER_CALLER | p::CH_SERIAL | p::CH_WATCH) == 0
            && c.framing <= p::CH_FRAME_SSE,
    )?;
    let watch = c.flags & p::CH_WATCH != 0;
    // A hold (plane revision 4) is a held request's only, and never asks: CH_WATCH on stdio is a
    // fault. Whether the answering image may state it at all is its revision's (`walk`).
    check(!watch || held)?;
    let mut n = Nested::new(tail);
    let key = n.bounded(g::TEXT, 128)?;
    let head = n.rest();
    if watch {
        hold_head(head)?;
    } else if held {
        order(
            head,
            &[
                (g::H_METHOD, 1, 1),
                (g::H_PATH, 1, 1),
                (g::PAIR, 0, usize::MAX),
            ],
        )?;
    } else {
        n.done()?;
    }
    Ok(ChanRead {
        exchange: c.exchange,
        held,
        carrier: c.carrier,
        flags: c.flags,
        framing: c.framing,
        key,
        head,
    })
}

/// A hold's nested tail after its key (plane revision 4, CH_WATCH): FACT_TEXT(W_UPSTREAM, 1..=128 bytes of name)?,
/// H_METHOD, H_PATH, PAIR*, UP_BODY* (at most `CH_BODY_MAX` bytes together).
fn hold_head(head: Records<'_>) -> Result<(), RecErr> {
    order(
        head,
        &[
            (g::FACT_TEXT, 0, 1),
            (g::H_METHOD, 1, 1),
            (g::H_PATH, 1, 1),
            (g::PAIR, 0, usize::MAX),
            (t::UP_BODY, 0, usize::MAX),
        ],
    )?;
    let mut body = 0usize;
    for rec in head {
        let rec = rec?;
        match rec.tag {
            g::FACT_TEXT => {
                let (fact, name) = rec.pod_tail::<crate::records::FactTextRec>()?;
                check(
                    fact.key == p::W_UPSTREAM && fact._r == 0 && (1..=128).contains(&name.len()),
                )?;
                utf8(name)?;
            }
            t::UP_BODY => {
                body = body.checked_add(rec.body.len()).ok_or(RecErr::Size)?;
                check(body <= p::CH_BODY_MAX)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// The configured upstream a hold's tail names (its nested FACT_TEXT(W_UPSTREAM)), if it names one. The tail was
/// judged by [`read_channel`]; anything else reads as none.
pub fn hold_upstream(head: Records<'_>) -> Option<&str> {
    let first = head.into_iter().next()?.ok()?;
    if first.tag != g::FACT_TEXT {
        return None;
    }
    let (fact, name) = first.pod_tail::<crate::records::FactTextRec>().ok()?;
    if fact.key != p::W_UPSTREAM {
        return None;
    }
    utf8(name).ok()
}

/// The combinations §8.6 DemuxRec forbids (round 18).
pub fn demux_rules(dx: &p::DemuxRec, tail: &[u8]) -> Result<(), RecErr> {
    let has = |bit: u32| dx.flags & bit != 0;
    check(dx.flags & !DX_BITS == 0 && dx._r == 0)?;
    check(!(has(p::DX_OUTSTANDING) && has(p::DX_BROADCAST)))?;
    if dx.slot != 0 {
        return check(!has(p::DX_OUTSTANDING) && !has(p::DX_BROADCAST) && tail.is_empty());
    }
    check(!has(p::DX_FINAL))?;
    if has(p::DX_BROADCAST) {
        check((1..=128).contains(&tail.len()))
    } else if has(p::DX_OUTSTANDING) {
        check(tail.len() <= 4096)
    } else {
        check(tail.is_empty())
    }
}

/// COMMIT: REC_PRED* then REC_PUT*/REC_DEL*, each well formed (§12.5). The op count is core's (R_INVALID).
pub fn commit_ops(ops: Records<'_>) -> Result<(), RecErr> {
    let mut mutating = false;
    for op in ops {
        let op = op?;
        match op.tag {
            g::REC_PRED => {
                check(!mutating)?;
                let (pr, tail) = op.pod_tail::<RecPredRec>()?;
                let kind = pr.flags & commit::PRED_MASK;
                check(pr.flags & !(commit::PRED_MASK | commit::REC_CALLER) == 0)?;
                check((commit::PRED_ABSENT..=commit::PRED_EQUALS).contains(&kind))?;
                let (key, value) = split(tail, pr.key_len)?;
                check(!key.is_empty() && (kind == commit::PRED_EQUALS || value.is_empty()))?;
            }
            g::REC_PUT => {
                let (put, tail) = op.pod_tail::<RecPutRec>()?;
                check(
                    put.flags & !commit::REC_CALLER == 0 && !split(tail, put.key_len)?.0.is_empty(),
                )?;
                mutating = true;
            }
            g::REC_DEL => {
                let (del, key) = op.pod_tail::<RecDelRec>()?;
                check(del.flags & !commit::REC_CALLER == 0 && del._r == 0 && !key.is_empty())?;
                mutating = true;
            }
            tag => return Err(RecErr::Unknown(tag)),
        }
    }
    Ok(())
}

/// Why [`copy_records`] stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyFault {
    /// The argument is not well-framed records.
    NotRecords,
    /// The next record does not fit the writer.
    NoRoom,
}

/// Copies an argument that is already §8.8 records into `w`, record by record.
pub fn copy_records(w: &mut impl Writer, arg: &[u8]) -> Result<(), CopyFault> {
    for rec in Records::new(arg) {
        let rec = rec.map_err(|_| CopyFault::NotRecords)?;
        w.put(rec.tag, rec.body).map_err(|_| CopyFault::NoRoom)?;
    }
    Ok(())
}

/// What a whole answer is to a protected native channel ([`single_native_reply`]).
pub enum SingleReply<'a> {
    Empty,
    Reply {
        exchange: u32,
        flags: u32,
        payload: &'a [u8],
    },
    /// Valid native output, but it needs whole-answer general admission before any effect.
    General,
}

/// Classifies an answer the caller has already had validated whole: no record, exactly one non-ASK, unstreamed
/// EX_MSG within `max_message` bytes (`Reply`), or anything else (`General`). Framing faults are the reader's.
pub fn single_native_reply(answer: &[u8], max_message: usize) -> Result<SingleReply<'_>, RecErr> {
    let mut records = Records::new(answer);
    let Some(first) = records.next() else {
        return Ok(SingleReply::Empty);
    };
    let first = first?;
    if records.next().is_some() || first.tag != t::EX_MSG {
        return Ok(SingleReply::General);
    }
    let (message, payload) = first.pod_tail::<p::ExMsg>()?;
    if message.flags & p::MSG_ASK != 0 || message.stream != 0 || payload.len() > max_message {
        return Ok(SingleReply::General);
    }
    Ok(SingleReply::Reply {
        exchange: message.exchange,
        flags: message.flags,
        payload,
    })
}

/// One op of a plane's COMMIT intent, borrowed from its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitOpRead<'o> {
    Absent {
        key: &'o [u8],
        caller: bool,
    },
    Present {
        key: &'o [u8],
        caller: bool,
    },
    Equals {
        key: &'o [u8],
        value: &'o [u8],
        caller: bool,
    },
    Put {
        key: &'o [u8],
        value: &'o [u8],
        ttl_s: u64,
        caller: bool,
    },
    Del {
        key: &'o [u8],
        caller: bool,
    },
}

/// A COMMIT intent's ops, in order, handed to `f`: predicates (REC_PRED) only before the first write (REC_PUT,
/// REC_DEL), every key at most `max_key` bytes (the records' own key bound, the host's). Anything else is `Err`,
/// which the host answers R_INVALID; an empty COMMIT or one past `commit::MAX_OPS` ops is the caller's to refuse.
pub fn read_commit_ops<'o>(
    raw: &'o [u8],
    max_key: usize,
    f: &mut dyn FnMut(CommitOpRead<'o>),
) -> Result<(), crate::host_side::codec::Invalid> {
    let split_key = |tail: &'o [u8], key_len: u32| -> Option<(&'o [u8], &'o [u8])> {
        let at = usize::try_from(key_len).ok()?;
        if at > max_key {
            return None;
        }
        tail.split_at_checked(at)
    };
    let mut mutating = false;
    for rec in Records::new(raw) {
        let rec = rec.map_err(|_| crate::host_side::codec::Invalid)?;
        let op = match rec.tag {
            g::REC_PRED if !mutating => {
                let (head, tail) = rec
                    .pod_tail::<RecPredRec>()
                    .map_err(|_| crate::host_side::codec::Invalid)?;
                let (key, value) =
                    split_key(tail, head.key_len).ok_or(crate::host_side::codec::Invalid)?;
                let caller = head.flags & commit::REC_CALLER != 0;
                match head.flags & commit::PRED_MASK {
                    commit::PRED_ABSENT if value.is_empty() => CommitOpRead::Absent { key, caller },
                    commit::PRED_PRESENT if value.is_empty() => {
                        CommitOpRead::Present { key, caller }
                    }
                    commit::PRED_EQUALS => CommitOpRead::Equals { key, value, caller },
                    _ => return Err(crate::host_side::codec::Invalid),
                }
            }
            g::REC_PUT => {
                mutating = true;
                let (head, tail) = rec
                    .pod_tail::<RecPutRec>()
                    .map_err(|_| crate::host_side::codec::Invalid)?;
                let (key, value) =
                    split_key(tail, head.key_len).ok_or(crate::host_side::codec::Invalid)?;
                CommitOpRead::Put {
                    key,
                    value,
                    ttl_s: head.ttl_s,
                    caller: head.flags & commit::REC_CALLER != 0,
                }
            }
            g::REC_DEL => {
                mutating = true;
                let (head, key) = rec
                    .pod_tail::<RecDelRec>()
                    .map_err(|_| crate::host_side::codec::Invalid)?;
                CommitOpRead::Del {
                    key,
                    caller: head.flags & commit::REC_CALLER != 0,
                }
            }
            _ => return Err(crate::host_side::codec::Invalid),
        };
        f(op);
    }
    Ok(())
}

/// Whether every op of a COMMIT intent is caller-scoped (REC_CALLER) and there is at least one; a malformed op or
/// a record that is not an op answers false.
pub fn commit_all_caller(raw: &[u8]) -> bool {
    let mut any = false;
    for rec in Records::new(raw) {
        let Ok(rec) = rec else { return false };
        let flags = match rec.tag {
            g::REC_PRED => rec.pod_tail::<RecPredRec>().map(|(head, _)| head.flags),
            g::REC_PUT => rec.pod_tail::<RecPutRec>().map(|(head, _)| head.flags),
            g::REC_DEL => rec.pod_tail::<RecDelRec>().map(|(head, _)| head.flags),
            _ => return false,
        };
        match flags {
            Ok(flags) if flags & commit::REC_CALLER != 0 => any = true,
            _ => return false,
        }
    }
    any
}
