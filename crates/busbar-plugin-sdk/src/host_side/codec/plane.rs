// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the plane kind's records (see [`super`]). Plane request encoders and describe decoders
//! (IF §8.8): core builds every plane record it hands a plane here, and reads the plane describe items K6 and K7
//! need here; the L8 adapter and the K8 serving code call them.

use crate::fail::{fact, refused};
pub use crate::need::need::{
    CredentialResult, credential_mint, credential_revoke, decode_credential_answer,
};
use crate::plane::{self, tag};
use crate::records::{Full, RecErr, Records, U32Rec, Writer, tag as generic};
use crate::types::Pair;
use zerocopy::IntoBytes;

pub mod answer;
pub mod describe;
pub mod out;
pub mod push;
pub mod usage;
pub mod walk;

/// One TRUST answer core encodes for P_TRUST (§12.14). `named` = TRUST_VERIFY's SIGNED_ALGORITHM/SIGNED_CRITICAL
/// text (round 7), "" otherwise; `items` is empty except for TRUST_STATE.
pub struct TrustAnswer<'a> {
    pub check: u32,
    pub verdict: u32,
    /// Current catalogue digest from the same coherent state read as verdict/items.
    pub catalog: Option<[u8; 32]>,
    pub items: &'a [TrustItem<'a>],
    pub named: &'a str,
}

pub struct TrustItem<'a> {
    pub name: &'a str,
    pub verdict: u32,
    pub approved: Option<[u8; 32]>,
    pub sighted: Option<[u8; 32]>,
}

/// Round 10: one answer core encodes for P_WORK (§8.8 `encode_work_answers`), in intent order. `reference` is
/// "" when refused; `target` is "" except for FIND.
pub struct WorkAnswer<'a> {
    pub check: u32,
    pub status: u32,
    pub state: u32,
    pub reference: &'a str,
    pub target: &'a str,
}

/// RUN_USAGE (RUN-ONCE), as [`decode_run_usage`] reads it: the run (its WK_REF text, the work core
/// opened for it) whose final usage the answer's LEDGER rows are, and the plane's evidence digest, recorded beside
/// the run's receipt and never compared (the receipt digest is the run id, class and count only).
/// Rows of the plane's declared fee-unit classes are the answering request's fee report and stay on it; only the
/// other rows are the run's usage.
/// An answer to an RQ_RECOVERY request states no fee-unit row (BadRecords).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunUsage<'o> {
    pub run: &'o str,
    pub evidence: [u8; 32],
}

/// One answer core encodes for the member-set health piece P_SET (`encode_set_answers`), in intent order.
/// `status` 0 = answered, else a generic REFUSED code (the encoder then writes every count as 0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberSetAnswer {
    pub check: u32,
    pub status: u32,
    /// Any member of the set can take a call now.
    pub usable: bool,
    /// The calls now running on the set's members (sum).
    pub inflight: u64,
    /// The set's members' breaker trips (sum).
    pub trip_count: u64,
}

/// Round 13: the D_PROVIDER_SCHEMA text (at most one; a second is RecErr), or None.
pub fn decode_provider_schema<'o>(describe: Records<'o>) -> Result<Option<&'o str>, RecErr> {
    let mut schema = None;
    for rec in describe {
        let rec = rec?;
        if rec.tag == tag::D_PROVIDER_SCHEMA && schema.replace(rec.text()?).is_some() {
            return Err(RecErr::Size);
        }
    }
    Ok(schema)
}

/// RUN_USAGE: the most bytes its run id holds, the WK_REF text bound WORK_FIND and WORK_SETTLE read.
pub const MAX_RUN_ID: usize = plane::WK_REF_MAX;

/// A work reference as text: 32 lowercase hex digits, the 16 bytes core's work book is keyed by. The ONE parser of
/// it: core's WORK_FIND, WORK_SETTLE and WORK_STATUS read their references through it (`host_work::parse_reference`
/// re-exports it), and RUN_USAGE's run is read through it at decode. It lives here because busbar-ports is below
/// the kernel (the kernel depends on it, never the other way) and the decode must not accept what core's own
/// reference parser would not.
#[must_use]
pub fn parse_work_reference(text: &[u8]) -> Option<[u8; 16]> {
    fn nibble(digit: u8) -> Option<u8> {
        match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        }
    }
    if text.len() != 32 {
        return None;
    }
    let mut reference = [0u8; 16];
    for (byte, &[high, low]) in reference.iter_mut().zip(text.as_chunks::<2>().0) {
        *byte = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(reference)
}

/// RUN_USAGE (RUN-ONCE): the record's body is WK_REF (the run's work reference, [`parse_work_reference`]: 32
/// lowercase hex digits; J1a) then RU_EVIDENCE (the plane's 32-byte evidence digest), each once, in that order, and
/// nothing else. Anything else, a run that is not a work reference included, is RecErr (the adapter's FAULT
/// BadRecords): a final usage that names no run cannot be billed to one, and the run text reaches core's log
/// fields only as a reference.
pub fn decode_run_usage(body: &[u8]) -> Result<RunUsage<'_>, RecErr> {
    let mut nested = Records::new(body);
    let run = nested.next().ok_or(RecErr::Size)??;
    if run.tag != tag::WK_REF {
        return Err(RecErr::Unknown(run.tag));
    }
    let run = run.text()?;
    if run.is_empty() || run.len() > MAX_RUN_ID {
        return Err(RecErr::Size);
    }
    let evidence = nested.next().ok_or(RecErr::Size)??;
    if evidence.tag != tag::RU_EVIDENCE {
        return Err(RecErr::Unknown(evidence.tag));
    }
    let evidence = <[u8; 32]>::try_from(evidence.body).map_err(|_| RecErr::Size)?;
    if nested.next().is_some() {
        return Err(RecErr::Size);
    }
    if parse_work_reference(run.as_bytes()).is_none() {
        return Err(RecErr::Size);
    }
    Ok(RunUsage { run, evidence })
}

/// §8.6 RefusalRec: the status core chose is clamped into 400..=599, and its text is at most 300 bytes.
pub const REFUSAL_STATUS_MIN: u16 = 400;
pub const REFUSAL_STATUS_MAX: u16 = 599;
pub const REFUSAL_TEXT_MAX: usize = 300;
/// §8.6 TrustAns: the algorithm or critical member a TRUST_VERIFY verdict names, core-cut to 128 bytes.
pub const TRUST_NAMED_MAX: usize = 128;

/// `text` cut to at most `max` bytes, at a char boundary.
fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// `code` < 0x100 (generic only, §12.15; a larger code is a core bug: debug_assert, then R_DENIED).
pub fn encode_refusal(w: &mut impl Writer, status: u16, code: u32, text: &str) -> Result<(), Full> {
    debug_assert!(
        code < 0x100,
        "a REFUSAL carries a generic code only (§12.15), got {code:#x}"
    );
    let code = if code < 0x100 {
        code
    } else {
        refused::R_DENIED
    };
    let head = plane::RefusalRec {
        status: u32::from(status.clamp(REFUSAL_STATUS_MIN, REFUSAL_STATUS_MAX)),
        code,
    };
    w.put_pod_tail(tag::REFUSAL, &head, cut(text, REFUSAL_TEXT_MAX).as_bytes())
}

/// FROM_UPSTREAM P_HEAD: H_STATUS, PAIR*, FACT(FACT_TLS_PIN)? and FACT(FACT_TLS_CLIENT_ID)?.
pub fn encode_upstream_head(
    w: &mut impl Writer,
    status: u16,
    headers: &[Pair<'_>],
    pin_ok: Option<bool>,
    client_id: Option<bool>,
) -> Result<(), Full> {
    let status = U32Rec {
        value: u32::from(status),
        _r: 0,
    };
    w.put_pod(generic::H_STATUS, &status)?;
    for pair in headers {
        w.put_pair(generic::PAIR, pair.name.get(), pair.value.get())?;
    }
    if let Some(ok) = pin_ok {
        w.put_fact(fact::FACT_TLS_PIN, u64::from(ok))?;
    }
    if let Some(ok) = client_id {
        w.put_fact(fact::FACT_TLS_CLIENT_ID, u64::from(ok))?;
    }
    Ok(())
}

/// (check, outcome, failed, status) per COMMIT, in answer order.
pub fn encode_committed(w: &mut impl Writer, answers: &[(u32, u32, u32, u32)]) -> Result<(), Full> {
    for &(check, outcome, failed, status) in answers {
        let ans = plane::CommittedRec {
            check,
            outcome,
            failed,
            status,
        };
        w.put_pod(tag::COMMITTED, &ans)?;
    }
    Ok(())
}

/// One TRUST_ANS per TRUST, in intent order. TRUST_STATE: the tail is nested TR_ITEM_STATE* (TrustItemState,
/// name, approved digest if TS_APPROVED, sighted digest if TS_SIGHTED). TRUST_VERIFY: the tail is `named`, cut
/// to 128 bytes. An answer has one or the other (`items` wins); TRUST_SERVES has neither.
pub fn encode_trust_answers(w: &mut impl Writer, answers: &[TrustAnswer<'_>]) -> Result<(), Full> {
    for answer in answers {
        debug_assert!(
            (answer.items.is_empty() && answer.catalog.is_none()) || answer.named.is_empty(),
            "a TRUST_ANS tail is item states or a named member, never both"
        );
        let ans = plane::TrustAns {
            check: answer.check,
            verdict: answer.verdict,
        };
        if answer.items.is_empty() && answer.catalog.is_none() {
            w.put_pod_tail(
                tag::TRUST_ANS,
                &ans,
                cut(answer.named, TRUST_NAMED_MAX).as_bytes(),
            )?;
            continue;
        }
        w.put_pod_nested_reply(tag::TRUST_ANS, &ans, |states| {
            if let Some(catalog) = &answer.catalog {
                states.put(tag::TR_CATALOG, catalog)?;
            }
            for item in answer.items {
                let mut flags = 0;
                if item.approved.is_some() {
                    flags |= plane::TS_APPROVED;
                }
                if item.sighted.is_some() {
                    flags |= plane::TS_SIGHTED;
                }
                let state = plane::TrustItemState {
                    verdict: item.verdict,
                    flags,
                    name_len: u32::try_from(item.name.len()).map_err(|_| Full)?,
                    _r: 0,
                };
                let approved = item.approved.as_ref().map_or(&[][..], |d| &d[..]);
                let sighted = item.sighted.as_ref().map_or(&[][..], |d| &d[..]);
                states.put_parts(
                    tag::TR_ITEM_STATE,
                    &[state.as_bytes(), item.name.as_bytes(), approved, sighted],
                )?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// P_CHANNEL's bytes (§8.6, R6a / #257): exactly one CH_ATTACH record, the `ChanAttach` pod plus the
/// CH_READY tail handed to later attachers.
pub fn encode_chan_attach(
    w: &mut impl Writer,
    generation: u64,
    slot: u64,
    greet: bool,
    ready_tail: &[u8],
) -> Result<(), Full> {
    let attach = plane::ChanAttach {
        generation,
        slot,
        greet: u32::from(greet),
        _r: 0,
    };
    w.put_pod_tail(tag::CH_ATTACH, &attach, ready_tail)
}

/// One CAT_MEMBER text per granted member of the route's walk kind, in the order core shows them
/// (`render(RENDER_CATALOG)`'s arg). CAT_MEMBER (1.6 growth, E01) replaced the older per-member catalog text: core names members only.
pub fn encode_catalog(w: &mut impl Writer, members: &[&str]) -> Result<(), Full> {
    for member in members {
        w.put_text(tag::CAT_MEMBER, member)?;
    }
    Ok(())
}

/// One LOOKUP_HIT per hit: (lookup index, key, value), body LookupHit + key + value.
pub fn encode_lookup_hits(w: &mut impl Writer, hits: &[(u32, &[u8], &[u8])]) -> Result<(), Full> {
    for &(lookup, key, value) in hits {
        let hit = plane::LookupHit {
            lookup,
            key_len: u32::try_from(key.len()).map_err(|_| Full)?,
        };
        w.put_parts(tag::LOOKUP_HIT, &[hit.as_bytes(), key, value])?;
    }
    Ok(())
}

/// Round 12: one CHAIN_STATE after the LOOKUP_HITs of an LK_CHAIN lookup (§8.6).
pub fn encode_chain_state(
    w: &mut impl Writer,
    lookup: u32,
    len: u64,
    broken_at: u64,
) -> Result<(), Full> {
    let state = plane::ChainState {
        lookup,
        _r: 0,
        len,
        broken_at,
    };
    w.put_pod(tag::CHAIN_STATE, &state)
}

/// One ENTITLE_ANS (check, granted 1 or 0) per ENTITLE, in intent order.
pub fn encode_entitle_answers(w: &mut impl Writer, answers: &[(u32, bool)]) -> Result<(), Full> {
    for &(check, granted) in answers {
        let ans = plane::EntitleAns {
            check,
            granted: u32::from(granted),
        };
        w.put_pod(tag::ENTITLE_ANS, &ans)?;
    }
    Ok(())
}

/// Round 16, P_JUDGED: one JUDGE_ANS (check, verdict = DEST_*) per JUDGE, in intent order.
pub fn encode_judged(w: &mut impl Writer, answers: &[(u32, u32)]) -> Result<(), Full> {
    for &(check, verdict) in answers {
        w.put_pod(tag::JUDGE_ANS, &plane::JudgeAns { check, verdict })?;
    }
    Ok(())
}

/// DATA-PUSH-HELD-TARGET, P_PUSH: one answer per PUSH_TARGET and held PUSH, in intent order: `(tag, check,
/// status, reference)`, `tag` the intent's own (PUSH_TARGET or PUSH). `status` 0 = done, and a SET's tail is the
/// target's reference; any other status (a generic REFUSED code) carries no tail.
pub fn encode_push_answers(
    w: &mut impl Writer,
    answers: &[(u16, u32, u32, &str)],
) -> Result<(), Full> {
    for &(rec, check, status, reference) in answers {
        let tail = if status == 0 { reference } else { "" };
        w.put_pod_tail(rec, &plane::PushAns { check, status }, tail.as_bytes())?;
    }
    Ok(())
}

/// One I_ISSUED per I_ISSUE_FOR_RESOURCE, in intent order: `status` 0 = issued (`credential` = the client-facing
/// text, opaque to the plane), else a generic REFUSED code (`credential` is ignored and `expires_at_s` is 0).
pub fn encode_issued(w: &mut impl Writer, answers: &[(u32, u32, u64, &str)]) -> Result<(), Full> {
    for &(check, status, expires_at_s, credential) in answers {
        let ans = plane::IssuedRec {
            check,
            status,
            expires_at_s: if status == 0 { expires_at_s } else { 0 },
        };
        let text = if status == 0 { credential } else { "" };
        w.put_pod_tail(tag::I_ISSUED, &ans, text.as_bytes())?;
    }
    Ok(())
}

/// Write the signed token directly into the wiping reply buffer.
pub fn credential_answer(
    w: &mut impl Writer,
    check: u32,
    status: u32,
    exp: u64,
    minted: Option<(&str, &str)>,
) -> Result<(), Full> {
    let minted = minted.filter(|_| status == crate::need::need_status::OK);
    let exp = if minted.is_some() { exp } else { 0 };
    w.put_pod_nested(
        tag::CREDENTIAL_ANS,
        &plane::CredentialAns { check, status, exp },
        |nested| {
            if let Some((id, token)) = minted {
                nested.put_pair(generic::PAIR, id, token.as_bytes())?;
            }
            Ok(())
        },
    )
}

/// P_SET: one MEMBER_SET_HEALTH_ANS per MEMBER_SET_HEALTH intent, in intent order. A refused answer (`status` ≠ 0) carries no count.
pub fn encode_set_answers(w: &mut impl Writer, answers: &[MemberSetAnswer]) -> Result<(), Full> {
    for a in answers {
        let answered = a.status == 0;
        let ans = plane::MemberSetAns {
            check: a.check,
            status: a.status,
            usable: u32::from(answered && a.usable),
            _r: 0,
            inflight: if answered { a.inflight } else { 0 },
            trip_count: if answered { a.trip_count } else { 0 },
        };
        w.put_pod(tag::MEMBER_SET_HEALTH_ANS, &ans)?;
    }
    Ok(())
}

/// Round 10, P_WORK: one WORK_ANS per WORK, in intent order (WK_REF for OPEN/FIND, then WK_TARGET for FIND).
/// An empty `reference` or `target` writes no record (`WorkAnswer`: "" when refused, and except for FIND).
pub fn encode_work_answers(w: &mut impl Writer, answers: &[WorkAnswer<'_>]) -> Result<(), Full> {
    for answer in answers {
        let ans = plane::WorkAns {
            check: answer.check,
            status: answer.status,
            state: answer.state,
            _r: 0,
        };
        w.put_pod_nested_reply(tag::WORK_ANS, &ans, |nested| {
            if !answer.reference.is_empty() {
                nested.put_text(tag::WK_REF, answer.reference)?;
            }
            if !answer.target.is_empty() {
                nested.put_text(tag::WK_TARGET, answer.target)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "plane_tests.rs"]
mod tests;

/// An LK_CHAIN LOOKUP's tail (IF §8.6 `LookupRec`): the chain key, then `after` (8 bytes, u64 LE; 0 = from the first
/// entry). None when the tail is shorter than 8 bytes.
pub fn lookup_chain(tail: &[u8]) -> Option<(&[u8], u64)> {
    let split = tail.len().checked_sub(8)?;
    let (chain, after) = tail.split_at(split);
    Some((chain, u64::from_le_bytes(after.try_into().ok()?)))
}

/// The second part of an LK_CHAIN hit's key (chain key ‖ this): the entry's sequence number, big-endian.
pub fn chain_seq(seq: u64) -> [u8; 8] {
    seq.to_be_bytes()
}

/// What an `ADMIN_TICK` answer asks core to do, read off the answer itself (checked whole by [`read_tick`]): its
/// PUSHes and its EMITs, each in answer order, borrowed, never copied.
#[derive(Debug, Clone, Copy)]
pub struct Tick<'a>(&'a [u8]);

impl<'a> Tick<'a> {
    /// A tick answer [`read_tick`] already checked (the caller kept its bytes).
    pub fn of_checked(answer: &'a [u8]) -> Self {
        Tick(answer)
    }

    /// (ttl_s, the nested push records) for the push queue.
    pub fn pushes(self) -> impl Iterator<Item = (u64, &'a [u8])> {
        crate::records::Records::new(self.0)
            .filter_map(Result::ok)
            .filter(|rec| rec.tag == crate::plane::tag::PUSH)
            .filter_map(|rec| rec.pod_tail::<crate::plane::PushRec>().ok())
            .map(|(push, nested)| (push.ttl_s, nested))
    }

    /// (carrier, bytes) for `LineCarriers::emit_from_plane`.
    pub fn emits(self) -> impl Iterator<Item = (u64, &'a [u8])> {
        crate::records::Records::new(self.0)
            .filter_map(Result::ok)
            .filter(|rec| rec.tag == crate::plane::tag::EMIT)
            .filter_map(|rec| rec.pod_tail::<crate::plane::EmitRec>().ok())
            .map(|(emit, bytes)| (emit.carrier, bytes))
    }
}

/// Reads the answer of `admin(ADMIN_TICK)`: every record must frame, and every PUSH and EMIT read, before any is
/// acted on. The adapter admits PUSH and EMIT only; anything else here is a core bug and is skipped.
///
/// # Errors
/// The bytes do not frame as records.
pub fn read_tick(answer: &[u8]) -> Result<Tick<'_>, RecErr> {
    for rec in crate::records::Records::new(answer) {
        let rec = rec?;
        match rec.tag {
            crate::plane::tag::PUSH => {
                rec.pod_tail::<crate::plane::PushRec>()?;
            }
            crate::plane::tag::EMIT => {
                rec.pod_tail::<crate::plane::EmitRec>()?;
            }
            _ => {}
        }
    }
    Ok(Tick(answer))
}

/// The one RESOURCE_ECHO a piece states, if any (a second, or one that does not read, is `Err`).
pub fn expected_resource_echo(
    bytes: &[u8],
) -> Result<Option<crate::resource_admission::DescriptorEcho<'_>>, super::Invalid> {
    let mut expected = None;
    for rec in Records::new(bytes) {
        let rec = rec.map_err(|_| super::Invalid)?;
        if rec.tag == tag::RESOURCE_ECHO {
            if expected.is_some() {
                return Err(super::Invalid);
            }
            expected =
                Some(crate::resource_admission::echo_record(rec).map_err(|_| super::Invalid)?);
        }
    }
    Ok(expected)
}

/// The status a far end's head piece states (its H_STATUS); `None` when it states none readable.
pub fn head_status(bytes: &[u8]) -> Option<u16> {
    Records::new(bytes)
        .filter_map(Result::ok)
        .find(|rec| rec.tag == generic::H_STATUS)
        .and_then(|rec| rec.pod::<U32Rec>().ok())
        .and_then(|status| u16::try_from(status.value).ok())
}

/// The retired plane attempt words (INTERFACE-MOVE row 1-I, CN1; REVIEW M9 deleted their decoders): their numbers
/// stay on the plane's `RETIRED_TAGS` and `RETIRED_VALUES` and are never reused. The host refuses an image whose
/// facts state either bit (`describe.attempt_usage`, `describe.prepared_estimates`), and an answer that states one
/// of these records where it stands (a misplaced record).
pub mod retired_attempt {
    /// The retired SELECTED_RESOURCE record.
    pub const SELECTED_RESOURCE: u16 = 0x0160;
    /// The retired PREPARED_ESTIMATES record.
    pub const PREPARED_ESTIMATES: u16 = 0x0161;
    /// The retired ATTEMPT_USAGE record.
    pub const ATTEMPT_USAGE: u16 = 0x0163;
    /// The retired ATTEMPT_USAGE_END record.
    pub const ATTEMPT_USAGE_END: u16 = 0x0164;
    /// The records an answer may not state.
    pub const RECORDS: [u16; 4] = [
        SELECTED_RESOURCE,
        PREPARED_ESTIMATES,
        ATTEMPT_USAGE,
        ATTEMPT_USAGE_END,
    ];
    /// The retired FB_ATTEMPT_USAGE fact bit.
    pub const FB_ATTEMPT_USAGE: u64 = 1 << 1;
    /// The retired FB_PREPARED_ESTIMATES fact bit.
    pub const FB_PREPARED_ESTIMATES: u64 = 1 << 2;

    #[cfg(test)]
    #[test]
    fn they_are_the_plane_s_retired_words() {
        use crate::plane::{RETIRED_TAGS, RETIRED_VALUES};
        assert!(RECORDS.iter().all(|tag| RETIRED_TAGS.contains(tag)));
        assert!(RETIRED_VALUES.contains(&("FB_ATTEMPT_USAGE", FB_ATTEMPT_USAGE as u32)));
        assert!(RETIRED_VALUES.contains(&("FB_PREPARED_ESTIMATES", FB_PREPARED_ESTIMATES as u32)));
    }
}

/// Core's own carrier numbers (1.6.0) where core names a far-end transport itself (far-end selection,
/// the held-request channel, framers). A plugin states CARRIER_DEFAULT (+ a T_PROTOCOL word) and the
/// loader refuses these numbers from it in UP_CARRIER, UP_NEW and CHANNEL.
pub mod core_carrier {
    /// Request/reply over HTTP; the held-request channel.
    pub const HTTP: u32 = 1;
    /// Framed messages over HTTP/2.
    pub const FRAMED_MESSAGES: u32 = 2;
    /// Duplex messages over an upgraded stream.
    pub const FRAMED_DUPLEX: u32 = 3;
}

/// The one place the bounds of a plane's W_* wants are held: the plugin loader proves an answer's accept grammar
/// against them, the kernel reads the proved wants and judges none of it again (INTERFACE-MOVE MC1).
pub mod wants {
    /// The longest sticky-routing key (W_STICKY; §8.6 round 13).
    pub const STICKY_KEY_MAX: usize = 256;

    /// The most W_NEEDS the walk an RV_ACCEPT states may carry.
    pub const ACCEPT_NEEDS_MAX: usize = 16;

    /// Whether `key` is a W_* want key (0x100..=0x1FF, §8.6: the wants a FORWARD, or an RV_ACCEPT, states).
    #[must_use]
    pub fn is_want(key: u32) -> bool {
        (0x100..0x200).contains(&key)
    }
}
