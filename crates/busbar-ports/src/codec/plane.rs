// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane request encoders and describe decoders (IF §8.8). Core builds every plane record it hands a plane here,
//! and reads the plane describe items K6 and K7 need here; the L8 adapter and the K8 serving code call them.

use busbar_plugin_abi::fail::{fact, refused};
pub use busbar_plugin_abi::need::need::{
    credential_mint, credential_revoke, decode_credential_answer, CredentialResult,
};
use busbar_plugin_abi::plane::{self, tag};
use busbar_plugin_abi::records::{tag as generic, Full, RecErr, Records, U32Rec, Writer};
use busbar_plugin_abi::types::Pair;
use zerocopy::IntoBytes;

use crate::plane::{MemberSetAnswer, ObservedAnswer, TrustAnswer, WorkAnswer};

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

/// §8.6 RefusalRec: the status core chose is clamped into 400..=599, and its text is at most 300 bytes.
const REFUSAL_STATUS_MIN: u16 = 400;
const REFUSAL_STATUS_MAX: u16 = 599;
const REFUSAL_TEXT_MAX: usize = 300;
/// §8.6 TrustAns: the algorithm or critical member a TRUST_VERIFY verdict names, core-cut to 128 bytes.
const TRUST_NAMED_MAX: usize = 128;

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
    let minted = minted.filter(|_| status == busbar_plugin_abi::need::need_status::OK);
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

/// One answer to a SIGN, as [`encode_signed`] writes it.
pub enum SignedAnswer<'a> {
    /// SIGN_JWS_COMPACT: the compact JWS is the tail.
    Compact { check: u32, jws: &'a str },
    /// SIGN_JWS_DETACHED: the tail is nested SG_PROTECTED + SG_SIGNATURE.
    Detached {
        check: u32,
        protected: &'a str,
        signature: &'a str,
    },
    /// A REFUSED code (generic, < 0x100); no tail.
    Refused { check: u32, status: u32 },
}

/// One SIGNED per SIGN, in intent order.
pub fn encode_signed(w: &mut impl Writer, answers: &[SignedAnswer<'_>]) -> Result<(), Full> {
    for answer in answers {
        match answer {
            SignedAnswer::Compact { check, jws } => {
                let ans = plane::SignedRec {
                    check: *check,
                    status: 0,
                };
                w.put_pod_tail(tag::SIGNED, &ans, jws.as_bytes())?;
            }
            SignedAnswer::Detached {
                check,
                protected,
                signature,
            } => {
                let ans = plane::SignedRec {
                    check: *check,
                    status: 0,
                };
                w.put_pod_nested_reply(tag::SIGNED, &ans, |nested| {
                    nested.put_text(tag::SG_PROTECTED, protected)?;
                    nested.put_text(tag::SG_SIGNATURE, signature)
                })?;
            }
            SignedAnswer::Refused { check, status } => {
                let ans = plane::SignedRec {
                    check: *check,
                    status: *status,
                };
                w.put_pod(tag::SIGNED, &ans)?;
            }
        }
    }
    Ok(())
}

/// P_OBSERVED: OBS_SCOPE_ANS (check, status, scope id) and OBS_RECEIPT (check, status, receipt), in intent order.
pub fn encode_observed(w: &mut impl Writer, answers: &[ObservedAnswer<'_>]) -> Result<(), Full> {
    for answer in answers {
        match answer {
            ObservedAnswer::Scope {
                check,
                status,
                scope,
            } => {
                let ans = plane::ObsScopeAns {
                    check: *check,
                    status: *status,
                };
                let id = scope.as_ref().map_or(&[][..], |id| &id[..]);
                w.put_pod_tail(tag::OBS_SCOPE_ANS, &ans, id)?;
            }
            ObservedAnswer::Receipt {
                check,
                status,
                receipt,
            } => {
                let ans = plane::ObsReceipt {
                    check: *check,
                    status: *status,
                };
                w.put_pod_tail(tag::OBS_RECEIPT, &ans, receipt)?;
            }
        }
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
mod tests {
    //! W1-A10: the plane encoders and describe decoders of IF §8.8, read back with the generic reader (§3.1).

    use busbar_plugin_abi::records::{FactRec, PairRec, Rec, Reply};
    use busbar_plugin_abi::types::{Bytes, Str};

    use super::*;
    use crate::plane::{RunUsage, TrustItem};

    fn recs(bytes: &[u8]) -> Vec<Rec<'_>> {
        Records::new(bytes)
            .collect::<Result<Vec<_>, _>>()
            .expect("the encoder writes well-framed records")
    }

    fn texts<'a>(records: &[Rec<'a>], want: u16) -> Vec<&'a str> {
        records
            .iter()
            .map(|rec| {
                assert_eq!(rec.tag, want);
                rec.text().expect("UTF-8")
            })
            .collect()
    }

    #[test]
    fn a_refusal_is_one_record_with_its_status_code_and_text() {
        let mut w = Reply::new();
        encode_refusal(&mut w, 403, refused::R_DENIED, "denied by policy").expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tag, tag::REFUSAL);
        let (head, text) = records[0]
            .pod_tail::<plane::RefusalRec>()
            .expect("RefusalRec");
        assert_eq!((head.status, head.code), (403, refused::R_DENIED));
        assert_eq!(text, b"denied by policy");
    }

    #[test]
    fn a_refusal_status_is_clamped_and_its_text_cut_at_a_char_boundary() {
        let mut long = "a".repeat(299);
        long.push('é'); // bytes 299..301: a 300-byte cut would split it
        let mut w = Reply::new();
        encode_refusal(&mut w, 200, refused::R_INVALID, &long).expect("fits");
        encode_refusal(&mut w, 700, refused::R_INVALID, "").expect("fits");
        let records = recs(w.as_bytes());
        let (low, text) = records[0]
            .pod_tail::<plane::RefusalRec>()
            .expect("RefusalRec");
        assert_eq!(low.status, 400);
        assert_eq!(text, "a".repeat(299).as_bytes());
        let (high, empty) = records[1]
            .pod_tail::<plane::RefusalRec>()
            .expect("RefusalRec");
        assert_eq!(high.status, 599);
        assert!(empty.is_empty());
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "generic code")]
    fn a_kind_code_in_a_refusal_is_a_core_bug() {
        let mut w = Reply::new();
        let _ = encode_refusal(&mut w, 403, 0x100, "kind code");
    }

    #[test]
    fn an_upstream_head_is_status_pairs_then_the_tls_facts() {
        let mut w = Reply::new();
        let pairs = [Pair {
            name: Str::EMPTY,
            value: Bytes::EMPTY,
        }];
        encode_upstream_head(&mut w, 201, &pairs, Some(true), Some(false)).expect("fits");
        encode_upstream_head(&mut w, 502, &[], None, None).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 5);
        assert_eq!(records[0].tag, generic::H_STATUS);
        assert_eq!(records[0].pod::<U32Rec>().expect("U32Rec").value, 201);
        assert_eq!(records[1].tag, generic::PAIR);
        assert_eq!(records[1].pair().expect("pair shape"), ("", &b""[..]));
        assert_eq!(records[1].body.len(), size_of::<PairRec>());
        let pin = records[2].pod::<FactRec>().expect("FactRec");
        assert_eq!(
            (records[2].tag, pin.key, pin.value),
            (generic::FACT, fact::FACT_TLS_PIN, 1)
        );
        let id = records[3].pod::<FactRec>().expect("FactRec");
        assert_eq!(
            (records[3].tag, id.key, id.value),
            (generic::FACT, fact::FACT_TLS_CLIENT_ID, 0)
        );
        // The second head: no pin and no client identity configured, so no facts.
        assert_eq!(records[4].tag, generic::H_STATUS);
        assert_eq!(records[4].pod::<U32Rec>().expect("U32Rec").value, 502);
    }

    #[test]
    fn committed_answers_are_one_record_each_in_answer_order() {
        let mut w = Reply::new();
        let answers = [
            (1, 1, 0, 0),
            (2, 2, 3, 0),
            (3, 0, 0, refused::R_RATE_LIMITED),
        ];
        encode_committed(&mut w, &answers).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 3);
        for (rec, want) in records.iter().zip(answers) {
            assert_eq!(rec.tag, tag::COMMITTED);
            let got = rec.pod::<plane::CommittedRec>().expect("CommittedRec");
            assert_eq!((got.check, got.outcome, got.failed, got.status), want);
        }
    }

    #[test]
    fn trust_answers_carry_item_states_or_the_named_member() {
        let items = [
            TrustItem {
                name: "search",
                verdict: plane::DISTRUST_NONE,
                approved: Some([1; 32]),
                sighted: Some([2; 32]),
            },
            TrustItem {
                name: "fetch",
                verdict: plane::DISTRUST_NOT_APPROVED,
                approved: None,
                sighted: Some([3; 32]),
            },
        ];
        let answers = [
            TrustAnswer {
                check: 7,
                verdict: plane::DISTRUST_CHANGED,
                catalog: None,
                items: &items,
                named: "",
            },
            TrustAnswer {
                check: 8,
                verdict: plane::SIGNED_ALGORITHM,
                catalog: None,
                items: &[],
                named: "HS256",
            },
            TrustAnswer {
                check: 9,
                verdict: plane::SIGNED_VERIFIED,
                catalog: None,
                items: &[],
                named: "",
            },
        ];
        let mut w = Reply::new();
        encode_trust_answers(&mut w, &answers).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 3);

        assert_eq!(records[0].tag, tag::TRUST_ANS);
        let (ans, tail) = records[0].pod_tail::<plane::TrustAns>().expect("TrustAns");
        assert_eq!((ans.check, ans.verdict), (7, plane::DISTRUST_CHANGED));
        let states = recs(tail);
        assert_eq!(states.len(), 2);
        assert_eq!(states[0].tag, tag::TR_ITEM_STATE);
        let (first, rest) = states[0]
            .pod_tail::<plane::TrustItemState>()
            .expect("state");
        assert_eq!(
            (first.verdict, first.flags, first.name_len, first._r),
            (
                plane::DISTRUST_NONE,
                plane::TS_APPROVED | plane::TS_SIGHTED,
                6,
                0
            )
        );
        let mut want = b"search".to_vec();
        want.extend_from_slice(&[1; 32]);
        want.extend_from_slice(&[2; 32]);
        assert_eq!(rest, &want[..]);
        let (second, rest) = states[1]
            .pod_tail::<plane::TrustItemState>()
            .expect("state");
        assert_eq!(
            (second.verdict, second.flags, second.name_len),
            (plane::DISTRUST_NOT_APPROVED, plane::TS_SIGHTED, 5)
        );
        let mut want = b"fetch".to_vec();
        want.extend_from_slice(&[3; 32]);
        assert_eq!(rest, &want[..]);

        let (ans, tail) = records[1].pod_tail::<plane::TrustAns>().expect("TrustAns");
        assert_eq!(
            (ans.check, ans.verdict, tail),
            (8, plane::SIGNED_ALGORITHM, &b"HS256"[..])
        );
        let (ans, tail) = records[2].pod_tail::<plane::TrustAns>().expect("TrustAns");
        assert_eq!((ans.check, ans.verdict), (9, plane::SIGNED_VERIFIED));
        assert!(tail.is_empty());
    }

    #[test]
    fn a_named_member_is_cut_to_128_bytes_at_a_char_boundary() {
        let mut named = "x".repeat(127);
        named.push('ü');
        let answers = [TrustAnswer {
            check: 1,
            verdict: plane::SIGNED_CRITICAL,
            catalog: None,
            items: &[],
            named: &named,
        }];
        let mut w = Reply::new();
        encode_trust_answers(&mut w, &answers).expect("fits");
        let records = recs(w.as_bytes());
        let (_, tail) = records[0].pod_tail::<plane::TrustAns>().expect("TrustAns");
        assert_eq!(tail, "x".repeat(127).as_bytes());
    }

    #[test]
    fn trust_state_carries_catalog_even_without_items() {
        let mut w = Reply::new();
        encode_trust_answers(
            &mut w,
            &[TrustAnswer {
                check: 9,
                verdict: plane::DISTRUST_NONE,
                catalog: Some([42; 32]),
                items: &[],
                named: "",
            }],
        )
        .expect("fits");
        let records = recs(w.as_bytes());
        let (answer, tail) = records[0].pod_tail::<plane::TrustAns>().expect("answer");
        assert_eq!(answer.check, 9);
        let state = recs(tail);
        assert_eq!(state.len(), 1);
        assert_eq!(state[0].tag, tag::TR_CATALOG);
        assert_eq!(state[0].body, [42; 32]);
    }

    #[test]
    fn a_catalog_is_one_cat_member_text_per_member() {
        let mut w = Reply::new();
        encode_catalog(&mut w, &["gpt-5", "claude-opus", ""]).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(
            texts(&records, tag::CAT_MEMBER),
            ["gpt-5", "claude-opus", ""]
        );
        // `texts` holds every record to CAT_MEMBER: core states no CAT_MODEL beside it.
    }

    #[test]
    fn lookup_hits_carry_the_lookup_index_then_key_and_value() {
        let mut w = Reply::new();
        let hits: [(u32, &[u8], &[u8]); 2] = [(0, b"task/1", b"{\"s\":1}"), (2, b"k", b"")];
        encode_lookup_hits(&mut w, &hits).expect("fits");
        encode_chain_state(&mut w, 2, 9, 4).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 3);
        for (rec, (lookup, key, value)) in records.iter().zip(hits) {
            assert_eq!(rec.tag, tag::LOOKUP_HIT);
            let (hit, tail) = rec.pod_tail::<plane::LookupHit>().expect("LookupHit");
            assert_eq!(hit.lookup, lookup);
            assert_eq!(hit.key_len as usize, key.len());
            let (k, v) = tail.split_at(key.len());
            assert_eq!((k, v), (key, value));
        }
        assert_eq!(records[2].tag, tag::CHAIN_STATE);
        let state = records[2].pod::<plane::ChainState>().expect("ChainState");
        assert_eq!(
            (state.lookup, state._r, state.len, state.broken_at),
            (2, 0, 9, 4)
        );
    }

    #[test]
    fn entitle_and_judge_answers_are_one_record_each() {
        let mut w = Reply::new();
        encode_entitle_answers(&mut w, &[(4, true), (5, false)]).expect("fits");
        encode_judged(
            &mut w,
            &[(6, plane::DEST_ALLOWED), (7, plane::DEST_INTERNAL)],
        )
        .expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 4);
        let granted: Vec<_> = records[..2]
            .iter()
            .map(|rec| {
                assert_eq!(rec.tag, tag::ENTITLE_ANS);
                let ans = rec.pod::<plane::EntitleAns>().expect("EntitleAns");
                (ans.check, ans.granted)
            })
            .collect();
        assert_eq!(granted, [(4, 1), (5, 0)]);
        let judged: Vec<_> = records[2..]
            .iter()
            .map(|rec| {
                assert_eq!(rec.tag, tag::JUDGE_ANS);
                let ans = rec.pod::<plane::JudgeAns>().expect("JudgeAns");
                (ans.check, ans.verdict)
            })
            .collect();
        assert_eq!(
            judged,
            [(6, plane::DEST_ALLOWED), (7, plane::DEST_INTERNAL)]
        );
    }

    #[test]
    fn pool_health_answers_round_trip_in_intent_order_and_a_refusal_carries_no_count() {
        let answers = [
            MemberSetAnswer {
                check: 8,
                status: 0,
                usable: true,
                inflight: 3,
                trip_count: 5,
            },
            MemberSetAnswer {
                check: 9,
                status: 0,
                usable: false,
                inflight: 0,
                trip_count: u64::MAX,
            },
            MemberSetAnswer {
                check: 10,
                status: refused::R_NOT_FOUND,
                usable: true,
                inflight: 7,
                trip_count: 2,
            },
        ];
        let mut w = Reply::new();
        encode_set_answers(&mut w, &answers).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 3);
        let read: Vec<_> = records
            .iter()
            .map(|rec| {
                assert_eq!(rec.tag, tag::MEMBER_SET_HEALTH_ANS);
                let (ans, tail) = rec.pod_tail::<plane::MemberSetAns>().expect("MemberSetAns");
                assert!(tail.is_empty(), "MEMBER_SET_HEALTH_ANS has no tail");
                assert_eq!(ans._r, 0);
                (
                    ans.check,
                    ans.status,
                    ans.usable,
                    ans.inflight,
                    ans.trip_count,
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                (8, 0, 1, 3, 5),
                (9, 0, 0, 0, u64::MAX),
                (10, refused::R_NOT_FOUND, 0, 0, 0),
            ]
        );
    }

    #[test]
    fn observed_answers_keep_intent_order_with_their_tails() {
        let answers = [
            ObservedAnswer::Scope {
                check: 1,
                status: plane::OBS_READY,
                scope: Some([9; 32]),
            },
            ObservedAnswer::Receipt {
                check: 2,
                status: plane::OBS_ACCEPTED,
                receipt: b"receipt-1",
            },
            ObservedAnswer::Scope {
                check: 3,
                status: plane::OBS_REFUSED,
                scope: None,
            },
        ];
        let mut w = Reply::new();
        encode_observed(&mut w, &answers).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].tag, tag::OBS_SCOPE_ANS);
        let (ans, tail) = records[0]
            .pod_tail::<plane::ObsScopeAns>()
            .expect("ObsScopeAns");
        assert_eq!(
            (ans.check, ans.status, tail),
            (1, plane::OBS_READY, &[9u8; 32][..])
        );
        assert_eq!(records[1].tag, tag::OBS_RECEIPT);
        let (ans, tail) = records[1]
            .pod_tail::<plane::ObsReceipt>()
            .expect("ObsReceipt");
        assert_eq!(
            (ans.check, ans.status, tail),
            (2, plane::OBS_ACCEPTED, &b"receipt-1"[..])
        );
        assert_eq!(records[2].tag, tag::OBS_SCOPE_ANS);
        let (ans, tail) = records[2]
            .pod_tail::<plane::ObsScopeAns>()
            .expect("ObsScopeAns");
        assert_eq!((ans.check, ans.status), (3, plane::OBS_REFUSED));
        assert!(tail.is_empty());
    }

    #[test]
    fn work_answers_nest_the_reference_then_the_target() {
        let answers = [
            WorkAnswer {
                check: 1,
                status: 0,
                state: plane::WORK_LIVE,
                reference: "wk-1",
                target: "",
            },
            WorkAnswer {
                check: 2,
                status: 0,
                state: plane::WORK_LIVE,
                reference: "wk-1",
                target: "/v1/example/abc?alt=sse",
            },
            WorkAnswer {
                check: 3,
                status: refused::R_UNSUPPORTED,
                state: 0,
                reference: "",
                target: "",
            },
        ];
        let mut w = Reply::new();
        encode_work_answers(&mut w, &answers).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 3);
        type Want<'a> = (u32, u32, u32, &'a [(u16, &'a str)]);
        let want: [Want<'_>; 3] = [
            (1, 0, plane::WORK_LIVE, &[(tag::WK_REF, "wk-1")]),
            (
                2,
                0,
                plane::WORK_LIVE,
                &[
                    (tag::WK_REF, "wk-1"),
                    (tag::WK_TARGET, "/v1/example/abc?alt=sse"),
                ],
            ),
            (3, refused::R_UNSUPPORTED, 0, &[]),
        ];
        for (rec, (check, status, state, nested)) in records.iter().zip(want) {
            assert_eq!(rec.tag, tag::WORK_ANS);
            let (ans, tail) = rec.pod_tail::<plane::WorkAns>().expect("WorkAns");
            assert_eq!(
                (ans.check, ans.status, ans.state, ans._r),
                (check, status, state, 0)
            );
            let got: Vec<_> = recs(tail)
                .iter()
                .map(|r| (r.tag, r.text().expect("UTF-8")))
                .collect();
            assert_eq!(got, nested);
        }
    }

    #[test]
    fn the_provider_schema_is_at_most_one_text() {
        let mut none = Reply::new();
        none.put_text(tag::D_PROVIDER_PROTOCOL, "anthropic")
            .expect("fits");
        assert_eq!(
            decode_provider_schema(Records::new(none.as_bytes())),
            Ok(None)
        );

        let schema = r#"{"type":"object","properties":{"error_map":{"type":"object"}}}"#;
        let mut one = Reply::new();
        one.put_text(tag::D_PROVIDER_PROTOCOL, "anthropic")
            .expect("fits");
        one.put_text(tag::D_PROVIDER_SCHEMA, schema).expect("fits");
        assert_eq!(
            decode_provider_schema(Records::new(one.as_bytes())),
            Ok(Some(schema))
        );

        let mut two = Reply::new();
        two.put_text(tag::D_PROVIDER_SCHEMA, schema).expect("fits");
        two.put_text(tag::D_PROVIDER_SCHEMA, schema).expect("fits");
        assert_eq!(
            decode_provider_schema(Records::new(two.as_bytes())),
            Err(RecErr::Size)
        );

        let mut bad = Reply::new();
        bad.put(tag::D_PROVIDER_SCHEMA, &[0xff, 0xfe])
            .expect("fits");
        assert_eq!(
            decode_provider_schema(Records::new(bad.as_bytes())),
            Err(RecErr::Utf8)
        );
        // A framing error anywhere in the describe answer is the decoder's error.
        let mut cut = one.as_bytes().to_vec();
        cut.truncate(cut.len() - 8);
        assert_eq!(
            decode_provider_schema(Records::new(&cut)),
            Err(RecErr::Truncated)
        );
    }

    #[test]
    fn a_chan_attach_is_one_ch_attach_record_with_the_ready_tail() {
        let mut w = Reply::new();
        encode_chan_attach(&mut w, 7, 9, true, b"tail-bytes").expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tag, tag::CH_ATTACH);
        let (head, tail) = records[0]
            .pod_tail::<plane::ChanAttach>()
            .expect("ChanAttach");
        assert_eq!((head.generation, head.slot, head.greet), (7, 9, 1));
        assert_eq!(head._r, 0);
        assert_eq!(tail, b"tail-bytes");

        let mut w = Reply::new();
        encode_chan_attach(&mut w, 1, 2, false, &[]).expect("fits");
        let records = recs(w.as_bytes());
        let (head, tail) = records[0]
            .pod_tail::<plane::ChanAttach>()
            .expect("ChanAttach");
        assert_eq!(head.greet, 0);
        assert!(tail.is_empty());
    }

    #[test]
    fn credential_results_echo_each_check_and_only_a_successful_mint_carries_a_bearer() {
        use busbar_plugin_abi::need::need_status::{DENIED, OK};
        let mut reply = Reply::new();
        credential_answer(&mut reply, 1, OK, 50, Some(("first", "signed"))).unwrap();
        credential_answer(&mut reply, 2, OK, 0, None).unwrap();
        credential_answer(&mut reply, 3, DENIED, 50, Some(("hidden", "secret"))).unwrap();
        let records = recs(reply.as_bytes());
        let [mint, revoke, refusal] = records.as_slice() else {
            panic!("three results")
        };
        assert!(matches!(
            decode_credential_answer(*mint),
            Ok((
                1,
                CredentialResult::Minted {
                    id: "first",
                    token: "signed",
                    exp: 50
                }
            ))
        ));
        assert!(matches!(
            decode_credential_answer(*revoke),
            Ok((2, CredentialResult::Revoked))
        ));
        assert!(matches!(
            decode_credential_answer(*refusal),
            Ok((3, CredentialResult::Refused(DENIED)))
        ));

        let mut malformed = Reply::new();
        malformed
            .put_pod_tail(
                tag::CREDENTIAL_ANS,
                &plane::CredentialAns {
                    check: 3,
                    status: DENIED,
                    exp: 0,
                },
                b"unexpected payload",
            )
            .unwrap();
        assert!(decode_credential_answer(recs(malformed.as_bytes())[0]).is_err());
    }

    #[test]
    fn an_issued_credential_reads_back_and_a_refusal_carries_no_text_and_no_expiry() {
        let mut w = Reply::new();
        encode_issued(&mut w, &[(1, 0, 99, "bbt1.x"), (2, 4, 99, "never sent")]).expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|rec| rec.tag == tag::I_ISSUED));
        let (ok, text) = records[0]
            .pod_tail::<plane::IssuedRec>()
            .expect("IssuedRec");
        assert_eq!(
            (ok.check, ok.status, ok.expires_at_s, text),
            (1, 0, 99, &b"bbt1.x"[..])
        );
        let (no, text) = records[1]
            .pod_tail::<plane::IssuedRec>()
            .expect("IssuedRec");
        assert_eq!(
            (no.check, no.status, no.expires_at_s, text.len()),
            (2, 4, 0, 0)
        );
    }

    #[test]
    fn signed_answers_read_back_in_intent_order() {
        let mut w = Reply::new();
        encode_signed(
            &mut w,
            &[
                SignedAnswer::Compact {
                    check: 3,
                    jws: "h.p.s",
                },
                SignedAnswer::Detached {
                    check: 4,
                    protected: "P",
                    signature: "S",
                },
                SignedAnswer::Refused {
                    check: 5,
                    status: refused::R_UNSUPPORTED,
                },
            ],
        )
        .expect("fits");
        let records = recs(w.as_bytes());
        assert_eq!(records.len(), 3);
        let (compact, tail) = records[0]
            .pod_tail::<plane::SignedRec>()
            .expect("SignedRec");
        assert_eq!((compact.check, compact.status, tail), (3, 0, &b"h.p.s"[..]));
        let (detached, tail) = records[1]
            .pod_tail::<plane::SignedRec>()
            .expect("SignedRec");
        assert_eq!((detached.check, detached.status), (4, 0));
        let nested = recs(tail);
        assert_eq!(
            (nested[0].tag, nested[0].text().expect("text")),
            (tag::SG_PROTECTED, "P")
        );
        assert_eq!(
            (nested[1].tag, nested[1].text().expect("text")),
            (tag::SG_SIGNATURE, "S")
        );
        let (refused_ans, tail) = records[2]
            .pod_tail::<plane::SignedRec>()
            .expect("SignedRec");
        assert_eq!(
            (refused_ans.check, refused_ans.status, tail.len()),
            (5, refused::R_UNSUPPORTED, 0)
        );
    }

    /// One RUN_USAGE body: its nested records, in the order given.
    fn run_usage_body(records: &[(u16, &[u8])]) -> Reply {
        let mut w = Reply::new();
        for (tag, body) in records {
            w.put(*tag, body).expect("fits");
        }
        w
    }

    #[test]
    fn run_usage_reads_the_run_id_then_its_evidence_digest() {
        let w = run_usage_body(&[(tag::RUN_ID, b"wk-1"), (tag::RUN_EVIDENCE, &[7; 32])]);
        let run = decode_run_usage(w.as_bytes()).expect("a well-formed RUN_USAGE");
        assert_eq!(
            run,
            RunUsage {
                run: "wk-1",
                evidence: [7; 32],
            }
        );
        let longest = "w".repeat(MAX_RUN_ID);
        let w = run_usage_body(&[
            (tag::RUN_ID, longest.as_bytes()),
            (tag::RUN_EVIDENCE, &[0; 32]),
        ]);
        assert_eq!(
            decode_run_usage(w.as_bytes())
                .expect("a run id of the WK_REF bound")
                .run,
            longest
        );
    }

    #[test]
    fn run_usage_that_names_no_run_or_no_whole_digest_is_refused() {
        let too_long = "w".repeat(MAX_RUN_ID + 1);
        let broken: [&[(u16, &[u8])]; 8] = [
            &[],
            &[(tag::RUN_ID, b"wk-1")],
            &[(tag::RUN_EVIDENCE, &[7; 32])],
            &[(tag::RUN_ID, b""), (tag::RUN_EVIDENCE, &[7; 32])],
            &[
                (tag::RUN_ID, too_long.as_bytes()),
                (tag::RUN_EVIDENCE, &[7; 32]),
            ],
            &[(tag::RUN_ID, b"wk-1"), (tag::RUN_EVIDENCE, &[7; 31])],
            &[(tag::RUN_EVIDENCE, &[7; 32]), (tag::RUN_ID, b"wk-1")],
            &[
                (tag::RUN_ID, b"wk-1"),
                (tag::RUN_EVIDENCE, &[7; 32]),
                (tag::RUN_ID, b"wk-2"),
            ],
        ];
        for records in broken {
            let w = run_usage_body(records);
            assert!(
                decode_run_usage(w.as_bytes()).is_err(),
                "refused: {records:?}"
            );
        }
        let w = run_usage_body(&[(tag::RUN_ID, &[0xff, 0xfe]), (tag::RUN_EVIDENCE, &[7; 32])]);
        assert!(decode_run_usage(w.as_bytes()).is_err(), "a run id is text");
    }
}
