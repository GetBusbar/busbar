// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook request encoders and describe decoders (IF §8.8).

use busbar_plugin_sdk::kinds::hook::hook::{
    self as abi, tag, BudgetRec, CostTermRec, Points, B_HAS_SPEND, COST_UNPRICED,
};
use busbar_plugin_sdk::records::{Full, RecErr, Records, Writer};

use crate::hook::{BudgetIn, CandidateIn, CostTermIn, HookView};
use crate::FactRef;

/// The most D_WORD items one describe answer may carry.
const MAX_WORDS: usize = 8;
/// The longest strategy word, in bytes.
const MAX_WORD_LEN: usize = 32;

/// The D_POINTS mask bit of a decision point.
const fn point_bit(point: u32) -> u32 {
    1 << point
}

/// `[a-z][a-z0-9_-]{0,31}`.
fn word_ok(w: &str) -> bool {
    let b = w.as_bytes();
    b.len() <= MAX_WORD_LEN
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// Round 12: every D_WORD item of one describe answer (validated: word grammar, at most 8, POINT_ROUTE declared).
pub fn decode_words(describe: Records<'_>) -> Result<Vec<Box<str>>, RecErr> {
    let mut words: Vec<Box<str>> = Vec::new();
    let mut route = false;
    for rec in describe {
        let rec = rec?;
        match rec.tag {
            tag::D_POINTS => {
                let p: Points = rec.pod()?;
                route |= p.mask & point_bit(abi::POINT_ROUTE) != 0;
            }
            tag::D_WORD => {
                let w = rec.text()?;
                if words.len() == MAX_WORDS || !word_ok(w) {
                    return Err(RecErr::Size);
                }
                words.push(w.into());
            }
            _ => {}
        }
    }
    if !words.is_empty() && !route {
        return Err(RecErr::Size);
    }
    Ok(words)
}

/// The content type of the conversation a view carries (`busbar_plugin_sdk::vocab::conversation1`):
/// the word a hook selects the CONTENT document by (S_CONTENT_TYPE).
pub const CONVERSATION_TYPE: &str = "conversation1";

/// A number's decimal text, written into `buf`.
fn decimal(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[at..];
        }
    }
}

/// The view core builds once per decision point: signals, candidates, and the optional parts.
/// Order: FACT/FACT_TEXT, P_FIELD*, CANDIDATE*, BUDGET*, S_CONTENT_TYPE + CONTENT, BODY, ID_*.
pub fn encode_view(w: &mut impl Writer, v: &HookView<'_>) -> Result<(), Full> {
    for (key, fact) in v.signals {
        match *fact {
            FactRef::U(n) => w.put_fact(*key, n)?,
            FactRef::Text(s) => w.put_fact_text(*key, s)?,
        }
    }
    for (name, value) in v.fields {
        let mut buf = [0u8; 20];
        let text = match *value {
            FactRef::U(n) => decimal(n, &mut buf),
            FactRef::Text(s) => s.as_bytes(),
        };
        w.put_pair(tag::P_FIELD, name, text)?;
    }
    // One name buffer for every capacity attribute of the view; nothing is allocated for a view
    // whose members state no capacity.
    let mut name = String::new();
    for c in v.candidates {
        candidate(w, c, &mut name)?;
    }
    for b in v.budgets {
        budget(w, b)?;
    }
    if let Some(c) = v.conversation {
        w.put_fact_text(
            abi::S_CONTENT_TYPE,
            v.content_type.unwrap_or(CONVERSATION_TYPE),
        )?;
        w.put(tag::CONTENT, c)?;
    }
    if let Some(b) = v.body {
        w.put(tag::BODY, b)?;
    }
    if let Some(ids) = v.identity {
        // Core-built ID_SUBJECT, ID_GROUP*, ID_CLAIM* records, copied record for record. A malformed
        // tail is core's own bug; it ends the copy rather than putting half a record on the wire.
        for rec in Records::new(ids) {
            let Ok(rec) = rec else { break };
            w.put(rec.tag, rec.body)?;
        }
    }
    Ok(())
}

/// The prefix of a capacity attribute's name (C_TAG_PAIR `capacity.<name>`), the operator's tag form.
pub const CAPACITY_PREFIX: &str = "capacity.";

fn candidate(w: &mut impl Writer, c: &CandidateIn<'_>, name: &mut String) -> Result<(), Full> {
    w.put_pod_nested(tag::CANDIDATE, &c.rec, |tail| {
        tail.put_text(tag::C_MEMBER, c.member)?;
        tail.put_text(tag::C_PROVIDER, c.provider)?;
        if let Some(t) = c.tier {
            tail.put_text(tag::C_TIER, t)?;
        }
        for t in c.tags {
            tail.put_text(tag::C_TAG, t)?;
        }
        // Each capacity the member states, as one generic named attribute; core reads no name.
        for (capacity, amount) in c.capacity {
            name.clear();
            name.push_str(CAPACITY_PREFIX);
            name.push_str(capacity);
            let mut buf = [0u8; 20];
            tail.put_pair(tag::C_TAG_PAIR, name, decimal(*amount, &mut buf))?;
        }
        for t in c.cost_terms {
            cost_term(tail, t)?;
        }
        Ok(())
    })
}

fn cost_term(w: &mut impl Writer, t: &CostTermIn<'_>) -> Result<(), Full> {
    let rec = CostTermRec {
        price_per_unit: t.price_per_unit.unwrap_or(f64::NAN),
        expected_units: t.expected_units,
        flags: if t.price_per_unit.is_none() {
            COST_UNPRICED
        } else {
            0
        },
        _r: 0,
    };
    w.put_pod_tail(tag::C_COST_TERM, &rec, t.class.as_bytes())
}

fn budget(w: &mut impl Writer, b: &BudgetIn<'_>) -> Result<(), Full> {
    let rec = BudgetRec {
        remaining_micros: b.remaining_micros,
        spend_micros_at_current_rate: b.spend_micros_at_current_rate.unwrap_or(0),
        window_start_s: b.window_start_s,
        flags: if b.spend_micros_at_current_rate.is_some() {
            B_HAS_SPEND
        } else {
            0
        },
        _r: 0,
    };
    w.put_pod_nested(tag::BUDGET, &rec, |tail| {
        tail.put_text(tag::B_ID, b.id)?;
        tail.put_text(tag::B_PERIOD, b.period)?;
        if let Some(g) = b.group {
            tail.put_text(tag::B_GROUP, g)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook::{BudgetIn, CandidateIn, CostTermIn};
    use crate::FactRef;
    use busbar_plugin_sdk::kinds::hook::hook::{
        self as abi, tag, BudgetRec, CandidateRec, CostTermRec, Points,
    };
    use busbar_plugin_sdk::records::{tag as gtag, Reply};

    fn describe(points: Option<u32>, words: &[&str]) -> Reply {
        let mut r = Reply::new();
        if let Some(mask) = points {
            r.put_pod(tag::D_POINTS, &Points { mask, _r: 0 }).unwrap();
        }
        for w in words {
            r.put_text(tag::D_WORD, w).unwrap();
        }
        r
    }

    fn route_mask() -> u32 {
        1 << abi::POINT_ROUTE
    }

    #[test]
    fn words_are_returned_in_describe_order() {
        let d = describe(Some(route_mask()), &["cheapest", "least_busy", "a-b_9"]);
        let got = decode_words(Records::new(d.as_bytes())).unwrap();
        let got: Vec<&str> = got.iter().map(|w| &**w).collect();
        assert_eq!(got, ["cheapest", "least_busy", "a-b_9"]);
    }

    #[test]
    fn no_word_needs_no_points() {
        let d = describe(None, &[]);
        assert!(decode_words(Records::new(d.as_bytes())).unwrap().is_empty());
    }

    #[test]
    fn a_word_without_route_declared_is_refused() {
        let d = describe(Some(1 << abi::POINT_NOTIFY), &["cheapest"]);
        assert!(decode_words(Records::new(d.as_bytes())).is_err());
        let d = describe(None, &["cheapest"]);
        assert!(decode_words(Records::new(d.as_bytes())).is_err());
    }

    #[test]
    fn nine_words_are_refused_and_eight_pass() {
        let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
        let d = describe(Some(route_mask()), &names[..8]);
        assert_eq!(decode_words(Records::new(d.as_bytes())).unwrap().len(), 8);
        let d = describe(Some(route_mask()), &names);
        assert!(decode_words(Records::new(d.as_bytes())).is_err());
    }

    #[test]
    fn the_word_grammar_is_enforced() {
        let long = "a".repeat(33);
        let ok = "a".repeat(32);
        for bad in ["", "Cheap", "1x", "-x", "a b", "a.b", long.as_str()] {
            let d = describe(Some(route_mask()), &[bad]);
            assert!(decode_words(Records::new(d.as_bytes())).is_err(), "{bad:?}");
        }
        let d = describe(Some(route_mask()), &[ok.as_str()]);
        assert!(decode_words(Records::new(d.as_bytes())).is_ok());
    }

    #[test]
    fn a_non_utf8_word_is_refused() {
        let mut d = describe(Some(route_mask()), &[]);
        d.put(tag::D_WORD, &[0xff, 0xfe]).unwrap();
        assert!(decode_words(Records::new(d.as_bytes())).is_err());
    }

    fn cand(index: u32, flags: u32) -> CandidateRec {
        CandidateRec {
            index,
            flags,
            latency_ms: 40,
            budget_remaining_micros: -5,
            error_rate_ppm: 7,
            breaker: 0,
            rate_headroom_ppm: 9,
            latency_p95_ms: 0,
            weight: 2,
            available_concurrency: 4,
        }
    }

    fn recs(bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
        Records::new(bytes)
            .map(|r| {
                let r = r.unwrap();
                (r.tag, r.body.to_vec())
            })
            .collect()
    }

    #[test]
    fn a_view_is_signals_candidates_budgets_then_the_optional_parts() {
        let tags = ["t1", "t2"];
        let terms = [
            CostTermIn {
                class: "input",
                price_per_unit: Some(0.5),
                expected_units: 10.0,
            },
            CostTermIn {
                class: "output",
                price_per_unit: None,
                expected_units: 2.0,
            },
        ];
        let cands = [
            CandidateIn {
                rec: cand(0, abi::C_HAS_LATENCY | abi::C_HAS_BUDGET),
                member: "m0",
                provider: "p0",
                tier: Some("gold"),
                tags: &tags,
                capacity: &[],
                cost_terms: &terms,
            },
            CandidateIn {
                rec: cand(1, 0),
                member: "m1",
                provider: "p1",
                tier: None,
                tags: &[],
                capacity: &[],
                cost_terms: &[],
            },
        ];
        let budgets = [
            BudgetIn {
                id: "b1",
                period: "day",
                group: Some("g"),
                remaining_micros: 100,
                spend_micros_at_current_rate: Some(30),
                window_start_s: 1234,
            },
            BudgetIn {
                id: "b2",
                period: "month",
                group: None,
                remaining_micros: -1,
                spend_micros_at_current_rate: None,
                window_start_s: 5,
            },
        ];
        let signals = [
            (abi::S_ATTEMPT, FactRef::U(2)),
            (abi::S_SET, FactRef::Text("main")),
        ];
        let fields = [
            ("tool_count", FactRef::U(3)),
            ("model", FactRef::Text("m-asked")),
            ("zero", FactRef::U(0)),
            ("most", FactRef::U(u64::MAX)),
        ];
        let v = HookView {
            signals: &signals,
            fields: &fields,
            candidates: &cands,
            budgets: &budgets,
            conversation: Some(b"{\"messages\":[]}"),
            content_type: None,
            body: Some(b"raw"),
            identity: None,
        };
        let mut w = Reply::new();
        encode_view(&mut w, &v).unwrap();
        let got = recs(w.as_bytes());
        let order: Vec<u16> = got.iter().map(|r| r.0).collect();
        assert_eq!(
            order,
            [
                gtag::FACT,
                gtag::FACT_TEXT,
                tag::P_FIELD,
                tag::P_FIELD,
                tag::P_FIELD,
                tag::P_FIELD,
                tag::CANDIDATE,
                tag::CANDIDATE,
                tag::BUDGET,
                tag::BUDGET,
                gtag::FACT_TEXT,
                tag::CONTENT,
                tag::BODY
            ]
        );
        let all = Records::new(w.as_bytes())
            .map(|r| r.unwrap())
            .collect::<Vec<_>>();
        // Each field is one pair, its number written as decimal text, in the order given.
        let pairs: Vec<(&str, &[u8])> = all[2..6].iter().map(|r| r.pair().unwrap()).collect();
        assert_eq!(
            pairs,
            [
                ("tool_count", b"3".as_slice()),
                ("model", b"m-asked".as_slice()),
                ("zero", b"0".as_slice()),
                ("most", b"18446744073709551615".as_slice()),
            ]
        );
        let (rec0, tail0) = all[6].pod_tail::<CandidateRec>().unwrap();
        assert_eq!(rec0.index, 0);
        assert_eq!(rec0.flags, abi::C_HAS_LATENCY | abi::C_HAS_BUDGET);
        assert_eq!(rec0.weight, 2);
        let inner = recs(tail0);
        let inner_tags: Vec<u16> = inner.iter().map(|r| r.0).collect();
        assert_eq!(
            inner_tags,
            [
                tag::C_MEMBER,
                tag::C_PROVIDER,
                tag::C_TIER,
                tag::C_TAG,
                tag::C_TAG,
                tag::C_COST_TERM,
                tag::C_COST_TERM
            ]
        );
        assert_eq!(inner[0].1, b"m0");
        assert_eq!(inner[2].1, b"gold");
        let nested0 = Records::new(tail0).collect::<Result<Vec<_>, _>>().unwrap();
        let (t0, c0) = nested0[5].pod_tail::<CostTermRec>().unwrap();
        assert_eq!(
            (t0.price_per_unit, t0.expected_units, t0.flags),
            (0.5, 10.0, 0)
        );
        assert_eq!(c0, b"input");
        let (t1, c1) = nested0[6].pod_tail::<CostTermRec>().unwrap();
        assert!(t1.price_per_unit.is_nan());
        assert_eq!(t1.flags, abi::COST_UNPRICED);
        assert_eq!(c1, b"output");
        // A candidate with no tier has no C_TIER record.
        let (_, tail1) = all[7].pod_tail::<CandidateRec>().unwrap();
        let t: Vec<u16> = recs(tail1).iter().map(|r| r.0).collect();
        assert_eq!(t, [tag::C_MEMBER, tag::C_PROVIDER]);
        // Budgets.
        let (b1, bt1) = all[8].pod_tail::<BudgetRec>().unwrap();
        assert_eq!(
            (
                b1.remaining_micros,
                b1.spend_micros_at_current_rate,
                b1.window_start_s,
                b1.flags
            ),
            (100, 30, 1234, abi::B_HAS_SPEND)
        );
        let t: Vec<u16> = recs(bt1).iter().map(|r| r.0).collect();
        assert_eq!(t, [tag::B_ID, tag::B_PERIOD, tag::B_GROUP]);
        let (b2, bt2) = all[9].pod_tail::<BudgetRec>().unwrap();
        assert_eq!((b2.spend_micros_at_current_rate, b2.flags), (0, 0));
        let t: Vec<u16> = recs(bt2).iter().map(|r| r.0).collect();
        assert_eq!(t, [tag::B_ID, tag::B_PERIOD]);
        // The conversation is the CONTENT document, its type stated just before it.
        let (head, kind) = all[10]
            .pod_tail::<busbar_plugin_sdk::records::FactTextRec>()
            .unwrap();
        assert_eq!(
            (head.key, kind),
            (abi::S_CONTENT_TYPE, CONVERSATION_TYPE.as_bytes())
        );
        assert_eq!(all[11].body, b"{\"messages\":[]}");
        assert_eq!(all[12].body, b"raw");
    }

    #[test]
    fn a_view_with_no_conversation_states_no_content_type() {
        let v = HookView {
            signals: &[],
            fields: &[("message_count", FactRef::U(1))],
            candidates: &[],
            budgets: &[],
            conversation: None,
            content_type: None,
            body: None,
            identity: None,
        };
        let mut w = Reply::new();
        encode_view(&mut w, &v).unwrap();
        let order: Vec<u16> = recs(w.as_bytes()).iter().map(|r| r.0).collect();
        assert_eq!(order, [tag::P_FIELD]);
    }

    /// ARCH-E13 (CC-17, the generic hook view, docs/plugin-interface-1.6-growth.md "Hook (kind 4)"):
    /// every candidate names its member as C_MEMBER, the record the shipped hooks select and forward
    /// a member by (hook-complexity's tier lists, hook-webrequest's `member`).
    #[test]
    fn a_candidate_names_its_member() {
        let cands = [CandidateIn {
            rec: cand(0, 0),
            member: "member-a",
            provider: "p0",
            tier: None,
            tags: &[],
            capacity: &[],
            cost_terms: &[],
        }];
        let v = HookView {
            signals: &[],
            fields: &[],
            candidates: &cands,
            budgets: &[],
            conversation: None,
            content_type: None,
            body: None,
            identity: None,
        };
        let mut w = Reply::new();
        encode_view(&mut w, &v).unwrap();
        let all: Vec<_> = Records::new(w.as_bytes()).map(|r| r.unwrap()).collect();
        assert_eq!(all.len(), 1);
        let (_, tail) = all[0].pod_tail::<CandidateRec>().unwrap();
        let members: Vec<Vec<u8>> = recs(tail)
            .into_iter()
            .filter(|r| r.0 == tag::C_MEMBER)
            .map(|r| r.1)
            .collect();
        assert_eq!(
            members,
            [b"member-a".to_vec()],
            "one C_MEMBER per candidate"
        );
    }

    /// E01 phase 2 item 5 (ARCH-E13): a plane's CONTENT goes to the hook under the type the plane
    /// declared (S_CONTENT_TYPE), never as a conversation.
    #[test]
    fn a_plane_content_is_sent_under_its_declared_type() {
        let v = HookView {
            signals: &[],
            fields: &[],
            candidates: &[],
            budgets: &[],
            conversation: Some(b"<doc/>"),
            content_type: Some("chat1"),
            body: None,
            identity: None,
        };
        let mut w = Reply::new();
        encode_view(&mut w, &v).unwrap();
        let all: Vec<_> = Records::new(w.as_bytes()).map(|r| r.unwrap()).collect();
        let (head, kind) = all[0]
            .pod_tail::<busbar_plugin_sdk::records::FactTextRec>()
            .unwrap();
        assert_eq!((head.key, kind), (abi::S_CONTENT_TYPE, &b"chat1"[..]));
        assert_eq!((all[1].tag, all[1].body), (tag::CONTENT, &b"<doc/>"[..]));
        assert_eq!(all.len(), 2);
    }

    /// PT2b F5 (red before): a candidate carries the capacities its member states as generic named
    /// attributes, one C_TAG_PAIR each (`capacity.<name>` = the amount as decimal text), after its
    /// tags and before its cost terms. Core names no capacity: the name is the plane's want key or
    /// the operator's tag, opaque. The record itself carries no context window and no price.
    #[test]
    fn a_candidates_capacities_are_named_attributes() {
        let terms = [CostTermIn {
            class: "work",
            price_per_unit: Some(1.0),
            expected_units: 1.0,
        }];
        let cands = [CandidateIn {
            rec: cand(0, 0),
            member: "m0",
            provider: "p0",
            tier: None,
            tags: &["t1"],
            capacity: &[("context_max", 128_000), ("depth", 0)],
            cost_terms: &terms,
        }];
        let v = HookView {
            signals: &[],
            fields: &[],
            candidates: &cands,
            budgets: &[],
            conversation: None,
            content_type: None,
            body: None,
            identity: None,
        };
        let mut w = Reply::new();
        encode_view(&mut w, &v).unwrap();
        let all: Vec<_> = Records::new(w.as_bytes()).map(|r| r.unwrap()).collect();
        assert_eq!(all.len(), 1);
        let (_, tail) = all[0].pod_tail::<CandidateRec>().unwrap();
        let nested = Records::new(tail).collect::<Result<Vec<_>, _>>().unwrap();
        let order: Vec<u16> = nested.iter().map(|r| r.tag).collect();
        assert_eq!(
            order,
            [
                tag::C_MEMBER,
                tag::C_PROVIDER,
                tag::C_TAG,
                tag::C_TAG_PAIR,
                tag::C_TAG_PAIR,
                tag::C_COST_TERM
            ]
        );
        assert_eq!(
            nested[3].pair().unwrap(),
            ("capacity.context_max", b"128000".as_slice())
        );
        assert_eq!(
            nested[4].pair().unwrap(),
            ("capacity.depth", b"0".as_slice())
        );
        assert_eq!(core::mem::size_of::<CandidateRec>(), 48);
    }

    #[test]
    fn identity_records_follow_the_body() {
        let mut ident = Reply::new();
        ident.put_text(gtag::ID_SUBJECT, "alice").unwrap();
        ident.put_text(gtag::ID_GROUP, "staff").unwrap();
        let v = HookView {
            signals: &[],
            fields: &[],
            candidates: &[],
            budgets: &[],
            conversation: None,
            content_type: None,
            body: Some(b"x"),
            identity: Some(ident.as_bytes()),
        };
        let mut w = Reply::new();
        encode_view(&mut w, &v).unwrap();
        let got = recs(w.as_bytes());
        let order: Vec<u16> = got.iter().map(|r| r.0).collect();
        assert_eq!(order, [tag::BODY, gtag::ID_SUBJECT, gtag::ID_GROUP]);
        assert_eq!(got[1].1, b"alice");
    }

    #[test]
    fn an_empty_view_writes_nothing() {
        let v = HookView {
            signals: &[],
            fields: &[],
            candidates: &[],
            budgets: &[],
            conversation: None,
            content_type: None,
            body: None,
            identity: None,
        };
        let mut w = Reply::new();
        encode_view(&mut w, &v).unwrap();
        assert_eq!(w.len(), 0);
    }
}
