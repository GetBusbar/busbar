// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the hook kind's records (see [`super`]): the describe reader (D_POINTS, D_WORD), the view
//! writer (IF §8.8) and the verdict reader (IF §8.4).

use crate::kinds::hook::hook::{
    self as abi, B_HAS_SPEND, BudgetRec, COST_UNPRICED, CostTermRec, Points, VERB_REJECT,
    VERB_REWRITE, Verdict as VerdictRec, tag,
};
use crate::records::{Full, RecErr, Records, Writer, tag as gtag};

/// The most D_WORD items one describe answer may carry.
pub const MAX_WORDS: usize = 8;
/// The longest strategy word, in bytes.
pub const MAX_WORD_LEN: usize = 32;

/// One fact's value in a view: a number or a text.
#[derive(Clone, Copy, Debug)]
pub enum ViewFact<'o> {
    U(u64),
    Text(&'o str),
}

/// What core puts in a hook view (encoded once per decision point by [`encode_view`], §8.8). `F` is the
/// caller's own fact value (anything that converts into a [`ViewFact`]).
/// Round 17: K8 puts S_STAGE (FACT, `abi::hook::STAGE_*`) in `signals` for every stage tap (from today's
/// `HookStage::{Candidate, Routing, Response}`, kernel config/hooks.rs:190-195) and, on a routing tap, the
/// attempt's member as S_STAGE_MEMBER (FACT_TEXT);
/// neither on a request-stage call. No field is added: they ride `signals`.
pub struct HookView<'a, F = ViewFact<'a>> {
    pub signals: &'a [(u32, F)],
    /// The request projection's fields (P_FIELD*, pair shape), name → value, in this order; a number
    /// is written as its decimal text. Only what the call is granted.
    pub fields: &'a [(&'a str, F)],
    pub candidates: &'a [CandidateIn<'a>],
    /// Round 6: the budget buckets that apply to this request (BUDGET*).
    pub budgets: &'a [BudgetIn<'a>],
    /// The plane's protocol-neutral conversation (`crate::vocab::conversation1`), handed
    /// to the hook as CONTENT with FACT_TEXT(S_CONTENT_TYPE) = [`CONVERSATION_TYPE`].
    pub conversation: Option<&'a [u8]>,
    /// The type of the content document in `conversation`: the plane's declared D_CONTENT_TYPE when it
    /// stated CONTENT; `None` = the plane's CONVERSATION ([`CONVERSATION_TYPE`]).
    pub content_type: Option<&'a str>,
    pub body: Option<&'a [u8]>,
    pub identity: Option<&'a [u8]>,
}

/// `rec.flags` carries the C_HAS_* bits; K8 sets a bit exactly when today's projection would include the field.
pub struct CandidateIn<'a> {
    pub rec: abi::CandidateRec,
    /// The member.s name, written as C_MEMBER.
    pub member: &'a str,
    pub provider: &'a str,
    pub tier: Option<&'a str>,
    pub tags: &'a [&'a str],
    /// The capacities the member states (name, amount), in name order, written as C_TAG_PAIR
    /// `capacity.<name>` = the amount's decimal text. Core reads no name: each is the plane's want key
    /// or the operator's tag (PT2b F5: no context window or price rides the record).
    pub capacity: &'a [(&'a str, u64)],
    pub cost_terms: &'a [CostTermIn<'a>],
}

pub struct BudgetIn<'a> {
    pub id: &'a str,
    pub period: &'a str,
    pub group: Option<&'a str>,
    pub remaining_micros: i64,
    pub spend_micros_at_current_rate: Option<i64>,
    pub window_start_s: u64,
}

/// Built by K8 per candidate from the member's rate card and the request's expected units (EXPECT, else the
/// D_USAGE_CLASS default); price None = unpriced (COST_UNPRICED).
pub struct CostTermIn<'a> {
    pub class: &'a str,
    pub price_per_unit: Option<f64>,
    pub expected_units: f64,
}

/// The verdict and hook-specific records of an OK answer as the bytes state them. The message is the plugin's
/// text as sent (core scrubs and cuts it).
pub struct HookVerdict<'a> {
    pub verb: u32,
    pub reject_status: Option<u16>,
    pub order: Vec<u32>,
    pub restrict: Vec<Box<str>>,
    pub message: Option<&'a str>,
    pub rewrite: Option<Vec<u8>>,
}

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

/// The content type of the conversation a view carries (`crate::vocab::conversation1`):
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
pub fn encode_view<'a, F: Copy + Into<ViewFact<'a>>>(
    w: &mut impl Writer,
    v: &HookView<'a, F>,
) -> Result<(), Full> {
    for (key, fact) in v.signals {
        match (*fact).into() {
            ViewFact::U(n) => w.put_fact(*key, n)?,
            ViewFact::Text(s) => w.put_fact_text(*key, s)?,
        }
    }
    for (name, value) in v.fields {
        let mut buf = [0u8; 20];
        let text = match (*value).into() {
            ViewFact::U(n) => decimal(n, &mut buf),
            ViewFact::Text(s) => s.as_bytes(),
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

/// Hook revision 2 (guardrails E2): the view record PRIOR_TAIL, the last `output_overlap_bytes` already released
/// (output) or sent (send) in the unit. Core writes it right after [`encode_view`], on a send or output call only,
/// and only to an image at hook revision 2 or later (`Additions::knows(PRIOR_TAIL)`); an empty tail is not written.
pub fn encode_prior_tail(w: &mut impl Writer, tail: &[u8]) -> Result<(), Full> {
    if tail.is_empty() {
        return Ok(());
    }
    w.put(tag::PRIOR_TAIL, tail)
}

/// Why an instance cannot back a send or output hook definition (guardrails E2, DESIGN v12 §7a O8), judged at bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendOutputBind {
    /// The image is built below hook revision 2 (`hook::STAGE_SEND_SINCE`): it knows no send stage, no
    /// revision-2 fact and no PRIOR_TAIL.
    Revision { image: u32 },
    /// The image does not declare the point its role needs in D_POINTS: POINT_ROUTE for a gate, POINT_NOTIFY for a
    /// tap.
    Points { needs: u32 },
}

/// The bind check for a send or output definition: `points` is the instance's D_POINTS mask (as the loader
/// decoded it at describe), `image_revision` the image's stamped hook revision, `tap` the definition's kind.
pub fn bind_send_output(points: u32, image_revision: u32, tap: bool) -> Result<(), SendOutputBind> {
    if image_revision < abi::STAGE_SEND_SINCE {
        return Err(SendOutputBind::Revision {
            image: image_revision,
        });
    }
    let needs = if tap {
        abi::POINT_NOTIFY
    } else {
        abi::POINT_ROUTE
    };
    if points & point_bit(needs) == 0 {
        return Err(SendOutputBind::Points { needs });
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

/// The verdict and hook-specific records of an OK answer (IF §8.4), and whether the answer carries any METRIC
/// record (the generic decoder reads those). The first record is the VERDICT; ORDER, RESTRICT, MESSAGE and
/// REWRITE follow, at most one of each but RESTRICT; anything else is `Unknown`. A REWRITE verdict states a
/// rewrite: without its body the answer is malformed (`Truncated`, so a FAULT, so the hook's fallbacks and then
/// its `on_error` decide), never "nothing to rewrite" (Aikido 1074606968).
pub fn decode_verdict(recs: Records<'_>) -> Result<(HookVerdict<'_>, bool), RecErr> {
    let mut has_metrics = false;
    let mut recs = recs;
    let first = recs.next().ok_or(RecErr::Truncated)??;
    if first.tag != tag::VERDICT {
        return Err(RecErr::Unknown(first.tag));
    }
    let v: VerdictRec = first.pod()?;
    if v.verb > VERB_REWRITE {
        return Err(RecErr::Size);
    }
    let mut out = HookVerdict {
        verb: v.verb,
        // Core clamps to 400..=499 (else 403); 0 or an out-of-range number states no status.
        reject_status: (v.verb == VERB_REJECT)
            .then(|| u16::try_from(v.reject_status).ok().filter(|s| *s != 0))
            .flatten(),
        order: Vec::new(),
        restrict: Vec::new(),
        message: None,
        rewrite: None,
    };
    let (mut order, mut message, mut rewrite) = (false, false, false);
    for rec in recs {
        let rec = rec?;
        match rec.tag {
            tag::ORDER => {
                if core::mem::replace(&mut order, true) || !rec.body.len().is_multiple_of(4) {
                    return Err(RecErr::Size);
                }
                out.order = rec
                    .body
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_le_bytes(*c))
                    .collect();
            }
            tag::RESTRICT => out.restrict.push(rec.text()?.into()),
            tag::MESSAGE => {
                if core::mem::replace(&mut message, true) {
                    return Err(RecErr::Size);
                }
                out.message = Some(rec.text()?);
            }
            tag::REWRITE => {
                if core::mem::replace(&mut rewrite, true) {
                    return Err(RecErr::Size);
                }
                out.rewrite = Some(rec.body.to_vec());
            }
            gtag::METRIC => has_metrics = true,
            gtag::LEDGER | gtag::LEDGER_UNREAD => {}
            t => return Err(RecErr::Unknown(t)),
        }
    }
    if out.verb == VERB_REWRITE && !rewrite {
        return Err(RecErr::Truncated);
    }
    Ok((out, has_metrics))
}

#[cfg(test)]
#[path = "hook_tests.rs"]
mod tests;

impl<'o> From<super::plane::out::FactRef<'o>> for ViewFact<'o> {
    fn from(f: super::plane::out::FactRef<'o>) -> Self {
        match f {
            super::plane::out::FactRef::U(n) => ViewFact::U(n),
            super::plane::out::FactRef::Text(s) => ViewFact::Text(s),
        }
    }
}
