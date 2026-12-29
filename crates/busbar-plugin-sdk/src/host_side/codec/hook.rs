// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side hook record codecs: describe (`D_POINTS`, `D_WORD`), view encoding, and verdict decoding.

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

/// Hook input view encoded once per decision point by [`encode_view`].
/// Stage taps carry `S_STAGE` in `signals`, and a response tap names the member that served (`S_STAGE_MEMBER`).
pub struct HookView<'a, F = ViewFact<'a>> {
    pub signals: &'a [(u32, F)],
    /// Granted projection fields (`P_FIELD`, name -> value in order; numbers formatted as decimal).
    pub fields: &'a [(&'a str, F)],
    pub candidates: &'a [CandidateIn<'a>],
    /// Applicable budget buckets (`BUDGET`).
    pub budgets: &'a [BudgetIn<'a>],
    /// Protocol-neutral conversation (`crate::vocab::conversation1`), sent as `CONTENT`.
    pub conversation: Option<&'a [u8]>,
    /// Declared `D_CONTENT_TYPE` for `conversation`; `None` defaults to [`CONVERSATION_TYPE`].
    pub content_type: Option<&'a str>,
    pub body: Option<&'a [u8]>,
    pub identity: Option<&'a [u8]>,
}

/// Candidate input for a hook view; `rec.flags` carries the `C_HAS_*` presence bits.
pub struct CandidateIn<'a> {
    pub rec: abi::CandidateRec,
    pub member: &'a str,
    pub provider: &'a str,
    pub tier: Option<&'a str>,
    pub tags: &'a [&'a str],
    /// Member capacities (name, amount) in name order, encoded as `C_TAG_PAIR` `capacity.<name>`.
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

/// Per-candidate cost term; `price_per_unit: None` encodes `COST_UNPRICED`.
pub struct CostTermIn<'a> {
    pub class: &'a str,
    pub price_per_unit: Option<f64>,
    pub expected_units: f64,
}

/// Decoded `VERDICT` and hook-specific records from an OK answer; `message` is raw plugin text.
pub struct HookVerdict<'a> {
    pub verb: u32,
    pub reject_status: Option<u16>,
    pub order: Vec<u32>,
    pub restrict: Vec<Box<str>>,
    pub message: Option<&'a str>,
    pub rewrite: Option<crate::secure::SecureVec>,
    /// Validated response headers (`RSP_HEADER*`) emitted alongside `VERB_REJECT`.
    pub headers: Vec<(&'a str, &'a [u8])>,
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

/// Decodes and validates all `D_WORD` items (at most `MAX_WORDS`, valid grammar, requires `POINT_ROUTE`).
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

/// Default `S_CONTENT_TYPE` for conversation payloads (`crate::vocab::conversation1`).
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
        w.put_parts_secret(tag::CONTENT, &[c])?;
    }
    if let Some(b) = v.body {
        w.put_parts_secret(tag::BODY, &[b])?;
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

/// Encodes `PRIOR_TAIL` (send/output overlap tail) for hook revision >= 2; skips empty tails.
pub fn encode_prior_tail(w: &mut impl Writer, tail: &[u8]) -> Result<(), Full> {
    if tail.is_empty() {
        return Ok(());
    }
    w.put_parts_secret(tag::PRIOR_TAIL, &[tail])
}

/// Bind-time rejection reason for a send or output hook definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendOutputBind {
    /// Image hook revision is below `hook::STAGE_SEND_SINCE`.
    Revision { image: u32 },
    /// Image `D_POINTS` mask omits the required point (`POINT_ROUTE` for gates, `POINT_NOTIFY` for taps).
    Points { needs: u32 },
}

/// Validates that an instance's `D_POINTS` mask and hook revision support a send/output gate or tap.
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

/// Decodes the `VERDICT` and hook-specific records of an OK answer, returning `(verdict, has_metrics)`.
/// A `VERB_REWRITE` without a `REWRITE` record fails closed with `RecErr::Truncated`.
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
        // Core clamps to 400..=599 (else 403); 0 or an out-of-range number states no status.
        reject_status: (v.verb == VERB_REJECT)
            .then(|| u16::try_from(v.reject_status).ok().filter(|s| *s != 0))
            .flatten(),
        order: Vec::new(),
        restrict: Vec::new(),
        message: None,
        rewrite: None,
        headers: Vec::new(),
    };
    let (mut order, mut message, mut rewrite) = (false, false, false);
    let mut header_bytes: usize = 0;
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
                out.rewrite = Some(crate::secure::SecureVec::from(rec.body));
            }
            tag::RSP_HEADER if out.verb == VERB_REJECT => {
                let (name, value) = rec.pair()?;
                header_bytes = header_bytes.saturating_add(name.len() + value.len());
                if !super::auth::response_field_ok(name, value)
                    || out.headers.len() >= super::auth::RSP_FIELDS_MAX
                    || header_bytes > super::auth::RSP_BYTES_MAX
                {
                    return Err(RecErr::Size);
                }
                out.headers.push((name, value));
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
