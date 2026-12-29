// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed hook adapter (`typed::hook::Hook`) over `kinds::hook` wire records.

use super::hook::Hook;
use super::{Ctx, Fail};
use crate::hook as wire;
use crate::hook::tag as htag;
use crate::host::Host;
use crate::need::ChainBytes;
use crate::plugin::Describe;
use crate::records::{
    FactRec, FactTextRec, Full, Out, RawWrite, Rec, RecErr, Records, Reply, Writer, tag,
};

/// A decision point: where in a request core asks the hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point(u32);

impl Point {
    /// A gate is asked. Before routing: an opinion on the candidates (prefer, prioritize, restrict, reject). From hook
    /// revision 2 a send or an output gate is asked here too, about the content (rewrite, reject).
    pub const ROUTE: Point = Point(wire::POINT_ROUTE);
    /// Before the upstream call: rewrite or reject the request.
    pub const REWRITE: Point = Point(wire::POINT_REWRITE);
    /// A tap is told, at each stage its `phase:` names (request, send, output, response), so once or more for one
    /// request and not only after the response; any opinion is ignored.
    pub const NOTIFY: Point = Point(wire::POINT_NOTIFY);

    /// The point's number, for a refusal's text.
    pub const fn number(self) -> u32 {
        self.0
    }
}

/// The key of a signal (a FACT or a text fact) the view carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signal(u32);

impl Signal {
    pub const BUDGET_REMAINING_MICROS: Signal = Signal(wire::S_BUDGET_REMAINING_MICROS);
    pub const USER_SUBJECT: Signal = Signal(wire::S_USER_SUBJECT);
    pub const ATTEMPT: Signal = Signal(wire::S_ATTEMPT);
    pub const PREVIOUS_FAILURE: Signal = Signal(wire::S_PREVIOUS_FAILURE);
    pub const OUTCOME: Signal = Signal(wire::S_OUTCOME);
    pub const STATUS: Signal = Signal(wire::S_STATUS);
    pub const ROUTING_POLICY: Signal = Signal(wire::S_ROUTING_POLICY);
    pub const SET: Signal = Signal(wire::S_SET);
    pub const INGRESS_PROTOCOL: Signal = Signal(wire::S_INGRESS_PROTOCOL);
    pub const KEY_ID: Signal = Signal(wire::S_KEY_ID);
    pub const KEY_NAME: Signal = Signal(wire::S_KEY_NAME);
    pub const REMAINING_CANDIDATES: Signal = Signal(wire::S_REMAINING_CANDIDATES);
    pub const STAGE: Signal = Signal(wire::S_STAGE);
    pub const CONTENT_TYPE: Signal = Signal(wire::S_CONTENT_TYPE);
    pub const STAGE_MEMBER: Signal = Signal(wire::S_STAGE_MEMBER);
    pub const GROUP: Signal = Signal(wire::S_GROUP);
    /// Hook revision 2 (guardrails, send and output calls): the content's wire format word, when core knows it.
    pub const WIRE_FORMAT: Signal = Signal(wire::S_WIRE_FORMAT);
    /// 1: this hook already screened this content on an earlier attempt (do not count its findings again).
    pub const RESEND: Signal = Signal(wire::S_RESEND);
    /// The milliseconds left before this call's deadline.
    pub const DEADLINE_MS: Signal = Signal(wire::S_DEADLINE_MS);
    /// 1: this window ends the unit.
    pub const FINAL: Signal = Signal(wire::S_FINAL);
    /// The call's content grant, one of [`grant`].
    pub const GRANT: Signal = Signal(wire::S_GRANT);
    /// Output gates: where the held-back tail begins in the content (informational).
    pub const RELEASE_LEN: Signal = Signal(wire::S_RELEASE_LEN);
    /// The request path, query removed, and the request method.
    pub const PATH: Signal = Signal(wire::S_PATH);
    pub const METHOD: Signal = Signal(wire::S_METHOD);
    /// Messages: one of [`message_kind`].
    pub const MESSAGE_KIND: Signal = Signal(wire::S_MESSAGE_KIND);
    /// Messages and channel writes: the head path of the held exchange or channel, query removed.
    pub const HEAD_PATH: Signal = Signal(wire::S_HEAD_PATH);
}

/// The values of `Signal::STAGE`: the operator stage a hook binding runs at.
pub mod stage {
    pub const CANDIDATE: u64 = super::wire::STAGE_CANDIDATE;
    pub const ROUTING: u64 = super::wire::STAGE_ROUTING;
    pub const RESPONSE: u64 = super::wire::STAGE_RESPONSE;
    pub const OUTPUT: u64 = super::wire::STAGE_OUTPUT;
    /// Hook revision 2: the send point (upstream-bound wire bytes).
    pub const SEND: u64 = super::wire::STAGE_SEND;
}

/// The values of `Signal::GRANT` (hook revision 2): what the call may do with the content it is lent.
pub mod grant {
    /// Read only: a rewrite is a failure.
    pub const RO: u64 = super::wire::GRANT_RO;
    /// Read and rewrite.
    pub const RW: u64 = super::wire::GRANT_RW;
}

/// The observation ops of [`Verdicts::metric`]: add to a counter, set a gauge, observe a summary sample.
pub mod metric_op {
    pub use crate::records::metric::{MX_ADD as ADD, MX_OBSERVE as OBSERVE, MX_SET as SET};
}

/// The values of `Signal::MESSAGE_KIND` (hook revision 2).
pub mod message_kind {
    pub const TEXT: u64 = super::wire::MESSAGE_TEXT;
    pub const BINARY: u64 = super::wire::MESSAGE_BINARY;
}

/// The view does not read: a record that does not frame, a part of the wrong size, text that is not UTF-8. Core's
/// fault; as a `Fail` it is the refusal a malformed view has always been.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl From<RecErr> for Malformed {
    fn from(_: RecErr) -> Self {
        Malformed
    }
}

impl From<Malformed> for Fail {
    fn from(_: Malformed) -> Self {
        Fail::from(RecErr::Utf8)
    }
}

/// `bytes` as UTF-8 text, or the view's fault.
pub fn text(bytes: &[u8]) -> Result<&str, Malformed> {
    core::str::from_utf8(bytes).map_err(|_| Malformed)
}

/// The view core lends one call: borrowed, read in place, any number of times.
#[derive(Clone, Copy)]
pub struct View<'a> {
    bytes: &'a [u8],
}

impl<'a> View<'a> {
    /// A view over `bytes`, the way core encodes one (for a plugin's own unit tests of its pure half).
    #[doc(hidden)]
    pub fn new(bytes: &'a [u8]) -> Self {
        View { bytes }
    }

    /// The view's items in core's order: facts, fields, candidates, budgets, then the content type (a fact too) with the
    /// content, the body and the identity.
    pub fn items(self) -> Items<'a> {
        Items {
            recs: Records::new(self.bytes),
        }
    }

    /// The view's size in bytes (an output-size estimate's input).
    pub fn len(self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(self) -> bool {
        self.bytes.is_empty()
    }

    /// Hook revision 2 (send and output calls): the bytes already released or sent in the unit before this
    /// content (PRIOR_TAIL), read-only; `None` on the unit's first window or below revision 2. [`Items`] yields
    /// the record as [`Item::Other`].
    pub fn prior_tail(self) -> Result<Option<&'a [u8]>, Malformed> {
        for rec in Records::new(self.bytes) {
            let rec = rec?;
            if rec.tag == htag::PRIOR_TAIL {
                return Ok(Some(rec.body));
            }
        }
        Ok(None)
    }
}

/// The view of an `on_io` call: read it with `read`, in place, between awaits.
pub struct Lent {
    bytes: ChainBytes,
}

impl Lent {
    pub fn read<R>(&self, f: impl FnOnce(View<'_>) -> R) -> R {
        self.bytes.with(|bytes| f(View { bytes }))
    }
}

/// The items of a view, in order. `Clone` is a cursor copy: the rest of the view from here.
#[derive(Clone, Copy)]
pub struct Items<'a> {
    recs: Records<'a>,
}

/// One item of a view.
#[derive(Clone, Copy)]
pub enum Item<'a> {
    /// A numeric signal.
    Fact(Signal, u64),
    /// A text signal.
    Text(Signal, &'a str),
    /// One projection field the plane lends: its key and its value bytes.
    Field(&'a str, &'a [u8]),
    /// The request's content document.
    Content(&'a [u8]),
    Candidate(Candidate<'a>),
    Budget(Budget<'a>),
    /// Anything else (a part another consumer reads); its size in bytes.
    Other(usize),
}

impl<'a> Iterator for Items<'a> {
    type Item = Result<Item<'a>, Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        self.recs.next().map(|rec| item(rec?))
    }
}

fn item(rec: Rec<'_>) -> Result<Item<'_>, Malformed> {
    Ok(match rec.tag {
        tag::FACT => {
            let f = rec.pod::<FactRec>()?;
            Item::Fact(Signal(f.key), f.value)
        }
        tag::FACT_TEXT => {
            let (head, body) = rec.pod_tail::<FactTextRec>()?;
            Item::Text(Signal(head.key), text(body)?)
        }
        htag::P_FIELD => {
            let (key, value) = rec.pair()?;
            Item::Field(key, value)
        }
        htag::CONTENT => Item::Content(rec.body),
        htag::CANDIDATE => {
            let (head, parts) = rec.pod_tail::<wire::CandidateRec>()?;
            Item::Candidate(Candidate {
                head,
                parts,
                size: rec.body.len(),
            })
        }
        htag::BUDGET => {
            let (head, parts) = rec.pod_tail::<wire::BudgetRec>()?;
            Item::Budget(Budget {
                head,
                parts,
                size: rec.body.len(),
            })
        }
        _ => Item::Other(rec.body.len()),
    })
}

/// One routing candidate as core sees it now.
#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    head: wire::CandidateRec,
    parts: &'a [u8],
    size: usize,
}

impl<'a> Candidate<'a> {
    /// Its index: the number an opinion names it by.
    pub fn index(&self) -> u32 {
        self.head.index
    }
    /// The measured latency, if there is a sample.
    pub fn latency_ms(&self) -> Option<u64> {
        (self.head.flags & wire::C_HAS_LATENCY != 0).then_some(self.head.latency_ms)
    }
    /// The requests left of the member's request budget, if it has one.
    pub fn budget_remaining(&self) -> Option<i64> {
        (self.head.flags & wire::C_HAS_BUDGET != 0).then_some(self.head.budget_remaining_micros)
    }
    /// The rate headroom in parts per million, if core measured one.
    pub fn rate_headroom_ppm(&self) -> Option<u32> {
        (self.head.flags & wire::C_HAS_RATE_HEADROOM != 0).then_some(self.head.rate_headroom_ppm)
    }
    /// The operator's configured weight.
    pub fn weight(&self) -> u32 {
        self.head.weight
    }
    /// Free concurrency permits now; `u32::MAX` for a member with no cap.
    pub fn available_concurrency(&self) -> u32 {
        self.head.available_concurrency
    }
    /// Its size in the view, in bytes.
    pub fn size(&self) -> usize {
        self.size
    }
    /// Its named parts, in order.
    pub fn parts(&self) -> impl Iterator<Item = Result<Part<'a>, Malformed>> + Clone + use<'a> {
        Records::new(self.parts).map(|rec| {
            let rec = rec?;
            Ok(match rec.tag {
                htag::C_MEMBER => Part::Member(rec.text()?),
                htag::C_PROVIDER => Part::Provider(rec.text()?),
                htag::C_TIER => Part::Tier(rec.text()?),
                htag::C_TAG => Part::Tag(rec.text()?),
                htag::C_TAG_PAIR => {
                    let (key, value) = rec.pair()?;
                    Part::Label(key, text(value)?)
                }
                htag::C_COST_TERM => {
                    let (term, class) = rec.pod_tail::<wire::CostTermRec>()?;
                    Part::Cost(Cost {
                        class: text(class)?,
                        price_per_unit: (term.flags & wire::COST_UNPRICED == 0)
                            .then_some(term.price_per_unit),
                        expected_units: term.expected_units,
                    })
                }
                _ => Part::Other,
            })
        })
    }
}

/// One named part of a candidate.
#[derive(Clone, Copy)]
pub enum Part<'a> {
    Member(&'a str),
    /// A config name, never a plugin.
    Provider(&'a str),
    /// The member's configured tier, verbatim.
    Tier(&'a str),
    Tag(&'a str),
    /// One of the member's stated named amounts: key and value.
    Label(&'a str, &'a str),
    Cost(Cost<'a>),
    Other,
}

/// One term of a candidate's cost recipe.
#[derive(Clone, Copy, Debug)]
pub struct Cost<'a> {
    pub class: &'a str,
    /// The rate per unit; `None` for an unpriced term (never zero).
    pub price_per_unit: Option<f64>,
    pub expected_units: f64,
}

/// One budget bucket that applies to this request.
#[derive(Clone, Copy)]
pub struct Budget<'a> {
    head: wire::BudgetRec,
    parts: &'a [u8],
    size: usize,
}

impl<'a> Budget<'a> {
    pub fn remaining_micros(&self) -> i64 {
        self.head.remaining_micros
    }
    /// The spend at the current rate, if core measured one.
    pub fn spend_micros_at_current_rate(&self) -> Option<i64> {
        (self.head.flags & wire::B_HAS_SPEND != 0).then_some(self.head.spend_micros_at_current_rate)
    }
    pub fn window_start_s(&self) -> u64 {
        self.head.window_start_s
    }
    /// Its size in the view, in bytes.
    pub fn size(&self) -> usize {
        self.size
    }
    /// Its named parts, in order.
    pub fn parts(
        &self,
    ) -> impl Iterator<Item = Result<BudgetPart<'a>, Malformed>> + Clone + use<'a> {
        Records::new(self.parts).map(|rec| {
            let rec = rec?;
            Ok(match rec.tag {
                htag::B_ID => BudgetPart::Id(rec.text()?),
                htag::B_PERIOD => BudgetPart::Period(rec.text()?),
                htag::B_GROUP => BudgetPart::Group(rec.text()?),
                _ => BudgetPart::Other,
            })
        })
    }
}

/// One named part of a budget bucket.
#[derive(Clone, Copy)]
pub enum BudgetPart<'a> {
    Id(&'a str),
    Period(&'a str),
    Group(&'a str),
    Other,
}

/// The opinion's sink: exactly one of its verbs, once. `on` writes straight into core's answer buffer
/// ([`Opinion`]); `on_io` into the answer the chain hands back ([`OpinionIo`]).
pub struct Verdicts<W> {
    w: W,
}

/// `on`'s opinion sink: core's answer buffer, borrowed for the call.
pub type Opinion<'w, 'o> = Verdicts<&'w mut Out<'o>>;
/// `on_io`'s opinion sink: the chain's answer.
pub type OpinionIo = Verdicts<Reply>;

/// Where an opinion's records go (the adapter's two answer buffers).
#[doc(hidden)]
pub trait Sink {
    fn w(&mut self) -> &mut impl Writer;
    /// How many bytes the sink holds.
    fn mark(&mut self) -> usize;
    /// Drops what was written past `mark`: wiped, but for a `Reply` that holds no secret, which only cuts it off.
    fn roll_back(&mut self, mark: usize);
}

impl Sink for &mut Out<'_> {
    fn w(&mut self) -> &mut impl Writer {
        &mut **self
    }
    fn mark(&mut self) -> usize {
        RawWrite::written(&**self)
    }
    fn roll_back(&mut self, mark: usize) {
        RawWrite::truncate(&mut **self, mark);
    }
}

impl Sink for Reply {
    fn w(&mut self) -> &mut impl Writer {
        self
    }
    fn mark(&mut self) -> usize {
        RawWrite::written(self)
    }
    fn roll_back(&mut self, mark: usize) {
        RawWrite::truncate(self, mark);
    }
}

impl<W: Sink> Verdicts<W> {
    /// A VERDICT and what it carries, or neither: a verb without its payload is another opinion.
    fn whole(&mut self, write: impl FnOnce(&mut Self) -> Result<(), Full>) -> Result<(), Full> {
        let mark = self.w.mark();
        let wrote = write(self);
        if wrote.is_err() {
            self.w.roll_back(mark);
        }
        wrote
    }

    fn verdict(&mut self, verb: u32, reject_status: u32) -> Result<(), Full> {
        let v = wire::Verdict {
            verb,
            reject_status,
        };
        self.w.w().put_pod(htag::VERDICT, &v)
    }

    fn order(&mut self, verb: u32, order: impl IntoIterator<Item = u32>) -> Result<(), Full> {
        self.whole(|v| {
            v.verdict(verb, 0)?;
            v.w.w().put_u32s(htag::ORDER, |words| {
                order.into_iter().try_for_each(|index| words.push(index))
            })
        })
    }

    /// No opinion.
    pub fn abstain(&mut self) -> Result<(), Full> {
        self.verdict(wire::VERB_ABSTAIN, 0)
    }

    /// Route in this order (candidate indices, best first); the rest keep core's order after them.
    pub fn prefer(&mut self, order: impl IntoIterator<Item = u32>) -> Result<(), Full> {
        self.order(wire::VERB_PREFER, order)
    }

    /// Route to these candidates first, in this order.
    pub fn prioritize(&mut self, set: impl IntoIterator<Item = u32>) -> Result<(), Full> {
        self.order(wire::VERB_PRIORITIZE, set)
    }

    /// Route only to candidates carrying one of these tags.
    pub fn restrict<'t>(&mut self, tags: impl IntoIterator<Item = &'t str>) -> Result<(), Full> {
        self.whole(|v| {
            v.verdict(wire::VERB_RESTRICT, 0)?;
            tags.into_iter()
                .try_for_each(|t| v.w.w().put_text(htag::RESTRICT, t))
        })
    }

    /// Refuse the request, with this HTTP status (core's default when `None`) and message.
    pub fn reject(&mut self, status: Option<u16>, message: &str) -> Result<(), Full> {
        self.whole(|v| {
            v.verdict(wire::VERB_REJECT, u32::from(status.unwrap_or(0)))?;
            v.w.w().put_text(htag::MESSAGE, message)
        })
    }

    /// Refuse the request with optional HTTP status (`400..=599`, default `403`), message, and validated response headers (`RSP_HEADER*`).
    pub fn reject_with_headers(
        &mut self,
        status: Option<u16>,
        message: &str,
        headers: &[(&str, &[u8])],
    ) -> Result<(), Full> {
        self.whole(|v| {
            v.verdict(wire::VERB_REJECT, u32::from(status.unwrap_or(0)))?;
            v.w.w().put_text(htag::MESSAGE, message)?;
            for &(name, value) in headers {
                v.w.w().put_pair(htag::RSP_HEADER, name, value)?;
            }
            Ok(())
        })
    }

    /// Replace the request body with `body`. At a send or output call (`stage::SEND`, `stage::OUTPUT`, hook revision
    /// 2) `body` is the content's wire bytes, sent or released exactly; only under `grant::RW`.
    pub fn rewrite(&mut self, body: &[u8]) -> Result<(), Full> {
        self.whole(|v| {
            v.verdict(wire::VERB_REWRITE, 0)?;
            v.w.w().put_parts_secret(htag::REWRITE, &[body])
        })
    }

    /// Guardrails E11: one observation of the declared metric `id` (its D_METRIC position), `op` one of
    /// [`metric_op`], `labels` the values of its declared label keys in order. Read at every point, a tap's
    /// (POINT_NOTIFY) included. Write it after the opinion's verb: core reads the VERDICT first.
    pub fn metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full> {
        self.w.w().put_metric(id, op, value, labels)
    }

    /// `metric(id, metric_op::ADD, n, labels)`: add `n` to the counter `id`.
    pub fn count(&mut self, id: u32, n: u64, labels: &[&str]) -> Result<(), Full> {
        self.metric(id, metric_op::ADD, n as f64, labels)
    }
}

/// The hook's describe items, written where the plugin's `describe` calls them.
pub trait HookDescribe {
    /// The points the hook is called at.
    fn points(&mut self, points: &[Point]) -> &mut Self;
    /// A strategy word a hook binding names to be served by this hook.
    fn word(&mut self, word: &str) -> &mut Self;
}

impl HookDescribe for Describe<'_> {
    fn points(&mut self, points: &[Point]) -> &mut Self {
        let mask = points.iter().fold(0u32, |m, p| m | 1 << p.0);
        self.item_pod_nested(htag::D_POINTS, &wire::Points { mask, _r: 0 }, |_| Ok(()))
    }
    fn word(&mut self, word: &str) -> &mut Self {
        self.item_text(htag::D_WORD, word)
    }
}

/// `Open::describe` for a typed hook: method, content grant, schema, and plugin items.
pub fn describe<T: Hook>(d: &mut Describe<'_>) {
    d.methods(if T::IO { wire::M_ON_IO } else { wire::M_ON });
    if T::WANTS_CONTENT {
        d.facts(wire::FB_WANTS_CONTENT);
    }
    super::adapter::describe_head::<T>(d);
}

/// The legacy `Hook::on`: the view and the answer buffer are core's, borrowed for the call.
pub fn on<T: Hook>(
    p: &T,
    h: &Host,
    point: u32,
    view: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    let mut opinion = Verdicts { w: out };
    p.on(
        Ctx::new(h),
        Point(point),
        View { bytes: view },
        &mut opinion,
    )
}

/// The legacy `Hook::on_io`: the view stays core's for the chain; the opinion is the chain's answer.
pub async fn on_io<T: Hook>(
    p: &T,
    h: &'static Host,
    point: u32,
    view: ChainBytes,
) -> Result<Reply, Fail> {
    let lent = Lent { bytes: view };
    let mut opinion = Verdicts { w: Reply::new() };
    p.on_io(Ctx::new(h), Point(point), lent, &mut opinion)
        .await?;
    Ok(opinion.w)
}

/// `typed_plugin!(Hook, T, ..)`'s kind arm: the legacy hook trait over the typed one.
#[doc(hidden)]
#[macro_export]
macro_rules! __typed_hook {
    ($T:ty) => {
        impl $crate::Hook for $T {
            fn on(
                &self,
                h: &$crate::__wire::host::Host,
                point: u32,
                view: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::hook_adapter::on(self, h, point, view.get(), out)
            }
            fn on_io(
                &self,
                h: &'static $crate::__wire::host::Host,
                point: u32,
                view: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::hook_adapter::on_io(self, h, point, view)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{MetricObs, Records, tag as gtag};

    /// Verifies revision-2 signals and `PRIOR_TAIL` access while `Items` keeps yielding `PRIOR_TAIL` as `Other`
    /// so exhaustive plugin matches remain source-compatible.
    #[test]
    fn a_send_view_reads_its_revision_2_signals_and_prior_tail() {
        let mut r = Reply::new();
        r.put_fact(wire::S_STAGE, wire::STAGE_SEND).unwrap();
        r.put_fact(wire::S_GRANT, wire::GRANT_RW).unwrap();
        r.put_fact(wire::S_DEADLINE_MS, 900).unwrap();
        r.put_fact_text(wire::S_WIRE_FORMAT, "openai-chat").unwrap();
        r.put_fact_text(wire::S_PATH, "/v1/chat/completions")
            .unwrap();
        r.put_fact_text(wire::S_METHOD, "POST").unwrap();
        r.put(htag::CONTENT, b"{\"x\":1}").unwrap();
        r.put(htag::PRIOR_TAIL, b"tail").unwrap();
        let view = View::new(r.as_bytes());
        let mut seen = Vec::new();
        for item in view.items() {
            match item.unwrap() {
                Item::Fact(Signal::STAGE, v) => seen.push(("stage", v == stage::SEND)),
                Item::Fact(Signal::GRANT, v) => seen.push(("grant", v == grant::RW)),
                Item::Fact(Signal::DEADLINE_MS, v) => seen.push(("deadline", v == 900)),
                Item::Text(Signal::WIRE_FORMAT, t) => seen.push(("format", t == "openai-chat")),
                Item::Text(Signal::PATH, t) => seen.push(("path", t == "/v1/chat/completions")),
                Item::Text(Signal::METHOD, t) => seen.push(("method", t == "POST")),
                Item::Content(c) => seen.push(("content", c == b"{\"x\":1}")),
                Item::Other(n) => seen.push(("other", n == 4)),
                _ => seen.push(("unexpected", false)),
            }
        }
        assert_eq!(seen.len(), 8);
        assert!(seen.iter().all(|(_, ok)| *ok), "{seen:?}");
        assert_eq!(view.prior_tail().unwrap(), Some(b"tail".as_slice()));
        assert_eq!(View::new(&[]).prior_tail().unwrap(), None);
        assert_ne!(grant::RO, grant::RW);
        assert_ne!(message_kind::TEXT, message_kind::BINARY);
    }

    /// Guardrails E11: a tap abstains and states its metrics; a gate's metric follows its verb. The VERDICT stays
    /// the first record (core reads it first), then one METRIC per observation with its label values.
    #[test]
    fn verdicts_state_metrics_after_the_verb() {
        let mut opinion = Verdicts { w: Reply::new() };
        opinion.abstain().unwrap();
        opinion.count(0, 3, &["pii.email", "mask"]).unwrap();
        opinion.metric(1, metric_op::SET, 2.5, &[]).unwrap();
        let recs: Vec<_> = Records::new(opinion.w.as_bytes())
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].tag, htag::VERDICT);
        assert_eq!(
            recs[0].pod::<wire::Verdict>().unwrap().verb,
            wire::VERB_ABSTAIN
        );
        assert_eq!(recs[1].tag, gtag::METRIC);
        let (obs, labels) = recs[1].pod_tail::<MetricObs>().unwrap();
        assert_eq!((obs.id, obs.op, obs.value), (0, metric_op::ADD, 3.0));
        let labels: Vec<_> = Records::new(labels)
            .map(|r| r.unwrap().pair().unwrap().1.to_vec())
            .collect();
        assert_eq!(labels, [b"pii.email".to_vec(), b"mask".to_vec()]);
        let (obs, _) = recs[2].pod_tail::<MetricObs>().unwrap();
        assert_eq!((obs.id, obs.op, obs.value), (1, metric_op::SET, 2.5));
    }
}

#[cfg(test)]
#[path = "hook_adapter_tests.rs"]
mod side_tests;
