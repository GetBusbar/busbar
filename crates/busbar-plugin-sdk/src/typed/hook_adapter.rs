// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOOK ADAPTER: `typed::hook::Hook` on the rc.2 hook kind (`kinds::hook`, abi 2). It alone knows the hook
//! vocabulary on the wire: the view's FACT, FACT_TEXT, P_FIELD, CONTENT, CANDIDATE and BUDGET records and their
//! nested parts, the VERDICT, ORDER, RESTRICT, MESSAGE and REWRITE records an opinion is, and the D_POINTS and
//! D_WORD describe items. Every view read is a borrowed walk over core's bytes; every opinion write goes straight
//! into the answer. Swapping the hook wire means rewriting this file; no plugin source changes.

use super::hook::Hook;
use super::{Ctx, Fail};
use crate::hook as wire;
use crate::hook::tag as htag;
use crate::host::Host;
use crate::need::ChainBytes;
use crate::plugin::Describe;
use crate::records::{FactRec, FactTextRec, Full, Out, Rec, RecErr, Records, Reply, Writer, tag};

/// A decision point: where in a request core asks the hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point(u32);

impl Point {
    /// Before routing: an opinion on the candidates (prefer, prioritize, restrict, reject).
    pub const ROUTE: Point = Point(wire::POINT_ROUTE);
    /// Before the upstream call: rewrite or reject the request.
    pub const REWRITE: Point = Point(wire::POINT_REWRITE);
    /// After the response: a tap; any opinion is ignored.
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
}

/// The values of `Signal::STAGE`: the operator stage a hook binding runs at.
pub mod stage {
    pub const CANDIDATE: u64 = super::wire::STAGE_CANDIDATE;
    pub const ROUTING: u64 = super::wire::STAGE_ROUTING;
    pub const RESPONSE: u64 = super::wire::STAGE_RESPONSE;
    pub const OUTPUT: u64 = super::wire::STAGE_OUTPUT;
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

    /// The view's items in core's order: facts first, then the rest.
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
    /// The card price per unit; `None` for an unpriced term (never zero).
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
}

impl Sink for &mut Out<'_> {
    fn w(&mut self) -> &mut impl Writer {
        &mut **self
    }
}

impl Sink for Reply {
    fn w(&mut self) -> &mut impl Writer {
        self
    }
}

impl<W: Sink> Verdicts<W> {
    fn verdict(&mut self, verb: u32, reject_status: u32) -> Result<(), Full> {
        let v = wire::Verdict {
            verb,
            reject_status,
        };
        self.w.w().put_pod(htag::VERDICT, &v)
    }

    fn order(&mut self, verb: u32, order: impl IntoIterator<Item = u32>) -> Result<(), Full> {
        self.verdict(verb, 0)?;
        self.w.w().put_u32s(htag::ORDER, |words| {
            order.into_iter().try_for_each(|index| words.push(index))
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
        self.verdict(wire::VERB_RESTRICT, 0)?;
        tags.into_iter()
            .try_for_each(|t| self.w.w().put_text(htag::RESTRICT, t))
    }

    /// Refuse the request, with this HTTP status (core's default when `None`) and message.
    pub fn reject(&mut self, status: Option<u16>, message: &str) -> Result<(), Full> {
        self.verdict(wire::VERB_REJECT, u32::from(status.unwrap_or(0)))?;
        self.w.w().put_text(htag::MESSAGE, message)
    }

    /// Replace the request body with `body`.
    pub fn rewrite(&mut self, body: &[u8]) -> Result<(), Full> {
        self.verdict(wire::VERB_REWRITE, 0)?;
        self.w.w().put(htag::REWRITE, body)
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

/// `Open::describe` of a typed hook, in the rc.2 hooks' order: the method and the content grant, then the schema
/// and the plugin's own items (its points and words among them, where it writes them).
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
pub fn on_io<T: Hook>(
    p: &T,
    h: &'static Host,
    point: u32,
    view: ChainBytes,
) -> impl Future<Output = Result<Reply, Fail>> + Send + '_ {
    async move {
        let lent = Lent { bytes: view };
        let mut opinion = Verdicts { w: Reply::new() };
        p.on_io(Ctx::new(h), Point(point), lent, &mut opinion)
            .await?;
        Ok(opinion.w)
    }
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
