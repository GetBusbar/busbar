// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook port (IF §11.3). W0-ABI stub: frozen signatures, `todo!()` bodies; L6 fills it.

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::kinds::hook::hook::CandidateRec;

use crate::{CallCx, FactRef, PortError};

/// What core puts in a hook view (encoded once per decision point by `hook::encode_view`, §8.8).
/// Round 17: K8 puts S_STAGE (FACT, `abi::hook::STAGE_*`) in `signals` for every stage tap (from today's
/// `HookStage::{Candidate, Routing, Response}`, kernel config/hooks.rs:190-195) and, on a routing tap, the
/// attempt's member as S_STAGE_MEMBER (FACT_TEXT);
/// neither on a request-stage call. No field is added: they ride `signals`.
pub struct HookView<'a> {
    pub signals: &'a [(u32, FactRef<'a>)],
    /// The request projection's fields (P_FIELD*, pair shape), name → value, in this order; a number
    /// is written as its decimal text. Only what the call is granted.
    pub fields: &'a [(&'a str, FactRef<'a>)],
    pub candidates: &'a [CandidateIn<'a>],
    /// Round 6: the budget buckets that apply to this request (BUDGET*).
    pub budgets: &'a [BudgetIn<'a>],
    /// The plane's protocol-neutral conversation (`busbar_plugin_sdk::vocab::conversation1`), handed
    /// to the hook as CONTENT with FACT_TEXT(S_CONTENT_TYPE) = [`crate::codec::hook::CONVERSATION_TYPE`].
    pub conversation: Option<&'a [u8]>,
    /// The type of the content document in `conversation`: the plane's declared D_CONTENT_TYPE when it
    /// stated CONTENT; `None` = the plane's CONVERSATION ([`crate::codec::hook::CONVERSATION_TYPE`]).
    pub content_type: Option<&'a str>,
    pub body: Option<&'a [u8]>,
    pub identity: Option<&'a [u8]>,
}

/// `rec.flags` carries the C_HAS_* bits; K8 sets a bit exactly when today's projection would include the field.
pub struct CandidateIn<'a> {
    pub rec: CandidateRec,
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

#[derive(Clone, Debug, PartialEq)]
pub struct HookAnswer {
    pub verb: u32,
    pub reject_status: Option<u16>,
    pub order: Vec<u32>,
    pub restrict: Vec<Box<str>>,
    pub message: Option<Box<str>>,
    pub rewrite: Option<Vec<u8>>,
}

pub enum HookCall<'a> {
    Done(Result<HookAnswer, PortError>),
    Io(BoxFut<'a, Result<HookAnswer, PortError>>),
}

pub trait HookPort: Send + Sync + 'static {
    fn points(&self) -> u32;
    fn facts(&self) -> u64;
    fn on<'a>(&'a self, cx: CallCx, point: u32, view: &'a HookView<'a>) -> HookCall<'a>;
}
