// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOOK KIND, typed: a hook gives an opinion at a decision point (route, rewrite, notify) over the view core
//! lends it. Core owns the decision and applies, clamps or ignores the opinion. A hook that fails is the caller's
//! fault to absorb: core treats a failed or unsupported call as no opinion it may act on (fail closed).

use super::{Ctx, Fail, Plugin};

/// A hook.
pub trait Hook: Plugin {
    /// It answers through `on_io` (it asks the host for I/O: a FETCH, a CHILD call) instead of `on`.
    const IO: bool = false;
    /// It says that it reads the request's content. The operator's grant (`prompt: ro` or `rw`) alone decides: core lends
    /// CONTENT and the projection fields to every hook granted them, whatever is stated here.
    const WANTS_CONTENT: bool = false;

    /// The opinion at `point` over `view`, written into `out`. Default: unsupported (fail closed).
    fn on(
        &self,
        cx: Ctx<'_>,
        point: Point,
        view: View<'_>,
        out: &mut Opinion<'_, '_>,
    ) -> Result<(), Fail> {
        let _ = (cx, point, view, out);
        Err(Fail::unsupported())
    }

    /// `on` with host I/O (`cx.need(..)`): the view is read in place through `view.read(..)`, between awaits.
    /// Default: unsupported (fail closed).
    fn on_io(
        &self,
        cx: Ctx<'static>,
        point: Point,
        view: Lent,
        out: &mut OpinionIo,
    ) -> impl Future<Output = Result<(), Fail>> + Send {
        let _ = (cx, point, view, out);
        async { Err(Fail::unsupported()) }
    }
}

/// The view, its items, the opinion sink, the decision points and signal keys, and the kind's describe items. The kind's host
/// I/O (`typed::Child`, `typed::FetchHead`) is the generic layer's.
pub use super::hook_adapter::{
    Budget, BudgetPart, Candidate, Cost, HookDescribe, Item, Items, Lent, Malformed, Opinion,
    OpinionIo, Part, Point, Signal, Verdicts, View, grant, message_kind, metric_op, stage, text,
};
