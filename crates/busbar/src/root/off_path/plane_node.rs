// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The node's end post, built once when the node starts; the exit walk's read of its native money
//! seams; and the flusher's per-interval aggregate refusal lines.

use std::sync::{Arc, Mutex, Weak};

use busbar_contract::caps::{OriginKind, Outcome};
use busbar_kernel_audit::{
    AuditInputs, Controls, FinishClass as RecordFinish, OpClassId as RecordOpClass, OutcomeFacts,
    Subject, Usage as RecordUsage, What,
};
use foldhash::HashMap;

use crate::root::durability::core_audit::RefusalCount;
use crate::root::plane_node::{
    card_in_force, policy_in_force, Node, NodeEndPost, REFUSALS_OP_CLASS,
};

impl NodeEndPost {
    /// The end post over `node`, with its open-unit shards.
    #[must_use]
    pub fn new(node: Arc<Node>) -> Self {
        let open = (0..busbar_kernel::inflight::SHARDS)
            .map(|_| Mutex::new(HashMap::default()))
            .collect();
        NodeEndPost {
            node: Arc::downgrade(&node),
            open,
        }
    }
}

/// The exit walk's read of the native money seams: called only by `shutdown` (the drain's progress line
/// and the open-units report at exit), never per request.
impl Node {
    /// The bound seams that are still alive, read outside every money lock.
    fn native_money_live(&self) -> Vec<Arc<busbar_kernel::plane_driver::PlaneMoney>> {
        self.native_money
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }

    /// SHUTDOWN-HANG F4 on the native path: every unit still open in a native serving
    /// generation's money seam, read once at exit, off the request path. Each seam is walked
    /// once; the evidence shares the unit's money facts and holds a clone of its grant.
    pub(crate) fn native_open_units(&self) -> Vec<busbar_kernel::plane_driver::OpenUnitEvidence> {
        let mut out = Vec::new();
        for money in self.native_money_live() {
            busbar_kernel::plane_driver::MoneySeam::open_units(money.as_ref(), &mut out);
        }
        out
    }

    /// How many native units are open, for the drain's progress line: a count, no evidence.
    pub(crate) fn native_open_unit_count(&self) -> usize {
        self.native_money_live()
            .iter()
            .map(|money| money.open_units())
            .sum()
    }
}

/// The flusher's aggregate refusal lines (design 2, A3). [`Node::flush_cores`] stages them once per
/// flush (a tick of `advanced.usage_flush_interval_ms`, or an administrative wake), one per
/// (listener, reason) counted in the interval: per interval, never per request.
impl Node {
    /// Stage one aggregate line per refusal count of the interval `from_ms`..`to_ms` into `held`,
    /// after the flush's unit lines. A count that is not staged (an earlier stage of this flush was
    /// `refused`, the node clock is unusable, or the journal refuses this stage) is handed back in
    /// `unstaged`, in order, for the next flush.
    pub(crate) fn stage_refusal_lines(
        &self,
        held: &mut crate::root::durability::Durability,
        refusals: Vec<RefusalCount>,
        refused: bool,
        (from_ms, to_ms): (u64, u64),
        unstaged: &mut Vec<RefusalCount>,
    ) {
        for count in refusals {
            let staged = !refused
                && self.checked_mono().is_ok_and(|mono| {
                    let inputs = self.refusal_line(&count, from_ms, to_ms, mono);
                    let pass = busbar_kernel::teller::verb_audit_pass(&self.kernel);
                    held.stage_line(inputs, pass, &self.durability_token)
                        .is_ok()
                });
            if !staged {
                unstaged.push(count);
            }
        }
    }

    /// The one aggregate line for `count` refusals of one (listener, reason) between `from_ms`
    /// and `to_ms`: subject `Aggregate`, op class `refusals`, the listener in `destination`, the
    /// count in `attempts_total`, the interval's start in `wall_ms` and its end in `wall`.
    fn refusal_line(
        &self,
        count: &crate::root::durability::core_audit::RefusalCount,
        from_ms: u64,
        to_ms: u64,
        mono: u64,
    ) -> AuditInputs {
        let card = crate::root::kernel::ROOT_CARD.pin();
        AuditInputs {
            subject: Subject::Aggregate,
            what: What {
                unit_key: self.mint(),
                incarnation: 0,
                op_class: RecordOpClass::new(REFUSALS_OP_CLASS),
                destination: Some(count.listener.to_string()),
                parent: None,
                pre_hook_head: None,
                post_hook_head: None,
            },
            wall: to_ms / 1_000,
            mono,
            origin: self.kernel.origin(OriginKind::Arrival),
            outcome: OutcomeFacts {
                unit_end: Outcome::Refused(count.step, count.reason),
                step: Some(count.step),
                finish: RecordFinish::Error,
                hook_failed: false,
                emission_delta: 0,
                stale_policy: false,
            },
            usage: RecordUsage {
                lines: Vec::new(),
                tier_bp: 10_000,
                fee_count: 0,
                rate_card_version: card_in_force(card.as_ref(), to_ms),
                bucket_chain_ref: String::new(),
            },
            controls: Controls {
                policy_epoch: policy_in_force(card.as_ref(), to_ms),
                ..Controls::default()
            },
            correlation_label: None,
            unit: busbar_kernel_audit::UnitFacts {
                status: count.status,
                attempts_total: u32::try_from(count.count).unwrap_or(u32::MAX),
                boot_nonce: busbar_kernel::snapshot::boot_nonce(),
                ..busbar_kernel_audit::UnitFacts::at(from_ms)
            },
        }
    }
}
