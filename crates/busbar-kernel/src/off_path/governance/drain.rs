// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::drain` off-path code: the spend-custody and open-unit reports a non-retired exit
//! builds once, at exit, never per request (SHUTDOWN-HANG F4 §5).

use std::sync::Arc;

use crate::governance::drain::{CustodyItem, ExitAdmissions, OpenAtExit, SpendCustody};
use crate::governance::GovState;

/// One item, its detail written once into its own buffer (a cold exit path).
pub(crate) fn item(kind: &'static str, detail: std::fmt::Arguments<'_>) -> CustodyItem {
    CustodyItem {
        kind,
        detail: std::fmt::format(detail),
    }
}

/// A persisted revision, or `none`.
struct Revision(Option<u64>);

impl std::fmt::Display for Revision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(n) => write!(f, "{n}"),
            None => f.write_str("none"),
        }
    }
}

impl GovState {
    /// Walks the owners `has_unsettled_persistence` walks and sorts each item into one list.
    /// A completed request is never in none: before a flight captures it, it is a dirty cell or a
    /// non-zero shard; a terminal unit is an `ended` entry until its removal after settlement.
    #[must_use]
    pub fn spend_custody(&self) -> SpendCustody {
        let mut out = SpendCustody::default();
        for unit in self.unit_checkpoint_states() {
            let id = hex::encode(unit.id);
            let kind = if !unit.ended {
                "running_unit"
            } else if unit.persisted != Some(unit.revision) {
                "terminal_unit"
            } else {
                "terminal_unit_persisted"
            };
            let entry = item(
                kind,
                format_args!(
                    "checkpoint={id} revision={} persisted={} principal={} group={}",
                    unit.revision,
                    Revision(unit.persisted),
                    unit.principal,
                    unit.group,
                ),
            );
            if kind == "terminal_unit" {
                out.unpersisted.push(entry);
            } else {
                out.custody_only.push(entry);
            }
        }
        if self.unit_checkpoints_flushing() {
            out.in_doubt.push(item(
                "unit_flush",
                format_args!("a unit checkpoint flush is running"),
            ));
        }
        // THE SWITCH (E4): with the cold path on, a dirty cell, a rolled window or a pending
        // metering count is not unsaved spend: its counts left in a money tail when they were
        // applied, and the node's final batch answers for them (root `shutdown::incomplete`).
        let tailed = crate::governance::batch::seam::building();
        for index in 0..crate::governance::GOV_SHARDS {
            let map = self.budget.shard_at(index).read();
            for (bucket, cell) in map.iter() {
                let tailed_only = tailed && cell.flushing == 0 && cell.correction.is_none();
                if tailed_only {
                    continue;
                }
                if cell.dirty
                    || cell.flushing != 0
                    || cell.correction.is_some()
                    || !cell.rolled.is_empty()
                    || !cell.rolled_eras.is_empty()
                {
                    out.unpersisted.push(item(
                        "budget_cell",
                        format_args!(
                            "bucket={bucket} window={} dirty={} flushing={} correction={} rolled={}",
                            cell.window_start,
                            cell.dirty,
                            cell.flushing,
                            cell.correction.is_some(),
                            cell.rolled.len() + cell.rolled_eras.len()
                        ),
                    ));
                }
            }
        }
        for (bucket, window) in self
            .budget_flushes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
        {
            out.in_doubt.push(item(
                "budget_flight",
                format_args!("bucket={bucket} window={window}"),
            ));
        }
        if self.budget_flush_runner.is_running() {
            out.in_doubt.push(item(
                "budget_flush",
                format_args!("a budget flush is running"),
            ));
        }
        let metering = &self.pending_metering;
        for shard in metering.shards.iter().filter(|_| !tailed) {
            for (key, counts) in shard.lock().unwrap_or_else(|p| p.into_inner()).iter() {
                if !counts.is_zero() {
                    out.unpersisted.push(item(
                        "metering",
                        format_args!(
                            "group={}@{} key={} lane={} requests={}",
                            key.5, key.1, key.0, key.2, counts.requests
                        ),
                    ));
                }
            }
        }
        let flights = metering
            .flight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        if flights != 0 {
            out.in_doubt.push(item(
                "metering_flight",
                format_args!("{flights} metering write(s) unconfirmed"),
            ));
        }
        if metering.flush_runner.is_running() {
            out.in_doubt.push(item(
                "metering_flush",
                format_args!("a metering flush is running"),
            ));
        }
        // Judged on copies taken under the lock, so the judgement runs without it.
        let mut corrections: Vec<(String, super::ledger_correction::PendingCorrection)> =
            Vec::new();
        for (key, correction) in self
            .corrections
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            corrections.push((key.clone(), correction.clone()));
        }
        for (key, correction) in corrections {
            if correction.has_unsettled_persistence() {
                out.unpersisted
                    .push(item("correction", format_args!("correction={key}")));
            }
        }
        let (staged, selected) = self.recovery_custody_counts();
        if staged != 0 {
            out.in_doubt.push(item(
                "recovery_staged",
                format_args!("{staged} recovery original(s) staged and unconfirmed"),
            ));
        }
        if selected != 0 {
            out.custody_only.push(item(
                "recovery_selected",
                format_args!("{selected} recovery operation(s) selected, not yet settled"),
            ));
        }
        if self.has_unsettled_ticket_operations()
            || !self
                .deleting_budget_buckets
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
        {
            out.custody_only.push(item(
                "tickets",
                format_args!("ticket operations or bucket deletions remain"),
            ));
        }
        out
    }

    /// Joins the open-unit evidence with the unit checkpoint book, once, at exit.
    #[must_use]
    pub fn open_at_exit(
        &self,
        evidence: Vec<crate::plane_driver::OpenUnitEvidence>,
    ) -> ExitAdmissions {
        let mut grants: std::collections::BTreeSet<*const crate::governance::AdmitGrant> =
            std::collections::BTreeSet::new();
        for unit in &evidence {
            if let Some(grant) = &unit.grant {
                grants.insert(Arc::as_ptr(grant));
            }
        }
        let live = self.admissions().live();
        let mut custody: std::collections::BTreeMap<[u8; 16], (u64, Option<u64>)> =
            std::collections::BTreeMap::new();
        for state in self.unit_checkpoint_states() {
            custody.insert(state.id, (state.revision, state.persisted));
        }
        let mut units = Vec::with_capacity(evidence.len());
        for unit in evidence {
            let entry = custody.get(&unit.checkpoint).copied();
            units.push(OpenAtExit {
                persisted_revision: entry.and_then(|(_, persisted)| persisted),
                staged_revision: entry.map(|(staged, _)| staged),
                evidence: unit,
            });
        }
        ExitAdmissions {
            units,
            live,
            distinct_grants: u64::try_from(grants.len()).unwrap_or(u64::MAX),
        }
    }
}
