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

impl GovState {
    /// Walks the owners `has_unsettled_persistence` walks and sorts each item into one list.
    /// A completed request is never in none: before a flight captures it, it is a dirty cell or a
    /// non-zero shard; a terminal unit is an `ended` entry until its removal after settlement.
    #[must_use]
    pub fn spend_custody(&self) -> SpendCustody {
        let mut out = SpendCustody::default();
        // THE SWITCH (E4): with the cold path on, a dirty cell, a rolled window or a pending
        // metering count is not unsaved spend: its counts left in a money tail when they were
        // applied, and the node's final batch answers for them (root `shutdown::incomplete`).
        for index in 0..crate::governance::GOV_SHARDS {
            let map = self.budget.shard_at(index).read();
            for (bucket, cell) in map.iter() {
                if cell.flushing != 0 || cell.correction.is_some() {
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
        // THE SWITCH (E4, one-way): a pending metering count left in a money tail when accrued.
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
        // No unit custody after UNWIRE: no open unit has a staged or persisted checkpoint revision.
        let units = evidence
            .into_iter()
            .map(|unit| OpenAtExit {
                persisted_revision: None,
                staged_revision: None,
                evidence: unit,
            })
            .collect::<Vec<_>>();
        ExitAdmissions {
            units,
            live,
            distinct_grants: u64::try_from(grants.len()).unwrap_or(u64::MAX),
        }
    }
}
