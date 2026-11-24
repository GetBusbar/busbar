// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{BudgetEra, DerivedUsage, EntryId, History, MoneyError, RawFeeEras};

type Priced = Result<DerivedUsage, MoneyError>;
use foldhash::HashMap;
use std::collections::BTreeMap;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The recorded facts a bucket's figure is priced from.
#[derive(Clone, PartialEq)]
pub(crate) struct Facts {
    pub(crate) window_start: u64,
    pub(crate) requests: u64,
    pub(crate) billable_requests: u64,
    pub(crate) fee_eras: RawFeeEras,
    pub(crate) lanes: Vec<(Arc<str>, BudgetEra, BTreeMap<String, super::Count>)>,
}

/// Everything one bucket's derived figure depends on.
#[derive(Clone)]
pub(crate) struct Inputs {
    pub(crate) period: String,
    pub(crate) include_fee: bool,
    pub(crate) facts: Facts,
    pub(crate) cost_generation: u64,
    /// The dated history the read resolves through, held so its address cannot be reused, with the
    /// entry count it had and the rate card in force at the read.
    pub(crate) history: Option<(Arc<History>, usize, Option<EntryId>)>,
}

impl PartialEq for Inputs {
    fn eq(&self, other: &Self) -> bool {
        let history = match (&self.history, &other.history) {
            (None, None) => true,
            (Some((a, al, af)), Some((b, bl, bf))) => Arc::ptr_eq(a, b) && al == bl && af == bf,
            _ => false,
        };
        history
            && self.period == other.period
            && self.include_fee == other.include_fee
            && self.cost_generation == other.cost_generation
            && self.facts == other.facts
    }
}

/// Each bucket's last derived figure (or the one function's refusal, which is as much an answer and
/// is kept the same way) and the inputs it was priced from.
#[derive(Default)]
pub(crate) struct MoneyView {
    pub(crate) memo: Mutex<HashMap<String, (Inputs, Priced)>>,
    /// How many times this view has priced. Read by the tests that prove a scrape reprices only
    /// what changed.
    #[cfg(test)]
    pricings: AtomicU64,
}

impl MoneyView {
    pub(crate) fn fresh(&self, bucket_id: &str, inputs: &Inputs) -> Option<Priced> {
        let memo = self.memo.lock().unwrap_or_else(|p| p.into_inner());
        memo.get(bucket_id)
            .filter(|(was, _)| was == inputs)
            .map(|(_, usage)| usage.clone())
    }

    #[cfg(test)]
    pub(in crate::governance) fn priced(&self) {
        self.pricings.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(in crate::governance) fn pricings(&self) -> u64 {
        self.pricings.load(Ordering::Relaxed)
    }

    pub(in crate::governance) fn forget(&self, bucket_id: &str) {
        let mut memo = self.memo.lock().unwrap_or_else(|p| p.into_inner());
        memo.remove(bucket_id);
    }
}
