// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The lifetime request budget shared by the routes serving a destination.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{PoisonError, RwLock};

/// A destination's lifetime request budget. Any negative configured value means unlimited.
pub struct LifetimeBudget {
    remaining: AtomicI64,
    // Publishing a cap and clamping the balance must be one operation relative to refunds.
    // Spends only decrease the balance and can race both through the atomic.
    refund_ceiling: Option<RwLock<i64>>,
}

impl LifetimeBudget {
    /// An unlimited budget: every spend succeeds, refund is a no-op.
    pub fn unlimited() -> Self {
        Self {
            remaining: AtomicI64::new(-1),
            refund_ceiling: None,
        }
    }

    /// A budget capped at `max_requests`. A negative cap means unlimited.
    pub fn limited(max_requests: i64) -> Self {
        if max_requests < 0 {
            return Self::unlimited();
        }
        Self {
            remaining: AtomicI64::new(max_requests),
            refund_ceiling: Some(RwLock::new(max_requests)),
        }
    }

    /// Remaining budget, or `None` for an unlimited destination.
    pub fn remaining(&self) -> Option<i64> {
        self.refund_ceiling
            .as_ref()
            .map(|_| self.remaining.load(Ordering::Relaxed).max(0))
    }

    /// Restore a finite balance up to the current cap. Unlimited budgets ignore the snapshot.
    pub fn restore(&self, remaining: i64) {
        if let Some(ceiling) = &self.refund_ceiling {
            let ceiling = ceiling.read().unwrap_or_else(PoisonError::into_inner);
            self.remaining
                .store(remaining.clamp(0, *ceiling), Ordering::Relaxed);
        }
    }

    /// Publish a finite cap. A reduction clamps the balance and an increase leaves it in place.
    pub fn cap_remaining(&self, max_requests: i64) {
        if let Some(ceiling) = &self.refund_ceiling {
            let mut ceiling = ceiling.write().unwrap_or_else(PoisonError::into_inner);
            *ceiling = max_requests.max(0);
            self.remaining.fetch_min(*ceiling, Ordering::Relaxed);
        }
    }

    /// Atomically consume one unit. Returns `false` when the finite budget is exhausted.
    #[must_use]
    pub fn spend(&self) -> bool {
        if self.refund_ceiling.is_none() {
            return true;
        }
        let mut cur = self.remaining.load(Ordering::Relaxed);
        loop {
            if cur <= 0 {
                return false;
            }
            match self.remaining.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Debit an already-admitted request, including when another admitted request consumed the last slot.
    pub fn debit_admitted(&self) {
        if self.refund_ceiling.is_some() {
            let _ = self
                .remaining
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_sub(1))
                });
        }
    }

    /// Return one previously spent unit up to the currently published cap.
    pub fn refund(&self) {
        if let Some(ceiling) = &self.refund_ceiling {
            let ceiling = ceiling.read().unwrap_or_else(PoisonError::into_inner);
            let _ = self
                .remaining
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < *ceiling).then(|| n + 1)
                });
        }
    }
}
