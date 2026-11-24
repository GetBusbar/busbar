// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The lifetime request budget shared by the routes serving a destination.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{PoisonError, RwLock};

/// A destination's lifetime request budget. Any negative configured value means unlimited.
pub struct LifetimeBudget {
    remaining: AtomicI64,
    /// Units debited under the currently installed cap and not yet refunded: the most a refund
    /// may give back (AUDIT-RING-AND-SPEND-BUDGET). Installing a different cap zeroes it, so a
    /// retired generation's refund never credits a freshly installed cap.
    refundable: AtomicI64,
    // Publishing a cap and clamping the balance must be one operation relative to debits and
    // refunds: they hold the read side, a publication the write side.
    refund_ceiling: Option<RwLock<i64>>,
}

impl LifetimeBudget {
    /// An unlimited budget: every spend succeeds, refund is a no-op.
    pub fn unlimited() -> Self {
        Self {
            remaining: AtomicI64::new(-1),
            refundable: AtomicI64::new(0),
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
            refundable: AtomicI64::new(0),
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
    /// A cap different from the installed one is freshly installed: units spent under the
    /// earlier cap are no longer refundable into it.
    pub fn cap_remaining(&self, max_requests: i64) {
        if let Some(ceiling) = &self.refund_ceiling {
            let mut ceiling = ceiling.write().unwrap_or_else(PoisonError::into_inner);
            let cap = max_requests.max(0);
            if *ceiling != cap {
                self.refundable.store(0, Ordering::Relaxed);
            }
            *ceiling = cap;
            self.remaining.fetch_min(cap, Ordering::Relaxed);
        }
    }

    /// Atomically consume one unit. Returns `false` when the finite budget is exhausted.
    #[must_use]
    pub fn spend(&self) -> bool {
        let Some(ceiling) = &self.refund_ceiling else {
            return true;
        };
        let _installed = ceiling.read().unwrap_or_else(PoisonError::into_inner);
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
                Ok(_) => {
                    self.refundable.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Err(observed) => cur = observed,
            }
        }
    }

    /// Debit an already-admitted request, including when another admitted request consumed the
    /// last slot: every admitted request counts. Returns whether it took a unit that was left
    /// (`false` once debited past the last slot); an unlimited budget always reports `true`.
    pub fn debit_admitted(&self) -> bool {
        let Some(ceiling) = &self.refund_ceiling else {
            return true;
        };
        let _installed = ceiling.read().unwrap_or_else(PoisonError::into_inner);
        let before = self
            .remaining
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            })
            .unwrap_or_else(|n| n);
        self.refundable.fetch_add(1, Ordering::Relaxed);
        before > 0
    }

    /// Return one unit debited under the currently installed cap, up to that cap. A refund of a
    /// unit spent under an earlier cap (a retired generation's) credits nothing.
    pub fn refund(&self) {
        if let Some(ceiling) = &self.refund_ceiling {
            let ceiling = ceiling.read().unwrap_or_else(PoisonError::into_inner);
            let owed = self
                .refundable
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n > 0).then(|| n - 1)
                })
                .is_ok();
            if owed {
                let _ = self
                    .remaining
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        (n < *ceiling).then(|| n + 1)
                    });
            }
        }
    }
}
