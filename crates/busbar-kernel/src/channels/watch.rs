// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Separate per-member line quotas; a line's reservation survives until its channel is released.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub lists: usize,
    pub resources: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            lists: 8,
            resources: 32,
        }
    }
}
#[derive(Default)]
pub struct Budget {
    limits: HashMap<Box<str>, Limits>,
    used: Mutex<HashMap<Box<str>, [usize; 2]>>,
}
impl Budget {
    pub fn new(limits: HashMap<Box<str>, Limits>) -> Self {
        Self {
            limits,
            used: Mutex::default(),
        }
    }
    pub fn reserve(self: &Arc<Self>, member: &str, key: &str) -> Option<Lease> {
        let resource = usize::from(
            key.split_once('\n')
                .is_some_and(|(_, tail)| tail.starts_with('#')),
        );
        let limits = self.limits.get(member).copied().unwrap_or_default();
        let maximum = if resource == 0 {
            limits.lists
        } else {
            limits.resources
        };
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let counts = used.entry(member.into()).or_default();
        if counts[resource] >= maximum {
            metrics::counter!(
                crate::snapshot::PLANE_WATCH_REFUSED_TOTAL,
                "reason" => if resource == 0 { "member_cap" } else { "resource_cap" }
            )
            .increment(1);
            return None;
        }
        counts[resource] += 1;
        Some(Lease {
            budget: self.clone(),
            member: member.into(),
            resource,
        })
    }
}
pub struct Lease {
    budget: Arc<Budget>,
    member: Box<str>,
    resource: usize,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut used = self
            .budget
            .used
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(counts) = used.get_mut(&self.member) {
            counts[self.resource] -= 1;
            if *counts == [0, 0] {
                used.remove(&self.member);
            }
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests {
    use super::*;

    #[test]
    fn resource_exhaustion_does_not_spend_list_capacity_and_drop_releases_it() {
        let budget = Arc::new(Budget::new(HashMap::from([(
            "member".into(),
            Limits {
                lists: 1,
                resources: 1,
            },
        )])));
        let resource = budget.reserve("member", "member\n#uri-set").unwrap();
        assert!(budget.reserve("member", "member\n#other-set").is_none());
        let list = budget.reserve("member", "member").unwrap();
        assert!(budget.reserve("member", "member").is_none());
        drop(resource);
        assert!(budget.reserve("member", "member\n#other-set").is_some());
        drop(list);
        assert!(budget.reserve("member", "member").is_some());
    }
}
