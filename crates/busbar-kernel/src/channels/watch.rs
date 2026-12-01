// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Each member's hold quotas (MCP F2 C.4 N2): a member's line holds and its resource holds are counted apart, so
//! exhausting one never spends the other. The counts live in the carrier's channel table, under its one lock; a
//! channel that reserved a line releases it when it is dropped.
use std::collections::HashMap;

/// One member's hold quotas, per node: `lists` line holds (a key with no line feed) and `resources` resource holds
/// (a key `<tag>\n#…`).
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

/// The quotas of one plane instance's members and what each has taken.
#[derive(Default)]
pub struct Budget {
    limits: HashMap<Box<str>, Limits>,
    used: HashMap<Box<str>, [usize; 2]>,
}

impl Budget {
    #[must_use]
    pub fn new(limits: HashMap<Box<str>, Limits>) -> Self {
        Self {
            limits,
            used: HashMap::new(),
        }
    }

    /// Takes one hold line of `member` for the channel key `key`: its class (0 = line hold, 1 = resource hold),
    /// or `None` when the member's quota of that class is spent (counted).
    pub fn reserve(&mut self, member: &str, key: &str) -> Option<usize> {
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
        let counts = self.used.entry(member.into()).or_default();
        if counts[resource] >= maximum {
            metrics::counter!(
                crate::snapshot::PLANE_WATCH_REFUSED_TOTAL,
                "reason" => if resource == 0 { "member_cap" } else { "resource_cap" }
            )
            .increment(1);
            return None;
        }
        counts[resource] += 1;
        Some(resource)
    }

    /// Gives back one line of class `resource` that `member` took.
    pub fn release(&mut self, member: &str, resource: usize) {
        if let Some(counts) = self.used.get_mut(member) {
            counts[resource] = counts[resource].saturating_sub(1);
            if *counts == [0, 0] {
                self.used.remove(member);
            }
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests {
    use super::*;

    #[test]
    fn resource_exhaustion_does_not_spend_list_capacity_and_release_returns_it() {
        let mut budget = Budget::new(HashMap::from([(
            "member".into(),
            Limits {
                lists: 1,
                resources: 1,
            },
        )]));
        let resource = budget.reserve("member", "member\n#uri-set").unwrap();
        assert_eq!(resource, 1);
        assert!(budget.reserve("member", "member\n#other-set").is_none());
        let list = budget.reserve("member", "member").unwrap();
        assert_eq!(list, 0);
        assert!(budget.reserve("member", "member").is_none());
        budget.release("member", resource);
        assert!(budget.reserve("member", "member\n#other-set").is_some());
        budget.release("member", list);
        assert!(budget.reserve("member", "member").is_some());
    }
}
