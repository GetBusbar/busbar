// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Each member's hold quotas (F2 C.4 N2): a member's line holds and its resource holds are counted apart, so
//! exhausting one never spends the other; a per-caller hold also counts against its subject (at most
//! [`SUBJECT_LINES`] across members, H6). The counts live in the carrier's channel table, under its one lock; a
//! channel that reserved a line releases it when it is dropped.
use std::collections::HashMap;

/// The most per-caller hold lines one subject takes on a node, across members (H6).
pub const SUBJECT_LINES: usize = 16;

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

/// The quotas of one plane instance's members and what each member and subject has taken.
#[derive(Default)]
pub struct Budget {
    limits: HashMap<Box<str>, Limits>,
    members: HashMap<Box<str>, [usize; 2]>,
    subjects: HashMap<[u8; 32], usize>,
}

impl Budget {
    #[must_use]
    pub fn new(limits: HashMap<Box<str>, Limits>) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Takes one hold line of `member` for the channel key `key` (and of `subject` for a per-caller hold): its class
    /// (0 = line hold, 1 = resource hold), or `None` when a quota is spent (counted by reason).
    pub fn reserve(&mut self, member: &str, key: &str, subject: Option<[u8; 32]>) -> Option<usize> {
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
        if subject.is_some_and(|subject| {
            self.subjects.get(&subject).copied().unwrap_or(0) >= SUBJECT_LINES
        }) {
            metrics::counter!(crate::snapshot::PLANE_WATCH_REFUSED_TOTAL, "reason" => "subject_cap")
                .increment(1);
            return None;
        }
        let counts = self.members.entry(member.into()).or_default();
        if counts[resource] >= maximum {
            metrics::counter!(
                crate::snapshot::PLANE_WATCH_REFUSED_TOTAL,
                "reason" => if resource == 0 { "member_cap" } else { "resource_cap" }
            )
            .increment(1);
            return None;
        }
        counts[resource] += 1;
        if let Some(subject) = subject {
            *self.subjects.entry(subject).or_default() += 1;
        }
        Some(resource)
    }

    /// Gives back one line of class `resource` that `member` (and `subject`) took.
    pub fn release(&mut self, member: &str, resource: usize, subject: Option<[u8; 32]>) {
        if let Some(subject) = subject {
            if let Some(count) = self.subjects.get_mut(&subject) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.subjects.remove(&subject);
                }
            }
        }
        if let Some(counts) = self.members.get_mut(member) {
            counts[resource] = counts[resource].saturating_sub(1);
            if *counts == [0, 0] {
                self.members.remove(member);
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
        let resource = budget.reserve("member", "member\n#uri-set", None).unwrap();
        assert_eq!(resource, 1);
        assert!(budget
            .reserve("member", "member\n#other-set", None)
            .is_none());
        let list = budget.reserve("member", "member", None).unwrap();
        assert_eq!(list, 0);
        assert!(budget.reserve("member", "member", None).is_none());
        budget.release("member", resource, None);
        assert!(budget
            .reserve("member", "member\n#other-set", None)
            .is_some());
        budget.release("member", list, None);
        assert!(budget.reserve("member", "member", None).is_some());
    }

    #[test]
    fn subject_capacity_spans_members_and_is_released() {
        let mut budget = Budget::default();
        for i in 0..SUBJECT_LINES {
            assert!(budget
                .reserve(&format!("member-{i}"), "list", Some([1; 32]))
                .is_some());
        }
        assert!(budget.reserve("member-17", "list", Some([1; 32])).is_none());
        assert!(budget.reserve("member-17", "list", Some([2; 32])).is_some());
        budget.release("member-0", 0, Some([1; 32]));
        assert!(budget.reserve("member-17", "list", Some([1; 32])).is_some());
    }
}
