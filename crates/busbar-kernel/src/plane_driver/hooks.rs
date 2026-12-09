// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook facts the native driver and its walk share: the unit's hook record and its journal,
//! the caller key a hook granted `user` is shown, the candidates the walk reports to the hooks and
//! the constraint the hooks put back on it. The hook calls themselves are the native bindings'
//! ([`super::native_hook_bindings`], [`super::port_hooks`]).

use std::sync::Arc;

use busbar_contract::kept::Text;
use busbar_contract::signal::SignalBag;
use busbar_kernel_audit::record::HookApplied;

use crate::config::PolicyOnError;

/// ONE UNIT'S HOOK FACTS, as its hook stage reports them: every hook that ran for it, in the order
/// it ran, by the key the deployment configured it under (never the instance serving it), with its
/// decision head and whether it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HooksRan<'a> {
    /// The unit the hooks ran for: the record is sealed under that unit's facts.
    pub unit: busbar_contract::UnitKey,
    /// The hooks, in the order they ran: lent by the stage that ran them, which keeps them.
    pub hooks: &'a [HookApplied],
}

pub trait HookJournal: Send + Sync {
    fn hooks_ran(&self, record: &HooksRan<'_>);

    /// Whether the node keeps the end user on its unit records (`records.user`, ADMIN-API-1.6
    /// §3.5). `false` (the default) leaves the driver no work for it.
    fn keeps_end_user(&self) -> bool {
        false
    }

    /// The end user the plane projected for `unit`, once, from the unit's first projection.
    fn end_user(&self, _unit: busbar_contract::UnitKey, _user: &str) {}

    /// The unit's request header fields at Decode, for the record's allow-listed labels
    /// (`records.labels`, ADMIN-API-1.6 §3.5). A node keeping none returns at once.
    fn decoded_fields(&self, _unit: busbar_contract::UnitKey, _fields: &[(Vec<u8>, Vec<u8>)]) {}
}

/// The caller's governance key, as a hook granted `user` is shown it (never its secret).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallerKey {
    /// The key's id.
    pub id: String,
    /// The key's display name.
    pub name: String,
}

pub type HookRead = Arc<
    dyn for<'a> Fn(
            &'a [&'a str],
            Option<&'a str>,
            &'a str,
            crate::audit::amend::HookAccess,
        ) -> crate::audit::amend::ReadConfirmation<'a>
        + Send
        + Sync,
>;

/// ONE CANDIDATE, as the walk reports it to the hooks: its configuration and its live signals.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CandidateFacts {
    /// The member's stable index in the member set (what an order names).
    pub idx: usize,
    /// The member's wire name: the operator's shared text, or the member's own name.
    pub wire_name: Text,
    /// The member's provider: its route's shared text.
    pub provider: Text,
    /// The member's weight.
    pub weight: u32,
    /// The member's tier: the operator's shared text.
    pub tier: Option<Text>,
    /// The capacities the member states, each under its opaque name (a want key its plane declares,
    /// or the operator's `capacity.<name>` tag), shared with the walk. Core holds no window or price.
    pub capacity: Arc<std::collections::BTreeMap<Box<str>, u64>>,
    /// The host's plane-declared cost terms, already priced for this lane and generation.
    pub route_cost: SignalBag,
    /// The member's tags: the operator's list, shared.
    pub tags: Arc<[String]>,
    /// The member's latency average, in milliseconds.
    pub latency_ms: Option<f64>,
    /// The member's free concurrency.
    pub available_concurrency: usize,
    /// The member's lifetime budget left.
    pub budget_remaining: Option<i64>,
    /// The member's breaker state (`closed`, `open`, `half_open`).
    pub breaker_state: Option<&'static str>,
    /// The member's error rate.
    pub error_rate: Option<f64>,
    /// The member's p95 latency, in milliseconds.
    pub latency_p95_ms: Option<u64>,
}

/// A restrict a hook decided: only members carrying one of `tags_any`; `on_empty` when none does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restrict {
    /// The tags, any of which admits a member: the deciding hook's own, moved out of its answer,
    /// each without surrounding space, none empty.
    pub tags_any: Vec<Box<str>>,
    /// What an empty intersection does.
    pub on_empty: PolicyOnError,
    /// The deciding hook.
    pub name: std::sync::Arc<str>,
    /// Whether the member set's routing policy decided it (else a decision gate): which code its empty
    /// intersection reports under (BUSBAR-5023/5024 for a policy, 5020/5021 for a gate).
    pub by_policy: bool,
}

/// A restrict that left no member: passed over (`Weighted`, BUSBAR-5020/5023) or failing the walk
/// (BUSBAR-5021/5024). Per request, so at debug; the route-policy counters carry the volume.
fn restrict_left_none(r: &Restrict, escaped: bool) {
    use crate::diagnostics::{
        DECISION_GATE_RESTRICT_REJECT, DECISION_GATE_RESTRICT_WEIGHTED_ESCAPE,
        ROUTING_POLICY_RESTRICT_REJECT, ROUTING_POLICY_RESTRICT_WEIGHTED_ESCAPE,
    };
    let diagnostic = match (r.by_policy, escaped) {
        (false, true) => &DECISION_GATE_RESTRICT_WEIGHTED_ESCAPE,
        (false, false) => &DECISION_GATE_RESTRICT_REJECT,
        (true, true) => &ROUTING_POLICY_RESTRICT_WEIGHTED_ESCAPE,
        (true, false) => &ROUTING_POLICY_RESTRICT_REJECT,
    };
    crate::diag_debug!(
        diagnostic,
        hook = &*r.name,
        escaped,
        "a restrict left no eligible member"
    );
}

/// Whether a member carrying `tags` is admitted by `r`: it carries one of the restrict's tags, each
/// read without its surrounding space (a `Restrict` built anywhere but the hook stage may hold it).
fn admits(r: &Restrict, tags: &[String]) -> bool {
    tags.iter().any(|tag| {
        r.tags_any
            .iter()
            .any(|wanted| wanted.trim() == tag.as_str())
    })
}

/// THE CONSTRAINT THE HOOKS PUT ON THE WALK.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Constraint {
    /// The members of the routed member set the walk may pick from (`None` = every one).
    pub keep: Option<Vec<usize>>,
    /// The order the walk tries them in (`None` = the walk's own pick): the deciding hook's own
    /// list of member indexes, moved out of its answer.
    pub order: Option<Vec<u32>>,
    /// An unordered preferred set; all other kept members remain fallback. Ordinary ordering,
    /// configured tiers and weighted rotation apply inside each group; affinity keeps precedence.
    /// The deciding hook's own list of member indexes, moved out of its answer.
    pub prioritize: Option<Vec<u32>>,
    /// The deciding name of the installed order or preferred set: the strategy word of a bound
    /// strategy, else the hook name.
    pub policy: Option<std::sync::Arc<str>>,
    /// Every restrict the hooks decided, re-applied to a fallback member set's members.
    pub restricts: Vec<Restrict>,
}

/// The restricts of a [`Constraint`] that narrow one list of members ([`Constraint::enforce`]):
/// a member is kept when every one of them admits it.
#[derive(Debug)]
pub struct Narrowing<'c> {
    held: smallvec::SmallVec<[&'c Restrict; 4]>,
}

impl Narrowing<'_> {
    /// Whether a member carrying `tags` is kept.
    #[must_use]
    pub fn admits(&self, tags: &[String]) -> bool {
        admitted_by_all(&self.held, tags)
    }
}

/// Whether every one of `held` (one call's narrowing, at most a few restricts) admits `tags`.
fn admitted_by_all(held: &[&Restrict], tags: &[String]) -> bool {
    held.iter().all(|one| admits(one, tags))
}

/// Whether `index` (a member's index in its member set) is one of `indexes` (a hook's list).
#[must_use]
pub fn names_index(indexes: &[u32], index: usize) -> bool {
    indexes
        .iter()
        .any(|named| usize::try_from(*named).is_ok_and(|named| named == index))
}

impl Constraint {
    /// Every restrict narrowing `members` ([`Constraint::enforce_from`] from the first).
    #[cfg(test)]
    #[cfg(busbar_unit_tests = "a")]
    pub fn enforce<'m>(
        &self,
        members: &(impl IntoIterator<Item = (usize, &'m [String])> + Clone),
    ) -> Result<Narrowing<'_>, &Restrict> {
        self.enforce_from(0, members)
    }

    /// The restricts from index `from` on that narrow `members`, in the order they were decided: a
    /// member is kept when every one of them admits it ([`Narrowing::admits`]). A restrict that would
    /// leave no member either fails the walk or (`Weighted`) is passed over, logged (BUSBAR-5020/5021,
    /// 5023/5024) when judged. `from` skips the restricts `members` were already narrowed by, so each
    /// is judged and logged once per request. No narrowed list is built: the caller asks the narrowing
    /// of each member it holds.
    pub fn enforce_from<'m>(
        &self,
        from: usize,
        members: &(impl IntoIterator<Item = (usize, &'m [String])> + Clone),
    ) -> Result<Narrowing<'_>, &Restrict> {
        let mut narrowing = Narrowing {
            held: smallvec::SmallVec::new(),
        };
        for r in self.restricts.iter().skip(from) {
            let leaves_one = members
                .clone()
                .into_iter()
                .any(|(_, tags)| admits(r, tags) && narrowing.admits(tags));
            if leaves_one {
                narrowing.held.push(r);
            } else if matches!(r.on_empty, PolicyOnError::Weighted) {
                restrict_left_none(r, true);
            } else {
                restrict_left_none(r, false);
                return Err(r);
            }
        }
        Ok(narrowing)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod tests {
    use super::*;

    /// The reconcile as it was written when it built one list of members per restrict: the model
    /// the listless form is checked against.
    fn listed<'c>(
        constraint: &'c Constraint,
        members: &[(usize, &[String])],
    ) -> Result<Vec<usize>, &'c Restrict> {
        let mut kept: Vec<(usize, &[String])> = members.to_vec();
        for r in &constraint.restricts {
            let narrowed: Vec<(usize, &[String])> = kept
                .iter()
                .copied()
                .filter(|(_, tags)| tags.iter().any(|t| r.tags_any.iter().any(|w| **w == **t)))
                .collect();
            if narrowed.is_empty() {
                if matches!(r.on_empty, PolicyOnError::Weighted) {
                    continue;
                }
                return Err(r);
            }
            kept = narrowed;
        }
        Ok(kept.into_iter().map(|(idx, _)| idx).collect())
    }

    /// The members `constraint`'s narrowing keeps, in their order.
    fn kept_of<'c>(
        constraint: &'c Constraint,
        members: &[(usize, &[String])],
    ) -> Result<Vec<usize>, &'c Restrict> {
        let narrowing = constraint.enforce(&members.iter().copied())?;
        Ok(members
            .iter()
            .filter(|(_, tags)| narrowing.admits(tags))
            .map(|(idx, _)| *idx)
            .collect())
    }

    #[test]
    fn a_restrict_tag_is_read_without_its_surrounding_space() {
        let held = members(&[&["a"], &["b"]]);
        let lent: Vec<(usize, &[String])> = held
            .iter()
            .enumerate()
            .map(|(at, tags)| (at, tags.as_slice()))
            .collect();
        let constraint = Constraint {
            restricts: vec![restrict(&[" b "], PolicyOnError::Reject)],
            ..Constraint::default()
        };
        assert_eq!(kept_of(&constraint, &lent), Ok(vec![1]));
    }

    fn restrict(tags: &[&str], on_empty: PolicyOnError) -> Restrict {
        Restrict {
            tags_any: tags.iter().map(|tag| (*tag).into()).collect(),
            on_empty,
            name: "hook".into(),
            by_policy: false,
        }
    }

    fn members(tag_sets: &[&[&str]]) -> Vec<Vec<String>> {
        tag_sets
            .iter()
            .map(|tags| tags.iter().map(|tag| (*tag).to_owned()).collect())
            .collect()
    }

    #[test]
    fn restricts_narrow_in_order_and_an_empty_one_fails_or_is_passed_over() {
        let held = members(&[&["a"], &["b"], &["a", "b"], &["c"]]);
        let lent: Vec<(usize, &[String])> = held
            .iter()
            .enumerate()
            .map(|(at, tags)| (at + 10, tags.as_slice()))
            .collect();
        let kept = |restricts: Vec<Restrict>| {
            let constraint = Constraint {
                restricts,
                ..Constraint::default()
            };
            kept_of(&constraint, &lent).map_err(|refusing| refusing.tags_any.clone())
        };
        assert_eq!(kept(Vec::new()), Ok(vec![10, 11, 12, 13]));
        assert_eq!(
            kept(vec![restrict(&["a"], PolicyOnError::Reject)]),
            Ok(vec![10, 12])
        );
        assert_eq!(
            kept(vec![
                restrict(&["a"], PolicyOnError::Reject),
                restrict(&["b"], PolicyOnError::Reject)
            ]),
            Ok(vec![12])
        );
        // Nothing carries `z`: a rejecting restrict fails the walk and names itself, a weighted
        // one is passed over and the next still narrows.
        assert_eq!(
            kept(vec![
                restrict(&["a"], PolicyOnError::Reject),
                restrict(&["z"], PolicyOnError::Reject),
            ]),
            Err(vec![Box::<str>::from("z")])
        );
        assert_eq!(
            kept(vec![
                restrict(&["z"], PolicyOnError::Weighted),
                restrict(&["b", "c"], PolicyOnError::Reject),
            ]),
            Ok(vec![11, 12, 13])
        );
        // `a` then `c` leaves no member, though each alone leaves some.
        assert_eq!(
            kept(vec![
                restrict(&["a"], PolicyOnError::Reject),
                restrict(&["c"], PolicyOnError::Reject),
            ]),
            Err(vec![Box::<str>::from("c")])
        );
    }

    #[test]
    fn enforce_keeps_exactly_what_narrowing_one_list_per_restrict_kept() {
        let held = members(&[&[], &["a"], &["b"], &["a", "b"], &["c"]]);
        let lent: Vec<(usize, &[String])> = held
            .iter()
            .enumerate()
            .map(|(at, tags)| (at * 3, tags.as_slice()))
            .collect();
        let wanted: [&[&str]; 5] = [&["a"], &["b"], &["c"], &["a", "c"], &["z"]];
        let one: Vec<Restrict> = wanted
            .iter()
            .flat_map(|tags| {
                [PolicyOnError::Weighted, PolicyOnError::Reject]
                    .into_iter()
                    .map(move |on_empty| restrict(tags, on_empty))
            })
            .collect();
        // Every sequence of up to three of the ten restricts (a position past the end is none).
        let mut cases = 0;
        for first in 0..=one.len() {
            for second in 0..=one.len() {
                for third in 0..=one.len() {
                    let constraint = Constraint {
                        restricts: [first, second, third]
                            .iter()
                            .filter_map(|at| one.get(*at).cloned())
                            .collect(),
                        ..Constraint::default()
                    };
                    assert_eq!(
                        kept_of(&constraint, &lent),
                        listed(&constraint, &lent),
                        "{:?}",
                        constraint.restricts
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 11 * 11 * 11);
    }

    /// One enforce of a single restrict on a tag no member carries, decided by a gate
    /// (`by_policy: false`) or the member set's routing policy (`true`), with every registered
    /// code it logged: whether the walk failed, and the captured codes with their levels.
    fn enforce_logging(
        on_empty: PolicyOnError,
        by_policy: bool,
    ) -> (
        bool,
        crate::plane_driver::port_hooks::tests::Diags,
        Vec<String>,
    ) {
        let held = members(&[&["a"], &["b"]]);
        let lent: Vec<(usize, &[String])> = held
            .iter()
            .enumerate()
            .map(|(at, tags)| (at, tags.as_slice()))
            .collect();
        let constraint = Constraint {
            restricts: vec![Restrict {
                by_policy,
                ..restrict(&["absent"], on_empty)
            }],
            ..Constraint::default()
        };
        let diags = crate::plane_driver::port_hooks::tests::Diags::default();
        let failed = tracing::subscriber::with_default(diags.subscriber(), || {
            kept_of(&constraint, &lent).is_err()
        });
        let codes = diags.codes();
        (failed, diags, codes)
    }

    /// BUSBAR-5020: a decision gate's restrict that leaves no member, `on_empty: weighted`, is
    /// passed over (the walk keeps every member) and logged under its code at debug.
    #[test]
    fn err_busbar_5020_a_gate_restrict_left_empty_and_passed_over_logs_its_code() {
        use crate::diagnostics::DECISION_GATE_RESTRICT_WEIGHTED_ESCAPE as CODE;
        let (failed, diags, codes) = enforce_logging(PolicyOnError::Weighted, false);
        assert!(
            !failed,
            "a weighted restrict that leaves none is passed over"
        );
        assert_eq!(CODE.banner().to_string(), "BUSBAR-5020");
        assert_eq!(codes, vec!["BUSBAR-5020".to_string()]);
        assert_eq!(diags.of(&CODE), vec![tracing::Level::DEBUG]);
    }

    /// BUSBAR-5021: a decision gate's restrict that leaves no member, `on_empty: reject`, fails
    /// the walk and is logged under its code at debug.
    #[test]
    fn err_busbar_5021_a_gate_restrict_left_empty_rejects_and_logs_its_code() {
        use crate::diagnostics::DECISION_GATE_RESTRICT_REJECT as CODE;
        let (failed, diags, codes) = enforce_logging(PolicyOnError::Reject, false);
        assert!(
            failed,
            "a rejecting restrict that leaves none fails the walk"
        );
        assert_eq!(CODE.banner().to_string(), "BUSBAR-5021");
        assert_eq!(codes, vec!["BUSBAR-5021".to_string()]);
        assert_eq!(diags.of(&CODE), vec![tracing::Level::DEBUG]);
    }

    /// BUSBAR-5023: the routing policy's restrict that leaves no member, `on_empty: weighted`, is
    /// passed over and logged under the policy's own code (not the gate's 5020).
    #[test]
    fn err_busbar_5023_a_policy_restrict_left_empty_and_passed_over_logs_its_code() {
        use crate::diagnostics::ROUTING_POLICY_RESTRICT_WEIGHTED_ESCAPE as CODE;
        let (failed, diags, codes) = enforce_logging(PolicyOnError::Weighted, true);
        assert!(
            !failed,
            "a weighted restrict that leaves none is passed over"
        );
        assert_eq!(CODE.banner().to_string(), "BUSBAR-5023");
        assert_eq!(codes, vec!["BUSBAR-5023".to_string()]);
        assert_eq!(diags.of(&CODE), vec![tracing::Level::DEBUG]);
    }

    /// BUSBAR-5024: the routing policy's restrict that leaves no member, `on_empty: reject`, fails
    /// the walk and is logged under the policy's own code (not the gate's 5021).
    #[test]
    fn err_busbar_5024_a_policy_restrict_left_empty_rejects_and_logs_its_code() {
        use crate::diagnostics::ROUTING_POLICY_RESTRICT_REJECT as CODE;
        let (failed, diags, codes) = enforce_logging(PolicyOnError::Reject, true);
        assert!(
            failed,
            "a rejecting restrict that leaves none fails the walk"
        );
        assert_eq!(CODE.banner().to_string(), "BUSBAR-5024");
        assert_eq!(codes, vec!["BUSBAR-5024".to_string()]);
        assert_eq!(diags.of(&CODE), vec![tracing::Level::DEBUG]);
    }

    /// What a restrict that leaves no member logs: whether the walk proceeds and every event written.
    fn empty_restrict(
        by_policy: bool,
        on_empty: PolicyOnError,
    ) -> (bool, Vec<crate::tests::diag_lines::Line>) {
        let (lines, _guard) = crate::tests::diag_lines::record();
        let held = members(&[&["silver"]]);
        let lent: Vec<(usize, &[String])> = vec![(0, held[0].as_slice())];
        let constraint = Constraint {
            restricts: vec![Restrict {
                by_policy,
                ..restrict(&["gold"], on_empty)
            }],
            ..Constraint::default()
        };
        let proceeds = constraint.enforce(&lent.iter().copied()).is_ok();
        (proceeds, lines.all())
    }

    /// BUSBAR-5020: a decision gate's restrict naming no eligible lane, `on_empty: weighted`, is passed over
    /// (the weighted walk proceeds) and says so at debug under 5020.
    #[test]
    fn a_gate_restrict_with_no_eligible_lane_and_weighted_on_empty_logs_busbar_5020() {
        let (proceeds, lines) = empty_restrict(false, PolicyOnError::Weighted);
        assert!(proceeds, "the weighted walk proceeds past the restrict");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].diag.as_deref(), Some("BUSBAR-5020"));
        assert_eq!(lines[0].level, tracing::Level::DEBUG);
    }

    /// BUSBAR-5021: a decision gate's restrict naming no eligible lane, `on_empty: reject`, fails the walk
    /// under 5021.
    #[test]
    fn a_gate_restrict_with_no_eligible_lane_and_reject_logs_busbar_5021() {
        let (proceeds, lines) = empty_restrict(false, PolicyOnError::Reject);
        assert!(!proceeds, "the request is refused");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].diag.as_deref(), Some("BUSBAR-5021"));
        assert_eq!(lines[0].level, tracing::Level::DEBUG);
    }

    /// BUSBAR-5023: the routing policy's restrict naming no eligible lane, `on_empty: weighted`, is passed
    /// over under 5023.
    #[test]
    fn a_policy_restrict_with_no_eligible_lane_and_weighted_on_empty_logs_busbar_5023() {
        let (proceeds, lines) = empty_restrict(true, PolicyOnError::Weighted);
        assert!(proceeds, "the weighted walk proceeds past the restrict");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].diag.as_deref(), Some("BUSBAR-5023"));
        assert_eq!(lines[0].level, tracing::Level::DEBUG);
    }

    /// BUSBAR-5024: the routing policy's restrict naming no eligible lane, `on_empty: reject`, fails the walk
    /// under 5024.
    #[test]
    fn a_policy_restrict_with_no_eligible_lane_and_reject_logs_busbar_5024() {
        let (proceeds, lines) = empty_restrict(true, PolicyOnError::Reject);
        assert!(!proceeds, "the request is refused");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].diag.as_deref(), Some("BUSBAR-5024"));
        assert_eq!(lines[0].level, tracing::Level::DEBUG);
    }
}
