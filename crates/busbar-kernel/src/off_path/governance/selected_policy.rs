// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::selected_policy` off-path code (see `crate::off_path::governance`): compiling the
//! selected-rate policy from the configured groups and the generation's actual targets. It runs
//! once per configuration build or group change, never per request; the request path only
//! resolves against the policy it built.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::config::groups::{valid_selected_identifier, GroupCfg, LimitCfg, LimitMetric};
use crate::cost::CostBasis;
use crate::governance::selected_policy::{
    Availability, CompiledRule, PendingSelectedPolicy, SelectedPolicy, SelectedTargetConfig,
    MAX_APPLICABLE,
};

impl SelectedPolicy {
    /// Run against the same validated groups, CostBasis and actual target set that the
    /// candidate App will publish. Ordinary group and member validation remains with its owner.
    pub fn compile(
        groups: &BTreeMap<String, GroupCfg>,
        cost: Arc<CostBasis>,
        targets: &[SelectedTargetConfig<'_>],
        previous: Option<&Self>,
    ) -> Result<PendingSelectedPolicy, Vec<String>> {
        let mut errors = Vec::new();
        // Temporary validation index, dropped before publication; actual target metadata
        // remains solely in the candidate's existing routing/catalog owners.
        let mut actual = BTreeMap::new();
        let mut available = Availability::new();
        for target in targets {
            if !valid_selected_identifier(target.instance)
                || target
                    .resource
                    .is_some_and(|resource| !valid_selected_identifier(resource))
                || target.walk.is_empty()
                || target.member.is_empty()
            {
                errors.push("selected target contains an invalid configured identity".into());
                continue;
            }
            let key = (target.instance, target.kind, target.walk, target.member);
            let value = (target.resource, target.attempt_accounting);
            if actual.insert(key, value).is_some_and(|old| old != value) {
                errors.push("one actual selected target has conflicting resource metadata".into());
            }
            if let Some(resource) = target.resource {
                available
                    .entry(target.instance.into())
                    .or_default()
                    .entry(resource.into())
                    .and_modify(|supported| *supported &= target.attempt_accounting)
                    .or_insert(target.attempt_accounting);
            }
        }
        Self::compile_groups(groups, cost, Arc::new(available), previous, errors)
    }

    /// A group-only change: the candidate's groups and its CostBasis, against the same actual
    /// targets this policy was compiled for (their availability is unchanged by a group change).
    /// Activation keeps each unchanged rule's activation minute, as a reload does.
    pub fn regroup(
        &self,
        groups: &BTreeMap<String, GroupCfg>,
        cost: Arc<CostBasis>,
    ) -> Result<PendingSelectedPolicy, Vec<String>> {
        Self::compile_groups(
            groups,
            cost,
            Arc::clone(&self.available),
            Some(self),
            Vec::new(),
        )
    }

    /// The rules of `groups` against `available`; `target_errors` (the targets' own refusals)
    /// are reported after the group checks, as one compile always reported them.
    fn compile_groups(
        groups: &BTreeMap<String, GroupCfg>,
        cost: Arc<CostBasis>,
        available: Arc<Availability>,
        previous: Option<&Self>,
        target_errors: Vec<String>,
    ) -> Result<PendingSelectedPolicy, Vec<String>> {
        let mut errors = Vec::new();
        crate::config::groups::validate_groups(groups, &|_| true, &mut errors);
        if groups.len() != cost.groups().len() {
            errors.push("selected policy and current group structure differ".into());
        }
        for (name, group) in groups {
            let matching = cost.group_named(name).is_some_and(|runtime| {
                runtime.enabled == group.enabled
                    && runtime
                        .parent
                        .and_then(|index| cost.groups().get(index))
                        .map(|parent| parent.name.as_str())
                        == group.parent.as_deref()
            });
            if !matching {
                errors.push(
                    crate::cold::governance::selected_policy::selected_policy_group_mismatch(name),
                );
            }
        }
        errors.extend(target_errors);
        let mut compiled = BTreeMap::new();
        for (name, group) in groups {
            let mut rows = Vec::new();
            for limit in &group.limits {
                if let Some(row) = compile_row(name, limit, &available, &mut errors) {
                    rows.push(row);
                }
            }
            if let Some(template) = &group.child_default {
                for limit in &template.limits {
                    let _ = compile_row(name, limit, &available, &mut errors);
                }
            }
            if let Some(old) = previous {
                for row in &mut rows {
                    row.activated_minute = old
                        .groups
                        .get(name)
                        .and_then(|rules| {
                            rules.iter().find(|old_row| {
                                old_row.id == row.id
                                    && old_row.instance == row.instance
                                    && old_row.resource == row.resource
                                    && old_row.metric == row.metric
                            })
                        })
                        .map(|old_row| old_row.activated_minute.unwrap_or(old.activated_minute));
                }
            }
            compiled.insert(name.clone(), rows);
        }
        // Invalid graph errors must precede a walk; never silently stop a cyclic traversal.
        if !errors.is_empty() {
            return Err(errors);
        }
        for name in groups.keys() {
            let mut counts = BTreeMap::new();
            let mut cursor = Some(name.as_str());
            while let Some(group_name) = cursor {
                if let Some(rows) = compiled.get(group_name) {
                    for row in rows.iter() {
                        *counts
                            .entry((row.instance.as_ref(), row.resource.as_ref()))
                            .or_insert(0usize) += 1;
                    }
                }
                cursor = groups
                    .get(group_name)
                    .and_then(|group| group.parent.as_deref());
            }
            if counts.values().any(|count| *count > MAX_APPLICABLE) {
                errors.push(
                    crate::cold::governance::selected_policy::selected_policy_too_many_rules(name),
                );
            }
            // A provisioned child inherits the nearest template plus this complete parent chain.
            if let Some(template) = crate::config::groups::resolve_child_default(groups, name) {
                for limit in &template.limits {
                    if let Some(selected) = &limit.selected {
                        *counts
                            .entry((selected.instance(), selected.resource()))
                            .or_insert(0) += 1;
                    }
                }
                if counts.values().any(|count| *count > MAX_APPLICABLE) {
                    errors.push(crate::cold::governance::selected_policy::selected_policy_child_too_many_rules(name));
                }
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(PendingSelectedPolicy {
            groups: compiled,
            cost,
            available,
            previous: previous.map(|policy| Arc::clone(&policy.identity)),
        })
    }
}

fn compile_row(
    group: &str,
    limit: &LimitCfg,
    available: &Availability,
    errors: &mut Vec<String>,
) -> Option<CompiledRule> {
    let selected = limit.selected.as_ref()?;
    if !limit.valid_selected_shape() {
        errors.push(crate::cold::governance::selected_policy::selected_policy_invalid_rule(group));
        return None;
    }
    match available
        .get(selected.instance())
        .and_then(|resources| resources.get(selected.resource()))
    {
        None => errors.push(
            crate::cold::governance::selected_policy::selected_policy_unavailable_target(
                group,
                selected.id(),
            ),
        ),
        Some(false) if matches!(limit.metric, LimitMetric::Unit(_)) => errors.push(
            crate::cold::governance::selected_policy::selected_policy_unit_accounting(
                group,
                limit.metric.as_str(),
                selected.id(),
            ),
        ),
        _ => {}
    }
    Some(CompiledRule {
        group: group.into(),
        id: selected.id().into(),
        instance: selected.instance().into(),
        resource: selected.resource().into(),
        metric: limit.metric,
        threshold: limit.amount,
        activated_minute: None,
    })
}
