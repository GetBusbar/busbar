// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's group grammar judged over every plane's member groups (ROOT-TERM-CUT G4): each provider
//! plane's own groups, as the provider catalogs this configuration resolved hold them. Core has no
//! `pools:` section of its own; a group is a plane's, read with core's documented group grammar
//! ([`PoolCfg`]), so its settings are judged here whichever plane writes it. What a plane's own
//! members are (models, their providers and protocols) is that plane's to refuse at its own check;
//! a member naming no member of its plane, or a provider core's library does not define, is
//! refused when the catalog is resolved.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::config::{PoolCfg, RootCfg};
use crate::diagnostics::{coded, diag_warn, CONFIG_POOL_HETEROGENEOUS};
use crate::plane_driver::provider_catalog::{CatalogPlan, RouteKind};

use super::{check_pool_breaker, Advisories, MAX_AFFINITY_HEADER_NAME_LEN, MAX_DURATION_MS};

/// One named group of one plane's catalog.
struct Group<'a> {
    plan: &'a CatalogPlan,
    /// The group's walk key in its plan: what its members' targets are keyed by.
    walk: &'a str,
    name: &'a str,
    pool: &'a PoolCfg,
}

/// Every plane's named groups, plane by plane (in instance order), each plane's in name order.
fn groups(cfg: &RootCfg) -> Vec<Group<'_>> {
    let Some(catalogs) = cfg.grammar.provider_catalogs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for plan in catalogs.values() {
        let mut named: Vec<Group<'_>> = plan
            .pools()
            .iter()
            .filter_map(|(walk, pool)| match &pool.kind {
                RouteKind::NamedPool(name) => Some(Group {
                    plan,
                    walk,
                    name,
                    pool: &pool.config,
                }),
                RouteKind::DirectModel(_) => None,
            })
            .collect();
        named.sort_by(|a, b| a.name.cmp(b.name));
        out.extend(named);
    }
    out
}

/// The named group `name` of `plan`, if it holds one.
fn named_group<'a>(plan: &'a CatalogPlan, name: &str) -> Option<&'a PoolCfg> {
    let pool = plan.pools().get(plan.select(name)?)?;
    matches!(pool.kind, RouteKind::NamedPool(_)).then_some(&pool.config)
}

/// Whether any plane holds a named group `name`: what a `groups:` budget's `pool:` may name.
pub(super) fn named_group_exists(cfg: &RootCfg, name: &str) -> bool {
    cfg.grammar.provider_catalogs().is_some_and(|catalogs| {
        catalogs
            .values()
            .any(|plan| named_group(plan, name).is_some())
    })
}

/// Whether any member any plane serves sends its caller's credential upstream
/// (`upstream_credentials: passthrough`, the block's default or its group's own).
pub(super) fn any_passthrough(cfg: &RootCfg) -> bool {
    cfg.grammar.provider_catalogs().is_some_and(|catalogs| {
        catalogs.values().any(|plan| {
            plan.targets()
                .values()
                .any(|target| target.credential_mode == crate::auth::UpstreamCreds::Passthrough)
        })
    })
}

/// The fallback group `name` names, when it names one by `on_exhausted: { fallback_pool }`.
fn fallback_target<'a>(pool: &'a PoolCfg) -> Option<&'a str> {
    match pool.on_exhausted.as_ref()? {
        crate::config::OnExhaustedCfg::FallbackPool(target) => Some(target),
        _ => None,
    }
}

/// Core's group grammar over every plane's named groups: members (BUSBAR-3105), failover (3106),
/// `on_exhausted` (3107), affinity (3108), fallback cycles (3109), breaker (3110) and the hooks a
/// group names (3111); the heterogeneous-group advisory; one `context_max` per member of a plane.
pub(super) fn judge(
    cfg: &RootCfg,
    plugins_enabled: bool,
    errors: &mut Vec<String>,
    advisories: &mut Advisories,
) {
    let groups = groups(cfg);
    for group in &groups {
        judge_group(cfg, group, plugins_enabled, errors, advisories);
    }
    fallback_cycles(&groups, errors);
    conflicting_context_max(&groups, errors);
}

fn judge_group(
    cfg: &RootCfg,
    group: &Group<'_>,
    plugins_enabled: bool,
    errors: &mut Vec<String>,
    advisories: &mut Advisories,
) {
    let (pool_name, pool_cfg) = (group.name, group.pool);
    if pool_cfg.members.is_empty() {
        errors.push(coded::config_pool_members_invalid(format!(
            "pool '{}' has no members; a pool with an empty member list is un-routable — every request to it 503s with a misleading 'overloaded' message. Add at least one member, or remove the pool",
            pool_name
        )).into());
    }

    for member in &pool_cfg.members {
        if member.weight == 0 {
            errors.push(
                coded::config_pool_members_invalid(format!(
                    "pool '{}' member '{}' weight must be >= 1 (got 0)",
                    pool_name, member.model
                ))
                .into(),
            );
        }

        if member.attempt_timeout_ms == Some(0) {
            errors.push(coded::config_pool_members_invalid(format!(
                "pool '{}' member '{}' has attempt_timeout_ms: 0; a zero cap fails every attempt instantly — use a positive millisecond value, or omit it to inherit the model's setting",
                pool_name, member.model
            )).into());
        }
        if let Some(ms) = member.attempt_timeout_ms.filter(|ms| *ms > MAX_DURATION_MS) {
            errors.push(
                coded::config_pool_members_invalid(format!(
                "pool '{pool_name}' member '{}' has attempt_timeout_ms: {ms}, above the maximum \
                 of {MAX_DURATION_MS} ms (30 years, the async runtime's own 'never' horizon); a \
                 larger duration overflows the clock arithmetic it feeds",
                member.model
            ))
                .into(),
            );
        }
    }

    // The protocols the group's members are reached by, as the catalog resolved each target.
    let member_protocols: HashSet<&str> = group
        .plan
        .targets()
        .iter()
        .filter(|((walk, _), _)| walk == group.walk)
        .map(|(_, target)| target.dialect.as_str())
        .collect();
    if member_protocols.len() > 1 {
        let mut protocols: Vec<&str> = member_protocols.into_iter().collect();
        protocols.sort();
        let (pool, protocols) = (pool_name.to_string(), protocols.join("+"));
        advisories.raise(move || {
            diag_warn!(
                CONFIG_POOL_HETEROGENEOUS,
                pool = %pool,
                protocols = %protocols,
                "heterogeneous pool: cross-protocol failover translates via the IR and may not preserve all provider features"
            )
        });
    }

    if let Some(breaker) = &pool_cfg.breaker {
        check_pool_breaker(pool_name, breaker, errors);
    }

    if let Some(failover) = &pool_cfg.failover {
        if failover.timeout_secs == 0 {
            errors.push(coded::config_pool_failover_invalid(format!(
                "pool '{pool_name}' failover.timeout_secs must be >= 1; a 0 budget rejects the primary attempt before it runs (every request 503s)"
            )).into());
        } else if failover.timeout_secs > crate::config::MAX_FAILOVER_DEADLINE_SECS {
            errors.push(coded::config_pool_failover_invalid(format!(
                "pool '{}' failover.timeout_secs ({}) exceeds the maximum of {} s (24h); a per-request failover budget larger than a day is a fat-finger typo. Lower it to <= {} s",
                pool_name,
                failover.timeout_secs,
                crate::config::MAX_FAILOVER_DEADLINE_SECS,
                crate::config::MAX_FAILOVER_DEADLINE_SECS
            )).into());
        }

        if let Some(exclusions) = &failover.exclusions {
            let member_targets: HashSet<&str> =
                pool_cfg.members.iter().map(|m| m.model.as_str()).collect();
            for excluded in exclusions {
                if !member_targets.contains(excluded.as_str()) {
                    errors.push(coded::config_pool_failover_invalid(format!(
                        "pool '{pool_name}' failover.exclusions references '{excluded}', which is not a member of the pool; an exclusion must name one of the pool's members (otherwise it silently benches nothing)"
                    )).into());
                }
            }
        }
    }

    if let Some(target) = fallback_target(pool_cfg) {
        if named_group(group.plan, target).is_none() {
            errors.push(
                coded::config_pool_on_exhausted_invalid(format!(
                    "pool '{pool_name}' on_exhausted references unknown fallback pool '{target}'"
                ))
                .into(),
            );
        } else if target == pool_name {
            errors.push(coded::config_pool_on_exhausted_invalid(format!(
                "pool '{pool_name}' on_exhausted references itself as its fallback pool ('{target}'); a self-referential fallback never engages (the runtime loop guard terminates it on re-entry) so it 503s exactly as having no fallback would. Point it at a different pool or remove on_exhausted"
            )).into());
        }
    }

    if let Some(crate::config::OnExhaustedCfg::Queue { max_ms }) = &pool_cfg.on_exhausted {
        let resolved_timeout_secs = pool_cfg
            .failover
            .as_ref()
            .map(|f| f.timeout_secs)
            .unwrap_or(crate::config::DEFAULT_FAILOVER_DEADLINE_SECS);
        let budget_ms = resolved_timeout_secs.saturating_mul(1000);
        if *max_ms == 0 {
            errors.push(coded::config_pool_on_exhausted_invalid(format!(
                "pool '{pool_name}' on_exhausted.queue.max_ms must be > 0; a 0 wait never queues (it is just `reject` with extra machinery)"
            )).into());
        } else if *max_ms > budget_ms {
            errors.push(coded::config_pool_on_exhausted_invalid(format!(
                "pool '{pool_name}' on_exhausted.queue.max_ms ({max_ms} ms) exceeds the resolved failover budget ({resolved_timeout_secs} s = {budget_ms} ms); a queue longer than the whole failover budget is clamped to it at runtime and never reaches its ceiling. Lower max_ms to <= {budget_ms} ms or raise failover.timeout_secs"
            )).into());
        }
    }

    if let Some(header_name) = pool_cfg
        .affinity
        .as_ref()
        .and_then(|a| a.header_name.as_ref())
    {
        if header_name.is_empty() {
            errors.push(coded::config_pool_affinity_invalid(format!(
                "pool '{pool_name}' affinity.header_name must not be empty (an empty HTTP header field-name silently disables session affinity)"
            )).into());
        }
        if !header_name.is_ascii() {
            errors.push(coded::config_pool_affinity_invalid(format!(
                "pool '{pool_name}' affinity.header_name '{header_name}' must be ASCII (an HTTP header field-name cannot contain non-ASCII bytes)"
            )).into());
        } else if !header_name.is_empty()
            && !busbar_contract::header::is_header_name_token(header_name.as_bytes())
        {
            errors.push(
                coded::config_pool_affinity_invalid(format!(
                    "pool '{pool_name}' affinity.header_name must be a valid HTTP field-name"
                ))
                .into(),
            );
        }
        if header_name.len() > MAX_AFFINITY_HEADER_NAME_LEN {
            errors.push(
                coded::config_pool_affinity_invalid(format!(
                    "pool '{}' affinity.header_name is {} chars; must be <= {}",
                    pool_name,
                    header_name.len(),
                    MAX_AFFINITY_HEADER_NAME_LEN
                ))
                .into(),
            );
        }
    }

    for hook_name in &pool_cfg.gates {
        match cfg.hooks.get(hook_name) {
            None => errors.push(
                coded::config_pool_hooks_invalid(format!(
                    "pool '{pool_name}' references unknown hook '{hook_name}'; define it under \
                     top-level `hooks:`"
                ))
                .into(),
            ),
            Some(h) if h.kind != crate::config::HookKind::Gate => errors.push(
                coded::config_pool_hooks_invalid(format!(
                    "pool '{pool_name}' hook '{hook_name}' is a tap, but a hook named in a pool's \
                     `hooks:` list must be a gate (fire-and-wait); a tap cannot influence routing"
                ))
                .into(),
            ),
            Some(_) => {}
        }
    }

    let strategy = pool_cfg.policy.native_name();
    if !matches!(pool_cfg.policy, crate::config::PoolPolicy::Named(_))
        && !plugins_enabled
        && strategy.is_some_and(|n| !crate::preflight::builtin_ranking_known(n))
    {
        errors.push(
            coded::config_pool_hooks_invalid(format!(
                "pool '{pool_name}' names the {:?} ranking strategy but this binary was built \
                 WITHOUT the `hooks-ranking` feature — the built-in ranking strategies are absent. \
                 Rebuild with default features, use `hooks: [weighted]` (or name no strategy), or \
                 reference an external ranking hook.",
                pool_cfg.policy
            ))
            .into(),
        );
    }
}

/// A ring of `on_exhausted` fallbacks inside one plane (BUSBAR-3109), reported once, by the ring's
/// least-named group.
fn fallback_cycles(groups: &[Group<'_>], errors: &mut Vec<String>) {
    for group in groups {
        let mut path: Vec<&str> = Vec::new();
        let mut cursor: &str = group.name;
        let mut pool = group.pool;
        loop {
            if path.contains(&cursor) {
                let start = path.iter().position(|p| *p == cursor).unwrap_or(0);
                let ring = &path[start..];
                let min_member = ring.iter().min().copied().unwrap_or(cursor);
                if group.name == min_member && ring.len() > 1 {
                    let mut display: Vec<&str> = ring.to_vec();
                    display.push(cursor);
                    errors.push(coded::config_pool_fallback_cycle(format!(
                        "fallback_pool cycle detected: {}; on_exhausted fallback chains must not loop — the runtime loop guard terminates a cycle on re-entry, so every pool in the ring 503s instead of degrading. Break the cycle (point one pool at a non-looping pool or remove its on_exhausted)",
                        display.join(" -> ")
                    )).into());
                }
                break;
            }
            let Some(next) = fallback_target(pool) else {
                break;
            };
            path.push(cursor);
            let Some(next_pool) = named_group(group.plan, next) else {
                break;
            };
            cursor = next;
            pool = next_pool;
        }
    }
}

/// One `context_max` per member of a plane: a member is one lane, so two groups of one plane
/// giving it two windows is refused.
fn conflicting_context_max(groups: &[Group<'_>], errors: &mut Vec<String>) {
    let mut seen: BTreeMap<&str, HashMap<&str, usize>> = BTreeMap::new();
    for group in groups {
        let plane = seen.entry(group.plan.instance.as_str()).or_default();
        for m in &group.pool.members {
            if let Some(c) = m.context_max {
                match plane.get(m.model.as_str()) {
                    Some(existing) if *existing != c => {
                        errors.push(coded::config_model_invalid(format!(
                            "model '{}' has conflicting context_max across pools ({} vs {}); a model maps to one lane and must declare a single context_max",
                            m.model, existing, c
                        )).into());
                    }
                    _ => {
                        plane.insert(m.model.as_str(), c);
                    }
                }
            }
        }
    }
}

/// A card lane names a member of its plane (ROOT-TERM-CUT): on a plane whose members the provider
/// catalogs resolved, a lane must be one of them (a rate entry is keyed by the member's config
/// name); a lane of a plane nothing in this configuration answers to names nothing. An unqualified
/// lane is a stored 1.5.5 card's, read back from rate history, and is not judged here.
pub(super) fn card_lanes_name_members(
    cfg: &RootCfg,
    card: &BTreeMap<String, crate::config::RateEntryCfg>,
    errors: &mut Vec<String>,
) {
    use busbar_kernel_ledger::cost::{split_measurement_lane, split_plane_lane};
    let catalogs = cfg.grammar.provider_catalogs();
    for key in card.keys() {
        if split_measurement_lane(key).is_some() {
            continue;
        }
        let (plane, lane) = split_plane_lane(key);
        if plane.is_empty() || lane.is_empty() {
            continue;
        }
        let named = match catalogs.and_then(|catalogs| catalogs.get(plane)) {
            Some(plan) => plan.targets().keys().any(|(_, member)| member == key),
            None => {
                cfg.plane_defs.contains_key(plane)
                    || cfg.endpoint_resources.contains_key(plane)
                    || cfg.plane_sections.contains(plane)
            }
        };
        if named {
            continue;
        }
        let section = crate::plane_driver::registry::plane_decl_for(plane).map_or_else(
            || {
                cfg.grammar
                    .get()
                    .map_or(plane, |grammar| grammar.section_key_of(plane))
            },
            |d| d.config_section,
        );
        errors.push(format!(
            "{section}.rate_card names model '{lane}', which is not defined under {}: (a rate \
             entry is keyed by the CONFIG model name); remove it or fix the name",
            members_at(cfg, plane, section)
        ));
    }
}

/// Where `plane` keeps its members in its block, as a config key path (`pools.models`): its
/// declared member paths. A plane that states none is read at the uniform `models` map.
fn members_at(cfg: &RootCfg, plane: &str, section: &str) -> String {
    let declared: Vec<String> = cfg
        .grammar
        .prepared()
        .into_iter()
        .flat_map(|read| read.provider_planes())
        .filter(|provider| provider.instance == plane)
        .flat_map(|provider| provider.member_paths.iter())
        .filter_map(|pointer| pointer.strip_suffix("/*"))
        .map(|parent| {
            parent
                .split('/')
                .filter(|token| !token.is_empty())
                .fold(section.to_owned(), |path, token| {
                    format!("{path}.{}", token.replace("~1", "/").replace("~0", "~"))
                })
        })
        .collect();
    if declared.is_empty() {
        busbar_contract::section::RESERVED_MODELS_KEY.to_owned()
    } else {
        declared.join(" or ")
    }
}
