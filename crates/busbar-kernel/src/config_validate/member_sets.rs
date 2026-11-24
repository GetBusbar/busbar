// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE MEMBER-SET VALIDATOR, every plane alike (ROOT-TERM-CUT G4): each provider plane's own
//! member sets, as the provider catalogs this configuration resolved hold them. Core has no member
//! set section of its own; a member set is a plane's, read by the one reader
//! ([`crate::config::member_sets::read_sets`]) from where the plane says its sets sit, so its policy
//! words are judged here whichever plane writes it, and every refusal names the set and its members
//! in that plane's own words ([`busbar_contract::member_set::MemberSetWords`]). What a plane's own
//! members are (their providers and protocols) is that plane's to refuse at its own check; a member
//! naming no member of its plane, or a provider core's library does not define, is refused when the
//! catalog is resolved.

use std::collections::{BTreeMap, HashSet};

use busbar_contract::member_set::MemberSetWords;

use crate::config::member_sets::MemberSetCfg;
use crate::config::RootCfg;
use crate::diagnostics::coded;
use crate::plane_driver::provider_catalog::{CatalogPlan, RouteKind};

use super::{check_member_set_breaker, Advisories, MAX_AFFINITY_HEADER_NAME_LEN, MAX_DURATION_MS};

/// One named member set of one plane's catalog.
struct Group<'a> {
    plan: &'a CatalogPlan,
    /// The set's walk key in its plan: what its members' targets are keyed by.
    walk: &'a str,
    name: &'a str,
    set: &'a MemberSetCfg,
}

/// Every plane's named member sets, plane by plane (in instance order), each plane's in name order.
fn groups(cfg: &RootCfg) -> Vec<Group<'_>> {
    let Some(catalogs) = cfg.grammar.provider_catalogs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for plan in catalogs.values() {
        let mut named: Vec<Group<'_>> = plan
            .member_sets()
            .iter()
            .filter_map(|(walk, set)| match &set.kind {
                RouteKind::NamedMemberSet(name) => Some(Group {
                    plan,
                    walk,
                    name,
                    set: &set.config,
                }),
                RouteKind::DirectMember(_) => None,
            })
            .collect();
        named.sort_by(|a, b| a.name.cmp(b.name));
        out.extend(named);
    }
    out
}

/// The named member set `name` of `plan`, if it holds one.
fn named_group<'a>(plan: &'a CatalogPlan, name: &str) -> Option<&'a MemberSetCfg> {
    let set = plan.member_sets().get(plan.select(name)?)?;
    matches!(set.kind, RouteKind::NamedMemberSet(_)).then_some(&set.config)
}

/// Whether a plane declaring scope kind `kind` holds a named member set `name`: what a `groups:`
/// limit written `{ <kind>: <name> }` (and its `downgrade_to: <name>`) may name. A set of a plane
/// that does not declare `kind` is not one such a limit can be scoped to.
pub(super) fn named_group_exists(cfg: &RootCfg, kind: &str, name: &str) -> bool {
    cfg.grammar.provider_catalogs().is_some_and(|catalogs| {
        catalogs.iter().any(|(instance, plan)| {
            crate::plane_driver::registry::plane_decl_for(instance)
                .is_some_and(|decl| decl.scope_kinds.iter().any(|k| *k == kind))
                && named_group(plan, name).is_some()
        })
    })
}

/// The instance of every plane that declares scope kind `kind` and holds a named member set `name`,
/// in instance order: the planes whose lanes a limit scoped by `<kind>: <name>` counts (a scoped
/// bucket charges a request only when the serving plane declares its kind,
/// `ChainBucket::applies_to`).
pub(super) fn named_group_owners<'a>(
    grammar: &'a crate::config::GrammarField,
    kind: &'a str,
    name: &'a str,
) -> impl Iterator<Item = &'a str> + 'a {
    grammar
        .provider_catalogs()
        .into_iter()
        .flat_map(|catalogs| catalogs.values())
        .filter(move |plan| {
            named_group(plan, name).is_some()
                && crate::plane_driver::registry::instance_declares_kind(&plan.instance, kind)
        })
        .map(|plan| plan.instance.as_str())
}

/// Whether any member any plane serves sends its caller's credential upstream
/// (`upstream_credentials: passthrough`, the block's default or its member set's own).
pub(super) fn any_passthrough(cfg: &RootCfg) -> bool {
    cfg.grammar.provider_catalogs().is_some_and(|catalogs| {
        catalogs.values().any(|plan| {
            plan.targets()
                .values()
                .any(|target| target.credential_mode == crate::auth::UpstreamCreds::Passthrough)
        })
    })
}

/// The member set `set` falls back to, when its `on_exhausted` names one to fall back to.
fn fallback_target(set: &MemberSetCfg) -> Option<&str> {
    match set.on_exhausted.as_ref()? {
        crate::config::OnExhaustedCfg::FallbackMemberSet(target) => Some(target),
        _ => None,
    }
}

/// The one member-set grammar over every plane's named member sets: members (BUSBAR-3105),
/// failover (3106), `on_exhausted` (3107), affinity (3108), fallback cycles (3109), breaker (3110)
/// and the hooks a set names (3111); the heterogeneous-set advisory. A member's capacity is the
/// declaring plane's check over its own block, never core's.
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
}

fn judge_group(
    cfg: &RootCfg,
    group: &Group<'_>,
    plugins_enabled: bool,
    errors: &mut Vec<String>,
    advisories: &mut Advisories,
) {
    let (set_name, set_cfg) = (group.name, group.set);
    let words = group.plan.words();
    // The protocols the set's members are reached by, as the catalog resolved each target.
    let member_protocols = group
        .plan
        .targets()
        .iter()
        .filter(|((walk, _), _)| walk == group.walk)
        .map(|(_, target)| target.protocol.as_str());
    super::advise_heterogeneous(words.set, set_name, member_protocols, advisories);
    judge_member_set(
        words,
        set_name,
        set_cfg,
        &|target| named_group(group.plan, target).is_some(),
        errors,
    );
    judge_set_hooks(cfg, words.set, set_name, set_cfg, plugins_enabled, errors);
}

/// THE PLANE-NEUTRAL RULES OF ONE MEMBER SET, whichever path builds its walk (a provider catalog's
/// or a section's registrations): its members (BUSBAR-3105), breaker (3110), failover (3106),
/// `on_exhausted` (3107) and affinity (3108), each refusal naming the set `set_name` and its
/// members in the declaring plane's `words`. `has_set` says whether the plane holds a member set
/// of a name: what an `on_exhausted` fallback may name.
pub fn judge_member_set(
    words: MemberSetWords,
    set_name: &str,
    set_cfg: &MemberSetCfg,
    has_set: &dyn Fn(&str) -> bool,
    errors: &mut Vec<String>,
) {
    let MemberSetWords {
        set: set_word,
        member: member_word,
        ..
    } = words;
    if set_cfg.members.is_empty() {
        errors.push(coded::member_set_members_invalid(format!(
            "{set_word} '{set_name}' has no members; a {set_word} with an empty member list is un-routable — every request to it 503s with a misleading 'overloaded' message. Add at least one member, or remove the {set_word}"
        )).into());
    }

    for member in &set_cfg.members {
        if member.weight == 0 {
            errors.push(
                coded::member_set_members_invalid(format!(
                    "{set_word} '{}' member '{}' weight must be >= 1 (got 0)",
                    set_name, member.name
                ))
                .into(),
            );
        }

        if member.attempt_timeout_ms == Some(0) {
            errors.push(coded::member_set_members_invalid(format!(
                "{set_word} '{}' member '{}' has attempt_timeout_ms: 0; a zero cap fails every attempt instantly — use a positive millisecond value, or omit it to inherit the {member_word}'s setting",
                set_name, member.name
            )).into());
        }
        if let Some(ms) = member.attempt_timeout_ms.filter(|ms| *ms > MAX_DURATION_MS) {
            errors.push(
                coded::member_set_members_invalid(format!(
                "{set_word} '{set_name}' member '{}' has attempt_timeout_ms: {ms}, above the maximum \
                 of {MAX_DURATION_MS} ms (30 years, the async runtime's own 'never' horizon); a \
                 larger duration overflows the clock arithmetic it feeds",
                member.name
            ))
                .into(),
            );
        }
    }

    if let Some(breaker) = &set_cfg.breaker {
        check_member_set_breaker(set_word, set_name, breaker, errors);
    }

    if let Some(failover) = &set_cfg.failover {
        if failover.timeout_secs == 0 {
            errors.push(coded::member_set_failover_invalid(format!(
                "{set_word} '{set_name}' failover.timeout_secs must be >= 1; a 0 budget rejects the primary attempt before it runs (every request 503s)"
            )).into());
        } else if failover.timeout_secs > crate::config::MAX_FAILOVER_DEADLINE_SECS {
            errors.push(coded::member_set_failover_invalid(format!(
                "{set_word} '{}' failover.timeout_secs ({}) exceeds the maximum of {} s (24h); a per-request failover budget larger than a day is a fat-finger typo. Lower it to <= {} s",
                set_name,
                failover.timeout_secs,
                crate::config::MAX_FAILOVER_DEADLINE_SECS,
                crate::config::MAX_FAILOVER_DEADLINE_SECS
            )).into());
        }

        if let Some(exclusions) = &failover.exclusions {
            let member_targets: HashSet<&str> =
                set_cfg.members.iter().map(|m| m.name.as_str()).collect();
            for excluded in exclusions {
                if !member_targets.contains(excluded.as_str()) {
                    errors.push(coded::member_set_failover_invalid(format!(
                        "{set_word} '{set_name}' failover.exclusions references '{excluded}', which is not a member of the {set_word}; an exclusion must name one of the {set_word}'s members (otherwise it silently benches nothing)"
                    )).into());
                }
            }
        }
    }

    if let Some(target) = fallback_target(set_cfg) {
        if !has_set(target) {
            errors.push(
                coded::member_set_on_exhausted_invalid(format!(
                    "{set_word} '{set_name}' on_exhausted references unknown fallback {set_word} '{target}'"
                ))
                .into(),
            );
        } else if target == set_name {
            errors.push(coded::member_set_on_exhausted_invalid(format!(
                "{set_word} '{set_name}' on_exhausted references itself as its fallback {set_word} ('{target}'); a self-referential fallback never engages (the runtime loop guard terminates it on re-entry) so it 503s exactly as having no fallback would. Point it at a different {set_word} or remove on_exhausted"
            )).into());
        }
    }

    if let Some(crate::config::OnExhaustedCfg::Queue { max_ms }) = &set_cfg.on_exhausted {
        let resolved_timeout_secs = set_cfg
            .failover
            .as_ref()
            .map(|f| f.timeout_secs)
            .unwrap_or(crate::config::DEFAULT_FAILOVER_DEADLINE_SECS);
        let budget_ms = resolved_timeout_secs.saturating_mul(1000);
        if *max_ms == 0 {
            errors.push(coded::member_set_on_exhausted_invalid(format!(
                "{set_word} '{set_name}' on_exhausted.queue.max_ms must be > 0; a 0 wait never queues (it is just `reject` with extra machinery)"
            )).into());
        } else if *max_ms > budget_ms {
            errors.push(coded::member_set_on_exhausted_invalid(format!(
                "{set_word} '{set_name}' on_exhausted.queue.max_ms ({max_ms} ms) exceeds the resolved failover budget ({resolved_timeout_secs} s = {budget_ms} ms); a queue longer than the whole failover budget is clamped to it at runtime and never reaches its ceiling. Lower max_ms to <= {budget_ms} ms or raise failover.timeout_secs"
            )).into());
        }
    }

    if let Some(header_name) = set_cfg
        .affinity
        .as_ref()
        .and_then(|a| a.header_name.as_ref())
    {
        if header_name.is_empty() {
            errors.push(coded::member_set_affinity_invalid(format!(
                "{set_word} '{set_name}' affinity.header_name must not be empty (an empty HTTP header field-name silently disables session affinity)"
            )).into());
        }
        if !header_name.is_ascii() {
            errors.push(coded::member_set_affinity_invalid(format!(
                "{set_word} '{set_name}' affinity.header_name '{header_name}' must be ASCII (an HTTP header field-name cannot contain non-ASCII bytes)"
            )).into());
        } else if !header_name.is_empty()
            && !busbar_contract::header::is_header_name_token(header_name.as_bytes())
        {
            errors.push(
                coded::member_set_affinity_invalid(format!(
                    "{set_word} '{set_name}' affinity.header_name must be a valid HTTP field-name"
                ))
                .into(),
            );
        }
        if header_name.len() > MAX_AFFINITY_HEADER_NAME_LEN {
            errors.push(
                coded::member_set_affinity_invalid(format!(
                    "{set_word} '{}' affinity.header_name is {} chars; must be <= {}",
                    set_name,
                    header_name.len(),
                    MAX_AFFINITY_HEADER_NAME_LEN
                ))
                .into(),
            );
        }
    }
}

/// The hooks a catalog member set names (BUSBAR-3111): each a defined gate, and a built-in
/// ordering strategy only in a binary that carries it.
fn judge_set_hooks(
    cfg: &RootCfg,
    set_word: &str,
    set_name: &str,
    set_cfg: &MemberSetCfg,
    plugins_enabled: bool,
    errors: &mut Vec<String>,
) {
    for hook_name in &set_cfg.gates {
        match cfg.hooks.get(hook_name) {
            None => errors.push(
                coded::member_set_hooks_invalid(format!(
                    "{set_word} '{set_name}' references unknown hook '{hook_name}'; define it under \
                     top-level `hooks:`"
                ))
                .into(),
            ),
            Some(h) if h.kind != crate::config::HookKind::Gate => errors.push(
                coded::member_set_hooks_invalid(format!(
                    "{set_word} '{set_name}' hook '{hook_name}' is a tap, but a hook named in a \
                     {set_word}'s `hooks:` list must be a gate (fire-and-wait); a tap cannot \
                     influence routing"
                ))
                .into(),
            ),
            Some(_) => {}
        }
    }

    let strategy = set_cfg.policy.native_name();
    if !matches!(set_cfg.policy, crate::config::MemberSetPolicy::Named(_))
        && !plugins_enabled
        && strategy.is_some_and(|n| !crate::preflight::builtin_ordering_known(n))
    {
        errors.push(
            coded::member_set_hooks_invalid(format!(
                "{set_word} '{set_name}' names the {:?} ordering strategy but this binary was built \
                 WITHOUT the built-in ordering hooks — the built-in ordering strategies are absent. \
                 Rebuild with the default composition, use `hooks: [weighted]` (or name no \
                 strategy), or reference an external ordering hook.",
                set_cfg.policy
            ))
            .into(),
        );
    }
}

/// A ring of `on_exhausted` fallbacks inside one plane (BUSBAR-3109), reported once, by the ring's
/// least-named member set, in that plane's words.
fn fallback_cycles(groups: &[Group<'_>], errors: &mut Vec<String>) {
    for group in groups {
        let set_word = group.plan.words().set;
        let mut path: Vec<&str> = Vec::new();
        let mut cursor: &str = group.name;
        let mut current = group.set;
        loop {
            if path.contains(&cursor) {
                let start = path.iter().position(|p| *p == cursor).unwrap_or(0);
                let ring = &path[start..];
                let min_member = ring.iter().min().copied().unwrap_or(cursor);
                if group.name == min_member && ring.len() > 1 {
                    let mut display: Vec<&str> = ring.to_vec();
                    display.push(cursor);
                    errors.push(coded::member_set_fallback_cycle(format!(
                        "fallback_set cycle detected: {}; on_exhausted fallback chains must not loop — the runtime loop guard terminates a cycle on re-entry, so every {set_word} in the ring 503s instead of degrading. Break the cycle (point one {set_word} at a non-looping {set_word} or remove its on_exhausted)",
                        display.join(" -> ")
                    )).into());
                }
                break;
            }
            let Some(next) = fallback_target(current) else {
                break;
            };
            path.push(cursor);
            let Some(next_set) = named_group(group.plan, next) else {
                break;
            };
            cursor = next;
            current = next_set;
        }
    }
}

/// A rate card lane names a member of its plane (ROOT-TERM-CUT): on a plane whose members the provider
/// catalogs resolved, a lane must be one of them (a rate entry is keyed by the member's config
/// name); a lane of a plane nothing in this configuration answers to names nothing. An unqualified
/// lane is a stored 1.5.5 rate card's, read back from rate history, and is not judged here.
pub(super) fn rate_card_lanes_name_members(
    cfg: &RootCfg,
    rate_card: &BTreeMap<String, crate::config::RateEntryCfg>,
    errors: &mut Vec<String>,
) {
    use busbar_kernel_ledger::cost::{split_measurement_lane, split_plane_lane};
    let catalogs = cfg.grammar.provider_catalogs();
    for key in rate_card.keys() {
        if split_measurement_lane(key).is_some() {
            continue;
        }
        let (plane, lane) = split_plane_lane(key);
        if plane.is_empty() || lane.is_empty() {
            continue;
        }
        let plan = catalogs.and_then(|catalogs| catalogs.get(plane));
        let named = match plan {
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
        let words = plan.map_or_else(
            || crate::plane_driver::registry::words_of(plane),
            CatalogPlan::words,
        );
        let member_word = words.member;
        let section = crate::plane_driver::registry::plane_decl_for(plane).map_or_else(
            || {
                cfg.grammar
                    .get()
                    .map_or(plane, |grammar| grammar.section_key_of(plane))
            },
            |d| d.config_section,
        );
        errors.push(format!(
            "{section}.rate_card names {member_word} '{lane}', which is not defined under {}: (a rate \
             entry is keyed by the CONFIG {member_word} name); remove it or fix the name",
            members_at(cfg, plane, section, words)
        ));
    }
}

/// Where `plane` keeps its members in its block, as a config key path (`<section>.<path>`): its
/// declared member paths. A plane that states none names its members in its own word.
fn members_at(cfg: &RootCfg, plane: &str, section: &str, words: MemberSetWords) -> String {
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
        words.members.to_owned()
    } else {
        declared.join(" or ")
    }
}
