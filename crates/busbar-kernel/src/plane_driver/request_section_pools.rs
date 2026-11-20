// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A plane's member groups as native walks over the seat's registrations (#108; the route-classes
//! K2 amendment, PM option B), read where the plane declares they sit ([`declared_groups`],
//! D_GROUP_PATH; the block's reserved `pools:` when it declares none). The 1.5.5 door read the
//! same pools.
use std::borrow::Cow;

use super::*;

/// Core's built-in scope kind (`ScopeRef::pool`), the only kind R5 applies to.
const POOL_KIND: &str = "pool";

/// One section pool: its member entries in configured order, its `on_exhausted.fallback_pool`
/// and its `member_granted` flag. Root reads it from the plane's section; it grants nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SectionPool {
    pub members: Vec<String>,
    pub fallback: Option<String>,
    pub member_granted: bool,
}

impl RequestRoutes {
    /// Root lends the seat's section pools before publishing its routes. A name that aliases the
    /// registration pool or a catalog selector, an empty pool, a member that is not one of the
    /// seat's walked registrations, or a fallback outside the section refuses.
    pub fn with_section_pools(
        mut self,
        pools: BTreeMap<String, SectionPool>,
    ) -> Result<Self, AdmissionError> {
        for (name, pool) in &pools {
            if name.is_empty()
                || name.chars().any(char::is_control)
                || *name == self.instance
                || self
                    .registration
                    .as_ref()
                    .is_some_and(|registration| registration.pool == *name)
                || self
                    .catalog
                    .as_ref()
                    .is_some_and(|catalog| catalog.select(name).is_some())
                || pool.members.is_empty()
                || pool.members.iter().any(|member| {
                    !self.registration.as_ref().is_some_and(|registration| {
                        registration
                            .members
                            .iter()
                            .any(|walked| &*walked.upstream == member)
                    })
                })
                || pool
                    .fallback
                    .as_ref()
                    .is_some_and(|fallback| fallback == name || !pools.contains_key(fallback))
            {
                return Err(AdmissionError::Route);
            }
        }
        // A consuming builder cannot preserve a seal that was previously minted from this object.
        self.identity = Arc::new(());
        self.section_lanes.clear();
        self.section_lanes.extend(pools.iter().map(|(name, pool)| {
            let members = pool.members.iter().map(String::as_str);
            (shared(name), lanes_of(&self.instance, members))
        }));
        self.section_pools = pools;
        Ok(self)
    }

    /// R5 gates a pool on its members only for the core kind `pool` (errata §2.3 R5).
    fn member_gated(&self, pool: &SectionPool) -> bool {
        pool.member_granted && self.scope_kind.as_deref() == Some(POOL_KIND)
    }

    /// Whether `key` may route over section pool `name` (`DoorPools::pool_granted`): an ordinary
    /// pool on its own name; a member-granted pool on any member the key grants, never on its
    /// name (#108, R5).
    pub(super) fn section_pool_admits(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        name: &str,
    ) -> bool {
        match self.section_pools.get(name) {
            Some(pool) if self.member_gated(pool) => pool
                .members
                .iter()
                .any(|member| self.scope_admits(key, selection, member)),
            Some(_) => self.scope_admits(key, selection, name),
            None => false,
        }
    }

    /// The selected pool and its fallback must both be granted (`DoorPools::granted_known`).
    pub(super) fn section_walk_admits(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        name: &str,
    ) -> bool {
        std::iter::once(name)
            .chain(
                self.section_pools
                    .get(name)
                    .and_then(|pool| pool.fallback.as_deref()),
            )
            .all(|pool| self.section_pool_admits(key, selection, pool))
    }

    /// Whether `key` may reach `member` (an entry name) of section pool `name`
    /// (`DoorPools::granted_members`): every member of an ordinary pool it may walk; of a
    /// member-granted pool only the members the key grants (#108, R5).
    pub(super) fn section_member_admits(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        name: &str,
        member: &str,
    ) -> bool {
        let Some(pool) = self.section_pools.get(name) else {
            return false;
        };
        if !pool.members.iter().any(|listed| listed == member) {
            return false;
        }
        if self.member_gated(pool) {
            self.scope_admits(key, selection, member)
        } else {
            self.scope_admits(key, selection, name)
        }
    }

    /// Each section pool the key may walk, with only the members it may reach.
    pub(super) fn section_grants(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        grants: &mut MemberGrants,
    ) {
        // `section_lanes` was made with `section_pools`: pool for pool, member for member.
        for ((name, pool), (shared_name, lanes)) in
            self.section_pools.iter().zip(&self.section_lanes)
        {
            if !self.section_walk_admits(key, selection, name) {
                continue;
            }
            let members = granted(lanes, |at, lane| {
                pool.members
                    .get(at)
                    .is_some_and(|member| self.section_member_admits(key, selection, name, member))
                    && selection.is_none_or(|selected| selected.grants_member(name, lane))
            });
            if !members.is_empty() {
                grants.insert(shared_name.clone(), members);
            }
        }
    }
}

/// A group's `on_exhausted:` setting and, inside it, the group it falls back to: core's group
/// settings (`docs/configuration.md` "Reserved settings Busbar owns").
const ON_EXHAUSTED_KEY: &str = "on_exhausted";
const FALLBACK_KEY: &str = "fallback_pool";

/// One member group as the operator wrote it where its plane declares its groups: what its walk
/// and its request admission read ([`SectionPool`]) and each member's core-owned tier, in
/// `pool.members`' order (the walk offers the lowest tier first; a group that writes no tier is
/// walked in its written order).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclaredGroup {
    pub pool: SectionPool,
    pub tiers: Vec<u32>,
}

/// THE ONE READER of a plane's member groups (ONE-PATH step 5, every plane alike; D_GROUP_PATH).
/// `block` is the plane's whole root block, `group_paths` its D_GROUP_PATH pointers and
/// `upstream_paths` its D_UPSTREAM_PATH pointers (RFC 6901, each ending in its only `*`). A plane
/// that declares no group path keeps its groups under the block's reserved `pools:` word.
///
/// At each path, an entry that writes `members` is a group; any other entry is the plane's own
/// setting, as is the key leading to the plane's registrations and, at the block's top level, each
/// of core's reserved words. Core holds no key the plane chose: the plane said where its groups sit.
///
/// # Errors
/// A pointer that is not `*`-final, a name two group paths both hold, a `members` that is no list,
/// a member naming no entry, or a tier that is neither a word (a label) nor a `u32` (a rung): each refused naming where it is written
/// (skipping it would load a group whose walk reaches less than the operator wrote).
pub fn declared_groups(
    block: &busbar_contract::yaml::Value,
    group_paths: &[&str],
    upstream_paths: &[&str],
) -> Result<BTreeMap<String, DeclaredGroup>, String> {
    let mut groups = BTreeMap::new();
    for (name, at, entry) in group_entries(block, group_paths, upstream_paths)? {
        let group = declared_group(entry)
            .map_err(|why| crate::cold::section_pools::group_refused_at(&at, &why))?;
        groups.insert(name, group);
    }
    Ok(groups)
}

/// THE ONE LOCATOR of a plane's member groups: every group entry at the plane's D_GROUP_PATH
/// pointers (the block's reserved `pools:` when it states none), as `(name, where, entry)`, in
/// written order. [`declared_groups`] reads each with the section walk's reader; a plane whose
/// members the provider catalog resolves has each read with core's group grammar (ROOT-TERM-CUT
/// G4). Which entries are groups is decided here once for both.
///
/// # Errors
/// A pointer that is not `*`-final, or a name two group paths both hold.
pub fn group_entries<'b>(
    block: &'b busbar_contract::yaml::Value,
    group_paths: &[&str],
    upstream_paths: &[&str],
) -> Result<Vec<(String, String, &'b busbar_contract::yaml::Value)>, String> {
    use busbar_contract::section::{
        PLANE_INSECURE_TRANSPORT_KEY, PLANE_ROUTES_KEY, POOL_MEMBERS_KEY, RESERVED_POOLS_KEY,
        RESERVED_SECTION_KEYS,
    };
    use busbar_contract::yaml::{MappingExt as _, Value, ValueExt as _};
    // The words core holds at a block's top level: its section words and the ones it lifts off the
    // block. A group's own settings (`breaker`, `tier`, `work`, ...) are words inside a group, so a
    // group may take one as its name, as a 1.5.5 pool could.
    let core_word = |name: &str| {
        RESERVED_SECTION_KEYS.contains(&name)
            || crate::config::prepass::PLANE_CARD_KEYS.contains(&name)
            || [PLANE_ROUTES_KEY, PLANE_INSECURE_TRANSPORT_KEY].contains(&name)
    };
    let mut parents: Vec<Vec<Cow<'_, str>>> = Vec::with_capacity(group_paths.len().max(1));
    if group_paths.is_empty() {
        parents.push(vec![Cow::Borrowed(RESERVED_POOLS_KEY)]);
    }
    for pointer in group_paths {
        parents.push(
            pointer_parent(pointer)
                .ok_or_else(|| crate::cold::section_pools::group_path_refused(pointer))?,
        );
    }
    let mut registrations: Vec<Vec<Cow<'_, str>>> = Vec::with_capacity(upstream_paths.len());
    registrations.extend(
        upstream_paths
            .iter()
            .filter_map(|pointer| pointer_parent(pointer)),
    );
    let mut groups: Vec<(String, String, &'b Value)> = Vec::new();
    for parent in &parents {
        let Some(entries) = parent
            .iter()
            .try_fold(block, |node, token| node.as_mapping()?.get_key(&**token))
            .and_then(Value::as_mapping)
        else {
            continue;
        };
        // The key below this path that leads to the plane's registrations is no group.
        let leads_to_registrations = |name: &str| {
            registrations.iter().any(|registration| {
                registration.len() > parent.len()
                    && registration.starts_with(parent)
                    && registration[parent.len()] == name
            })
        };
        for (name, entry) in entries {
            let Some(name) = name.as_str() else {
                continue;
            };
            if (parent.is_empty() && core_word(name))
                || leads_to_registrations(name)
                || entry.get(POOL_MEMBERS_KEY).is_none()
            {
                continue;
            }
            let at = entry_at(parent, name);
            if groups.iter().any(|(held, _, _)| held == name) {
                return Err(crate::cold::section_pools::group_held_twice(&at, name));
            }
            groups.push((name.to_owned(), at, entry));
        }
    }
    Ok(groups)
}

/// Every member entry at a plane's member paths (its D_UPSTREAM_PATH pointers, each ending in its
/// only `*`) in its block, as `(name, where, entry)` in written order: the provider-backed members
/// of a plane that states dialects (ROOT-TERM-CUT G4). A path the block does not hold has none.
///
/// # Errors
/// A pointer that is not `*`-final, a parent that is not a mapping, an entry that is not a mapping,
/// or a name two paths both hold.
pub fn member_entries<'b>(
    block: &'b busbar_contract::yaml::Value,
    member_paths: &[&str],
) -> Result<Vec<(String, String, &'b busbar_contract::yaml::Value)>, String> {
    use busbar_contract::yaml::{MappingExt as _, Value, ValueExt as _};
    let mut members: Vec<(String, String, &'b Value)> = Vec::new();
    for pointer in member_paths {
        let parent = pointer_parent(pointer)
            .ok_or_else(|| crate::cold::section_pools::member_path_refused(pointer))?;
        let Some(node) = parent
            .iter()
            .try_fold(block, |node, token| node.as_mapping()?.get_key(&**token))
        else {
            continue;
        };
        if node.is_null() {
            continue;
        }
        let entries = node.as_mapping().ok_or_else(|| {
            crate::cold::section_pools::member_parent_no_mapping(&pointer_text(&parent))
        })?;
        for (name, entry) in entries {
            let Some(name) = name.as_str() else {
                return Err(crate::cold::section_pools::member_name_not_text(
                    &pointer_text(&parent),
                ));
            };
            let at = entry_at(&parent, name);
            if !entry.is_mapping() {
                return Err(crate::cold::section_pools::member_not_mapping(&at));
            }
            if members.iter().any(|(held, _, _)| held == name) {
                return Err(crate::cold::section_pools::member_held_twice(&at, name));
            }
            members.push((name.to_owned(), at, entry));
        }
    }
    Ok(members)
}

/// One group's members (a name, or `{name, tier}`; a 1.5.5 entry's `{model, ..}` names its entry
/// the same way), its fallback, whether it is member-granted and its members' tiers.
fn declared_group(entry: &busbar_contract::yaml::Value) -> Result<DeclaredGroup, String> {
    use busbar_contract::section::{
        POOL_MEMBERS_KEY, POOL_MEMBER_GRANTED_KEY, POOL_MEMBER_MODEL_KEY, POOL_MEMBER_NAME_KEY,
        POOL_MEMBER_TIER_KEY,
    };
    use busbar_contract::yaml::{Value, ValueExt as _};
    let list = entry
        .get(POOL_MEMBERS_KEY)
        .and_then(Value::as_sequence)
        .ok_or_else(crate::cold::section_pools::members_not_list)?;
    let mut members = Vec::with_capacity(list.len());
    let mut written = Vec::with_capacity(list.len());
    for (at, member) in list.iter().enumerate() {
        if let Some(name) = member.as_str() {
            members.push(name.to_owned());
            written.push(None);
            continue;
        }
        let name = member
            .get(POOL_MEMBER_NAME_KEY)
            .or_else(|| member.get(POOL_MEMBER_MODEL_KEY))
            .and_then(Value::as_str)
            .ok_or_else(|| crate::cold::section_pools::member_names_no_entry(at))?;
        let tier = match member.get(POOL_MEMBER_TIER_KEY) {
            None => None,
            // A word is the member's label for hooks (docs/configuration.md, `tier`: the 1.5.5
            // meaning), never a rung of the walk and never a refusal (ROOT-TERM-CUT G5).
            Some(tier) if tier.is_string() => None,
            Some(tier) => Some(
                tier.as_u64()
                    .and_then(|tier| u32::try_from(tier).ok())
                    .ok_or_else(|| crate::cold::section_pools::member_tier_refused(name, tier))?,
            ),
        };
        members.push(name.to_owned());
        written.push(tier);
    }
    // As written when any member writes a tier (one that writes none is at tier 0), else the
    // written order: a group that states no tier is walked first member first.
    let mut tiers = Vec::with_capacity(written.len());
    if written.iter().any(Option::is_some) {
        tiers.extend(written.iter().map(|tier| tier.unwrap_or(0)));
    } else {
        tiers.extend((0..).zip(&written).map(|(at, _)| at));
    }
    let fallback = entry
        .get(ON_EXHAUSTED_KEY)
        .and_then(|on| on.get(FALLBACK_KEY))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let member_granted = entry
        .get(POOL_MEMBER_GRANTED_KEY)
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(DeclaredGroup {
        pool: SectionPool {
            members,
            fallback,
            member_granted,
        },
        tiers,
    })
}

/// The decoded tokens above a pointer's final `*` (RFC 6901: `~0` is `~`, `~1` is `/`), or `None`
/// when it is no pointer ending in its only `*`.
fn pointer_parent(pointer: &str) -> Option<Vec<Cow<'_, str>>> {
    let mut tokens = Vec::new();
    for token in pointer.strip_prefix('/')?.split('/') {
        tokens.push(decoded(token)?);
    }
    (tokens.pop()? == "*" && !tokens.iter().any(|token| token == "*")).then_some(tokens)
}

/// One RFC 6901 token, decoded: borrowed as written when it holds no `~` escape.
fn decoded(token: &str) -> Option<Cow<'_, str>> {
    if !token.contains('~') {
        return Some(Cow::Borrowed(token));
    }
    let mut decoded = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        decoded.push(match c {
            '~' => match chars.next()? {
                '0' => '~',
                '1' => '/',
                _ => return None,
            },
            c => c,
        });
    }
    Some(Cow::Owned(decoded))
}

/// `token` escaped (`~` as `~0`, `/` as `~1`), written onto `out`.
fn push_escaped(out: &mut String, token: &str) {
    for c in token.chars() {
        match c {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            c => out.push(c),
        }
    }
}

/// `tokens` as pointer text, written onto `out`.
fn push_pointer(out: &mut String, tokens: &[Cow<'_, str>]) {
    for token in tokens {
        out.push('/');
        push_escaped(out, token);
    }
}

fn pointer_text(tokens: &[Cow<'_, str>]) -> String {
    let mut text = String::new();
    push_pointer(&mut text, tokens);
    text
}

/// Where entry `name` below `parent` is written: `parent`'s pointer text, then `/name`, escaped.
fn entry_at(parent: &[Cow<'_, str>], name: &str) -> String {
    let mut at = String::with_capacity(name.len() + 1);
    push_pointer(&mut at, parent);
    at.push('/');
    push_escaped(&mut at, name);
    at
}
