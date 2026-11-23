// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A plane's member groups as native walks over the seat's registrations (#108; the route-classes
//! K2 amendment, PM option B), read where the plane declares they sit (`declared_groups`,
//! D_GROUP_PATH; the block's reserved `pools:` when it declares none). The 1.5.5 door read the
//! same member sets.
use super::*;

/// Core's built-in scope kind (`ScopeRef::pool`), the only kind R5 applies to.
const POOL_KIND: &str = "pool";

/// One section member set: its member entries in configured order, its `on_exhausted.fallback_pool`
/// and its `member_granted` flag. Root reads it from the plane's section; it grants nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SectionMemberSet {
    pub members: Vec<String>,
    pub fallback: Option<String>,
    pub member_granted: bool,
}

impl RequestRoutes {
    // Root lends the seat's section member sets once per generation, off the request path
    // (`off_path::plane_request_admission`, `RequestRoutes::with_section_member_sets`).

    /// R5 gates a member set on its members only for the core kind `pool` (errata §2.3 R5).
    fn member_gated(&self, pool: &SectionMemberSet) -> bool {
        pool.member_granted && self.scope_kind.as_deref() == Some(POOL_KIND)
    }

    /// Whether `item` is a member a member-granted section member set is granted on (#108, R5): the
    /// names such a member set is reached by, besides the ones the walk's `held` lookup holds.
    pub(super) fn section_member_named(&self, item: &str) -> bool {
        self.section_pools
            .values()
            .any(|pool| self.member_gated(pool) && pool.members.iter().any(|member| member == item))
    }

    /// Whether `key` may route over section member set `name` (`DoorPools::pool_granted`): an ordinary
    /// member set on its own name; a member-granted member set on any member the key grants, never on its
    /// name (#108, R5).
    pub(super) fn section_member_set_admits(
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

    /// The selected member set and its fallback must both be granted (`DoorPools::granted_known`).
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
            .all(|pool| self.section_member_set_admits(key, selection, pool))
    }

    /// Whether `key` may reach `member` (an entry name) of section member set `name`
    /// (`DoorPools::granted_members`): every member of an ordinary member set it may walk; of a
    /// member-granted member set only the members the key grants (#108, R5).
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

    /// Each section member set the key may walk, with only the members it may reach.
    pub(super) fn section_grants(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        grants: &mut MemberGrants,
    ) {
        // `section_lanes` was made with `section_pools`: member set for member set, member for member.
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

/// One member group as the operator wrote it where its plane declares its groups: what its walk
/// and its request admission read ([`SectionMemberSet`]) and each member's core-owned tier, in
/// `pool.members`' order (the walk offers the lowest tier first; a group that writes no tier is
/// walked in its written order).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclaredGroup {
    pub pool: SectionMemberSet,
    pub tiers: Vec<u32>,
}
