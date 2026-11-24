// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::route_tables`'s off-path code: the kernel's own tables view, built once per
//! generation, and its [`EngineTablesView`] projection, read by the cold scrape and discovery paths
//! (`/stats`, `/metrics`, the plane member discovery route, the admin member set listing) at most once per read.

use crate::plane_driver::route_tables::{ConfigTables, EngineTablesView, LaneView};

impl ConfigTables {
    #[must_use]
    pub fn of<'m>(
        lanes: &[crate::plane_driver::route_input::LaneInput],
        member_sets: &[crate::plane_driver::route_input::MemberSetInput],
        by_member: impl IntoIterator<Item = (&'m String, &'m usize)>,
        upstream_credentials: busbar_contract::config::UpstreamCreds,
    ) -> Self {
        ConfigTables {
            lanes: lanes
                .iter()
                .map(|l| (l.member.clone(), l.provider.clone(), l.base_url.clone()))
                .collect(),
            by_member: by_member
                .into_iter()
                .map(|(member, &idx)| (member.clone(), idx))
                .collect(),
            member_sets: member_sets
                .iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        p.members.iter().map(|m| (m.lane_idx, m.weight)).collect(),
                    )
                })
                .collect(),
            fallbacks: member_sets
                .iter()
                .filter_map(|p| match &p.on_exhausted {
                    crate::plane_driver::route_input::OnExhaustedInput::FallbackMemberSet(to) => {
                        Some((p.name.clone(), to.clone()))
                    }
                    _ => None,
                })
                .collect(),
            upstream_credentials,
        }
    }
}

impl EngineTablesView for ConfigTables {
    fn member_sets(&self) -> Vec<(&str, Vec<usize>)> {
        self.member_sets
            .iter()
            .map(|(name, members)| (name.as_str(), members.iter().map(|(i, _)| *i).collect()))
            .collect()
    }
    fn member_set_exists(&self, member_set: &str) -> bool {
        self.member_sets.contains_key(member_set)
    }
    fn member_indices(&self) -> Vec<(&str, usize)> {
        self.by_member
            .iter()
            .map(|(m, &idx)| (m.as_str(), idx))
            .collect()
    }
    fn member_index(&self, member: &str) -> Option<usize> {
        self.by_member.get(member).copied()
    }
    fn lane_view(&self, idx: usize) -> Option<LaneView<'_>> {
        self.lanes
            .get(idx)
            .map(|(member, route, base_url)| LaneView {
                member,
                route,
                base_url,
            })
    }
    fn lane_count(&self) -> usize {
        self.lanes.len()
    }
    fn member_set_members(&self, member_set: &str) -> Vec<(usize, u32)> {
        self.member_sets
            .get(member_set)
            .cloned()
            .unwrap_or_default()
    }
    fn queued_depth(&self, member_set: &str) -> u64 {
        crate::plane_driver::route_tables::queued_depth_of(member_set)
    }
    fn on_exhausted_fallback(&self, member_set: &str) -> Option<String> {
        self.fallbacks.get(member_set).cloned()
    }
    fn upstream_creds(&self) -> busbar_contract::config::UpstreamCreds {
        self.upstream_credentials
    }
}
