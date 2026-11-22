// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::route_tables`'s off-path code: the kernel's own tables view, built once per
//! generation, and its [`EngineTablesView`] projection, read by the cold scrape and discovery paths
//! (`/stats`, `/metrics`, `/v1/models`, the admin member set listing) at most once per read.

use crate::plane_driver::route_tables::{ConfigTables, EngineTablesView, LaneView};

impl ConfigTables {
    #[must_use]
    pub fn of<'m>(
        lanes: &[crate::plane_driver::route_input::LaneInput],
        sets: &[crate::plane_driver::route_input::MemberSetInput],
        by_member: impl IntoIterator<Item = (&'m String, &'m usize)>,
        upstream_credentials: busbar_contract::config::UpstreamCreds,
    ) -> Self {
        ConfigTables {
            lanes: lanes
                .iter()
                .map(|l| (l.model.clone(), l.provider.clone(), l.base_url.clone()))
                .collect(),
            by_model: by_member
                .into_iter()
                .map(|(member, &idx)| (member.clone(), idx))
                .collect(),
            pools: sets
                .iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        p.members.iter().map(|m| (m.lane_idx, m.weight)).collect(),
                    )
                })
                .collect(),
            fallbacks: sets
                .iter()
                .filter_map(|p| match &p.on_exhausted {
                    crate::plane_driver::route_input::OnExhaustedInput::FallbackPool(to) => {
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
    fn pools(&self) -> Vec<(&str, Vec<usize>)> {
        self.pools
            .iter()
            .map(|(name, members)| (name.as_str(), members.iter().map(|(i, _)| *i).collect()))
            .collect()
    }
    fn pool_exists(&self, set: &str) -> bool {
        self.pools.contains_key(set)
    }
    fn model_indices(&self) -> Vec<(&str, usize)> {
        self.by_model
            .iter()
            .map(|(m, &idx)| (m.as_str(), idx))
            .collect()
    }
    fn model_index(&self, member: &str) -> Option<usize> {
        self.by_model.get(member).copied()
    }
    fn lane_view(&self, idx: usize) -> Option<LaneView<'_>> {
        self.lanes
            .get(idx)
            .map(|(member, provider, base_url)| LaneView {
                model: member,
                provider,
                base_url,
            })
    }
    fn lane_count(&self) -> usize {
        self.lanes.len()
    }
    fn pool_members(&self, set: &str) -> Vec<(usize, u32)> {
        self.pools.get(set).cloned().unwrap_or_default()
    }
    fn queued_depth(&self, set: &str) -> u64 {
        crate::plane_driver::route_tables::queued_depth_of(set)
    }
    fn on_exhausted_fallback(&self, set: &str) -> Option<String> {
        self.fallbacks.get(set).cloned()
    }
    fn upstream_creds(&self) -> busbar_contract::config::UpstreamCreds {
        self.upstream_credentials
    }
}
