// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub struct LaneView<'a> {
    /// The member the lane serves (the lane label).
    pub member: &'a str,

    /// The route (upstream) the member is reached through.
    pub route: &'a str,

    pub base_url: &'a str,
}

pub trait EngineTablesView {
    fn member_sets(&self) -> Vec<(&str, Vec<usize>)>;

    fn member_set_exists(&self, member_set: &str) -> bool;

    fn member_indices(&self) -> Vec<(&str, usize)>;

    fn member_index(&self, member: &str) -> Option<usize>;

    fn lane_view(&self, idx: usize) -> Option<LaneView<'_>>;

    fn lane_count(&self) -> usize;

    fn member_set_members(&self, member_set: &str) -> Vec<(usize, u32)>;

    fn queued_depth(&self, member_set: &str) -> u64;

    fn on_exhausted_fallback(&self, member_set: &str) -> Option<String>;

    fn upstream_creds(&self) -> busbar_contract::config::UpstreamCreds;
}

/// THE KERNEL'S OWN TABLES VIEW over the member sets and lanes it resolved: the lanes in the lane table's
/// order (the order the lane store and the telemetry bank are indexed by), the direct-lane index,
/// each member set's members and its fallback member set, and the all-member sets upstream-credential default. `/stats`,
/// the `/metrics` lane families and the admin member set listing read the same tables the route walk
/// walks. The live `on_exhausted: queue` depth is the one the walk reports
/// ([`set_member_set_queued_depth`]).
#[derive(Debug, Default)]
pub struct ConfigTables {
    pub(crate) lanes: Vec<(String, String, String)>,
    pub(crate) by_member: foldhash::HashMap<String, usize>,
    pub(crate) member_sets: foldhash::HashMap<String, Vec<(usize, u32)>>,
    pub(crate) fallbacks: foldhash::HashMap<String, String>,
    pub(crate) upstream_credentials: busbar_contract::config::UpstreamCreds,
}

/// The live `on_exhausted: queue` depth per member set. A member set's slot, once created, stays (at depth 0 when
/// drained), so a member set name is copied in once for the process, never per queued request.
static QUEUED: std::sync::LazyLock<std::sync::Mutex<foldhash::HashMap<String, u64>>> =
    std::sync::LazyLock::new(Default::default);

fn with_queued_depth(member_set: &str, change: impl FnOnce(&mut u64)) {
    let mut queued = QUEUED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(depth) = queued.get_mut(member_set) {
        change(depth);
        return;
    }
    let mut depth = 0;
    change(&mut depth);
    crate::cold::first_queued_depth(&mut queued, member_set, depth);
}

pub fn set_member_set_queued_depth(member_set: &str, depth: u64) {
    with_queued_depth(member_set, |d| *d = depth);
}

/// Moves the node's one live queue depth of `member_set` by `delta` (a waiter parked `+1`, one leaving
/// `-1`), saturating at empty, and returns the depth after the change. Every egress generation's
/// walk reports here, so waiters parked across an apply (an old and a new generation, each with its
/// own copy of the member set) are counted together.
pub fn change_member_set_queued_depth(member_set: &str, delta: i64) -> u64 {
    let mut after = 0;
    with_queued_depth(member_set, |d| {
        *d = d.saturating_add_signed(delta);
        after = *d;
    });
    after
}

/// Publish outside the queue lock. If a later change published before this one, restore
/// its depth before returning. A metrics recorder can safely read the queue during publication.
pub(super) fn publish_queued_depth(set: &str, delta: i64, mut publish: impl FnMut(u64)) {
    let mut depth = change_member_set_queued_depth(set, delta);
    loop {
        publish(depth);
        let current = queued_depth_of(set);
        if current == depth {
            break;
        }
        depth = current;
    }
}

/// The live queue depth of `member_set` (`0` before its first queued request).
pub(crate) fn queued_depth_of(member_set: &str) -> u64 {
    QUEUED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(member_set)
        .copied()
        .unwrap_or(0)
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/route_tables_tests.rs"]
mod route_tables_tests;
