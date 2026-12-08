// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin API's mutation budget: classes, the per-principal window limiter and the admin gate's
//! classification. An operator action, never a data-plane request, so this module carries no
//! request-path marker.

use foldhash::HashMap;

pub const MUTATION_RATE_WINDOW_SECS: u64 = 60;

/// The mutation classes with distinct budgets. `Config` = apply/rollback (the blast-radius class);
/// `Crud` = everything else that mutates (hooks, keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MutationClass {
    Config,
    Crud,
    /// `POST /plugins/inspect`'s OWN dedicated budget — NOT the shared 60/min CRUD bucket
    /// (already shared across key/group/hook/cache-flush mutations; inspecting N candidate
    /// artifacts during a fleet-wide plugin upgrade would burn N of the same 60/min an operator
    /// needs for real mutating work in that window) and NOT the unmetered-read bucket either,
    /// since decompressing + parsing an attacker-controlled archive is a mutation-like cost profile
    /// even though the endpoint changes no state.
    PluginInspect,
    /// NOT a budget: the FORBIDDEN path uses this class purely for its per-(principal, window)
    /// "already audited once" counter. The 403 is the answer; the verdict is never used to shed.
    Forbidden,
}

impl MutationClass {
    pub fn limit(self) -> u32 {
        match self {
            MutationClass::Config => 10,
            MutationClass::Crud => 60,

            MutationClass::PluginInspect => 30,
            MutationClass::Forbidden => 0,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            MutationClass::Config => "config",
            MutationClass::Crud => "crud",
            MutationClass::PluginInspect => "plugin-inspect",
            MutationClass::Forbidden => "forbidden",
        }
    }
}

enum PathRule {
    Exact(&'static str),
    Prefix(&'static str),
    /// A path that starts with the first and has the second as a segment run: `/hooks/<name>/attachments/<target>`.
    Within(&'static str, &'static str),
}

const CONFIG_CLASS_RULES: &[PathRule] = &[
    PathRule::Prefix("/config/"),
    PathRule::Exact(crate::admin::gate::PATH_ADMIN_AUTH),
    PathRule::Prefix("/overlay/"),
    PathRule::Exact("/plugins/reload"),
    PathRule::Exact("/plugins/rollback"),
    PathRule::Exact("/restart"),
    PathRule::Within("/hooks/", "/attachments/"),
];

pub fn classify_mutation(rel: &str) -> MutationClass {
    if rel == crate::admin::gate::PATH_CONFIG_VALIDATE {
        return MutationClass::Crud;
    }
    if rel == crate::admin::gate::PATH_PLUGINS_INSPECT {
        return MutationClass::PluginInspect;
    }

    // `/<section key>` exactly, or with a path under it: matched against the key where it lies, so
    // classifying a mutation builds no section list and no path.
    if crate::config::named_map::NamedMapSection::each().any(|s| {
        rel.strip_prefix('/')
            .and_then(|rest| rest.strip_prefix(s.key()))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }) {
        return MutationClass::Config;
    }
    let is_config = CONFIG_CLASS_RULES.iter().any(|rule| match rule {
        PathRule::Exact(p) => rel == *p,
        PathRule::Prefix(p) => rel.starts_with(p),
        PathRule::Within(head, mid) => rel.starts_with(head) && rel.contains(mid),
    });
    if is_config {
        MutationClass::Config
    } else {
        MutationClass::Crud
    }
}

/// The budget class one admin mutation spends at the admin gate: the class its owner DECLARED,
/// else its path's ([`classify_mutation`]). Two owners declare one: the admin service, for an
/// operation of its closed verb table ([`crate::admin::seam::admin_verb_class`]), and a running
/// plane, for an admin route it adds ([`crate::plane_driver::port_admin::declared_class`]: the
/// class its D_ADMIN_OPENAPI fragment states on that route's operation). The limiter reads a
/// declared class as data: it names no operation and no plane. `path` is the absolute admin path.
pub fn classify_admin_mutation(
    seats: &[crate::plane_driver::port::PortSeat],
    method: &str,
    path: &str,
) -> MutationClass {
    let rel = path
        .strip_prefix(crate::admin::gate::ADMIN_PREFIX)
        .unwrap_or(path);
    crate::admin::seam::admin_verb_at(method, path)
        .and_then(crate::admin::seam::admin_verb_class)
        .or_else(|| crate::plane_driver::port_admin::declared_class(seats, method, rel))
        .unwrap_or_else(|| classify_mutation(rel))
}

/// Whether an admin request spends the principal's mutation budget at the admin gate: every
/// mutation, and a GET a seated plane's admin route answers. That route may forward upstream under
/// the operator's own egress (`OperatorUpstream`), which bills no customer, so an uncharged GET
/// would let one operator token drive unlimited unbilled egress. A GET no plane answers is a
/// router read and stays free. `path` is the absolute admin path.
pub fn admin_request_spends_budget(
    seats: &[crate::plane_driver::port::PortSeat],
    method: &str,
    path: &str,
) -> bool {
    if matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
        return true;
    }
    let rel = path
        .strip_prefix(crate::admin::gate::ADMIN_PREFIX)
        .unwrap_or(path);
    method == "GET" && crate::plane_driver::port_admin::serves(seats, method, rel)
}

/// One (principal, class) budget in the current window: (admitted, denied).
type Budget = (u32, u32);

/// The number of [`MutationClass`] variants: one budget map per class.
const CLASS_COUNT: usize = 4;

impl MutationClass {
    fn slot(self) -> usize {
        match self {
            MutationClass::Config => 0,
            MutationClass::Crud => 1,
            MutationClass::PluginInspect => 2,
            MutationClass::Forbidden => 3,
        }
    }
}

/// The outcome of one rate check. `Denied` distinguishes the FIRST denial in a window from the
/// rest, because the caller writes a durable audit record on denial: a client that keeps hammering
/// past its budget would otherwise drive one blocking store round-trip per REJECTED request, so the
/// shed path — whose whole job is to stop doing work — would do unbounded work. One record per
/// principal per class per window says everything the log needs to.
#[derive(Debug, PartialEq, Eq)]
pub enum RateCheck {
    Admitted,
    Denied { first_in_window: bool },
}

impl RateCheck {
    pub fn admitted(&self) -> bool {
        matches!(self, RateCheck::Admitted)
    }
}

struct LimiterState {
    latest_window: u64,

    behind_since: Option<u64>,

    /// Per class (indexed by [`MutationClass::slot`]), the budgets of the window `latest_window`
    /// names: every entry belongs to that window, so a window change empties the maps.
    windows: [HashMap<String, Budget>; CLASS_COUNT],
}

pub struct MutationLimiter {
    state: std::sync::Mutex<LimiterState>,
}

impl MutationLimiter {
    pub fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(LimiterState {
                latest_window: 0,
                behind_since: None,
                windows: Default::default(),
            }),
        }
    }

    /// How many admitted mutations of `class` `principal` has spent in the window `now` falls in.
    /// A read: it charges nothing.
    pub fn used(&self, principal: &str, class: MutationClass, now: u64) -> u32 {
        let arrived_in = now - (now % MUTATION_RATE_WINDOW_SECS);
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if arrived_in != state.latest_window {
            return 0;
        }
        state.windows[class.slot()]
            .get(principal)
            .map_or(0, |entry| entry.0)
    }

    /// Charge one mutation of `class` by `principal` against the window `now` falls in.
    pub fn check(&self, principal: &str, class: MutationClass, now: u64) -> RateCheck {
        let arrived_in = now - (now % MUTATION_RATE_WINDOW_SECS);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Every entry belongs to the window `latest_window` named when this call began.
        let entries_window = state.latest_window;
        if arrived_in.saturating_add(MUTATION_RATE_WINDOW_SECS) < state.latest_window {
            let since = state.behind_since.map_or(now, |since| since.min(now));
            if now - since >= MUTATION_RATE_WINDOW_SECS {
                // A clock rewind re-bases the limiter to an earlier window; every entry is from the
                // later one, so the window change below drops them all.
                state.latest_window = arrived_in;
                state.behind_since = None;
            } else {
                state.behind_since = Some(since);
            }
        } else {
            state.behind_since = None;
        }

        let window = arrived_in.max(state.latest_window);
        state.latest_window = window;
        if window != entries_window {
            // Every entry is from another window: the budgets restart.
            state.windows.iter_mut().for_each(|budgets| budgets.clear());
        }
        let map = &mut state.windows[class.slot()];

        let limit = class.limit();
        match map.get_mut(principal) {
            Some(entry) => charge(entry, limit),
            // First sight of this principal in this window: key it once.
            None => charge(map.entry(principal.to_owned()).or_insert((0, 0)), limit),
        }
    }
}

/// Charge one mutation against a window budget of `limit`.
fn charge(entry: &mut Budget, limit: u32) -> RateCheck {
    if entry.0 >= limit {
        entry.1 += 1;
        return RateCheck::Denied {
            first_in_window: entry.1 == 1,
        };
    }
    entry.0 += 1;
    RateCheck::Admitted
}

impl Default for MutationLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/ratelimit_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod limit_bounds {
    use super::*;

    /// CLASS_COUNT is 4: the four mutation classes (matched exhaustively, so a fifth fails to compile
    /// here) take the four budget maps 0..=3, one each, and spending one class's whole budget leaves
    /// every other class's budget whole.
    #[test]
    fn class_count_holds_at_its_boundary() {
        assert_eq!(CLASS_COUNT, 4);
        let all = [
            MutationClass::Config,
            MutationClass::Crud,
            MutationClass::PluginInspect,
            MutationClass::Forbidden,
        ];
        for class in all {
            match class {
                MutationClass::Config
                | MutationClass::Crud
                | MutationClass::PluginInspect
                | MutationClass::Forbidden => {}
            }
        }
        let mut slots: Vec<usize> = all.iter().map(|class| class.slot()).collect();
        slots.sort_unstable();
        assert_eq!(slots, [0, 1, 2, 3], "one map per class, every map used");
        let limiter = MutationLimiter::new();
        let now = 1_000_000;
        for _ in 0..MutationClass::Config.limit() {
            assert!(limiter.check("a", MutationClass::Config, now).admitted());
        }
        assert!(!limiter.check("a", MutationClass::Config, now).admitted());
        for class in [MutationClass::Crud, MutationClass::PluginInspect] {
            assert_eq!(limiter.used("a", class, now), 0, "{class:?} is untouched");
            assert!(limiter.check("a", class, now).admitted(), "{class:?}");
        }
        assert_eq!(
            limiter.check("a", MutationClass::Forbidden, now),
            RateCheck::Denied {
                first_in_window: true
            },
            "Forbidden counts its own first denial"
        );
    }
}
