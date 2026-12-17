// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc1's admin mutation budget (busbar-kernel `ratelimit`): every mutating admin request spends one of its principal's
//! per-minute budget for the request's class, the class its verb declares, else its path's. Past the budget the gate
//! answers 429 (`Retry-After: 60`) and audits the first denial of the window once. A request its scope forbids spends
//! nothing; the `Forbidden` counter only keeps its audit row to one a window.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

/// rc1's `MUTATION_RATE_WINDOW_SECS`.
pub(crate) const WINDOW_SECS: u64 = 60;

/// rc1's `MutationClass`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Config,
    Crud,
    PluginInspect,
    Forbidden,
}

impl Class {
    fn info(self) -> (u32, &'static str) {
        match self {
            Class::Config => (10, "config"),
            Class::Crud => (60, "crud"),
            Class::PluginInspect => (30, "plugin-inspect"),
            Class::Forbidden => (0, "forbidden"),
        }
    }
}

/// The paths rc1 classes `config` (`CONFIG_CLASS_RULES`): `(prefix, exact)`.
const CONFIG_PATHS: [(&str, bool); 6] = [
    ("/config/", false),
    ("/admin-auth", true),
    ("/overlay/", false),
    ("/plugins/reload", true),
    ("/plugins/rollback", true),
    ("/restart", true),
];
/// The verbs that declare their class (rc1's `DECLARED_CLASS`).
const DECLARED: [(&str, &str, Class); 1] = [("POST", "/ledger/amend-rate-history", Class::Config)];

/// rc1's `classify_admin_mutation` of `method` on `rel` (the path below the admin mount). Its named-map sections are
/// `identity-providers` and `export` alone (`NAMED_MAP_SECTIONS`: no plane section keeps a named definition list).
pub(crate) fn classify(method: &str, rel: &str) -> Class {
    if let Some((_, _, class)) = DECLARED.iter().find(|(m, p, _)| *m == method && *p == rel) {
        return *class;
    }
    if rel == "/config/validate" {
        return Class::Crud;
    }
    if rel == "/plugins/inspect" {
        return Class::PluginInspect;
    }
    let named = ["identity-providers", "export"].iter().any(|key| {
        rel.strip_prefix('/')
            .and_then(|rest| rest.strip_prefix(key))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    let config = CONFIG_PATHS
        .iter()
        .any(|&(p, exact)| if exact { rel == p } else { rel.starts_with(p) })
        || (rel.starts_with("/hooks/") && rel.contains("/attachments/"));
    if named || config {
        Class::Config
    } else {
        Class::Crud
    }
}

/// rc1's `RateCheck`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    Admitted,
    Denied { first: bool },
}

#[derive(Debug, Default)]
struct State {
    latest: u64,
    behind_since: Option<u64>,
    /// Per class, each principal's (admitted, denied) in the window `latest` names.
    windows: [BTreeMap<String, (u32, u32)>; 4],
}

/// rc1's `MutationLimiter`.
#[derive(Debug, Default)]
pub(crate) struct Budget(Mutex<State>);

impl Budget {
    /// Charges one request of `class` by `principal` against the window `now` (unix seconds) falls in.
    pub(crate) fn check(&self, principal: &str, class: Class, now: u64) -> Check {
        let arrived = now - now % WINDOW_SECS;
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let entries = state.latest;
        if arrived.saturating_add(WINDOW_SECS) < state.latest {
            // A clock rewound by more than a window re-bases the limiter once it has stayed behind a whole window.
            let since = state.behind_since.map_or(now, |since| since.min(now));
            if now - since >= WINDOW_SECS {
                state.latest = arrived;
                state.behind_since = None;
            } else {
                state.behind_since = Some(since);
            }
        } else {
            state.behind_since = None;
        }
        let window = arrived.max(state.latest);
        state.latest = window;
        if window != entries {
            state.windows.iter_mut().for_each(BTreeMap::clear);
        }
        let Some(entry) = state
            .windows
            .get_mut(class as usize)
            .map(|map| map.entry(principal.to_owned()).or_default())
        else {
            return Check::Admitted;
        };
        if entry.0 >= class.info().0 {
            entry.1 += 1;
            return Check::Denied {
                first: entry.1 == 1,
            };
        }
        entry.0 += 1;
        Check::Admitted
    }

    /// `WhoamiView.rate`: each class's limit, window and what `principal` has left of it now (`read` is unbudgeted).
    pub(crate) fn rates(&self, principal: &str, now: u64) -> String {
        use Class::{Config as C, Crud, Forbidden as F, PluginInspect as P};
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (live, wins) = (state.latest == now - now % WINDOW_SECS, &state.windows);
        let rate = |class: Class| {
            let ((limit, name), at) = (class.info(), wins.get(class as usize));
            let held = at.and_then(|w| w.get(principal));
            let used = held.filter(|_| live).map_or(0, |e| e.0);
            let name = name.replace('-', "_").replace("forbidden", "read");
            let left = limit.saturating_sub(used);
            format!(r#""{name}":{{"limit":{limit},"window_s":{WINDOW_SECS},"remaining":{left}}}"#)
        };
        format!("{{{}}}", [C, Crud, P, F].map(rate).join(","))
    }
}

impl crate::Admin {
    /// rc1's gate charge for `who`'s `method` on `route` (`path`, the whole admin path): a mutation its scope allows
    /// spends its class's budget, a 429 past it (the first of the window audited). One its scope forbids never gets
    /// here: `denied` refused it first, and keeps its `admin.forbidden` row to one a window.
    pub(crate) fn spend(
        &self,
        who: &crate::Who,
        method: &str,
        route: &str,
        path: &str,
    ) -> Option<(crate::Answer, bool)> {
        // rc1's `admin_request_spends_budget`: every mutation, and a GET a seated plane's admin route answers (it may
        // forward upstream under the operator's own egress, so an uncharged GET would drive unlimited unbilled egress).
        let mutating = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
        let plane = self.node.admin_verb_class(method, route);
        if !mutating && !(method == "GET" && plane.is_some()) {
            return None;
        }
        let now = crate::now_secs();
        let principal = who.principal.as_str();
        // rc1's precedence: the class a core verb declares, then the class the plane declares, then the path's.
        let class = match plane {
            Some(true) if !DECLARED.iter().any(|(m, p, _)| *m == method && *p == route) => {
                Class::Config
            }
            _ => classify(method, route),
        };
        let Check::Denied { first } = self.budget.check(principal, class, now) else {
            return None;
        };
        if first {
            self.node.ledger().admin(
                "admin.rate_limited",
                &format!("{}:{path}", class.info().1),
                "rejected",
                principal,
            );
        }
        let refused = crate::Answer::refuse(
            429,
            "mutation_budget",
            "admin mutation rate limit exceeded; retry next minute",
        );
        Some((refused.with("retry-after", WINDOW_SECS.to_string()), first))
    }
}
