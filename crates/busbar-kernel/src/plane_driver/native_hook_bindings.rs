// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native hook assembly over already-opened ports and admitted descriptors. Nothing in this
//! snapshot owns an App, serving generation, loader, or mutable publication slot.

//! The tables are resolved and frozen off the request path (`off_path::plane_native_hooks`); a
//! request only selects from them ([`Bindings::select`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_ports::hook::HookPort;

use crate::audit::amend::NodeAmendments;
use crate::config::hooks::HookRegistry;
use crate::config::HookStage;
use crate::cost::CostBasis;
use crate::governance::GovState;

use super::hooks::{CallerKey, HookRead};
use super::port_hooks::{Call, RouteCounters, Selected, Selection, Taps};

pub use crate::off_path::plane_native_hooks::implicit_strategies;

/// One S8-opened instance; `image` keys the frozen admitted word catalog. The root obtains both
/// identity and words from that instance's admitted descriptor, never from its settings.
pub struct OpenedHook {
    pub port: Arc<dyn HookPort>,
    pub image: Arc<str>,
    pub words: Vec<Box<str>>,
    /// The actual dispatcher call budget, capped by this opened instance's final limits.
    pub timeout: std::time::Duration,
}

/// Root-projected authority from one instance's admitted registration and catalog plans.
/// A direct member deliberately has no member set policy to inherit or named-member set gates to execute.
pub enum WalkBinding {
    Registration {
        member_set: String,
        config: crate::config::member_sets::MemberSetCfg,
    },
    NamedMemberSet {
        name: String,
        config: crate::config::member_sets::MemberSetCfg,
    },
    DirectMember {
        name: String,
    },
    /// One walk of the seat's own egress, keyed exactly as its far end reports the walk a unit runs
    /// under (`RoutedScope.member_set`, no container): a provider-catalog member set or direct member. `label` is
    /// the operator name the walk's counters carry; `config` is the named member set's own policy and
    /// gates, `None` for a direct member (no member set policy to inherit, no member set gates to run).
    Walk {
        key: String,
        label: String,
        config: Option<crate::config::member_sets::MemberSetCfg>,
    },
    /// HOOKS-ATTACH: one of the seat's section member sets (`tools.pools`, `agents.pools`), walked
    /// under its own name over the registrations it names, falling back to the set `fallback`. It
    /// has no gates or policy of its own (a section set's `hooks:` is refused, BUSBAR-3127).
    Pool {
        name: String,
        members: Vec<String>,
        fallback: Option<String>,
    },
}

/// Frozen attachment inputs shared by pre-open strategy planning and post-open table binding.
/// This pure plan does not authorize dispatch or construct an admitted monetary observation.
pub struct WalkPlan {
    pub(crate) global: Vec<String>,
    pub(crate) section: Vec<String>,
    pub(crate) walks: Vec<WalkBinding>,
    /// HOOKS-ATTACH: every registration of the seat (`tools.servers.<s>`, `agents.agents.<a>`, a
    /// top-level registration), each with its own `hooks:` list (empty: it attaches none). Once
    /// any registration attaches a list, a call selects by the registration it is routed to
    /// ([`super::RoutedScope::container`]): that registration's list after its walk's
    /// attachments. A call naming none on the registration walk, or naming one its walk does not
    /// route to, is refused, never given its walk's table.
    pub(crate) registrations: BTreeMap<String, Vec<String>>,
}

/// The configured native seat and its registration member set (the walk named like the seat, if any).
/// Routes are the exact admitted PlanePort route ids. A registration's own `hooks:` list is a
/// container attachment: a call routed to that registration selects it beside its walk's.
/// The member sets a request may select are exactly the walks frozen in the seat's tables: the
/// registration member set and every walk of the seat's own provider catalog.
pub struct SeatScope {
    pub section: String,
    pub routes: Vec<u32>,
    pub member_set: Option<String>,
}

/// What the seat's plane states that its hook tables bind against: its admitted route ids and the type of the
/// output document it states (D_OUTPUT_CONTENT_TYPE, `PlanePort::output_content_type`; `None` = it states no
/// output, and an output gate attached to the seat is refused).
pub struct SeatPlane<'a> {
    pub routes: Vec<u32>,
    pub output: Option<&'a str>,
}

/// A bare route list: the routes of a plane that states no output.
impl From<Vec<u32>> for SeatPlane<'_> {
    fn from(routes: Vec<u32>) -> Self {
        Self {
            routes,
            output: None,
        }
    }
}

/// Complete per-seat policy, frozen before the driver or any tick worker is published.
pub struct Bindings {
    pub(crate) scope: SeatScope,
    pub(crate) billing_member_set: String,
    pub(crate) tables: WalkTables,
    /// What every caller group selects in every scope, decided when the tables froze.
    pub(crate) selections: Selections,
    pub(crate) unread_output: BTreeSet<u32>,
    pub(crate) governance: Arc<GovState>,
    pub(crate) cost: Arc<CostBasis>,
    pub(crate) amendments: Arc<NodeAmendments>,
}

/// Owned policy inputs captured before the candidate RootCfg is consumed by App construction.
/// Opened ports and candidate services are supplied only at the later binding step.
pub struct Inputs {
    pub(crate) section: String,
    /// The registration member set named like the seat (`SeatScope::member_set`).
    pub(crate) member_set: Option<String>,
    pub(crate) plan: WalkPlan,
    pub(crate) hooks: HookRegistry,
    pub(crate) groups: BTreeMap<String, crate::config::groups::GroupCfg>,
    pub(crate) unread_output: BTreeSet<u32>,
}

/// What a request asks of its seat's frozen hook policy: whether a route has hooks, whether they
/// can enforce, and the selection for one request. Built by S9 from admitted metadata and the
/// exact S8 hook ports before seats are published; it retains concrete governance readers, never
/// App or a generation.
impl Bindings {
    pub fn has_hooks(&self) -> bool {
        self.tables.active()
    }

    /// Includes possible member set/container attachments, not merely the currently known section hooks.
    pub fn active(&self, route: u32) -> bool {
        self.scope.routes.contains(&route) && self.tables.active()
    }

    /// OUTPUT-GATE: whether a unit on this route may select an output gate, so its plane is asked to state
    /// its output (RQ_OUTPUT). The unit's own selection decides whether anything is held.
    pub fn screens_output(&self, route: u32) -> bool {
        self.scope.routes.contains(&route) && self.tables.screening
    }

    /// True when a gate, rewrite or routing policy can enforce this route.
    pub fn enforcing(&self, route: u32) -> bool {
        self.scope.routes.contains(&route) && self.tables.enforcing()
    }

    pub fn select(&self, input: &Selection<'_>) -> Result<Selected, &'static str> {
        if !self.scope.routes.contains(&input.route) {
            return Err("native hook route is outside the frozen seat");
        }
        // HOOKS-ATTACH: where a registration of the seat attaches its own list, the call selects
        // by the registration it is routed to (its walk's tables hold one per registration it may
        // be routed to, and none for a call the registration walk routes unnamed). Where none
        // does, no table differs by registration and the walk's own is selected.
        let container = if self.tables.pinned {
            input.container
        } else {
            ""
        };
        if !container.is_empty() && input.member_set.is_empty() {
            return Err("native hook container has no walk");
        }
        // A walked member set selects only its own frozen walk (its own gates and policy beside the
        // global and section ones); a member set the seat's tables do not hold refuses, never unscoped.
        if !input.member_set.is_empty() && !self.selections.walks.contains_key(input.member_set) {
            return Err("native hook member set is outside the configured walk");
        }
        // The checked invocation supplies the exact admitted key used by native billing.
        // External identities can have synthesized keys that are not in GovState's cache.
        let key = input.key;
        let group = key.and_then(|k| k.group.as_deref());
        let selected = self
            .selections
            .scope(input.member_set, container)?
            .of(group);
        let mut budget = key.map_or_else(Vec::new, |key| {
            self.governance.budget_state(&self.cost, key, input.now_s)
        });
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "the sweep runs over this call's own budget-state Vec, bounded by the key's configured budget chain"
            )
        )]
        budget.retain(|b| {
            b.member_set
                .as_deref()
                .is_none_or(|p| p == self.billing_member_set)
        });
        let rate_headroom = key.and_then(|key| {
            self.governance.rate_headroom(
                &self.cost,
                key,
                Some(&self.billing_member_set),
                input.now_s,
            )
        });
        let amendments = self.amendments.clone();
        let reads: HookRead = Arc::new(move |names, principal, op, access| {
            let amendments = amendments.clone();
            Box::pin(async move {
                crate::audit::amend::hook_reads(&amendments, names, principal, op, access).await
            })
        });
        Ok(Selected {
            rewrites: Arc::clone(&selected.rewrites),
            gates: Arc::clone(&selected.gates),
            policy: selected.policy.clone(),
            taps: selected.taps.clone(),
            output: Arc::clone(&selected.output),
            allow_unread_output: self.unread_output.contains(&input.route),
            key: key.map(|k| CallerKey {
                id: k.id.clone(),
                name: k.name.clone(),
            }),
            budget,
            rate_headroom,
            cost: self.cost.clone(),
            reads,
            counters: selected.counters.clone(),
        })
    }
}

pub(crate) struct Calls<'a> {
    pub(crate) hooks: &'a HookRegistry,
    pub(crate) opened: &'a BTreeMap<String, OpenedHook>,
    /// All admitted images, including unopened ones: required to detect ambiguous words.
    pub(crate) words: &'a BTreeMap<String, Vec<Box<str>>>,
}

pub(crate) struct Bound {
    pub(crate) call: Arc<Call>,
    pub(crate) priority: u16,
    pub(crate) groups: Vec<String>,
    pub(crate) fallback_groups: Vec<Vec<String>>,
}

#[derive(Default)]
pub(crate) struct Attached {
    pub(crate) rewrites: Vec<Bound>,
    pub(crate) gates: Vec<Bound>,
    pub(crate) taps: Vec<(HookStage, Bound)>,
    /// OUTPUT-GATE: the output gates (`phase: [output]`), decided at POINT_ROUTE on what the unit answered.
    pub(crate) outputs: Vec<Bound>,
}

/// Pure immutable attachment tables; this is not an expanded runtime Binder constructor.
pub struct WalkTables {
    pub(crate) global: Attached,
    pub(crate) section: Attached,
    pub(crate) walks: BTreeMap<String, BTreeMap<String, MemberSetTable>>,
    /// Whether any attachment of the tables is active (resp. enforcing), decided when they froze.
    pub(crate) active: bool,
    pub(crate) enforcing: bool,
    /// Whether any attachment is an output gate: a unit of this seat then asks its plane for its output
    /// (RQ_OUTPUT). Decided when the tables froze; `false` = today's path, byte for byte.
    pub(crate) screening: bool,
    /// HOOKS-ATTACH: a registration of the seat attaches its own list ([`WalkPlan::registrations`]):
    /// a call then selects by the registration it is routed to.
    pub(crate) pinned: bool,
}

pub(crate) struct MemberSetTable {
    pub(crate) attached: Attached,
    pub(crate) policy: Option<Bound>,
    /// Bound for a configured member set; a direct member has none.
    pub(crate) counters: Option<Arc<RouteCounters>>,
}

/// One caller group's selection in one scope: the calls it runs, in their frozen order.
pub(crate) struct Chosen {
    pub(crate) rewrites: Arc<[Arc<Call>]>,
    pub(crate) gates: Arc<[Arc<Call>]>,
    pub(crate) policy: Option<Arc<Call>>,
    pub(crate) taps: Taps,
    pub(crate) counters: Option<Arc<RouteCounters>>,
    /// OUTPUT-GATE: the output gates this caller runs on the unit's answer, in priority order; empty = nothing
    /// is held and no output is read.
    pub(crate) output: Arc<[Arc<Call>]>,
}

/// Every caller group's selection in one scope (`off_path::plane_native_hooks` builds it from the tables and the
/// group tree): no group, each group the tree or a hook attachment names, and any other group (which an
/// attachment with groups never admits).
pub(crate) struct Frozen {
    pub(crate) none: Chosen,
    pub(crate) named: BTreeMap<String, Chosen>,
    pub(crate) other: Chosen,
}

impl Frozen {
    fn of(&self, group: Option<&str>) -> &Chosen {
        match group {
            None => &self.none,
            Some(group) => self.named.get(group).unwrap_or(&self.other),
        }
    }
}

/// The frozen selections of a seat: the unscoped one, and one per configured (member set, container) walk.
pub(crate) struct Selections {
    pub(crate) unscoped: Frozen,
    pub(crate) walks: BTreeMap<String, BTreeMap<String, Frozen>>,
}

impl Selections {
    fn scope(&self, member_set: &str, container: &str) -> Result<&Frozen, &'static str> {
        if member_set.is_empty() && container.is_empty() {
            return Ok(&self.unscoped);
        }
        self.walks
            .get(member_set)
            .and_then(|walks| walks.get(container))
            .ok_or("native hook scope is outside the configured walk")
    }
}

impl WalkTables {
    pub fn active(&self) -> bool {
        self.active
    }

    pub fn enforcing(&self) -> bool {
        self.enforcing
    }
}

/// A seat over `routes`, walking `member_set`, whose frozen tables are active and enforcing and where
/// every caller, unscoped and in `member_set`'s walk, selects `chosen`'s calls: what a driver test needs
/// without a RootCfg and opened ports. [`Bindings::select`] still runs as in production over
/// these tables.
#[cfg(test)]
impl Bindings {
    pub(crate) fn selecting(
        routes: Vec<u32>,
        member_set: &str,
        chosen: &Selected,
        governance: Arc<GovState>,
    ) -> Self {
        let frozen = || Chosen {
            rewrites: Arc::clone(&chosen.rewrites),
            gates: Arc::clone(&chosen.gates),
            policy: chosen.policy.clone(),
            taps: chosen.taps.clone(),
            counters: chosen.counters.clone(),
            output: Arc::clone(&chosen.output),
        };
        Self {
            unread_output: if chosen.allow_unread_output {
                routes.iter().copied().collect()
            } else {
                BTreeSet::new()
            },
            scope: SeatScope {
                section: "test".into(),
                routes,
                member_set: Some(member_set.into()),
            },
            billing_member_set: String::new(),
            tables: WalkTables {
                global: Attached::default(),
                section: Attached::default(),
                walks: BTreeMap::new(),
                active: true,
                enforcing: true,
                screening: !chosen.output.is_empty(),
                pinned: false,
            },
            selections: Selections {
                unscoped: Frozen {
                    none: frozen(),
                    named: BTreeMap::new(),
                    other: frozen(),
                },
                walks: BTreeMap::from([(
                    member_set.to_string(),
                    BTreeMap::from([(
                        String::new(),
                        Frozen {
                            none: frozen(),
                            named: BTreeMap::new(),
                            other: frozen(),
                        },
                    )]),
                )]),
            },
            governance,
            cost: Arc::clone(&chosen.cost),
            amendments: Arc::new(NodeAmendments::new()),
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "native_hook_bindings/tests/construction.rs"]
mod tests;
