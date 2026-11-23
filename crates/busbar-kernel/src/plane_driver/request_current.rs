// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Read current routing policy without altering the original request admission.
use super::*;
use crate::config::OnExhaustedCfg;
use crate::plane_driver::port_egress::SelectedWalkAttempt;

impl RequestRoutes {
    /// The caller lends the actual current seat under its publication guard and supplies the
    /// current key validated from this request's original credential. Ingress/target provenance
    /// is checked by that caller; this check cannot grant a request, member or monetary admission.
    pub(crate) fn allows_current_selection(
        &self,
        request: &AdmittedRequest,
        selection: &SelectedWalkAttempt,
        current_key: &VirtualKey,
    ) -> bool {
        request.accepts_walk(selection.walk())
            && self.allows_current_pair(
                request,
                current_key,
                selection.member_set(),
                selection.qualified_member(),
            )
    }

    pub(super) fn allows_current_pair(
        &self,
        request: &AdmittedRequest,
        current_key: &VirtualKey,
        selected_member_set: &str,
        member: &str,
    ) -> bool {
        if !request.is_live()
            || request.context().instance() != self.instance
            || !request
                .member_grants()
                .get(selected_member_set)
                .is_some_and(|members| members.iter().any(|m| *m == member))
        {
            return false;
        }
        let Some(member_name) = member
            .strip_prefix(self.instance.as_str())
            .and_then(|suffix| suffix.strip_prefix(PLANE_LANE_SEP))
        else {
            return false;
        };
        // The admission rule again, on the current key and the request's own selection:
        // a key narrowed after admission loses the walk (K2, PM ruling 1 on #462).
        let selection = request.selection.as_deref();
        let allowed = |name: &str| self.scope_admits(current_key, selection, name);
        let RequestDomain::Named(name) = request.domain() else {
            return false;
        };
        // The same one lookup admission resolved the name through.
        let registered = |member: &str| {
            self.registration.as_ref().is_some_and(|registration| {
                selected_member_set == registration.pool
                    && registration.members.iter().any(|m| &*m.upstream == member)
            })
        };
        let (initial, set) = match self.held(name) {
            None => return false,
            Some(Held::Registration) => return allowed(name) && registered(member_name),
            // A member walked on its own reaches that member alone, on its own grant.
            Some(Held::Member(_)) => {
                return member_name == name && allowed(name) && registered(member_name);
            }
            Some(Held::Section) => {
                // A section walk reaches its own member set and that member set's one fallback; the current
                // key must still hold both and the selected member (#108).
                let fallback = self
                    .section_member_sets
                    .get(name)
                    .and_then(|set| set.fallback.as_deref());
                return (name.as_str() == selected_member_set
                    || fallback == Some(selected_member_set))
                    && self.section_walk_admits(current_key, selection, name)
                    && self.section_member_admits(
                        current_key,
                        selection,
                        selected_member_set,
                        member_name,
                    );
            }
            Some(Held::Catalog(initial, set)) => (initial, set),
        };
        let Some(catalog) = &self.catalog else {
            return false;
        };
        if catalog_name(&set.kind) != name {
            return false;
        }
        let mut at = initial;
        // The frozen catalog bounds traversal; a cycle or a missing intermediary refuses.
        for _ in 0..catalog.member_sets().len() {
            let Some(set) = catalog.member_sets().get(at) else {
                return false;
            };
            if !allowed(catalog_name(&set.kind)) {
                return false;
            }
            if at == selected_member_set {
                return set.config.members.iter().any(|m| m.name() == member_name);
            }
            let Some(OnExhaustedCfg::FallbackMemberSet(next)) = &set.config.on_exhausted else {
                return false;
            };
            let Some(next) = catalog.select(next) else {
                return false;
            };
            if !catalog
                .member_sets()
                .get(next)
                .is_some_and(|p| matches!(&p.kind, RouteKind::NamedMemberSet(_)))
            {
                return false;
            }
            at = next;
        }
        false
    }
}

/// The scope a live request was admitted on, held on its revocation watch
/// ([`crate::governance::revocation::RevocationWatch::hold_scope`]): the seat's routes of the
/// admitted generation, the walk the request routes on (the grant's own shared name, no copy),
/// the registered member its domain walks on its own (if it does), and the request's own
/// selection. It carries no unit authority: it only answers whether a key row, as published
/// later, still reaches that walk.
pub(crate) struct AdmittedScope {
    routes: Arc<RequestRoutes>,
    walk: Text,
    member: Option<usize>,
    selection: Option<Arc<SelectedResources>>,
}

impl AdmittedScope {
    /// The scope `request` was admitted on through `routes`; `None` for a request that routes
    /// on no walk (a registered command, a local unit): no grant of a walk admitted it.
    pub(crate) fn of(routes: &Arc<RequestRoutes>, request: &AdmittedRequest) -> Option<Self> {
        let (walk, _) = request.member_grants().get_key_value(request.walk_key()?)?;
        Some(Self {
            routes: Arc::clone(routes),
            walk: walk.clone(),
            member: routes.walked_member(request.domain().name()),
            selection: request.selection.clone(),
        })
    }

    /// Whether `key` still reaches the walk this request was admitted on: the admission rule
    /// ([`RequestRoutes::walk_grants`]) again, on `key` and the request's own selection. A
    /// narrowing that leaves the walk granted keeps it; one that takes it away does not.
    pub(crate) fn holds(&self, key: &VirtualKey) -> bool {
        self.routes
            .member_walk_grants(key, self.selection.as_deref(), self.member)
            .contains_key(self.walk.as_str())
    }
}
