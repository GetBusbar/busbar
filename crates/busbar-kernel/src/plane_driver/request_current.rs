// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The scope a live request was admitted on, read again against a key row published later.
use super::*;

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
