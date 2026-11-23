// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ENTITLE on the native boot (IF §12.11): the Approve step a plane asks of core, "does the verified
//! principal hold `<kind>:<name>`?", answered from the grant source request admission judges the
//! same principal by.
//!
//! The principal is named by its identity records (its ID_SUBJECT). It is re-resolved through the
//! serving generation's standing re-check ([`Standing`]: the governed key registry, as it stands
//! now), once per ENTITLE, so a key disabled, deleted, expired or re-scoped since the request was
//! admitted is judged as it is now and never as it was. The answer is the key's own grant of the
//! scope under the one rule admission walks by (`plane_grants::grant::entitles`, the same
//! `Grants::permits` the walk's `approves` asks): key access is deny by default, so a key that states
//! no grant list reaches nothing, `["*"]` alone reaches every item of its kind, and `*` beside names
//! reaches nothing of that kind.
//!
//! A request admission admitted as a key carries that key to ENTITLE ([`Entitlements::check_admitted`]):
//! a principal granted only through a role binding (an identity provider's, or `role_bindings.anonymous`)
//! holds no registry key, so it is answered from the key admission synthesized for it, re-resolved
//! through the same standing re-check (its own marker, the serving generation's role bindings).
//!
//! Every other answer is no: a grant that is not `<kind>:<name>`, a kind no loaded plane
//! declares, identity records that state no subject, an admitted key of another subject, the
//! anonymous principal without the key its binding admitted it as, a principal the registry does
//! not hold or that no longer stands, and an admin key (an admin credential carries no data-plane
//! grant). Nothing here defaults to allow.

use std::sync::Arc;

use busbar_contract::records::VirtualKey;
use busbar_kernel::host_services::Standing;
use busbar_kernel::plane_driver::port_services::Services;
use busbar_kernel::plane_grants::Entitlements;
use busbar_plugin_abi::host_side::caller::Caller;
use busbar_plugin_abi::records::{tag, Records};

/// `services` with ENTITLE answered by [`CoreGrants`] over `standing`. Without a standing re-check
/// there is no grant source to ask, and ENTITLE keeps its fail-closed answer.
pub(super) fn install(services: Services, standing: Option<Standing>) -> Services {
    Services {
        entitlements: standing.map(|standing| {
            Arc::new(CoreGrants::new(standing, busbar_kernel::store::now)) as Arc<dyn Entitlements>
        }),
        ..services
    }
}

/// Core's ENTITLE: the verified principal's grants, read from the governed key registry as it
/// stands at the check.
struct CoreGrants {
    /// A key as it stands now, or `None` once it no longer does.
    standing: Standing,
    /// UNIX seconds: the standing re-check's clock, read once per check.
    clock: fn() -> u64,
}

impl CoreGrants {
    fn new(standing: Standing, clock: fn() -> u64) -> Self {
        Self { standing, clock }
    }

    /// The governed key the subject names, as it stands now.
    fn standing_key(&self, subject: &str) -> Option<Arc<VirtualKey>> {
        // The standing re-check re-resolves a registry key by the id it holds; the question
        // carries nothing else, so the answer is wholly the registry's.
        let asked = Arc::new(VirtualKey {
            id: subject.to_owned(),
            ..VirtualKey::default()
        });
        (self.standing)(&asked, (self.clock)()).filter(|key| key.id == subject)
    }
}

impl Entitlements for CoreGrants {
    fn check(&self, _who: &Caller<'_>, identity: &[u8], grant: &str) -> bool {
        let Some((kind, name)) = grant.split_once(':') else {
            return false;
        };
        if kind.is_empty() || name.is_empty() || !declared(kind) {
            return false;
        }
        let Some(subject) = subject_of(identity) else {
            return false;
        };
        if subject == busbar_kernel::auth::native_chain::ANONYMOUS {
            return false;
        }
        // The one Approve judgement request admission walks by: deny by default, `["*"]` alone is
        // every item of its kind, and an admin credential holds no data-plane grant.
        self.standing_key(subject)
            .is_some_and(|key| busbar_kernel::plane_grants::grant::entitles(&key, grant, declared))
    }

    /// ENTITLE for a request admission admitted as `admitted`: its registry key, a ticket's issuer
    /// key, or the key a role binding grants the verified identity (`role_bindings.anonymous` for
    /// the anonymous principal, which has no registry key). It is re-resolved through the same
    /// standing re-check admission's key is (a registry key by its id, a role-bound key through the
    /// serving generation's role bindings from its own marker), so a key or binding changed or
    /// removed since admission is judged as it stands now, then judged by the same one rule.
    /// Without an admitted key the answer is [`Self::check`]'s.
    fn check_admitted(
        &self,
        who: &Caller<'_>,
        identity: &[u8],
        admitted: Option<&Arc<VirtualKey>>,
        grant: &str,
    ) -> bool {
        let Some(admitted) = admitted else {
            return self.check(who, identity, grant);
        };
        let Some((kind, name)) = grant.split_once(':') else {
            return false;
        };
        if kind.is_empty() || name.is_empty() || !declared(kind) {
            return false;
        }
        // The question is the request's principal's, and so is the key admission judged it by: a
        // key of any other subject answers nothing.
        let Some(subject) = subject_of(identity) else {
            return false;
        };
        // A delegate's subject names the root row. A live lookup can narrow the
        // admitted key's grant, but cannot grant an item the caller never held.
        if admitted.id != subject
            || !busbar_kernel::plane_grants::grant::Grants::of(admitted).permits(kind, name)
        {
            return false;
        }
        (self.standing)(admitted, (self.clock)())
            .filter(|key| key.id == subject)
            .is_some_and(|key| busbar_kernel::plane_grants::grant::entitles(&key, grant, declared))
    }
}

/// Whether `kind` is a scope kind a grant can name: one a loaded plane declares, as a kind its
/// routes state (a walk or selected kind) or a `D_CHECKED_KIND`. Core owns no kind of its own.
fn declared(kind: &str) -> bool {
    busbar_kernel::plane_driver::registry::scope_kind_index(kind).is_some()
        || busbar_kernel::plane_driver::port_routes::kind_stated(kind)
}

/// The subject of identity records: their first record, an ID_SUBJECT with text. Records that
/// do not begin so name nobody.
fn subject_of(identity: &[u8]) -> Option<&str> {
    match Records::new(identity).next_rec()? {
        Ok(record) if record.tag == tag::ID_SUBJECT => {
            record.text().ok().filter(|subject| !subject.is_empty())
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "tests/min3_entitle.rs"]
mod tests;
