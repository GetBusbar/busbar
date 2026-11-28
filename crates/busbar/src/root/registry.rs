// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashSet;

use busbar_kernel::registry::{seal_claims, ClaimConflict, PlaneClaim};

use crate::root::linked::LinkedClaims;

/// Why a node will not boot.
///
/// Every arm is a statement about the composition, not about a request: an operator sees it once,
/// at start-up, with both offending names in the message, and the process does not go on to serve.
#[derive(Debug)]
pub(crate) enum BootRefusal {
    /// Two planes claim bytes that could both match.
    ClaimOverlap(Box<ClaimConflict>),
    /// The deployed carrier assignment failed its admission or role checks.
    CarrierAssignment(String),
    /// A plane claims bytes on a transport protocol no installed or admitted transport provides.
    ///
    /// Core provides no transport of its own: every protocol comes from a `kind: transport` plugin,
    /// linked or dropped in and admitted. What the root owes is that a claim on a protocol none of
    /// them provides is a coded refusal an operator sees at boot (BUSBAR-9201), with the plane and
    /// the protocol named and the kind of plugin to install, never a silent 404 at the first
    /// request that would have matched it. It names no plugin: which one provides the protocol is
    /// the deployment's choice.
    UnregisteredClaimTransport {
        /// The plane that made the claim.
        plane: &'static str,
        /// The transport protocol it claimed on.
        transport: &'static str,
    },
    /// Two planes of one kind declare one key.
    DuplicateKey {
        /// The kind they both are.
        kind: busbar_contract::plugin::Kind,
        /// The key they both declare.
        key: &'static str,
    },
}

impl std::fmt::Display for BootRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClaimOverlap(conflict) => write!(f, "{conflict}"),
            Self::CarrierAssignment(why) => f.write_str(why),
            Self::UnregisteredClaimTransport { plane, transport } => write!(
                f,
                "{}",
                busbar_kernel::diagnostics::coded::composition_transport_unprovided(
                    plane, transport
                )
            ),
            Self::DuplicateKey { kind, key } => {
                write!(f, "two {kind:?} plugins both declare the key {key:?}")
            }
        }
    }
}

impl std::error::Error for BootRefusal {}

fn core_claims() -> impl Iterator<Item = PlaneClaim> {
    busbar_core_admin::admin_codec::claims::CLAIMS
        .iter()
        .map(|claim| PlaneClaim {
            plane: busbar_core_admin::admin_codec::KEY,
            claim: *claim,
        })
}

#[must_use]
pub(crate) fn plane_claims(planes: &[LinkedClaims]) -> Vec<PlaneClaim> {
    planes
        .iter()
        .flat_map(|row| {
            let plane = (row.plane)().key();
            row.claims.iter().map(move |claim| PlaneClaim {
                plane,
                claim: *claim,
            })
        })
        .chain(core_claims())
        .collect()
}

/// The composition facts the connector's boot does not already refuse: planes declaring one key
/// twice within their kind, plane claims that overlap, and claims on a transport `served` does not
/// answer. Transport keys and claims are refused at the connector's boot (`Transports::new`), and a
/// transport naming a layer where its door opens (`wire::unlayered`).
pub(crate) fn check(
    planes: &[LinkedClaims],
    served: &dyn Fn(&str) -> bool,
) -> Result<(), BootRefusal> {
    let mut keys = HashSet::new();
    for row in planes {
        let plane = (row.plane)();
        let (kind, key) = (plane.kind(), plane.key());
        if !keys.insert((kind, key)) {
            return Err(BootRefusal::DuplicateKey { kind, key });
        }
    }
    let claims = plane_claims(planes);
    if let Some(refused) = seal_claims(&claims).refused.first() {
        return Err(BootRefusal::ClaimOverlap(Box::new(ClaimConflict {
            left: claims[refused.left].clone(),
            right: claims[refused.right].clone(),
            reason: refused.reason,
        })));
    }
    check_claim_transports(&claims, served)
}

/// Check the composition against the carrier assignment and the deployment's admitted facts.
fn check_deployment(
    planes: &[LinkedClaims],
    linked: &[crate::root::min3_framers::LinkedCarrier],
    installed: &[crate::root::min3_framers::InstalledCarrier],
    described: impl Fn(&str) -> Option<(busbar_plugin_sdk::types::KindCode, u64)>,
) -> Result<(), BootRefusal> {
    let carriers = crate::root::min3_framers::assignment(linked, installed, |identity| {
        described(identity).is_some()
    })
    .map_err(BootRefusal::CarrierAssignment)?;
    carriers
        .check(described)
        .map_err(BootRefusal::CarrierAssignment)?;
    check(planes, &|word| carriers.serves_claim(word))
}

/// Refuse an invalid composition before listeners open, using only already-admitted images.
pub(crate) fn check_or_exit(
    planes: &[LinkedClaims],
    images: &busbar_plugin_loader::instance::Images,
) {
    check_deployment(
        planes,
        crate::LINKED_CARRIERS,
        crate::INSTALLED_CARRIERS,
        |identity| images.described(identity).map(|one| (one.kind, one.facts)),
    )
    .unwrap_or_else(|refusal| {
        match refusal {
            // The deployment's installed plugins, not the build: the coded line says what to install.
            BootRefusal::UnregisteredClaimTransport { .. } => eprintln!("[error] {refusal}"),
            _ => eprintln!("busbar: the composition root did not seal: {refusal}"),
        }
        crate::root::exit::exit(2);
    });
}

fn check_claim_transports(
    claims: &[PlaneClaim],
    served: &dyn Fn(&str) -> bool,
) -> Result<(), BootRefusal> {
    match claims.iter().find(|claim| !served(claim.claim.transport)) {
        Some(claim) => Err(BootRefusal::UnregisteredClaimTransport {
            plane: claim.plane,
            transport: claim.claim.transport,
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
#[path = "tests/registry.rs"]
mod tests;
