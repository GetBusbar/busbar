// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::caps::{Dial, Grant};
use busbar_contract::dest::{DestinationFacts, UpstreamAddress, VerifiedDestination};
use busbar_contract::ids::LaneId;

#[test]
fn verified_destination_beneath_requires_seal_and_preserves_lane_and_budget() {
    let seal = busbar_seal::KernelSeal::acquire_for_kernel();
    let grant = Grant::<Dial>::mint(&seal);
    let lane = LaneId::new("primary");
    let outer = UpstreamAddress::Socket {
        authority: "api.example.com:443",
        sni: Some("api.example.com"),
        extras: &[],
    };
    let inner = UpstreamAddress::Socket {
        authority: "198.51.100.10:443",
        sni: Some("api.example.com"),
        extras: &[],
    };

    let dest = VerifiedDestination::seal(
        &grant,
        DestinationFacts::Upstream {
            transport: "https",
            address: outer,
            lane,
        },
        "https",
        Some(42),
    );
    let beneath = dest
        .beneath(&grant, "tcp", inner)
        .expect("upstream destination re-addresses beneath");
    assert_eq!(beneath.transport(), "tcp");
    assert_eq!(beneath.lane(), Some(lane));
    assert_eq!(beneath.budget_remaining(), Some(42));
    assert_eq!(
        beneath.facts(),
        DestinationFacts::Upstream {
            transport: "tcp",
            address: inner,
            lane,
        }
    );

    let verb = VerifiedDestination::seal(
        &grant,
        DestinationFacts::KernelVerb { verb: "status" },
        "kernel",
        None,
    );
    assert!(verb.beneath(&grant, "tcp", inner).is_none());
}
