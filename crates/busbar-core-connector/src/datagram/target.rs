// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row "PATH_TARGET + egress": every far address a datagram session names is judged before a path id exists or
//! any byte is sent to it, with the connector's one destination guard under the route's egress class, the same
//! address policy every other dial meets. A refusal is `Err(PathRefusal::Denied)` and one
//! `datagram_target_denied` audit row.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use super::{DatagramAudit, PathRefusal};
use crate::conns::{StackText, IP_TEXT};
use crate::guard::{canonical, Guard};

/// The egress judge of every PATH_TARGET, over the connector's [`Guard`].
pub struct EgressTargets {
    guard: Arc<Guard>,
    class_of: Arc<dyn Fn(u32) -> u32 + Send + Sync>,
    audit: Arc<DatagramAudit>,
}

impl EgressTargets {
    /// The judge over `guard`; `class_of` answers a route's egress class; every refusal is written to `audit`.
    #[must_use]
    pub fn new(
        guard: Arc<Guard>,
        class_of: Arc<dyn Fn(u32) -> u32 + Send + Sync>,
        audit: Arc<DatagramAudit>,
    ) -> Self {
        EgressTargets {
            guard,
            class_of,
            audit,
        }
    }
}

impl EgressTargets {
    /// The verdict alone, no audit: the datagram rule (a port, one far host), then the guard's address arm as
    /// every literal dial meets it (metadata, link-local, the operator's private-range policy for the class), then
    /// the node's own front door in every class.
    fn admits(&self, route: u32, addr: SocketAddr) -> bool {
        if addr.port() == 0 || !one_far_host(addr.ip()) {
            return false;
        }
        let class = (self.class_of)(route);
        let host = StackText::<IP_TEXT>::of(&addr.ip());
        self.guard
            .judge_answer(host.as_str(), &[addr.ip()], class)
            .is_ok()
            && self.guard.not_the_node(class, addr, true).is_ok()
    }
}

/// Whether `ip` names one far host a datagram may go to: never the unspecified address, a broadcast or a
/// multicast group, whatever the operator's private-range policy (an embedded IPv4 address is read as itself).
fn one_far_host(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

impl EgressTargets {
    /// Ok = the address may become a path; Err(Denied) = never a byte to it (one audit row names the refusal).
    pub fn judge(&self, route: u32, addr: SocketAddr) -> Result<(), PathRefusal> {
        if self.admits(route, addr) {
            return Ok(());
        }
        self.audit.target_denied(route, addr);
        Err(PathRefusal::Denied)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use busbar_contract::conn::codes::EGRESS_DEFAULT;
    use busbar_kernel::audit::auditlog::AuditRowInput;

    use super::EgressTargets;
    use crate::datagram::{DatagramAudit, PathRefusal};
    use crate::guard::Guard;

    const ROUTE: u32 = 7;

    /// The audit rows the judge wrote: every `datagram_target_denied` row's route and address, in order.
    #[derive(Default)]
    struct Rows(Mutex<Vec<(u32, SocketAddr)>>);

    impl Rows {
        /// A `datagram_target_denied` row's message (`route=<route> target=<addr>`) as its route and address.
        fn push(&self, row: &AuditRowInput) {
            if row.action != "datagram_target_denied" {
                return;
            }
            let (route, target) = row.message.split_once(' ').expect("route and target");
            let route = route
                .strip_prefix("route=")
                .and_then(|r| r.parse::<u32>().ok())
                .expect("the row names the route");
            let target = target
                .strip_prefix("target=")
                .and_then(|t| t.parse::<SocketAddr>().ok())
                .expect("the row names the address");
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((route, target));
        }

        fn taken(&self) -> Vec<(u32, SocketAddr)> {
            std::mem::take(
                &mut *self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        }
    }

    /// The judge over `guard`, every route in the default egress class.
    fn judge(guard: Guard) -> (EgressTargets, Arc<Rows>) {
        let rows = Arc::new(Rows::default());
        let seen = Arc::clone(&rows);
        let audit = Arc::new(DatagramAudit::with_sink(
            Arc::from("calls"),
            Arc::new(move |row: AuditRowInput| seen.push(&row)),
        ));
        let targets = EgressTargets::new(Arc::new(guard), Arc::new(|_: u32| EGRESS_DEFAULT), audit);
        (targets, rows)
    }

    /// The operator's most open policy (`block_private_addresses` off): what is refused under it is refused
    /// by the datagram rule itself, never only by the deployment's private-range setting.
    fn open_policy() -> Guard {
        Guard {
            block_private: false,
            ..Guard::default()
        }
    }

    fn at(text: &str) -> SocketAddr {
        text.parse().expect("a socket address literal")
    }

    #[test]
    fn a_cloud_metadata_target_is_denied_and_audited() {
        let (targets, rows) = judge(Guard::default());
        let addr = at("169.254.169.254:80");
        assert_eq!(targets.judge(ROUTE, addr), Err(PathRefusal::Denied));
        assert_eq!(
            rows.taken(),
            vec![(ROUTE, addr)],
            "one audit row naming the route and address"
        );
    }

    #[test]
    fn an_unspecified_target_is_denied_under_any_policy() {
        let (targets, rows) = judge(open_policy());
        for text in ["0.0.0.0:3478", "[::]:3478"] {
            let addr = at(text);
            assert_eq!(
                targets.judge(ROUTE, addr),
                Err(PathRefusal::Denied),
                "{text}"
            );
            assert_eq!(rows.taken(), vec![(ROUTE, addr)], "{text} audited");
        }
    }

    #[test]
    fn a_broadcast_target_is_denied_under_any_policy() {
        let (targets, rows) = judge(open_policy());
        let addr = at("255.255.255.255:3478");
        assert_eq!(targets.judge(ROUTE, addr), Err(PathRefusal::Denied));
        assert_eq!(rows.taken(), vec![(ROUTE, addr)]);
    }

    #[test]
    fn a_multicast_target_is_denied_under_any_policy() {
        let (targets, rows) = judge(open_policy());
        for text in [
            "224.0.0.251:5353",
            "[ff02::1]:3478",
            "[::ffff:239.1.2.3]:3478",
        ] {
            let addr = at(text);
            assert_eq!(
                targets.judge(ROUTE, addr),
                Err(PathRefusal::Denied),
                "{text}"
            );
            assert_eq!(rows.taken(), vec![(ROUTE, addr)], "{text} audited");
        }
    }

    #[test]
    fn port_zero_is_denied_under_any_policy() {
        let (targets, rows) = judge(open_policy());
        let addr = at("93.184.216.34:0");
        assert_eq!(targets.judge(ROUTE, addr), Err(PathRefusal::Denied));
        assert_eq!(rows.taken(), vec![(ROUTE, addr)]);
    }

    #[test]
    fn an_ipv6_link_local_target_is_denied_by_default_policy() {
        let (targets, rows) = judge(Guard::default());
        let addr = at("[fe80::1]:3478");
        assert_eq!(targets.judge(ROUTE, addr), Err(PathRefusal::Denied));
        assert_eq!(rows.taken(), vec![(ROUTE, addr)]);
    }

    #[test]
    fn a_private_target_is_denied_by_default_policy() {
        let (targets, rows) = judge(Guard::default());
        let addr = at("10.0.0.5:3478");
        assert_eq!(targets.judge(ROUTE, addr), Err(PathRefusal::Denied));
        assert_eq!(rows.taken(), vec![(ROUTE, addr)]);
    }

    #[test]
    fn the_nodes_own_front_door_is_denied() {
        let guard = open_policy();
        guard.publish_own(&[8443], &["93.184.216.34".parse().expect("an address")]);
        let (targets, rows) = judge(guard);
        let addr = at("93.184.216.34:8443");
        assert_eq!(targets.judge(ROUTE, addr), Err(PathRefusal::Denied));
        assert_eq!(rows.taken(), vec![(ROUTE, addr)]);
    }

    #[test]
    fn an_address_the_guard_admits_is_ok_and_not_audited() {
        let (targets, rows) = judge(Guard::default());
        for text in ["93.184.216.34:3478", "[2606:4700:4700::1111]:19302"] {
            assert_eq!(targets.judge(ROUTE, at(text)), Ok(()), "{text}");
        }
        assert!(
            rows.taken().is_empty(),
            "an admitted target writes no audit row"
        );
    }
}
