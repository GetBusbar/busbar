// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The datagram carrier at boot (D-MEDIA-GENERIC-PATH, seam r-boot): a seat's `Services.media` exists only
//! when the build's datagram carrier is an admitted datagram transport, the crypto states datagram TLS, the
//! plane's route declares D_ROUTE_MEDIA and that route has `routes.<id>.media.listen`. Each missing input
//! leaves it `None`, and the carrier's refusals are rows of the audit chain.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use busbar_core_connector::datagram::carrier::MediaListeners as _;
use busbar_core_connector::datagram::{
    DatagramAudit, HostCertificate, PathSecurity, PeerDigest, SecureRole,
};
use busbar_core_connector::guard::Guard;
use busbar_kernel::audit::auditlog::{AuditRowInput, AUDIT_ACTIONS};
use busbar_plugin_abi::transport::{FB_CLIENT, FB_DATAGRAM};

use super::{ChainAudit, MediaBoot, RouteListeners};
use crate::root::min3_boot::transports::tests::with_facts;

/// A host certificate that never secures a path: what the boot decision needs of one.
struct Cert;

impl HostCertificate for Cert {
    fn fingerprint_text(&self) -> &str {
        "sha-256 00"
    }

    fn secure(
        &self,
        _: SecureRole,
        _: PeerDigest,
        _: Instant,
    ) -> Result<Box<dyn PathSecurity>, &'static str> {
        Err("not in this test")
    }
}

fn minted() -> Result<Arc<dyn HostCertificate>, &'static str> {
    Ok(Arc::new(Cert))
}

fn no_dtls() -> Result<Arc<dyn HostCertificate>, &'static str> {
    Err("the linked crypto states no datagram TLS")
}

const PLANE: &str = "calls";
const ROUTE: u32 = 2;

fn listens(rows: &[(&str, u32, &str)]) -> BTreeMap<(Box<str>, u32), IpAddr> {
    rows.iter()
        .map(|(plane, route, ip)| ((Box::from(*plane), *route), ip.parse().unwrap()))
        .collect()
}

fn one_listen() -> BTreeMap<(Box<str>, u32), IpAddr> {
    listens(&[(PLANE, ROUTE, "127.0.0.1")])
}

#[test]
fn a_datagram_transport_a_declared_route_and_its_listen_address_build_the_seats_rendezvous() {
    let datagram = with_facts("datagram-image", FB_DATAGRAM);
    let boot = MediaBoot::of(Some(&datagram), minted, Guard::default(), &one_listen())
        .expect("every generation-wide input is present");
    assert!(boot.rendezvous(PLANE, |route| route == ROUTE).is_some());
}

#[test]
fn a_route_that_declares_no_media_sessions_gets_no_rendezvous() {
    let datagram = with_facts("datagram-image", FB_DATAGRAM);
    let boot = MediaBoot::of(Some(&datagram), minted, Guard::default(), &one_listen())
        .expect("every generation-wide input is present");
    assert!(boot.rendezvous(PLANE, |_| false).is_none());
    // A declaration on another route than the configured one is no media route either.
    assert!(boot.rendezvous(PLANE, |route| route == ROUTE + 1).is_none());
}

#[test]
fn a_declared_route_without_a_listen_address_gets_no_rendezvous() {
    let datagram = with_facts("datagram-image", FB_DATAGRAM);
    assert!(
        MediaBoot::of(Some(&datagram), minted, Guard::default(), &BTreeMap::new()).is_none(),
        "no route of any plane has a media listen address"
    );
    let boot = MediaBoot::of(Some(&datagram), minted, Guard::default(), &one_listen())
        .expect("one plane has one");
    assert!(
        boot.rendezvous("other-plane", |route| route == ROUTE)
            .is_none(),
        "another plane's address is never this plane's"
    );
}

#[test]
fn a_crypto_without_datagram_tls_leaves_no_rendezvous() {
    let datagram = with_facts("datagram-image", FB_DATAGRAM);
    assert!(MediaBoot::of(Some(&datagram), no_dtls, Guard::default(), &one_listen()).is_none());
}

#[test]
fn only_an_admitted_datagram_transport_carries_media_sessions() {
    assert!(MediaBoot::of(None, minted, Guard::default(), &one_listen()).is_none());
    let stream = with_facts("stream-image", FB_CLIENT);
    assert!(MediaBoot::of(Some(&stream), minted, Guard::default(), &one_listen()).is_none());
}

#[test]
fn a_seat_binds_only_its_declared_routes_addresses() {
    let listeners = RouteListeners::of(
        PLANE,
        &listens(&[
            (PLANE, ROUTE, "127.0.0.1"),
            (PLANE, 3, "::1"),
            ("other-plane", 4, "10.0.0.1"),
        ]),
        |route| route == ROUTE || route == 4,
    );
    assert_eq!(listeners.bind_ip(ROUTE), Some("127.0.0.1".parse().unwrap()));
    assert_eq!(listeners.bind_ip(3), None, "configured but not declared");
    assert_eq!(listeners.bind_ip(4), None, "another plane's route");
    assert!(!listeners.is_empty());
    assert!(RouteListeners::of(PLANE, &BTreeMap::new(), |_| true).is_empty());
}

#[test]
fn the_carriers_refusals_are_rows_of_the_audit_chain() {
    let rows: Arc<Mutex<Vec<AuditRowInput>>> = Arc::default();
    let seen = Arc::clone(&rows);
    let audit = ChainAudit::with_sink(
        Arc::from(PLANE),
        Arc::new(move |row| {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(row)
        }),
    );
    let far: SocketAddr = "192.0.2.7:3478".parse().unwrap();
    audit.target_denied(ROUTE, far);
    audit.fingerprint_mismatch(ROUTE);
    audit.session_ended(ROUTE, "liveness");
    let rows = rows.lock().unwrap_or_else(PoisonError::into_inner);
    let actions: Vec<&str> = rows.iter().map(|row| row.action.as_str()).collect();
    assert_eq!(
        actions,
        [
            "datagram_target_denied",
            "dtls_fingerprint_mismatch",
            "datagram_session_ended"
        ]
    );
    for row in rows.iter() {
        assert!(
            AUDIT_ACTIONS.contains(&row.action.as_str()),
            "{} is catalogued",
            row.action
        );
        assert_eq!(row.resource, format!("plane:{PLANE}"));
        assert_eq!(row.kind.as_deref(), Some("plane"));
        assert_eq!(row.instance.as_deref(), Some(PLANE));
        assert!(row.message.contains("route=2"), "{}", row.message);
    }
    assert!(
        rows[0].message.contains("192.0.2.7:3478"),
        "{}",
        rows[0].message
    );
    assert!(
        rows[2].message.contains("reason=liveness"),
        "{}",
        rows[2].message
    );
}
