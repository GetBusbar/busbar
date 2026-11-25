// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-MINT (ABI-MIN3-INTERFACE §14), under I_ISSUE_FOR_RESOURCE: the credential a plane asks core to issue comes
//! back as I_ISSUED in P_ISSUED, a sealed ticket carrying core's marker, good only for the named resource and
//! admitted once (ISSUE_ONCE) by the same host, on any replica.
//!
//! The MINT intent is retired; a plane stating it is refused by the loader (plugin-loader adapters/tests/
//! retired_items.rs), so these arms drive the one issuing path.

use std::sync::Arc;

use busbar_kernel::auth::native_chain::ANONYMOUS;
use busbar_kernel::auth::native_ticket::TICKET_DOOR;
use busbar_kernel::channels::SessionSignals;
use busbar_kernel::plane_driver::port_intents::{Intent, KernelIntents, Lent, Namespace, Resolver};
use busbar_kernel::plane_driver::port_services::Services;
use busbar_kernel::plane_grants::{
    GrantResolver, RequestGrants, SealedTickets, TicketDenied, Tickets, TICKET_MARKER,
};
use busbar_kernel::plugin_records::{StoreRecords, MAX_TTL_S};
use busbar_kernel::push::StorePushQueue;
use busbar_plugin_abi::fail::refused::R_DENIED;
use busbar_plugin_abi::plane::{tag, IssuedRec, ISSUE_ONCE, P_ISSUED};

use crate::k10_rig::{piece, plane, records_of, runtime, Deployment, SUBJECT};

/// The resource the plane asks a credential for, and the one every caller below is granted.
const RESOURCE: &str = "realtime:calls";
/// A resource of the same kind that no caller is granted.
const OTHER: &str = "realtime:other";

/// Grants every principal exactly `RESOURCE`.
struct Granted;

impl GrantResolver for Granted {
    fn grants(&self, _identity: &[u8], sink: &mut dyn FnMut(&str)) {
        sink(RESOURCE);
    }
}

struct NoSignals;

impl SessionSignals for NoSignals {
    fn signal(
        &self,
        _instance: u64,
        _key: &[u8],
        _subject: Option<[u8; 32]>,
        _flags: u32,
        _bytes: &[u8],
    ) -> u32 {
        0
    }
}

/// One replica's ticket store over the deployment's shared store and core's shared key.
fn tickets(deployment: &Deployment) -> SealedTickets<StoreRecords> {
    SealedTickets::new(
        StoreRecords::new(Arc::clone(&deployment.store)),
        &[7u8; 32],
        busbar_kernel::store::now,
    )
    .expect("a 32-byte host key")
}

/// The production intent host of the rig's plane instance, issuing through one replica's tickets.
fn host(deployment: &Deployment) -> KernelIntents<StoreRecords> {
    let who = plane();
    let services = Services {
        entitlements: Some(Arc::new(RequestGrants::new(Granted))),
        tickets: Some(Arc::new(tickets(deployment))),
        ..Services::default()
    };
    KernelIntents::new(
        Arc::new(StoreRecords::new(Arc::clone(&deployment.store))),
        Arc::new(StorePushQueue::new(
            Arc::clone(&deployment.store),
            Arc::new(busbar_kernel::retry::Policy::default()),
        )),
        Arc::new(NoSignals),
        Namespace {
            plugin: Arc::from(who.plugin),
            name: Arc::from(who.name),
            instance: who.instance,
            slot: who.slot,
        },
    )
    .with_services(services)
}

/// What I_ISSUED answered: (status, expires_at_s, the credential text).
type Issued = (u32, u64, String);

/// One I_ISSUE_FOR_RESOURCE answer resolved as `subject`.
fn issue(
    rt: &tokio::runtime::Runtime,
    host: &KernelIntents<StoreRecords>,
    subject: &str,
    resource: &str,
    flags: u32,
    ttl_s: u64,
    record: Option<&[u8]>,
) -> Issued {
    let mut lent = Lent::default();
    let answer = vec![Intent::Issue {
        check: 3,
        flags,
        ttl_s,
        resource: lent.put(resource.as_bytes()),
        record: record.map(|r| lent.put(r)),
    }];
    let identity = b"identity-records".as_slice();
    // A request its route's chain verified, holding its own seat at the instance's ticket desk.
    let resolver = Resolver::new(host, None)
        .with_principal(subject, identity)
        .with_own_seat(true);
    let pieces: Vec<_> = rt
        .block_on(resolver.resolve(
            &answer,
            &lent,
            &mut Default::default(),
            &mut Default::default(),
        ))
        .0
        .into_iter()
        .map(|p| crate::k10_rig::Piece {
            flags: p.flags,
            bytes: p.bytes.as_bytes().to_vec(),
        })
        .collect();
    assert_eq!(
        pieces.iter().map(|p| p.flags).collect::<Vec<_>>(),
        vec![P_ISSUED],
        "the one answer is the one P_ISSUED piece"
    );
    let issued = records_of::<IssuedRec>(piece(&pieces, P_ISSUED), tag::I_ISSUED);
    assert_eq!(issued.len(), 1);
    let (rec, text) = &issued[0];
    assert_eq!(rec.check, 3);
    (
        rec.status,
        rec.expires_at_s,
        String::from_utf8(text.clone()).expect("credential text"),
    )
}

#[test]
fn issue_results_arrive_as_a_sealed_ticket() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let host = host(&deployment);
    let (status, expires_at_s, ticket) = issue(&rt, &host, SUBJECT, RESOURCE, ISSUE_ONCE, 60, None);
    assert_eq!(status, 0);
    assert!(expires_at_s > busbar_kernel::store::now());
    assert!(
        ticket.starts_with(TICKET_MARKER),
        "core's marker, no plane prefix: {ticket}"
    );
}

#[test]
fn issue_once_is_admitted_once_on_any_replica_and_hands_the_record_back() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let host = host(&deployment);
    let (status, _, ticket) = issue(
        &rt,
        &host,
        SUBJECT,
        RESOURCE,
        ISSUE_ONCE,
        60,
        Some(b"call-record"),
    );
    assert_eq!(status, 0);
    let who = plane();
    let now = busbar_kernel::store::now();
    // The second replica, over the same store and key, admits it once: the record comes back with it.
    let replica = tickets(&deployment);
    let admitted = rt
        .block_on(replica.admit(&who, TICKET_DOOR, &ticket, now))
        .unwrap_or_else(|denied| panic!("first presentation refused: {denied:?}"));
    assert_eq!(
        admitted.record.as_ref().map(|r| r.as_slice()),
        Some(&b"call-record"[..])
    );
    // Any replica refuses the replay, the issuing one included.
    for replay in [&replica, &tickets(&deployment)] {
        assert_eq!(
            rt.block_on(replay.admit(&who, TICKET_DOOR, &ticket, now))
                .err(),
            Some(TicketDenied::Replayed)
        );
    }
}

#[test]
fn issue_ttl_is_clamped_by_core() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let host = host(&deployment);
    let before = busbar_kernel::store::now();
    let (status, expires_at_s, _) = issue(&rt, &host, SUBJECT, RESOURCE, 0, u64::MAX, None);
    let after = busbar_kernel::store::now();
    assert_eq!(status, 0);
    assert!(
        (before + MAX_TTL_S..=after + MAX_TTL_S).contains(&expires_at_s),
        "a plane's ttl never outlives core's ceiling: {expires_at_s}"
    );
}

#[test]
fn issue_is_refused_for_the_anonymous_caller() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let host = host(&deployment);
    // The resource is granted to every principal, so the refusal is the anonymity alone.
    let (status, expires_at_s, text) = issue(&rt, &host, ANONYMOUS, RESOURCE, ISSUE_ONCE, 60, None);
    assert_eq!(status, R_DENIED);
    assert_eq!(expires_at_s, 0);
    assert!(text.is_empty(), "a refusal carries no credential");
}

#[test]
fn issue_is_refused_for_a_resource_the_caller_is_not_granted() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let host = host(&deployment);
    let (status, expires_at_s, text) = issue(&rt, &host, SUBJECT, OTHER, ISSUE_ONCE, 60, None);
    assert_eq!(status, R_DENIED);
    assert_eq!(expires_at_s, 0);
    assert!(text.is_empty(), "a refusal carries no credential");
}

/// One mint asked of the instance's intent host directly, under `prefix`.
fn mint_under(
    rt: &tokio::runtime::Runtime,
    host: &KernelIntents<StoreRecords>,
    prefix: &str,
) -> Result<String, u32> {
    use busbar_kernel::plane_driver::port_intents::IntentHost;
    use busbar_kernel::plane_grants::TicketMint;
    rt.block_on(host.mint(TicketMint {
        subject: SUBJECT,
        scope: RESOURCE,
        audience: TICKET_DOOR,
        ttl_s: 60,
        once: true,
        prefix,
        record: &[],
    }))
    .map(|(ticket, _)| ticket.into())
}

/// A ticket's client-facing prefix is the minting instance's own (core-assigned: this instance declares none), never
/// one the mint names per call: a mint under a prefix the instance did not declare is refused before anything is
/// sealed, so one plane cannot mint tickets that look like another's. The control, under its own, mints.
#[test]
fn a_mint_under_a_prefix_the_instance_did_not_declare_is_refused() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let host = host(&deployment);
    for foreign in ["ek_", "other-plane_", "x"] {
        assert_eq!(
            mint_under(&rt, &host, foreign),
            Err(busbar_plugin_abi::fail::refused::R_INVALID),
            "prefix {foreign:?}"
        );
    }
    let own = mint_under(&rt, &host, "").expect("the instance's own prefix mints");
    assert!(own.starts_with(TICKET_MARKER), "{own}");
}

/// An instance with a declared prefix mints under it (asked by name, or left to core), and under no other.
#[test]
fn a_mint_takes_the_instances_declared_prefix_and_no_other() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let host = host(&deployment).with_ticket_prefix("own_");
    for asked in ["own_", ""] {
        let ticket = mint_under(&rt, &host, asked).expect("the instance's own prefix mints");
        assert!(
            ticket.starts_with(&format!("own_{TICKET_MARKER}")),
            "{asked:?}: {ticket}"
        );
    }
    assert_eq!(
        mint_under(&rt, &host, "ek_"),
        Err(busbar_plugin_abi::fail::refused::R_INVALID)
    );
}
