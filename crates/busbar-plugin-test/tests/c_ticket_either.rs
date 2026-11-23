// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-TICKET-EITHER (ABI-MIN3-INTERFACE §14, §12.11 round 15): one PRINCIPAL|TICKET route takes a key or a ticket.
//!
//! W1-K8B's arms are the class rules (`busbar_kernel::auth::route_chain`): the default effective set, the
//! per-request classification ((d): a ticket-marked credential runs TICKET only, never the key chain) and (e)
//! `routes.<id>.auth` narrowing the set. The admission arms (a)-(f) run through the production ticket door
//! (`ticket_either_arms`).

use busbar_kernel::auth::route_chain::{applied_class, effective_classes};
use busbar_plugin_abi::plane::{
    AUTH_OPERATOR, AUTH_OPTIONAL, AUTH_PRINCIPAL, AUTH_PUBLIC, AUTH_TICKET,
};

const EITHER: u32 = AUTH_PRINCIPAL | AUTH_TICKET;

fn is_ticket(credential: &str) -> bool {
    credential.starts_with("ek_")
}

#[test]
fn the_default_set_and_per_request_classification() {
    assert_eq!(
        effective_classes("calls", EITHER, None),
        Ok(EITHER),
        "a mask with both defaults to both"
    );
    assert_eq!(
        effective_classes("models", AUTH_PRINCIPAL | AUTH_OPTIONAL, None),
        Ok(AUTH_PRINCIPAL)
    );
    assert_eq!(
        effective_classes("health", AUTH_PUBLIC | AUTH_OPERATOR, None),
        Ok(AUTH_PUBLIC),
        "the lowest bit"
    );
    assert_eq!(
        applied_class(EITHER, Some("sk-live-key"), is_ticket),
        AUTH_PRINCIPAL,
        "(a) a key runs the chain"
    );
    assert_eq!(
        applied_class(EITHER, Some("ek_minted"), is_ticket),
        AUTH_TICKET,
        "(b) a ticket runs TICKET"
    );
    assert_eq!(
        applied_class(EITHER, None, is_ticket),
        AUTH_PRINCIPAL,
        "no credential: PRINCIPAL refuses it"
    );
    assert_eq!(
        applied_class(AUTH_PRINCIPAL, Some("ek_expired"), is_ticket),
        AUTH_PRINCIPAL,
        "(d) a set without TICKET never classifies"
    );
}

#[test]
fn routes_auth_narrows_the_set_and_refuses_a_class_the_route_does_not_offer() {
    assert_eq!(
        effective_classes("calls", EITHER, Some(AUTH_PRINCIPAL)),
        Ok(AUTH_PRINCIPAL)
    );
    assert_eq!(
        applied_class(AUTH_PRINCIPAL, Some("ek_minted"), is_ticket),
        AUTH_PRINCIPAL,
        "(e) with `principal` a ticket goes to the key chain, which refuses it"
    );
    assert_eq!(
        effective_classes("calls", EITHER, Some(AUTH_TICKET)),
        Ok(AUTH_TICKET)
    );
    assert_eq!(
        applied_class(AUTH_TICKET, Some("sk-live-key"), is_ticket),
        AUTH_TICKET,
        "(e) with `ticket` a key is judged as a ticket, which refuses it"
    );
    assert_eq!(effective_classes("calls", EITHER, Some(EITHER)), Ok(EITHER));
    assert_eq!(
        effective_classes("models", AUTH_PRINCIPAL, Some(AUTH_PUBLIC)),
        Err("routes.models.auth names 'public', which route 'models' does not offer".to_owned())
    );
    assert_eq!(
        effective_classes(
            "models",
            AUTH_PRINCIPAL | AUTH_OPTIONAL,
            Some(AUTH_PRINCIPAL | AUTH_OPTIONAL)
        ),
        Err("routes.models.auth must be one class word or [principal, ticket]".to_owned())
    );
    assert!(effective_classes("bare", 0, None).is_err());
}

/// The store's clock (UNIX seconds); the arms pass each request's `now_s` themselves.
static CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(NOW);
const NOW: u64 = 1_800_000_000;
const PLANE: &str = "plane-streaming";
const NAME: &str = "realtime";
const INSTANCE: u64 = 7;
const RECORD: &[u8] = b"session-config\x00\xff";

fn clock() -> u64 {
    CLOCK.load(std::sync::atomic::Ordering::SeqCst)
}

fn who() -> busbar_kernel::plane_driver::port_intents::Namespace {
    busbar_kernel::plane_driver::port_intents::Namespace {
        plugin: std::sync::Arc::from(PLANE),
        name: std::sync::Arc::from(NAME),
        instance: INSTANCE,
        slot: 0,
    }
}

fn bearer(credential: &str) -> Vec<(String, Vec<u8>)> {
    vec![(
        "authorization".to_owned(),
        format!("Bearer {credential}").into_bytes(),
    )]
}

fn head(headers: &[(String, Vec<u8>)]) -> impl Iterator<Item = (&str, &[u8])> + '_ {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
}

/// C-TICKET-EITHER (a)-(f) on one PRINCIPAL|TICKET route (the reference plane's ticket route), through the
/// production ticket door: core's sealed store with the issuer bound in (`IssuerBound<SealedTickets>`), two
/// replicas over one shared store, and the request-path verifier (`NativeTicketVerifier`) the native data chain
/// runs at step 2. Every ticket refusal reaches the caller as the one 401 (the admission table's
/// `Refusal::Unverified`); the reason (`TicketRefused`, e.g. `Replayed` for IF R_REPLAYED) goes to the log only.
#[test]
fn ticket_either_arms() {
    use std::sync::Arc;

    use busbar_contract::records::VirtualKey;
    use busbar_kernel::auth::admission_table::{decide, Decision, Target, Verified};
    use busbar_kernel::auth::native_ticket::{
        IssuerBound, Issuers, NativeTicketVerifier, TicketDoor, TicketJudged, TicketRefused,
        TICKET_DOOR,
    };
    use busbar_kernel::auth::route_record::{
        CallerState, Charges, Money, RouteClass, RouteRecord, Scope, Who,
    };
    use busbar_kernel::persistence::facade::CoreStore;
    use busbar_kernel::plane_grants::{SealedTickets, TicketMint, Tickets};
    use busbar_kernel::plugin_records::StoreRecords;

    type Door = IssuerBound<SealedTickets<StoreRecords>>;

    let rt = crate::k10_rig::runtime();
    let shared: Arc<CoreStore> = rt.block_on(crate::k10_rig::store());
    let issuer = Arc::new(VirtualKey {
        id: "key-alice".into(),
        generation_hash: "g1".into(),
        name: "key-alice".into(),
        enabled: true,
        ..Default::default()
    });
    let issuers = Issuers::new();
    let standing = {
        let issuer = Arc::clone(&issuer);
        Arc::new(move |admitted: &Arc<VirtualKey>, _now: u64| {
            (admitted.id == issuer.id).then(|| Arc::clone(&issuer))
        }) as busbar_kernel::host_services::Standing
    };
    let replica = || -> Arc<Door> {
        let sealed = SealedTickets::new(
            StoreRecords::with_clock(Arc::clone(&shared), clock),
            &[7u8; 32],
            clock,
        )
        .expect("a 32-byte host key");
        Arc::new(IssuerBound::new(
            sealed,
            Arc::clone(&issuers),
            Arc::clone(&standing),
            clock,
        ))
    };
    let (door_a, door_b) = (replica(), replica());
    let verifier = |door: &Arc<Door>| {
        NativeTicketVerifier::new(Arc::clone(door) as Arc<TicketDoor>, who(), TICKET_DOOR)
    };
    let (replica_a, replica_b) = (verifier(&door_a), verifier(&door_b));
    let mint = |ttl_s: u64| -> String {
        let _serving = issuers.enter(INSTANCE, "alice", &issuer);
        let plane = who();
        let (ticket, _) = rt
            .block_on(door_a.mint(
                &plane.caller(),
                TicketMint {
                    subject: "alice",
                    scope: "realtime",
                    audience: TICKET_DOOR,
                    ttl_s,
                    once: true,
                    prefix: "ek_",
                    record: RECORD,
                },
            ))
            .expect("a served principal mints");
        ticket.into()
    };
    // The reference plane's ticket route record (busbar-kernel auth/reference_plane.rs, test-only there).
    let either = RouteRecord {
        class: RouteClass::Data,
        who: Who::PRINCIPAL.with(Who::TICKET),
        cred_header: None,
        challenge: None,
        scope: Scope::none(),
        scope_stated: true,
        money: Money::Unit,
        charges: Charges::Every,
        caller_state: CallerState::Shared,
    };
    assert!(
        either.who.has(Who::PRINCIPAL) && either.who.has(Who::TICKET),
        "the route under test offers both classes"
    );
    let refused = |judged: &TicketJudged, record: &RouteRecord| -> TicketRefused {
        let facts = judged.facts(record, false);
        assert!(
            matches!(
                decide(Target::Route(record), &facts),
                Decision::Refuse {
                    verified: false,
                    ..
                }
            ),
            "a refused ticket never reaches the plane: {judged:?}"
        );
        match judged {
            TicketJudged::Refused(reason) => *reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    };

    // (a) A key on the PRINCIPAL|TICKET route is no ticket: step 2 leaves it to the route's chain, which
    // admits it as PRINCIPAL; no ticket is spent and no ticket_record exists for it.
    let key = bearer("sk-live-0123456789abcdef");
    let judged = rt.block_on(replica_a.verify(&either, head(&key), NOW + 1));
    assert!(matches!(judged, TicketJudged::NoTicket), "(a) {judged:?}");
    assert_eq!(
        judged.facts(&either, true).verified,
        None,
        "(a) the key is judged by the chain"
    );

    // (b) A minted ticket is admitted as TICKET with the minted record byte for byte.
    let ticket = mint(60);
    assert!(ticket.starts_with("ek_"));
    let judged = rt.block_on(replica_a.verify(&either, head(&bearer(&ticket)), NOW + 1));
    assert_eq!(
        judged.facts(&either, false).verified,
        Some(Verified::Ticket)
    );
    let TicketJudged::Admitted(admitted) = &judged else {
        panic!("(b) a live ticket is admitted: {judged:?}")
    };
    assert_eq!(admitted.identity().subject(), "alice");
    assert_eq!(
        admitted.ticket_record(),
        RECORD,
        "(b) ticket_record is the minted record"
    );

    // (c) The same ticket again, on the same replica and on a second one sharing the store: replayed.
    let again = rt.block_on(replica_a.verify(&either, head(&bearer(&ticket)), NOW + 2));
    assert_eq!(refused(&again, &either), TicketRefused::Replayed, "(c)");
    let elsewhere = rt.block_on(replica_b.verify(&either, head(&bearer(&ticket)), NOW + 2));
    assert_eq!(
        refused(&elsewhere, &either),
        TicketRefused::Replayed,
        "(c) second replica"
    );

    // (d) An expired ticket is refused as expired and is never tried as a key (the chain never sees it).
    let short = mint(30);
    let expired = rt.block_on(replica_a.verify(&either, head(&bearer(&short)), NOW + 31));
    assert_eq!(refused(&expired, &either), TicketRefused::Expired, "(d)");

    // (e) routes.<id>.auth narrows the set: `principal` refuses a ticket (unspent), `ticket` refuses a key.
    let principal_only = RouteRecord {
        who: Who::PRINCIPAL,
        ..either.clone()
    };
    let unspent = mint(60);
    let judged = rt.block_on(replica_a.verify(&principal_only, head(&bearer(&unspent)), NOW + 1));
    assert_eq!(
        refused(&judged, &principal_only),
        TicketRefused::RouteTakesNoTicket,
        "(e) principal"
    );
    let ticket_only = RouteRecord {
        who: Who::TICKET,
        ..either.clone()
    };
    let judged = rt.block_on(replica_a.verify(&ticket_only, head(&key), NOW + 1));
    assert!(matches!(judged, TicketJudged::NoTicket));
    assert_eq!(
        judged.facts(&ticket_only, true).verified,
        Some(Verified::Denied),
        "(e) ticket: a key is not verified"
    );
    assert!(matches!(
        decide(
            Target::Route(&ticket_only),
            &judged.facts(&ticket_only, true)
        ),
        Decision::Refuse { .. }
    ));
    let spent_later = rt.block_on(replica_a.verify(&either, head(&bearer(&unspent)), NOW + 2));
    assert!(
        matches!(spent_later, TicketJudged::Admitted(_)),
        "(e) the ticket the principal route refused was not spent"
    );

    // (f) Two concurrent presentations of one MINT_ONCE ticket, one per replica: exactly one is admitted.
    let once = mint(60);
    let presented = bearer(&once);
    let (left, right) = rt.block_on(async {
        tokio::join!(
            replica_a.verify(&either, head(&presented), NOW + 1),
            replica_b.verify(&either, head(&presented), NOW + 1),
        )
    });
    let admitted = [&left, &right]
        .iter()
        .filter(|judged| matches!(judged, TicketJudged::Admitted(_)))
        .count();
    assert_eq!(admitted, 1, "(f) exactly one of {left:?} / {right:?}");
    for judged in [&left, &right] {
        if let TicketJudged::Refused(reason) = judged {
            assert_eq!(
                *reason,
                TicketRefused::Replayed,
                "(f) the loser is replayed"
            );
        }
    }
}
