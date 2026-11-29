// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A media session is a unit of its route like any other (pm GENERIC-UNITS; D-ANON-MINT-NO-DIAL): the unit that
//! holds a bridge stays in flight (its `concurrent` slot) until the bridge closes and is settled then, live for its
//! money meanwhile; the plane's session ceiling closes the leg and ends the unit with its reason; every end is
//! audited `media_session_closed` (route, reason, whole seconds, no description content); and a caller that is not
//! a verified principal never reaches the carrier. One whole session over a scripted plane, a fake carrier whose
//! leg the test closes, and books that hold a real concurrency gauge's lease until the unit settles.
//!
//! The plane declares route [`ROUTE`] a media route through the route gate (row k1: `Calls::route_media`, and the
//! host's generation declaration `IntentHost::route_media` the resolver re-checks) as the call shape
//! [`CALL`] (one accept, its mirrored remote leg), so every test runs on a declared route and only the rule
//! under test refuses.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::plane::{FROM_CORE, P_ERROR, P_RENDEZVOUS, P_RV_FAILED, RV_ACCEPT};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use super::PortCarrier;
use crate::channels::signals::SignalRegistry;
use crate::channels::{Attachment, ChannelReq, UpstreamChannels};
use crate::media::{Carried, DatagramCarrier, DatagramLeg, Lines, Rendezvous};
use crate::plane_driver::port_channels::Held;
use crate::plane_driver::port_intents::{
    IntentHost, Looked, Namespace, RendezvousAnswer, Resolver, WorkOutcome,
};
use crate::plane_driver::port_money::AuditRow;
use crate::plane_driver::port_serve::{run_session, Books, Drive, Ran};
use crate::plane_driver::port_services::MediaHeld;
use crate::plane_driver::port_session::{finish, Calls, Effects, MediaRule, SessionError};
use crate::plane_driver::usage::{Ending, SessionUsage};
use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
use crate::refusal::CoreRefusals;
use crate::slice::{group_lease, BucketId, ConcurrencyGauge};
use crate::upstreams::{UpstreamDef, Upstreams};

/// The media route.
const ROUTE: u32 = 7;
/// The client exchange the caller's offer is accepted on.
const EXCHANGE: u32 = 4;
/// The caller's offer: description content no audit row may carry.
const OFFER: &str = "v=0 caller-description-secret";
/// The media declaration (D_ROUTE_MEDIA) of [`ROUTE`]: one accept and its mirrored remote leg.
const CALL: busbar_ports::plane::RouteMedia = busbar_ports::plane::RouteMedia {
    accepts: 1,
    flags: busbar_plugin_sdk::plane::MS_REMOTE | busbar_plugin_sdk::plane::MS_MIRROR_ONLY,
};

/// The leg the fake carrier hands out: the test hangs it up (`gone`), core closes it (`close`).
struct LegState {
    gone: tokio::sync::Notify,
    closed_by_core: AtomicBool,
}

struct Leg(Arc<LegState>);

impl DatagramLeg for Leg {
    fn settled(&self) -> BoxFut<'_, Result<Lines, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn answer<'a>(&'a self, _: &'a str) -> BoxFut<'a, Result<Lines, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn close(&self) {
        self.0.closed_by_core.store(true, Ordering::SeqCst);
        self.0.gone.notify_one();
    }
    fn closed(&self) -> BoxFut<'_, ()> {
        Box::pin(self.0.gone.notified())
    }
}

/// How often the carrier was reached.
#[derive(Default)]
struct Counts {
    accepts: AtomicUsize,
    dials: AtomicUsize,
}

struct Carrier {
    counts: Arc<Counts>,
    leg: Arc<LegState>,
}

impl DatagramCarrier for Carrier {
    fn accept<'a>(&'a self, _: u32, _: &'a str) -> BoxFut<'a, Result<Carried, RecordsDenied>> {
        self.counts.accepts.fetch_add(1, Ordering::SeqCst);
        let leg: Box<dyn DatagramLeg> = Box::new(Leg(Arc::clone(&self.leg)));
        Box::pin(std::future::ready(Ok(("local-answer".into(), leg))))
    }
    fn dial<'a>(&'a self, _: u32, _: &'a [u8]) -> BoxFut<'a, Result<Carried, RecordsDenied>> {
        self.counts.dials.fetch_add(1, Ordering::SeqCst);
        let leg: Box<dyn DatagramLeg> = Box::new(Leg(Arc::clone(&self.leg)));
        Box::pin(std::future::ready(Ok(("local-offer".into(), leg))))
    }
}

/// The intents' host: RENDEZVOUS over core's [`Rendezvous`] in front of the fake carrier, as `KernelIntents` does.
struct Host {
    media: Rendezvous<Carrier>,
}

impl IntentHost for Host {
    fn lookup<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u32,
        _: &'a [u8],
        _: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn store<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u64,
        _: &'a [u8],
        _: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn commit<'a>(
        &'a self,
        _: Scope,
        _: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(std::future::ready(Ok(CommitOutcome::Applied)))
    }
    fn work<'a>(
        &'a self,
        _: &'a crate::plane_driver::port_intents::WorkIntent<'a>,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(std::future::ready(WorkOutcome::unsupported()))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
    // The generation's declaration the resolver re-checks before the carrier (row k1).
    fn route_media(&self, route: u32) -> Option<busbar_ports::plane::RouteMedia> {
        (route == ROUTE).then_some(CALL)
    }
    fn rendezvous_accept<'a>(
        &'a self,
        route: u32,
        offer: &'a str,
    ) -> BoxFut<'a, Result<RendezvousAnswer, RecordsDenied>> {
        Box::pin(async move {
            let (local, bridge) = self.media.accept(route, offer).await?;
            Ok((local, Box::new(MediaHeld::new(bridge)) as Box<dyn Held>))
        })
    }
}

/// The plane: its request states the caller's offer (RV_ACCEPT on [`EXCHANGE`]); core's local description is
/// answered 201 with it, a refused offer 403, and the media session's end (`P_ERROR` on the exchange) FINISHes.
struct Plane {
    ceiling: u64,
    log: Mutex<Vec<(u32, u32, u32)>>,
}

struct Live;

fn nope() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Plane {
    type Session = Live;

    fn session_ceiling_secs(&self) -> u64 {
        self.ceiling
    }

    // Row k1's session gate: the route declares media sessions, so its RENDEZVOUS is driven.
    fn route_media(&self, route: u32) -> MediaRule {
        if route == ROUTE {
            MediaRule::Declared(CALL)
        } else {
            MediaRule::Closed
        }
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        sink(PlaneOut::Rendezvous {
            exchange: EXCHANGE,
            flags: RV_ACCEPT,
            description: OFFER,
        });
        Ok(Live)
    }

    fn piece(
        &self,
        _: &mut Live,
        from: u32,
        exchange: u32,
        flags: u32,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.log.lock().unwrap().push((from, exchange, flags));
        if flags & P_RENDEZVOUS != 0 {
            sink(PlaneOut::Respond { status: 201 });
            sink(PlaneOut::Body(b"local-answer"));
            sink(PlaneOut::End);
        } else if flags & P_RV_FAILED != 0 {
            sink(PlaneOut::Respond { status: 403 });
            sink(PlaneOut::End);
        } else if flags & P_ERROR != 0 {
            sink(PlaneOut::Finish);
        }
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut Live,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }

    fn end(&self, _: Live, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Ok(())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(nope())
    }

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<Live, PortError> {
        Err(nope())
    }

    fn upstream(
        &self,
        _: &mut Live,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(nope())
    }
}

struct Quiet;

impl Effects for Quiet {
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// The unit's books: the group's one `concurrent` slot is the unit's until it settles (SESSION-SLOT-ORDER, as
/// the governor's grant is freed at the unit's settlement), whether it was marked live, and its audit rows.
#[derive(Default)]
struct Slot {
    lease: Option<(Arc<ConcurrencyGauge>, BucketId)>,
    live: AtomicBool,
    settled: AtomicBool,
    rows: Mutex<Vec<String>>,
}

impl Books for Slot {
    fn ended(&self, _: Ending, _: &SessionUsage) {
        if !self.settled.swap(true, Ordering::SeqCst) {
            if let Some((gauge, bucket)) = &self.lease {
                gauge.release(bucket);
            }
        }
    }
    fn audit(&self, row: &AuditRow) {
        self.rows
            .lock()
            .unwrap()
            .push(format!("{} {}", row.action, row.resource));
    }
    fn live(&self) {
        self.live.store(true, Ordering::SeqCst);
    }
}

impl Slot {
    fn rows(&self) -> Vec<String> {
        self.rows.lock().unwrap().clone()
    }
}

struct NoChannels;

impl UpstreamChannels for NoChannels {
    fn attach<'a>(
        &'a self,
        _: &'a Caller<'_>,
        _: &'a UpstreamDef,
        _: ChannelReq<'a>,
    ) -> BoxFut<'a, Result<Attachment, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
}

struct NoUpstreams;

impl Upstreams for NoUpstreams {
    fn get(&self, _: &str) -> Option<Arc<UpstreamDef>> {
        None
    }
}

struct Rig {
    counts: Arc<Counts>,
    leg: Arc<LegState>,
    host: Host,
    plane: Plane,
    carrier: PortCarrier,
}

impl Rig {
    /// A rig whose plane states `ceiling` seconds (`0` = none).
    fn new(ceiling: u64) -> Self {
        let counts = Arc::new(Counts::default());
        let leg = Arc::new(LegState {
            gone: tokio::sync::Notify::new(),
            closed_by_core: AtomicBool::new(false),
        });
        let host = Host {
            media: Rendezvous::new(Carrier {
                counts: Arc::clone(&counts),
                leg: Arc::clone(&leg),
            }),
        };
        let carrier = PortCarrier::new(
            Arc::new(NoChannels),
            Arc::new(NoUpstreams),
            SignalRegistry::new(),
            Namespace {
                plugin: "plane-x".into(),
                name: "x".into(),
                instance: 7,
                slot: 0,
            },
            Arc::new(|| 0),
        );
        Rig {
            counts,
            leg,
            host,
            plane: Plane {
                ceiling,
                log: Mutex::new(Vec::new()),
            },
            carrier,
        }
    }

    /// One whole session on [`ROUTE`], served as `principal` (`None` = no verified principal).
    /// The resolver writes its media rows on the session's books, as the port driver's does.
    async fn run(&self, books: &Slot, principal: Option<&str>) -> Result<Ran, SessionError> {
        let session = self.carrier.session();
        let resolver = Resolver::new(&self.host, None)
            .with_route(ROUTE)
            .with_books(books);
        let resolver = match principal {
            Some(subject) => resolver.with_principal(subject, &[]),
            None => resolver,
        };
        let refusals = CoreRefusals::new();
        let req = PlaneIn {
            route: ROUTE,
            flags: 0,
            auth: 1,
            method: "POST",
            path: "/calls",
            query: "",
            headers: &[],
            identity: &[],
            request_id: 1,
            carrier: 0,
            work: "",
            ticket_record: &[],
        };
        let drive: Drive<'_> = Drive {
            resolver: &resolver,
            members: None,
            send: None,
            protocol: "x",
            refusals: &refusals,
            effects: &Quiet,
            books,
            carrier: Some(&session),
        };
        Box::pin(run_session(&self.plane, &req, OFFER.as_bytes(), drive)).await
    }

    fn pieces(&self) -> Vec<(u32, u32, u32)> {
        self.plane.log.lock().unwrap().clone()
    }
}

/// Lets the session run as far as it can before the test looks (it waits on the leg once it holds the bridge).
async fn until_accepted(rig: &Rig) {
    for _ in 0..10_000 {
        if rig.counts.accepts.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        rig.counts.accepts.load(Ordering::SeqCst),
        1,
        "the caller's offer was accepted"
    );
    for _ in 0..256 {
        tokio::task::yield_now().await;
    }
}

/// MONEY: with `concurrent: 1`, a unit holding a media session keeps the group's one slot while it holds its
/// bridge (the HTTP answer has gone out): a second unit is refused then, and admitted only once the bridge closed
/// and the first unit settled. Meanwhile the first unit is live, so a running checkpoint that dries a hard budget
/// cuts it (SESSION-BUDGET-CUT), as it cuts any live session.
#[test]
fn a_media_unit_holds_its_concurrent_slot_until_its_bridge_closes_and_is_live_meanwhile() {
    let gauge = Arc::new(ConcurrencyGauge::new());
    let bucket = group_lease("media-group");
    let rig = Rig::new(0);
    gauge
        .acquire(&bucket, 1)
        .expect("the first unit is admitted");
    let books = Slot {
        lease: Some((Arc::clone(&gauge), bucket)),
        ..Slot::default()
    };
    finish(async {
        let session = rig.run(&books, Some("alice"));
        let probe = async {
            until_accepted(&rig).await;
            assert!(
                rig.pieces()
                    .iter()
                    .any(|&(from, exchange, flags)| from == FROM_CORE
                        && exchange == EXCHANGE
                        && flags & P_RENDEZVOUS != 0),
                "the plane was handed core's local description: the answer went out"
            );
            assert!(
                !books.settled.load(Ordering::SeqCst),
                "the unit is still in flight while it holds its bridge"
            );
            assert!(
                gauge.acquire(&bucket, 1).is_err(),
                "a second unit is refused while the first holds its bridge"
            );
            assert!(
                books.live.load(Ordering::SeqCst),
                "the held media unit is live: a dry budget cuts it"
            );
            // The far end hangs up.
            rig.leg.gone.notify_one();
        };
        let (ran, ()) = tokio::join!(session, probe);
        ran.expect("the session ends once its bridge closed");
    });
    assert!(
        books.settled.load(Ordering::SeqCst),
        "settled at the bridge's close"
    );
    assert!(
        gauge.acquire(&bucket, 1).is_ok(),
        "the second unit is admitted once the first bridge closed"
    );
}

/// The plane's session ceiling (D_SESSION_CEILING_S) bounds a held media session: at it core closes the leg
/// (`DatagramLeg::close`), the unit ends and settles, and its end is audited with the reason `ceiling`.
#[test]
fn the_plane_ceiling_closes_the_leg_and_ends_the_unit_with_its_reason() {
    let rig = Rig::new(1);
    let books = Slot::default();
    let ran = finish(async {
        tokio::time::timeout(
            Duration::from_secs(10),
            Box::pin(rig.run(&books, Some("alice"))),
        )
        .await
    });
    ran.expect("the ceiling ended the held media session")
        .expect("a session the ceiling ended ends well");
    assert!(
        rig.leg.closed_by_core.load(Ordering::SeqCst),
        "core closed the leg at the ceiling"
    );
    assert!(books.settled.load(Ordering::SeqCst), "the unit settled");
    let rows = books.rows();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        rows[0], "media_session_opened route=7 exchange=4",
        "{rows:?}"
    );
    assert!(
        rows[1].starts_with("media_session_closed route=7 reason=ceiling duration_s="),
        "{rows:?}"
    );
}

/// Every media session's end is one `media_session_closed` row on the unit's audit chain: its route, why it
/// ended and how long it lasted in whole seconds, and nothing of either description.
#[test]
fn the_closed_audit_row_carries_route_reason_and_duration_and_no_description() {
    let rig = Rig::new(0);
    let books = Slot::default();
    // The far end hangs up as soon as the session waits on it.
    rig.leg.gone.notify_one();
    let ran = finish(async {
        tokio::time::timeout(
            Duration::from_secs(10),
            Box::pin(rig.run(&books, Some("alice"))),
        )
        .await
    });
    ran.expect("the session ends with its bridge")
        .expect("a hung-up session ends well");
    assert_eq!(
        books.rows(),
        [
            "media_session_opened route=7 exchange=4",
            "media_session_closed route=7 reason=closed duration_s=0"
        ]
    );
    assert!(books
        .rows()
        .iter()
        .all(|row| !row.contains("caller-description") && !row.contains("local-answer")));
}

/// D-ANON-MINT-NO-DIAL at kernel level: a session whose caller is the anonymous principal (an open chain's), or
/// that has no verified principal at all, never reaches the carrier: no accept and no dial, even on a route that
/// takes media sessions. Its offer is refused (`P_RV_FAILED`) and nothing is held. The dial seam asks the same
/// question of the resolver ([`Resolver::media_caller`]) before `Rendezvous::dial`.
#[test]
fn an_anonymous_caller_never_reaches_the_carrier() {
    for principal in [Some(crate::auth::native_chain::ANONYMOUS), None] {
        let rig = Rig::new(0);
        let books = Slot::default();
        let ran = finish(async {
            tokio::time::timeout(Duration::from_secs(5), Box::pin(rig.run(&books, principal))).await
        });
        assert_eq!(
            rig.counts.accepts.load(Ordering::SeqCst),
            0,
            "{principal:?}: never accepted"
        );
        assert_eq!(
            rig.counts.dials.load(Ordering::SeqCst),
            0,
            "{principal:?}: never dialled"
        );
        assert!(
            rig.pieces()
                .iter()
                .any(|&(from, exchange, flags)| from == FROM_CORE
                    && exchange == EXCHANGE
                    && flags & P_RV_FAILED != 0),
            "{principal:?}: the offer is refused"
        );
        assert_eq!(
            books.rows(),
            ["media_session_refused route=7 why=the caller is not a verified principal"],
            "{principal:?}: the refusal is on the audit chain, and nothing opened or closed"
        );
        assert!(ran.is_ok(), "{principal:?}: nothing was held");
    }
    let rig = Rig::new(0);
    let anonymous =
        Resolver::new(&rig.host, None).with_principal(crate::auth::native_chain::ANONYMOUS, &[]);
    assert!(!anonymous.media_caller());
    assert!(!Resolver::new(&rig.host, None).media_caller());
    assert!(Resolver::new(&rig.host, None)
        .with_principal("alice", &[])
        .media_caller());
}

/// The production books' audit chain, split by how a row reaches it: `now` = written to the chain as it is
/// stated ([`crate::plane_driver::AuditSink::record`]), `kept` = kept in the unit's custody until the unit
/// retires ([`crate::plane_driver::AuditSink::record_unit`], PERF-1-AUDIT C.2).
#[derive(Default)]
struct Chain {
    now: Mutex<Vec<String>>,
    kept: Mutex<Vec<String>>,
}

impl crate::plane_driver::AuditSink for Chain {
    fn record(&self, action: &str, resource: &str, _: &'static str, _: &str) {
        self.now
            .lock()
            .unwrap()
            .push(format!("{action} {resource}"));
    }

    fn record_unit(&self, _: busbar_contract::UnitKey, row: crate::audit::auditlog::UnitAuditRow) {
        self.kept
            .lock()
            .unwrap()
            .push(format!("{} {}", row.action(), row.resource()));
    }
}

/// A unit's money that asks nothing of a budget.
struct NoMoney;

impl crate::plane_driver::cancel::MoneySeam for NoMoney {
    fn checkpoint(
        &self,
        _: &crate::teller::UnitCtx,
        _: &[busbar_contract::measurement::UnitCount],
    ) -> crate::plane_driver::cancel::Checkpoint {
        crate::plane_driver::cancel::Checkpoint::Continue
    }
    fn cancelled(&self, _: &crate::teller::UnitCtx, _: &crate::plane_driver::cancel::CancelBill) {}
    fn abandoned(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
}

/// 2A-sec (REALTIME-AUDIT): a media session's open is on the audit chain while its call is live. On the
/// production books of a billed unit ([`crate::plane_driver::port_serve::UnitBooks`] over
/// [`crate::plane_driver::port_money::PortMoney`]), `media_session_opened` is written to the chain when the
/// session opens, not kept in the unit's custody until the unit retires (PERF-1-AUDIT C.2 keeps a unit's other
/// rows there): a held call outlives its request by minutes or hours, and the operator reads its open while it
/// lasts (`GET /audit?action=media_session_opened`, e2e_realtime_media).
#[test]
fn a_held_media_units_open_row_is_on_the_chain_while_its_call_is_live() {
    let rig = Rig::new(0);
    let chain = Arc::new(Chain::default());
    let money = crate::plane_driver::port_money::PortMoney::new(
        Arc::new(NoMoney),
        Arc::from(Vec::<String>::new()),
        Arc::clone(&chain) as Arc<dyn crate::plane_driver::AuditSink>,
    );
    let ctx = crate::teller::UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: busbar_contract::UnitKey::new(11),
        origin: busbar_contract::caps::OriginKind::Client,
        session: None,
        generation: crate::registry::Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    };
    let books = crate::plane_driver::port_serve::UnitBooks::new(&money, &ctx, Some("alice"));
    finish(async {
        let session = async {
            let session = rig.carrier.session();
            let resolver = Resolver::new(&rig.host, None)
                .with_route(ROUTE)
                .with_books(&books)
                .with_principal("alice", &[]);
            let refusals = CoreRefusals::new();
            let req = PlaneIn {
                route: ROUTE,
                flags: 0,
                auth: 1,
                method: "POST",
                path: "/calls",
                query: "",
                headers: &[],
                identity: &[],
                request_id: 1,
                carrier: 0,
                work: "",
                ticket_record: &[],
            };
            let drive: Drive<'_> = Drive {
                resolver: &resolver,
                members: None,
                send: None,
                protocol: "x",
                refusals: &refusals,
                effects: &Quiet,
                books: &books,
                carrier: Some(&session),
            };
            Box::pin(run_session(&rig.plane, &req, OFFER.as_bytes(), drive)).await
        };
        let probe = async {
            until_accepted(&rig).await;
            let now = chain.now.lock().unwrap().clone();
            let kept = chain.kept.lock().unwrap().clone();
            assert_eq!(
                now,
                ["media_session_opened route=7 exchange=4"],
                "the live call's open is on the chain (kept until the unit retires: {kept:?})"
            );
            assert!(
                !kept
                    .iter()
                    .any(|row| row.starts_with("media_session_opened")),
                "the open is not kept back until the unit retires: {kept:?}"
            );
            // The far end hangs up.
            rig.leg.gone.notify_one();
        };
        let (ran, ()) = tokio::join!(session, probe);
        ran.expect("the session ends once its bridge closed");
    });
}
