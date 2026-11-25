// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

mod harness;

mod attempt_span_tests;
mod deadline_tests;
mod exhaustion_tests;
mod pick_order_tests;
mod probe_tests;
mod relay_tests;
mod seat_pool_tests;
mod walk_tests;
mod zero_copy_tests;

use foldhash::HashMap;
use std::sync::{Arc, Mutex};

use busbar_contract::caps::{Pass, Route};
use busbar_contract::conn::{InstanceId, NeedId};

use busbar_kernel_egress::member_set::{Member, MemberSet};
use busbar_kernel_egress::ports::{DestinationId, MemberPermits};
use busbar_kernel_egress::select::{RequestCtx, WeightedFloor};
use busbar_kernel_egress::walk::{Parked, Shape, Step, Taken, Waited, Walk, WalkPorts};
use busbar_kernel_egress::wire::Shed;

use crate::plane_driver::walk_telemetry::WalkTelemetry;
use crate::plane_driver::{
    Egress, EgressFarEnd, FarEnd, FarPiece, MemberRoute, OutboundRequest, Pick, ResponseKeep,
    UnitRoute, DEFAULT_ERROR_BODY_MAX,
};

pub(crate) use harness::*;

pub(crate) const STREAM_CEILING_SECS: u64 = 300;

pub(crate) struct Node {
    pub breaker: Arc<TestBreaker>,
    pub capacity: Slots,
    pub journal: Arc<TestJournal>,
    pub clock: Arc<TestClock>,
    pub telemetry: Arc<TestTelemetry>,
    pub conns: Arc<TestConns>,
    pub pools: HashMap<busbar_contract::kept::Text, MemberSet>,

    pub lanes: Vec<&'static str>,
    pub floor: WeightedFloor,

    pub timeout_secs: u64,
    pub affinity: Option<u64>,

    pub preference: Option<Vec<DestinationId>>,
    pub wants_stream: bool,

    pub sent_at: Mutex<Vec<usize>>,
    rt: tokio::runtime::Runtime,
}

/// What one route came back with: the member that answered, or the walk's terminal.
#[derive(Debug)]
pub(crate) enum Routed {
    Delivered(Served),
    Refused(Refusal),
}

/// The answer one member gave.
#[derive(Debug)]
pub(crate) struct Served {
    pub destination: DestinationId,
    /// The pool the walk took the member from.
    pub pool: String,
    /// The answer's status, as its first piece carried it: the number and its class.
    pub status: Option<(u32, u32)>,
    /// The pieces of the answer's body, in the order they reached the plane.
    pub body: Vec<Vec<u8>>,
    /// How many pieces of the answer's body reached the plane.
    pub pieces: usize,
}

/// The walk's terminal, as the far end hands it to the pump.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub status: u32,
    pub retry_after: Option<u32>,
}

impl Routed {
    pub fn shed(&self) -> Option<&Refusal> {
        match self {
            Self::Refused(r) => Some(r),
            Self::Delivered(_) => None,
        }
    }

    pub fn is_delivered(&self) -> bool {
        matches!(self, Self::Delivered(_))
    }
}

impl Node {
    pub fn with_lanes(lanes: &[&'static str]) -> Self {
        // The walk's `pool` label is the fallback plane's member-set word (D287): state it.
        crate::test_hooks::bind_metric_words_plane();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("the harness runtime builds");
        let node = Self {
            breaker: Arc::new(TestBreaker::new()),
            capacity: Slots::new(),
            journal: Arc::new(TestJournal::new()),
            clock: Arc::new(TestClock::at(rt.handle().clone(), 1_000)),
            telemetry: Arc::new(TestTelemetry::new()),
            conns: Arc::new(TestConns::new()),
            pools: HashMap::default(),
            lanes: lanes.to_vec(),
            floor: WeightedFloor::new(),
            timeout_secs: 120,
            affinity: None,
            preference: None,
            wants_stream: false,
            sent_at: Mutex::new(Vec::new()),
            rt,
        };
        node.conns.follow(&node.clock);
        node
    }

    /// Run `work` on the node's runtime, the walk's counters recorded into [`Node::telemetry`].
    pub fn run<F: std::future::Future>(&self, work: F) -> F::Output {
        let recording = TestTelemetry::recording(&self.telemetry);
        let _counted = metrics::set_default_local_recorder(&recording);
        self.rt.block_on(work)
    }

    /// The walk's counters as the root builds them per configured walk: each member named by its
    /// index, so [`TestTelemetry`] reads the member back from the lane label.
    pub fn walk_telemetry(&self) -> WalkTelemetry {
        WalkTelemetry::new(
            (0..self.lanes.len()).map(|n| (DestinationId::new(n as u64), n.to_string())),
        )
    }

    /// Wait out `parked` as the far end does: the waiter counts in the node's depth for as long as
    /// it waits, and the `saturate_until_waited` slots are released once it has queued.
    pub fn wait_parked<'p>(&self, parked: Parked<'p>, ports: &WalkPorts<'_>) -> Waited<'p> {
        let recording = TestTelemetry::recording(&self.telemetry);
        let _counted = metrics::set_default_local_recorder(&recording);
        let telemetry = self.walk_telemetry();
        let queued = telemetry.parked(parked.set());
        let waited = self
            .capacity
            .release_once_queued(&self.rt, parked.wait(ports));
        drop(queued);
        waited
    }

    pub fn pool(&mut self, name: &str, members: Vec<Member>) -> &mut Self {
        self.pools
            .insert(name.into(), MemberSet::new(name, members));
        self
    }

    pub fn tune(&mut self, name: &str, f: impl FnOnce(&mut MemberSet)) -> &mut Self {
        f(self.pools.get_mut(name).expect("the pool is in the table"));
        self
    }

    fn timed_pools(&self) -> HashMap<busbar_contract::kept::Text, MemberSet> {
        let mut pools = self.pools.clone();
        for pool in pools.values_mut() {
            pool.set_failover(busbar_kernel_egress::Failover {
                timeout_secs: self.timeout_secs,
                ..pool.failover().clone()
            });
        }
        pools
    }

    pub fn request_ctx(&self) -> RequestCtx {
        RequestCtx::new(
            self.timeout_secs,
            self.clock.now_secs(),
            self.clock.now_millis(),
        )
    }

    pub fn walker(&self, pool: &str) -> Walker<'_> {
        let pools = self.timed_pools();
        let permits = self.capacity.permits();
        let walk = Walk::start(
            &ports(self, &permits, &pools),
            &pool.into(),
            self.clock.now(),
        );
        Walker {
            node: self,
            permits,
            pools,
            token: Pass::<Route>::mint(&crate::seal::acquire()),
            walk,
            shape: None,
        }
    }

    pub fn egress(&self) -> Egress {
        Egress {
            caller: InstanceId(1),
            conns: self.conns.egress_conns(),
            breaker: crate::plane_driver::fixed_breaker(self.breaker.clone()),
            capacity: Arc::new(self.capacity.permits()),
            clock: self.clock.host.clone(),
            journal: self.journal.clone(),
            telemetry: Arc::new(self.walk_telemetry()),
            member_sets: self.timed_pools(),
            routes: self
                .lanes
                .iter()
                .enumerate()
                .map(|(n, lane)| {
                    (
                        DestinationId::new(n as u64),
                        MemberRoute {
                            ride_anchors: std::collections::BTreeMap::new(),
                            connection_required: false,
                            anchors: Default::default(),
                            rides: std::collections::BTreeMap::new(),
                            spelled: std::collections::BTreeMap::new(),
                            framed_ride: None,
                            accept: None,
                            need: NeedId(0),
                            base_url: format!("https://{lane}.test/"),
                            auth: None,
                            provider: (*lane).into(),
                            keep: ResponseKeep::default(),
                        },
                    )
                })
                .collect(),
            stream_ceiling_secs: STREAM_CEILING_SECS,
            stated_ceiling_secs: 0,
            error_body_max: DEFAULT_ERROR_BODY_MAX,
            request_body_max: crate::config::limits::default_request_body_max_bytes(),
            caller_fields: None,
            described: Default::default(),
        }
    }

    pub fn unit_route(&self, pool: &str) -> UnitRoute {
        UnitRoute {
            member_set: pool.into(),
            affinity: self.affinity,
            wants_stream: self.wants_stream,
            ..UnitRoute::default()
        }
    }

    pub fn route(&self, pool: &str) -> Routed {
        self.route_with(pool, |_, _| {})
    }

    pub fn route_with(&self, pool: &str, before: impl FnMut(&Node, u32)) -> Routed {
        let egress = self.egress();
        self.run(self.route_on(&egress, pool, before))
    }

    pub async fn route_on(
        &self,
        egress: &Egress,
        pool: &str,
        mut before: impl FnMut(&Node, u32),
    ) -> Routed {
        let token = Pass::<Route>::mint(&crate::seal::acquire());
        let far = egress.unit(self.unit_route(pool));
        let mut attempt_no = 0;
        'attempt: loop {
            attempt_no += 1;
            before(self, attempt_no);
            let (member, member_set) = match far.member(&token, attempt_no).await {
                Pick::Member {
                    name, member_set, ..
                } => (name, member_set),
                Pick::Exhausted {
                    status,
                    retry_after,
                    ..
                } => {
                    return Routed::Refused(Refusal {
                        status,
                        retry_after,
                    })
                }

                Pick::Refused(_) => {
                    return Routed::Refused(Refusal {
                        status: 502,
                        retry_after: None,
                    })
                }
                Pick::Vetoed { status, .. } => {
                    return Routed::Refused(Refusal {
                        status,
                        retry_after: None,
                    })
                }
            };
            let destination = self.destination_of(&member_set, &member);
            let bound = request(&member, &member_set, attempt_no);
            self.sent_at
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(bound.body.as_ptr() as usize);
            if !far.send(&token, bound).await {
                continue 'attempt;
            }
            let mut served = Served {
                destination,
                pool: member_set.as_str().to_owned(),
                status: None,
                body: Vec::new(),
                pieces: 0,
            };
            loop {
                let piece = far.next(&token).await.unwrap_or(FarPiece {
                    last: true,
                    ..FarPiece::default()
                });
                if piece.fail_over {
                    continue 'attempt;
                }
                if served.status.is_none() {
                    served.status = piece.status;
                }
                if !piece.fields && !piece.bytes.is_empty() {
                    served.body.push(piece.bytes);
                    served.pieces += 1;
                    // The caller asked for a stream: each piece goes straight out to its sink, so the
                    // first one releases the response (the plane's `response_released`), as on the
                    // serve path; a buffered answer releases nothing before its end.
                    if self.wants_stream && served.pieces == 1 {
                        far.taken(&token);
                    }
                }
                if piece.last {
                    return Routed::Delivered(served);
                }
            }
        }
    }

    pub fn abandon_mid_answer(&self, pool: &str) {
        let egress = self.egress();
        let token = Pass::<Route>::mint(&crate::seal::acquire());
        let far: EgressFarEnd<'_> = egress.unit(self.unit_route(pool));
        self.run(async {
            let Pick::Member {
                name, member_set, ..
            } = far.member(&token, 1).await
            else {
                panic!("a member to send to");
            };
            assert!(far.send(&token, request(&name, &member_set, 1)).await);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            let mut next = Box::pin(far.next(&token));
            assert!(
                std::future::Future::poll(next.as_mut(), &mut cx).is_pending(),
                "the far end was expected to park rather than answer on the first poll"
            );
        });
        drop(far);
    }

    pub fn cancel_after_first_piece(&self, pool: &str) -> Vec<u8> {
        let egress = self.egress();
        let token = Pass::<Route>::mint(&crate::seal::acquire());
        let far: EgressFarEnd<'_> = egress.unit(self.unit_route(pool));
        let first = self.run(async {
            let Pick::Member {
                name, member_set, ..
            } = far.member(&token, 1).await
            else {
                panic!("a member to send to");
            };
            assert!(far.send(&token, request(&name, &member_set, 1)).await);
            let first = far.next(&token).await.expect("the answer's first piece");
            assert!(!first.fail_over && !first.last, "{first:?}");
            // A streamed first piece is handed to the caller's sink at once: the response is released.
            if self.wants_stream && !first.bytes.is_empty() {
                far.taken(&token);
            }
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            let mut next = Box::pin(far.next(&token));
            assert!(
                std::future::Future::poll(next.as_mut(), &mut cx).is_pending(),
                "the far end was expected to park on the rest of the answer"
            );
            first.bytes
        });
        drop(far);
        first
    }

    fn destination_of(&self, pool: &str, name: &str) -> DestinationId {
        self.pools
            .get(pool)
            .and_then(|p| p.members().iter().find(|m| m.name == name))
            .map(|m| m.destination)
            .expect("the far end picked a member of the pool")
    }

    pub fn pick<'a>(
        &'a self,
        pool: &'a str,
        members: &'a [Member],
        ctx: &mut RequestCtx,
    ) -> Option<busbar_kernel_egress::select::Picked<'a>> {
        let token = Pass::<Route>::mint(&crate::seal::acquire());
        let permits = self.capacity.permits();
        busbar_kernel_egress::select::pick_among(
            &busbar_kernel_egress::select::PickInput {
                breaker: self.breaker.as_ref(),
                capacity: &permits,
                floor: &self.floor,
                set: pool,
                members,
                affinity: self.affinity,
                preference: self.preference.as_deref(),
                now: self.clock.now_secs(),
                token: &token,
            },
            ctx,
        )
    }
}

fn ports<'p>(
    node: &'p Node,
    permits: &'p MemberPermits,
    pools: &'p HashMap<busbar_contract::kept::Text, MemberSet>,
) -> WalkPorts<'p> {
    WalkPorts {
        breaker: node.breaker.as_ref(),
        capacity: permits,
        clock: &node.clock.host,
        sets: pools,
    }
}

fn request(member: &str, member_set: &str, attempt_no: u32) -> OutboundRequest {
    OutboundRequest {
        text: false,
        need: 0,
        member: member.into(),
        member_set: member_set.into(),
        attempt_no,
        verb: b"POST".to_vec(),
        target: b"/v1/test".to_vec(),
        fields: Vec::new(),
        body: b"request".to_vec(),
        scope: None,
        no_member_auth: false,
        open_body: false,
        origin_path: false,
    }
}

pub(crate) struct Walker<'n> {
    node: &'n Node,
    permits: MemberPermits,
    pools: HashMap<busbar_contract::kept::Text, MemberSet>,
    token: Pass<Route>,
    pub walk: Walk,

    shape: Option<Box<dyn Shape>>,
}

impl Walker<'_> {
    #[must_use]
    pub fn shaped(mut self, shape: impl Shape + 'static) -> Self {
        self.shape = Some(Box::new(shape));
        self
    }

    pub fn step(&mut self) -> Step {
        let Walker {
            node,
            permits,
            pools,
            token,
            walk,
            shape,
        } = self;
        let ports = ports(node, permits, pools);
        let at = node.clock.now();
        match walk.next_shaped(&ports, node.affinity, shape.as_deref(), token, at) {
            Step::Wait(wait) => {
                let parked = match walk.park(&ports, &wait, token, at) {
                    Ok(parked) => parked,
                    Err(shed) => return Step::Shed(shed),
                };
                let waited = node.wait_parked(parked, &ports);
                let woke = waited.at();
                match walk.waited(&ports, waited, token, woke) {
                    Ok(taken) => Step::Take(taken),
                    Err(shed) => Step::Shed(shed),
                }
            }
            step => step,
        }
    }

    pub fn abandon_wait(&mut self) {
        let Walker {
            node,
            permits,
            pools,
            token,
            walk,
            shape,
        } = self;
        let ports = ports(node, permits, pools);
        let at = node.clock.now();
        let Step::Wait(wait) = walk.next_shaped(&ports, node.affinity, shape.as_deref(), token, at)
        else {
            panic!("expected the queue terminal's wait");
        };
        let parked = walk
            .park(&ports, &wait, token, at)
            .unwrap_or_else(|shed| panic!("expected a wait, got the shed {shed:?}"));
        let telemetry = node.walk_telemetry();
        node.run(async {
            // Counted in as the far end counts a waiter, and out when the abandoned wait drops.
            let _queued = telemetry.parked(parked.set());
            let mut waiting = Box::pin(parked.wait(&ports));
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            assert!(
                std::future::Future::poll(waiting.as_mut(), &mut cx).is_pending(),
                "the wait was expected to park rather than finish on the first poll"
            );
        });
    }

    pub fn take(&mut self) -> Taken {
        match self.step() {
            Step::Take(taken) => taken,
            other => panic!("expected the walk to take a member, got {other:?}"),
        }
    }

    pub fn shed(&mut self) -> Shed {
        match self.step() {
            Step::Shed(shed) => shed,
            other => panic!("expected the walk's refusal, got {other:?}"),
        }
    }
}

pub(crate) fn member(destination: DestinationId, name: &str) -> Member {
    Member::new(destination, name, 1)
}
