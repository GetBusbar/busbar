// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LEDGER S-C7 (PROOF-057; NEEDS P056 2026-11-19T22:32:52Z): the request's deadline is carried on [`ServeIn`]
//! whatever admitted the request, not only on a native DATA request's binding. A request admitted on a public
//! route (no DATA binding) and served with a deadline hands that deadline to its walk, and a LOOKUP its session
//! resolves is bounded by it: a lookup that would outlive the deadline is answered at the deadline.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::kinds::codes::KindCode;
use busbar_contract::services::Caller;
use busbar_plugin_abi::fail::FaultReason;
use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_plugin_abi::plane::AUTH_PUBLIC;
use busbar_ports::plane::{
    PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
};
use busbar_ports::{CallCx, PortError};

use super::{HttpHead, HttpIn, PortDriver, ServeIn};
use crate::host_services::KernelServices;
use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
use crate::plane_driver::port_auth::{Credentials, Principal};
use crate::plane_driver::port_channels::Channels;
use crate::plane_driver::port_egress::{PortUpstream, SessionFacts};
use crate::plane_driver::port_intents::{Intent, IntentHost, Lent, Looked, Reads};
use crate::plane_driver::port_serve::{Ran, SessionRun};
use crate::plane_driver::port_session::SessionError;
use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
use crate::refusal::CoreRefusals;

fn refused() -> PortError {
    PortError::Refused {
        code: 1,
        text: "refused".into(),
        error: None,
    }
}

/// A plane with one public route; its `request` refuses, so the session ends once its walk has run.
struct Public {
    routes: [RouteInfo; 1],
}

impl PlanePort for Public {
    fn route_admission(&self, _: u32) -> Option<(u32, u32, u32, &str)> {
        use busbar_plugin_abi::plane::{CALLERS_SHARED, MONEY_NONE, SCOPE_NONE};
        Some((SCOPE_NONE, MONEY_NONE, CALLERS_SHARED, ""))
    }
    fn routes(&self) -> &[RouteInfo] {
        &self.routes
    }
    fn dialects(&self) -> &[Box<str>] {
        &[]
    }
    fn usage_classes(&self) -> &[UsageClass] {
        &[]
    }
    fn usage_shared(&self) -> (Arc<[UsageClass]>, Arc<[Box<str>]>) {
        Default::default()
    }
    fn facts(&self) -> u64 {
        0
    }
    fn tick_s(&self) -> Option<u64> {
        None
    }
    fn admin_openapi(&self) -> Option<&str> {
        None
    }
    fn charge(&self, _: FaultReason) {}
    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        Err(refused())
    }
    fn upstream(
        &self,
        _: &mut PlaneSession,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn piece(
        &self,
        _: &mut PlaneSession,
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn rewrite(
        &self,
        _: &mut PlaneSession,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn end(&self, _: PlaneSession, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(refused())
    }
    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn probe(
        &self,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        Err(refused())
    }
    fn demux(&self, _: &str, _: &[u8], _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(refused())
    }
    fn admin<'a>(
        &'a self,
        _: CallCx,
        _: u32,
        _: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
        Box::pin(async move { Err(refused()) })
    }
}

/// The instance's records: the one it is asked for never comes. Each LOOKUP notes the deadline it was
/// bounded by (`None`: asked with no deadline of the request's). A bounded LOOKUP waits until its deadline
/// and is answered then, as the kernel's own record host is (`Namespace::caller_until`).
#[derive(Default)]
struct NeverAnswers {
    asked: Mutex<Vec<Option<Instant>>>,
}

impl IntentHost for NeverAnswers {
    fn lookup_within<'a>(
        &'a self,
        deadline: Instant,
        _: Scope,
        _: u32,
        _: u32,
        _: &'a [u8],
        _: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.asked.lock().unwrap().push(Some(deadline));
        Box::pin(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            Err(RecordsDenied::Unavailable)
        })
    }
    fn lookup<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u32,
        _: &'a [u8],
        _: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.asked.lock().unwrap().push(None);
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn store<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u64,
        _: &'a [u8],
        _: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn commit<'a>(
        &'a self,
        _: Scope,
        _: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
}

/// The seat's walk: it notes the deadline its session was handed, resolves one instance-scoped LOOKUP through
/// the session's own resolver (as a LOOKUP the plane states is resolved), and runs the session with no member.
#[derive(Default)]
struct Walk {
    handed: Mutex<Vec<Option<Instant>>>,
}

impl PortUpstream for Walk {
    fn walk<'a>(
        &'a self,
        facts: SessionFacts,
        run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>> {
        self.handed.lock().unwrap().push(facts.deadline);
        Box::pin(async move {
            let mut lent = Lent::default();
            let key = lent.put(b"interaction/i-1");
            let intents = [Intent::Lookup {
                flags: 0,
                limit: 1,
                key,
            }];
            let mut held = Channels::default();
            let mut reads = Reads::default();
            drop(
                run.resolver
                    .resolve(&intents, &lent, &mut held, &mut reads)
                    .await,
            );
            run.alone().await
        })
    }
}

/// SECURITY (resource bound), LEDGER S-C7: a request admitted on a public route carries no DATA binding; served
/// with its deadline on [`ServeIn`], its walk is handed that deadline and its LOOKUP is bounded by it, so the
/// lookup that never answers is answered at the deadline, not at the host's 30 s ceiling.
#[tokio::test(start_paused = true)]
async fn a_lookup_within_a_non_data_admission_ends_at_the_request_deadline() {
    let plane = Arc::new(Public {
        routes: [RouteInfo {
            route: 1,
            methods: 1,
            flags: 0,
            auth: AUTH_PUBLIC,
            pattern: "/deadline".into(),
            cred_header: None,
            resource_kinds: Default::default(),
        }],
    });
    let driver = PortDriver::new(
        plane,
        Arc::new(KernelServices::new()),
        Caller::for_test(Arc::from("deadline-plane"), KindCode::Plane),
        Arc::new(CoreRefusals::new()),
        &|_| None,
    )
    .unwrap();
    let records = Arc::new(NeverAnswers::default());
    let walk = Arc::new(Walk::default());
    let budget = ProcessAdmission::with_limits(2, 64, 8);
    let deadline = Instant::now() + Duration::from_millis(250);
    let started = tokio::time::Instant::now();
    let served = driver
        .serve(ServeIn {
            invocation: None,
            request: budget.try_enter(AdmissionClass::Data).unwrap(),
            admission: None,
            route: 1,
            http: HttpIn::new(
                HttpHead::Text {
                    method: "GET".into(),
                    path: "/deadline".into(),
                    query: String::new(),
                    headers: Vec::new(),
                },
                bytes::Bytes::new(),
                1,
            ),
            creds: Credentials {
                bearer: None,
                principal: Principal::Anonymous,
                operator: false,
                signed: None,
            },
            audience: "",
            now_s: 0,
            unit: None,
            upstream: Some(Arc::clone(&walk) as Arc<dyn PortUpstream>),
            client: None,
            carrier: None,
            intents: Arc::clone(&records) as Arc<dyn IntentHost>,
            members: Vec::new(),
            deadline: Some(deadline),
        })
        .await;
    assert!(served.is_ok(), "the request is served");
    assert_eq!(
        *walk.handed.lock().unwrap(),
        [Some(deadline)],
        "the walk is handed the request's deadline"
    );
    assert_eq!(
        *records.asked.lock().unwrap(),
        [Some(deadline)],
        "the LOOKUP is bounded by the request's deadline"
    );
    let waited = tokio::time::Instant::now() - started;
    assert!(
        tokio::time::Instant::now() >= tokio::time::Instant::from_std(deadline)
            && waited < Duration::from_secs(1),
        "the lookup is answered at the deadline, not at the host's ceiling: waited {waited:?}"
    );
}
