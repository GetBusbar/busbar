// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The published bounds of the plane port (F3-SOURCES signoff bindings): how long the plane has for a tick and
//! for a carrier's end, and how many label facts `forward` carries. Each is read where core applies it: the
//! deadline the plane's `admin` call is handed, the fields of the bound `forward` callsite.

use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::kinds::codes::KindCode;
use busbar_contract::services::Caller;
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{ADMIN_CARRIER_END, ADMIN_TICK, FK_LABEL, FK_TEXT};
use busbar_ports::plane::{
    route_who, PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
};
use busbar_ports::{CallCx, PortError};

use super::PortDriver;
use crate::host_services::KernelServices;
use crate::refusal::CoreRefusals;

fn refused() -> PortError {
    PortError::Refused {
        code: 1,
        text: "refused".into(),
        error: None,
    }
}

/// One `admin` call the plane saw: its op, the deadline it was handed and the clock reading it was handed.
type Admin = (u32, Instant, u64);

/// A plane that records each `admin` call's deadline and clock reading, and declares `labels` as its fact keys.
struct Probe {
    routes: [RouteInfo; 1],
    labels: Vec<(u32, u32, Box<str>)>,
    admin: Mutex<Vec<Admin>>,
}

impl Probe {
    fn with_labels(count: u32) -> Arc<Self> {
        Arc::new(Self {
            routes: [RouteInfo {
                route: 1,
                methods: 1,
                flags: 0,
                auth: route_who::PUBLIC,
                pattern: "/limits".into(),
                cred_header: None,
                resource_kinds: Default::default(),
            }],
            labels: (0..count)
                .map(|n| (0x300 + n, FK_TEXT | FK_LABEL, format!("lbl_{n}").into()))
                .collect(),
            admin: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<Admin> {
        self.admin.lock().unwrap().clone()
    }
}

impl PlanePort for Probe {
    fn route_admission(&self, _: u32) -> Option<(u32, u32, u32, &str)> {
        use busbar_plugin_sdk::plane::{CALLERS_SHARED, MONEY_NONE, SCOPE_NONE};
        Some((SCOPE_NONE, MONEY_NONE, CALLERS_SHARED, ""))
    }
    fn routes(&self) -> &[RouteInfo] {
        &self.routes
    }
    fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
        &self.labels
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn usage_classes(&self) -> &[UsageClass] {
        &[]
    }
    fn usage_shared(&self) -> Arc<[UsageClass]> {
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
        cx: CallCx,
        op: u32,
        _: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
        self.admin
            .lock()
            .unwrap()
            .push((op, cx.deadline, cx.mono_ns));
        Box::pin(async move { Ok(Vec::new()) })
    }
}

fn driver(plane: &Arc<Probe>) -> PortDriver {
    PortDriver::new(
        plane.clone(),
        Arc::new(KernelServices::new()),
        Caller::for_test(Arc::from("limits-plane"), KindCode::Plane),
        Arc::new(CoreRefusals::new()),
        &|_| None,
    )
    .unwrap()
}

/// How many fields the bound `forward` callsite of a plane that declares `labels` label facts carries.
fn forward_fields(labels: u32) -> usize {
    let plane = Probe::with_labels(labels);
    let driver = driver(&plane);
    driver
        .spans
        .forward
        .meta
        .get()
        .expect("the forward callsite is bound")
        .fields()
        .len()
}

/// The tick call: the plane has exactly 30 s from the clock reading core took, and was handed that reading.
#[tokio::test]
async fn the_tick_call_deadline_is_exactly_thirty_seconds_after_its_clock_reading() {
    assert_eq!(super::TICK_GRACE, Duration::from_secs(30));
    let plane = Probe::with_labels(0);
    let driver = driver(&plane);
    let mono_ns = 5_000_000_000;
    let _ = driver.tick(mono_ns).await;
    let calls = plane.calls();
    assert_eq!(calls.len(), 1, "one admin call per tick");
    let (op, deadline, handed) = calls[0];
    assert_eq!(op, ADMIN_TICK);
    assert_eq!(handed, mono_ns, "the plane is handed the reading");
    let read = busbar_contract::mono_instant::instant_at(mono_ns);
    assert!(
        deadline > read + Duration::from_secs(29),
        "29 s in, the tick's time is not up"
    );
    assert_eq!(deadline.duration_since(read), Duration::from_secs(30));
}

/// The carrier's end: the plane has exactly 5 s from the clock reading core took.
#[tokio::test]
async fn the_carrier_end_call_deadline_is_exactly_five_seconds_after_its_clock_reading() {
    assert_eq!(super::CARRIER_END_GRACE, Duration::from_secs(5));
    let plane = Probe::with_labels(0);
    let driver = driver(&plane);
    let before = crate::store::monotonic_ns();
    driver.carrier_ended(NonZeroU64::new(7).unwrap()).await;
    let calls = plane.calls();
    assert_eq!(calls.len(), 1, "one admin call per carrier end");
    let (op, deadline, handed) = calls[0];
    assert_eq!(op, ADMIN_CARRIER_END);
    assert!(handed >= before, "the reading was taken for this call");
    let read = busbar_contract::mono_instant::instant_at(handed);
    assert!(
        deadline > read + Duration::from_secs(4),
        "4 s in, the carrier end's time is not up"
    );
    assert_eq!(deadline.duration_since(read), Duration::from_secs(5));
}

/// `forward` carries core's two fields and at most 28 label facts: the 28th is kept, the 29th is not.
#[test]
fn the_forward_span_carries_exactly_twenty_eight_declared_labels_and_not_the_twenty_ninth() {
    use crate::plane_driver::timing::{FORWARD_CORE_FIELDS, FORWARD_LABELS_MAX};
    assert_eq!(FORWARD_LABELS_MAX, 28);
    assert_eq!(forward_fields(27), FORWARD_CORE_FIELDS + 27);
    assert_eq!(forward_fields(28), FORWARD_CORE_FIELDS + 28);
    assert_eq!(
        forward_fields(29),
        FORWARD_CORE_FIELDS + 28,
        "the 29th label is not a field"
    );
}

/// No callsite core builds passes tracing's 32 fields, however many labels a plane declares, and `forward`
/// builds its value set within that bound.
#[test]
fn no_forward_callsite_exceeds_thirty_two_fields_whatever_the_plane_declares() {
    use crate::plane_driver::timing::{FORWARD_CORE_FIELDS, FORWARD_LABELS_MAX, SPAN_FIELDS_MAX};
    assert_eq!(SPAN_FIELDS_MAX, 32);
    const { assert!(FORWARD_CORE_FIELDS + FORWARD_LABELS_MAX <= SPAN_FIELDS_MAX) };
    assert_eq!(forward_fields(40), FORWARD_CORE_FIELDS + FORWARD_LABELS_MAX);
    assert!(forward_fields(40) <= SPAN_FIELDS_MAX);
    let plane = Probe::with_labels(40);
    let driver = driver(&plane);
    let _span = driver.spans.forward(7);
}
