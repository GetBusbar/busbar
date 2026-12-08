// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `admin(ADMIN_PUSH_OUTCOME)` (PUSH-CORE): the plane is told how a push it stated under `PUSH_REF` ended. Core has
//! already audited the outcome ([`crate::push::outcome::audit`]); this only hands it back, once.

use std::time::Duration;

use busbar_plugin_sdk::plane::ADMIN_PUSH_OUTCOME;
use busbar_ports::CallCx;

use super::port::PortDriver;
use crate::push::outcome::{outcome_arg, Finished};

/// How long the plane has to take one outcome: the bound core gives a plane for dropping a carrier's state
/// (`port::CARRIER_END_GRACE`), the other bookkeeping-only admin call.
const OUTCOME_GRACE: Duration = Duration::from_secs(5);

impl PortDriver {
    /// Hand `finished` back to the plane: `admin(ADMIN_PUSH_OUTCOME, U32Rec(outcome), TEXT(reference))`. A push that
    /// stated no reference tells the plane nothing. The plane answers nothing; a plane that does not take the call
    /// (UNSUPPORTED) or fails it is logged and left: the outcome stays audited.
    pub async fn push_outcome(&self, finished: &Finished) {
        let Some(reference) = finished.reference.as_deref() else {
            return;
        };
        let arg = outcome_arg(reference, finished.outcome);
        // The node's monotonic clock, read once for this call: the deadline is set from it and the plane is
        // handed it.
        let mono_ns = crate::store::monotonic_ns();
        let cx = CallCx {
            deadline: busbar_contract::mono_instant::instant_at(mono_ns) + OUTCOME_GRACE,
            request_id: 0,
            stack: Default::default(),
            mono_ns,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        if let Err(error) = self
            .port
            .admin(cx, ADMIN_PUSH_OUTCOME, arg.as_bytes())
            .await
        {
            tracing::debug!(
                ?error,
                outcome = finished.outcome,
                "a plane did not take a push outcome"
            );
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod limit_bounds {
    use super::*;

    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use busbar_contract::kinds::codes::KindCode;
    use busbar_contract::services::Caller;
    use busbar_plugin_sdk::fail::FaultReason;
    use busbar_plugin_sdk::host_side::caller::BoxFut;
    use busbar_ports::plane::{
        PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
    };
    use busbar_ports::PortError;

    use crate::host_services::KernelServices;
    use crate::refusal::CoreRefusals;

    #[test]
    fn outcome_grace_is_exactly_its_published_value() {
        assert_eq!(OUTCOME_GRACE, Duration::from_secs(5));
    }

    fn refused() -> PortError {
        PortError::Refused {
            code: 1,
            text: "no".into(),
            error: None,
        }
    }

    /// A plane that keeps, for every admin call, its method, its deadline and its clock reading.
    #[derive(Default)]
    struct Told(Mutex<Vec<(u32, Instant, u64)>>);

    impl PlanePort for Told {
        fn routes(&self) -> &[RouteInfo] {
            &[]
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
        fn demux(
            &self,
            _: &str,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn admin<'a>(
            &'a self,
            cx: CallCx,
            method: u32,
            _: &'a [u8],
        ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
            self.0
                .lock()
                .unwrap()
                .push((method, cx.deadline, cx.mono_ns));
            Box::pin(async move { Ok(Vec::new()) })
        }
    }

    /// OUTCOME_GRACE is 5 s: the plane is handed a push outcome with a deadline exactly 5 s past
    /// the clock reading it is handed with it, not a nanosecond less or more.
    #[tokio::test]
    async fn a_push_outcome_gives_the_plane_exactly_outcome_grace_past_its_clock_reading() {
        assert_eq!(OUTCOME_GRACE, Duration::from_secs(5));
        let plane = Arc::new(Told::default());
        let driver = PortDriver::new(
            Arc::clone(&plane) as Arc<dyn PlanePort>,
            Arc::new(KernelServices::new()),
            Caller::for_test(Arc::from("push-outcome"), KindCode::Plane),
            Arc::new(CoreRefusals::new()),
            &|_| None,
        )
        .unwrap();
        driver
            .push_outcome(&Finished {
                reference: Some("push-ref".into()),
                outcome: 1,
            })
            .await;
        let told = plane.0.lock().unwrap().clone();
        assert_eq!(told.len(), 1, "one admin call");
        let (method, deadline, mono_ns) = told[0];
        assert_eq!(method, ADMIN_PUSH_OUTCOME);
        let read_at = busbar_contract::mono_instant::instant_at(mono_ns);
        assert_eq!(deadline.duration_since(read_at), OUTCOME_GRACE);
        assert_eq!(deadline, read_at + Duration::from_secs(5));
    }
}
