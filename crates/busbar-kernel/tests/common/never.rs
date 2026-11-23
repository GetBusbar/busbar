// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use busbar_contract::caps::{
    Admit, Admittance, Approve, Arrival, Audit, Authenticate, Consumption, Decode, Dial, Encode,
    Grant, Meter, Outcome, Pass, PrincipalId, Refusal, Route, SeatVerdict, StepName,
    VerifiedDestination, Verify,
};
use busbar_kernel::teller::seats::DoorSeats;
use busbar_kernel::teller::{Evidence, UnitCtx, UnitEnds};

use super::units::TestUnits;

/// [`TestUnits`] whose route leg never answers: every seat is theirs, the route step is noted and
/// then pends until the caller drops it, and each settlement of an abandoned unit is kept.
pub struct NeverRoutes<'u> {
    pub units: &'u TestUnits,

    pub dropped: &'u AtomicBool,

    pub abandoned: Mutex<Vec<busbar_kernel::teller::Ended>>,
}

pub struct Never<'u> {
    dropped: &'u AtomicBool,
}

impl std::future::Future for Never<'_> {
    type Output = SeatVerdict<Route>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::task::Poll::Pending
    }
}

impl Drop for Never<'_> {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
    }
}

impl DoorSeats for NeverRoutes<'_> {
    fn arrival(&self, token: &Pass<Arrival>, ctx: &UnitCtx) -> SeatVerdict<Arrival> {
        DoorSeats::arrival(self.units, token, ctx)
    }

    fn decode(&self, token: &Pass<Decode>, ctx: &UnitCtx) -> SeatVerdict<Decode> {
        DoorSeats::decode(self.units, token, ctx)
    }

    fn authenticate(&self, token: &Pass<Authenticate>, ctx: &UnitCtx) -> SeatVerdict<Authenticate> {
        DoorSeats::authenticate(self.units, token, ctx)
    }

    fn verify(
        &self,
        token: &Pass<Verify>,
        trust: &Grant<Dial>,
        ctx: &UnitCtx,
        principal: &PrincipalId,
    ) -> SeatVerdict<Verify> {
        DoorSeats::verify(self.units, token, trust, ctx, principal)
    }

    fn approve(
        &self,
        token: &Pass<Approve>,
        ctx: &UnitCtx,
        principal: &PrincipalId,
        destinations: &[VerifiedDestination],
    ) -> SeatVerdict<Approve> {
        DoorSeats::approve(self.units, token, ctx, principal, destinations)
    }

    fn admit(
        &self,
        token: &Pass<Admit>,
        admit: &Grant<Admittance>,
        ctx: &UnitCtx,
        principal: &PrincipalId,
        destinations: &[VerifiedDestination],
        leases: &busbar_kernel::slice::GroupLeaseSlip,
    ) -> SeatVerdict<Admit> {
        DoorSeats::admit(
            self.units,
            token,
            admit,
            ctx,
            principal,
            destinations,
            leases,
        )
    }
}

impl UnitEnds for NeverRoutes<'_> {
    fn route(
        &self,
        token: &Pass<Route>,
        ctx: &UnitCtx,
        destinations: &[VerifiedDestination],
    ) -> SeatVerdict<Route> {
        UnitEnds::route(self.units, token, ctx, destinations)
    }

    fn meter(
        &self,
        token: &Pass<Meter>,
        usage: &Grant<Consumption>,
        ctx: &UnitCtx,
        provisional: &Outcome,
        destinations: &[VerifiedDestination],
    ) -> SeatVerdict<Meter> {
        UnitEnds::meter(self.units, token, usage, ctx, provisional, destinations)
    }

    fn audit(&self, token: &Pass<Audit>, ctx: &UnitCtx, outcome: &Outcome) -> SeatVerdict<Audit> {
        UnitEnds::audit(self.units, token, ctx, outcome)
    }

    fn audit_refused(
        &self,
        token: &Pass<Audit>,
        ctx: &UnitCtx,
        refusal: &Refusal,
    ) -> SeatVerdict<Audit> {
        UnitEnds::audit_refused(self.units, token, ctx, refusal)
    }

    fn encode(
        &self,
        token: &Pass<Encode>,
        ctx: &UnitCtx,
        outcome: &Outcome,
    ) -> SeatVerdict<Encode> {
        UnitEnds::encode(self.units, token, ctx, outcome)
    }

    fn evidence(&self, ctx: &UnitCtx) -> Evidence {
        UnitEnds::evidence(self.units, ctx)
    }

    fn route_leg<'a>(
        &'a self,
        _token: &'a Pass<Route>,
        _ctx: &'a UnitCtx,
        _destinations: &'a [VerifiedDestination],
    ) -> busbar_kernel::teller::RouteLeg<'a> {
        self.units.note(StepName::Route);
        Box::pin(Never {
            dropped: self.dropped,
        })
    }

    fn abandoned(&self, _ctx: &UnitCtx, ended: busbar_kernel::teller::Ended) {
        self.abandoned.lock().unwrap().push(ended);
    }
}
