// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

mod answer;
mod cancel;
pub mod dispatch;
pub mod door;
pub mod egress_conns;
mod far_end;
pub(crate) mod hooks;
pub mod host;
pub mod image_identity;
mod money;
pub mod native_hook_bindings;
pub mod plane_judge;
pub mod port;
pub mod port_admin;
pub mod port_admission;
pub mod port_auth;
pub mod port_billing;
pub mod port_carrier;
pub mod port_channels;
pub mod port_charge;
mod port_credential;
pub mod port_duplex;
pub mod port_egress;
pub mod port_fetch;
pub mod port_hooks;
pub mod port_intents;
pub mod port_money;
pub mod port_probes;
pub mod port_push_outcome;
pub mod port_routes;
pub mod port_serve;
pub mod port_services;
pub mod port_session;
pub mod port_upstream;
pub mod port_work;
pub mod provider_catalog;
pub mod request_admission;
pub(crate) use money::observation_budget_id;
pub use money::{AdmissionRollback, NativeAdmissionError};
pub(crate) mod needs;
pub mod registry;
mod route;
pub mod route_identity;
pub mod route_input;
pub mod route_tables;
pub mod slots;
pub mod stated_audit;
pub(crate) mod timing;
pub mod usage;
pub mod verify_step;
pub mod walk_telemetry;

use std::sync::Arc;

use busbar_contract::caps::ReasonCode;
use busbar_contract::measurement::UnitCount;
use busbar_contract::plane::codes::{class_of, RefusalClass};

pub use answer::PlaneAnswer;
pub use cancel::{CancelBill, Checkpoint, MoneySeam, OpenUnitEvidence};
pub use egress_conns::EgressConns;
pub use far_end::{
    fixed_breaker, AuthBinding, Bound, BreakerSource, CallerRefusals, CallerRoutes,
    ConfiguredAuthBinding, Egress, EgressFarEnd, MemberFacts, MemberRoute, MemberSignals,
    MemberStanding, ResponseKeep, Ride, UnitRoute, DEFAULT_ERROR_BODY_MAX,
};
pub use hooks::{CallerKey, CandidateFacts, Constraint, HookJournal, HookRead, HooksRan, Restrict};
pub use host::{
    engine_host, engine_host_from_handle, live_standing, policy_standing, standing_over,
    EngineHost, EngineHostImpl, LiveMemberSets,
};
pub use money::{
    EndPost, FeeRefund, Lane, ObservationPolicy, ObservationRuntimeError, ParentMoney, PlaneMoney,
    ReservedRequestLineage, ReturnedTicketReservation, SpentTicketReservation, TicketAdoption,
    TicketReservation, UnitEnd, UnitMoney, UsageFold, UsageView,
};
pub use needs::{resolve_member_needs, MemberAuth, NeedRefusal};
pub use route::{FarEnd, FarPiece, OutboundRequest, Pick, RoutedScope, SessionInput};

use crate::auth::CallerRefKey;

pub type CallerRefs = Arc<std::sync::RwLock<Option<Arc<CallerRefKey>>>>;

pub fn refusal_status(reason: ReasonCode) -> u32 {
    class_status(class_of(reason))
}

pub const fn class_status(class: RefusalClass) -> u32 {
    match class {
        RefusalClass::Unreadable | RefusalClass::Rejected => 400,
        RefusalClass::Unauthenticated => 401,
        RefusalClass::Forbidden => 403,
        RefusalClass::NotFound => 404,
        RefusalClass::TooLarge => 413,
        RefusalClass::Throttled | RefusalClass::Busy | RefusalClass::QuotaExhausted => 429,
        RefusalClass::PlaneFault => 502,
        RefusalClass::Timeout => 504,
        RefusalClass::Unreachable | RefusalClass::Unavailable | RefusalClass::NodeFault => 503,
    }
}

pub trait AuditSink: Send + Sync {
    fn record(&self, action: &str, resource: &str, outcome: &'static str, principal: &str);
    /// One row about unit `unit` (PERF-1-AUDIT C.2): a root that keeps units holds it in the
    /// unit's custody until the unit's retirement hands it to the queue. By default it is
    /// written as [`Self::record`] writes it.
    fn record_unit(
        &self,
        _unit: busbar_contract::UnitKey,
        row: crate::audit::auditlog::UnitAuditRow,
    ) {
        self.record(row.action(), row.resource(), row.outcome(), row.principal());
    }
    /// One row about unit `unit` the chain takes AT ONCE, never kept back in the unit's custody:
    /// a row an operator reads while its unit still lasts (a held media session's open, which may
    /// outlive its request by hours). Queued or held in order, never dropped (the unit class); a
    /// root that keeps units names the unit's request id on it. By default it is written as
    /// [`Self::record`] writes it.
    fn record_unit_now(
        &self,
        _unit: busbar_contract::UnitKey,
        row: crate::audit::auditlog::UnitAuditRow,
    ) {
        self.record(row.action(), row.resource(), row.outcome(), row.principal());
    }
}

/// THE KERNEL'S OWN AUDIT CHAIN (`audit::journal`, read by `GET /audit`): the sink a unit's audit
/// row is written to unless another is named. The same chokepoint a plane's admin-audit emit
/// reached before it was served through its door.
#[derive(Debug, Clone, Copy, Default)]
pub struct CoreAudit;

impl AuditSink for CoreAudit {
    fn record(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
        // A unit row: queued or HELD in order, never dropped (PERF-1-AUDIT C.2).
        crate::audit::auditlog::emit_unit_row_now(action, resource, outcome, principal);
    }
}

pub type HeadFields = Vec<(Vec<u8>, Vec<u8>)>;

/// What arrived: the claim it matched and the caller's request, as the kernel keeps it.
#[derive(Debug, Clone)]
pub struct Arrival {
    /// Index into the plane's snapshot claims.
    pub claim: u32,
    /// The request method.
    pub method: Vec<u8>,
    /// The request target.
    pub target: Vec<u8>,
    /// The head fields.
    pub fields: HeadFields,
    /// The caller's body, kept for every attempt.
    pub body: bytes::Bytes,
    /// IF §12.23: the line-carrier id (`PlaneReq.carrier`): non-zero exactly on a line read by `serve_lines`, 0 on
    /// every other arrival. Only the host line carrier sets it; no client field can.
    pub carrier: u64,
}

/// What `arrive` said.
#[derive(Debug, Clone)]
pub struct Decoded {
    /// Index into the plane's operation classes.
    pub op_class: u32,
    /// `PRINCIPAL_*`.
    pub principal_need: u32,
    /// Index into the plane's wire formats.
    pub wire_format: u32,
    /// The expected units (the admission estimate).
    pub expected: Vec<UnitCount>,
    /// The entry it routes over: the name inside the plane's own section, opaque
    /// bytes the kernel never parses; `None` = it named none.
    pub member_set: Option<Vec<u8>>,
    /// What [`Decoded::member_set`] names: the member-set `ROUTE_*` value or `ROUTE_DIRECT`, or how the
    /// unit routes with no entry named (`ROUTE_LOCAL`, `ROUTE_SCOPE`, `ROUTE_SCOPE_LOCAL`).
    pub route: u8,
    /// The `ROUTE_*` flag bits its `arrive` stated (`ROUTE_ONCE`, `ROUTE_SESSION`,
    /// `ROUTE_STREAM`).
    pub route_flags: u8,
    /// The trust facts its `arrive` stated (a counterparty, and an item at a digest), which
    /// the kernel's Approve judges; `None` = the unit rests on no counterparty.
    pub trust: Option<busbar_contract::plane_calls::ArrivedTrust>,
    /// The sticky-routing key its `arrive` stated, opaque; `None` = none.
    pub affinity: Option<Vec<u8>>,
}

#[must_use]
pub fn sticky_hash(key: &[u8]) -> u64 {
    crate::store::key_hash_bytes(key)
}

/// A refusal or failure the plane rendered, for the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The status number.
    pub status: u32,
    /// The head fields.
    pub fields: HeadFields,
    /// The body.
    pub body: Vec<u8>,
}
