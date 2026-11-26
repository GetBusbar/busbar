// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub mod audit_destination;
pub mod delivery;
pub(crate) mod disk_faults;
pub mod plugin;
pub(crate) mod projection;
pub mod pump;
pub(crate) mod scrape;
pub use scrape::{
    app_families, app_families_budgeted, hook_families, hook_families_budgeted,
    BudgetedScrapeRefusal, ScrapeRefusal,
};
pub mod traces;

use crate::export::projection::{FieldValue, ProjectedRecord, Rendered};

/// Host-owned user configuration capabilities (the admin configuration schema), built off the
/// request path.
#[cfg(feature = "openapi-schema")]
pub use crate::off_path::export::configuration_capabilities;
use busbar_contract::export_calls::codes::ExportField;
use busbar_contract::export_stream::ExportStream;

/// Exercise the owning projection resolver without loading an exporter in focused schema tests.
#[cfg(all(feature = "openapi-schema", any(test, feature = "test-support")))]
#[doc(hidden)]
pub use crate::off_path::export::validate_configuration_projection;

/// The export route table, built once per configuration generation.
pub(crate) use crate::off_path::export::{route_decls, route_projection};

pub(crate) struct RequestLogFacts<'a> {
    /// The unit's node-qualified id (the reply's `X-Request-Id`); `None` where no unit was minted.
    pub(crate) correlation_id: Option<&'a str>,
    pub(crate) ts: u64,
    /// The protocol the request arrived on, where core read one; `None`: unknown, omitted.
    pub(crate) ingress_protocol: Option<&'a str>,
    /// The member group the unit walked; `None`: it walked none, omitted.
    pub(crate) member_set: Option<&'a str>,
    pub(crate) outcome: &'a str,
    pub(crate) latency_ms: u64,
    /// The unit's label facts (`plane_driver::port_serve::Labels`), each the member `attr.<name>`.
    pub(crate) labels: &'a [(Box<str>, busbar_ports::FactVal)],
    /// What the unit's ledger line stated as it sealed; `None` where no line was sealed for it.
    pub(crate) sealed: Option<SealedLine<'a>>,
}

/// WHAT A UNIT'S SEALED LEDGER LINE STATES, as `GET /records` serves it: carried by its
/// request-log record as the members `attributes` and `usage` (`{"classes":{..}}`), beside the
/// flat `attr.<key>` label members (D389).
#[derive(Clone, Copy, Debug)]
pub struct SealedLine<'a> {
    /// Each record attribute its plane declared (`FK_CORE_SERVED`, `FK_CORE_NAMED`), by name.
    pub attributes: &'a std::collections::BTreeMap<String, String>,
    /// Each counted class of the line, its count as decimal text.
    pub classes: &'a std::collections::BTreeMap<String, String>,
}

/// The request-log record for one sink, written straight to its projection.
pub(crate) fn build_request_log(
    projection: projection::Projection,
    f: &RequestLogFacts,
) -> Rendered {
    let mut rec = ProjectedRecord::new(projection, ExportStream::Logs);
    if let Some(sealed) = f.sealed {
        rec.set(
            ExportField::Attributes,
            FieldValue::StringMap(sealed.attributes),
        );
        rec.set(ExportField::Usage, FieldValue::UsageClasses(sealed.classes));
    }
    if let Some(id) = f.correlation_id {
        rec.set(ExportField::CorrelationId, id);
    }
    if let Some(ingress) = f.ingress_protocol {
        rec.set(ExportField::IngressProtocol, ingress);
    }
    if let Some(member_set) = f.member_set {
        rec.set(ExportField::MemberSet, member_set);
    }
    rec.set(ExportField::Ts, f.ts)
        .set(ExportField::Outcome, f.outcome)
        .set(ExportField::LatencyMs, f.latency_ms)
        .attrs(f.labels);
    rec.finish()
}

pub(crate) fn deliver_request_log(
    exports: &plugin::Exports,
    op: &str,
    facts: &RequestLogFacts<'_>,
) {
    plugin::deliver_on(exports, ExportStream::Logs, op, |projection| {
        build_request_log(projection, facts)
    });
}

/// What the native served path knows of a unit as its answer ends: the facts of its request-log
/// record.
pub struct NativeRequestLog<'a> {
    /// The unit's node-qualified id, the answer's `X-Request-Id`.
    pub correlation_id: Option<&'a str>,
    /// The member group the unit walked, where it walked one.
    pub member_set: Option<&'a str>,
    /// The status the caller was answered with.
    pub status: u16,
    /// Arrival to the answer's last frame, in milliseconds.
    pub latency_ms: u64,
    /// The label facts of the unit's request answer.
    pub labels: &'a [(Box<str>, busbar_ports::FactVal)],
    /// What the unit's ledger line stated as it sealed; `None` where none was sealed.
    pub sealed: Option<SealedLine<'a>>,
}

/// The operation class a native DATA unit's answer is delivered under (its delivery's own,
/// `listener_native_delivery`): what the export read amendment names.
const NATIVE_DATA_OP: &str = "data";

/// Whether any export sink of `app`'s generation takes the per-request `logs` stream: where none
/// does, the native path builds no record at all.
pub fn wants_request_log(app: &crate::state::App) -> bool {
    app.export_projections.wants_stream(ExportStream::Logs)
}

/// The native served unit's request-log record, to every sink of `app`'s generation that takes
/// `logs`, built to each one's projection and dated by the wall clock now.
pub fn deliver_native_request_log(app: &crate::state::App, log: &NativeRequestLog<'_>) {
    deliver_request_log(
        &app.exports,
        NATIVE_DATA_OP,
        &RequestLogFacts {
            correlation_id: log.correlation_id,
            ts: busbar_kernel::store::now(),
            ingress_protocol: None,
            member_set: log.member_set,
            outcome: crate::telemetry::outcome_of(log.status),
            latency_ms: log.latency_ms,
            labels: log.labels,
            sealed: log.sealed,
        },
    );
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/audit_destination_tests.rs"]
mod audit_destination_tests;
