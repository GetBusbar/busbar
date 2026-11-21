// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Where an opened instance's METRIC observations go (IF §12.17, DES-NATIVE-HOOKS-PARITY §B.2(5)).
//!
//! The loader opens an instance and decodes the METRIC records of its answers, but it does not own the recorder:
//! core does. These two traits are the seam. Core installs one process [`MetricSinks`] at boot ([`install`]); the
//! loader asks it for an instance's [`MetricSink`] at open with the instance's admitted D_METRIC declarations, and
//! hands every decoded observation to that sink. A process that installed none (a test harness) records nothing,
//! and an instance that declared no metric gets no sink, so it pays nothing per call.

use std::sync::{Arc, OnceLock};

use busbar_plugin_abi::types::KindCode;

/// One admitted D_METRIC declaration: the metric's id, its MX_* kind, its name and its label keys in order.
#[derive(Clone, Copy, Debug)]
pub struct MetricDecl<'a> {
    pub id: u32,
    pub kind: u32,
    pub name: &'a str,
    pub label_keys: &'a [&'a str],
}

/// Why the recorder refused an instance's declarations. Admission already refuses a malformed D_METRIC, so this
/// is a contract break the open answers like any other refused open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclareRefused(pub String);

/// One opened instance's metrics: records one METRIC observation (`MetricObs { id, op, value }` and its label
/// values in declared-key order). Called on the request path; it never fails the call.
pub trait MetricSink: Send + Sync {
    fn observe(&self, id: u32, op: u32, value: f64, labels: &[&str]);
}

/// The process recorder: the sink of the instance `instance` of `kind` for its declarations. `None` when there is
/// nothing to record (no declaration).
pub trait MetricSinks: Send + Sync {
    fn sink(
        &self,
        kind: KindCode,
        instance: &str,
        decls: &[MetricDecl<'_>],
    ) -> Result<Option<Arc<dyn MetricSink>>, DeclareRefused>;
}

static SINKS: OnceLock<Arc<dyn MetricSinks>> = OnceLock::new();

/// Installs the process recorder (once, at boot). A second install keeps the first: there is one recorder per
/// process.
pub fn install(sinks: Arc<dyn MetricSinks>) {
    let _ = SINKS.set(sinks);
}

/// The installed process recorder, if core installed one.
#[must_use]
pub fn sinks() -> Option<&'static Arc<dyn MetricSinks>> {
    SINKS.get()
}
