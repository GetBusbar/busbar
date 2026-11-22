// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code of `crate::export::pump`: what a pump instance builds once, when its candidate is
//! prepared (the door itself, the stream list its mask names, the routes its scopes mount), and the
//! pump's own work that never runs per data-plane request: a delivered set's views on the pump
//! thread, and a scrape's snapshot lowering and body on the admin listener.

use std::sync::Arc;
use std::time::Duration;

use busbar_contract::clock::HostClock;
use busbar_contract::export_calls::{ExportObserver, Family};
use busbar_contract::route::{Route, RouteAuth, RouteMethod};
use busbar_plugin_abi::host_side::caller::InstanceLimits;
use busbar_plugin_abi::kinds::export::export as x;
use busbar_ports::export::{ExportPort, FamilyIn, SampleIn, ScopeInfo};

use crate::export::pump::{DestAppend, DoorParts, Line, PortDoor, DEFAULT_DELIVER_TIMEOUT};

/// The streams of a D_STREAMS mask, ascending (`ExportStream::ALL` order).
#[must_use]
pub fn stream_ids(mask: u32) -> Vec<u8> {
    (0..x::STREAM_COUNT)
        .filter(|s| mask & (1 << s) != 0)
        .map(|s| s as u8)
        .collect()
}

/// The routes an instance's scopes mount: each scope's path, answering GET to the operator only
/// (`RouteAuth::Admin`: the metrics endpoint takes admin auth; the kernel serves the scrape sink's
/// route on the admin listener, `plugin_routes::admin_text_scrape`, and never mounts it on data).
pub(crate) fn routes(scopes: &[ScopeInfo]) -> Vec<Route> {
    scopes
        .iter()
        .map(|scope| Route {
            path: scope.path.to_string(),
            method: RouteMethod::Get,
            auth: RouteAuth::Admin,
        })
        .collect()
}

/// The paths an instance's scopes mount publicly.
pub(crate) fn public_routes(scopes: &[ScopeInfo]) -> Vec<String> {
    scopes.iter().map(|scope| scope.path.to_string()).collect()
}

/// A pump instance's construction, off the request path: [`PortDoor::prepare`] once per candidate,
/// when root's boot walk opens its export instance (`min3_boot`), and [`PortDoor::open`] the same
/// then its start. The per-delivery path stays in `crate::export::pump`.
impl PortDoor {
    /// Starts the instance's pump over `port`. `label` is the operator's instance name; `limits` its
    /// `limits` (only `timeout_ms` is read here: the per-delivery deadline, 0 = [`DEFAULT_DELIVER_TIMEOUT`]);
    /// `clock` the node's host clock, read once per delivery.
    pub fn open(
        label: &str,
        port: Arc<dyn ExportPort>,
        disk: Arc<dyn DestAppend>,
        limits: &InstanceLimits,
        observer: Arc<dyn ExportObserver>,
        clock: HostClock,
    ) -> Result<Arc<Self>, String> {
        let door = Self::prepare(label, port, disk, limits, observer, clock);
        door.start()?;
        Ok(door)
    }

    /// Construct a candidate's complete delivery adapter without starting its pump.
    pub fn prepare(
        label: &str,
        port: Arc<dyn ExportPort>,
        disk: Arc<dyn DestAppend>,
        limits: &InstanceLimits,
        observer: Arc<dyn ExportObserver>,
        clock: HostClock,
    ) -> Arc<Self> {
        let timeout = match limits.timeout_ms {
            0 => DEFAULT_DELIVER_TIMEOUT,
            ms => Duration::from_millis(u64::from(ms)),
        };
        let parts = DoorParts {
            label: label.into(),
            timeout,
            streams: stream_ids(port.streams()),
            routes: routes(port.scopes()),
            public_routes: public_routes(port.scopes()),
        };
        Self::assemble(parts, port, disk, observer, clock)
    }
}

// The pump thread's work, off the request path: it runs on the instance's own pump thread per delivered set
// and per operator scrape on the admin listener, never per data-plane request.

/// A delivery set's borrowed views, in queue order, made once per set: every attempt lends the tail the
/// port has not yet accepted. Released with the set.
pub(crate) fn set_views(lines: &[Line]) -> Vec<&[u8]> {
    let mut views = Vec::with_capacity(lines.len());
    views.extend(lines.iter().map(|line| line.bytes.as_slice()));
    views
}

/// One scrape of `scope` rendered into its body (`ExportCalls::scrape`/`scrape_hooks`): the port writes the
/// whole response; `label` names the instance in a render refusal.
pub(crate) fn render(
    port: &dyn ExportPort,
    scope: u32,
    families: &[Family],
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    with_snapshot(families, |snapshot| {
        port.render(scope, snapshot, &mut |_content_type, bytes| {
            body.extend_from_slice(bytes)
        })
    })
    .map_err(|e| crate::cold::export_pump::render_failed(label, &e))?;
    Ok(body)
}

/// The FAMILY_* of a recorder family kind. Untyped families render as gauges: the MIN-3 snapshot has no
/// untyped family.
pub(crate) fn family_kind(kind: u8) -> u32 {
    match busbar_contract::export_calls::type_word(kind) {
        Some("counter") => x::FAMILY_COUNTER,
        Some("histogram") => x::FAMILY_HISTOGRAM,
        Some("summary") => x::FAMILY_SUMMARY,
        _ => x::FAMILY_GAUGE,
    }
}

pub(crate) fn number(v: &str) -> f64 {
    v.trim().parse::<f64>().unwrap_or(f64::NAN)
}

/// One sample's role, bound and the label it does not keep (the `le` / `quantile` coordinate becomes `bound`).
fn sample_shape(
    family: &Family,
    sample_name: &str,
    labels: &[(String, String)],
) -> (u32, f64, Option<&'static str>) {
    let suffix = sample_name.strip_prefix(family.name.as_str()).unwrap_or("");
    let coordinate = |key: &str| {
        labels
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| number(v))
    };
    match suffix {
        "_bucket" => (
            x::SAMPLE_BUCKET,
            coordinate("le").unwrap_or(f64::NAN),
            Some("le"),
        ),
        "_sum" => (x::SAMPLE_SUM, f64::NAN, None),
        "_count" => (x::SAMPLE_COUNT, f64::NAN, None),
        _ if family_kind(family.kind) == x::FAMILY_SUMMARY => match coordinate("quantile") {
            Some(q) => (x::SAMPLE_QUANTILE, q, Some("quantile")),
            None => (x::SAMPLE_VALUE, f64::NAN, None),
        },
        _ => (x::SAMPLE_VALUE, f64::NAN, None),
    }
}

/// The labels a sample keeps, in recorder order: all but its `drop` coordinate.
fn kept<'f>(
    labels: &'f [(String, String)],
    drop: Option<&'static str>,
) -> impl Iterator<Item = (&'f str, &'f str)> {
    labels
        .iter()
        .filter(move |(k, _)| Some(k.as_str()) != drop)
        .map(|(k, v)| (k.as_str(), v.as_str()))
}

/// Lowers the recorder snapshot into the port's borrowed snapshot and runs `f` over it. Three lists per
/// scrape whatever the family count: every kept label, every sample, every family; each sample lends its run
/// of the labels and each family its run of the samples, in recorder order. Released when `f` returns.
pub(crate) fn with_snapshot<R>(families: &[Family], f: impl FnOnce(&[FamilyIn<'_>]) -> R) -> R {
    let all = || {
        families
            .iter()
            .flat_map(|fam| fam.samples.iter().map(move |s| (fam, s)))
    };
    let mut labels: Vec<(&str, &str)> =
        Vec::with_capacity(all().map(|(_, s)| s.labels.len()).sum());
    for (fam, s) in all() {
        let (_, _, drop) = sample_shape(fam, &s.name, &s.labels);
        labels.extend(kept(&s.labels, drop));
    }
    let mut samples: Vec<SampleIn<'_>> = Vec::with_capacity(all().count());
    let mut at = 0usize;
    for (fam, s) in all() {
        let (role, bound, drop) = sample_shape(fam, &s.name, &s.labels);
        let end = at + kept(&s.labels, drop).count();
        samples.push(SampleIn {
            value: number(&s.value),
            bound,
            ts_ms: 0,
            role,
            labels: &labels[at..end],
        });
        at = end;
    }
    let mut snapshot: Vec<FamilyIn<'_>> = Vec::with_capacity(families.len());
    let mut at = 0usize;
    for fam in families {
        let end = at + fam.samples.len();
        snapshot.push(FamilyIn {
            kind: family_kind(fam.kind),
            name: &fam.name,
            help: fam.help.as_deref().unwrap_or(""),
            samples: &samples[at..end],
        });
        at = end;
    }
    f(&snapshot)
}
