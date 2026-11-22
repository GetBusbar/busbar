// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code of `crate::export::pump`: what a pump instance builds once, when its candidate is
//! prepared (the door itself, the stream list its mask names, the routes its scopes mount), never
//! per delivery.

use std::sync::Arc;
use std::time::Duration;

use busbar_contract::clock::HostClock;
use busbar_contract::export_calls::ExportObserver;
use busbar_contract::route::{Route, RouteAuth, RouteMethod};
use busbar_plugin_abi::host_side::caller::InstanceLimits;
use busbar_plugin_abi::kinds::export::export as x;
use busbar_ports::export::{ExportPort, ScopeInfo};

use crate::export::pump::{DestAppend, DoorParts, PortDoor, DEFAULT_DELIVER_TIMEOUT};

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
