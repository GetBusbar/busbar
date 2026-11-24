// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The adapters: one type per kind implementing its port over the kind's `Proxy` (IF §11.3). W0-ABI stub: the
//! adapter types only; L3-L9 fill them.

pub mod auth;
pub mod export;
pub mod hook;
pub mod plane;
pub mod secret;
pub mod store;
pub mod transport;

#[cfg(test)]
mod tests;

/// Records only a method-accepted answer. The envelope remembers the presence
/// of METRIC; ordinary replies return without another record walk.
fn record_metrics(
    answer: &busbar_plugin_abi::host_side::answer::Answer<'_>,
    sink: Option<&busbar_ports::metric::InstanceMetrics>,
) -> Result<(), busbar_plugin_abi::fail::FaultReason> {
    busbar_plugin_abi::host_side::answer::decode_metrics(answer, &mut |observation| {
        if let Some(sink) = sink {
            sink.record_wire(observation);
        }
    })
}

fn accepted<T>(
    answer: &busbar_plugin_abi::host_side::answer::Answer<'_>,
    sink: Option<&busbar_ports::metric::InstanceMetrics>,
    value: T,
) -> Result<T, busbar_ports::PortError> {
    record_metrics(answer, sink)
        .map_err(|e| busbar_ports::PortError::Call(busbar_plugin_abi::fail::CallError::Fault(e)))?;
    Ok(value)
}
