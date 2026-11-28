// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Each plugin kind implements its port over its own `Proxy` (IF §11.3).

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
    answer: &busbar_plugin_sdk::host_side::answer::Answer<'_>,
    sink: Option<&busbar_ports::metric::InstanceMetrics>,
) -> Result<(), busbar_plugin_sdk::fail::FaultReason> {
    busbar_plugin_sdk::host_side::answer::decode_metrics(answer, &mut |observation| {
        if let Some(sink) = sink {
            sink.record_wire(observation);
        }
    })
}

/// What a method-accepted answer of any kind is recorded into: the instance's metrics, its ledger door
/// (its D_LEDGER things) and the request the call was made for (`CallCx::ledger`).
#[derive(Clone, Copy)]
pub(crate) struct Sinks<'s> {
    pub metrics: Option<&'s busbar_ports::metric::InstanceMetrics>,
    pub ledger: Option<&'s busbar_ports::ledger::InstanceLedger>,
    pub key: busbar_ports::ledger::LedgerKey,
}

/// SDK rc.2 (money ruling): the generic LEDGER rows of a method-accepted answer of any kind but the plane (whose
/// session rows its own walk reads), read by the sdk's one decoder and kept on the request the call was made
/// for. All or nothing: a malformed row, a second LEDGER_UNREAD or a thing the image did not declare (or an
/// image that declared none) is FAULT BadRecords and nothing is kept. A LEDGER_UNREAD is handed to the sink.
fn record_ledger(
    answer: &busbar_plugin_sdk::host_side::answer::Answer<'_>,
    ledger: Option<&busbar_ports::ledger::InstanceLedger>,
    key: busbar_ports::ledger::LedgerKey,
) -> Result<(), busbar_plugin_sdk::fail::FaultReason> {
    use busbar_plugin_sdk::fail::FaultReason;
    use busbar_plugin_sdk::host_side::answer::decode_ledger;
    use busbar_plugin_sdk::records::{tag, RecErr};
    let undeclared = FaultReason::BadRecords(RecErr::Unknown(tag::LEDGER));
    let mut declared = true;
    let mut any = false;
    let unread = decode_ledger(answer, &mut |row| {
        any = true;
        declared &= ledger.is_some_and(|ledger| ledger.declares(row.thing));
    })?;
    if !declared {
        return Err(undeclared);
    }
    let Some(ledger) = ledger else {
        return match unread {
            Some(_) => Err(undeclared),
            None => Ok(()),
        };
    };
    if any {
        decode_ledger(answer, &mut |row| {
            ledger.keep(key, row.thing, row.total_micros);
        })?;
    }
    if let Some(reason) = unread {
        ledger.unread(key, reason);
    }
    Ok(())
}

/// Records only a method-accepted answer: its METRIC observations and its LEDGER rows ([`record_ledger`]).
fn record_answer(
    answer: &busbar_plugin_sdk::host_side::answer::Answer<'_>,
    sinks: Sinks<'_>,
) -> Result<(), busbar_plugin_sdk::fail::FaultReason> {
    record_metrics(answer, sinks.metrics)?;
    record_ledger(answer, sinks.ledger, sinks.key)
}

fn accepted<T>(
    answer: &busbar_plugin_sdk::host_side::answer::Answer<'_>,
    sinks: Sinks<'_>,
    value: T,
) -> Result<T, busbar_ports::PortError> {
    record_answer(answer, sinks)
        .map_err(|e| busbar_ports::PortError::Call(busbar_plugin_sdk::fail::CallError::Fault(e)))?;
    Ok(value)
}
