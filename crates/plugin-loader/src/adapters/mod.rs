// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Port adapters implementing each plugin kind over its typed `Proxy`.

pub mod auth;
pub mod export;
pub mod hook;
pub mod plane;
pub mod secret;
pub mod store;
pub mod transport;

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

#[derive(Clone, Copy)]
pub(crate) struct Sinks<'s> {
    pub metrics: Option<&'s busbar_ports::metric::InstanceMetrics>,
    pub ledger: Option<&'s busbar_ports::ledger::InstanceLedger>,
    pub key: busbar_ports::ledger::LedgerKey,
}

// Records generic LEDGER / LEDGER_UNREAD rows atomically: undeclared items or a full channel fault the call.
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
    let mut rows = 0usize;
    let unread = decode_ledger(answer, &mut |row| {
        rows = rows.saturating_add(1);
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
    // Reserve capacity for all rows and any unread marker before mutating the sink.
    let mut stating = ledger
        .stating(rows, unread.is_some())
        .map_err(|busbar_ports::ledger::LedgerFull| FaultReason::BadRecords(RecErr::Size))?;
    if rows > 0 {
        decode_ledger(answer, &mut |row| {
            stating.keep(key, row.thing, row.total_micros);
        })?;
    }
    if let Some(reason) = unread {
        stating.unread(key, reason);
    }
    Ok(())
}

fn record_answer(
    answer: &busbar_plugin_sdk::host_side::answer::Answer<'_>,
    sinks: Sinks<'_>,
) -> Result<(), busbar_plugin_sdk::fail::FaultReason> {
    // Metrics are checked first and kept last, so a refused answer leaves neither a row nor a sample.
    // `record_metrics` checks every record before it keeps one, so a separate check is only needed
    // when no metrics sink will do it, or when a ledger is written before that sink.
    if sinks.metrics.is_none() || sinks.ledger.is_some() {
        record_metrics(answer, None)?;
    }
    record_ledger(answer, sinks.ledger, sinks.key)?;
    match sinks.metrics {
        Some(sink) => record_metrics(answer, Some(sink)),
        None => Ok(()),
    }
}

/// The fault a malformed kind record is charged as.
fn record_fault(e: busbar_plugin_sdk::records::RecErr) -> busbar_plugin_sdk::fail::FaultReason {
    use busbar_plugin_sdk::fail::FaultReason;
    match e {
        busbar_plugin_sdk::records::RecErr::Unknown(tag) => FaultReason::UnknownTag(tag),
        e => FaultReason::BadRecords(e),
    }
}

/// Charge a fault found while judging a parsed answer to its instance, so the answer the call layer
/// counted as a success neither clears a fault streak nor closes a probing breaker. Only for errors
/// raised after the call returned an answer: the call layer already charged its own.
fn charged(
    inst: &busbar_plugin_sdk::host_side::driver::Instance,
    error: busbar_ports::PortError,
) -> busbar_ports::PortError {
    use busbar_plugin_sdk::fail::CallError;
    use busbar_ports::PortError;
    match error {
        PortError::Call(CallError::Fault(reason)) => PortError::Call(inst.charge(reason)),
        error => error,
    }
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
