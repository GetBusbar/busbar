// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `SecretPort` adapter over the secret plugin kind's `Proxy`.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use busbar_plugin_sdk::fail::{fact, refused, CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::BufQueues;
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_plugin_sdk::records::{RecErr, Records};
use busbar_plugin_sdk::types::Status;

use crate::call::kinds::secret::Proxy;
use busbar_ports::codec::secret::encode_reference;
use busbar_ports::secret::{SecretAnswer, SecretPort};
use busbar_ports::PluginCode;
use busbar_ports::{CallCx, PortError};

use crate::instance::ErrorBook;

/// Adapts a secret plugin `Proxy` to `SecretPort`.
pub struct SecretAdapter<N: Needs> {
    proxy: Proxy,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    needs: Arc<N>,
    errors: &'static ErrorBook,
    latch: AtomicBool,
}

impl<N: Needs> SecretAdapter<N> {
    pub fn new(proxy: Proxy, needs: Arc<N>, errors: &'static ErrorBook) -> Self {
        Self {
            proxy,
            metrics: None,
            ledger: None,
            needs,
            errors,
            latch: AtomicBool::new(false),
        }
    }
    pub(crate) fn recording(
        mut self,
        metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    ) -> Self {
        self.metrics = metrics;
        self
    }

    pub(crate) fn ledgering(
        mut self,
        ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    ) -> Self {
        self.ledger = ledger;
        self
    }

    fn sinks(&self, key: busbar_ports::ledger::LedgerKey) -> super::Sinks<'_> {
        super::Sinks {
            metrics: self.metrics.as_deref(),
            ledger: self.ledger.as_deref(),
            key,
        }
    }
}

impl<N: Needs> SecretPort for SecretAdapter<N> {
    fn resolve<'a>(
        &'a self,
        cx: CallCx,
        reference: &'a [u8],
    ) -> BoxFut<'a, Result<SecretAnswer, PortError>> {
        Box::pin(async move {
            let inst = self.proxy.instance();
            let mut req = BufQueues::global().acquire(inst.max_out);
            if encode_reference(&mut req, reference).is_err() {
                return Err(port_failure(
                    &inst.scrub,
                    false,
                    refused::R_INVALID,
                    "the secret reference does not fit the request buffer",
                    None,
                    None,
                    None,
                ));
            }
            let caller = Caller {
                plugin: &inst.identity,
                kind: inst.kind,
                name: &inst.name,
                instance: inst.id,
                slot: inst.slot,
                chain: 0,
                deadline: cx.deadline,
                stack: cx.stack,
                out_of_process: false,
                mono_ns: cx.mono_ns,
                limits: inst.limits,
            };
            let mut drv = Driver::new(&*self.needs, caller);
            let owned = self
                .proxy
                .resolve(&mut drv, crate::call::at(&cx), req)
                .await
                .map_err(PortError::Call)?;
            let answer = owned.answer();
            let error = self.errors.resolve(answer.fail_error(), &self.latch);
            match decode_accepted(&inst.scrub, &answer, error, self.sinks(cx.ledger)) {
                Ok(answer) => Ok(answer),
                // Charge malformed answers through the instance's single fault path.
                Err(PortError::Call(CallError::Fault(reason))) => {
                    Err(PortError::Call(inst.charge(reason)))
                }
                Err(e) => Err(e),
            }
        })
    }
}

fn decode_accepted(
    scrub: &Scrub,
    answer: &Answer<'_>,
    error: Option<PluginCode>,
    sinks: super::Sinks<'_>,
) -> Result<SecretAnswer, PortError> {
    let value = decode_answer(scrub, answer, error)?;
    super::accepted(answer, sinks, value)
}

fn decode_answer(
    scrub: &Scrub,
    a: &Answer<'_>,
    error: Option<PluginCode>,
) -> Result<SecretAnswer, PortError> {
    if a.is_ok() {
        return answer_value(a.records())
            .map_err(|e| PortError::Call(CallError::Fault(FaultReason::BadRecords(e))));
    }
    let (code, text) = a
        .fail()
        .ok_or(PortError::Call(CallError::Fault(FaultReason::MissingFail)))?;
    let failed = a.status == Status::FAILED;
    Err(port_failure(
        scrub,
        failed,
        code,
        text,
        a.fail_fact(fact::FACT_RETRY_AFTER_S),
        a.fail_fact(fact::FACT_BACKEND_STATUS),
        error,
    ))
}

/// Decodes a `resolve` OK answer (`VALUE` plus optional `FACT(F_LEASE_S)`).
pub fn answer_value(recs: Records<'_>) -> Result<SecretAnswer, RecErr> {
    let read = busbar_plugin_sdk::host_side::codec::secret::answer_value(recs)?;
    Ok(SecretAnswer {
        value: read.value,
        lease_s: read.lease_s,
    })
}

pub use super::hook::port_error as port_failure;

#[cfg(test)]
#[path = "secret_tests.rs"]
mod tests;
