// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook adapter implementing `HookPort` over a native hook plugin `Proxy` (`on` or `on_io`).

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use busbar_plugin_sdk::fail::fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S};
use busbar_plugin_sdk::fail::{failed, CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::{decode_metrics, Answer};
use busbar_plugin_sdk::host_side::caller::Caller;
use busbar_plugin_sdk::host_side::codec::hook::decode_verdict;
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::{sync_bufs, BufQueues};
use busbar_plugin_sdk::host_side::scrub::{fail_text, Scrub};
use busbar_plugin_sdk::kinds::hook::hook::M_ON_IO;
use busbar_plugin_sdk::records::{tag as gtag, RecErr, Records};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::types::Status;

use crate::call::kinds::hook::Proxy;
use crate::instance::ErrorBook;
use busbar_ports::codec::hook::encode_view;
use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
use busbar_ports::metric::InstanceMetrics;
use busbar_ports::{CallCx, PluginCode, PortError};

/// [`HookPort`] implementation over a native hook plugin proxy.
pub struct HookAdapter<N: Needs> {
    proxy: Proxy,
    needs: Arc<N>,
    points: u32,
    errors: &'static ErrorBook,
    latch: AtomicBool,
    io: bool,
    metrics: Option<Arc<InstanceMetrics>>,
    ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
}

impl<N: Needs> HookAdapter<N> {
    pub fn new(proxy: Proxy, needs: Arc<N>, points: u32, errors: &'static ErrorBook) -> Self {
        let io = proxy.instance().methods & M_ON_IO != 0;
        Self {
            proxy,
            needs,
            points,
            errors,
            latch: AtomicBool::new(false),
            io,
            metrics: None,
            ledger: None,
        }
    }

    /// Records `METRIC` observations from every accepted OK answer into `metrics`.
    #[must_use]
    pub fn recording(mut self, metrics: Option<Arc<InstanceMetrics>>) -> Self {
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

    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    fn caller<'a>(&'a self, cx: &CallCx) -> Caller<'a> {
        let inst = self.proxy.instance();
        Caller {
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
        }
    }

    fn finish(
        &self,
        answer: &Answer<'_>,
        key: busbar_ports::ledger::LedgerKey,
    ) -> Result<HookAnswer, PortError> {
        self.judge(answer, key)
            .map_err(|e| super::charged(self.proxy.instance(), e))
    }

    fn judge(
        &self,
        answer: &Answer<'_>,
        key: busbar_ports::ledger::LedgerKey,
    ) -> Result<HookAnswer, PortError> {
        let inst = self.proxy.instance();
        let status = answer.status;
        if status == Status::OK {
            // Metrics are only checked here: they are kept once the ledger takes the answer.
            let out = decode_ok(answer, &inst.scrub, None)
                .map_err(|e| PortError::Call(CallError::Fault(e)))?;
            super::record_ledger(answer, self.ledger.as_deref(), key)
                .and_then(|()| match self.metrics.as_deref() {
                    Some(sink) => record_metrics(answer, sink),
                    None => Ok(()),
                })
                .map_err(|e| PortError::Call(CallError::Fault(e)))?;
            return Ok(out);
        }
        let refused = status == Status::REFUSED;
        if !refused && status != Status::FAILED {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadStatus(
                status.0,
            ))));
        }
        let Some((code, text)) = answer.fail() else {
            return Err(PortError::Call(CallError::Fault(FaultReason::MissingFail)));
        };
        let error = self.errors.resolve(answer.fail_error(), &self.latch);
        let (retry, backend) = if refused {
            (None, None)
        } else {
            (
                answer.fail_fact(FACT_RETRY_AFTER_S),
                answer.fail_fact(FACT_BACKEND_STATUS),
            )
        };
        Err(port_error(
            &inst.scrub,
            !refused,
            code,
            text,
            retry,
            backend,
            error,
        ))
    }
}

impl<N: Needs> HookPort for HookAdapter<N> {
    fn points(&self) -> u32 {
        self.points
    }

    fn facts(&self) -> u64 {
        self.proxy.instance().facts
    }

    fn on<'a>(&'a self, cx: CallCx, point: u32, view: &'a HookView<'a>) -> HookCall<'a> {
        let inst = self.proxy.instance();
        if !inst.may_enter() {
            return HookCall::Done(Err(PortError::Call(CallError::Quarantined)));
        }
        if !self.io {
            let r = sync_bufs(inst.max_out, |args, out| {
                encode_view(args, view).map_err(|_| view_too_big())?;
                let answer = self
                    .proxy
                    .on(out, crate::call::at(&cx), point, args.bytes())
                    .map_err(PortError::Call)?;
                self.finish(&answer, cx.ledger)
            });
            return HookCall::Done(r);
        }
        let mut req = BufQueues::global().acquire(inst.max_out);
        if encode_view(&mut req, view).is_err() {
            return HookCall::Done(Err(view_too_big()));
        }
        HookCall::Io(Box::pin(async move {
            let mut drv = Driver::new(&*self.needs, self.caller(&cx));
            let owned = self
                .proxy
                .on_io(&mut drv, crate::call::at(&cx), req, point)
                .await
                .map_err(PortError::Call)?;
            self.finish(&owned.answer(), cx.ledger)
        }))
    }
}

fn view_too_big() -> PortError {
    PortError::Failed {
        code: failed::F_LIMIT,
        text: "the hook view does not fit the request buffer".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// Record all `METRIC` observations from an OK answer into `sink` (all-or-nothing, zero-alloc labels).
pub fn record_metrics(answer: &Answer<'_>, sink: &InstanceMetrics) -> Result<(), FaultReason> {
    decode_metrics(answer, &mut |m| sink.record_wire(m))
}

/// Decode the hook result once. Ordinary replies incur no extra walk for metrics.
pub(crate) fn decode_ok(
    answer: &Answer<'_>,
    scrub: &Scrub,
    sink: Option<&InstanceMetrics>,
) -> Result<HookAnswer, FaultReason> {
    let (out, has_metrics) = decode_fields(answer.records(), scrub).map_err(super::record_fault)?;
    if has_metrics {
        match sink {
            Some(sink) => record_metrics(answer, sink)?,
            None => decode_metrics(answer, &mut |_| {})?,
        }
    }
    Ok(out)
}

/// The verdict and hook-specific records. Validate any generic METRIC bodies as well.
pub fn decode_answer(recs: Records<'_>, scrub: &Scrub) -> Result<HookAnswer, RecErr> {
    let (out, has_metrics) = decode_fields(recs, scrub)?;
    if has_metrics {
        for rec in recs {
            let rec = rec?;
            if rec.tag == gtag::METRIC {
                busbar_plugin_sdk::host_side::answer::decode_metric(rec.body)?;
            }
        }
    }
    Ok(out)
}

fn decode_fields(recs: Records<'_>, scrub: &Scrub) -> Result<(HookAnswer, bool), RecErr> {
    let (read, has_metrics) = decode_verdict(recs)?;
    let out = HookAnswer {
        verb: read.verb,
        reject_status: read.reject_status,
        order: read.order,
        restrict: read.restrict,
        message: read.message.map(|m| fail_text(scrub, m).as_ref().into()),
        rewrite: read.rewrite.map(SecureVec::into_vec),
    };
    Ok((out, has_metrics))
}

/// Translate a `REFUSED` or `FAILED` hook answer into a scrubbed [`PortError`].
pub fn port_error(
    scrub: &Scrub,
    failed_answer: bool,
    code: u32,
    text: &str,
    retry_after_s: Option<u64>,
    backend_status: Option<u64>,
    error: Option<PluginCode>,
) -> PortError {
    let text: Box<str> = fail_text(scrub, text).as_ref().into();
    if failed_answer {
        PortError::Failed {
            code,
            text,
            retry_after_s,
            backend_status,
            error,
        }
    } else {
        PortError::Refused { code, text, error }
    }
}
