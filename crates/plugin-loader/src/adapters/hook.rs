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
use busbar_plugin_sdk::types::Status;

use crate::call::kinds::hook::Proxy;
use crate::instance::ErrorBook;
use busbar_ports::codec::hook::encode_view;
use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
use busbar_ports::metric::InstanceMetrics;
use busbar_ports::PluginCode;
use busbar_ports::{CallCx, PortError};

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
        let inst = self.proxy.instance();
        let status = answer.status;
        if status == Status::OK {
            // Metrics are only checked here: they are kept once the ledger takes the answer.
            let out = decode_ok(answer, &inst.scrub, None)
                .map_err(|e| PortError::Call(CallError::Fault(e)))?;
            super::record_ledger(answer, self.ledger.as_deref(), key)
                .and_then(|()| super::record_metrics(answer, self.metrics.as_deref()))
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

fn fault(e: RecErr) -> FaultReason {
    match e {
        RecErr::Unknown(t) => FaultReason::UnknownTag(t),
        e => FaultReason::BadRecords(e),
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
    let (out, has_metrics) = decode_fields(answer.records(), scrub).map_err(fault)?;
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
        rewrite: read.rewrite,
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

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::fail::failed;
    use busbar_plugin_sdk::fail::refused::R_POLICY;
    use busbar_plugin_sdk::kinds::hook::hook::{
        tag, Verdict as VerdictRec, VERB_ABSTAIN, VERB_PREFER, VERB_REJECT, VERB_RESTRICT,
        VERB_REWRITE,
    };
    use busbar_plugin_sdk::records::{Reply, Writer};

    fn scrub_with(secret: &[u8]) -> Scrub {
        Scrub::from_needles([secret])
    }

    fn verdict(r: &mut Reply, verb: u32, status: u32) {
        r.put_pod(
            tag::VERDICT,
            &VerdictRec {
                verb,
                reject_status: status,
            },
        )
        .unwrap();
    }

    #[test]
    fn an_answers_metric_records_reach_the_sink() {
        use busbar_plugin_sdk::records::metric::{MX_ADD, MX_COUNTER, MX_OBSERVE, MX_SUMMARY};
        use busbar_plugin_sdk::types::KindCode;
        use busbar_ports::metric::{Family, MetricDecl, Recorder, Sample, Scope, Value};
        /// Every observation here fits its declaration: an audited refusal is a failure.
        fn no_refusal(kind: &'static str, instance: &str, reason: &str) {
            panic!("{kind} `{instance}` audited a metric refusal: {reason}");
        }
        let decls = [
            MetricDecl {
                id: 1,
                kind: MX_COUNTER,
                name: "ranked_total",
                label_keys: &["tier", "region"],
            },
            MetricDecl {
                id: 2,
                kind: MX_SUMMARY,
                name: "score",
                label_keys: &[],
            },
        ];
        let labels = |set: &[(&str, &str)]| -> Vec<(String, String)> {
            [("kind", KindCode::Hook.word()), ("instance", "ranker")]
                .iter()
                .chain(set)
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };

        let recorder = Recorder::new(no_refusal);
        let metrics = recorder.declare(KindCode::Hook, "ranker", &decls).unwrap();
        let mut r = Reply::new();
        verdict(&mut r, VERB_ABSTAIN, 0);
        r.put_metric(1, MX_ADD, 2.0, &["gold", "eu"]).unwrap();
        r.put_metric(2, MX_OBSERVE, 0.5, &[]).unwrap();
        let answer = Answer::parse(Status::OK, r.as_bytes()).unwrap();
        record_metrics(&answer, &metrics).unwrap();
        assert_eq!(
            recorder.snapshot(Scope::Hooks),
            vec![
                Family {
                    name: "ranked_total".to_owned(),
                    kind: MX_COUNTER,
                    samples: vec![Sample {
                        labels: labels(&[("tier", "gold"), ("region", "eu")]),
                        value: Value::Counter(2.0),
                    }],
                },
                Family {
                    name: "score".to_owned(),
                    kind: MX_SUMMARY,
                    samples: vec![Sample {
                        labels: labels(&[]),
                        value: Value::Summary {
                            sum: 0.5,
                            count: 1,
                            min: 0.5,
                            max: 0.5,
                        },
                    }],
                },
            ]
        );

        let recorder = Recorder::new(no_refusal);
        let metrics = recorder.declare(KindCode::Hook, "ranker", &decls).unwrap();
        let mut r = Reply::new();
        verdict(&mut r, VERB_ABSTAIN, 0);
        r.put_metric(1, MX_ADD, 2.0, &["gold", "eu"]).unwrap();
        r.put(gtag::METRIC, b"short").unwrap();
        let answer = Answer::parse(Status::OK, r.as_bytes()).unwrap();
        assert!(record_metrics(&answer, &metrics).is_err());
        assert!(decode_ok(&answer, &Scrub::new(), None).is_err());
        assert!(
            recorder
                .snapshot(Scope::Hooks)
                .iter()
                .all(|family| family.samples.is_empty()),
            "a malformed METRIC recorded the well-formed one before it"
        );
    }

    #[test]
    fn fix1_a_hook_answer_the_ledger_refuses_records_no_metric() {
        use crate::chains::DeniedNeeds;
        use crate::host_fns::HOST;
        use crate::instance::SlotRecord;
        use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease};
        use busbar_plugin_sdk::ffi::image::Admitted;
        use busbar_plugin_sdk::hook;
        use busbar_plugin_sdk::host_side::caller::{CallStack, InstanceLimits};
        use busbar_plugin_sdk::host_side::driver::{Image, Instance, InstanceParts};
        use busbar_plugin_sdk::records::metric::MX_COUNTER;
        use busbar_plugin_sdk::types::KindCode;
        use busbar_ports::metric::{MetricDecl, Recorder, Scope};

        /// Abstains with one good sample and one ledger row the image never declared.
        mod billing {
            use busbar_plugin_sdk::fail::Fail;
            use busbar_plugin_sdk::hook;
            use busbar_plugin_sdk::host::Host;
            use busbar_plugin_sdk::need::ChainBytes;
            use busbar_plugin_sdk::plugin::{Endpoints, Open};
            use busbar_plugin_sdk::records::{metric::MX_ADD, Out, Writer};
            use busbar_plugin_sdk::types::Bytes;
            use busbar_plugin_sdk::Hook;

            pub struct Billing;

            impl Open for Billing {
                async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                    Ok(Billing)
                }
                fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                    Ok(())
                }
            }

            impl Hook for Billing {
                fn on(
                    &self,
                    _h: &Host,
                    _point: u32,
                    _view: Bytes<'_>,
                    out: &mut Out<'_>,
                ) -> Result<(), Fail> {
                    let verdict = hook::Verdict {
                        verb: hook::VERB_ABSTAIN,
                        reject_status: 0,
                    };
                    out.put_pod(hook::tag::VERDICT, &verdict)?;
                    out.put_metric(1, MX_ADD, 1.0, &[])?;
                    out.put_ledger("connections", 1)?;
                    Ok(())
                }
            }

            busbar_plugin_sdk::plugin!(Hook, Billing, name: "loader-fix1-billing-hook");
        }

        const MAX_OUT: usize = 1 << 16;
        let process = crate::test_host::shared_process().expect("the process plugin resources");
        let lease = process.slots().alloc(
            SlotRecord {
                kind: KindCode::Hook,
                name: Arc::from("billing"),
                scrub: Arc::new(Scrub::new()),
                errors: &ErrorBook::None,
                undeclared_warned: AtomicBool::new(false),
            },
            &crate::watchdog::describe_row(),
        );
        let admitted = Admitted::linked(&billing::PLUGIN).expect("the linked hook image admits");
        let mut out = OutLease::new(vec![0; 4096], MAX_OUT).expect("a free ACTIVE slot");
        let OpenAnswer::Done(Status::OK, Some(live)) =
            admitted.open::<hook::Marker>(&HOST, b"{}".to_vec(), 0, &mut out)
        else {
            panic!("open answers OK with INSTANCE");
        };
        drop(out);
        let inst = Instance::new(
            InstanceParts {
                image: Arc::new(Image::Linked),
                identity: Arc::from(env!("CARGO_PKG_NAME")),
                name: Arc::from("billing"),
                id: 1,
                slot: lease.slot(),
                cell: Arc::clone(lease.cell()),
                epoch: lease.epoch(),
                limits: InstanceLimits::default(),
                max_out: MAX_OUT,
                methods: hook::M_ON,
                facts: 0,
                scrub: Arc::new(Scrub::new()),
                tether: Box::new(lease),
            },
            live,
        );
        let recorder = Recorder::new(|_, _, reason| panic!("audited a metric refusal: {reason}"));
        let decl = MetricDecl {
            id: 1,
            kind: MX_COUNTER,
            name: "ranked_total",
            label_keys: &[],
        };
        let metrics = recorder.declare(KindCode::Hook, "billing", &[decl]);
        let adapter = HookAdapter::new(
            Proxy::bind(inst).expect("a hook instance"),
            Arc::new(DeniedNeeds),
            1 << hook::POINT_ROUTE,
            &ErrorBook::None,
        )
        .recording(Some(metrics.expect("a valid declaration")));
        let cx = CallCx {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(10),
            request_id: 1,
            stack: CallStack::default(),
            mono_ns: 0,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        let view = HookView {
            signals: &[],
            fields: &[],
            candidates: &[],
            budgets: &[],
            conversation: None,
            content_type: None,
            body: None,
            identity: None,
        };
        let HookCall::Done(answer) = adapter.on(cx, hook::POINT_ROUTE, &view) else {
            panic!("an image without `on_io` answers in place");
        };
        assert!(
            matches!(answer, Err(PortError::Call(CallError::Fault(_)))),
            "an undeclared ledger row faults the call: {answer:?}"
        );
        let families = recorder.snapshot(Scope::Hooks);
        assert!(
            families.iter().all(|family| family.samples.is_empty()),
            "a refused answer left a sample: {families:?}"
        );
    }

    #[test]
    fn an_abstain_is_an_empty_answer() {
        let mut r = Reply::new();
        verdict(&mut r, VERB_ABSTAIN, 0);
        let a = decode_answer(Records::new(r.as_bytes()), &Scrub::new()).unwrap();
        assert_eq!(a.verb, VERB_ABSTAIN);
        assert!(
            a.order.is_empty()
                && a.restrict.is_empty()
                && a.message.is_none()
                && a.rewrite.is_none()
        );
        assert_eq!(a.reject_status, None);
    }

    #[test]
    fn order_restrict_message_and_rewrite_come_through() {
        let mut r = Reply::new();
        verdict(&mut r, VERB_PREFER, 0);
        let order: Vec<u8> = [2u32, 0, 1].iter().flat_map(|n| n.to_le_bytes()).collect();
        r.put(tag::ORDER, &order).unwrap();
        r.put_text(tag::RESTRICT, "a").unwrap();
        r.put_text(tag::RESTRICT, "b").unwrap();
        r.put_text(tag::MESSAGE, "over budget").unwrap();
        r.put(tag::REWRITE, b"{\"messages\":[]}").unwrap();
        r.put_metric(1, 1, 1.0, &[]).unwrap();
        let a = decode_answer(Records::new(r.as_bytes()), &Scrub::new()).unwrap();
        assert_eq!(a.order, [2, 0, 1]);
        assert_eq!(
            a.restrict.iter().map(|s| &**s).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(a.message.as_deref(), Some("over budget"));
        assert_eq!(a.rewrite.as_deref(), Some(&b"{\"messages\":[]}"[..]));
    }

    #[test]
    fn only_a_reject_carries_a_status_and_zero_is_none() {
        let mut r = Reply::new();
        verdict(&mut r, VERB_REJECT, 429);
        assert_eq!(
            decode_answer(Records::new(r.as_bytes()), &Scrub::new())
                .unwrap()
                .reject_status,
            Some(429)
        );
        let mut r = Reply::new();
        verdict(&mut r, VERB_REJECT, 0);
        assert_eq!(
            decode_answer(Records::new(r.as_bytes()), &Scrub::new())
                .unwrap()
                .reject_status,
            None
        );
        let mut r = Reply::new();
        verdict(&mut r, VERB_RESTRICT, 429);
        assert_eq!(
            decode_answer(Records::new(r.as_bytes()), &Scrub::new())
                .unwrap()
                .reject_status,
            None
        );
    }

    #[test]
    fn a_malformed_answer_is_a_record_error() {
        let empty = Reply::new();
        assert!(decode_answer(Records::new(empty.as_bytes()), &Scrub::new()).is_err());
        let mut r = Reply::new();
        verdict(&mut r, 99, 0);
        assert!(decode_answer(Records::new(r.as_bytes()), &Scrub::new()).is_err());
        let mut r = Reply::new();
        verdict(&mut r, VERB_PREFER, 0);
        r.put(tag::ORDER, &[1, 2, 3]).unwrap();
        assert!(decode_answer(Records::new(r.as_bytes()), &Scrub::new()).is_err());
        let mut r = Reply::new();
        verdict(&mut r, VERB_PREFER, 0);
        r.put_text(tag::MESSAGE, "x").unwrap();
        r.put_text(tag::MESSAGE, "y").unwrap();
        assert!(decode_answer(Records::new(r.as_bytes()), &Scrub::new()).is_err());
    }

    #[test]
    fn a_rewrite_verdict_without_its_body_is_a_record_error() {
        let mut r = Reply::new();
        verdict(&mut r, VERB_REWRITE, 0);
        assert!(decode_answer(Records::new(r.as_bytes()), &Scrub::new()).is_err());
        let mut r = Reply::new();
        verdict(&mut r, VERB_REWRITE, 0);
        r.put_text(tag::MESSAGE, "rewritten").unwrap();
        assert!(decode_answer(Records::new(r.as_bytes()), &Scrub::new()).is_err());
        let mut r = Reply::new();
        verdict(&mut r, VERB_REWRITE, 0);
        r.put(tag::REWRITE, b"{\"messages\":[]}").unwrap();
        let a = decode_answer(Records::new(r.as_bytes()), &Scrub::new()).unwrap();
        assert_eq!(
            (a.verb, a.rewrite.as_deref()),
            (VERB_REWRITE, Some(&b"{\"messages\":[]}"[..]))
        );
    }

    #[test]
    fn a_message_is_scrubbed_before_it_is_cut() {
        let secret = b"s3cr3t-value-xyz";
        let mut r = Reply::new();
        verdict(&mut r, VERB_REJECT, 403);
        r.put_text(tag::MESSAGE, "denied for s3cr3t-value-xyz today")
            .unwrap();
        let a = decode_answer(Records::new(r.as_bytes()), &scrub_with(secret)).unwrap();
        let m = a.message.unwrap();
        assert!(!m.contains("s3cr3t"), "{m}");
        let long = format!("{}{}", "x".repeat(600), "tail");
        let mut r = Reply::new();
        verdict(&mut r, VERB_REJECT, 403);
        r.put_text(tag::MESSAGE, &long).unwrap();
        let a = decode_answer(Records::new(r.as_bytes()), &Scrub::new()).unwrap();
        assert_eq!(a.message.unwrap().len(), 512);
    }

    #[test]
    fn refused_has_no_facts_and_failed_maps_them() {
        let s = Scrub::new();
        let e = port_error(&s, false, R_POLICY, "no", Some(7), Some(503), None);
        assert_eq!(
            e,
            PortError::Refused {
                code: R_POLICY,
                text: "no".into(),
                error: None
            }
        );
        let e = port_error(
            &s,
            true,
            failed::F_UPSTREAM,
            "down",
            Some(30),
            Some(503),
            None,
        );
        assert_eq!(
            e,
            PortError::Failed {
                code: failed::F_UPSTREAM,
                text: "down".into(),
                retry_after_s: Some(30),
                backend_status: Some(503),
                error: None,
            }
        );
        let e = port_error(&s, true, failed::F_UPSTREAM, "down", None, None, None);
        assert!(matches!(
            e,
            PortError::Failed {
                retry_after_s: None,
                backend_status: None,
                ..
            }
        ));
    }

    #[test]
    fn a_port_error_text_never_carries_a_secret_or_exceeds_the_cut() {
        let s = scrub_with(b"hunter2-hunter2");
        let e = port_error(
            &s,
            true,
            failed::F_UNAVAILABLE,
            "bad hunter2-hunter2 here",
            None,
            None,
            None,
        );
        match e {
            PortError::Failed { text, .. } => assert!(!text.contains("hunter2")),
            other => panic!("{other:?}"),
        }
        let long = "y".repeat(2000);
        match port_error(&s, false, R_POLICY, &long, None, None, None) {
            PortError::Refused { text, .. } => assert_eq!(text.len(), 512),
            other => panic!("{other:?}"),
        }
    }
}
