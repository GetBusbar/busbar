// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §8.6, §11.3: the once rules and the order of a session's answers, through a scripted plane. The plane
//! itself is exercised by the image arms; these run the part core owns.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use busbar_plugin_abi::plane::{
    ATT_DECLINE, ATT_HARD, ATT_RELAY, ATT_RETRY, AUDIT_APPLIED, AUDIT_REJECTED, FROM_CLIENT,
    FROM_CORE, FROM_UPSTREAM, SRC_REPORTED,
};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::{FactRef, FactVal, PortError};

use super::{render, run_local, Calls, Effects, Origin, SessionError, Task, ToClient, Violation};
use crate::plane_driver::port_auth::refuse;
use crate::plane_driver::usage::UsageInvalid;

#[path = "selected_policy_runtime_tests.rs"]
mod current_policy;

#[path = "port_translation_tests.rs"]
mod translation;

/// One scripted sink item.
#[derive(Clone)]
enum It {
    Prepared(
        &'static [(
            &'static str,
            busbar_ports::codec::fallback_wire::EstimateValue,
        )],
    ),
    /// [`It::Prepared`] stated for attempt `n`: a retry's preparation names its own attempt.
    PreparedAt(
        u32,
        &'static [(
            &'static str,
            busbar_ports::codec::fallback_wire::EstimateValue,
        )],
    ),
    /// UP_NEW: opens upstream exchange `n` on the session's current target.
    UpNew(u32),
    UpMethod,
    UpEnd,
    /// UP_OPEN: the request body of the open exchange is opened.
    UpOpen,
    /// UP_CARRIER: opens exchange 0 on this carrier.
    UpCarrier(u32),
    AttemptUsage,
    SelectedResource,
    /// [`It::SelectedResource`] stated for attempt `n`.
    SelectedResourceAt(u32),
    ResourceEcho,
    Respond(u16),
    Header(&'static str, &'static [u8]),
    Body(&'static [u8]),
    Conversation(&'static [u8]),
    Trailers,
    End,
    Forward,
    Want(u32, u64),
    /// A text want (e.g. `W_MEMBER`).
    WantText(u32, &'static str),
    Emit(u64, &'static [u8]),
    Finish,
    /// An item a later slice drives.
    Lookup,
    Usage(&'static str, u64, u32, u32),
    Expect(&'static str),
    Attempt(u32),
    Audit(u32, &'static str, &'static str),
}

fn play(items: &[It], sink: &mut dyn FnMut(PlaneOut<'_>)) {
    for it in items {
        sink(match it {
            It::Prepared(entries) | It::PreparedAt(_, entries) => {
                use busbar_ports::codec::fallback_wire as wire;
                let attempt = match it {
                    It::PreparedAt(attempt, _) => *attempt,
                    _ => 1,
                };
                let mut records = busbar_plugin_abi::records::Reply::new();
                let entries: Vec<_> = entries
                    .iter()
                    .map(|(class, value)| wire::Estimate {
                        class,
                        value: *value,
                    })
                    .collect();
                wire::write_prepared_estimates(
                    &mut records,
                    wire::SelectedResource {
                        attempt,
                        exchange: 0,
                        resource: "configured",
                    },
                    &entries,
                )
                .unwrap();
                let record = busbar_plugin_abi::records::Records::new(records.as_bytes())
                    .next()
                    .unwrap()
                    .unwrap();
                sink(PlaneOut::PreparedEstimates(
                    wire::decode_prepared(record).unwrap(),
                ));
                continue;
            }
            It::UpNew(exchange) => PlaneOut::UpNew {
                exchange: *exchange,
                carrier: busbar_plugin_abi::plane::CARRIER_DEFAULT,
                outbound: busbar_plugin_abi::plane::OUTBOUND_DEFAULT,
            },
            It::UpMethod => PlaneOut::UpMethod("POST"),
            It::UpEnd => PlaneOut::UpEnd,
            It::UpOpen => PlaneOut::UpOpen,
            It::UpCarrier(carrier) => PlaneOut::UpCarrier {
                carrier: *carrier,
                outbound: 0,
            },
            It::AttemptUsage => {
                PlaneOut::AttemptUsage(busbar_ports::codec::fallback_wire::AttemptUsage {
                    attempt: 1,
                    class: "tokens",
                    amount: 7,
                    scale: 0,
                    source: busbar_ports::codec::fallback_wire::UsageSource::Reported,
                })
            }
            It::SelectedResource | It::SelectedResourceAt(_) => {
                PlaneOut::SelectedResource(busbar_ports::codec::fallback_wire::SelectedResource {
                    attempt: match it {
                        It::SelectedResourceAt(attempt) => *attempt,
                        _ => 1,
                    },
                    exchange: 0,
                    resource: "configured",
                })
            }
            It::ResourceEcho => {
                PlaneOut::ResourceEcho(busbar_plugin_abi::resource_admission::DescriptorEcho {
                    invocation: 7,
                    generation: 8,
                    route: 9,
                    descriptor: 10,
                    instance: "seat",
                })
            }
            It::Respond(status) => PlaneOut::Respond { status: *status },
            It::Header(n, v) => PlaneOut::Header(n, v),
            It::Body(b) => PlaneOut::Body(b),
            It::Conversation(b) => PlaneOut::Conversation(b),
            It::Trailers => PlaneOut::Trailers,
            It::End => PlaneOut::End,
            It::Forward => PlaneOut::Forward { stream: true },
            It::Want(k, v) => PlaneOut::Want(*k, FactRef::U(*v)),
            It::WantText(k, v) => PlaneOut::Want(*k, FactRef::Text(v)),
            It::Emit(carrier, b) => PlaneOut::Emit {
                carrier: *carrier,
                bytes: b,
            },
            It::Finish => PlaneOut::Finish,
            It::Lookup => PlaneOut::Lookup {
                flags: 0,
                limit: 1,
                key: b"k",
            },
            It::Usage(class, amount, scale, source) => PlaneOut::Usage {
                class,
                amount: *amount,
                scale: *scale,
                source: *source,
            },
            It::Expect(class) => PlaneOut::Expect {
                class,
                amount: 10,
                scale: 0,
            },
            It::Attempt(verdict) => PlaneOut::Attempt {
                verdict: *verdict,
                class: 0,
                retry_after_s: 0,
                reason: "r",
            },
            It::Audit(verdict, action, resource) => PlaneOut::Audit {
                verdict: *verdict,
                action,
                resource,
            },
        });
    }
}

#[test]
fn command_callback_rejects_trailing_effects_and_duplicate_channels() {
    use busbar_plugin_abi::plane::{CARRIER_STDIO, CH_FRAME_NDJSON};
    for duplicate in [false, true] {
        let effects = Emitted::default();
        let mut once = super::Once::default();
        let mut answer = super::Answer::default();
        let channel = || PlaneOut::Channel {
            exchange: 1,
            carrier: CARRIER_STDIO,
            flags: 0,
            framing: CH_FRAME_NDJSON,
            key: "command",
            head: busbar_plugin_abi::records::Records::new(&[]),
        };
        answer.take(&channel(), Origin::Channel, &mut once, &effects);
        assert_eq!(answer.intents.len(), 1);
        assert!(answer.violation.is_none());
        answer.take(
            &if duplicate {
                channel()
            } else {
                PlaneOut::Emit {
                    carrier: 1,
                    bytes: b"forbidden",
                }
            },
            Origin::Channel,
            &mut once,
            &effects,
        );
        assert!(answer.violation.is_some());
        assert!(effects.0.lock().unwrap().is_empty());
    }
}

#[test]
fn an_unadmitted_resource_echo_cannot_be_ignored_in_request() {
    let script = Script {
        request: vec![It::Emit(5, b"must stay private"), It::ResourceEcho],
        ..Script::default()
    };
    let fx = Emitted::default();
    assert!(Task::begin(&script, &req(), b"", &fx).is_err());
    assert!(fx.0.lock().unwrap().is_empty());
}

#[test]
fn unadmitted_attempt_records_cannot_release_an_answer_prefix() {
    for record in [It::AttemptUsage, It::SelectedResource] {
        let script = Script {
            classes: declared(&["tokens"]),
            request: vec![
                It::Emit(1, b"held"),
                It::Usage("tokens", 3, 0, SRC_REPORTED),
                record,
            ],
            ..Script::default()
        };
        let effects = Emitted::default();
        assert!(matches!(
            Task::begin(&script, &req(), b"", &effects),
            Err(SessionError::Violation(Violation::BadRecords))
        ));
        assert!(effects.0.lock().unwrap().is_empty());
        assert!(script.dropped.load(Ordering::SeqCst));
    }
}

#[test]
fn the_actual_resource_echo_is_retained_on_exchange_zero() {
    use busbar_plugin_abi::resource_admission::DescriptorEcho;
    let echo = DescriptorEcho {
        invocation: 7,
        generation: 8,
        route: 9,
        descriptor: 10,
        instance: "seat",
    };
    for echo_first in [false, true] {
        let mut answer = super::Answer::default();
        let mut once = super::Once::default();
        let fx = Emitted::default();
        let mut take = |out| answer.take(&out, Origin::Upstream, &mut once, &fx);
        if echo_first {
            take(PlaneOut::ResourceEcho(echo));
        }
        take(PlaneOut::UpCarrier {
            carrier: 0,
            outbound: 0,
        });
        take(PlaneOut::UpMethod("POST"));
        take(PlaneOut::UpPath("/configured"));
        if !echo_first {
            take(PlaneOut::ResourceEcho(echo));
        }
        take(PlaneOut::UpEnd);
        let answer = answer.seal();
        assert_eq!(answer.violation, None);
        assert_eq!(answer.exchanges.len(), 1);
        assert_eq!(
            answer.exchanges[0]
                .resource_echo
                .as_ref()
                .unwrap()
                .borrowed(),
            echo
        );
    }
}

#[test]
fn an_unsolicited_upstream_echo_releases_neither_emits_nor_usage() {
    let script = Script {
        classes: declared(&["requests"]),
        upstream_items: Mutex::new(VecDeque::from([vec![
            It::Emit(5, b"must stay private"),
            It::Usage("requests", 3, 0, SRC_REPORTED),
            It::ResourceEcho,
        ]])),
        ..Script::default()
    };
    let fx = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert!(task.upstream(&target(), &fx).is_err());
    assert!(fx.0.lock().unwrap().is_empty());
    assert!(task.usage().is_empty());
    assert!(!task.open());
}

/// A session handle that says when it was dropped (a drop without `end` is a cancel).
#[test]
fn complete_preparation_requires_every_declared_class_before_any_effect() {
    use busbar_ports::codec::fallback_wire::{self as wire, EstimateValue};
    const COMPLETE: &[(&str, EstimateValue)] = &[
        ("tokens", EstimateValue::Unknown),
        (
            "requests",
            EstimateValue::Known {
                amount: 1,
                scale: 0,
            },
        ),
    ];
    const PARTIAL: &[(&str, EstimateValue)] = &[("tokens", EstimateValue::Unknown)];
    for (entries, valid) in [(PARTIAL, false), (COMPLETE, true)] {
        let script = Script {
            facts: busbar_ports::codec::fallback_wire::words::FB_PREPARED_ESTIMATES,
            classes: ["tokens", "requests"]
                .into_iter()
                .map(|class| busbar_ports::plane::UsageClass {
                    class: class.into(),
                    unit: 0,
                    expected_units: None,
                })
                .collect(),
            upstream_items: Mutex::new(VecDeque::from([vec![
                It::Emit(1, b"held"),
                It::SelectedResource,
                It::Prepared(entries),
                It::UpMethod,
                It::UpEnd,
            ]])),
            ..Script::default()
        };
        let mut admission = busbar_plugin_abi::records::Reply::new();
        wire::write_selected(
            &mut admission,
            wire::SelectedResource {
                attempt: 1,
                exchange: 0,
                resource: "configured",
            },
        )
        .unwrap();
        let mut input = target();
        input.admission = admission.as_bytes();
        let effects = Emitted::default();
        let (mut task, _) = Task::begin(&script, &req(), b"", &effects).unwrap();
        let result = task.upstream(&input, &effects);
        assert_eq!(result.is_ok(), valid);
        assert_eq!(!effects.0.lock().unwrap().is_empty(), valid);
        if !valid {
            assert!(!task.open());
        }
    }
}

#[test]
fn owned_selected_preparation_retains_complete_actual_estimates() {
    use busbar_ports::codec::fallback_wire::EstimateValue;
    let script = Script {
        facts: busbar_ports::codec::fallback_wire::words::FB_PREPARED_ESTIMATES,
        classes: vec![busbar_ports::plane::UsageClass {
            class: "tokens".into(),
            unit: busbar_plugin_abi::plane::UNIT_COUNT,
            expected_units: None,
        }],
        upstream_items: Mutex::new(VecDeque::from([vec![
            It::SelectedResource,
            It::Prepared(&[("tokens", EstimateValue::Unknown)]),
            It::UpMethod,
            It::UpEnd,
        ]])),
        ..Script::default()
    };
    let candidate = crate::plane_driver::port_upstream::Candidate {
        member_set: "actual-pool".into(),
        qualified_member: "seat\u{1f}actual-model".into(),
        identity: crate::plane_driver::port_upstream::TargetIdentity::Catalog {
            wire_format: "actual-dialect".into(),
            wire_name: "actual-wire-model".into(),
        },
        resource: Some("configured".into()),
        upstream: "actual-model".into(),
        provider: "{}".into(),
        base_path: "".into(),
        flags: 0,
        params: vec![],
    };
    let effects = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &effects).unwrap();
    let prepared = task
        .prepare_selected(&candidate, 1, "request-dialect", "request-model", &effects)
        .unwrap()
        .unwrap();
    assert_eq!(prepared.target(), &candidate);
    assert_eq!(prepared.attempt(), 1);
    assert_eq!(prepared.route(), req().route);
    assert_eq!(prepared.exchange().method.as_deref(), Some("POST"));
    assert!(prepared.exchange().end);
    assert!(effects.0.lock().unwrap().is_empty());
}

#[test]
fn selected_sender_has_no_borrowed_legacy_fallback() {
    use crate::plane_driver::port_egress::OwnedPreparation;
    use crate::plane_driver::port_upstream::{
        Candidate, SendFailed, TargetIdentity, UpOpen, UpSend, Whole,
    };
    struct Legacy;
    impl UpSend for Legacy {
        type Rest<'a> = Whole;

        async fn open<'a>(
            &'a mut self,
            _: &'a Candidate,
            _: super::UpExchange,
        ) -> Result<UpOpen<Whole>, SendFailed> {
            panic!("an owned selected preparation must never fall back to legacy send")
        }
    }
    let script = Script {
        upstream_items: Mutex::new(VecDeque::from([vec![It::UpMethod, It::UpEnd]])),
        ..Script::default()
    };
    let effects = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &effects).unwrap();
    let candidate = Candidate {
        member_set: "pool".into(),
        qualified_member: "seat\u{1f}member".into(),
        identity: TargetIdentity::Registration,
        resource: None,
        upstream: "member".into(),
        provider: "{}".into(),
        base_path: "".into(),
        flags: 0,
        params: vec![],
    };
    let prepared = task
        .prepare_selected(&candidate, 1, "dialect", "model", &effects)
        .unwrap()
        .unwrap();
    assert!(super::finish(Legacy.open_selected(OwnedPreparation::new(prepared, None))).is_err());
}

#[test]
fn later_forward_rejects_prior_attempt_owned_session_usage() {
    let script = Script {
        facts: busbar_ports::codec::fallback_wire::words::FB_ATTEMPT_USAGE,
        classes: vec![busbar_ports::plane::UsageClass {
            class: "tokens".into(),
            unit: busbar_plugin_abi::plane::UNIT_COUNT,
            expected_units: None,
        }],
        attempt_classes: vec!["tokens".into()],
        request: vec![It::Usage("tokens", 0, 0, SRC_REPORTED)],
        pieces: Mutex::new(VecDeque::from([vec![It::Emit(1, b"held"), It::Forward]])),
        ..Script::default()
    };
    let effects = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &effects).unwrap();
    assert!(matches!(
        task.piece(FROM_CORE, 0, 0, b"", &effects),
        Err(SessionError::Violation(Violation::BadRecords))
    ));
    assert!(effects.0.lock().unwrap().is_empty());
}

struct Live(Arc<AtomicBool>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Script {
    facts: u64,
    classes: Vec<busbar_ports::plane::UsageClass>,
    attempt_classes: Vec<Box<str>>,
    request: Vec<It>,
    pieces: Mutex<VecDeque<Vec<It>>>,
    end: Vec<It>,
    render: Vec<It>,
    fail_render: bool,
    upstream_items: Mutex<VecDeque<Vec<It>>>,
    refuse_request: bool,
    refuse_rewrite: bool,
    dropped: Arc<AtomicBool>,
}

fn refused() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Script {
    type Session = Live;

    fn usage_metadata(&self) -> (u64, Arc<[busbar_ports::plane::UsageClass]>, Arc<[Box<str>]>) {
        (
            self.facts,
            self.classes.as_slice().into(),
            self.attempt_classes.as_slice().into(),
        )
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        if self.refuse_request {
            return Err(refused());
        }
        play(&self.request, sink);
        Ok(Live(Arc::clone(&self.dropped)))
    }

    fn piece(
        &self,
        _: &mut Live,
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let items = self.pieces.lock().unwrap().pop_front().unwrap_or_default();
        play(&items, sink);
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut Live,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        if self.refuse_rewrite {
            return Err(PortError::Refused {
                code: busbar_plugin_abi::fail::refused::R_INVALID,
                text: "rewrite does not fit this request".into(),
                error: None,
            });
        }
        Ok(())
    }

    fn end(&self, s: Live, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        play(&self.end, sink);
        // `end` consumes the session: it is not a cancel.
        std::mem::forget(s);
        Ok(())
    }

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<Live, PortError> {
        Err(refused())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        if self.fail_render {
            return Err(refused());
        }
        play(&self.render, sink);
        Ok(())
    }

    fn upstream(
        &self,
        _: &mut Live,
        _: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let items = self
            .upstream_items
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_default();
        play(&items, sink);
        Ok(())
    }
}

#[derive(Default)]
struct Emitted(Mutex<Vec<(u64, Vec<u8>)>>);

impl Effects for Emitted {
    fn emit(&self, carrier: u64, bytes: &[u8]) {
        self.0.lock().unwrap().push((carrier, bytes.to_vec()));
    }
}

fn req() -> PlaneIn<'static> {
    PlaneIn {
        route: 1,
        flags: 0,
        auth: 1,
        method: "POST",
        path: "/x",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

fn pieces(script: &Script, answers: Vec<Vec<It>>) {
    *script.pieces.lock().unwrap() = answers.into();
}

#[test]
fn a_forward_with_its_wants_is_one_forward() {
    let script = Script {
        request: vec![It::Forward, It::Want(0x100, 7)],
        ..Script::default()
    };
    let fx = Emitted::default();
    let (task, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    let forward = first.forward.unwrap();
    assert!(forward.stream);
    assert_eq!(forward.wants().to_vec(), vec![(0x100, FactVal::U(7))]);
    assert!(first.client.is_empty());
    assert!(task.open());
}

#[test]
fn a_hook_projection_is_driven_without_exposing_it_to_the_client() {
    let script = Script {
        request: vec![
            It::Conversation(br#"{"messages":[{"role":"user","text":"private"}]}"#),
            It::Forward,
        ],
        ..Script::default()
    };
    let mut request = req();
    request.flags = busbar_plugin_abi::plane::RQ_PROJECT;
    let fx = Emitted::default();
    let (task, first) = Task::begin(&script, &request, b"", &fx).unwrap();
    assert!(!first.later, "CONVERSATION is a native hook projection");
    assert_eq!(
        first.conversation.as_deref(),
        Some(br#"{"messages":[{"role":"user","text":"private"}]}"#.as_slice()),
        "the stage receives the plane's exact projection"
    );
    assert!(first.client.is_empty(), "projection is never client output");
    assert!(first.forward.is_some());
    assert!(task.open());
}

#[test]
fn an_inapplicable_hook_rewrite_keeps_the_original_session() {
    let script = Script {
        request: vec![It::Forward],
        refuse_rewrite: true,
        ..Script::default()
    };
    let fx = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"original", &fx).unwrap();
    let result = task.rewrite(br#"{"messages":[]}"#, &fx);
    assert!(matches!(
        result,
        Err(SessionError::Port(PortError::Refused {
            code: busbar_plugin_abi::fail::refused::R_INVALID,
            ..
        }))
    ));
    assert!(task.open(), "IF §8.6 keeps the original after R_INVALID");
    assert!(!script.dropped.load(Ordering::SeqCst));
    task.end(&fx).expect("original session still ends normally");
}

#[test]
fn a_second_forward_ends_the_session_and_cancels_it() {
    let script = Script {
        request: vec![It::Forward],
        ..Script::default()
    };
    pieces(&script, vec![vec![It::Forward]]);
    let fx = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
    let err = task.piece(FROM_CORE, 0, 0, b"", &fx).unwrap_err();
    assert!(matches!(
        err,
        SessionError::Violation(Violation::SecondForward)
    ));
    assert!(!task.open());
    assert!(script.dropped.load(Ordering::SeqCst), "cancelled by drop");
    assert!(matches!(task.end(&fx), Err(SessionError::Over)));
}

#[test]
fn a_deferred_forward_in_a_from_core_answer_is_the_first_forward() {
    let script = Script::default();
    pieces(&script, vec![vec![It::Forward, It::Want(0x104, 3)]]);
    let fx = Emitted::default();
    let (mut task, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert!(first.forward.is_none());
    let answer = task.piece(FROM_CORE, 0, 0, b"", &fx).unwrap();
    assert_eq!(
        answer.forward.unwrap().wants().to_vec(),
        vec![(0x104, FactVal::U(3))]
    );
}

/// C-PLANE-DEFERRED-FORWARD (ABI-MIN3-INTERFACE §14; the arm busbar-plugin-test `c_plane_deferred_forward.rs`
/// named), the FAULT arms not covered beside it: a deferred FORWARD (in a `piece(FROM_CORE)` answer, here the
/// `P_LOOKUP` of the `request` answer's LOOKUP) comes "with no intent" (IF plane.rs `piece`, round 18): a FORWARD
/// beside an intent, in either order, is FAULT and the session is cancelled. The writes it may carry (STORE,
/// DELETE, COMMIT) are not intents in that sense, and a FORWARD with only its wants is the first FORWARD.
#[test]
fn c_plane_deferred_forward_beside_an_intent_is_a_fault() {
    use busbar_plugin_abi::plane::{P_LOOKUP, W_MEMBER};
    for (order, answer) in [
        (
            "FORWARD then LOOKUP",
            vec![It::Forward, It::WantText(W_MEMBER, "m"), It::Lookup],
        ),
        (
            "LOOKUP then FORWARD",
            vec![It::Lookup, It::Forward, It::WantText(W_MEMBER, "m")],
        ),
    ] {
        let script = Script {
            request: vec![It::Lookup],
            ..Script::default()
        };
        pieces(&script, vec![answer]);
        let fx = Emitted::default();
        let (mut task, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
        assert!(
            first.forward.is_none(),
            "{order}: the request did not forward"
        );
        assert_eq!(
            first.intents.len(),
            1,
            "{order}: the request asked one LOOKUP"
        );
        let err = task.piece(FROM_CORE, 0, P_LOOKUP, b"", &fx).unwrap_err();
        assert!(
            matches!(err, SessionError::Violation(_)),
            "{order}: a deferred FORWARD beside an intent is FAULT: {err:?}"
        );
        assert!(!task.open(), "{order}: the session ends");
        assert!(
            script.dropped.load(Ordering::SeqCst),
            "{order}: the session is cancelled by drop"
        );
    }

    // The control: the same deferred FORWARD with its wants alone is the session's first FORWARD.
    let script = Script {
        request: vec![It::Lookup],
        ..Script::default()
    };
    pieces(
        &script,
        vec![vec![It::Forward, It::WantText(W_MEMBER, "m")]],
    );
    let fx = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
    let answer = task.piece(FROM_CORE, 0, P_LOOKUP, b"", &fx).unwrap();
    assert!(answer.forward.is_some());
    assert!(answer.intents.is_empty());
    assert!(task.open());
}

/// C-PLANE-DEFERRED-FORWARD: UP_NEW opens an exchange "on the session's current target (round 18: set by FORWARD,
/// in `request` or deferred in `piece`; none yet = FAULT)" (IF plane.rs `UpNew`). A session that has not
/// forwarded has no target: an UP_NEW in its `piece(FROM_CORE)` answer is FAULT and the session is cancelled.
#[test]
fn c_plane_deferred_forward_up_new_before_any_forward_is_a_fault() {
    use busbar_plugin_abi::plane::P_LOOKUP;
    let script = Script {
        request: vec![It::Lookup],
        ..Script::default()
    };
    pieces(&script, vec![vec![It::UpNew(1), It::UpMethod, It::UpEnd]]);
    let fx = Emitted::default();
    let (mut task, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert!(first.forward.is_none());
    let err = task.piece(FROM_CORE, 0, P_LOOKUP, b"", &fx).unwrap_err();
    assert!(
        matches!(err, SessionError::Violation(_)),
        "an UP_NEW before any FORWARD is FAULT: {err:?}"
    );
    assert!(!task.open());
    assert!(script.dropped.load(Ordering::SeqCst));
}

#[test]
fn a_forward_after_the_response_began_is_late() {
    let script = Script {
        request: vec![It::Respond(200)],
        ..Script::default()
    };
    pieces(&script, vec![vec![It::Forward]]);
    let fx = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
    let err = task.piece(FROM_CORE, 0, 0, b"", &fx).unwrap_err();
    assert!(matches!(
        err,
        SessionError::Violation(Violation::LateForward)
    ));
    assert!(script.dropped.load(Ordering::SeqCst));
}

#[test]
fn a_forward_beside_a_to_client_item_is_late() {
    let script = Script {
        request: vec![It::Respond(200), It::Forward],
        ..Script::default()
    };
    let fx = Emitted::default();
    let err = Task::begin(&script, &req(), b"", &fx).err().unwrap();
    assert!(matches!(
        err,
        SessionError::Violation(Violation::LateForward)
    ));
    assert!(script.dropped.load(Ordering::SeqCst));
}

#[test]
fn a_forward_in_a_client_or_upstream_answer_is_out_of_place() {
    for from in [FROM_CLIENT, FROM_UPSTREAM] {
        let script = Script::default();
        pieces(&script, vec![vec![It::Forward]]);
        let fx = Emitted::default();
        let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
        let err = task.piece(from, 0, 0, b"", &fx).unwrap_err();
        assert!(matches!(
            err,
            SessionError::Violation(Violation::ForwardOutOfPlace(Origin::Piece(f))) if f == from
        ));
    }
}

#[test]
fn a_forward_in_the_end_answer_is_out_of_place() {
    let script = Script {
        end: vec![It::Forward],
        ..Script::default()
    };
    let fx = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert!(matches!(
        task.end(&fx),
        Err(SessionError::Violation(Violation::ForwardOutOfPlace(
            Origin::End
        )))
    ));
}

#[test]
fn a_body_after_the_response_end_is_refused() {
    let script = Script {
        request: vec![It::Respond(200), It::End],
        end: vec![It::Body(b"late")],
        ..Script::default()
    };
    let fx = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert!(matches!(
        task.end(&fx),
        Err(SessionError::Violation(Violation::AfterEnd))
    ));
}

#[test]
fn trailers_follow_the_body_and_carry_the_headers_after_them() {
    let script = Script {
        request: vec![
            It::Respond(200),
            It::Header("content-type", b"application/grpc"),
            It::Body(b"b"),
            It::Trailers,
            It::Header("grpc-status", b"0"),
            It::End,
        ],
        ..Script::default()
    };
    let fx = Emitted::default();
    let (_, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert_eq!(
        first.client,
        vec![
            ToClient::Head {
                status: 200,
                fields: vec![(b"content-type".to_vec(), b"application/grpc".to_vec())],
            },
            ToClient::Body(b"b".to_vec()),
            ToClient::Trailers(vec![(b"grpc-status".to_vec(), b"0".to_vec())]),
            ToClient::End,
        ]
    );
}

#[test]
fn a_trailers_only_answer_has_a_head_then_trailers_and_no_body() {
    let script = Script {
        request: vec![
            It::Respond(200),
            It::Header("content-type", b"application/grpc"),
            It::Trailers,
            It::Header("grpc-status", b"7"),
            It::End,
        ],
        ..Script::default()
    };
    let fx = Emitted::default();
    let (_, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert!(matches!(
        first.client[0],
        ToClient::Head { status: 200, .. }
    ));
    assert!(matches!(first.client[1], ToClient::Trailers(_)));
    assert_eq!(first.client[2], ToClient::End);
    assert_eq!(first.client.len(), 3);
}

/// PROOF-093-D:181 (cut-root/TESTS.tsv:78, owed by P095): an answer whose closing fields are folded
/// into its head (the plane writes them as head fields and writes no TRAILERS) is a head and its end:
/// core adds no `trailer` field to the head and hands out no trailers item, so nothing advertises a
/// trailer block the answer never sends. The same fields after TRAILERS are the trailer block.
#[test]
fn folded_closing_fields_do_not_advertise_a_trailer_block() {
    let folded = Script {
        request: vec![
            It::Respond(200),
            It::Header("content-type", b"application/test-framed"),
            It::Header("x-retained", b"head-value"),
            It::Header("frame-status", b"5"),
            It::Header("frame-details", b"details"),
            It::End,
        ],
        ..Script::default()
    };
    let fx = Emitted::default();
    let (_, first) = Task::begin(&folded, &req(), b"", &fx).unwrap();
    assert_eq!(
        first.client,
        vec![
            ToClient::Head {
                status: 200,
                fields: vec![
                    (
                        b"content-type".to_vec(),
                        b"application/test-framed".to_vec()
                    ),
                    (b"x-retained".to_vec(), b"head-value".to_vec()),
                    (b"frame-status".to_vec(), b"5".to_vec()),
                    (b"frame-details".to_vec(), b"details".to_vec()),
                ],
            },
            ToClient::End,
        ],
        "the folded closing fields ride the head; no trailers item and no body follow"
    );
    let ToClient::Head { fields, .. } = &first.client[0] else {
        unreachable!("the first item is the head");
    };
    assert!(
        !fields
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(b"trailer")),
        "core advertises no trailer block for an answer that sends none"
    );

    // The neighbour: the same closing fields after TRAILERS are the answer's trailer block.
    let trailing = Script {
        request: vec![
            It::Respond(200),
            It::Header("content-type", b"application/test-framed"),
            It::Trailers,
            It::Header("frame-status", b"5"),
            It::End,
        ],
        ..Script::default()
    };
    let (_, first) = Task::begin(&trailing, &req(), b"", &fx).unwrap();
    assert_eq!(
        first.client,
        vec![
            ToClient::Head {
                status: 200,
                fields: vec![(
                    b"content-type".to_vec(),
                    b"application/test-framed".to_vec()
                )],
            },
            ToClient::Trailers(vec![(b"frame-status".to_vec(), b"5".to_vec())]),
            ToClient::End,
        ]
    );
}

#[test]
fn an_emit_reaches_its_effect_in_sink_order_and_is_not_a_client_item() {
    let script = Script {
        request: vec![It::Emit(5, b"a"), It::Body(b"r"), It::Emit(5, b"b")],
        ..Script::default()
    };
    let fx = Emitted::default();
    let (_, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert_eq!(
        *fx.0.lock().unwrap(),
        vec![(5, b"a".to_vec()), (5, b"b".to_vec())]
    );
    assert_eq!(first.client, vec![ToClient::Body(b"r".to_vec())]);
}

#[test]
fn a_refused_request_has_no_session() {
    let script = Script {
        refuse_request: true,
        ..Script::default()
    };
    let fx = Emitted::default();
    assert!(matches!(
        Task::begin(&script, &req(), b"", &fx).err(),
        Some(SessionError::Port(PortError::Refused { .. }))
    ));
}

#[test]
fn a_local_answer_joins_the_request_and_end_answers_in_order() {
    let script = Script {
        request: vec![It::Respond(200), It::Body(b"a")],
        end: vec![It::Body(b"b"), It::End, It::Finish],
        ..Script::default()
    };
    let fx = Emitted::default();
    let local = run_local(&script, &req(), b"", &fx).unwrap();
    assert_eq!(
        local.client,
        vec![
            ToClient::Head {
                status: 200,
                fields: Vec::new()
            },
            ToClient::Body(b"a".to_vec()),
            ToClient::Body(b"b".to_vec()),
            ToClient::End,
        ]
    );
    assert!(
        !script.dropped.load(Ordering::SeqCst),
        "ended, not cancelled"
    );
}

#[test]
fn a_forward_or_an_undriven_item_is_not_a_local_answer() {
    for request in [vec![It::Forward], vec![It::Lookup]] {
        let script = Script {
            request,
            ..Script::default()
        };
        let fx = Emitted::default();
        assert!(matches!(
            run_local(&script, &req(), b"", &fx),
            Err(SessionError::NotDriven)
        ));
        assert!(script.dropped.load(Ordering::SeqCst));
    }
}

fn denial() -> crate::refusal::ClientRefusal {
    crate::refusal::ClientRefusal {
        status: 401,
        code: 7,
        text: "authentication required".into(),
    }
}

#[test]
fn a_render_is_the_plane_s_own_head_body_and_end() {
    let script = Script {
        render: vec![
            It::Respond(401),
            It::Header("content-type", b"application/json"),
            It::Body(b"{\"error\":1}"),
            It::End,
        ],
        ..Script::default()
    };
    let fx = Emitted::default();
    let items = render(&script, &req(), 1, b"", &fx).unwrap();
    assert!(matches!(items[0], ToClient::Head { status: 401, .. }));
    assert_eq!(items[1], ToClient::Body(b"{\"error\":1}".to_vec()));
    assert_eq!(items[2], ToClient::End);
}

#[test]
fn a_render_that_forwards_or_carries_an_intent_is_refused() {
    for items in [vec![It::Forward], vec![It::Lookup]] {
        let script = Script {
            render: items,
            ..Script::default()
        };
        let fx = Emitted::default();
        assert!(render(&script, &req(), 1, b"", &fx).is_err());
    }
}

#[test]
fn a_refusal_is_rendered_by_the_plane_and_falls_back_to_core_s_text_when_it_cannot() {
    let fx = Emitted::default();
    let rendering = Script {
        render: vec![It::Respond(401), It::Body(b"plane words"), It::End],
        ..Script::default()
    };
    let items = refuse(&rendering, &req(), &denial(), &fx);
    assert_eq!(items[1], ToClient::Body(b"plane words".to_vec()));
    let failing = Script {
        fail_render: true,
        ..Script::default()
    };
    let items = refuse(&failing, &req(), &denial(), &fx);
    assert!(matches!(items[0], ToClient::Head { status: 401, .. }));
    assert_eq!(
        items[1],
        ToClient::Body(b"authentication required".to_vec())
    );
}

const TOKENS: &str = "tokens";

fn target() -> TargetIn<'static> {
    TargetIn {
        attempt: 1,
        flags: 0,
        protocol: "chat",
        member: "m",
        base_path: "",
        upstream: "u",
        provider: "{}",
        params: &[],
        admission: &[],
    }
}

#[test]
fn usage_is_cumulative_across_answers_and_the_last_value_stands() {
    let script = Script {
        classes: declared(&[TOKENS]),
        request: vec![It::Usage(TOKENS, 5, 0, SRC_REPORTED)],
        // INTERFACE-MOVE row 20 (doctor-authorised): reported is the one source; the last value stands.
        end: vec![It::Usage(TOKENS, 9, 0, SRC_REPORTED)],
        ..Script::default()
    };
    pieces(&script, vec![vec![It::Usage(TOKENS, 7, 0, SRC_REPORTED)]]);
    let fx = Emitted::default();
    let (mut task, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert_eq!(first.usage.len(), 1);
    task.piece(FROM_CORE, 0, 0, b"", &fx).unwrap();
    assert_eq!(task.usage().last()[0].amount, 7);
    task.end(&fx).unwrap();
    let kept: Vec<(u64, u32)> = task
        .usage()
        .last()
        .iter()
        .map(|r| (r.amount, r.source))
        .collect();
    assert_eq!(kept, vec![(9, SRC_REPORTED)]);
}

/// The usage classes a scripted plane declares at describe (unit 0: no attempt-usage rule applies).
fn declared(classes: &[&str]) -> Vec<busbar_ports::plane::UsageClass> {
    classes
        .iter()
        .map(|class| busbar_ports::plane::UsageClass {
            class: (*class).into(),
            unit: 0,
            expected_units: None,
        })
        .collect()
}

/// NEEDS 142 (SECURITY: a plugin may not grow a session's kept usage without limit): a session keeps only the
/// classes its plane declared at describe. A well-formed class the plane never declared is refused on the first
/// answer that states it, before any forward and whether or not a unit was selected; it is never kept, so the
/// kept set is bounded by the declaration. A plane that declared no class may keep none.
#[test]
fn a_usage_of_a_class_the_plane_did_not_declare_is_refused_and_never_kept() {
    for classes in [declared(&[TOKENS]), Vec::new()] {
        let script = Script {
            classes,
            request: vec![It::Usage("requests", 1, 0, SRC_REPORTED)],
            ..Script::default()
        };
        let fx = Emitted::default();
        let err = Task::begin(&script, &req(), b"", &fx).err().unwrap();
        assert!(
            matches!(
                err,
                SessionError::Violation(Violation::Usage(UsageInvalid::Class))
            ),
            "{err:?}"
        );
        assert!(fx.0.lock().unwrap().is_empty());
        assert!(script.dropped.load(Ordering::SeqCst));
    }
}

#[test]
fn a_usage_the_session_may_not_keep_ends_it() {
    for (item, why) in [
        (It::Usage("Tokens", 1, 0, SRC_REPORTED), UsageInvalid::Class),
        (It::Usage(TOKENS, 1, 10, SRC_REPORTED), UsageInvalid::Scale),
        (It::Usage(TOKENS, 1, 0, 9), UsageInvalid::Source),
    ] {
        let script = Script {
            classes: declared(&[TOKENS]),
            request: vec![item],
            ..Script::default()
        };
        let fx = Emitted::default();
        let err = Task::begin(&script, &req(), b"", &fx).err().unwrap();
        assert!(
            matches!(err, SessionError::Violation(Violation::Usage(w)) if w == why),
            "{why:?}"
        );
        assert!(script.dropped.load(Ordering::SeqCst));
    }
}

#[test]
fn an_expect_rides_a_forward_and_is_out_of_place_after_upstream_has_answered() {
    let script = Script {
        request: vec![It::Forward, It::Expect(TOKENS)],
        ..Script::default()
    };
    pieces(&script, vec![vec![It::Expect(TOKENS)]]);
    let fx = Emitted::default();
    let (mut task, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    assert_eq!(first.expects.len(), 1);
    assert_eq!(&*first.expects[0].class, TOKENS);
    assert_eq!(first.expects[0].amount, 10);
    let err = task.piece(FROM_UPSTREAM, 1, 0, b"", &fx).unwrap_err();
    assert!(matches!(
        err,
        SessionError::Violation(Violation::ForwardOutOfPlace(Origin::Piece(FROM_UPSTREAM)))
    ));
}

#[test]
fn an_attempt_is_the_outcome_of_an_upstream_or_a_from_upstream_answer_only() {
    let script = Script {
        request: vec![It::Forward],
        ..Script::default()
    };
    script
        .upstream_items
        .lock()
        .unwrap()
        .push_back(vec![It::Attempt(ATT_DECLINE)]);
    pieces(&script, vec![vec![It::Attempt(ATT_RETRY)]]);
    let fx = Emitted::default();
    let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
    let declined = task.upstream(&target(), &fx).unwrap();
    assert_eq!(declined.attempt.unwrap().verdict, ATT_DECLINE);
    let retried = task.piece(FROM_UPSTREAM, 0, 0, b"", &fx).unwrap();
    assert_eq!(retried.attempt.unwrap().verdict, ATT_RETRY);

    let elsewhere = Script {
        request: vec![It::Attempt(ATT_RETRY)],
        ..Script::default()
    };
    assert!(matches!(
        Task::begin(&elsewhere, &req(), b"", &fx).err().unwrap(),
        SessionError::Violation(Violation::AttemptOutOfPlace(Origin::Request))
    ));
}

#[test]
fn a_decline_comes_only_from_upstream_and_a_failed_attempt_carries_no_response() {
    let fx = Emitted::default();
    let decline_in_piece = Script::default();
    pieces(&decline_in_piece, vec![vec![It::Attempt(ATT_DECLINE)]]);
    let (mut task, _) = Task::begin(&decline_in_piece, &req(), b"", &fx).unwrap();
    assert!(matches!(
        task.piece(FROM_UPSTREAM, 0, 0, b"", &fx).unwrap_err(),
        SessionError::Violation(Violation::AttemptOutOfPlace(Origin::Piece(FROM_UPSTREAM)))
    ));

    for verdict in [ATT_RETRY, ATT_HARD] {
        for items in [
            vec![It::Respond(502), It::Attempt(verdict)],
            vec![It::Attempt(verdict), It::Body(b"x")],
        ] {
            let script = Script::default();
            pieces(&script, vec![items]);
            let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
            assert!(matches!(
                task.piece(FROM_UPSTREAM, 0, 0, b"", &fx).unwrap_err(),
                SessionError::Violation(Violation::AttemptWithResponse)
            ));
        }
    }

    let relay = Script::default();
    pieces(
        &relay,
        vec![vec![
            It::Respond(401),
            It::Body(b"x"),
            It::Attempt(ATT_RELAY),
        ]],
    );
    let (mut task, _) = Task::begin(&relay, &req(), b"", &fx).unwrap();
    let answer = task.piece(FROM_UPSTREAM, 0, 0, b"", &fx).unwrap();
    assert_eq!(answer.attempt.unwrap().verdict, ATT_RELAY);
    assert!(!answer.client.is_empty());

    let unknown = Script::default();
    pieces(&unknown, vec![vec![It::Attempt(0)]]);
    let (mut task, _) = Task::begin(&unknown, &req(), b"", &fx).unwrap();
    assert!(matches!(
        task.piece(FROM_UPSTREAM, 0, 0, b"", &fx).unwrap_err(),
        SessionError::Violation(Violation::BadAttempt)
    ));
}

#[test]
fn audit_rows_are_kept_in_order_and_a_row_with_no_verdict_or_action_is_refused() {
    let script = Script {
        request: vec![
            It::Audit(AUDIT_APPLIED, "plane.thing", "r1"),
            It::Audit(AUDIT_REJECTED, "plane.other", ""),
        ],
        ..Script::default()
    };
    let fx = Emitted::default();
    let (_, first) = Task::begin(&script, &req(), b"", &fx).unwrap();
    let rows: Vec<(u32, &str, &str)> = first
        .audits
        .iter()
        .map(|a| (a.verdict, &*a.action, &*a.resource))
        .collect();
    assert_eq!(
        rows,
        vec![
            (AUDIT_APPLIED, "plane.thing", "r1"),
            (AUDIT_REJECTED, "plane.other", "")
        ]
    );
    for bad in [It::Audit(0, "a", "b"), It::Audit(AUDIT_APPLIED, "", "b")] {
        let script = Script {
            request: vec![bad],
            ..Script::default()
        };
        assert!(matches!(
            Task::begin(&script, &req(), b"", &fx).err().unwrap(),
            SessionError::Violation(Violation::BadAudit)
        ));
    }
}

/// PROOF-093-C:138 (cut/TESTS.tsv:509, owed by P095): the plane tick of a served instance
/// (`PortSeat::tick_task`, port.rs, the plane's declared D_TICK_S) calls `admin(ADMIN_TICK)` once
/// every period, the first one period after the plane opened; a plane that declares no period, or a
/// period of 0, is never ticked (its tick task returns at once).
mod ticks {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use busbar_contract::kinds::codes::KindCode;
    use busbar_contract::services::Caller;
    use busbar_plugin_abi::fail::FaultReason;
    use busbar_plugin_abi::host_side::caller::BoxFut;
    use busbar_plugin_abi::plane::ADMIN_TICK;
    use busbar_ports::plane::{
        route_who, PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
    };
    use busbar_ports::{CallCx, PortError};

    use crate::host_services::KernelServices;
    use crate::plane_driver::port::{PortDriver, PortSeat};
    use crate::plane_driver::port_intents::{IntentHost, Looked, Namespace};
    use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
    use crate::push::StorePushQueue;
    use crate::refusal::CoreRefusals;
    use crate::retry::{Retry, RetryPolicy, RetrySite};

    fn refused() -> PortError {
        PortError::Refused {
            code: 1,
            text: "refused".into(),
            error: None,
        }
    }

    /// A plane that declares `tick_s` and counts the ticks it is called with (its tick answers no
    /// record: nothing is pushed, nothing is emitted).
    struct Ticking {
        routes: [RouteInfo; 1],
        tick_s: Option<u64>,
        ticks: AtomicUsize,
    }

    impl PlanePort for Ticking {
        fn route_admission(&self, _: u32) -> Option<(u32, u32, u32, &str)> {
            use busbar_plugin_abi::plane::{CALLERS_SHARED, MONEY_NONE, SCOPE_NONE};
            Some((SCOPE_NONE, MONEY_NONE, CALLERS_SHARED, ""))
        }
        fn routes(&self) -> &[RouteInfo] {
            &self.routes
        }
        fn protocols(&self) -> &[Box<str>] {
            &[]
        }
        fn usage_classes(&self) -> &[UsageClass] {
            &[]
        }
        fn usage_shared(&self) -> (Arc<[UsageClass]>, Arc<[Box<str>]>) {
            Default::default()
        }
        fn facts(&self) -> u64 {
            0
        }
        fn tick_s(&self) -> Option<u64> {
            self.tick_s
        }
        fn admin_openapi(&self) -> Option<&str> {
            None
        }
        fn charge(&self, _: FaultReason) {}
        fn request(
            &self,
            _: &PlaneIn<'_>,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<PlaneSession, PortError> {
            Err(refused())
        }
        fn upstream(
            &self,
            _: &mut PlaneSession,
            _: &TargetIn<'_>,
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn piece(
            &self,
            _: &mut PlaneSession,
            _: u32,
            _: u32,
            _: u32,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn rewrite(
            &self,
            _: &mut PlaneSession,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn end(&self, _: PlaneSession, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
            Err(refused())
        }
        fn render(
            &self,
            _: &PlaneIn<'_>,
            _: u32,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn probe(
            &self,
            _: &TargetIn<'_>,
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<PlaneSession, PortError> {
            Err(refused())
        }
        fn demux(
            &self,
            _: &str,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn admin<'a>(
            &'a self,
            _: CallCx,
            op: u32,
            _: &'a [u8],
        ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
            if op == ADMIN_TICK {
                self.ticks.fetch_add(1, Ordering::SeqCst);
                return Box::pin(async { Ok(Vec::new()) });
            }
            Box::pin(async { Err(refused()) })
        }
    }

    /// A host with no store: a tick here states no intent.
    struct NoIntents;

    impl IntentHost for NoIntents {
        fn lookup<'a>(
            &'a self,
            _: Scope,
            _: u32,
            _: u32,
            _: &'a [u8],
            _: &'a mut Looked,
        ) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn store<'a>(
            &'a self,
            _: Scope,
            _: u32,
            _: u64,
            _: &'a [u8],
            _: &'a [u8],
        ) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn commit<'a>(
            &'a self,
            _: Scope,
            _: &'a [CommitOp<'a>],
        ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
    }

    /// The push queue's retry policy: never asked here (a tick that pushes nothing queues nothing).
    struct NeverRetried;

    impl RetryPolicy for NeverRetried {
        fn next(&self, _: RetrySite, _: u32, _: &PortError) -> Retry {
            Retry::Stop
        }
    }

    fn seat(tick_s: Option<u64>) -> (PortSeat, Arc<Ticking>) {
        let plane = Arc::new(Ticking {
            routes: [RouteInfo {
                route: 1,
                methods: 1,
                flags: 0,
                auth: route_who::PUBLIC,
                pattern: "/ticks".into(),
                cred_header: None,
                resource_kinds: Default::default(),
            }],
            tick_s,
            ticks: AtomicUsize::new(0),
        });
        let driver = PortDriver::new(
            Arc::clone(&plane) as Arc<dyn PlanePort>,
            Arc::new(KernelServices::new()),
            Caller::for_test(Arc::from("ticking-plane"), KindCode::Plane),
            Arc::new(CoreRefusals::new()),
            &|_| None,
        )
        .unwrap();
        let seat = PortSeat {
            public_url: None,
            image: Arc::new(
                crate::plane_driver::image_identity::PlaneImageIdentity::new(
                    "ticking-plane".into(),
                    None,
                )
                .unwrap(),
            ),
            instance: "ticking-plane".into(),
            lane: PortSeat::instance_lane("ticking-plane"),
            request_routes: Arc::new(
                crate::plane_driver::request_admission::RequestRoutes::new(
                    "ticking-plane",
                    None,
                    None,
                    None,
                )
                .unwrap(),
            ),
            channel_budget: crate::channels::budget::ChannelBudget::new().instance(),
            driver: Arc::new(driver),
            audience: None,
            intents: Arc::new(NoIntents),
            who: Namespace {
                plugin: Arc::from("ticking-plane"),
                name: Arc::from("ticking-plane"),
                instance: 1,
                slot: 1,
            },
            upstream: None,
            carrier: None,
        };
        (seat, plane)
    }

    async fn queue() -> Arc<StorePushQueue> {
        Arc::new(StorePushQueue::new(
            crate::real_store::core().await,
            Arc::new(NeverRetried),
        ))
    }

    /// Sleeps `ms` on the paused clock, then lets the tick task run what came due.
    async fn at(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_driver_ticks_at_each_next_tick_and_stops_at_none() {
        const PERIOD_MS: u64 = 5_000;
        let (ticked, plane) = seat(Some(PERIOD_MS / 1_000));
        let task = tokio::spawn(ticked.tick_task(queue().await));
        // Nothing at the plane's opening: its first period starts then.
        at(PERIOD_MS - 100).await;
        assert_eq!(
            plane.ticks.load(Ordering::SeqCst),
            0,
            "no tick before the first period has passed"
        );
        for period in 1..=4 {
            at(200).await;
            assert_eq!(
                plane.ticks.load(Ordering::SeqCst),
                period,
                "one tick per period passed"
            );
            at(PERIOD_MS - 200).await;
            assert_eq!(
                plane.ticks.load(Ordering::SeqCst),
                period,
                "no second tick inside one period"
            );
        }
        assert!(!task.is_finished(), "a ticking plane's task runs on");
        task.abort();
        assert!(task
            .await
            .expect_err("a ticking plane's task must be aborted")
            .is_cancelled());

        for none in [None, Some(0)] {
            let (silent, plane) = seat(none);
            let task = tokio::spawn(silent.tick_task(queue().await));
            at(PERIOD_MS * 10).await;
            assert!(
                task.is_finished(),
                "a plane declaring {none:?} has no tick task: it returns at once"
            );
            task.await.expect("a plane without a period exits normally");
            assert_eq!(
                plane.ticks.load(Ordering::SeqCst),
                0,
                "a plane declaring {none:?} is never ticked"
            );
        }
    }
}

/// T_PROTOCOL (E01-NAMES, ARCH-E12): an exchange whose plane names a protocol word rides the carrier of the
/// transport that declares the word (core's declared table, `config_validate::schemes`), never a word of core's
/// own. No table is installed here, and the phase-1 bridge names no protocol, so every word is one no assigned
/// transport declares: the exchange is UNCARRIED, never the default stream it was opened on. A word on an exchange
/// opened on an explicit carrier, a second word, or a word with no exchange open did not read back.
#[test]
fn a_protocol_word_no_transport_declares_is_never_the_default_stream() {
    use crate::config_validate::schemes::UNCARRIED;
    use busbar_plugin_abi::plane::{CARRIER_DATAGRAM, CARRIER_DEFAULT};

    let fx = Emitted::default();
    let run = |items: Vec<PlaneOut<'static>>| {
        let mut answer = super::Answer::default();
        let mut once = super::Once::default();
        for out in items {
            answer.take(&out, Origin::Upstream, &mut once, &fx);
        }
        answer.seal()
    };
    let opened = |carrier| PlaneOut::UpCarrier {
        carrier,
        outbound: 0,
    };

    let named = run(vec![
        opened(CARRIER_DEFAULT),
        PlaneOut::UpProtocol("x-proto"),
        PlaneOut::UpMethod("GET"),
        PlaneOut::UpPath("/session"),
    ]);
    assert_eq!(named.violation, None);
    assert_eq!(named.exchanges.len(), 1);
    assert_eq!(
        named.exchanges[0].carrier, UNCARRIED,
        "a word no transport declares is never dialled as the default stream"
    );
    assert_eq!(named.exchanges[0].method.as_deref(), Some("GET"));

    for (what, items) in [
        (
            "a word on an explicit carrier",
            vec![opened(CARRIER_DATAGRAM), PlaneOut::UpProtocol("x-proto")],
        ),
        (
            "a second word",
            vec![
                opened(CARRIER_DEFAULT),
                PlaneOut::UpProtocol("x-proto"),
                PlaneOut::UpProtocol("x-proto"),
            ],
        ),
        (
            "a word with no exchange open",
            vec![PlaneOut::UpProtocol("x-proto")],
        ),
    ] {
        assert_eq!(
            run(items).violation,
            Some(Violation::BadRecords),
            "{what} did not read back"
        );
    }
}

/// A1 4.3: UP_OPEN rides only exchange 0's `upstream` answer of a message session whose far-end carrier has no
/// messages, once. Outside a message session, on a WebSocket carrier, on another exchange, twice, or in any answer
/// but `upstream`'s, it is a broken answer (FAULT BadRecords).
#[test]
fn the_open_body_tag_outside_exchange_zero_of_a_message_session_on_a_carrier_without_messages_is_bad_records(
) {
    use busbar_ports::plane::core_carrier::FRAMED_DUPLEX as CARRIER_FRAMED_DUPLEX;
    let upstream = |messages: bool, items: Vec<It>| {
        let script = Script {
            upstream_items: Mutex::new(VecDeque::from([items])),
            ..Script::default()
        };
        let fx = Emitted::default();
        let (mut task, _) = Task::begin(&script, &req(), b"", &fx).unwrap();
        if messages {
            task.message_session();
        }
        task.upstream(&target(), &fx).map(|_| ())
    };
    assert!(
        upstream(true, vec![It::UpOpen, It::UpMethod, It::UpEnd]).is_ok(),
        "exchange 0 of a message session, on a carrier without messages"
    );
    for (what, messages, items) in [
        (
            "outside a message session",
            false,
            vec![It::UpOpen, It::UpMethod, It::UpEnd],
        ),
        (
            "on a WebSocket carrier",
            true,
            vec![
                It::UpCarrier(CARRIER_FRAMED_DUPLEX),
                It::UpOpen,
                It::UpMethod,
                It::UpEnd,
            ],
        ),
        (
            "twice",
            true,
            vec![It::UpOpen, It::UpOpen, It::UpMethod, It::UpEnd],
        ),
    ] {
        assert!(
            matches!(
                upstream(messages, items),
                Err(SessionError::Violation(Violation::BadRecords))
            ),
            "UP_OPEN {what} is BadRecords"
        );
    }

    // Exchange 1 (opened on the session's target): UP_OPEN is exchange 0's only.
    let fx = Emitted::default();
    let mut answer = super::Answer::default();
    let mut once = super::Once {
        targeted: true,
        ..super::Once::default()
    };
    for out in [
        PlaneOut::UpNew {
            exchange: 1,
            carrier: busbar_plugin_abi::plane::CARRIER_DEFAULT,
            outbound: busbar_plugin_abi::plane::OUTBOUND_DEFAULT,
        },
        PlaneOut::UpOpen,
    ] {
        answer.take(&out, Origin::Upstream, &mut once, &fx);
    }
    assert_eq!(
        answer.seal().violation,
        Some(Violation::BadRecords),
        "UP_OPEN on exchange 1 is BadRecords"
    );

    let script = Script {
        request: vec![It::UpOpen],
        ..Script::default()
    };
    let fx = Emitted::default();
    assert!(
        matches!(
            Task::begin(&script, &req(), b"", &fx),
            Err(SessionError::Violation(Violation::BadRecords))
        ),
        "UP_OPEN in the request answer is BadRecords"
    );
}

/// UP_ORIGIN_PATH (plane revision 2, 2A-sec DESIGN-RULING XD-MCP-4): the flag marks the exchange's path
/// origin-relative, once, after a path of the one form (`plane::origin_path_ok`). The flag with no path, after a
/// path of another form, twice, or a path stated after it (replacing the path it judged) is a broken answer.
#[test]
fn the_origin_relative_flag_marks_only_a_path_of_its_one_form_once() {
    let fx = Emitted::default();
    let run = |items: Vec<PlaneOut<'static>>| {
        let mut answer = super::Answer::default();
        let mut once = super::Once::default();
        for out in items {
            answer.take(&out, Origin::Upstream, &mut once, &fx);
        }
        answer.seal()
    };
    let flagged = run(vec![
        PlaneOut::UpMethod("POST"),
        PlaneOut::UpPath("/messages?sessionId=s1"),
        PlaneOut::UpOriginPath,
        PlaneOut::UpEnd,
    ]);
    assert_eq!(flagged.violation, None);
    assert_eq!(flagged.exchanges.len(), 1);
    assert!(flagged.exchanges[0].origin_path);
    assert_eq!(
        flagged.exchanges[0].path.as_deref(),
        Some("/messages?sessionId=s1")
    );
    let unflagged = run(vec![PlaneOut::UpMethod("POST"), PlaneOut::UpPath("/x")]);
    assert_eq!(unflagged.violation, None);
    assert!(
        !unflagged.exchanges[0].origin_path,
        "absent = not stated: the path joins under the member's url"
    );
    for (what, items) in [
        (
            "the flag with no path",
            vec![PlaneOut::UpMethod("POST"), PlaneOut::UpOriginPath],
        ),
        (
            "the flag after an authority",
            vec![
                PlaneOut::UpPath("//evil.test/messages"),
                PlaneOut::UpOriginPath,
            ],
        ),
        (
            "the flag after a dot segment",
            vec![PlaneOut::UpPath("/a/../messages"), PlaneOut::UpOriginPath],
        ),
        (
            "the flag after a relative path",
            vec![PlaneOut::UpPath("messages"), PlaneOut::UpOriginPath],
        ),
        (
            "the flag twice",
            vec![
                PlaneOut::UpPath("/messages"),
                PlaneOut::UpOriginPath,
                PlaneOut::UpOriginPath,
            ],
        ),
        (
            "a path after the flag",
            vec![
                PlaneOut::UpPath("/messages"),
                PlaneOut::UpOriginPath,
                PlaneOut::UpPath("//evil.test/x"),
            ],
        ),
    ] {
        assert_eq!(
            run(items).violation,
            Some(Violation::BadRecords),
            "{what} did not read back"
        );
    }
}

/// Media sessions are a declared route capability (D_ROUTE_MEDIA): the session gate (`Once::media`) over the
/// RENDEZVOUS intents and the datagram legs one answer states, the same on every unit (DATA or not).
mod media_sessions {
    use super::super::{MediaRule, Once, UpExchange};
    use crate::plane_driver::port_intents::{Intent, Lent, Span};
    use busbar_plugin_abi::plane::{
        CARRIER_DATAGRAM, CARRIER_DEFAULT, MS_MIRROR_ONLY, MS_REMOTE, RV_ACCEPT, RV_REMOTE,
    };
    use busbar_ports::plane::RouteMedia;

    /// A call route: one accept, the remote leg mirroring it.
    const CALL: RouteMedia = RouteMedia {
        accepts: 1,
        flags: MS_REMOTE | MS_MIRROR_ONLY,
    };

    fn description() -> Span {
        Lent::default().put(b"v=0\r\n")
    }

    fn rv(exchange: u32, flags: u32) -> Intent {
        Intent::Rendezvous {
            exchange,
            flags,
            description: description(),
        }
    }

    /// An exchange opened CARRIER_DATAGRAM with these opening lines.
    fn leg(id: u32, pairs: &[(&str, &str)]) -> UpExchange {
        UpExchange {
            id,
            carrier: CARRIER_DATAGRAM,
            headers: pairs
                .iter()
                .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
                .collect(),
            ..UpExchange::default()
        }
    }

    fn gate(rule: MediaRule) -> Once {
        Once {
            media: rule,
            ..Once::default()
        }
    }

    /// The call, answer by answer: the caller's offer accepted as client exchange 1 (request), the datagram
    /// leg on exchange 0 mirroring it (upstream), the far end's answer for exchange 0 (piece).
    #[test]
    fn a_declared_route_drives_one_accept_its_mirrored_leg_and_its_remote() {
        let mut once = gate(MediaRule::Declared(CALL));
        assert_eq!(once.media(&[], &[]), Ok(()), "nothing stated");
        assert_eq!(once.media(&[rv(1, RV_ACCEPT)], &[]), Ok(()));
        assert_eq!(once.media(&[], &[leg(0, &[("mirror", "1")])]), Ok(()));
        assert_eq!(once.media(&[rv(0, RV_REMOTE)], &[]), Ok(()));
        assert_eq!(once.media(&[], &[]), Ok(()), "nothing after");
        // The declaration's one accept is spent.
        assert!(once.media(&[rv(2, RV_ACCEPT)], &[]).is_err());

        // All in one answer.
        let mut once = gate(MediaRule::Declared(CALL));
        assert_eq!(
            once.media(
                &[rv(1, RV_ACCEPT), rv(0, RV_REMOTE)],
                &[leg(0, &[("mirror", "1")])]
            ),
            Ok(())
        );
        // An exchange on another carrier is none of the gate's business.
        let mut once = gate(MediaRule::Declared(CALL));
        let plain = UpExchange {
            id: 3,
            carrier: CARRIER_DEFAULT,
            ..UpExchange::default()
        };
        assert_eq!(once.media(&[], &[plain]), Ok(()));
    }

    /// Each refusal in a fresh session of the declared call route; a refusal commits nothing.
    #[test]
    fn a_declared_route_refuses_what_it_does_not_declare() {
        let mirrored = || leg(0, &[("mirror", "1")]);
        let rows: Vec<(&str, Vec<Intent>, Vec<UpExchange>)> = vec![
            (
                "two accepts in one answer",
                vec![rv(1, RV_ACCEPT), rv(2, RV_ACCEPT)],
                vec![],
            ),
            ("remote before any accept", vec![rv(0, RV_REMOTE)], vec![]),
            (
                "remote stated ahead of its accept",
                vec![rv(0, RV_REMOTE), rv(1, RV_ACCEPT)],
                vec![mirrored()],
            ),
            (
                "remote on an exchange no leg mirrors",
                vec![rv(1, RV_ACCEPT), rv(2, RV_REMOTE)],
                vec![mirrored()],
            ),
            (
                "remote with no leg at all",
                vec![rv(1, RV_ACCEPT), rv(0, RV_REMOTE)],
                vec![],
            ),
            (
                "remote on the accepted exchange itself",
                vec![rv(1, RV_ACCEPT), rv(1, RV_REMOTE)],
                vec![],
            ),
            (
                "a leg mirroring an exchange never accepted",
                vec![rv(1, RV_ACCEPT)],
                vec![leg(0, &[("mirror", "5")])],
            ),
            (
                "a leg opened by lines on a mirror-only route",
                vec![rv(1, RV_ACCEPT)],
                vec![leg(0, &[("media", "audio")])],
            ),
            (
                "a leg whose opening is no opening",
                vec![rv(1, RV_ACCEPT)],
                vec![leg(0, &[("mirror", "1"), ("media", "audio")])],
            ),
            ("no flag", vec![rv(1, 0)], vec![]),
            ("both flags", vec![rv(1, RV_ACCEPT | RV_REMOTE)], vec![]),
            ("an unknown flag", vec![rv(1, RV_ACCEPT | 4)], vec![]),
        ];
        for (what, intents, exchanges) in rows {
            let mut once = gate(MediaRule::Declared(CALL));
            assert!(once.media(&intents, &exchanges).is_err(), "{what}");
            // Nothing was committed: the session's accept is still unspent.
            assert_eq!(
                once.media(&[rv(1, RV_ACCEPT)], &[]),
                Ok(()),
                "{what}: a refused answer spends nothing"
            );
        }
        // A route that declares no remote leg opens no datagram leg and states no RV_REMOTE.
        let accepts_only = RouteMedia {
            accepts: 1,
            flags: MS_MIRROR_ONLY,
        };
        let mut once = gate(MediaRule::Declared(accepts_only));
        assert_eq!(once.media(&[rv(1, RV_ACCEPT)], &[]), Ok(()));
        assert!(
            once.media(&[], &[mirrored()]).is_err(),
            "a leg needs MS_REMOTE"
        );
        assert!(
            once.media(&[rv(0, RV_REMOTE)], &[]).is_err(),
            "RV_REMOTE needs MS_REMOTE"
        );
        // A leg stated before any accept mirrors nothing.
        let mut once = gate(MediaRule::Declared(CALL));
        assert!(once.media(&[], &[mirrored()]).is_err());
    }

    /// A route that declares no media session states no RENDEZVOUS and opens no datagram leg, whatever
    /// its unit; an answer stating neither is untouched. Closed is the default: there is no fallback.
    #[test]
    fn an_undeclared_route_states_no_rendezvous_and_opens_no_datagram_leg() {
        assert_eq!(MediaRule::default(), MediaRule::Closed);
        assert_eq!(Once::default().media, MediaRule::Closed);
        let mut once = gate(MediaRule::Closed);
        assert_eq!(once.media(&[], &[]), Ok(()));
        let plain = UpExchange {
            id: 3,
            carrier: CARRIER_DEFAULT,
            ..UpExchange::default()
        };
        assert_eq!(once.media(&[], &[plain]), Ok(()));
        assert!(once.media(&[rv(1, RV_ACCEPT)], &[]).is_err());
        assert!(once.media(&[rv(0, RV_REMOTE)], &[]).is_err());
        assert!(once.media(&[], &[leg(0, &[("mirror", "1")])]).is_err());
        assert!(once.media(&[], &[leg(2, &[("media", "audio")])]).is_err());
    }
}

/// The audit rows a gate wrote: `action resource outcome principal`.
#[derive(Default)]
struct IssueRows(Mutex<Vec<String>>);

impl crate::plane_driver::AuditSink for IssueRows {
    fn record(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
        self.0
            .lock()
            .unwrap()
            .push(format!("{action} {resource} {outcome} {principal}"));
    }
}

impl IssueRows {
    fn taken(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// An answer stating `n` I_ISSUE_FOR_RESOURCE for one stream resource.
fn issuing(n: usize) -> super::Answer {
    use super::super::port_intents::Intent;
    let mut answer = super::Answer::default();
    for _ in 0..n {
        let resource = answer.lent.put(b"streams:test-model");
        answer.intents.push(Intent::Issue {
            check: 1,
            flags: busbar_plugin_abi::plane::ISSUE_ONCE,
            ttl_s: 60,
            resource,
            record: None,
        });
    }
    answer
}

/// A caller whose route's chain verified it and that holds its own ticket-desk seat, on a session that
/// is no message session.
fn seated() -> super::IssueCaller<'static> {
    super::IssueCaller {
        own_seat: true,
        messages: false,
        principal: "alice",
    }
}

/// The far end's head piece, answering `status`.
fn head_of(status: u16) -> Vec<u8> {
    let mut head = busbar_plugin_abi::records::Reply::new();
    busbar_ports::codec::plane::encode_upstream_head(&mut head, status, &[], None, None).unwrap();
    head.as_bytes().to_vec()
}

/// A session that forwarded, whose walk (exchange 0) answered `status` and ended.
fn walked(status: u16) -> super::Once {
    use busbar_plugin_abi::plane::{P_END, P_HEAD};
    let mut once = super::Once::default();
    assert!(once
        .forward(Origin::Request, &super::Answer::default())
        .is_ok());
    once.walk_piece(FROM_UPSTREAM, 0, P_HEAD, &head_of(status));
    once.walk_piece(FROM_UPSTREAM, 0, P_END, &[]);
    once
}

/// A DATA unit issues a credential (I_ISSUE_FOR_RESOURCE) on one narrow rule: once in the session,
/// for a caller its route's chain verified that holds its own ticket-desk seat (not anonymous, not
/// admitted on a ticket, not delegated), on a session that is no message session, after the
/// session's FORWARD, once exchange 0's reply answered 2xx and ended. Anything else is refused and
/// audited as core's not-trusted refusal; an answer stating no issue is untouched.
#[test]
fn a_data_unit_issues_once_after_a_successful_walk_for_its_own_verified_caller_only() {
    use busbar_plugin_abi::plane::{P_END, P_ERROR, P_EXHAUSTED, P_HEAD};
    let rows = IssueRows::default();
    let refused_row = "credential.issue streams:test-model not_trusted alice";

    // Taken: the realtime mint's flow (FORWARD, the far end's 2xx, its END, then the issue).
    let mut once = walked(200);
    assert!(once.data_issue(&issuing(0), &seated(), &rows), "no issue");
    assert!(
        once.data_issue(&issuing(1), &seated(), &rows),
        "the one issue after a 2xx walk"
    );
    assert!(
        rows.taken().is_empty(),
        "an issue the gate takes is audited where core judges it, not here"
    );
    // Refused: a second issue in a later answer of the same session.
    assert!(
        !once.data_issue(&issuing(1), &seated(), &rows),
        "a second issue"
    );
    assert_eq!(rows.taken(), [refused_row], "a refused issue is audited");

    // Taken: a later attempt's 2xx after a failed one.
    let mut once = walked(503);
    once.walk_piece(FROM_UPSTREAM, 0, P_HEAD, &head_of(201));
    once.walk_piece(FROM_UPSTREAM, 0, P_END, &[]);
    assert!(
        once.data_issue(&issuing(1), &seated(), &rows),
        "the retry's 2xx"
    );

    // An answer stating no issue is untouched, whoever the caller is and wherever the session stands.
    let nobody = super::IssueCaller {
        own_seat: false,
        messages: true,
        principal: "alice",
    };
    assert!(super::Once::default().data_issue(&issuing(0), &nobody, &rows));
    assert!(rows.taken().is_empty());

    // Refused, each in a fresh session; each refusal writes its audit row.
    let not_seated = super::IssueCaller {
        own_seat: false,
        ..seated()
    };
    let messages = super::IssueCaller {
        messages: true,
        ..seated()
    };
    let seat = seated();
    let forwarded_only = || {
        let mut once = super::Once::default();
        assert!(once
            .forward(Origin::Request, &super::Answer::default())
            .is_ok());
        once
    };
    let mut cases: Vec<(&str, super::Once, super::Answer, &super::IssueCaller<'_>)> = vec![
        (
            "a caller with no seat of its own (ticket-admitted, anonymous, delegated)",
            walked(200),
            issuing(1),
            &not_seated,
        ),
        ("a message session", walked(200), issuing(1), &messages),
        ("two issues in one answer", walked(200), issuing(2), &seat),
        (
            "before any FORWARD",
            super::Once::default(),
            issuing(1),
            &seat,
        ),
        (
            "after the FORWARD, before the far end answered",
            forwarded_only(),
            issuing(1),
            &seat,
        ),
        ("after a failed walk (5xx)", walked(500), issuing(1), &seat),
        ("after a refused walk (4xx)", walked(403), issuing(1), &seat),
    ];
    // The far end's 2xx head, its reply not ended.
    let mut headed = forwarded_only();
    headed.walk_piece(FROM_UPSTREAM, 0, P_HEAD, &head_of(200));
    cases.push(("before the far end's END", headed, issuing(1), &seat));
    // The far end's 2xx head, then its reply failed.
    let mut cut = forwarded_only();
    cut.walk_piece(FROM_UPSTREAM, 0, P_HEAD, &head_of(200));
    cut.walk_piece(FROM_UPSTREAM, 0, P_ERROR, &[]);
    cases.push(("after the far end's P_ERROR", cut, issuing(1), &seat));
    // A 2xx walk, then the walk exhausted (a plane that retried past its success).
    let mut exhausted = walked(200);
    exhausted.walk_piece(FROM_CORE, 0, P_EXHAUSTED, &[]);
    cases.push(("after the walk exhausted", exhausted, issuing(1), &seat));
    // The 2xx and END of another exchange (UP_NEW), not the walk's.
    let mut other = forwarded_only();
    other.walk_piece(FROM_UPSTREAM, 1, P_HEAD, &head_of(200));
    other.walk_piece(FROM_UPSTREAM, 1, P_END, &[]);
    cases.push(("after another exchange's 2xx", other, issuing(1), &seat));
    // An answer that fails its attempt.
    let mut failing = issuing(1);
    failing.attempt = Some(super::AttemptItem {
        verdict: ATT_RETRY,
        class: 0,
        retry_after_s: 0,
        reason: "".into(),
    });
    cases.push((
        "in an answer that fails its attempt",
        walked(200),
        failing,
        &seat,
    ));
    for (what, mut once, answer, caller) in cases {
        assert!(!once.data_issue(&answer, caller, &rows), "{what}");
        assert_eq!(rows.taken(), [refused_row], "{what}: audited");
    }
}

#[test]
fn rounding_audits_only_classes_stated_in_this_answer() {
    let mut first = super::Answer::default();
    first.usage.push(super::UsageItem {
        class: "first".into(),
        amount: 35,
        scale: 7,
        source: busbar_plugin_abi::plane::SRC_REPORTED,
    });
    first.audit_session_rounding(1);
    assert_eq!(first.audits.len(), 1);
    let mut second = super::Answer::default();
    second.audit_session_rounding(1);
    assert!(second.audits.is_empty());
    second.usage.push(super::UsageItem {
        class: "second".into(),
        amount: 25,
        scale: 7,
        source: busbar_plugin_abi::plane::SRC_REPORTED,
    });
    second.audit_session_rounding(1);
    assert_eq!(second.audits.len(), 1);
    assert_eq!(
        second.audits[0].resource,
        crate::cold::plane_driver::rounded_class_resource(1, "second")
    );
}
