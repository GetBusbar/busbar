// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PORT WALK'S ATTEMPTS, AS AN OPERATOR SEES THEM: each send the walk makes opens one `forward_once` span
//! under the unit's span and records its timing boundaries (`response_ready_us`, `first_body_us`,
//! `attempt_end_us`, ...) and how it ended; a stalled reply the request's deadline ends is recorded as cancelled
//! with its reason and never as complete; and the unit's `busbar::request` summary lists every attempt with the
//! first status it saw and why the walk failed over from it. Driven through the real [`EgressWalk`] over a
//! scripted far end.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::caps::{Pass, Route};
use busbar_plugin_sdk::plane::{ATT_RETRY, FC_SERVER};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::registry::LookupSpan;

use super::{EgressWalk, MemberTarget};
use crate::plane_driver::port_session::{finish, UpExchange};
use crate::plane_driver::port_upstream::{
    Candidate, Chunk, Failure, Members, SendFailed, UpChunks, UpSend, Wants,
};
use crate::plane_driver::route::{FarEnd, FarPiece, OutboundRequest, Pick};
use crate::plane_driver::timing::{UnitEnd, UnitSummary};

fn token() -> Pass<Route> {
    let kernel = crate::teller::Kernel::new();
    Pass::mint(kernel.seal())
}

/// A far end whose picks and replies are scripted, and which names `failure` as why it failed over.
#[derive(Default)]
struct Scripted {
    installed: Mutex<Option<crate::plane_driver::hooks::Constraint>>,
    picks: Mutex<VecDeque<Pick>>,
    pieces: Mutex<VecDeque<FarPiece>>,
    failure: Option<&'static str>,
    /// The attempt in hand was a caller-mode member's uncredentialed first contact (IF §12.12 C1).
    uncredentialed: bool,
}

impl FarEnd for Scripted {
    async fn member(&self, _: &Pass<Route>, _: u32) -> Pick {
        self.picks
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Pick::Exhausted {
                status: 503,
                retry_after: None,
                detail: "",
            })
    }

    async fn send(&self, _: &Pass<Route>, _: OutboundRequest) -> bool {
        true
    }

    async fn next(&self, _: &Pass<Route>) -> Option<FarPiece> {
        self.pieces.lock().unwrap().pop_front()
    }

    fn candidates(
        &self,
        _: &Pass<Route>,
        _: crate::hooks::RequestedSignals,
        each: &mut dyn FnMut(
            crate::plane_driver::hooks::CandidateFacts,
            &busbar_contract::kept::Text,
        ),
    ) -> bool {
        let lane: busbar_contract::kept::Text = "east".into();
        each(
            crate::plane_driver::hooks::CandidateFacts {
                wire_name: lane.clone(),
                ..Default::default()
            },
            &lane,
        );
        true
    }

    fn constrain(&self, _: &Pass<Route>, constraint: crate::plane_driver::hooks::Constraint) {
        *self.installed.lock().unwrap() = Some(constraint);
    }

    fn failure(&self, _: &Pass<Route>) -> Option<&'static str> {
        self.failure
    }

    fn uncredentialed(&self, _: &Pass<Route>) -> bool {
        self.uncredentialed
    }

    async fn write(&self, _: &Pass<Route>, _: OutboundRequest) -> bool {
        true
    }
}

fn pick(name: &str) -> Pick {
    Pick::Member {
        name: name.into(),
        member_set: "pool".into(),
        caller_owned: false,
        provider: "prov".into(),
    }
}

fn head(status: u32, bytes: &[u8], last: bool) -> FarPiece {
    FarPiece {
        status: Some((status, 0)),
        bytes: bytes.to_vec(),
        last,
        head: vec![(b"content-type".to_vec(), b"text/event-stream".to_vec())],
        ..FarPiece::default()
    }
}

fn body(bytes: &[u8], last: bool) -> FarPiece {
    FarPiece {
        bytes: bytes.to_vec(),
        last,
        ..FarPiece::default()
    }
}

fn exchange() -> UpExchange {
    UpExchange {
        method: Some("POST".into()),
        path: Some("/v1/call".into()),
        body: b"private request body".to_vec(),
        ..UpExchange::default()
    }
}

fn targets(_set: &str, _name: &str) -> Option<MemberTarget> {
    Some(MemberTarget::bare())
}

type Fields = BTreeMap<String, String>;
/// A closed span: its parent id and its recorded fields.
type Attempt = (Option<u64>, Fields);

struct Values<'a>(&'a mut Fields);

impl tracing::field::Visit for Values<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().into(), format!("{value:?}"));
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
}

/// Every closed `forward_once` span (its parent and its recorded fields) and every `busbar::request` event.
#[derive(Clone, Default)]
struct Seen {
    attempts: Arc<Mutex<Vec<Attempt>>>,
    summaries: Arc<Mutex<Vec<Fields>>>,
}

impl<S: tracing::Subscriber + for<'a> LookupSpan<'a>> tracing_subscriber::Layer<S> for Seen {
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = Fields::new();
        attrs.record(&mut Values(&mut fields));
        ctx.span(id).unwrap().extensions_mut().insert(fields);
    }

    fn on_record(
        &self,
        id: &tracing::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let span = ctx.span(id).unwrap();
        let mut ext = span.extensions_mut();
        values.record(&mut Values(ext.get_mut::<Fields>().unwrap()));
    }

    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() == "busbar::request" {
            let mut fields = Fields::new();
            event.record(&mut Values(&mut fields));
            self.summaries.lock().unwrap().push(fields);
        }
    }

    fn on_close(&self, id: tracing::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        let span = ctx.span(&id).unwrap();
        if span.name() == "forward_once" {
            self.attempts.lock().unwrap().push((
                span.parent().map(|p| p.id().into_u64()),
                span.extensions().get::<Fields>().unwrap().clone(),
            ));
        }
    }
}

/// Reads the rest of an opened reply as the plane would: `Ok` at its end, `Err` where it was cut.
fn read_out<R: UpChunks>(rest: &mut R) -> Result<Vec<u8>, SendFailed> {
    let mut out = Vec::new();
    while let Some(chunk) = finish(rest.next())? {
        if let Chunk::Body(bytes) = chunk {
            out.extend_from_slice(&bytes);
        }
    }
    Ok(out)
}

/// One request's walk over `far`, under a parent span: every pick is sent; a send whose first piece the walk's own
/// table fails over moves on to the next pick, as the session does.
fn walk_one(far: Scripted, deadline: Option<std::time::Instant>) -> Vec<u8> {
    let tok = token();
    let cell = Mutex::new(Some(far));
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &targets, &verify)
        .unit(7)
        .deadline(deadline);
    let parent = tracing::debug_span!("timing_request", request_id = 99_u64);
    let _entered = parent.enter();
    let mut members = walk.members();
    let mut send = walk.sender();
    let mut caller = Vec::new();
    while let Some(member) = finish(members.next(&Wants::default())) {
        match finish(send.open(&member, exchange())) {
            Ok(mut open) => {
                // What reached the caller before a cut stays delivered.
                while let Ok(Some(chunk)) = finish(open.rest.next()) {
                    if let Chunk::Body(bytes) = chunk {
                        caller.extend_from_slice(&bytes);
                    }
                }
                return caller;
            }
            Err(SendFailed) => continue,
        }
    }
    caller
}

#[test]
fn request_timing_normal_retry_stream_and_cut_are_observed_by_the_pump() {
    let cases: [(&[&str], Vec<FarPiece>, &[&str]); 4] = [
        // A whole answer in one piece.
        (
            &["a"],
            vec![head(200, b"hello far end", true)],
            &["complete"],
        ),
        // A streamed answer.
        (
            &["a"],
            vec![
                head(200, b"hello ", false),
                body(b"far ", false),
                body(b"end", true),
            ],
            &["complete"],
        ),
        // The walk's own table fails the first member over; the second serves.
        (
            &["a", "b"],
            vec![
                FarPiece {
                    fail_over: true,
                    last: true,
                    ..head(503, b"overloaded", true)
                },
                head(200, b"hello ", false),
                body(b"far end", true),
            ],
            &["retry", "complete"],
        ),
        // Cut after the head.
        (
            &["a"],
            vec![
                head(200, b"hello far end", false),
                FarPiece {
                    last: true,
                    cut: true,
                    ..FarPiece::default()
                },
            ],
            &["cut"],
        ),
    ];
    for (members, pieces, expected) in cases {
        let seen = Seen::default();
        let far = Scripted::default();
        far.picks
            .lock()
            .unwrap()
            .extend(members.iter().map(|m| pick(m)));
        far.pieces.lock().unwrap().extend(pieces);
        let caller = tracing::subscriber::with_default(
            tracing_subscriber::registry().with(seen.clone()),
            || walk_one(far, None),
        );
        assert!(caller.starts_with(b"hello"), "{expected:?}");
        let records = seen.attempts.lock().unwrap();
        assert_eq!(records.len(), expected.len(), "{expected:?}: {records:?}");
        for (i, (parent, fields)) in records.iter().enumerate() {
            assert!(parent.is_some(), "an attempt is beneath its unit's span");
            assert_eq!(*parent, records[0].0);
            assert_eq!(fields["attempt"], (i + 1).to_string(), "{fields:?}");
            assert_eq!(fields["unit_id"], "7");
            assert_eq!(fields["outcome"], expected[i], "{fields:?}");
            assert_eq!(fields["first_token"], "unavailable");
            assert_eq!(
                fields.get("retry_of_attempt"),
                (i > 0).then(|| i.to_string()).as_ref()
            );
            assert!(fields.contains_key("route_wait_us"), "{fields:?}");
            let ready: u64 = fields["response_ready_us"].parse().unwrap();
            let first_body: u64 = fields["first_body_us"].parse().unwrap();
            let ended: u64 = fields["attempt_end_us"].parse().unwrap();
            assert!(ready <= first_body && first_body <= ended, "{fields:?}");
            assert_eq!(
                fields.contains_key("producer_complete_us"),
                expected[i] == "complete",
                "{fields:?}"
            );
            assert!(!fields.contains_key("cancelled_us"));
            assert!(!fields.contains_key("cancel_reason"));
            assert!(
                !fields
                    .values()
                    .any(|v| v.contains("private request body") || v.contains("hello")),
                "identity and timing only: {fields:?}"
            );
        }
    }
}

#[test]
fn request_timing_a_stalled_stream_records_cancellation_without_completion() {
    let stalled = || {
        let far = Scripted::default();
        far.picks.lock().unwrap().push_back(pick("a"));
        far.pieces
            .lock()
            .unwrap()
            .extend([head(200, b"hello ", false), body(b"far ", false)]);
        far
    };
    // The caller takes the head and one piece and then stops reading; the request's deadline passes and the
    // walk is dropped with its reply unfinished.
    let run = |deadline: Duration, wait: Duration| {
        let seen = Seen::default();
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(seen.clone()),
            || {
                let tok = token();
                let cell = Mutex::new(Some(stalled()));
                let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
                    cell.lock().unwrap().take().unwrap()
                };
                let due = busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns())
                    + deadline;
                let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
                let walk = EgressWalk::new(&make, &tok, &targets, &verify)
                    .unit(7)
                    .deadline(Some(due));
                let parent = tracing::debug_span!("timing_request");
                let _entered = parent.enter();
                let mut members = walk.members();
                let mut send = walk.sender();
                let member = finish(members.next(&Wants::default())).unwrap();
                let mut open = finish(send.open(&member, exchange())).unwrap();
                assert_eq!(
                    finish(open.rest.next()).unwrap(),
                    Some(Chunk::Body(b"hello ".to_vec()))
                );
                std::thread::sleep(wait);
                drop(open);
            },
        );
        let records = seen.attempts.lock().unwrap().clone();
        assert_eq!(records.len(), 1, "{records:?}");
        records[0].1.clone()
    };

    let fields = run(Duration::from_millis(20), Duration::from_millis(60));
    assert_eq!(fields["outcome"], "cancelled", "{fields:?}");
    assert_eq!(
        fields["cancel_reason"],
        busbar_contract::caps::ReasonCode::DeadlineExceeded.as_str()
    );
    assert!(fields.contains_key("cancelled_us"), "{fields:?}");
    assert!(fields.contains_key("response_ready_us"), "{fields:?}");
    assert!(fields.contains_key("attempt_end_us"), "{fields:?}");
    assert!(!fields.contains_key("producer_complete_us"), "{fields:?}");

    // Dropped before its deadline, the cause is not known: abandoned, with no reason invented for it.
    let fields = run(Duration::from_secs(600), Duration::ZERO);
    assert_eq!(fields["outcome"], "abandoned", "{fields:?}");
    assert!(!fields.contains_key("cancel_reason"), "{fields:?}");
    assert!(!fields.contains_key("cancelled_us"), "{fields:?}");
    assert!(!fields.contains_key("producer_complete_us"), "{fields:?}");
}

#[test]
fn the_summary_note_takes_the_first_status_and_the_failover_reason() {
    let seen = Seen::default();
    let far = Scripted {
        failure: Some("upstream_5xx"),
        ..Scripted::default()
    };
    far.picks
        .lock()
        .unwrap()
        .extend([pick("east"), pick("west")]);
    far.pieces.lock().unwrap().extend([
        // The first member answers 503 and then trailers stating another status: the note keeps the first.
        head(503, b"busy", false),
        FarPiece {
            status: Some((200, 0)),
            bytes: b"grpc-status: 0\r\n".to_vec(),
            fields: true,
            last: true,
            ..FarPiece::default()
        },
        head(200, b"ok", true),
    ]);
    tracing::subscriber::with_default(tracing_subscriber::registry().with(seen.clone()), || {
        // The unit's summary, as the driver makes it while the summary is enabled: the walk notes
        // its attempts in it, and the unit's end emits it.
        let unit = UnitSummary::start(&Arc::from("plane")).expect("enabled at DEBUG");
        let tok = token();
        let cell = Mutex::new(Some(far));
        let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
            cell.lock().unwrap().take().unwrap()
        };
        let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
        let walk = EgressWalk::new(&make, &tok, &targets, &verify)
            .unit(7)
            .log(Some(Arc::clone(unit.log())));
        let mut members = walk.members();
        let mut send = walk.sender();
        let first: Candidate = finish(members.next(&Wants::default())).unwrap();
        let mut open = finish(send.open(&first, exchange())).unwrap();
        assert_eq!(open.status, 503);
        let _ = read_out(&mut open.rest);
        drop(open);
        // The plane judges the 503 a retry: the walk fails over from it.
        members.failed(
            &first,
            &Failure {
                verdict: ATT_RETRY,
                class: FC_SERVER,
                retry_after_s: 0,
            },
        );
        let second = finish(members.next(&Wants::default())).unwrap();
        let mut open = finish(send.open(&second, exchange())).unwrap();
        assert_eq!(read_out(&mut open.rest).unwrap(), b"ok".to_vec());
        drop(open);
        members.served(&second);
        drop(walk);
        assert!(
            seen.summaries.lock().unwrap().is_empty(),
            "the walk's end emits nothing: the unit's end does"
        );
        unit.finish(&UnitEnd {
            unit_id: Some(7),
            governance: "off",
            outcome: "completed",
            ..UnitEnd::default()
        });
    });
    let summaries = seen.summaries.lock().unwrap();
    assert_eq!(summaries.len(), 1, "one summary per unit: {summaries:?}");
    let summary = &summaries[0];
    assert_eq!(summary["unit_id"], "7", "{summary:?}");
    assert_eq!(summary["attempts"], "2", "{summary:?}");
    assert_eq!(
        summary["lane"], "west",
        "the last attempt's lane: {summary:?}"
    );
    assert_eq!(summary["provider"], "prov", "{summary:?}");
    let tried: Vec<&str> = summary["tried"].split(", ").collect();
    assert_eq!(tried.len(), 2, "{summary:?}");
    assert!(tried[0].starts_with("east(prov) 503 "), "{tried:?}");
    assert!(tried[0].ends_with(" retry:upstream_5xx"), "{tried:?}");
    assert!(tried[1].starts_with("west(prov) 200 "), "{tried:?}");
    assert!(tried[1].ends_with(" complete"), "{tried:?}");
    assert!(
        !summary.values().any(|v| v.contains("private request body")
            || v.contains("busy")
            || v.contains("grpc-status")),
        "no body, no header: {summary:?}"
    );
}

#[test]
fn the_summary_keeps_the_installed_policy_and_terminal_walk_detail() {
    let seen = Seen::default();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(seen.clone()), || {
        let unit = UnitSummary::start(&Arc::from("plane")).unwrap();
        let token = token();
        let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
            let far = Scripted::default();
            far.picks.lock().unwrap().push_back(Pick::Exhausted {
                status: 503,
                retry_after: None,
                detail: "no healthy members",
            });
            far
        };
        let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
        let walk =
            EgressWalk::new(&make, &token, &targets, &verify).log(Some(Arc::clone(unit.log())));
        let mut members = walk.members();
        let wants = Wants::default();
        assert!(members.hook_constrain(
            &wants,
            crate::plane_driver::hooks::Constraint {
                order: Some(vec![0]),
                policy: Some(Arc::from("rank-by-cost")),
                ..Default::default()
            }
        ));
        assert_eq!(
            walk.far()
                .unwrap()
                .installed
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .policy
                .as_deref(),
            Some("rank-by-cost")
        );
        assert!(finish(members.next(&wants)).is_none());
        unit.finish(&UnitEnd {
            walk: Some("exhausted"),
            ..UnitEnd::default()
        });
    });
    let summaries = seen.summaries.lock().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0]["route_policy"], "rank-by-cost");
    assert_eq!(summaries[0]["walk_detail"], "no healthy members");
}

/// IF §12.12 C1 side effect (H-MCP-AUTHZ): a caller-mode member that served the uncredentialed first contact without
/// a challenge served the caller anonymously, and the unit's summary records `credential=none-unchallenged`; a unit
/// served any other way states no credential attribute.
#[test]
fn a_first_contact_served_unchallenged_records_the_credential_attribute() {
    for uncredentialed in [true, false] {
        let seen = Seen::default();
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(seen.clone()),
            || {
                let unit = UnitSummary::start(&Arc::from("plane")).unwrap();
                let token = token();
                let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
                    let far = Scripted {
                        uncredentialed,
                        ..Scripted::default()
                    };
                    far.picks.lock().unwrap().push_back(pick("east"));
                    far
                };
                let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
                let walk = EgressWalk::new(&make, &token, &targets, &verify)
                    .log(Some(Arc::clone(unit.log())));
                let mut members = walk.members();
                let wants = Wants::default();
                let member = finish(members.next(&wants)).expect("the member is picked");
                members.served(&member);
                unit.finish(&UnitEnd {
                    walk: Some("served"),
                    ..UnitEnd::default()
                });
            },
        );
        let summaries = seen.summaries.lock().unwrap();
        assert_eq!(summaries.len(), 1);
        if uncredentialed {
            assert_eq!(summaries[0]["credential"], "none-unchallenged");
        } else {
            assert!(
                !summaries[0].contains_key("credential"),
                "{:?}",
                summaries[0]
            );
        }
    }
}

/// DOC-SNIP-observability-6 (docs/observability.md): the hot-path level is DEBUG, so a timing span
/// the hot path opens is recorded only by a subscriber that enables DEBUG.
#[test]
fn the_hot_path_trace_level_is_debug_and_the_hot_path_emits_nothing_above_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Clone, Default)]
    struct Opened(Arc<AtomicUsize>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Opened {
        fn on_new_span(
            &self,
            _: &tracing::span::Attributes<'_>,
            _: &tracing::span::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    use tracing_subscriber::Layer as _;
    assert_eq!(
        crate::observability::HOTPATH_LEVEL,
        tracing::Level::DEBUG,
        "the documented hot-path level"
    );
    for (filter, expected) in [
        (tracing::level_filters::LevelFilter::INFO, 0),
        (tracing::level_filters::LevelFilter::DEBUG, 1),
    ] {
        let opened = Opened::default();
        let subscriber = tracing_subscriber::registry().with(opened.clone().with_filter(filter));
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let _span = crate::plane_driver::timing::attempt_span();
        });
        assert_eq!(
            opened.0.load(Ordering::SeqCst),
            expected,
            "the hot-path span under a {filter} filter"
        );
    }
}
