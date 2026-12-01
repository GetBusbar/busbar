// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UNIT'S `busbar::request` SUMMARY (docs/observability.md, "The per-request summary"): one
//! `request finished` event at DEBUG as a unit ends, carrying every fact core holds of it (its
//! request id and unit, its plane, what it asked for and the pool it walked, its key's id, how
//! governance decided, its walk's attempts and how the walk ended, how it ended and why, the status
//! its caller was answered with, whether the answer streamed or was cut, and its latency), and never
//! a body, header or credential. Below DEBUG nothing is made at all.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use busbar_plugin_sdk::fail::refused::{R_BUDGET, R_UNSUPPORTED};
use tracing_subscriber::layer::SubscriberExt as _;

use super::{AttemptNote, Reason, UnitEnd, UnitSummary};
use crate::plane_driver::port_session::{ClientSink, SessionEnding, ToClient};

type Fields = BTreeMap<String, String>;

struct Values<'a>(&'a mut Fields);

impl tracing::field::Visit for Values<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().into(), format!("{value:?}"));
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
}

/// Every event, with its target and level.
#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<(String, tracing::Level, Fields)>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Events {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut fields = Fields::new();
        event.record(&mut Values(&mut fields));
        let meta = event.metadata();
        self.0
            .lock()
            .unwrap()
            .push((meta.target().into(), *meta.level(), fields));
    }
}

/// A caller that takes every item at once.
#[derive(Default)]
struct Caller(Mutex<Vec<ToClient>>);

impl ClientSink for Caller {
    fn poll_items(&self, _: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
        self.0.lock().unwrap().append(items);
        Poll::Ready(true)
    }
}

fn note(
    lane: &str,
    status: u32,
    outcome: &'static str,
    failover: Option<&'static str>,
) -> AttemptNote {
    AttemptNote {
        lane: lane.into(),
        provider: "prov".into(),
        status,
        elapsed_us: 1_500,
        outcome,
        failover,
    }
}

/// Hands `items` to the caller through the unit's watch, as a streamed answer's session does.
fn stream(unit: &Arc<UnitSummary>, items: Vec<ToClient>) {
    let caller: Arc<dyn ClientSink> = Arc::new(Caller::default());
    let watched = unit.watch(Arc::clone(&caller));
    let mut items = items;
    let waker = futures::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert_eq!(watched.poll_items(&mut cx, &mut items), Poll::Ready(true));
    assert!(items.is_empty(), "the caller took every item");
}

/// The `busbar::request` events seen while `run` ran with `events` the default subscriber.
fn summaries(events: &Events) -> Vec<(tracing::Level, Fields)> {
    events
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(target, ..)| target == "busbar::request")
        .map(|(_, level, fields)| (*level, fields.clone()))
        .collect()
}

#[test]
fn request_summary_a_served_unit_states_every_core_fact_once() {
    // The plane the unit names states the word core's member-set field takes.
    crate::test_hooks::bind_metric_words_plane_as("models");
    let events = Events::default();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(events.clone()), || {
        let unit = UnitSummary::start(&Arc::from("models")).expect("enabled at DEBUG");
        unit.log().lock().unwrap().attempts.extend([
            note("east", 503, "retry", Some("upstream_5xx")),
            note("west", 200, "complete", None),
        ]);
        stream(
            &unit,
            vec![
                ToClient::Head {
                    status: 200,
                    fields: vec![(b"authorization".to_vec(), b"Bearer secret".to_vec())],
                },
                ToClient::Body(bytes::Bytes::from_static(b"private answer body")),
                ToClient::End,
            ],
        );
        unit.finish(&UnitEnd {
            request_id: 99,
            unit_id: Some(7),
            requested: Some("big"),
            member_set: Some("small"),
            key_id: Some("key-1"),
            governance: "downgraded",
            downgraded_to: Some("small"),
            walk: Some("done"),
            outcome: "completed",
            reason: None,
            status: None,
        });
    });
    let seen = summaries(&events);
    assert_eq!(seen.len(), 1, "one summary per unit: {seen:?}");
    let (level, fields) = &seen[0];
    assert_eq!(*level, tracing::Level::DEBUG);
    let field = |name: &str| fields.get(name).map(String::as_str);
    for (name, value) in [
        ("message", "request finished"),
        ("request_id", "99"),
        ("unit_id", "7"),
        ("plane", "models"),
        ("requested", "big"),
        ("pool", "small"),
        ("key_id", "key-1"),
        ("governance", "downgraded"),
        ("downgraded_to", "small"),
        ("lane", "west"),
        ("provider", "prov"),
        ("attempts", "2"),
        ("walk", "done"),
        ("outcome", "completed"),
        ("status", "200"),
        ("streamed", "true"),
        ("cut", "false"),
    ] {
        assert_eq!(field(name), Some(value), "{name}: {fields:?}");
    }
    let tried: Vec<&str> = fields["tried"].split(", ").collect();
    assert_eq!(tried.len(), 2, "{fields:?}");
    assert!(tried[0].starts_with("east(prov) 503 "), "{tried:?}");
    assert!(tried[0].ends_with(" retry:upstream_5xx"), "{tried:?}");
    assert!(tried[1].starts_with("west(prov) 200 "), "{tried:?}");
    let latency_us: u64 = fields["latency_us"].parse().unwrap();
    let latency_ms: u64 = fields["latency_ms"].parse().unwrap();
    assert_eq!(latency_ms, latency_us / 1000);
    assert!(!fields.contains_key("reason") && !fields.contains_key("step"));
    assert!(
        !fields.values().any(|v| v.contains("private answer body")
            || v.contains("secret")
            || v.contains("authorization")),
        "no body, no header, no credential: {fields:?}"
    );
}

#[test]
fn request_summary_a_refused_unit_states_its_step_and_reason() {
    crate::test_hooks::bind_metric_words_plane_as("models");
    let events = Events::default();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(events.clone()), || {
        let unit = UnitSummary::start(&Arc::from("models")).expect("enabled at DEBUG");
        unit.finish(&UnitEnd {
            request_id: 5,
            unit_id: Some(8),
            key_id: Some("key-2"),
            governance: "refused",
            outcome: "refused",
            reason: Some(Reason::Refused(R_BUDGET)),
            status: Some(402),
            ..UnitEnd::default()
        });
    });
    let seen = summaries(&events);
    assert_eq!(seen.len(), 1, "{seen:?}");
    let fields = &seen[0].1;
    let field = |name: &str| fields.get(name).map(String::as_str);
    assert_eq!(field("outcome"), Some("refused"));
    assert_eq!(field("reason"), Some("budget"));
    assert_eq!(field("step"), Some("admit"));
    assert_eq!(field("status"), Some("402"));
    assert_eq!(field("governance"), Some("refused"));
    assert_eq!(field("streamed"), Some("false"));
    assert_eq!(field("attempts"), Some("0"));
    assert_eq!(field("tried"), Some("-"));
    for unknown in [
        "pool",
        "requested",
        "downgraded_to",
        "route_policy",
        "walk_detail",
        "lane",
        "provider",
        "walk",
    ] {
        assert!(!fields.contains_key(unknown), "{unknown}: {fields:?}");
    }
}

#[test]
fn request_summary_reasons_keep_their_two_vocabularies_apart() {
    use busbar_plugin_sdk::fail::failed::F_INTERNAL;
    // The two code sets overlap in number: each is named from its own.
    assert_eq!(Reason::Refused(R_UNSUPPORTED).to_string(), "unsupported");
    assert_eq!(Reason::Failed(F_INTERNAL).to_string(), "internal");
    assert_eq!(Reason::Refused(0x101).to_string(), "refused_257");
    assert_eq!(Reason::Refused(R_UNSUPPORTED).step(), None);
    assert_eq!(Reason::Failed(F_INTERNAL).step(), None);
}

#[test]
fn request_summary_below_debug_makes_nothing() {
    use tracing_subscriber::layer::Layer as _;
    let events = Events::default();
    tracing::subscriber::with_default(
        tracing_subscriber::registry().with(
            events
                .clone()
                .with_filter(tracing::level_filters::LevelFilter::INFO),
        ),
        || {
            assert!(UnitSummary::start(&Arc::from("models")).is_none());
        },
    );
    assert!(summaries(&events).is_empty());
}

/// A caller side whose end core decided (`ending`), as the native DATA sink states it.
struct Told(tokio::sync::watch::Receiver<Option<SessionEnding>>);

impl ClientSink for Told {
    fn ending(&self) -> Option<tokio::sync::watch::Receiver<Option<SessionEnding>>> {
        Some(self.0.clone())
    }

    fn poll_items(&self, _: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
        items.clear();
        Poll::Ready(true)
    }
}

/// REALTIME-CLOSE-REASON (2A-sec): the watch the summary puts on a caller's side is the caller's
/// side whole. The end core decided for the request (a revocation, a drain) is read through it as
/// the cut is, so a held session that is watched closes its media sessions with that reason (its
/// `media_session_closed` rows say `revoked` or `draining`), never as a client gone.
#[test]
fn request_summary_a_watched_caller_keeps_the_end_core_decided() {
    use busbar_plugin_sdk::plane::END_REVOKED;
    let events = Events::default();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(events.clone()), || {
        let unit = UnitSummary::start(&Arc::from("streams")).expect("enabled at DEBUG");
        let told = tokio::sync::watch::Sender::new(None);
        let caller: Arc<dyn ClientSink> = Arc::new(Told(told.subscribe()));
        let watched = unit.watch(caller);
        told.send_replace(Some(SessionEnding {
            reason: END_REVOKED,
            remaining: std::time::Duration::ZERO,
        }));
        let ending = watched.ending();
        let read = ending.as_ref().and_then(|ending| *ending.borrow());
        assert_eq!(
            read.map(|ending| ending.reason),
            Some(END_REVOKED),
            "the watched caller's side lost the end core decided: its call would close as client_gone"
        );
    });
}
