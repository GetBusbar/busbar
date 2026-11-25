// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-RULING "EMIT before own writes" (reviewers 2A-move + 2A-sec, 25 Nov 07:15; the flake
//! `mcp_stdio_serve`, call-0 `state_expired`): core never releases an EMIT of an answer before that
//! same answer's STORE, DELETE and COMMIT are applied (visible to the next LOOKUP), and a failed
//! write means its EMITs never leave. Each test logs the host's writes and the carrier's lines in
//! the one order they happened.

use super::*;
use crate::plane_driver::port_session::Buffered;

/// A line carrier that writes into the host's own log: what left, in order with what the host wrote.
struct Lines(Arc<Mutex<Vec<String>>>);

impl Effects for Lines {
    fn emit(&self, carrier: u64, bytes: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push(format!("emit {carrier} {}", String::from_utf8_lossy(bytes)));
    }
}

const ELICIT: &str = "emit 7 elicitation/create";
const STORED: &str = "store requestState ttl=30 subject=false";

/// One answer: `write`, then the EMIT its client answers at once (the stdio elicitation).
fn elicits(write: It) -> Script {
    Script {
        request: vec![
            write,
            It::Emit {
                carrier: 7,
                bytes: b"elicitation/create",
            },
        ],
        ..Script::default()
    }
}

fn store() -> It {
    It::Store {
        flags: 0,
        ttl_s: 30,
        key: b"requestState".to_vec(),
        value: b"s".to_vec(),
    }
}

/// One REC_PUT: a COMMIT the host applies, or answers a conflict (`Host::conflict_at`).
fn commit_ops() -> Vec<u8> {
    let mut ops = Reply::new();
    ops.put_pod_tail(
        g::REC_PUT,
        &RecPutRec {
            flags: 0,
            key_len: 1,
            ttl_s: 0,
        },
        b"kv",
    )
    .unwrap();
    ops.as_bytes().to_vec()
}

/// The answer's whole log once its session resolved it on a route with its unit open.
fn resolved(script: &Script, host: &Host) -> Vec<String> {
    let lines = Lines(Arc::clone(&host.calls));
    let (mut task, first) = Task::begin(script, &req(), b"", &lines).unwrap();
    finish(task.resolve(first, &mut Vec::new(), &Resolver::new(host, None), &lines)).unwrap();
    host.seen()
}

#[test]
fn an_emit_leaves_only_after_its_answers_writes_are_applied() {
    assert_eq!(
        resolved(&elicits(store()), &Host::default()),
        [STORED, ELICIT],
        "the STORE is applied before its EMIT leaves"
    );
    let delete = It::Delete {
        flags: 0,
        key: b"requestState".to_vec(),
    };
    assert_eq!(
        resolved(&elicits(delete), &Host::default()),
        ["delete requestState", ELICIT],
        "the DELETE is applied before its EMIT leaves"
    );
    let commit = It::Commit { ops: commit_ops() };
    assert_eq!(
        resolved(&elicits(commit), &Host::default()),
        ["commit 1", ELICIT],
        "the COMMIT is applied before its EMIT leaves"
    );
}

#[test]
fn a_failed_write_keeps_its_answers_emit_from_ever_leaving() {
    let denied = Host {
        store_denied: true,
        ..Host::default()
    };
    assert_eq!(
        resolved(&elicits(store()), &denied),
        [STORED],
        "a refused STORE: its EMIT never leaves"
    );
    let conflicted = Host {
        conflict_at: Some(0),
        ..Host::default()
    };
    assert_eq!(
        resolved(&elicits(It::Commit { ops: commit_ops() }), &conflicted),
        ["commit 1"],
        "a COMMIT that did not apply: its EMIT never leaves"
    );
    let refused = Host {
        commit_denied: true,
        ..Host::default()
    };
    assert_eq!(
        resolved(&elicits(It::Commit { ops: commit_ops() }), &refused),
        ["commit 1"],
        "a refused COMMIT: its EMIT never leaves"
    );
}

/// The stdio race itself, step by step as `port_serve::run_pending_session` takes it: the session's
/// EMITs are buffered through the pending screen (which holds the STORE until the unit is open), the
/// buffer is released once the unit is open, and `drive_answers` then applies the held writes. The
/// client answers an EMIT at once, so its LOOKUP of the stored state must find it.
#[test]
fn a_pending_admissions_held_store_is_applied_before_its_emit_leaves() {
    let host = Host::default();
    let lines = Lines(Arc::clone(&host.calls));
    let script = elicits(store());
    let resolver = Resolver::new(&host, None);
    let buffered = Buffered::new(&lines);
    let (mut task, first) = Task::begin(&script, &req(), b"", &buffered).unwrap();
    let mut held = Vec::new();
    finish(task.resolve_before_admission(first, &mut held, &resolver, &buffered)).unwrap();
    buffered.release();
    assert!(
        host.seen().is_empty(),
        "the unit is open and the STORE is still held: nothing has left: {:?}",
        host.seen()
    );
    for answer in held {
        finish(task.resolve(answer, &mut Vec::new(), &resolver, &lines)).unwrap();
    }
    assert_eq!(host.seen(), [STORED, ELICIT]);
}

/// A = [STORE requestState, LOOKUP other, EMIT a] on the pending screen, which answers A's read
/// now and holds its STORE; B = [EMIT b] is the plane's answer to that read, so it came after A.
fn a_then_b() -> Script {
    Script {
        request: vec![
            store(),
            It::Lookup {
                flags: 0,
                limit: 1,
                key: b"other".to_vec(),
            },
            It::Emit {
                carrier: 7,
                bytes: b"a",
            },
        ],
        ..Script::default()
    }
    .answering(vec![vec![It::Emit {
        carrier: 7,
        bytes: b"b",
    }]])
}

/// `a_then_b` through the pending admission as `run_pending_session` takes it (screen, release,
/// then the held writes applied): the log of everything that happened, in order.
fn pending(host: &Host) -> Vec<String> {
    let lines = Lines(Arc::clone(&host.calls));
    let script = a_then_b();
    let resolver = Resolver::new(host, None);
    let buffered = Buffered::new(&lines);
    let (mut task, first) = Task::begin(&script, &req(), b"", &buffered).unwrap();
    let mut held = Vec::new();
    finish(task.resolve_before_admission(first, &mut held, &resolver, &buffered)).unwrap();
    buffered.release();
    for answer in held {
        finish(task.resolve(answer, &mut Vec::new(), &resolver, &lines)).unwrap();
    }
    host.seen()
}

/// Strict order (reviewers 2A-move + 2A-sec, 07:30, c1): once an answer holds its EMITs behind its
/// writes, every later EMIT of the session queues behind them, in answer order (a line protocol
/// such as JSON-RPC reads them in the order the plane wrote them).
#[test]
fn a_later_answers_emit_queues_behind_an_earlier_answers_held_emit() {
    assert_eq!(
        pending(&Host::default()),
        ["lookup other subject=false", STORED, "emit 7 a", "emit 7 b"]
    );
}

/// The held EMITs of a failed write are dropped, and those queued behind them still leave after it.
#[test]
fn a_dropped_emit_lets_the_emits_queued_behind_it_go_in_order() {
    let denied = Host {
        store_denied: true,
        ..Host::default()
    };
    assert_eq!(
        pending(&denied),
        ["lookup other subject=false", STORED, "emit 7 b"]
    );
}
