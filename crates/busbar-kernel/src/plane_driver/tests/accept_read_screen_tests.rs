// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ACCEPT-BADRECORDS (designer 2A-move ruling ~02:35): "on a hook-less route an accept sharing a
//! pre-admission answer with a read is refused as Violation::BadRecords (502, uncharged), not 'hook
//! prerequisite', and the interface states the rule in the next interface change; red first."
//! A route whose hooks are shown the request keeps its refusal (`SessionError::HookPrerequisite`).

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::plane_driver::port_charge::fault_of;

/// Effects that count every touch of the unit's money and every dial: an accept answered ahead of
/// a walk marks the unit live and asks the money (`session_live`, `budget_cut`) before its port.
#[derive(Default)]
struct Money {
    live: AtomicUsize,
    asked: AtomicUsize,
    dials: AtomicUsize,
}

impl Effects for Money {
    fn emit(&self, _: u64, _: &[u8]) {}
    fn budget_cut(&self) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        false
    }
    fn session_live(&self) {
        self.live.fetch_add(1, Ordering::SeqCst);
    }
    fn dialled(&self) {
        self.dials.fetch_add(1, Ordering::SeqCst);
    }
}

impl Money {
    fn untouched(&self) -> bool {
        self.live.load(Ordering::SeqCst) == 0
            && self.asked.load(Ordering::SeqCst) == 0
            && self.dials.load(Ordering::SeqCst) == 0
    }
}

/// One pre-admission answer: an RV_ACCEPT beside `read`, on media route 7.
fn accept_beside(read: It) -> Script {
    Script {
        request: vec![
            It::Rendezvous {
                exchange: 4,
                flags: RV_ACCEPT,
                description: "v=0 offer",
            },
            read,
        ],
        media: declared(),
        ..Script::default()
    }
}

fn reads() -> [(It, &'static str); 2] {
    [
        (lookup(b"roots_epoch"), "lookup"),
        (It::Entitle("mcp_tool:search"), "entitle"),
    ]
}

/// The ruling's row: on a route that binds no hook (the pending admission's screen), an answer
/// holding an RV_ACCEPT and a read (LOOKUP or ENTITLE) is the plane's bad records, not a hook
/// prerequisite: refused as `Violation::BadRecords`, which charges the image nothing; nothing is
/// asked of the host, the money is never asked and the unit never marked live, nothing is dialled.
#[test]
fn a_hookless_accept_sharing_an_answer_with_a_read_is_bad_records() {
    for (read, what) in reads() {
        let script = accept_beside(read);
        let host = media_host(&[7]);
        let money = Money::default();
        let (mut task, first) = Task::begin(&script, &req(), b"", &money).unwrap();
        let resolver = Resolver::new(&host, None)
            .with_route(7)
            .with_principal("alice", b"ID");
        let screened =
            finish(task.resolve_before_admission(first, &mut Vec::new(), &resolver, &money));
        assert!(
            matches!(
                screened,
                Err(SessionError::Violation(Violation::BadRecords))
            ),
            "{what}: an accept beside a read on a hook-less route is BadRecords: {screened:?}"
        );
        assert!(
            fault_of(&Violation::BadRecords).is_none(),
            "{what}: BadRecords charges the image nothing"
        );
        assert!(host.seen().is_empty(), "{what}: {:?}", host.seen());
        assert!(
            money.untouched(),
            "{what}: no money is asked and nothing is dialled"
        );
        assert!(task.held.is_empty(), "{what}: no port is bound");
    }
}

/// The control: a route whose hooks are shown the request (both hooked screens) keeps refusing the
/// same answer as `SessionError::HookPrerequisite`, with nothing asked, charged or dialled.
#[test]
fn a_hooked_accept_sharing_an_answer_with_a_read_stays_a_hook_prerequisite() {
    for (read, what) in reads() {
        for unbilled in [false, true] {
            let script = accept_beside(read.clone());
            let host = media_host(&[7]);
            let money = Money::default();
            let (mut task, first) = Task::begin(&script, &req(), b"", &money).unwrap();
            let resolver = Resolver::new(&host, None)
                .with_route(7)
                .with_principal("alice", b"ID");
            let mut answers = Vec::new();
            let screened = if unbilled {
                finish(task.resolve_before_unbilled_hooks(first, &mut answers, &resolver, &money))
            } else {
                finish(task.resolve_before_hooks(first, &mut answers, &resolver, &money))
            };
            assert!(
                matches!(screened, Err(SessionError::HookPrerequisite)),
                "{what} (unbilled {unbilled}): {screened:?}"
            );
            assert!(host.seen().is_empty(), "{what}: {:?}", host.seen());
            assert!(money.untouched(), "{what} (unbilled {unbilled})");
            assert!(task.held.is_empty(), "{what} (unbilled {unbilled})");
        }
    }
}

/// ACCEPT-BADRECORDS a2 (designer 2A-move ~02:45): "a2 owed (red first): a read in a later
/// pre-admission answer after an accept is the same fault (record the accept when the stage holds
/// its writes; one check on the hook-less screen)." The request answer asks two reads (a LOOKUP and
/// an ENTITLE, two pieces); the plane answers the first piece with an RV_ACCEPT alone (held, no
/// read) and the second with `read`: a later pre-admission answer holding a read after an accept.
fn accept_then(read: It) -> Script {
    Script {
        request: vec![lookup(b"first"), It::Entitle("mcp_tool:first")],
        media: declared(),
        ..Script::default()
    }
    .answering(vec![
        vec![It::Rendezvous {
            exchange: 4,
            flags: RV_ACCEPT,
            description: "v=0 offer",
        }],
        vec![read],
    ])
}

/// What the host was asked: only the request answer's two reads, never the later read.
fn only_the_first_reads(seen: &[String], what: &str) {
    assert_eq!(seen.len(), 2, "{what}: {seen:?}");
    assert!(
        !seen
            .iter()
            .any(|call| call.contains("roots_epoch") || call.contains("mcp_tool:search")),
        "{what}: the later read is never asked: {seen:?}"
    );
}

/// The a2 row: on the hook-less screen, an accept held from an earlier pre-admission answer and a
/// read (LOOKUP or ENTITLE) in a later one is the same fault as the two in one answer:
/// `Violation::BadRecords`, which charges the image nothing; the later read is never asked of the
/// host, the money is never asked and the unit never marked live, nothing is dialled.
#[test]
fn a_hookless_accept_then_a_read_in_a_later_answer_is_bad_records() {
    for (read, what) in reads() {
        let script = accept_then(read);
        let host = media_host(&[7]);
        let money = Money::default();
        let (mut task, first) = Task::begin(&script, &req(), b"", &money).unwrap();
        let resolver = Resolver::new(&host, None)
            .with_route(7)
            .with_principal("alice", b"ID");
        let screened =
            finish(task.resolve_before_admission(first, &mut Vec::new(), &resolver, &money));
        assert!(
            matches!(
                screened,
                Err(SessionError::Violation(Violation::BadRecords))
            ),
            "{what}: a read in a later answer after an accept on a hook-less route is BadRecords: {screened:?}"
        );
        assert!(
            fault_of(&Violation::BadRecords).is_none(),
            "{what}: BadRecords charges the image nothing"
        );
        only_the_first_reads(&host.seen(), what);
        assert!(
            money.untouched(),
            "{what}: no money is asked and nothing is dialled"
        );
        assert!(task.held.is_empty(), "{what}: no port is bound");
    }
}

/// The a2 control: both hooked screens keep refusing the later-answer case as
/// `SessionError::HookPrerequisite`, with the later read never asked, nothing charged or dialled.
#[test]
fn a_hooked_accept_then_a_read_in_a_later_answer_stays_a_hook_prerequisite() {
    for (read, what) in reads() {
        for unbilled in [false, true] {
            let script = accept_then(read.clone());
            let host = media_host(&[7]);
            let money = Money::default();
            let (mut task, first) = Task::begin(&script, &req(), b"", &money).unwrap();
            let resolver = Resolver::new(&host, None)
                .with_route(7)
                .with_principal("alice", b"ID");
            let mut answers = Vec::new();
            let screened = if unbilled {
                finish(task.resolve_before_unbilled_hooks(first, &mut answers, &resolver, &money))
            } else {
                finish(task.resolve_before_hooks(first, &mut answers, &resolver, &money))
            };
            assert!(
                matches!(screened, Err(SessionError::HookPrerequisite)),
                "{what} (unbilled {unbilled}): {screened:?}"
            );
            only_the_first_reads(&host.seen(), what);
            assert!(money.untouched(), "{what} (unbilled {unbilled})");
            assert!(task.held.is_empty(), "{what} (unbilled {unbilled})");
        }
    }
}
