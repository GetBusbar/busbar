// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE-STATED AUDIT LIMITER (FINISH-g5-agui, designer 2 binding point 1): a plane states its refusals as
//! AUDIT_REJECTED rows, and some of them are stated before any credential is judged (a browser line's unlisted
//! Origin, a body that does not parse, no randomness lent), so anyone who can reach the listener writes one row
//! per request. Core limits every plane's stated rejected rows, kind-level, with the kernel's audit gate: one row
//! per identical (plane instance, action, resource, outcome, principal) per window, within the instance's
//! per-minute budget, every suppressed row counted and the count written once its minute has passed. Applied and
//! degraded rows are written as before. A stated row carries only the plane's fixed fields: no Origin, header or
//! body byte of the request reaches it, nor the limiter's count row.
//!
//! Driven by `run_session` (the production session loop, whose `absorb` hands every stated row to the books) over
//! the production books (`AuditOnly`, an unbilled request's) behind the books every driven session is wrapped in
//! (`Stated`, `drive_session`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::caps::PrincipalId;
use busbar_contract::vocab::{OUTCOME_APPLIED, OUTCOME_REJECTED};
use busbar_plugin_abi::plane::{AUDIT_APPLIED, AUDIT_REJECTED};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_ports::plane::{route_who, PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use crate::plane_driver::port_intents::Resolver;
use crate::plane_driver::port_serve::{run_session, AuditOnly, Books, Drive};
use crate::plane_driver::port_session::{finish, Calls, Effects};
use crate::plane_driver::port_upstream::tests::NoIntents;
use crate::plane_driver::stated_audit::{
    Stated, StatedAudits, ACTION_STATED_SUPPRESSED, LIMITER_PRINCIPAL, STATED_WINDOW_SECS,
};
use crate::plane_driver::AuditSink;
use crate::refusal::CoreRefusals;

/// The start of a window, well past the node's first.
const T0: u64 = STATED_WINDOW_SECS * 16_667;

/// The plane instance the limiter is the limiter of.
const INSTANCE: &str = "a2a-public";

fn refused() -> PortError {
    PortError::Refused {
        code: 1,
        text: "refused".into(),
        error: None,
    }
}

/// A plane that refuses every request (403, nothing dialled) and states one AUDIT row of its own fixed fields: its
/// closed action word and its configured agent name. It is lent the request (Origin, headers, body) and states
/// none of it.
struct Refusing {
    verdict: u32,
    action: &'static str,
    resource: String,
}

impl Refusing {
    fn rejected(action: &'static str, resource: &str) -> Self {
        Self {
            verdict: AUDIT_REJECTED,
            action,
            resource: resource.to_owned(),
        }
    }
}

impl Calls for Refusing {
    type Session = ();

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        sink(PlaneOut::Respond { status: 403 });
        sink(PlaneOut::End);
        Ok(())
    }
    fn piece(
        &self,
        _: &mut (),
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
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn end(&self, _: (), sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        sink(PlaneOut::Audit {
            verdict: self.verdict,
            action: self.action,
            resource: &self.resource,
        });
        Ok(())
    }
    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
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
    fn upstream(
        &self,
        _: &mut (),
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
}

struct Quiet;

impl Effects for Quiet {
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// One written audit row: (action, resource, outcome, principal).
type Row = (String, String, &'static str, String);

/// The audit chain: every row written, in order.
#[derive(Default)]
struct Rows(Mutex<Vec<Row>>);

impl Rows {
    fn take(&self) -> Vec<Row> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl AuditSink for Rows {
    fn record(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
        self.0.lock().unwrap().push((
            action.to_owned(),
            resource.to_owned(),
            outcome,
            principal.to_owned(),
        ));
    }
}

fn row(action: &str, resource: &str, outcome: &'static str, principal: &str) -> Row {
    (
        action.to_owned(),
        resource.to_owned(),
        outcome,
        principal.to_owned(),
    )
}

fn anonymous() -> String {
    PrincipalId::anonymous().as_str().to_owned()
}

/// One request `plane` refuses, lent `headers` and `body`, driven by `run_session` on `books`.
fn refuse(plane: &Refusing, books: &dyn Books, headers: &[Pair<'_>], body: &[u8]) {
    let refusals = CoreRefusals::new();
    let resolver = Resolver::new(&NoIntents, None);
    let req = PlaneIn {
        route: 1,
        flags: 0,
        auth: route_who::PUBLIC,
        method: "POST",
        path: "/a2a/ag-ui/agent-a",
        query: "",
        headers,
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "",
        refusals: &refusals,
        effects: &Quiet,
        books,
        carrier: None,
    };
    assert!(
        finish(run_session(plane, &req, body, drive)).is_ok(),
        "the refused session ran to its end"
    );
}

static CLOCK_REPEATS: AtomicU64 = AtomicU64::new(T0);

fn clock_repeats() -> u64 {
    CLOCK_REPEATS.load(Ordering::Relaxed)
}

/// RED: 1,000 identical refusals from one unauthenticated source write one row; the 999 others are counted and the
/// count is written once the window has passed, so the rows and the count add up to 1,000. A distinct resource,
/// action or principal still gets its own first row; applied rows are not limited.
#[test]
fn a_thousand_identical_plane_stated_rejected_rows_write_one_row_and_count_the_rest() {
    CLOCK_REPEATS.store(T0, Ordering::Relaxed);
    let rows = Rows::default();
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), clock_repeats);
    let unbilled = AuditOnly {
        sink: &rows,
        principal: None,
    };
    let books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &rows,
        principal: None,
    };
    let origin_refused = Refusing::rejected("call", "agent-a");
    for _ in 0..1000 {
        refuse(&origin_refused, &books, &[], b"");
    }
    assert_eq!(
        rows.take(),
        vec![row("call", "agent-a", OUTCOME_REJECTED, &anonymous())],
        "1,000 identical refusals from one source write one row"
    );

    refuse(&Refusing::rejected("call", "agent-b"), &books, &[], b"");
    refuse(&Refusing::rejected("connect", "agent-a"), &books, &[], b"");
    let alice_books = AuditOnly {
        sink: &rows,
        principal: Some("alice"),
    };
    let alice = Stated {
        books: &alice_books,
        limiter: &limiter,
        sink: &rows,
        principal: Some("alice"),
    };
    refuse(&origin_refused, &alice, &[], b"");
    let applied = Refusing {
        verdict: AUDIT_APPLIED,
        action: "call",
        resource: "agent-a".to_owned(),
    };
    for _ in 0..3 {
        refuse(&applied, &books, &[], b"");
    }
    assert_eq!(
        rows.take(),
        vec![
            row("call", "agent-b", OUTCOME_REJECTED, &anonymous()),
            row("connect", "agent-a", OUTCOME_REJECTED, &anonymous()),
            row("call", "agent-a", OUTCOME_REJECTED, "alice"),
            row("call", "agent-a", OUTCOME_APPLIED, &anonymous()),
            row("call", "agent-a", OUTCOME_APPLIED, &anonymous()),
            row("call", "agent-a", OUTCOME_APPLIED, &anonymous()),
        ],
        "a distinct resource, action or principal gets its first row; applied rows are written as stated"
    );

    CLOCK_REPEATS.store(T0 + STATED_WINDOW_SECS, Ordering::Relaxed);
    refuse(&origin_refused, &books, &[], b"");
    assert_eq!(
        rows.take(),
        vec![
            row(
                ACTION_STATED_SUPPRESSED,
                &format!("{INSTANCE} 999"),
                OUTCOME_REJECTED,
                LIMITER_PRINCIPAL
            ),
            row("call", "agent-a", OUTCOME_REJECTED, &anonymous()),
        ],
        "the window's 999 repeats are counted on the next row: 1 written + 999 counted = 1,000"
    );
}

static CLOCK_SPRAY: AtomicU64 = AtomicU64::new(T0);

fn clock_spray() -> u64 {
    CLOCK_SPRAY.load(Ordering::Relaxed)
}

/// RED: rows that differ (1,000 resources) from one source are bounded by the instance's per-minute budget, and
/// every one the budget suppressed is counted: the rows written and the count add up to 1,000.
#[test]
fn distinct_plane_stated_rejected_rows_are_bounded_per_minute_and_counted() {
    CLOCK_SPRAY.store(T0, Ordering::Relaxed);
    let rows = Rows::default();
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), clock_spray);
    let unbilled = AuditOnly {
        sink: &rows,
        principal: None,
    };
    let books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &rows,
        principal: None,
    };
    for i in 0..1000 {
        refuse(
            &Refusing::rejected("call", &format!("agent-{i}")),
            &books,
            &[],
            b"",
        );
    }
    let written = rows.take();
    assert!(
        !written.is_empty() && written.len() <= 60,
        "a bounded number of rows: {}",
        written.len()
    );
    assert!(written.iter().all(|(action, ..)| action == "call"));
    CLOCK_SPRAY.store(T0 + 60, Ordering::Relaxed);
    refuse(&Refusing::rejected("call", "agent-0"), &books, &[], b"");
    let next = rows.take();
    let counted: u64 = next
        .iter()
        .find(|(action, ..)| action == ACTION_STATED_SUPPRESSED)
        .and_then(|(_, resource, ..)| resource.strip_prefix(&format!("{INSTANCE} ")))
        .and_then(|count| count.parse().ok())
        .expect("the suppressed rows are counted");
    assert_eq!(
        u64::try_from(written.len()).unwrap() + counted,
        1000,
        "the rows written and the count add up to 1,000"
    );
}

static CLOCK_FIELDS: AtomicU64 = AtomicU64::new(T0);

fn clock_fields() -> u64 {
    CLOCK_FIELDS.load(Ordering::Relaxed)
}

/// Designer 2 binding point 2, core side: the row a plane states is written with the plane's fixed fields only
/// (its action word and configured agent name, the outcome of its verdict, the verified principal or the anonymous
/// actor). The Origin, every other header and the body are attacker text: none of their bytes reaches the row,
/// nor the limiter's count row.
#[test]
fn a_plane_stated_row_carries_only_the_planes_fixed_fields() {
    CLOCK_FIELDS.store(T0, Ordering::Relaxed);
    let rows = Rows::default();
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), clock_fields);
    let unbilled = AuditOnly {
        sink: &rows,
        principal: None,
    };
    let books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &rows,
        principal: None,
    };
    let origin = "https://evil.example/ORIGIN-BYTES";
    let headers = [
        Pair {
            name: Str::new("origin"),
            value: Bytes::new(origin.as_bytes()),
        },
        Pair {
            name: Str::new("x-attacker"),
            value: Bytes::new(b"HEADER-BYTES"),
        },
    ];
    let body = br#"{"threadId":"BODY-BYTES"}"#;
    let plane = Refusing::rejected("call", "agent-a");
    refuse(&plane, &books, &headers, body);
    refuse(&plane, &books, &headers, body);
    CLOCK_FIELDS.store(T0 + STATED_WINDOW_SECS, Ordering::Relaxed);
    refuse(&plane, &books, &headers, body);
    let written = rows.take();
    assert_eq!(
        written,
        vec![
            row("call", "agent-a", OUTCOME_REJECTED, &anonymous()),
            row(
                ACTION_STATED_SUPPRESSED,
                &format!("{INSTANCE} 1"),
                OUTCOME_REJECTED,
                LIMITER_PRINCIPAL
            ),
            row("call", "agent-a", OUTCOME_REJECTED, &anonymous()),
        ]
    );
    for (action, resource, _, principal) in &written {
        for attacker in [
            "evil",
            "ORIGIN-BYTES",
            "HEADER-BYTES",
            "BODY-BYTES",
            "x-attacker",
        ] {
            assert!(
                !action.contains(attacker)
                    && !resource.contains(attacker)
                    && !principal.contains(attacker),
                "no request byte ({attacker}) reaches a stated row: {action} {resource} {principal}"
            );
        }
    }
}
