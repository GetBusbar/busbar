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
use busbar_plugin_sdk::plane::{AUDIT_APPLIED, AUDIT_REJECTED};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_ports::plane::{route_who, PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use crate::plane_driver::port_intents::Resolver;
use crate::plane_driver::port_serve::{run_session, AuditOnly, Books, Drive};
use crate::plane_driver::port_session::{finish, Calls, Effects};
use crate::plane_driver::port_upstream::tests::NoIntents;
use crate::plane_driver::stated_audit::{
    limiter_principal, write_open_counts, Stated, StatedAudits, ACTION_STATED_SUPPRESSED,
    BUDGET_ANONYMOUS, BUDGET_VERIFIED, STATED_WINDOW_SECS,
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

/// `rows` as the instance's audit chain, which the limiter writes its counts to.
fn sink_of(rows: &Arc<Rows>) -> Arc<dyn AuditSink> {
    Arc::clone(rows) as Arc<dyn AuditSink>
}

fn anonymous() -> String {
    PrincipalId::anonymous().as_str().to_owned()
}

/// The principal of the anonymous gate's count row of [`INSTANCE`].
fn anonymous_limiter() -> String {
    limiter_principal(INSTANCE, BUDGET_ANONYMOUS)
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
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_repeats);
    let unbilled = AuditOnly {
        sink: &*rows,
        principal: None,
    };
    let books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &*rows,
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
        sink: &*rows,
        principal: Some("alice"),
    };
    let alice = Stated {
        books: &alice_books,
        limiter: &limiter,
        sink: &*rows,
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
                "999",
                OUTCOME_REJECTED,
                &anonymous_limiter()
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
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_spray);
    let unbilled = AuditOnly {
        sink: &*rows,
        principal: None,
    };
    let books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &*rows,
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
        .filter(|(.., principal)| *principal == anonymous_limiter())
        .map(|(_, resource, ..)| resource.as_str())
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
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_fields);
    let unbilled = AuditOnly {
        sink: &*rows,
        principal: None,
    };
    let books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &*rows,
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
                "1",
                OUTCOME_REJECTED,
                &anonymous_limiter()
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

/// A request whose money admission is pending and is never admitted (its commit refuses): the books a
/// route with a pending admission is driven on before the grant.
fn never_admitted() -> crate::plane_driver::port_admission::Pending {
    use crate::host_services::{
        InvocationContext, KernelServices, Nest, NestDone, NestRoute, ServingGeneration,
    };
    use crate::plane_driver::port_admission::Pending;
    use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes};
    use crate::refusal::RefusalMap;
    struct NoChildren;
    impl NestRoute for NoChildren {
        fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
            panic!("no child before admission");
        }
    }
    let core = Arc::new(KernelServices::new());
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from("seat"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    std::mem::forget(core.admit_native_invocation(&caller).unwrap());
    assert!(core.units().pre_admitted_for(
        41,
        &caller,
        crate::host_units::UnitRecord {
            principal: Some(Arc::new(busbar_contract::records::VirtualKey {
                id: "payer".into(),
                enabled: true,
                ..Default::default()
            })),
            depth: 0,
            delegate: None,
        }
    ));
    let context = InvocationContext::new(
        Arc::new(ServingGeneration::new(core, Arc::new(NoChildren))),
        caller,
        41,
    )
    .unwrap();
    let allocation = RequestAllocation::new(
        context,
        Arc::new(crate::cost::CostBasis::resolve_parts(
            None,
            0,
            &Default::default(),
        )),
        100,
    )
    .unwrap();
    Pending::new(
        allocation,
        Arc::new(RequestRoutes::new("seat", None, None, None).unwrap()),
        None,
        |_| Err(CoreRefusals::new().for_core(0, busbar_plugin_sdk::fail::refused::R_POLICY)),
    )
}

static CLOCK_PENDING: AtomicU64 = AtomicU64::new(T0);

fn clock_pending() -> u64 {
    CLOCK_PENDING.load(Ordering::Relaxed)
}

/// RED (doctor ruling): a plane-stated row is never dropped. On a route whose admission is pending and not yet
/// admitted (the browser-line refusals come before the grant), the row the plane states is written through the
/// audit-only path, behind the same limiter: 1,000 identical rows are one row and a count of 999.
#[test]
fn a_plane_stated_rejected_row_before_admission_is_written_once_and_counted() {
    CLOCK_PENDING.store(T0, Ordering::Relaxed);
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_pending);
    let pending = never_admitted();
    let books = Stated {
        books: &pending,
        limiter: &limiter,
        sink: &*rows,
        principal: None,
    };
    let origin_refused = Refusing::rejected("call", "agent-a");
    refuse(&origin_refused, &books, &[], b"");
    assert_eq!(
        rows.take(),
        vec![row("call", "agent-a", OUTCOME_REJECTED, &anonymous())],
        "the row stated before the grant is written, not dropped"
    );
    for _ in 1..1000 {
        refuse(&origin_refused, &books, &[], b"");
    }
    assert!(
        rows.take().is_empty(),
        "the repeats are counted, not written"
    );
    CLOCK_PENDING.store(T0 + STATED_WINDOW_SECS, Ordering::Relaxed);
    refuse(&origin_refused, &books, &[], b"");
    assert_eq!(
        rows.take(),
        vec![
            row(
                ACTION_STATED_SUPPRESSED,
                "999",
                OUTCOME_REJECTED,
                &anonymous_limiter()
            ),
            row("call", "agent-a", OUTCOME_REJECTED, &anonymous()),
        ],
        "1,000 rows before the grant: one row and a count of 999"
    );
}

static CLOCK_CLOSE: AtomicU64 = AtomicU64::new(T0);

fn clock_close() -> u64 {
    CLOCK_CLOSE.load(Ordering::Relaxed)
}

/// RED (doctor ruling): a burst followed by silence leaves no count unwritten. The instance's limiter is closed
/// with its driver (a reload that retires the instance, the node's stop): the repeats it still holds are written
/// then, as one count row. A limiter that suppressed nothing writes nothing at its close.
#[test]
fn a_count_a_burst_left_is_written_when_the_instance_closes() {
    CLOCK_CLOSE.store(T0, Ordering::Relaxed);
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_close);
    {
        let unbilled = AuditOnly {
            sink: &*rows,
            principal: None,
        };
        let books = Stated {
            books: &unbilled,
            limiter: &limiter,
            sink: &*rows,
            principal: None,
        };
        for _ in 0..5 {
            refuse(&Refusing::rejected("call", "agent-a"), &books, &[], b"");
        }
    }
    assert_eq!(
        rows.take(),
        vec![row("call", "agent-a", OUTCOME_REJECTED, &anonymous())]
    );
    drop(limiter);
    assert_eq!(
        rows.take(),
        vec![row(
            ACTION_STATED_SUPPRESSED,
            "4",
            OUTCOME_REJECTED,
            &anonymous_limiter()
        )],
        "the burst's 4 repeats are written when the instance closes"
    );

    drop(StatedAudits::with_clock(
        Arc::from(INSTANCE),
        sink_of(&rows),
        clock_close,
    ));
    assert!(
        rows.take().is_empty(),
        "nothing suppressed, nothing written"
    );
}

static CLOCK_GATES: AtomicU64 = AtomicU64::new(T0);

fn clock_gates() -> u64 {
    CLOCK_GATES.load(Ordering::Relaxed)
}

/// RED (designer 2B, 14:09 point 1): an anonymous flood never suppresses a verified principal's first rejected
/// row. An anonymous caller cycling 60 agents spends the anonymous budget of the minute; a rejected row the plane
/// states about a verified principal in that same minute is still written with its own action, resource and
/// principal, because rows about a verified principal have their own budget. The anonymous caller's 61st distinct
/// row is suppressed and counted.
#[test]
fn an_anonymous_flood_never_suppresses_a_verified_principals_first_rejected_row() {
    CLOCK_GATES.store(T0, Ordering::Relaxed);
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_gates);
    let unbilled = AuditOnly {
        sink: &*rows,
        principal: None,
    };
    let anonymous_books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &*rows,
        principal: None,
    };
    for i in 0..60 {
        refuse(
            &Refusing::rejected("call", &format!("agent-{i}")),
            &anonymous_books,
            &[],
            b"",
        );
    }
    assert_eq!(
        rows.take().len(),
        60,
        "60 distinct anonymous rows spend the anonymous budget"
    );
    refuse(
        &Refusing::rejected("call", "agent-60"),
        &anonymous_books,
        &[],
        b"",
    );
    assert!(
        rows.take().is_empty(),
        "the anonymous budget is spent: the 61st distinct anonymous row is counted, not written"
    );

    let alice_books = AuditOnly {
        sink: &*rows,
        principal: Some("alice"),
    };
    let alice = Stated {
        books: &alice_books,
        limiter: &limiter,
        sink: &*rows,
        principal: Some("alice"),
    };
    refuse(&Refusing::rejected("call", "agent-a"), &alice, &[], b"");
    assert_eq!(
        rows.take(),
        vec![row("call", "agent-a", OUTCOME_REJECTED, "alice")],
        "the verified principal's first rejected row in the flooded minute is written with its own fields"
    );

    // Each gate counts its own repeats, and its count row names its budget.
    refuse(&Refusing::rejected("call", "agent-a"), &alice, &[], b"");
    assert!(rows.take().is_empty(), "the verified repeat is counted");
    CLOCK_GATES.store(T0 + STATED_WINDOW_SECS, Ordering::Relaxed);
    refuse(
        &Refusing::rejected("call", "agent-0"),
        &anonymous_books,
        &[],
        b"",
    );
    refuse(&Refusing::rejected("call", "agent-a"), &alice, &[], b"");
    assert_eq!(
        rows.take(),
        vec![
            row(
                ACTION_STATED_SUPPRESSED,
                "1",
                OUTCOME_REJECTED,
                &anonymous_limiter()
            ),
            row("call", "agent-0", OUTCOME_REJECTED, &anonymous()),
            row(
                ACTION_STATED_SUPPRESSED,
                "1",
                OUTCOME_REJECTED,
                &limiter_principal(INSTANCE, BUDGET_VERIFIED)
            ),
            row("call", "agent-a", OUTCOME_REJECTED, "alice"),
        ],
        "one count row per gate, each naming its budget"
    );
}

static CLOCK_OPEN_CHAIN: AtomicU64 = AtomicU64::new(T0);

fn clock_open_chain() -> u64 {
    CLOCK_OPEN_CHAIN.load(Ordering::Relaxed)
}

/// RED (features doctor, fix round 5): an open chain admits a caller that presents no credential as the
/// anonymous principal (`native_chain::ANONYMOUS`), and `drive_session` hands its subject to the books as
/// `Some("anonymous")`. Such a caller is anonymous all the same: its flood spends the anonymous budget, never the
/// verified one, so a verified principal's first rejected row in the flooded minute is still written with its own
/// fields. A row stated with no principal and one stated under the anonymous subject share the one anonymous gate,
/// and the rows the flood wrote still name the anonymous principal.
#[test]
fn an_open_chain_anonymous_flood_never_suppresses_a_verified_principals_first_rejected_row() {
    CLOCK_OPEN_CHAIN.store(T0, Ordering::Relaxed);
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_open_chain);
    let open_chain = Some(crate::auth::native_chain::ANONYMOUS);
    let open_chain_unbilled = AuditOnly {
        sink: &*rows,
        principal: open_chain,
    };
    let open_chain_books = Stated {
        books: &open_chain_unbilled,
        limiter: &limiter,
        sink: &*rows,
        principal: open_chain,
    };
    for i in 0..60 {
        refuse(
            &Refusing::rejected("call", &format!("agent-{i}")),
            &open_chain_books,
            &[],
            b"",
        );
    }
    let flood = rows.take();
    assert_eq!(flood.len(), 60, "60 distinct open-chain rows are written");
    assert!(
        flood
            .iter()
            .all(|(_, _, _, principal)| *principal == anonymous()),
        "the open-chain caller's rows still name the anonymous principal: {flood:?}"
    );

    let unbilled = AuditOnly {
        sink: &*rows,
        principal: None,
    };
    let no_principal_books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &*rows,
        principal: None,
    };
    refuse(
        &Refusing::rejected("call", "agent-60"),
        &no_principal_books,
        &[],
        b"",
    );
    assert!(
        rows.take().is_empty(),
        "a row stated with no principal shares the anonymous gate the open-chain flood spent"
    );

    let alice_books = AuditOnly {
        sink: &*rows,
        principal: Some("alice"),
    };
    let alice = Stated {
        books: &alice_books,
        limiter: &limiter,
        sink: &*rows,
        principal: Some("alice"),
    };
    refuse(&Refusing::rejected("call", "agent-a"), &alice, &[], b"");
    assert_eq!(
        rows.take(),
        vec![row("call", "agent-a", OUTCOME_REJECTED, "alice")],
        "the verified principal's first rejected row in the open-chain flooded minute is written with its own fields"
    );

    CLOCK_OPEN_CHAIN.store(T0 + STATED_WINDOW_SECS, Ordering::Relaxed);
    refuse(
        &Refusing::rejected("call", "agent-0"),
        &open_chain_books,
        &[],
        b"",
    );
    assert_eq!(
        rows.take(),
        vec![
            row(
                ACTION_STATED_SUPPRESSED,
                "1",
                OUTCOME_REJECTED,
                &anonymous_limiter()
            ),
            row("call", "agent-0", OUTCOME_REJECTED, &anonymous()),
        ],
        "the anonymous gate counts the suppressed row under its own budget"
    );
}

static CLOCK_STOP: AtomicU64 = AtomicU64::new(T0);

fn clock_stop() -> u64 {
    CLOCK_STOP.load(Ordering::Relaxed)
}

/// RED (designer 2B, 14:09 point 4): the node's stop does not drop the plane drivers (the node is a process
/// static), so a count the limiter holds would go with the process. The stop writes every registered limiter's
/// open counts, one row per gate, before its last audit flush; the limiter's own close then has nothing left to
/// write, so no count is written twice.
#[test]
fn the_nodes_stop_writes_every_open_count_before_its_last_audit_flush() {
    CLOCK_STOP.store(T0, Ordering::Relaxed);
    let rows = Arc::new(Rows::default());
    let limiter =
        StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_stop).register();
    {
        let unbilled = AuditOnly {
            sink: &*rows,
            principal: None,
        };
        let anonymous_books = Stated {
            books: &unbilled,
            limiter: &limiter,
            sink: &*rows,
            principal: None,
        };
        let alice_books = AuditOnly {
            sink: &*rows,
            principal: Some("alice"),
        };
        let alice = Stated {
            books: &alice_books,
            limiter: &limiter,
            sink: &*rows,
            principal: Some("alice"),
        };
        for _ in 0..5 {
            refuse(
                &Refusing::rejected("call", "agent-a"),
                &anonymous_books,
                &[],
                b"",
            );
        }
        for _ in 0..2 {
            refuse(&Refusing::rejected("call", "agent-a"), &alice, &[], b"");
        }
    }
    assert_eq!(
        rows.take(),
        vec![
            row("call", "agent-a", OUTCOME_REJECTED, &anonymous()),
            row("call", "agent-a", OUTCOME_REJECTED, "alice"),
        ]
    );
    write_open_counts();
    assert_eq!(
        rows.take(),
        vec![
            row(
                ACTION_STATED_SUPPRESSED,
                "4",
                OUTCOME_REJECTED,
                &anonymous_limiter()
            ),
            row(
                ACTION_STATED_SUPPRESSED,
                "1",
                OUTCOME_REJECTED,
                &limiter_principal(INSTANCE, BUDGET_VERIFIED)
            ),
        ],
        "the node's stop writes each gate's open count"
    );
    drop(limiter);
    assert!(
        rows.take().is_empty(),
        "a count the stop wrote is not written again at the close"
    );
}

/// The node's clock for [`a_core_written_refusal_before_admission_is_written_once`]: one fixed second.
fn clock_core() -> u64 {
    T0
}

/// RED (CORE-PENDING-AUDIT-DROP): every security-relevant refusal is audited, including the rows core writes
/// itself. A refusal core writes about a session on the books every driven session is wrapped in (`Stated`,
/// `drive_session`), here a route's media rule refusing the request (`media_session_refused`, written by
/// `port_session::Task::begin_booked` and `port_serve::media_refused` before the walk is resolved), on a pending
/// admission not yet admitted (its books hold no unit) is written exactly once, through the audit-only path,
/// under the session's principal: never dropped.
#[test]
fn a_core_written_refusal_before_admission_is_written_once() {
    use crate::media::unit::{refused_resource, MEDIA_SESSION_REFUSED};
    use crate::plane_driver::port_money::AuditRow;
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_core);
    let pending = never_admitted();
    assert!(
        pending.admitted().is_none(),
        "the pending admission is not yet admitted"
    );
    let books = Stated {
        books: &pending,
        limiter: &limiter,
        sink: &*rows,
        principal: Some("payer"),
    };
    let resource = refused_resource(1, "media_rule");
    books.audit(&AuditRow {
        verdict: AUDIT_REJECTED,
        action: MEDIA_SESSION_REFUSED.into(),
        resource: resource.clone().into(),
    });
    assert_eq!(
        rows.take(),
        vec![row(
            MEDIA_SESSION_REFUSED,
            &resource,
            OUTCOME_REJECTED,
            "payer"
        )],
        "the refusal core wrote before the grant is written once, not dropped"
    );
}

static CLOCK_CORE_FLOOD: AtomicU64 = AtomicU64::new(T0);

fn clock_core_flood() -> u64 {
    CLOCK_CORE_FLOOD.load(Ordering::Relaxed)
}

/// RED (CORE-PENDING-AUDIT-LIMIT, designer 2A-sec): a refusal core writes before admission costs the caller
/// nothing, so it is bounded like every other refusal. On a pending admission not yet admitted, 1,000 identical
/// core-written rejected rows of one principal (`media_session_refused`) pass the instance's own limiter: one row
/// is written, the 999 others are counted and the count is written once the window has passed. The session's
/// lifecycle rows (opened, closed, walk failed: applied) stay unlimited.
#[test]
fn many_core_written_refusals_before_admission_write_one_row_and_count_the_rest() {
    use crate::media::unit::{
        refused_resource, MEDIA_SESSION_CLOSED, MEDIA_SESSION_OPENED, MEDIA_SESSION_REFUSED,
        MEDIA_SESSION_WALK_FAILED,
    };
    use crate::plane_driver::port_money::AuditRow;
    CLOCK_CORE_FLOOD.store(T0, Ordering::Relaxed);
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_core_flood);
    let pending = never_admitted();
    assert!(
        pending.admitted().is_none(),
        "the pending admission is not yet admitted"
    );
    let books = Stated {
        books: &pending,
        limiter: &limiter,
        sink: &*rows,
        principal: Some("payer"),
    };
    let resource = refused_resource(1, "media_rule");
    let refusal = AuditRow {
        verdict: AUDIT_REJECTED,
        action: MEDIA_SESSION_REFUSED.into(),
        resource: resource.clone().into(),
    };
    for _ in 0..1000 {
        books.audit(&refusal);
    }
    assert_eq!(
        rows.take(),
        vec![row(
            MEDIA_SESSION_REFUSED,
            &resource,
            OUTCOME_REJECTED,
            "payer"
        )],
        "1,000 identical refusals core wrote before the grant write one row"
    );

    for action in [
        MEDIA_SESSION_OPENED,
        MEDIA_SESSION_OPENED,
        MEDIA_SESSION_WALK_FAILED,
        MEDIA_SESSION_WALK_FAILED,
        MEDIA_SESSION_CLOSED,
        MEDIA_SESSION_CLOSED,
    ] {
        books.audit(&AuditRow {
            verdict: AUDIT_APPLIED,
            action: action.into(),
            resource: "route=1".into(),
        });
    }
    assert_eq!(
        rows.take(),
        vec![
            row(MEDIA_SESSION_OPENED, "route=1", OUTCOME_APPLIED, "payer"),
            row(MEDIA_SESSION_OPENED, "route=1", OUTCOME_APPLIED, "payer"),
            row(
                MEDIA_SESSION_WALK_FAILED,
                "route=1",
                OUTCOME_APPLIED,
                "payer"
            ),
            row(
                MEDIA_SESSION_WALK_FAILED,
                "route=1",
                OUTCOME_APPLIED,
                "payer"
            ),
            row(MEDIA_SESSION_CLOSED, "route=1", OUTCOME_APPLIED, "payer"),
            row(MEDIA_SESSION_CLOSED, "route=1", OUTCOME_APPLIED, "payer"),
        ],
        "lifecycle rows before the grant are written as stated, every one"
    );

    CLOCK_CORE_FLOOD.store(T0 + STATED_WINDOW_SECS, Ordering::Relaxed);
    books.audit(&refusal);
    assert_eq!(
        rows.take(),
        vec![
            row(
                ACTION_STATED_SUPPRESSED,
                "999",
                OUTCOME_REJECTED,
                &limiter_principal(INSTANCE, BUDGET_VERIFIED)
            ),
            row(MEDIA_SESSION_REFUSED, &resource, OUTCOME_REJECTED, "payer"),
        ],
        "the window's 999 repeats are counted on the next row: 1 written + 999 counted = 1,000"
    );
}

static CLOCK_WINDOW: AtomicU64 = AtomicU64::new(T0);

fn clock_window() -> u64 {
    CLOCK_WINDOW.load(Ordering::Relaxed)
}

/// An identical stated rejected row is written once in a 60-second window: a repeat 59 s into the window is
/// counted, not written; the same row 60 s in opens the next window, is written, and carries the count.
#[test]
fn an_identical_stated_rejected_row_is_written_once_in_sixty_seconds_and_again_at_the_sixtieth() {
    assert_eq!(STATED_WINDOW_SECS, 60);
    CLOCK_WINDOW.store(T0, Ordering::Relaxed);
    let rows = Arc::new(Rows::default());
    let limiter = StatedAudits::with_clock(Arc::from(INSTANCE), sink_of(&rows), clock_window);
    let unbilled = AuditOnly {
        sink: &*rows,
        principal: None,
    };
    let books = Stated {
        books: &unbilled,
        limiter: &limiter,
        sink: &*rows,
        principal: None,
    };
    let repeated = Refusing::rejected("call", "agent-a");

    refuse(&repeated, &books, &[], b"");
    assert_eq!(
        rows.take(),
        vec![row("call", "agent-a", OUTCOME_REJECTED, &anonymous())],
        "the first row of the window is written"
    );

    CLOCK_WINDOW.store(T0 + STATED_WINDOW_SECS - 1, Ordering::Relaxed);
    refuse(&repeated, &books, &[], b"");
    assert_eq!(
        rows.take(),
        Vec::<Row>::new(),
        "59 s in, the repeat is counted and nothing is written"
    );

    CLOCK_WINDOW.store(T0 + STATED_WINDOW_SECS, Ordering::Relaxed);
    refuse(&repeated, &books, &[], b"");
    assert_eq!(
        rows.take(),
        vec![
            row(
                ACTION_STATED_SUPPRESSED,
                "1",
                OUTCOME_REJECTED,
                &anonymous_limiter()
            ),
            row("call", "agent-a", OUTCOME_REJECTED, &anonymous()),
        ],
        "60 s in, the next window is open: the one counted repeat, then the row, are written"
    );
}
