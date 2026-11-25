// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 7.2: the audit row's new fields under hash scheme 3, the request context
//! that fills them, the severity, kind and instance filters, and the Store-ranged read.

use super::tests::native_over;
use super::*;

fn full_row() -> AuditRowInput {
    AuditRowInput {
        action: "config.apply".into(),
        resource: "config:models".into(),
        outcome: "applied".into(),
        principal: "admin".into(),
        config_generation: Some("42".into()),
        sections_changed: vec!["models".into(), "limits".into()],
        request_id: Some("r_0000000000000001".into()),
        idempotency_key: Some("cr-9".into()),
        kind: Some("openai".into()),
        instance: Some("primary".into()),
        severity: "warning".into(),
        message: "applied".into(),
        data: AuditData::from_json(r#"{"plugin_diag":"d1","text":"t1","n":12345678901234567890}"#)
            .unwrap(),
        client_request_id: None,
        trace_id: None,
        operation_id: None,
        unconditional: false,
    }
}

#[test]
fn scheme3_row_round_trips_through_its_suffix() {
    let row = full_row();
    let suffix = row_suffix(1_700_000_000, &row);
    let parsed = parse_suffix_entry(&suffix);
    assert_eq!(parsed.scheme, crate::audit_ring::AUDIT_SCHEME_ROW);
    assert_eq!(parsed.ts, 1_700_000_000);
    assert_eq!(parsed.row, row);
}

/// ADMIN-API-1.6-ONE-MODEL section 7.1: a scheme 4 suffix reads back its row, `ts` and `at_ms`, and seals
/// `at_ms` and `unconditional`.
#[test]
fn scheme4_row_round_trips_and_seals_at_ms_and_unconditional() {
    let mut row = full_row();
    row.unconditional = true;
    let suffix = row4_suffix(1_700_000_000_123, &row);
    let parsed = parse_suffix_entry(&suffix);
    assert_eq!(parsed.scheme, crate::audit_ring::AUDIT_SCHEME_ROW4);
    assert_eq!(parsed.ts, 1_700_000_000);
    assert_eq!(parsed.at_ms, Some(1_700_000_000_123));
    assert_eq!(parsed.row, row);
    assert_ne!(
        row4_suffix(1_700_000_000_124, &row),
        suffix,
        "at_ms is sealed"
    );
    let mut conditional = row.clone();
    conditional.unconditional = false;
    assert_ne!(
        row4_suffix(1_700_000_000_123, &conditional),
        suffix,
        "unconditional is sealed"
    );
    assert_ne!(
        row_suffix(1_700_000_000, &conditional),
        row4_suffix(1_700_000_000_000, &conditional),
        "scheme 4 never collides with scheme 3"
    );
    for cut in 0..suffix.len() {
        let _ = parse_suffix_entry(&suffix[..cut]);
    }
}

#[test]
fn scheme3_digests_every_field() {
    let base = row_suffix(10, &full_row());
    type Edit = (&'static str, Box<dyn Fn(&mut AuditRowInput)>);
    let edits: Vec<Edit> = vec![
        ("action", Box::new(|r| r.action.push('x'))),
        ("resource", Box::new(|r| r.resource.push('x'))),
        ("outcome", Box::new(|r| r.outcome = "rejected".into())),
        ("principal", Box::new(|r| r.principal.push('x'))),
        (
            "config_generation",
            Box::new(|r| r.config_generation = Some("43".into())),
        ),
        (
            "config_generation absent",
            Box::new(|r| r.config_generation = None),
        ),
        (
            "config_generation empty",
            Box::new(|r| r.config_generation = Some(String::new())),
        ),
        (
            "sections_changed",
            Box::new(|r| r.sections_changed.push("x".into())),
        ),
        (
            "sections_changed order",
            Box::new(|r| r.sections_changed.reverse()),
        ),
        (
            "request_id",
            Box::new(|r| r.request_id = Some("r_2".into())),
        ),
        ("idempotency_key", Box::new(|r| r.idempotency_key = None)),
        ("kind", Box::new(|r| r.kind = Some("anthropic".into()))),
        ("instance", Box::new(|r| r.instance = Some("backup".into()))),
        ("severity", Box::new(|r| r.severity = "error".into())),
        ("message", Box::new(|r| r.message.push('x'))),
        (
            "data.plugin_diag",
            Box::new(|r| {
                r.data = AuditData::from_json(
                    r#"{"plugin_diag":"d2","text":"t1","n":12345678901234567890}"#,
                )
                .unwrap();
            }),
        ),
        (
            "data.text",
            Box::new(|r| {
                r.data = AuditData::from_json(
                    r#"{"plugin_diag":"d1","text":"t2","n":12345678901234567890}"#,
                )
                .unwrap();
            }),
        ),
    ];
    for (name, edit) in edits {
        let mut row = full_row();
        edit(&mut row);
        assert_ne!(
            row_suffix(10, &row),
            base,
            "a changed {name} must change the sealed bytes"
        );
    }
    assert_ne!(row_suffix(11, &full_row()), base, "ts is sealed");
}

#[test]
fn data_is_digested_in_canonical_form() {
    let a = AuditData::from_json(
        r#"{ "b" : 1, "a" : { "z" : null, "y" : "x\/é\u0001\n" }, "c": [ 3, 1.50, true ] }"#,
    )
    .unwrap();
    assert_eq!(
        a.as_str(),
        r#"{"a":{"y":"x/é\u0001\n","z":null},"b":1,"c":[3,1.50,true]}"#
    );
    let b = AuditData::from_json(r#"{"c":[3,1.50,true],"b":1,"a":{"y":"x/é\u0001\n","z":null}}"#)
        .unwrap();
    assert_eq!(a, b, "member order does not change the digested bytes");
    let pair = AuditData::from_json(r#"{"k":"😀"}"#).unwrap();
    assert_eq!(pair.as_str(), "{\"k\":\"\u{1F600}\"}");
    assert_eq!(AuditData::default().as_str(), "{}");
    for bad in ["[1]", "not json", r#"{"a":1} x"#, "", r#"{"a":}"#] {
        assert!(
            AuditData::from_json(bad).is_err(),
            "{bad:?} is not an object"
        );
    }
}

#[test]
fn legacy_suffixes_read_with_row_defaults() {
    let pipe = parse_suffix_entry(&audit_suffix(
        5,
        "hook.register",
        "hook:a",
        "applied",
        "admin",
    ));
    assert_eq!(pipe.scheme, crate::audit_ring::AUDIT_SCHEME_PIPE);
    assert_eq!(pipe.row.severity, "info");
    assert_eq!(pipe.row.data.as_str(), "{}");
    assert!(pipe.row.request_id.is_none() && pipe.row.sections_changed.is_empty());
    let safe = parse_suffix_entry(&audit_suffix_safe(5, "a|b.c", "r", "applied", "admin"));
    assert_eq!(safe.scheme, crate::audit_ring::AUDIT_SCHEME_LENGTH_PREFIXED);
    assert_eq!(safe.row.action, "a|b.c");
}

#[test]
fn a_truncated_scheme3_body_does_not_panic() {
    let suffix = row_suffix(1, &full_row());
    for cut in 0..suffix.len() {
        let _ = parse_suffix_entry(&suffix[..cut]);
    }
}

#[test]
fn entry_serializes_new_fields_and_reads_old_json() {
    let entry = AuditEntry {
        seq: 3,
        action: "config.apply".into(),
        config_generation: Some("42".into()),
        sections_changed: vec!["models".into()],
        severity: "warning".into(),
        data: AuditData::from_json(r#"{"b":2,"a":1}"#).unwrap(),
        ..Default::default()
    };
    let text = sonic_rs::to_string(&entry).unwrap();
    assert!(text.contains(r#""config_generation":"42""#), "{text}");
    assert!(text.contains(r#""sections_changed":["models"]"#), "{text}");
    assert!(text.contains(r#""severity":"warning""#), "{text}");
    assert!(text.contains(r#""data":{"a":1,"b":2}"#), "{text}");
    let decoded: AuditEntry = sonic_rs::from_str(&text).unwrap();
    assert_eq!(decoded.config_generation, entry.config_generation);
    assert_eq!(decoded.sections_changed, entry.sections_changed);
    assert_eq!(decoded.severity, entry.severity);
    assert_eq!(decoded.data, entry.data);

    let old = r#"{"seq":1,"ts":2,"action":"a.b","resource":"r","outcome":"applied","principal":"p","prev_hash":"","hash":"h"}"#;
    let read: AuditEntry = sonic_rs::from_str(old).unwrap();
    assert_eq!(read.severity, "info");
    assert_eq!(read.data.as_str(), "{}");
    assert_eq!(read.scheme, crate::audit_ring::AUDIT_SCHEME_PIPE);
}

#[tokio::test]
async fn audit_rows_carry_generation_and_request() {
    let request = Arc::new(AuditRequest::default());
    let (applied, rejected) = crate::admin::gate::with_request_id(
        "r_00000000000000aa".into(),
        scope_request(Some(request), async {
            note_idempotency_key("cr-77");
            note_generation_source(Arc::new(|| 9));
            note_sections_changed(vec!["prices".into()]);
            let mut applied = AuditRowInput {
                outcome: "applied".into(),
                ..Default::default()
            };
            stamp_request_context(&mut applied);
            let mut rejected = AuditRowInput {
                outcome: "rejected".into(),
                ..Default::default()
            };
            stamp_request_context(&mut rejected);
            (applied, rejected)
        }),
    )
    .await;
    assert_eq!(applied.request_id.as_deref(), Some("r_00000000000000aa"));
    assert_eq!(applied.idempotency_key.as_deref(), Some("cr-77"));
    assert_eq!(applied.config_generation.as_deref(), Some("9"));
    assert_eq!(applied.sections_changed, vec!["prices".to_string()]);
    assert_eq!(rejected.request_id.as_deref(), Some("r_00000000000000aa"));
    assert_eq!(rejected.idempotency_key.as_deref(), Some("cr-77"));
    assert!(
        rejected.config_generation.is_none() && rejected.sections_changed.is_empty(),
        "a rejected row changed nothing, so it names no generation and no section"
    );
    let mut outside = AuditRowInput::default();
    stamp_request_context(&mut outside);
    assert!(outside.request_id.is_none() && outside.idempotency_key.is_none());
}

/// A config-changing request's applied row carries the durable configuration generation (what
/// `GET /info` and the config ETag report), read after the publication, never the per-process
/// `config_version` counter. The two differ here, as they do after any restart on a Store.
#[tokio::test]
async fn config_rows_carry_the_durable_generation_not_the_process_counter() {
    use std::sync::atomic::Ordering;
    let before = crate::inbound::native::tests::app();
    before.config_generation.store(41, Ordering::Release);
    let handle = Arc::new(crate::state::AppHandle::new(before.clone()));
    let request = Arc::new(AuditRequest::default());
    let row = scope_request(Some(request), async {
        note_config_generation_of(handle.clone());
        // The change publishes: a new App with the process counter and the Store's generation
        // both advanced, as a publication on a Store leaves them.
        let mut published = (*before).clone();
        published.config_version = 3;
        published.config_generation.store(42, Ordering::Release);
        handle.swap(Arc::new(published)).await;
        let mut applied = AuditRowInput {
            outcome: "applied".into(),
            ..Default::default()
        };
        stamp_request_context(&mut applied);
        applied
    })
    .await;
    assert_eq!(
        row.config_generation.as_deref(),
        Some("42"),
        "the row names the generation the change published, not config_version 3"
    );
}

/// ADMIN-API-1.6-ONE-MODEL section 7.1: scheme 4 seals the request's correlation, and each member
/// moves the digest.
#[test]
fn scheme4_seals_the_request_correlation() {
    let mut row = full_row();
    row.client_request_id = Some("console-req.1".into());
    row.trace_id = Some("4bf92f3577b34da6a3ce929d0e0e4736".into());
    row.operation_id = Some("op_0123456789abcdef0123456789abcdef".into());
    let suffix = row4_suffix(1_700_000_000_123, &row);
    let parsed = parse_suffix_entry(&suffix);
    assert_eq!(parsed.row, row);
    let clears: [fn(&mut AuditRowInput); 3] = [
        |r: &mut AuditRowInput| r.client_request_id = None,
        |r: &mut AuditRowInput| r.trace_id = None,
        |r: &mut AuditRowInput| r.operation_id = None,
    ];
    for clear in clears {
        let mut other = row.clone();
        clear(&mut other);
        assert_ne!(row4_suffix(1_700_000_000_123, &other), suffix, "{other:?}");
    }
    let mut swapped = row.clone();
    std::mem::swap(&mut swapped.client_request_id, &mut swapped.operation_id);
    assert_ne!(
        row4_suffix(1_700_000_000_123, &swapped),
        suffix,
        "each member is sealed at its own position"
    );
    let entry = entry_of(1, String::new(), "h".into(), parsed, false);
    assert_eq!(entry.client_request_id.as_deref(), Some("console-req.1"));
    assert_eq!(
        entry.trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(
        entry.operation_id.as_deref(),
        Some("op_0123456789abcdef0123456789abcdef")
    );
    let old = entry_of(
        1,
        String::new(),
        "h".into(),
        parse_suffix_entry(&row_suffix(1_700_000_000, &full_row())),
        false,
    );
    let text = sonic_rs::to_string(&old).unwrap();
    for member in ["client_request_id", "trace_id", "operation_id"] {
        assert!(
            !text.contains(member),
            "a scheme 3 row serves no {member}: {text}"
        );
    }
}

#[tokio::test]
async fn audit_rows_carry_the_request_correlation() {
    let request = Arc::new(AuditRequest::default());
    let correlation = crate::admin::gate::Correlation {
        client_request_id: Some("cli-7".into()),
        trace: crate::admin::gate::TraceParent::parse(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
    };
    let row = crate::admin::gate::with_request_id(
        "r_00000000000000bb".into(),
        crate::admin::gate::with_correlation(
            correlation,
            scope_request(Some(request), async {
                note_idempotency_key("cr-78");
                note_operation_id("op_feedfacefeedfacefeedfacefeedface");
                let mut row = AuditRowInput {
                    outcome: "rejected".into(),
                    ..Default::default()
                };
                stamp_request_context(&mut row);
                row
            }),
        ),
    )
    .await;
    assert_eq!(row.request_id.as_deref(), Some("r_00000000000000bb"));
    assert_eq!(row.client_request_id.as_deref(), Some("cli-7"));
    assert_eq!(
        row.trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(
        row.operation_id.as_deref(),
        Some("op_feedfacefeedfacefeedfacefeedface")
    );
    let mut outside = AuditRowInput::default();
    stamp_request_context(&mut outside);
    assert!(
        outside.client_request_id.is_none()
            && outside.trace_id.is_none()
            && outside.operation_id.is_none(),
        "a row no request caused carries no correlation"
    );
}

fn push(log: &PlaneAuditLog, seq: u64, severity: &str, kind: Option<&str>, instance: Option<&str>) {
    log.push_entry(
        AuditEntry {
            seq,
            ts: seq,
            action: "plugin.health".into(),
            severity: severity.into(),
            kind: kind.map(Into::into),
            instance: instance.map(Into::into),
            hash: seq.to_string(),
            ..Default::default()
        },
        "admin",
        Vec::new(),
        false,
    );
}

fn seqs(page: &crate::audit_ring::AuditPage) -> Vec<u64> {
    page.items.iter().map(|e| e.seq).collect()
}

#[test]
fn severity_kind_and_instance_filters() {
    let log = PlaneAuditLog::new();
    push(&log, 1, "info", None, None);
    push(&log, 2, "error", Some("openai"), Some("primary"));
    push(&log, 3, "warning", Some("openai"), Some("backup"));
    push(&log, 4, "error", Some("anthropic"), Some("primary"));
    let ask = |severity, kind, instance| {
        let q = AuditQuery {
            limit: 100,
            severity,
            kind,
            instance,
            ..Default::default()
        };
        seqs(&log.list_after(&q).unwrap())
    };
    assert_eq!(ask(Some("error"), None, None), vec![2, 4]);
    assert_eq!(ask(None, Some("openai"), None), vec![2, 3]);
    assert_eq!(ask(None, None, Some("primary")), vec![2, 4]);
    assert_eq!(ask(Some("error"), Some("openai"), Some("primary")), vec![2]);
    assert_eq!(ask(Some("info"), Some("openai"), None), Vec::<u64>::new());
}

#[tokio::test]
async fn audit_sees_other_node_change_and_asc_restart_safe() {
    let store = crate::real_store::core().await;
    let a = native_over(store.clone()).await;
    let b = native_over(store.clone()).await;
    assert!(
        matches!(
            b.log.list_after_store(&AuditQuery::default()).await,
            Err(AuditReadError::Unavailable)
        ),
        "an attached history still restoring cannot establish retention"
    );
    a.restore().await.unwrap();
    b.restore().await.unwrap();
    a.emit(ADMIN_LOG, row_suffix(100, &full_row())).await;
    assert!(
        b.log.list_filtered(0, 10, None, None).is_empty(),
        "node B's ring has not seen node A's change"
    );
    let ask = |after| AuditQuery {
        after,
        limit: 10,
        ..Default::default()
    };
    let page = b.log.list_after_store(&ask(None)).await.unwrap();
    assert_eq!(
        seqs(&page),
        vec![1],
        "the feed reads the Store, not only the ring"
    );
    assert_eq!(
        page.items[0].request_id.as_deref(),
        Some("r_0000000000000001")
    );
    assert_eq!(page.items[0].scheme, crate::audit_ring::AUDIT_SCHEME_ROW);
    assert_eq!(page.items[0].data.as_str(), full_row().data.as_str());

    let c = native_over(store.clone()).await;
    c.restore().await.unwrap();
    let first = page.last_position.clone().unwrap();
    let again = c
        .log
        .list_after_store(&ask(Some(first.clone())))
        .await
        .unwrap();
    assert!(
        again.items.is_empty() && again.complete,
        "restart resumes after seq 1"
    );
    a.emit(ADMIN_LOG, row_suffix(101, &full_row())).await;
    let next = c.log.list_after_store(&ask(Some(first))).await.unwrap();
    assert_eq!(seqs(&next), vec![2]);
}

/// How an emitter takes its action: the call's argument at this index, or the struct literal's field.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Take {
    Arg(usize),
    Field(&'static str),
}

/// A place the action of an admin audit row is spelled: the text that opens a call (ending `(`) or
/// a struct literal (ending `{`), in `file` (a path under `crates/`) or, when `None`, in every file.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Emitter {
    file: Option<&'static str>,
    at: &'static str,
    take: Take,
}

const fn every(at: &'static str, take: Take) -> Emitter {
    Emitter {
        file: None,
        at,
        take,
    }
}

const fn within(file: &'static str, at: &'static str, take: Take) -> Emitter {
    Emitter {
        file: Some(file),
        at,
        take,
    }
}

/// The doors into the admin audit chain: every row the engine writes passes one of them.
const EMITTERS: &[Emitter] = &[
    every("record_by(", Take::Arg(0)),
    every("emit_admin_hostless_now(", Take::Arg(0)),
    every("emit_unit_row_now(", Take::Arg(0)),
    every("UnitAuditRow::new(", Take::Arg(0)),
    every("try_emit_admin_hostless_now(", Take::Arg(0)),
    every("emit_admin_hostless(", Take::Arg(1)),
    every("emit_admin_hostless_from(", Take::Arg(1)),
    every("AuditRowInput {", Take::Field("action")),
    every("EngineEvent {", Take::Field("action")),
    // A plane session's row on its unit's books (`Books::audit`): core's media rows and a plane's AUDIT frame.
    every("AuditRow {", Take::Field("action")),
];

/// An emitter site whose action is not a literal or a `&str` constant: what it can carry. `feeds`
/// are the calls that hand it its action (each is then an emitter site of its own), `listed` the
/// values its own code picks among, `why` where those come from.
struct Dynamic {
    file: &'static str,
    expr: &'static str,
    feeds: &'static [Emitter],
    listed: &'static [&'static str],
    why: &'static str,
}

const DYNAMIC: &[Dynamic] = &[
    Dynamic {
        file: "busbar-kernel/src/audit_ring.rs",
        expr: "action",
        feeds: &[],
        listed: &[],
        why: "AUDIT.record_by itself: each caller is an emitter site",
    },
    Dynamic {
        file: "busbar-kernel/src/audit/cursor.rs",
        expr: "action",
        feeds: &[],
        listed: &["admin.audit_cursor_refused"],
        why: "ring_sink, the refusal sink refuse_into hands REFUSED_ACTION (a test passes its own sink)",
    },
    Dynamic {
        file: "busbar-kernel/src/audit/auditlog.rs",
        expr: "action",
        feeds: &[],
        listed: &[],
        why:
            "emit_admin_hostless forwarding its caller's action (each caller is an emitter site), \
              and a sealed row read back",
    },
    Dynamic {
        file: "busbar-kernel/src/audit/auditlog.rs",
        expr: "row.action",
        feeds: &[],
        listed: &[
            "plugin.trust",
            "plugin.need",
            "plugin.open",
            "plugin.op",
            "auth.operator.accepted",
            "auth.operator.inert",
            "auth.operator.refused",
        ],
        why: "a held refusal: PluginRefusal::action or OperatorAudit::action",
    },
    Dynamic {
        file: "busbar-kernel/src/audit/auditlog.rs",
        expr: "self.action.clone()",
        feeds: &[],
        listed: &[],
        why: "UnitAuditRow::original: the action UnitAuditRow::new took (its field is set nowhere \
              else; each `UnitAuditRow::new(` caller is an emitter site)",
    },
    Dynamic {
        file: "busbar-kernel/src/audit/auditlog.rs",
        expr: "OperatorAudit::RefusedChanged.action()",
        feeds: &[],
        listed: &["auth.operator.refused"],
        why: "OperatorAudit::action",
    },
    Dynamic {
        file: "busbar-kernel/src/audit/events.rs",
        expr: "event.action",
        feeds: &[],
        listed: &[],
        why: "an EngineEvent: each `EngineEvent {` is an emitter site",
    },
    Dynamic {
        file: "busbar-kernel/src/auth/login_limits/mod.rs",
        expr: "action",
        feeds: &[
            within(
                "busbar-kernel/src/auth/login_limits/mod.rs",
                "(self.sink)(",
                Take::Arg(0),
            ),
            within(
                "busbar-kernel/src/auth/login_limits/mod.rs",
                "(guard.sink)(",
                Take::Arg(0),
            ),
            within(
                "busbar-kernel/src/auth/login_limits/mod.rs",
                "self.audit(",
                Take::Arg(0),
            ),
            within(
                "busbar-kernel/src/auth/login_limits/mod.rs",
                "guard.audit(",
                Take::Arg(0),
            ),
        ],
        listed: &["auth.login_account_locked", "auth.login_plugin_throttled"],
        why: "the login limiter's sink and its audit; the plugin's reject hint",
    },
    Dynamic {
        file: "busbar-kernel/src/refresh.rs",
        expr: "action",
        feeds: &[
            within(
                "busbar-kernel/src/auth_bindings/native.rs",
                ".audit(",
                Take::Arg(0),
            ),
            within(
                "busbar-kernel/src/custody/mod.rs",
                "report.audit(",
                Take::Arg(0),
            ),
        ],
        listed: &[],
        why: "refresh::Report::audit (the upstream credential refresh, the secret re-resolve)",
    },
    Dynamic {
        file: "busbar-kernel/src/auth_bindings/native.rs",
        expr: "value",
        feeds: &[],
        listed: &[],
        why: "not a refresh row: the Caller arm's AdmittedHead::audit(value) hands the caller's key \
              bytes, never an action, to caller_source::audit_unit, whose one row is its own \
              `emit_unit_row_now(CALLER_CREDENTIAL_USED` site (scanned as an emitter)",
    },
    Dynamic {
        file: "busbar-kernel/src/plane_driver/mod.rs",
        expr: "action",
        feeds: &[
            within(
                "busbar-kernel/src/plane_driver/port_money.rs",
                "sink.record(",
                Take::Arg(0),
            ),
            within(
                "busbar-kernel/src/plane_driver/money.rs",
                "CoreAudit.record(",
                Take::Arg(0),
            ),
            // The stated-audit limiter's count row (plane_driver::stated_audit), written through the
            // instance's chain by its cold writer.
            within(
                "busbar-kernel/src/cold/plane_driver.rs",
                "sink.record(",
                Take::Arg(0),
            ),
        ],
        listed: &[],
        why: "CoreAudit, the plane driver's AuditSink",
    },
    Dynamic {
        file: "busbar-kernel/src/plane_driver/money.rs",
        expr: "action",
        feeds: &[],
        listed: &[],
        why: "EndPost::audit, a unit's audit row through the root's post (its unit rows go through UnitAuditRow::new)",
    },
    Dynamic {
        file: "busbar-kernel/src/plane_driver/port_money.rs",
        expr: "row.action",
        feeds: &[],
        listed: &[],
        why: "a session's row on its unit's books: a plane's AUDIT frame (its own action), or core's own \
              AuditRow (each `AuditRow {` is an emitter site)",
    },
    Dynamic {
        file: "busbar-kernel/src/plane_driver/port_intents.rs",
        expr: "action",
        feeds: &[within(
            "busbar-kernel/src/plane_driver/port_intents.rs",
            "self.media_audit(",
            Take::Arg(1),
        )],
        listed: &[],
        why: "Resolver::media_audit, the session's media rows (opened, refused)",
    },
    Dynamic {
        file: "busbar-kernel/src/plane_driver/port_session.rs",
        expr: "action",
        feeds: &[],
        listed: &[],
        why: "a plane's AUDIT frame: the plane's own action, not core's",
    },
    Dynamic {
        file: "busbar-migrate/src/records/convert.rs",
        expr: "cols.text(2)?",
        feeds: &[],
        listed: &[],
        why: "a 1.5.5 audit row migrated as it was sealed, not a row the engine writes",
    },
    Dynamic {
        file: "busbar-kernel/src/plane_driver/port_money.rs",
        expr: "action",
        feeds: &[],
        listed: &["plane_usage_undeclared", "plane_usage_rounded"],
        why: "ACTION_UNDECLARED or ACTION_ROUNDED",
    },
    Dynamic {
        file: "busbar-kernel/src/plane_driver/port_money.rs",
        expr: "PLANE_USAGE_UNREAD.slug",
        feeds: &[],
        listed: &["plane-usage-unread"],
        why: "the slug of BUSBAR-5046",
    },
    Dynamic {
        file: "busbar-kernel/src/push/outcome.rs",
        expr: "action(finished.outcome)",
        feeds: &[],
        listed: &[
            "plane_push_delivered",
            "plane_push_refused",
            "plane_push_failed",
            "plane_push_expired",
            "plane_push_dropped",
        ],
        why: "push::outcome::action",
    },
    Dynamic {
        file: "busbar-kernel/src/off_path/host_services.rs",
        expr: "action",
        feeds: &[
            within(
                "busbar-kernel/src/off_path/host_services.rs",
                "kernel_trust_row(",
                Take::Arg(0),
            ),
            within(
                "busbar-kernel/src/host_services.rs",
                "kernel_trust_row(",
                Take::Arg(0),
            ),
        ],
        listed: &[
            "trust_approve",
            "trust_revoke",
            "trust_quarantine",
            "trust_unquarantine",
        ],
        why: "a trust ruling, or the kernel's own trust event",
    },
    Dynamic {
        file: "busbar-core-admin/src/keys.rs",
        expr: "verb",
        feeds: &[within(
            "busbar-core-admin/src/keys.rs",
            "KeyAudit::Mutation {",
            Take::Field("verb"),
        )],
        listed: &[],
        why: "KeyAudit::Mutation's verb",
    },
    Dynamic {
        file: "busbar-core-admin/src/v1/json/handlers.rs",
        expr: "action",
        feeds: &[within(
            "busbar-core-admin/src/v1/json/handlers.rs",
            "reject(",
            Take::Arg(0),
        )],
        listed: &[],
        why: "handlers::reject",
    },
    Dynamic {
        file: "busbar-core-admin/src/v1/json/config_document.rs",
        expr: "action",
        feeds: &[
            within(
                "busbar-core-admin/src/v1/json/config_document.rs",
                "EditAudit {",
                Take::Field("action"),
            ),
            within(
                "busbar-core-admin/src/v1/json/instance_settings.rs",
                "EditAudit {",
                Take::Field("action"),
            ),
            within(
                "busbar-core-admin/src/v1/json/hook_attachments.rs",
                "EditAudit {",
                Take::Field("action"),
            ),
        ],
        listed: &[],
        why: "EditAudit's action",
    },
    Dynamic {
        file: "busbar-core-admin/src/v1/json/hook_attachments.rs",
        expr: "action",
        feeds: &[
            within(
                "busbar-core-admin/src/v1/json/hook_attachments.rs",
                "refuse(",
                Take::Arg(0),
            ),
            within(
                "busbar-core-admin/src/v1/json/hook_attachments.rs",
                "edit(",
                Take::Arg(5),
            ),
        ],
        listed: &[],
        why: "hook_attachments::refuse and ::edit",
    },
    Dynamic {
        file: "busbar-core-admin/src/v1/json/named_map.rs",
        expr: "action",
        feeds: &[],
        listed: &[
            "identity-provider.replace",
            "identity-provider.settings",
            "identity-provider.delete",
            "exporter.replace",
            "exporter.settings",
            "exporter.delete",
        ],
        why: "`<singular>.<verb>`: core's two named maps; a plane-owned map's noun is the plane's \
              declared admin_noun",
    },
    Dynamic {
        file: "busbar/src/root/migrate.rs",
        expr: "action",
        feeds: &[],
        listed: &[
            "migrate.metadata_carve_out_removed",
            "migrate.ungoverned_binding_added",
            "migrate.insecure_transport_accepted",
        ],
        why: "migrate::audit_rows and busbar_migrate::LISTENER_ACCEPTED_ACTION",
    },
    Dynamic {
        file: "busbar/src/root/min3_boot.rs",
        expr: "action",
        feeds: &[],
        listed: &[
            "outbound_credential_backoff",
            "outbound_credential_no_lifetime",
        ],
        why: "the outbound credential cache's CredEvent",
    },
    Dynamic {
        file: "busbar/src/root/units_admin/mod.rs",
        expr: "action",
        feeds: &[],
        listed: VERB_TABLE_ACTIONS,
        why: "a root-only write verb: its verb row's audit_action (x-busbar-audit-action)",
    },
    Dynamic {
        file: "busbar-core-admin/src/v1/json/mod.rs",
        expr: "action",
        feeds: &[],
        listed: VERB_TABLE_ACTIONS,
        why: "an admin write the handler left unaudited: its verb row's audit_action \
              (x-busbar-audit-action)",
    },
    Dynamic {
        file: "busbar/src/root/units_admin/bound.rs",
        expr: "action",
        feeds: &[],
        listed: &["trust_approve", "trust_revoke"],
        why: "a replayed trust ruling",
    },
];

/// What a write verb records: every value busbar-core-admin's `verb::audit_action_of` returns
/// (`VerbRow::audit_action`, published per operation as `x-busbar-audit-action`).
const VERB_TABLE_ACTIONS: &[&str] = &[
    "auth.admin_chain_put",
    "auth.cache_flush",
    "config.apply",
    "config.reload",
    "config.rollback",
    "config.settings",
    "group.create",
    "group.delete",
    "group.patch",
    "group.replace",
    "hook.register",
    "hook.delete",
    "hook.replace",
    "hook.settings",
    "key.create",
    "key.delete",
    "key.patch",
    "key.revoke",
    "key.rotate",
    "overlay.reset",
    "plugin.install",
    "plugin.inspect",
    "plugin.reload",
    "plugin.rollback",
    "plugin.remove",
    "plugin.reopen",
    "admin.restart",
    "plane_record_write",
    "chain_break",
    "commit_upgrade",
    "adjust",
    "amend_rate_history",
    "recovery_list",
    "recovery_resolve",
    "hook.attach",
    "hook.detach",
    "trust_approve",
    "trust_revoke",
];

/// One production source file: `text` with its comments blanked, and `shape`, the same bytes with
/// the inside of every string and char literal also blanked, so structure is read from `shape` and a
/// literal's value from `text` at the same offsets.
struct Source {
    path: String,
    text: Vec<u8>,
    shape: Vec<u8>,
}

fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Blank both spans (the same offsets of `text` and `shape`), keeping the line breaks.
fn blank_span(text: &mut [u8], shape: &mut [u8]) {
    for (t, s) in text.iter_mut().zip(shape.iter_mut()) {
        if *s != b'\n' {
            *t = b' ';
            *s = b' ';
        }
    }
}

fn lex(src: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let n = src.len();
    let mut text = src.to_vec();
    let mut shape = src.to_vec();
    let blank = |text: &mut Vec<u8>, shape: &mut Vec<u8>, from: usize, to: usize| {
        let to = to.min(n);
        let from = from.min(to);
        blank_span(&mut text[from..to], &mut shape[from..to]);
    };
    let hide = |shape: &mut Vec<u8>, from: usize, to: usize| {
        let to = to.min(n);
        let from = from.min(to);
        for (s, &c) in shape[from..to].iter_mut().zip(&src[from..to]) {
            if c != b'\n' {
                *s = b'_';
            }
        }
    };
    let mut i = 0;
    while i < n {
        let b = src[i];
        let next = src.get(i + 1).copied();
        let raw_start = b == b'r'
            && matches!(next, Some(b'"' | b'#'))
            && (i == 0
                || !ident_byte(src[i - 1])
                || (src[i - 1] == b'b' && (i < 2 || !ident_byte(src[i - 2]))));
        if b == b'/' && next == Some(b'/') {
            let end = src[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(n, |p| i + p);
            blank(&mut text, &mut shape, i, end);
            i = end;
        } else if b == b'/' && next == Some(b'*') {
            let mut depth = 0usize;
            let mut j = i;
            while j < n {
                if src[j] == b'/' && src.get(j + 1) == Some(&b'*') {
                    depth += 1;
                    j += 2;
                } else if src[j] == b'*' && src.get(j + 1) == Some(&b'/') {
                    depth -= 1;
                    j += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            blank(&mut text, &mut shape, i, j);
            i = j;
        } else if raw_start {
            let mut j = i + 1;
            let mut hashes = 0;
            while src.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if src.get(j) != Some(&b'"') {
                i += 1;
                continue;
            }
            let mut k = j + 1;
            while k < n
                && !(src[k] == b'"'
                    && src
                        .get(k + 1..k + 1 + hashes)
                        .is_some_and(|tail| tail.iter().all(|&c| c == b'#')))
            {
                k += 1;
            }
            hide(&mut shape, j + 1, k);
            i = k + 1 + hashes;
        } else if b == b'"' {
            let mut k = i + 1;
            while k < n && src[k] != b'"' {
                if src[k] == b'\\' {
                    k += 1;
                }
                k += 1;
            }
            hide(&mut shape, i + 1, k);
            i = k + 1;
        } else if b == b'\'' && next == Some(b'\\') {
            let end = src
                .get(i + 3..)
                .and_then(|rest| rest.iter().position(|&c| c == b'\''))
                .map_or(n, |p| i + 3 + p);
            hide(&mut shape, i + 1, end);
            i = end + 1;
        } else if b == b'\'' && next.is_some() {
            let width = match src[i + 1] {
                c if c < 0x80 => 1,
                c if c >= 0xF0 => 4,
                c if c >= 0xE0 => 3,
                _ => 2,
            };
            if src.get(i + 1 + width) == Some(&b'\'') {
                hide(&mut shape, i + 1, i + 1 + width);
                i += 2 + width;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    (text, shape)
}

/// Where the item starting at `from` ends: after its block, or after the `;` or `,` that closes it.
fn item_end(shape: &[u8], from: usize) -> usize {
    let mut depth = 0i64;
    for (i, &b) in shape.iter().enumerate().skip(from) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return i;
                }
                if depth == 0 && b == b'}' {
                    return i + 1;
                }
            }
            b';' | b',' if depth == 0 => return i + 1,
            _ => {}
        }
    }
    shape.len()
}

/// Blank every item under `#[cfg(test)]`, `#[cfg(all(test, ..))]` or `#[cfg(any(test, ..))]`.
fn strip_test_items(text: &mut [u8], shape: &mut [u8]) {
    let mut from = 0;
    while let Some(p) = find(shape, b"#[cfg(", from) {
        let after = &shape[p + 6..];
        if !(after.starts_with(b"test)")
            || after.starts_with(b"all(test")
            || after.starts_with(b"any(test"))
        {
            from = p + 6;
            continue;
        }
        // From the attribute's `[`: through it, any further attributes, and the item itself.
        let end = item_end(shape, p + 1);
        blank_span(&mut text[p..end], &mut shape[p..end]);
        from = end.max(p + 1);
    }
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

fn production_sources() -> Vec<Source> {
    fn walk(dir: &std::path::Path, rel: &str, out: &mut Vec<Source>) {
        let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        paths.sort();
        for path in paths {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let rel = format!("{rel}/{name}");
            if path.is_dir() {
                if name != "tests" && name != "benches" {
                    walk(&path, &rel, out);
                }
            } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
                let (mut text, mut shape) = lex(&std::fs::read(&path).unwrap());
                strip_test_items(&mut text, &mut shape);
                out.push(Source {
                    path: rel,
                    text,
                    shape,
                });
            }
        }
    }
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut names: Vec<String> = std::fs::read_dir(&crates)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let src = crates.join(&name).join("src");
        if !name.ends_with("-test") && !name.ends_with("-bench") && src.is_dir() {
            walk(&src, &format!("{name}/src"), &mut out);
        }
    }
    out
}

/// The text between `open + 1` and the bracket that closes `open`, cut at the top-level commas.
fn top_level_items(src: &Source, open: usize) -> Vec<String> {
    let mut items = Vec::new();
    let mut depth = 0i64;
    let mut start = open + 1;
    for (i, &b) in src.shape.iter().enumerate().skip(open + 1) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => {
                items.push(normalize(&src.text[start..i]));
                break;
            }
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                items.push(normalize(&src.text[start..i]));
                start = i + 1;
            }
            _ => {}
        }
    }
    items
}

/// The expression as written, whitespace collapsed, without a leading `&` or a trailing conversion.
fn normalize(bytes: &[u8]) -> String {
    let mut expr = String::from_utf8_lossy(bytes)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    loop {
        let before = expr.len();
        if let Some(rest) = expr.strip_prefix('&') {
            expr = rest.trim_start().to_string();
        }
        for tail in [".to_string()", ".into()", ".to_owned()", ".as_str()"] {
            if let Some(rest) = expr.strip_suffix(tail) {
                expr = rest.to_string();
            }
        }
        if expr.len() == before {
            return expr;
        }
    }
}

/// Every site of `emitter`: its line and the action expression.
fn sites(src: &Source, emitter: &Emitter) -> Vec<(usize, String)> {
    let at = emitter.at.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(p) = find(&src.shape, at, from) {
        from = p + 1;
        if ident_byte(at[0]) && p > 0 && ident_byte(src.shape[p - 1]) {
            continue;
        }
        let before = String::from_utf8_lossy(&src.shape[..p]);
        let before = before.trim_end();
        let word = before
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or_default();
        if before.ends_with("->")
            || ["fn", "struct", "enum", "impl", "for", "trait", "type"].contains(&word)
        {
            continue;
        }
        let open = p + at.len() - 1;
        let items = top_level_items(src, open);
        let expr = match emitter.take {
            Take::Arg(index) => items.get(index).cloned(),
            Take::Field(field) => items.iter().find_map(|item| {
                let rest = item.strip_prefix(field)?;
                if rest.is_empty() {
                    return Some(field.to_string());
                }
                let rest = rest.trim_start().strip_prefix(':')?;
                (!rest.starts_with(':')).then(|| normalize(rest.as_bytes()))
            }),
        };
        if let Some(expr) = expr {
            let line = src.shape[..p].iter().filter(|&&c| c == b'\n').count() + 1;
            out.push((line, expr));
        }
    }
    out
}

/// Every `const NAME: <a str type> = <expr>;`: its file, name and expression.
fn str_consts(sources: &[Source]) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for src in sources {
        let mut from = 0;
        while let Some(p) = find(&src.shape, b"const ", from) {
            from = p + 1;
            if p > 0 && ident_byte(src.shape[p - 1]) {
                continue;
            }
            let rest = &src.shape[p + 6..];
            let name_len = rest.iter().take_while(|&&c| ident_byte(c)).count();
            let name = String::from_utf8_lossy(&rest[..name_len]).into_owned();
            let Some(colon) = rest[name_len..].iter().position(|&c| c != b' ') else {
                continue;
            };
            if name.is_empty() || rest[name_len + colon] != b':' {
                continue;
            }
            let ty_from = p + 6 + name_len + colon + 1;
            let Some(eq) = find(&src.shape, b"=", ty_from) else {
                continue;
            };
            let Some(semi) = find(&src.shape, b";", eq) else {
                continue;
            };
            if String::from_utf8_lossy(&src.shape[ty_from..eq]).contains("str") {
                out.push((src.path.clone(), name, normalize(&src.text[eq + 1..semi])));
            }
        }
    }
    out
}

/// The values `expr` names when it is a string literal or a `&str` constant; `None` when it is
/// anything else.
fn resolve(
    expr: &str,
    path: &str,
    consts: &[(String, String, String)],
    depth: usize,
) -> Option<Vec<String>> {
    if let Some(inner) = expr.strip_prefix('"').and_then(|e| e.strip_suffix('"')) {
        return (!inner.contains('"')).then(|| vec![inner.to_string()]);
    }
    let name = expr.rsplit("::").next().unwrap_or_default();
    let constant = !name.is_empty()
        && name.bytes().any(|b| b.is_ascii_uppercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && expr
            .split("::")
            .all(|seg| !seg.is_empty() && seg.bytes().all(ident_byte));
    if !constant || depth > 4 {
        return None;
    }
    // `const X: &str = other::X;` re-exports a constant of the same name: read the original.
    let original = |(_, n, rhs): &&(String, String, String)| {
        n == name && rhs.rsplit("::").next() != Some(name)
    };
    let local: Vec<_> = consts
        .iter()
        .filter(|def| def.0 == path)
        .filter(original)
        .collect();
    let defs = if local.is_empty() {
        consts.iter().filter(original).collect()
    } else {
        local
    };
    if defs.is_empty() {
        return None;
    }
    let mut values = Vec::new();
    for (file, _, rhs) in defs {
        values.extend(resolve(rhs, file, consts, depth + 1)?);
    }
    Some(values)
}

/// Every action the engine writes to the admin audit chain, read from the emitters themselves.
fn written_actions() -> (std::collections::BTreeSet<String>, Vec<String>) {
    let sources = production_sources();
    let consts = str_consts(&sources);
    let mut written = std::collections::BTreeSet::new();
    let mut problems = Vec::new();
    let mut used = vec![false; DYNAMIC.len()];
    let mut queue: Vec<Emitter> = EMITTERS.to_vec();
    let mut seen: Vec<Emitter> = Vec::new();
    while let Some(emitter) = queue.pop() {
        if seen.contains(&emitter) {
            continue;
        }
        seen.push(emitter);
        let mut hits = 0;
        for src in sources
            .iter()
            .filter(|src| emitter.file.is_none_or(|file| file == src.path))
        {
            for (line, expr) in sites(src, &emitter) {
                hits += 1;
                if let Some(values) = resolve(&expr, &src.path, &consts, 0) {
                    written.extend(values);
                    continue;
                }
                let Some(index) = DYNAMIC
                    .iter()
                    .position(|d| d.file == src.path && d.expr == expr)
                else {
                    problems.push(format!(
                        "{}:{line}: `{}` passes `{expr}`, which is no literal or &str constant: \
                         name what it can carry in DYNAMIC",
                        src.path, emitter.at
                    ));
                    continue;
                };
                used[index] = true;
                written.extend(DYNAMIC[index].listed.iter().map(|a| (*a).to_string()));
                queue.extend(DYNAMIC[index].feeds.iter().copied());
            }
        }
        if hits == 0 {
            problems.push(format!(
                "no site of `{}` in {}",
                emitter.at,
                emitter.file.unwrap_or("any file")
            ));
        }
    }
    for (dynamic, used) in DYNAMIC.iter().zip(used) {
        if !used {
            problems.push(format!(
                "DYNAMIC names `{}` in {} ({}), which no emitter passes",
                dynamic.expr, dynamic.file, dynamic.why
            ));
        }
    }
    (written, problems)
}

#[test]
fn audit_action_catalogue_closed() {
    let mut sorted = AUDIT_ACTIONS.to_vec();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, AUDIT_ACTIONS.to_vec(), "sorted, no duplicates");
    // A name is its noun, or its noun and a dotted tail: `action=` matches either.
    for action in AUDIT_ACTIONS {
        assert!(
            (1..=64).contains(&action.len())
                && action
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
                && !action.starts_with('.')
                && !action.ends_with('.')
                && !action.contains(".."),
            "{action}"
        );
    }
    // DES-I-3-376: no 1.6.0 writer rotates the deployment keyset, so the action is not listed.
    assert!(!AUDIT_ACTIONS.contains(&"keyset.rotated"));
    // NO-STORE-BACKUP-RESTORE: the engine has no store-restore verb, so nothing writes its action;
    // the detected restore's `store.restored` stays.
    assert!(!AUDIT_ACTIONS.contains(&"store_restore"));
    assert!(AUDIT_ACTIONS.contains(&"store.restored"));
    assert!(action_admitted(&["config"], "config.apply"));

    let (written, mut problems) = written_actions();
    for known in ["config.apply", "hook.register", "egress.dial_refused"] {
        assert!(
            written.contains(known),
            "the scan finds {known}: {written:?}"
        );
    }
    for action in &written {
        if !AUDIT_ACTIONS.contains(&action.as_str()) {
            problems.push(format!("`{action}` is written but not catalogued"));
        }
    }
    for action in AUDIT_ACTIONS {
        if !written.contains(*action) {
            problems.push(format!("`{action}` is catalogued but nothing writes it"));
        }
    }
    assert!(
        problems.is_empty(),
        "the audit action catalogue is not the set the engine writes:\n  {}",
        problems.join("\n  ")
    );
}

/// The catalogue scan sees an engine event's constructor in events.rs; the row is written only where
/// the constructor is called. Each section 17 event the closed catalogue relies on has a production
/// caller outside events.rs (the audit flusher's stall and recovery, the plugin health sink).
#[test]
fn engine_event_constructors_have_production_callers() {
    let sources = production_sources();
    for call in [
        "events::store_disconnected()",
        "events::store_connected()",
        "events::plugin_health(",
    ] {
        let callers = sources
            .iter()
            .filter(|src| src.path != "busbar-kernel/src/audit/events.rs")
            .filter(|src| src.text.windows(call.len()).any(|w| w == call.as_bytes()))
            .count();
        assert!(callers > 0, "no production code calls `{call}`");
    }
}

fn egress_literals(dir: &std::path::Path, found: &mut std::collections::BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            egress_literals(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs")
            && !path.to_string_lossy().contains("tests")
        {
            let text = std::fs::read_to_string(&path).unwrap();
            for part in text.split("\"egress.").skip(1) {
                if let Some(end) = part.find('"') {
                    let name = &part[..end];
                    if !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.')
                    {
                        found.insert(format!("egress.{name}"));
                    }
                }
            }
        }
    }
}

#[test]
fn every_written_egress_action_is_catalogued() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(&crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            egress_literals(&src, &mut found);
        }
    }
    assert!(
        found.contains("egress.credential_in_clear_admitted"),
        "{found:?}"
    );
    for action in &found {
        assert!(
            AUDIT_ACTIONS.contains(&action.as_str()),
            "{action} is written but not catalogued"
        );
    }
}
