// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EXPORT IMAGES, DRIVEN THROUGH THE SHIPPED BINARY (OWED-095 batch P095-43: PROOF-093 E:40,
//! E:41, E:42, E:43). The former built-in exporters are separately installed plugins in 1.6.0 (owner: "No,
//! separate plugins"); the default distribution links none of them. Each test here boots the real
//! binary with the OTLP exporter's native MIN-3 image dropped in, signed and staged from the
//! variable a runner names it by (`busbar-ci-checks test-libs`: `export-otlp`). An unset variable is a
//! failure naming it: never a skip.
//!
//! The 1.5.5 tests these replace ran each sink "through either door" (a linked row and a dropped-in
//! one). 1.6.0 has one arrival: a dropped-in image is served exactly as a compiled-in one would be
//! (drop-in = compiled-in, ARCH D.3), so each claim is made once, on the native image.
//!
//! The request-log-webhook export image (G:186) is dropped in the same way, from the variable
//! `busbar-ci-checks test-libs` names it by (`export-webhook`), for its `--validate` refusals.
//!
//! The prometheus export image (G:176) is dropped in the same way (`export-prometheus`), for the
//! reload that removes the scrape sink.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;
use crate::e2e_support;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _};
use e2e_support::{
    bearer, chat_answer, post_json, send, Deployment, Node, Reply, Scripted, ADMIN_TOKEN,
};
use opentelemetry_proto::tonic::common::v1::any_value::Value as AnyValue;
use opentelemetry_proto::tonic::trace::v1::Span;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The variable a runner names the dropped-in OTLP export image by (`busbar-ci-checks test-libs` row).
const OTLP_IMAGE: &str = "BUSBAR_TEST_EXPORT_OTLP_CDYLIB";
/// The variable a runner names the dropped-in webhook export image by.
const WEBHOOK_IMAGE: &str = "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB";
/// How long the collector is waited on: delivery is off the request path, batched.
const HEARD: Duration = Duration::from_secs(30);

/// The variable a runner names the dropped-in prometheus image by (`busbar-ci-checks test-libs` row).
const PROMETHEUS_IMAGE: &str = "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB";

/// The image `variable` names. Unset is this test's failure, never a skip: the default
/// distribution links no exporter, so the image is the only way the sink exists.
fn image(variable: &str) -> PathBuf {
    crate::common::needs_dropped_in_plugins(variable);
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the export image under test (busbar-ci-checks test-libs); this test never skips")
    }));
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} names an existing absolute image: {}",
        path.display()
    );
    path
}

/// The `export:` entry of one OTLP sink posting to `url`. The collector is a loopback mock without
/// TLS: the plaintext is accepted on this one sink, with its reason, as BUSBAR-3160 directs.
fn otlp_entry(name: &str, url: &str) -> String {
    format!(
        "  {name}: {{ module: otlp, settings: {{ url: \"{url}\" }}, \
         insecure_transport: {{ accept: plaintext, reason: \"loopback test collector\" }} }}\n"
    )
}

/// The LLM deployment these tests serve: one keyless OpenAI provider at the loopback `upstream`
/// (a credential is never presented over plaintext), its reasoned plaintext acceptance, the model
/// `test-model` and the pool `e2e` over it, and `block` (more keys of `pools:`, indented two spaces).
fn served(tag: &str, upstream: &Scripted, block: &str) -> Deployment {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             e2e:\n    members:\n      - {{ model: test-model }}\n{block}"
        ))
}

/// A node serving the LLM plane at `upstream`, with the OTLP image dropped in and one sink posting
/// to the collector on `collector` at `/v1/traces`.
fn otlp_node(tag: &str, upstream: &Scripted, collector: u16, block: &str) -> Node {
    otlp_on(served(tag, upstream, block), collector)
}

/// `deployment` with the OTLP image dropped in and one sink posting to the collector on
/// `collector` at `/v1/traces`.
fn otlp_on(deployment: Deployment, collector: u16) -> Node {
    image(OTLP_IMAGE);
    deployment
        .staged_image("export", OTLP_IMAGE)
        .section(&format!(
            "export:\n{}",
            otlp_entry("traces", &format!("http://127.0.0.1:{collector}/v1/traces"))
        ))
        .boot()
}

/// One minted key that reaches every pool.
fn key(node: &Node, name: &str) -> String {
    node.mint(&json!({ "name": name, "allowed_pools": ["*"] }))
        .token
}

/// The spans the collector has decoded so far (each request checked to be the canonical OTLP
/// encoding of an `ExportTraceServiceRequest`).
fn heard(seen: &common::otlp::Received) -> Vec<Span> {
    common::otlp::spans(&common::otlp::requests(seen, None))
}

/// Wait until `enough` holds for what the collector heard, and return it.
fn wait_heard(
    seen: &common::otlp::Received,
    node: &Node,
    what: &str,
    enough: impl Fn(&[Span]) -> bool,
) -> Vec<Span> {
    let deadline = Instant::now() + HEARD;
    loop {
        let spans = heard(seen);
        if enough(&spans) {
            return spans;
        }
        assert!(
            Instant::now() < deadline,
            "the collector did not hear {what} in {HEARD:?}; heard {:?}\n{}",
            spans.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            node.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A span's attribute as the text the sink wrote (a typed value in its debug form).
fn attribute(span: &Span, key: &str) -> Option<String> {
    span.attributes
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| match kv.value.as_ref()?.value.as_ref()? {
            AnyValue::StringValue(s) => Some(s.clone()),
            other => Some(format!("{other:?}")),
        })
}

fn typed<'a>(span: &'a Span, key: &str) -> Option<&'a AnyValue> {
    span.attributes
        .iter()
        .find(|kv| kv.key == key)?
        .value
        .as_ref()?
        .value
        .as_ref()
}

fn forwards(spans: &[Span]) -> Vec<&Span> {
    spans.iter().filter(|s| s.name == "forward").collect()
}

/// E:40. A served request's closed span reaches an OTLP collector through the native export image:
/// the `forward` span the kernel opens for the dispatched unit is delivered once it has closed,
/// with its trace and span ids and a close at or after its open.
#[test]
fn a_closed_span_reaches_an_otlp_collector_through_either_door() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let (collector, seen) = common::otlp::collector();
    let node = otlp_node("otlp-closed-span", &upstream, collector, "");
    let token = key(&node, "otlp-closed-span");
    let answered = post_json(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
    assert_eq!(answered.status, 200, "served: {}", answered.text());

    let spans = wait_heard(&seen, &node, "the request's `forward`", |spans| {
        !forwards(spans).is_empty()
    });
    for span in forwards(&spans) {
        assert_eq!(
            (span.trace_id.len(), span.span_id.len()),
            (16, 8),
            "{span:?}"
        );
        assert!(span.trace_id.iter().any(|b| *b != 0), "{span:?}");
        assert!(span.span_id.iter().any(|b| *b != 0), "{span:?}");
        assert!(span.start_time_unix_nano > 0, "{span:?}");
        assert!(
            span.end_time_unix_nano >= span.start_time_unix_nano,
            "a delivered span is a closed one: {span:?}"
        );
    }
    assert_eq!(upstream.posts("chat/completions"), 1);
}

/// E:41. The shipped binary posts its spans to a collector (owner answer Q75: 1.5.5's OTLP export
/// never delivered). What arrives is OTLP/HTTP: `POST /v1/traces`, `application/x-protobuf`,
/// bodies the OpenTelemetry project's own types decode and re-encode to the very bytes received
/// (`common::otlp::requests`), one resource `service.name = busbar`, every span sized and named,
/// every child's parent present in its trace. Neither of 1.5.5's failure lines is logged.
#[test]
fn the_shipped_binary_posts_its_spans_to_an_otlp_collector() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let (collector, seen) = common::otlp::collector();
    let node = otlp_node("otlp-shipped", &upstream, collector, "");
    let token = key(&node, "otlp-shipped");
    for _ in 0..3 {
        let answered = post_json(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
        assert_eq!(answered.status, 200, "served: {}", answered.text());
    }
    wait_heard(&seen, &node, "three `forward` spans", |spans| {
        forwards(spans).len() >= 3
    });

    let heads: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|(head, _)| head.clone())
        .collect();
    for head in &heads {
        assert!(head.starts_with("post /v1/traces http/1.1\r\n"), "{head}");
        assert!(
            head.contains("\r\ncontent-type: application/x-protobuf"),
            "{head}"
        );
    }
    let requests = common::otlp::requests(&seen, Some("/v1/traces"));
    assert!(
        requests.len() >= heads.len(),
        "every request the collector heard is an OTLP trace export: {} of {}",
        requests.len(),
        heads.len()
    );
    for rs in requests.iter().flat_map(|r| &r.resource_spans) {
        let resource = rs.resource.as_ref().expect("a resource");
        let service = resource
            .attributes
            .iter()
            .find(|kv| kv.key == "service.name")
            .and_then(|kv| kv.value.as_ref()?.value.clone());
        assert_eq!(service, Some(AnyValue::StringValue("busbar".into())));
    }
    let spans = common::otlp::spans(&requests);
    assert!(
        !spans.is_empty(),
        "no span in {} request(s)",
        requests.len()
    );
    for span in &spans {
        assert_eq!(
            (span.trace_id.len(), span.span_id.len()),
            (16, 8),
            "{span:?}"
        );
        assert!(!span.name.is_empty(), "{span:?}");
        assert!(
            span.end_time_unix_nano >= span.start_time_unix_nano,
            "{span:?}"
        );
    }
    for child in spans.iter().filter(|s| !s.parent_span_id.is_empty()) {
        let parent = spans
            .iter()
            .find(|s| s.span_id == child.parent_span_id)
            .unwrap_or_else(|| panic!("the parent of an exported child is missing: {child:?}"));
        assert_eq!(parent.trace_id, child.trace_id, "{child:?}");
    }
    let log = node.log();
    for failure in [
        "no reactor running",
        "OTLP tracer shutdown failed",
        "AlreadyShutdown",
    ] {
        assert!(
            !log.contains(failure),
            "1.5.5's failure `{failure}` in:\n{log}"
        );
    }
}

/// One request of `fixtures/otlp_request_spans.txt`.
struct Row {
    entry: Option<&'static str>,
    entry_fields: Vec<(&'static str, &'static str)>,
    ingress: Option<&'static str>,
    head: Vec<(&'static str, &'static str)>,
    path: &'static str,
    body: &'static str,
}

/// The fixture's rows: the request path's spans as 1.5.5 named them (its header says each field).
fn rows() -> Vec<Row> {
    let some = |field: &'static str| (field != "-").then_some(field);
    include_str!("fixtures/otlp_request_spans.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&'static str> = l.splitn(6, '\t').collect();
            assert_eq!(f.len(), 6, "a fixture row has six fields: {l}");
            let pairs = |field: &'static str, sep: &'static str| {
                some(field)
                    .map(|h| {
                        h.split(';')
                            .filter_map(|kv| kv.split_once(sep))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            };
            Row {
                entry: some(f[0]),
                entry_fields: pairs(f[1], "="),
                ingress: some(f[2]),
                head: pairs(f[3], ": "),
                path: f[4],
                body: f[5],
            }
        })
        .collect()
}

/// The fields an entry span records, without the record's own metadata (code location, thread,
/// target, busy and idle time), which every full span record carries.
fn entry_fields(span: &Span) -> Vec<(String, String)> {
    const METADATA: [&str; 8] = [
        "code.file.path",
        "code.module.name",
        "code.line.number",
        "thread.id",
        "thread.name",
        "busbar.target",
        "busbar.busy_ns",
        "busbar.idle_ns",
    ];
    let mut fields: Vec<(String, String)> = span
        .attributes
        .iter()
        .filter(|kv| !METADATA.contains(&kv.key.as_str()))
        .map(|kv| (kv.key.clone(), attribute(span, &kv.key).unwrap_or_default()))
        .collect();
    fields.sort();
    fields
}

/// Whether `span`'s parent, in its trace, is one of the spans named `names`.
fn under(spans: &[Span], span: &Span, names: &[&str]) -> bool {
    spans.iter().any(|p| {
        names.contains(&p.name.as_str())
            && p.span_id == span.parent_span_id
            && p.trace_id == span.trace_id
    })
}

/// E:42. The request path's spans reach the collector as 1.5.5 named them (v1.5.5
/// docs/observability.md, "The request path's spans"; status row 173). For each fixture row: its
/// entry span, once, with that row's fields and no other; a `forward` beneath it carrying the row's
/// `ingress` and `op = chat`; and a row naming no entry span has its `forward` under none.
#[test]
fn the_request_paths_spans_reach_the_collector_as_1_5_5_named_them() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let (collector, seen) = common::otlp::collector();
    // The Bedrock routes carry their caller's credential in `authorization`:
    // 1.6 serves such a route only once an auth instance reads that header, so the chain holds the
    // distribution's linked SigV4 verifier (its 1.5.5 module word `sigv4`) beside `keys`, as
    // sigv4_both_ways.rs does; a Bearer key is admitted there.
    let node = otlp_on(
        served(
            "otlp-span-names",
            &upstream,
            "  span-pool:\n    members:\n      - { model: test-model }\n",
        )
        .identity("aws", "{ module: sigv4, issued_kinds: [sigv4] }")
        .chain("[keys, aws]"),
        collector,
    );
    let token = key(&node, "otlp-span-names");
    let authorization = bearer(&token);
    let rows = rows();
    let mut answered = Vec::new();
    for row in &rows {
        let mut headers = vec![
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
        ];
        headers.extend(row.head.iter().copied());
        // Any answer: the request path's spans open and close whatever the upstream makes of it.
        let reply = send(node.data, "POST", row.path, &headers, row.body.as_bytes());
        answered.push(format!("{} {}", row.path, reply.status));
    }
    let mut entries: Vec<&str> = rows.iter().filter_map(|r| r.entry).collect();
    entries.sort();
    entries.dedup();
    assert!(!entries.is_empty(), "the fixture names an entry span");
    let named = |name: &str| rows.iter().filter(|r| r.entry == Some(name)).count();
    let with_ingress = rows.iter().filter(|r| r.ingress.is_some()).count();
    let spans = wait_heard(
        &seen,
        &node,
        &format!("every row's spans (answered {answered:?})"),
        |spans| {
            entries
                .iter()
                .all(|e| spans.iter().filter(|s| s.name == *e).count() >= named(e))
                && forwards(spans).len() >= with_ingress
        },
    );

    for entry in &entries {
        let mut opened: Vec<Vec<(String, String)>> = spans
            .iter()
            .filter(|s| s.name == *entry)
            .map(entry_fields)
            .collect();
        let mut wanted: Vec<Vec<(String, String)>> = rows
            .iter()
            .filter(|r| r.entry == Some(*entry))
            .map(|r| {
                let mut fields: Vec<(String, String)> = r
                    .entry_fields
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect();
                fields.sort();
                fields
            })
            .collect();
        opened.sort();
        wanted.sort();
        assert_eq!(
            opened, wanted,
            "`{entry}` opens once per row naming it, with that row's fields, and for no other row"
        );
    }
    for row in rows.iter().filter(|r| r.ingress.is_some()) {
        let found = spans.iter().any(|s| {
            s.name == "forward"
                && attribute(s, "busbar.ingress").as_deref() == row.ingress
                && attribute(s, "busbar.op").as_deref() == Some("chat")
                && match row.entry {
                    Some(entry) => under(&spans, s, &[entry]),
                    None => !under(&spans, s, &entries),
                }
        });
        assert!(
            found,
            "{}: a `forward` carrying 1.5.5's `ingress` {:?} and `op`, beneath {:?}: {spans:?}",
            row.path, row.ingress, row.entry
        );
    }
}

/// E:42, the rows that add a head field (OBS-HEADER-ENTRY). 1.5.5 chose the entry span by head
/// fields first, then the path (v1.5.5 proto/detect.rs; docs/observability.md says the same of
/// 1.6): a chat arrival carrying `x-goog-api-key` opens `gemini_ingress`, and a Gemini path carrying
/// `anthropic-version` opens none. Counting spans over every row cannot tell those two apart (each
/// moves one `gemini_ingress`), so each row is sent alone, followed by a marker that opens one
/// `gemini_ingress` by its path (the fixture's first row naming that span by path alone): once
/// the marker's span is heard, the row's own entry spans, closed before the marker was sent, are
/// counted.
#[test]
fn the_entry_span_is_chosen_by_head_fields_first() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let (collector, seen) = common::otlp::collector();
    let node = otlp_node("otlp-span-heads", &upstream, collector, "");
    let token = key(&node, "otlp-span-heads");
    let authorization = bearer(&token);
    let rows = rows();
    let mut entries: Vec<&str> = rows.iter().filter_map(|r| r.entry).collect();
    entries.sort();
    entries.dedup();
    let marker = rows
        .iter()
        .find(|r| r.head.is_empty() && r.entry == Some("gemini_ingress"))
        .expect("the fixture opens gemini_ingress by a path alone");
    let headed: Vec<&Row> = rows.iter().filter(|r| !r.head.is_empty()).collect();
    assert!(
        !headed.is_empty(),
        "the fixture has rows that add a head field"
    );
    let count = |spans: &[Span], name: &str| spans.iter().filter(|s| s.name == name).count();
    for row in headed {
        let before = heard(&seen);
        let mut headers = vec![
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
        ];
        headers.extend(row.head.iter().copied());
        let answered = send(node.data, "POST", row.path, &headers, row.body.as_bytes());
        let marked = send(
            node.data,
            "POST",
            marker.path,
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
            ],
            marker.body.as_bytes(),
        );
        let own = usize::from(row.entry == Some("gemini_ingress"));
        let wanted = count(&before, "gemini_ingress") + 1 + own;
        let what = format!(
            "{} with {:?} (answered {}) then the marker (answered {}): {} `gemini_ingress` in all",
            row.path, row.head, answered.status, marked.status, wanted
        );
        let spans = wait_heard(&seen, &node, &what, |spans| {
            count(spans, "gemini_ingress") >= wanted
        });
        let opened: Vec<&str> = entries
            .iter()
            .copied()
            .flat_map(|name| {
                let new = count(&spans, name) - count(&before, name);
                let new = if name == "gemini_ingress" {
                    new - 1
                } else {
                    new
                };
                std::iter::repeat_n(name, new)
            })
            .collect();
        assert_eq!(
            opened,
            row.entry.into_iter().collect::<Vec<_>>(),
            "{} with {:?} opens the entry span its head fields choose, once (answered {})",
            row.path,
            row.head,
            answered.status
        );
    }
}

/// E:43. Real producer span records survive the native export: each served request's `forward`
/// arrives as its full record (the kernel's typed record metadata: code location, thread, target,
/// busy and idle time), carrying the unit's `request_id` and the pool its walk resolved, each
/// record once, with its own identity, and an unset status for a served request.
#[test]
fn real_producer_span_records_survive_both_otlp_doors() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let (collector, seen) = common::otlp::collector();
    let node = otlp_node("otlp-span-records", &upstream, collector, "");
    let token = key(&node, "otlp-span-records");
    for _ in 0..3 {
        let answered = post_json(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
        assert_eq!(answered.status, 200, "served: {}", answered.text());
    }
    let spans = wait_heard(&seen, &node, "three `forward` records", |spans| {
        forwards(spans).len() >= 3
    });
    let records = forwards(&spans);
    let mut identities: Vec<&[u8]> = records.iter().map(|s| s.span_id.as_slice()).collect();
    identities.sort();
    identities.dedup();
    assert_eq!(
        identities.len(),
        records.len(),
        "each producer record arrives once, with its own identity: {records:?}"
    );
    let mut request_ids = Vec::new();
    for span in &records {
        for key in ["code.file.path", "code.module.name", "busbar.target"] {
            assert!(
                matches!(typed(span, key), Some(AnyValue::StringValue(v)) if !v.is_empty()),
                "the record keeps its typed `{key}`: {span:?}"
            );
        }
        for key in [
            "code.line.number",
            "thread.id",
            "busbar.busy_ns",
            "busbar.idle_ns",
        ] {
            assert!(
                matches!(typed(span, key), Some(AnyValue::IntValue(_))),
                "the record keeps its typed `{key}`: {span:?}"
            );
        }
        assert_eq!(
            attribute(span, "busbar.pool").as_deref(),
            Some("e2e"),
            "the walk's pool: {span:?}"
        );
        let request_id = attribute(span, "busbar.request_id")
            .unwrap_or_else(|| panic!("the unit's request_id: {span:?}"));
        assert!(!request_id.is_empty(), "{span:?}");
        request_ids.push(request_id);
        let status = span
            .status
            .as_ref()
            .expect("a full record states its status");
        assert_eq!(
            (status.code, status.message.as_str()),
            (0, ""),
            "a served request's span status is unset: {span:?}"
        );
    }
    request_ids.sort();
    request_ids.dedup();
    assert_eq!(
        request_ids.len(),
        records.len(),
        "each unit's record carries its own request_id"
    );
}

/// GetBusbar/busbar#461 (DES-454 r3). On a node whose boot opened an export, every config change
/// applies and the export keeps delivering: a reload of the unchanged file, then a hook created, its
/// settings patched and the hook deleted through the admin API. After each, one served request's
/// `forward` record reaches the collector through the boot's OTLP sink, and the unchanged sink never
/// awaits a restart.
#[test]
fn every_config_change_on_an_export_bearing_node_applies_and_the_export_keeps_delivering() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    // The admin API takes no `insecure_transport` (a plaintext acceptance is the base config file's
    // alone), so the gate is served over TLS and the base file trusts its private CA for the loopback
    // address alone.
    let abstain = busbar_contract::json::parse_foreign(
        &busbar_contract::json::to_vec(&e2e_support::abstain())
            .expect("the abstain answer is JSON"),
    )
    .expect("the abstain answer reads as the responder's body");
    let gate = common::upstream::Responder::start_tls(std::collections::BTreeMap::from([(
        String::new(),
        common::upstream::Answer::Http {
            status: 200,
            body: abstain,
        },
    )]));
    let ca = gate.ca_pem.as_ref().expect("the gate is served over TLS");
    let (collector, seen) = common::otlp::collector();
    image(e2e_support::WEBREQUEST_HOOK_IMAGE);
    let node = otlp_on(
        served("otlp-reload", &upstream, "")
            .staged_image("hook", e2e_support::WEBREQUEST_HOOK_IMAGE)
            .section(&format!(
                "outbound:\n  tls:\n    destinations:\n      - match: \"127.0.0.1\"\n        trust_anchors: [{ca}]\n",
                ca = json!(ca),
            )),
        collector,
    );
    let token = key(&node, "otlp-reload");
    let mut served_so_far = 0;
    let mut delivers = |after: &str| {
        let answered = post_json(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
        assert_eq!(answered.status, 200, "served {after}: {}", answered.text());
        served_so_far += 1;
        wait_heard(
            &seen,
            &node,
            &format!("the `forward` record of the request served {after}"),
            |spans| forwards(spans).len() >= served_so_far,
        );
    };
    delivers("at boot");

    let applied =
        |what: &str, method: &str, path: &str, body: Option<&busbar_contract::json::Value>| {
            let reply = node.operator(method, path, body);
            assert!(
                reply.status < 300,
                "{what} on an export-bearing node applies: {method} {path} -> {} {}\n{}",
                reply.status,
                reply.text(),
                node.log()
            );
            reply
        };
    let reloaded = applied(
        "the reload of the unchanged file",
        "POST",
        "/api/v1/admin/config/reload",
        None,
    );
    assert!(
        !reloaded.text().contains("export.traces"),
        "the unchanged export awaits no restart: {}",
        reloaded.text()
    );
    delivers("after the reload");

    applied(
        "a hook create",
        "POST",
        "/api/v1/admin/hooks",
        Some(&json!({
            "name": "reload-gate",
            "config": {
                "module": "webrequest",
                "kind": "gate",
                "timeout_ms": 2000,
                "on_error": "reject",
                "settings": { "url": format!("{}/decide", gate.url()) }
            }
        })),
    );
    delivers("after the hook create");

    applied(
        "a hook settings patch",
        "PATCH",
        "/api/v1/admin/hooks/reload-gate/settings",
        Some(&json!({ "settings": { "url": format!("{}/decide-again", gate.url()) } })),
    );
    delivers("after the hook settings patch");

    applied(
        "a hook delete",
        "DELETE",
        "/api/v1/admin/hooks/reload-gate",
        None,
    );
    delivers("after the hook delete");
}

/// A scratch directory holding `plugins/`.
fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-export-images-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(dir.join("plugins")).expect("the scratch directory");
    dir
}

/// Stage the image `variable` names under `dir/plugins`, signed under the fixture publisher as
/// `e2e_support::Deployment::staged_image` stages it.
fn stage(dir: &Path, kind: &str, variable: &str) {
    let library = image(variable);
    let manifest =
        common::plugins::native_manifest(kind, &library, common::plugins::FIXTURE_PUBLISHER);
    let name = manifest.name.clone();
    let bytes = std::fs::read(&library).expect("the image reads");
    let archive = common::plugins::signed(
        &common::credentials::harness_release_key(),
        manifest,
        &bytes,
    );
    std::fs::write(dir.join("plugins").join(format!("{name}.tar.gz")), archive)
        .expect("stage the signed archive");
}

/// An unstamped 1.5.5 `config.yaml` (and its catalog) with `extra` appended: the shape a 1.5.5
/// operator's file has, which boot and `--validate` migrate in memory. `plugins:` admits the staged
/// images (1.6.0 ships the former built-in exporters as installed plugins).
fn write_1_5_5(dir: &Path, data: u16, extra: &str) {
    std::fs::write(
        dir.join("providers.yaml"),
        include_str!("fixtures/mock_provider.yaml"),
    )
    .expect("write providers.yaml");
    let admin = common::boot::free_port();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\nstore: {{module: memory}}\nplugins: {}\n\
             providers:\n  mock:\n    api_key: {{ env: MOCK_KEY }}\nmodels:\n  test-model:\n    \
             provider: mock\nauth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ allowed_pools: [\"*\"] }}\n{extra}",
            common::plugins::trusted_config_document(&dir.join("plugins"))
        ),
    )
    .expect("write config.yaml");
    let _ = common::boot::migrate(&dir.join("config.yaml"));
}

fn busbar(dir: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .env("RUST_LOG", "info")
        .stdin(Stdio::null());
    command
}

fn said(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// G:186. `--validate` lists the request-log-webhook export image's settings refusal
/// (`delivery_timeout_secs: 0`) with the limits' refusals, one line each, the limits' first. A zero
/// `max_inflight_deliveries` is no refusal: the image converts it to the 1 it effectively was.
#[test]
fn validate_orders_a_webhook_sinks_refusals_among_the_limits_as_before() {
    let dir = scratch("webhook-order");
    stage(&dir, "export", WEBHOOK_IMAGE);
    write_1_5_5(
        &dir,
        common::boot::free_port(),
        "limits:\n  upstream_request_timeout_secs: 0\n  max_honored_retry_after_secs: 0\n\
         export:\n  hook: { module: request-log-webhook, settings: { url: \"https://siem.example/in\", \
         max_inflight_deliveries: 0, delivery_timeout_secs: 0 } }\n",
    );
    let out = busbar(&dir)
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let stderr = said(&out);
    assert!(
        !out.status.success(),
        "the config fails validation: {}",
        said(&out)
    );
    let refusal: Vec<&str> = stderr
        .lines()
        .skip_while(|l| !l.contains("config validation failed"))
        .skip(1)
        .take_while(|l| l.starts_with("  - "))
        .collect();
    let order = [
        ("limits.upstream_request_timeout_secs", None),
        ("limits.max_honored_retry_after_secs", None),
        ("export.hook", Some("delivery_timeout_secs")),
    ];
    assert_eq!(
        refusal.len(),
        order.len(),
        "one line per refusal, the three boot refuses: a zero `max_inflight_deliveries` is not one, the image converts it to the 1 it effectively was: {refusal:#?}\n{}",
        said(&out)
    );
    for (line, (path, setting)) in refusal.iter().zip(order) {
        assert!(
            line.contains(path) && setting.is_none_or(|s| line.contains(s)),
            "1.5.5's order is {order:?}; got {refusal:#?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The prometheus sink as an operator configures it (operations.md: the metrics endpoint takes
/// admin auth; the sink's scrape routes are served on the admin listener only).
const SCRAPE_SINK: &str = "  metrics: { module: prometheus, settings: { buffer_seconds: 60 } }\n";

/// The exposition content type of both scrape paths.
const EXPOSITION: &str = "text/plain; version=0.0.4";

/// The two scrape paths.
const SCRAPE_PATHS: [&str; 2] = ["/metrics", "/metrics/hooks"];

/// A node with the prometheus image dropped in as the release's own (only a first-party image is
/// granted the host recorder `/metrics` renders) and the scrape sink configured.
fn prometheus_node(tag: &str, upstream: &Scripted) -> Node {
    image(PROMETHEUS_IMAGE);
    served(tag, upstream, "")
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(&format!("export:\n{SCRAPE_SINK}"))
        .boot()
}

fn scrape(port: u16, path: &str, token: &str) -> Reply {
    let authorization = bearer(token);
    send(
        port,
        "GET",
        path,
        &[("Authorization", authorization.as_str())],
        &[],
    )
}

/// The operator's scrape of `path` on the admin listener once the sink's registry has its first
/// snapshot (until then the sink answers 503).
fn settled(node: &Node, path: &str) -> Reply {
    let deadline = Instant::now() + e2e_support::WAIT;
    loop {
        let reply = scrape(node.admin, path, ADMIN_TOKEN);
        if reply.status != 503 {
            return reply;
        }
        assert!(
            Instant::now() < deadline,
            "GET {path} never left 503: {}",
            reply.text()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// G:176. The metrics endpoint takes admin auth, as in 1.5.5: the operator's `/metrics` and
/// `/metrics/hooks` on the admin listener answer the exposition before the scrape sink is removed,
/// after the reload that removes it (core's own encoder) and after the reload that names a scrape
/// sink again (the sink); the data listener never serves either path, so a minted key is told 404
/// throughout. No reload names a scrape path awaiting a restart. The export is the dropped-in
/// prometheus image.
#[test]
fn the_operators_metrics_answer_across_reloads_that_remove_and_re_add_the_scrape_sink() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = prometheus_node("metrics-reload", &upstream);
    let token = key(&node, "metrics-reload");
    let exposition = |reply: &Reply, path: &str, when: &str| {
        assert_eq!(
            reply.status,
            200,
            "admin GET {path} {when}: {}",
            reply.text()
        );
        assert!(
            reply
                .header("content-type")
                .is_some_and(|value| value.starts_with(EXPOSITION)),
            "admin GET {path} {when} is the exposition: {:?}",
            reply.header("content-type")
        );
    };
    let served = |when: &str| {
        for path in SCRAPE_PATHS {
            exposition(&settled(&node, path), path, when);
            let data = scrape(node.data, path, &token);
            assert_eq!(
                data.status,
                404,
                "data GET {path} {when} [a minted key]: the data listener does not serve the \
                 scrape: {} {}",
                data.status,
                data.text()
            );
            assert!(
                !data.text().contains("# TYPE"),
                "data GET {path} {when}: the data listener leaks exposition:\n{}",
                data.text()
            );
        }
    };
    served("with the scrape sink");

    let reload = |what: &str| {
        let reply = node.operator("POST", "/api/v1/admin/config/reload", None);
        assert!(
            reply.status < 300,
            "the reload {what} applies: {} {}",
            reply.status,
            reply.text()
        );
        assert!(
            !reply.text().contains("/metrics"),
            "no scrape path awaits a restart after the reload {what}: {}",
            reply.text()
        );
    };
    let config = std::fs::read_to_string(node.config_path()).expect("the booted config");
    let without = config.replace(&format!("export:\n{SCRAPE_SINK}"), "");
    assert_ne!(without, config, "the fixture names the export block");
    std::fs::write(node.config_path(), &without).expect("write the config without the sink");
    reload("that removes the scrape sink");
    served("after the scrape sink is removed");

    std::fs::write(
        node.config_path(),
        config.replace(
            "  metrics: { module: prometheus",
            "  metrics2: { module: prometheus",
        ),
    )
    .expect("write the config naming a scrape sink again");
    reload("that names a scrape sink again");
    served("after a scrape sink is named again");
    let metrics = settled(&node, "/metrics");
    assert!(metrics.text().contains("# TYPE "), "{}", metrics.text());
}

/// How many requests each exactness test below serves.
const SERVED: usize = 5;

/// How long a sink that holds exactly what it should is watched for a late extra delivery.
const SETTLE: Duration = Duration::from_secs(2);

/// Serve [`SERVED`] chat requests one after another on `node` with `token`, each answered 200; the
/// answers' `x-request-id`s, in the order served (each one the unit's request-log
/// `correlation_id`).
fn serve_each(node: &Node, token: &str) -> Vec<String> {
    (0..SERVED)
        .map(|_| {
            let answered = post_json(node.data, "/v1/chat/completions", token, e2e_support::CHAT);
            assert_eq!(answered.status, 200, "served: {}", answered.text());
            answered
                .header("x-request-id")
                .unwrap_or_else(|| panic!("a served answer carries x-request-id: {answered:?}"))
                .to_owned()
        })
        .collect()
}

/// What the webhook receiver was sent: each request's head and body, in arrival order.
type Receipts = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

/// A loopback HTTPS receiver (the request-log webhook's delivery is HTTPS only): a private CA
/// whose leaf names `127.0.0.1`, every request kept and answered 200.
struct Receiver {
    port: u16,
    ca_pem: String,
    received: Receipts,
}

impl Receiver {
    fn start() -> Receiver {
        let ca_key = busbar_contract::crypto::testing::cert::KeyPair::generate()
            .expect("the receiver CA key");
        let mut ca_params =
            busbar_contract::crypto::testing::cert::CertificateParams::new(Vec::new())
                .expect("CA parameters");
        ca_params.is_ca = busbar_contract::crypto::testing::cert::IsCa::Ca(
            busbar_contract::crypto::testing::cert::BasicConstraints::Unconstrained,
        );
        let ca = ca_params.self_signed(&ca_key).expect("the receiver CA");
        let issuer = busbar_contract::crypto::testing::cert::Issuer::new(ca_params, ca_key);
        let leaf_key = busbar_contract::crypto::testing::cert::KeyPair::generate()
            .expect("the receiver leaf key");
        let params =
            busbar_contract::crypto::testing::cert::CertificateParams::new(
                vec!["127.0.0.1".into()],
            )
            .expect("the receiver's IP SAN");
        let leaf = params
            .signed_by(&leaf_key, &issuer)
            .expect("the receiver leaf");
        let config = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
                    .expect("the receiver leaf key DER"),
            )
        })
        .expect("the receiver TLS configuration");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the receiver");
        let port = listener.local_addr().expect("its address").port();
        let received: Receipts = std::sync::Arc::default();
        let keep = std::sync::Arc::clone(&received);
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let keep = std::sync::Arc::clone(&keep);
                let config = config.clone();
                std::thread::spawn(move || {
                    if conn
                        .set_read_timeout(Some(Duration::from_secs(20)))
                        .is_err()
                        || conn
                            .set_write_timeout(Some(Duration::from_secs(20)))
                            .is_err()
                    {
                        return;
                    }
                    let Ok(mut session) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    if session.complete_io(&mut conn).is_err() {
                        return;
                    }
                    let mut socket = rustls::StreamOwned::new(session, conn);
                    while let Some(request) = common::upstream::read_request_io(&mut socket) {
                        keep.lock().expect("the receipts").push(request);
                        common::upstream::respond(&mut socket, 200, &"{}");
                    }
                });
            }
        });
        Receiver {
            port,
            ca_pem: ca.pem(),
            received,
        }
    }

    /// What was received so far.
    fn receipts(&self) -> Vec<(String, Vec<u8>)> {
        self.received.lock().expect("the receipts").clone()
    }
}

/// The value of the field `name` in a request head (its request line skipped), any case.
fn head_field<'h>(head: &'h str, name: &str) -> Option<&'h str> {
    head.lines().skip(1).find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field
            .trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim())
    })
}

/// Whether `text` is exactly `len` lowercase hex digits.
fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The `correlation_id` of one request-log line (a JSON object).
fn correlation_id(line: &[u8]) -> String {
    let record = busbar_contract::json::parse_value(line).unwrap_or_else(|e| {
        panic!(
            "a request-log line is one JSON value ({e:?}): {}",
            String::from_utf8_lossy(line)
        )
    });
    assert!(
        record.as_object().is_some(),
        "a request-log line is one JSON object: {record}"
    );
    record["correlation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a request-log line carries its correlation_id: {record}"))
        .to_owned()
}

/// The environment variable the webhook's `auth_header` value is read from.
const WEBHOOK_TOKEN: &str = "BUSBAR_T_WEBHOOK_TOKEN";

/// The credential the receiver expects on every POST.
const WEBHOOK_CREDENTIAL: &str = "Bearer e2e-request-log-webhook-receiver";

/// PLG-WEB-request-log-webhook ("POST every request line to a URL you run"), through the real
/// binary and the dropped-in request-log-webhook image: five served requests reach the operator's
/// HTTPS receiver as exactly five POSTs, one request line each, in the order served (each body's
/// `correlation_id` is its answer's `x-request-id`), none dropped and none duplicated (nothing more
/// arrives after them). Every POST carries `content-type: application/json`, the operator's
/// `auth_header` (`Authorization`, read from the environment) and an
/// `Idempotency-Key: <prefix>-<delivery>-<line>` (32 and 16 lowercase hex digits and a line
/// index), one prefix for the instance and a distinct key per line.
#[test]
fn every_request_line_reaches_the_webhook_once_in_order_with_its_credential_and_idempotency_key() {
    image(WEBHOOK_IMAGE);
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let receiver = Receiver::start();
    let ca = &receiver.ca_pem;
    // The receiver is on loopback: the deployment lets its egress reach private addresses, and its
    // destination trusts the receiver's private CA.
    let node = served("webhook-lines", &upstream, "")
        .staged_image("export", WEBHOOK_IMAGE)
        .env(WEBHOOK_TOKEN, WEBHOOK_CREDENTIAL)
        .section(&format!(
            "outbound:\n  block_private_addresses: false\n  tls:\n    destinations:\n      \
             - match: \"127.0.0.1\"\n        trust_anchors: [{ca}]\n\
             export:\n  hook:\n    module: request-log-webhook\n    settings:\n      \
             url: \"https://127.0.0.1:{port}/in\"\n      \
             auth_header: {{ name: Authorization, value: {{ env: {WEBHOOK_TOKEN} }} }}\n",
            ca = json!(ca),
            port = receiver.port,
        ))
        .boot();
    let token = key(&node, "webhook-lines");
    let answered = serve_each(&node, &token);

    let deadline = Instant::now() + HEARD;
    loop {
        let count = receiver.receipts().len();
        assert!(
            count <= SERVED,
            "the receiver was sent {count} POSTs for {SERVED} requests: {:#?}\n{}",
            receiver.receipts(),
            node.log()
        );
        if count == SERVED {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the receiver was sent {count} of {SERVED} request lines in {HEARD:?}\n{}",
            node.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(SETTLE);
    let receipts = receiver.receipts();
    assert_eq!(
        receipts.len(),
        SERVED,
        "no request line is delivered twice: {receipts:#?}"
    );

    let mut keys = Vec::new();
    let mut prefixes = Vec::new();
    for (head, body) in &receipts {
        assert!(head.starts_with("POST /in HTTP/1.1\r\n"), "{head}");
        assert!(
            head_field(head, "content-type").is_some_and(|v| v.starts_with("application/json")),
            "a request line is posted as JSON: {head}"
        );
        assert_eq!(
            head_field(head, "authorization"),
            Some(WEBHOOK_CREDENTIAL),
            "every POST carries the operator's auth_header: {head}"
        );
        let key = head_field(head, "idempotency-key")
            .unwrap_or_else(|| panic!("every POST carries an Idempotency-Key: {head}"));
        let parts: Vec<&str> = key.split('-').collect();
        assert!(
            parts.len() == 3
                && lower_hex(parts[0], 32)
                && lower_hex(parts[1], 16)
                && !parts[2].is_empty()
                && parts[2].bytes().all(|b| b.is_ascii_digit()),
            "the Idempotency-Key is <32 hex>-<16 hex>-<line>: {key}"
        );
        prefixes.push(parts[0].to_owned());
        keys.push(key.to_owned());
        assert!(
            !body.contains(&b'\n'),
            "one POST carries one request line: {}",
            String::from_utf8_lossy(body)
        );
    }
    prefixes.dedup();
    assert_eq!(
        prefixes.len(),
        1,
        "one key prefix for the instance: {keys:?}"
    );
    let mut distinct = keys.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        keys.len(),
        "each line has its own Idempotency-Key: {keys:?}"
    );
    let delivered: Vec<String> = receipts
        .iter()
        .map(|(_, body)| correlation_id(body))
        .collect();
    assert_eq!(
        delivered, answered,
        "the receiver holds one line per served request, in the order served \
         (correlation_id = the answer's x-request-id)"
    );
}

/// The wall clock now, in Unix nanoseconds (the OTLP span time base).
fn unix_nanos() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_nanos(),
    )
    .expect("Unix nanoseconds fit u64")
}

/// PLG-WEB-otlp ("Ship spans to your OpenTelemetry collector"), through the real binary and the
/// dropped-in OTLP image: five requests served one after another, each inside its own window of the
/// wall clock, ship exactly five `forward` spans to the collector (nothing more arrives after them),
/// each with its own span identity and `request_id`, and by start time the k-th span opened inside
/// the k-th request's window: one span per request, in the order served.
#[test]
fn each_served_request_ships_exactly_one_forward_span_in_the_order_served() {
    /// The clock slack allowed at each end of a request's window.
    const SLACK: u64 = 50_000_000;
    /// The pause between requests, wider than both slacks, so no two windows overlap.
    const GAP: Duration = Duration::from_millis(250);
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let (collector, seen) = common::otlp::collector();
    let node = otlp_node("otlp-exact", &upstream, collector, "");
    let token = key(&node, "otlp-exact");
    let mut windows = Vec::new();
    for _ in 0..SERVED {
        let opened = unix_nanos();
        let answered = post_json(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
        let closed = unix_nanos();
        assert_eq!(answered.status, 200, "served: {}", answered.text());
        windows.push((opened, closed));
        std::thread::sleep(GAP);
    }
    wait_heard(&seen, &node, "five `forward` spans", |spans| {
        forwards(spans).len() >= SERVED
    });
    std::thread::sleep(SETTLE);
    let spans = heard(&seen);
    let mut records = forwards(&spans);
    assert_eq!(
        records.len(),
        SERVED,
        "exactly one `forward` span per served request, none dropped or duplicated: {records:?}"
    );
    let mut identities: Vec<&[u8]> = records.iter().map(|s| s.span_id.as_slice()).collect();
    identities.sort();
    identities.dedup();
    assert_eq!(identities.len(), SERVED, "each span its own identity");
    let mut request_ids: Vec<String> = records
        .iter()
        .map(|s| {
            attribute(s, "busbar.request_id")
                .unwrap_or_else(|| panic!("each span carries its unit's request_id: {s:?}"))
        })
        .collect();
    request_ids.sort();
    request_ids.dedup();
    assert_eq!(request_ids.len(), SERVED, "each span its own request_id");
    records.sort_by_key(|s| s.start_time_unix_nano);
    for (span, (opened, closed)) in records.iter().zip(&windows) {
        assert!(
            span.start_time_unix_nano + SLACK >= *opened
                && span.start_time_unix_nano <= *closed + SLACK,
            "the span opened in its request's window [{opened}, {closed}]: {span:?}\nwindows {windows:?}"
        );
    }
    assert_eq!(upstream.posts("chat/completions"), SERVED);
}

/// The samples of the counter family `family` in a Prometheus text exposition: each series'
/// label set (empty for none) and its value.
fn counter_series(exposition: &str, family: &str) -> std::collections::BTreeMap<String, f64> {
    exposition
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let rest = line.strip_prefix(family)?;
            let (labels, after) = if rest.starts_with('{') {
                let close = rest.rfind('}')?;
                (&rest[..=close], &rest[close + 1..])
            } else if rest.starts_with(' ') {
                ("", rest)
            } else {
                return None;
            };
            let value: f64 = after.split_whitespace().next()?.parse().ok()?;
            Some((labels.to_owned(), value))
        })
        .collect()
}

/// The plane request counter the scrape serves for every served request.
const PLANE_REQUESTS: &str = "busbar_plane_requests_total";

/// PLG-WEB-prometheus ("Scrape /metrics, bounded cardinality"), through the real binary and the
/// dropped-in prometheus image: after five served requests the operator's `/metrics` scrape counts
/// exactly five more plane requests than before them (no request dropped from the count, none
/// counted twice, and it stays five), all five in ONE series: the same requests add no series of
/// their own.
#[test]
fn the_scraped_request_counter_moves_by_exactly_the_requests_served_in_one_series() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = prometheus_node("metrics-count", &upstream);
    let token = key(&node, "metrics-count");
    let counted = || {
        let reply = settled(&node, "/metrics");
        assert_eq!(reply.status, 200, "admin GET /metrics: {}", reply.text());
        counter_series(&reply.text(), PLANE_REQUESTS)
    };
    let before = counted();
    serve_each(&node, &token);
    let moved = |now: &std::collections::BTreeMap<String, f64>| {
        now.iter()
            .map(|(series, value)| {
                (
                    series.clone(),
                    value - before.get(series).copied().unwrap_or(0.0),
                )
            })
            .filter(|(_, delta)| delta.abs() > 0.5)
            .collect::<Vec<(String, f64)>>()
    };
    let total = |moved: &[(String, f64)]| moved.iter().map(|(_, delta)| delta).sum::<f64>();
    let deadline = Instant::now() + HEARD;
    loop {
        let now = moved(&counted());
        let sum = total(now.as_slice());
        assert!(
            sum < SERVED as f64 + 0.5,
            "{PLANE_REQUESTS} moved by {sum} for {SERVED} requests: {now:?}"
        );
        if sum > SERVED as f64 - 0.5 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{PLANE_REQUESTS} moved by {sum} of {SERVED} in {HEARD:?}: {now:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(SETTLE);
    let now = moved(&counted());
    assert!(
        (total(now.as_slice()) - SERVED as f64).abs() < 0.5,
        "{PLANE_REQUESTS} stays at {SERVED} more than before: {now:?}"
    );
    assert_eq!(
        now.len(),
        1,
        "the {SERVED} requests are counted in one series (bounded cardinality): {now:?}"
    );
}
