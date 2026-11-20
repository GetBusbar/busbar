// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EXPORT IMAGES, DRIVEN THROUGH THE SHIPPED BINARY (OWED-095 batch P095-43: PROOF-093 E:40-43,
//! E:45, E:49, G:176, G:186). The four former built-in exporters are separately installed plugins
//! in 1.6.0 (owner: "No, separate plugins"); the default distribution links none of them. Each test
//! here boots the real binary with the exporter's native MIN-3 image dropped in, signed and staged
//! from the variable a runner names it by (`scripts/test-libs.sh`: `export-otlp`,
//! `export-prometheus`, `export-webhook`). An unset variable is a failure naming it: never a skip.
//!
//! The 1.5.5 tests these replace ran each sink "through either door" (a linked row and a dropped-in
//! one). 1.6.0 has one arrival: a dropped-in image is served exactly as a compiled-in one would be
//! (drop-in = compiled-in, ARCH D.3), so each claim is made once, on the native image.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;
mod e2e_support;

use busbar_contract::json::json;
use e2e_support::{bearer, chat_answer, post_json, send, Deployment, Node, Reply, Scripted};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as AnyValue;
use opentelemetry_proto::tonic::trace::v1::Span;
use prost::Message as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The variables a runner names the dropped-in export images by (`scripts/test-libs.sh` rows).
const OTLP_IMAGE: &str = "BUSBAR_TEST_EXPORT_OTLP_CDYLIB";
const PROMETHEUS_IMAGE: &str = "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB";
const WEBHOOK_IMAGE: &str = "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB";

/// How long the collector is waited on: delivery is off the request path, batched.
const HEARD: Duration = Duration::from_secs(30);

/// The image `variable` names. Unset is this test's failure, never a skip: the default
/// distribution links no exporter, so the image is the only way the sink exists.
fn image(variable: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the export image under test (. scripts/test-libs.sh && test_libs); this test never skips")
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
    image(OTLP_IMAGE);
    served(tag, upstream, block)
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
/// bodies the OpenTelemetry project's own types decode and re-encode to the very bytes received,
/// one resource `service.name = busbar`, every span sized and named, every child's parent present
/// in its trace. Neither of 1.5.5's failure lines is logged.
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

    let received = seen.lock().unwrap().clone();
    let mut spans = Vec::new();
    for (head, body) in &received {
        assert!(head.starts_with("post /v1/traces http/1.1\r\n"), "{head}");
        assert!(
            head.contains("\r\ncontent-type: application/x-protobuf"),
            "{head}"
        );
        let request = ExportTraceServiceRequest::decode(&body[..]).expect("an OTLP request");
        assert_eq!(
            request.encode_to_vec(),
            *body,
            "the canonical OTLP encoding"
        );
        for rs in &request.resource_spans {
            let resource = rs.resource.as_ref().expect("a resource");
            let service = resource
                .attributes
                .iter()
                .find(|kv| kv.key == "service.name")
                .and_then(|kv| kv.value.as_ref()?.value.clone());
            assert_eq!(service, Some(AnyValue::StringValue("busbar".into())));
            for ss in &rs.scope_spans {
                spans.extend(ss.spans.iter().cloned());
            }
        }
    }
    assert!(
        !spans.is_empty(),
        "no span in {} request(s)",
        received.len()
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
    let node = otlp_node(
        "otlp-span-names",
        &upstream,
        collector,
        "  span-pool:\n    members:\n      - { model: test-model }\n",
    );
    let token = key(&node, "otlp-span-names");
    let authorization = bearer(&token);
    let rows = rows();
    for row in &rows {
        let mut headers = vec![
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
        ];
        headers.extend(row.head.iter().copied());
        // Any answer: the request path's spans open and close whatever the upstream makes of it.
        let _ = send(node.data, "POST", row.path, &headers, row.body.as_bytes());
    }
    let mut entries: Vec<&str> = rows.iter().filter_map(|r| r.entry).collect();
    entries.sort_unstable();
    entries.dedup();
    assert!(!entries.is_empty(), "the fixture names an entry span");
    let named = |name: &str| rows.iter().filter(|r| r.entry == Some(name)).count();
    let with_ingress = rows.iter().filter(|r| r.ingress.is_some()).count();
    let spans = wait_heard(&seen, &node, "every row's spans", |spans| {
        entries
            .iter()
            .all(|e| spans.iter().filter(|s| s.name == *e).count() >= named(e))
            && forwards(spans).len() >= with_ingress
    });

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
    identities.sort_unstable();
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

/// A process the test started itself (a 1.5.5-shaped deployment the e2e harness does not write),
/// stopped when the test ends.
struct Reap(Child, PathBuf);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if std::thread::panicking() {
            eprintln!(
                "--- the node's log:\n{}",
                std::fs::read_to_string(&self.1).unwrap_or_default()
            );
        }
    }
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
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: \"127.0.0.1:{data}\"\nstore: {{module: memory}}\nplugins: {}\n\
             providers:\n  mock:\n    api_key: {{ env: MOCK_KEY }}\nmodels:\n  test-model:\n    \
             provider: mock\nauth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ allowed_pools: [\"*\"] }}\n{extra}",
            common::plugins::trusted_config_document(&dir.join("plugins"))
        ),
    )
    .expect("write config.yaml");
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

const OTLP_URL: &str = "BUSBAR_T_OTLP_URL";
const HOOK_URL: &str = "BUSBAR_T_HOOK_URL";
const HOOK_TOKEN: &str = "BUSBAR_T_HOOK_TOKEN";

/// The refusal a secret reference meets in a field its plugin did not declare reference-capable.
const UNDECLARED: &str = "did not declare it as a secret";

/// E:45. A 1.5.5 config whose export sinks read secrets from the environment (the OTLP `url`, the
/// webhook's `url` and `auth_header.value`, each `{ env: … }` as 1.5.5 wrote them) validates, boots
/// and serves, and the collector the environment named hears the spans. The 1.6.0 additions an
/// operator makes are the explicit anonymous chain (BUSBAR-8014: 1.5.5 ran a config with no `auth:`
/// as an open relay) and the reasoned plaintext acceptance on the loopback collector (BUSBAR-3160).
#[test]
fn a_1_5_5_config_reading_export_secrets_from_the_environment_boots_and_serves() {
    let dir = scratch("env-secrets");
    stage(&dir, "export", OTLP_IMAGE);
    stage(&dir, "export", WEBHOOK_IMAGE);
    let data = common::boot::free_port();
    let (collector, seen) = common::otlp::collector();
    write_1_5_5(
        &dir,
        data,
        &format!(
            "export:\n  trace:\n    module: otlp\n    settings:\n      url: {{ env: {OTLP_URL} }}\n    \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test collector\" }}\n  \
             hook:\n    module: request-log-webhook\n    settings:\n      url: {{ env: {HOOK_URL} }}\n      \
             auth_header: {{ name: Authorization, value: {{ env: {HOOK_TOKEN} }} }}\n"
        ),
    );
    let with_env = |mut command: Command| {
        command
            .env(OTLP_URL, format!("http://127.0.0.1:{collector}/v1/traces"))
            .env(HOOK_URL, "https://siem.example/in")
            .env(HOOK_TOKEN, "Bearer upgrade-token");
        command
    };
    let out = with_env(busbar(&dir))
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let text = said(&out);
    assert!(
        !text.contains(UNDECLARED),
        "a 1.5.5 `{{env: …}}` export field is refused as undeclared:\n{text}"
    );
    assert!(
        out.status.success(),
        "--validate refuses the 1.5.5 config ({}):\n{text}",
        out.status
    );

    let log_path = dir.join("node.log");
    let log = std::fs::File::create(&log_path).expect("the node's log");
    let mut command = with_env(busbar(&dir));
    command
        .stdout(log.try_clone().expect("the node's log, twice"))
        .stderr(log);
    let mut child = Reap(command.spawn().expect("spawn busbar"), log_path.clone());
    let read_log = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !common::boot::healthz_answers(data) {
        if let Some(status) = child.0.try_wait().expect("try_wait") {
            panic!("busbar exited ({status}) before serving a 1.5.5 config");
        }
        assert!(Instant::now() < deadline, "busbar never served");
        std::thread::sleep(Duration::from_millis(50));
    }
    let body =
        br#"{"model":"test-model","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#;
    for _ in 0..3 {
        let _ = send(
            data,
            "POST",
            "/v1/messages",
            &[("Content-Type", "application/json")],
            body,
        );
    }
    let deadline = Instant::now() + HEARD;
    while heard(&seen).is_empty() {
        assert!(
            Instant::now() < deadline,
            "the collector the environment named received no span in {HEARD:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        child.0.try_wait().expect("try_wait").is_none(),
        "busbar stopped"
    );
    let log = read_log();
    assert!(
        !log.contains(UNDECLARED),
        "the boot refused an `{{env: …}}` export field:\n{log}"
    );
    assert!(
        !log.contains("upgrade-token"),
        "the webhook's secret never reaches the log"
    );
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The prometheus sink as an operator configures it (operations.md: the data listener's `/metrics`
/// exists only when a Prometheus export is configured).
const SCRAPE_SINK: &str = "  metrics: { module: prometheus, settings: { buffer_seconds: 60 } }\n";

/// The exposition content type of both scrape paths.
const EXPOSITION: &str = "text/plain; version=0.0.4";

/// A node with the prometheus image dropped in as the release's own (only a first-party image is
/// granted the host recorder `/metrics` renders) and the scrape sink configured.
fn prometheus_node(tag: &str, upstream: &Scripted) -> Node {
    image(PROMETHEUS_IMAGE);
    served(tag, upstream, "")
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(&format!("export:\n{SCRAPE_SINK}"))
        .boot()
}

fn scrape(node: &Node, path: &str, token: &str) -> Reply {
    let authorization = bearer(token);
    send(
        node.data,
        "GET",
        path,
        &[("Authorization", authorization.as_str())],
        &[],
    )
}

/// The scrape of `path` once the sink's registry has its first snapshot (until then it is 503).
fn settled(node: &Node, path: &str, token: &str) -> Reply {
    let deadline = Instant::now() + e2e_support::WAIT;
    loop {
        let reply = scrape(node, path, token);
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

fn kind_rank(kind: &str) -> u8 {
    match kind {
        "counter" => 0,
        "gauge" => 1,
        "histogram" | "summary" => 2,
        _ => 3,
    }
}

/// E:49. A `/metrics` scrape renders every counter before every gauge before every distribution
/// (v1.5.5's own render pass order), after a served request has produced families of each.
#[test]
fn every_counter_precedes_every_gauge_precedes_every_distribution() {
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let node = prometheus_node("metrics-kind-order", &upstream);
    let token = key(&node, "metrics-kind-order");
    let answered = post_json(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
    assert_eq!(answered.status, 200, "served: {}", answered.text());

    let deadline = Instant::now() + e2e_support::WAIT;
    let kinds = loop {
        let reply = settled(&node, "/metrics", &token);
        assert_eq!(reply.status, 200, "the scrape is served: {}", reply.text());
        let body = reply.text();
        let kinds: Vec<(String, String)> = body
            .lines()
            .filter_map(|l| l.strip_prefix("# TYPE "))
            .filter_map(|rest| rest.split_once(' '))
            .map(|(name, kind)| (name.to_owned(), kind.to_owned()))
            .collect();
        let counter = kinds.iter().any(|(_, k)| k == "counter");
        let distribution = kinds
            .iter()
            .any(|(_, k)| k == "histogram" || k == "summary");
        if counter && distribution {
            break kinds;
        }
        assert!(
            Instant::now() < deadline,
            "the exposition never carried both a counter and a distribution (the order would be \
             vacuous):\n{body}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let ranks: Vec<u8> = kinds.iter().map(|(_, k)| kind_rank(k)).collect();
    let mut sorted = ranks.clone();
    sorted.sort_unstable();
    assert_eq!(
        ranks, sorted,
        "every counter precedes every gauge, which precedes every histogram/summary; families in \
         scrape order: {kinds:?}"
    );
}

/// G:176. A reload that removes the scrape sink keeps `/metrics/hooks` and drops `/metrics`, as
/// 1.5.5 did; a reload that names a scrape sink again serves `/metrics` again. The export is the
/// dropped-in prometheus image.
#[test]
fn a_reload_that_removes_the_scrape_sink_keeps_metrics_hooks_and_drops_metrics_as_1_5_5_did() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = prometheus_node("metrics-reload", &upstream);
    let token = key(&node, "metrics-reload");
    let exposition = |reply: &Reply, path: &str| {
        assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
        assert!(
            reply
                .header("content-type")
                .is_some_and(|value| value.starts_with(EXPOSITION)),
            "GET {path} is the exposition: {:?}",
            reply.header("content-type")
        );
    };
    exposition(&settled(&node, "/metrics", &token), "/metrics");
    exposition(&settled(&node, "/metrics/hooks", &token), "/metrics/hooks");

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
    let metrics = scrape(&node, "/metrics", &token);
    assert_eq!(
        metrics.status,
        404,
        "/metrics followed the configuration in 1.5.5: removed, it is not found: {}",
        metrics.text()
    );
    exposition(&scrape(&node, "/metrics/hooks", &token), "/metrics/hooks");

    std::fs::write(
        node.config_path(),
        config.replace(
            "  metrics: { module: prometheus",
            "  metrics2: { module: prometheus",
        ),
    )
    .expect("write the config naming a scrape sink again");
    reload("that names a scrape sink again");
    let metrics = settled(&node, "/metrics", &token);
    exposition(&metrics, "/metrics");
    assert!(metrics.text().contains("# TYPE "), "{}", metrics.text());
}

/// G:186. `--validate` lists the request-log-webhook export image's settings refusals
/// (`max_inflight_deliveries`, `delivery_timeout_secs`) among the limits' refusals in 1.5.5's order:
/// the limits' own checks and the sink's interleave as 1.5.5 judged them, one line each.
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
        ("export.hook", Some("max_inflight_deliveries")),
        ("limits.max_honored_retry_after_secs", None),
        ("export.hook", Some("delivery_timeout_secs")),
    ];
    assert_eq!(
        refusal.len(),
        order.len(),
        "one line per refusal, the four 1.5.5 gave: {refusal:#?}\n{}",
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
