// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-SPEC-TRUTH (CONSOLE-API-GAPS #2): what the served admin listener answers is what its
//! served `openapi.json` declares, so a client generated from the document reads every answer.
//! Over the actual root (the native admin serving fixture, a plane configured), each answer is
//! held to the document: the operation exists, its status is documented, its media type is
//! declared, its body validates against the declared schema, and no member of a declared object
//! shape is served undeclared.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueMutTrait as _};
use busbar_contract::json::{JsonValueTrait as _, Value};

const CHILD: &str = "BUSBAR_ADMIN_SERVED_MATCHES_SCHEMA";
const WITNESS: &str = "served admin answers match their schemas completed";
/// The operator credential every request presents.
const TOKEN: &str = "spec-truth-admin-token-6d1f";
const PREFIX: &str = busbar_core_admin::v1::contract::ADMIN_PREFIX;
const STATUSES: &str =
    include_str!("../../../../busbar-core-admin/tests/fixtures/openapi_operation_statuses_key.txt")
        .trim_ascii();
/// A plane as an admitted image's describe states it: its key, its one root term, one scope kind.
const PROBE_PLANE: &str = "spec-truth-probe";
const PROBE_TERM: &str = "spec_truth";
const PROBE_KIND: &str = "spec_truth_item";
/// The probe plane's kind id: its key folded to `[a-z][a-z0-9_]{0,31}`.
const PROBE_KIND_ID: &str = "spec_truth_probe";

/// One served answer, as the wire carried it.
struct Answer {
    status: u16,
    media: String,
    bytes: Vec<u8>,
}

impl Answer {
    fn body(&self) -> Value {
        json::parse_value(&self.bytes).unwrap_or_default()
    }
}

struct Served {
    addr: std::net::SocketAddr,
    handle: tokio::task::JoinHandle<()>,
    client: reqwest::Client,
    _kept: crate::distribution::rig::native_admin::Kept,
}

impl Served {
    async fn call(
        &self,
        method: &str,
        path: &str,
        accept: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        let mut request = self
            .client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).expect("an HTTP method"),
                format!("http://{}{path}", self.addr),
            )
            .header("authorization", format!("Bearer {TOKEN}"));
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(json::to_vec(body).expect("a request body encodes"));
        }
        let response = request.send().await.expect("the served root answers");
        let status = response.status().as_u16();
        let media = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let bytes = response
            .bytes()
            .await
            .expect("the answer's body reads")
            .to_vec();
        Answer {
            status,
            media,
            bytes,
        }
    }

    fn finish(self) {
        self.handle.abort();
    }
}

/// The probe plane, and every plane of the process, configured on the serving App.
fn configure_every_plane(app: &mut busbar_kernel::state::App) {
    use busbar_kernel::plane_driver::registry;
    // The first installation stands: a start stage that already installed its images keeps them.
    let probe = registry::described_plane(&registry::DescribedPlane {
        instance: PROBE_PLANE,
        section: PROBE_TERM,
        kinds: &[PROBE_KIND],
        price_optional: &[],
        classes: &[],
        legacy: false,
        required_sections: &[],
        record_attributes: &[],
        protocols: &[],
        metric_labels: &[],
        member_paths: &[],
        set_paths: &[],
        want_keys: &[],
    });
    registry::install_described_planes(vec![probe]).expect("the probe plane is no fallback");
    let sections = app.plane_sections.get_or_insert_with(Default::default);
    for decl in registry::plane_decls() {
        sections.insert(decl.config_section);
    }
}

/// Compose the real root over the actual Store, every plane configured, and serve it.
async fn serve() -> Served {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("served-matches-schema");
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([0x42u8; 32])).expect("write the signing input");
    std::fs::write(&operator_token, TOKEN).expect("write the operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": {
            "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key }
        },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {},
        "groups": { "team": { "limits": [] } },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .edit(configure_every_plane),
    )
    .await;
    let (addr, handle, kept) = prepared.serve(app).await.into_parts();
    Served {
        addr,
        handle,
        client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .expect("the bounded client builds"),
        _kept: kept,
    }
}

/// A JSON-pointer token.
fn token(text: &str) -> String {
    text.replace('~', "~0").replace('/', "~1")
}

/// The admin document uses the whole JSON Schema language (`format`, `$ref` into components): the test-only
/// full validator, not the shipped in-house subset, which refuses such a document by design.
fn compile(schema: &Value) -> Result<busbar_plugin_test::full_schema::SchemaCheck, String> {
    let bytes = json::to_vec(schema).map_err(|e| e.to_string())?;
    busbar_plugin_test::full_schema::SchemaCheck::new(&bytes)
}

/// `schema` with its `$ref`s followed to the component they name.
fn resolved<'d>(doc: &'d Value, mut schema: &'d Value) -> &'d Value {
    for _ in 0..16 {
        let Some(name) = schema["$ref"]
            .as_str()
            .and_then(|r| r.strip_prefix("#/components/schemas/"))
        else {
            break;
        };
        schema = &doc["components"]["schemas"][name];
    }
    schema
}

/// `schema` and every branch of its unions, `$ref`s followed.
fn shapes<'d>(doc: &'d Value, schema: &'d Value, out: &mut Vec<&'d Value>, depth: usize) {
    let schema = resolved(doc, schema);
    if depth > 16 {
        return;
    }
    out.push(schema);
    for union in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema[union].as_array() {
            for branch in branches.iter() {
                shapes(doc, branch, out, depth + 1);
            }
        }
    }
}

fn pattern_matches(pattern: &str, name: &str) -> bool {
    let Ok(check) = compile(&json::json!({"type": "string", "pattern": pattern})) else {
        return false;
    };
    json::to_vec(&Value::from(name)).is_ok_and(|bytes| check.is_valid(&bytes))
}

/// Every member `value` serves that the declared shapes `schema` describes nowhere. An object
/// shape that declares no `properties` is opaque; one with `additionalProperties` other than
/// `false` declares its other members.
fn undeclared<'d>(
    doc: &'d Value,
    schema: &'d Value,
    value: &Value,
    at: &str,
    out: &mut Vec<String>,
) {
    let mut all = Vec::new();
    shapes(doc, schema, &mut all, 0);
    if let Some(members) = value.as_object() {
        let declares = all.iter().any(|s| s["properties"].is_object());
        let open: Vec<&Value> = all
            .iter()
            .filter(|s| {
                s.get("additionalProperties")
                    .is_some_and(|a| a != &Value::from(false))
            })
            .map(|s| &s["additionalProperties"])
            .collect();
        for (name, member) in members.iter() {
            let here = format!("{at}/{}", token(name));
            if let Some(declared) = all
                .iter()
                .map(|s| &s["properties"][name])
                .find(|p| p.is_object())
            {
                undeclared(doc, declared, member, &here, out);
                continue;
            }
            let patterned = all.iter().find_map(|s| {
                s["patternProperties"].as_object().and_then(|patterns| {
                    patterns
                        .iter()
                        .find(|(pattern, _)| pattern_matches(pattern, name))
                        .map(|(_, schema)| schema)
                })
            });
            if let Some(declared) = patterned {
                undeclared(doc, declared, member, &here, out);
            } else if let Some(extra) = open.iter().find(|a| a.is_object()) {
                undeclared(doc, extra, member, &here, out);
            } else if declares && open.is_empty() {
                out.push(format!("{here}: served but not declared"));
            }
        }
    } else if let Some(items) = value.as_array() {
        if let Some(declared) = all.iter().map(|s| &s["items"]).find(|i| i.is_object()) {
            for (index, item) in items.iter().enumerate() {
                undeclared(doc, declared, item, &format!("{at}/{index}"), out);
            }
        }
    }
}

/// Hold one answer to the document: `template` is the document's path key.
fn judge(doc: &Value, method: &str, template: &str, answer: &Answer, failures: &mut Vec<String>) {
    let label = format!("{method} {template} {}", answer.status);
    let key = method.to_ascii_lowercase();
    let op = &doc["paths"][template][key.as_str()];
    if !op.is_object() {
        failures.push(format!("{label}: served, but no operation of the document"));
        return;
    }
    let status = answer.status.to_string();
    let status = if op[STATUSES][status.as_str()].is_object() {
        status
    } else if op[STATUSES]["default"].is_object() && answer.status >= 400 {
        "default".to_owned()
    } else {
        failures.push(format!("{label}: the status is not documented"));
        return;
    };
    let response = &op[STATUSES][status.as_str()];
    if answer.bytes.is_empty() && !response["content"].is_object() {
        return;
    }
    let declared = &response["content"][answer.media.as_str()]["schema"];
    if !declared.is_object() {
        failures.push(format!(
            "{label}: served `{}`, a media type the document does not declare",
            answer.media
        ));
        return;
    }
    let value = if answer.media.ends_with("json") {
        match json::parse_value(&answer.bytes) {
            Ok(value) => value,
            Err(_) => {
                failures.push(format!("{label}: the body is not JSON"));
                return;
            }
        }
    } else {
        Value::from(String::from_utf8_lossy(&answer.bytes).as_ref())
    };
    let root = json::json!({
        "components": {"schemas": doc["components"]["schemas"].clone()},
        "allOf": [declared.clone()],
    });
    match compile(&root) {
        Ok(check) => {
            let bytes = json::to_vec(&value).expect("the served body re-encodes");
            if let Err(why) = check.validate(&bytes) {
                failures.push(format!("{label}: the body does not validate: {why}"));
            }
        }
        Err(why) => failures.push(format!(
            "{label}: the declared schema does not compile: {why}"
        )),
    }
    let mut members = Vec::new();
    undeclared(doc, declared, &value, "", &mut members);
    for member in members {
        failures.push(format!("{label}: {member}"));
    }
}

#[tokio::test]
async fn served_admin_answers_match_their_declared_schemas() {
    isolated!(CHILD, WITNESS);
    let s = serve().await;
    let document = s
        .call("GET", &format!("{PREFIX}/openapi.json"), None, None)
        .await;
    assert_eq!(document.status, 200, "the served document answers");
    let doc = document.body();
    assert_eq!(doc["openapi"], "3.1.0", "the served document parses");
    let mut failures: Vec<String> = Vec::new();
    let admin = |rel: &str| format!("{PREFIX}{rel}");

    // The admin reads, each against its documented answer.
    for (rel, template) in [
        ("/info", "/info"),
        ("/kinds", "/kinds"),
        ("/kinds/core/instances", "/kinds/{kind}/instances"),
        (
            "/kinds/core/instances/process",
            "/kinds/{kind}/instances/{id}",
        ),
        ("/whoami", "/whoami"),
        ("/usage", "/usage"),
        ("/groups", "/groups"),
        ("/hooks", "/hooks"),
        ("/audit", "/audit"),
        ("/config/versions", "/config/versions"),
    ] {
        let answer = s.call("GET", &admin(rel), None, None).await;
        judge(&doc, "GET", &admin(template), &answer, &mut failures);
    }

    // A plane kind: its row, its instances, its describe.
    let planes = s
        .call("GET", &admin("/kinds?category=plane"), None, None)
        .await;
    judge(&doc, "GET", &admin("/kinds"), &planes, &mut failures);
    let rows: Vec<Value> = planes.body()["items"]
        .as_array()
        .map(|rows| rows.iter().cloned().collect())
        .unwrap_or_default();
    let row = rows
        .iter()
        .find(|row| row["kind"].as_str() == Some(PROBE_KIND_ID))
        .or_else(|| rows.first())
        .cloned()
        .unwrap_or_else(|| panic!("a configured plane is a served kind: {rows:?}"));
    let kind = row["kind"]
        .as_str()
        .expect("a kind row names its kind")
        .to_owned();
    let instances = s
        .call(
            "GET",
            &admin(&format!("/kinds/{kind}/instances")),
            None,
            None,
        )
        .await;
    judge(
        &doc,
        "GET",
        &admin("/kinds/{kind}/instances"),
        &instances,
        &mut failures,
    );
    let first = instances.body()["items"]
        .as_array()
        .and_then(|rows| rows.iter().next().cloned())
        .unwrap_or_default();
    if let Some(id) = first["id"].as_str() {
        let describe = s
            .call(
                "GET",
                &admin(&format!("/kinds/{kind}/instances/{id}")),
                None,
                None,
            )
            .await;
        judge(
            &doc,
            "GET",
            &admin("/kinds/{kind}/instances/{id}"),
            &describe,
            &mut failures,
        );
    } else {
        failures.push(format!("the plane kind {kind} serves no instance"));
    }

    // A key minted with the plane's grant, then read back and rotated.
    let field = row["grant_field"].as_str().map_or_else(
        || {
            format!(
                "allowed_{}",
                row["root_term"].as_str().unwrap_or(PROBE_TERM)
            )
        },
        str::to_owned,
    );
    let mut mint = json::json!({"name": "spec-truth"});
    if let Some(body) = mint.as_object_mut() {
        body.insert(&field, json::json!(["*"]));
    }
    let minted = s.call("POST", &admin("/keys"), None, Some(&mint)).await;
    judge(&doc, "POST", &admin("/keys"), &minted, &mut failures);
    let id = minted.body()["id"].as_str().map(str::to_owned);
    match id {
        Some(id) => {
            let read = s
                .call("GET", &admin(&format!("/keys/{id}")), None, None)
                .await;
            judge(&doc, "GET", &admin("/keys/{id}"), &read, &mut failures);
            assert_eq!(
                read.body()[field.as_str()],
                json::json!(["*"]),
                "the key reads back the plane grant it was minted with"
            );
            let rotated = s
                .call("POST", &admin(&format!("/keys/{id}/rotate")), None, None)
                .await;
            judge(
                &doc,
                "POST",
                &admin("/keys/{id}/rotate"),
                &rotated,
                &mut failures,
            );
        }
        None => failures.push(format!(
            "POST /keys with `{field}` minted nothing: {} {}",
            minted.status,
            String::from_utf8_lossy(&minted.bytes)
        )),
    }
    let keys = s.call("GET", &admin("/keys"), None, None).await;
    judge(&doc, "GET", &admin("/keys"), &keys, &mut failures);

    // The listener's probes and its metrics, in each representation.
    for probe in ["/healthz", "/livez", "/readyz"] {
        let answer = s.call("GET", probe, None, None).await;
        judge(&doc, "GET", probe, &answer, &mut failures);
    }
    for path in ["/metrics", "/metrics/hooks"] {
        for accept in [
            None,
            Some("application/json"),
            Some("application/openmetrics-text"),
        ] {
            let answer = s.call("GET", path, accept, None).await;
            judge(&doc, "GET", path, &answer, &mut failures);
        }
    }

    s.finish();
    assert!(
        failures.is_empty(),
        "{} served answer(s) disagree with the served document:\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
    println!("{WITNESS}");
}
