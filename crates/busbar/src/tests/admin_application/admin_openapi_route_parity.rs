// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn test_admin_v1_openapi_paths_all_resolve() {
    const CHILD: &str = "BUSBAR_ADMIN_OPENAPI_F1310C32";
    const WITNESS: &str = "actual hook case test_admin_v1_openapi_paths_all_resolve completed";
    if std::env::var_os(CHILD).is_none() {
        // The bounded child budget must grow with the complete document, not stop a
        // progressing census over the actual Store halfway.
        let document = json::parse_value(
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json")).as_bytes(),
        )
        .expect("the committed administrative document parses");
        let path_count = document["paths"].as_object().expect("document paths").len();
        let budget = std::time::Duration::from_secs(30 + 5 * path_count as u64);
        crate::distribution::rig::run_isolated(
            CHILD,
            WITNESS,
            crate::distribution::rig::Isolation {
                thread: "the test runner names its exact test thread",
                spawn: "start the isolated actual-root case",
                timeout: budget,
                failed: "the actual-root child failed",
                timed_out: "the actual-root child timed out",
            },
        );
        return;
    }
    // Test-only diagnostic: the listener and the admin unit state on their own log why a request
    // was closed with no answer (`no output authority`, a panicked unit task); show it on stderr.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .try_init();
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let store_library = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let manifest =
        crate::root::test_plugins::native_manifest("store", &store_library, "third-party");
    let directory = plugins::scratch("test_admin_v1_openapi_paths_all_resolve-actual-store");
    let archive = plugins::signed(
        &plugins::key(0x33),
        manifest,
        &std::fs::read(store_library).expect("the actual Store artifact reads"),
    );
    let archive_sha256 = busbar_contract::redacted::sha256_hex(&archive);
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let mut plugin_config = busbar_kernel::config::PluginsCfg {
        enabled: true,
        dir: directory.to_string_lossy().into_owned(),
        fetch: vec![json::from_value(&json::json!({
            "url": "https://plugins.example/store.tar.gz", "sha256": archive_sha256
        }))
        .expect("the exact signed archive has a normal fetch pin")],
        ..Default::default()
    };
    plugin_config
        .trust
        .publishers
        .push(busbar_kernel::config::PluginPublisher {
            name: "third-party".into(),
            plugins: vec![module.clone()],
            keys: vec![busbar_kernel::config::PluginPublisherKey {
                public_key: hex::encode(plugins::key(0x33).verifying_key().as_bytes()),
                revoked: false,
            }],
        });
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    // `keys` beside the operator: the census probes through full-scope admin keys the operator
    // mints, each its own principal with its own mutation budgets (docs/admin-api.md: the static
    // operator token is one shared principal, and its 10/min config budget cannot hold the census).
    let mut document = serde_json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator, "keys"], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = serde_json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    // The plane sections are the ones the real binary admits in dist/default's inbound table
    // test: one shared fixture, read and not edited. A nonfallback plane declaration with no
    // section there fails the census below.
    let planes: serde_json::Map<String, serde_json::Value> = busbar_contract::yaml::from_str(
        &include_str!("../../../../../dist/default/tests/fixtures/law7_plane_sections.yaml")
            .replace("{data_port}", "0")
            .replace("{admin_port}", "0")
            // The fronted agent is an egress destination: its target must name a real port (no
            // request reaches it; port 0 locates no authority to seal its anchors at).
            .replace("{agent_port}", "1"),
    )
    .expect("the shared plane sections fixture parses");
    let mut fixtures: std::collections::BTreeMap<&'static str, serde_json::Value> = planes
        .into_iter()
        .filter_map(|(section, value)| {
            busbar_kernel::plane_driver::registry::plane_decls()
                .iter()
                .find(|declaration| declaration.config_section == section)
                .map(|declaration| (declaration.config_section, value))
        })
        .collect();
    let declarations = busbar_kernel::plane_driver::registry::plane_decls();
    let expected: std::collections::BTreeSet<_> = declarations
        .iter()
        .filter(|declaration| !declaration.fallback)
        .map(|declaration| declaration.config_section)
        .collect();
    let supplied: std::collections::BTreeSet<_> = fixtures
        .keys()
        .copied()
        .filter(|section| {
            !declarations
                .iter()
                .any(|declaration| declaration.fallback && declaration.config_section == *section)
        })
        .collect();
    assert_eq!(
        supplied, expected,
        "actual nonfallback planes require exactly one owned configuration fixture"
    );
    for section in expected {
        document[section] = fixtures
            .remove(section)
            .expect("the exact fixture census was checked");
    }
    // The shared sections' models name these providers. Supply both halves of their
    // configuration, as inbound_table.rs does: the catalog states each plane's dialect,
    // and the deployment supplies its file-backed credential and bearer auth. No data
    // operation is sent by this administrative census.
    let provider_token = directory.join("provider-token");
    std::fs::write(&provider_token, "unused-openapi-census-upstream-credential")
        .expect("write the census upstream credential");
    for provider in ["decide", "nano", "rt"] {
        document["providers"][provider] = serde_json::json!({
            "api_key": { "file": provider_token }, "auth": "bearer"
        });
    }
    let providers = busbar_kernel::config::providers::catalog_from_str(
        "decide:\n  protocol: jev\n  base_url: http://127.0.0.1:1\n\
         nano:\n  protocol: nanojev\n  base_url: http://127.0.0.1:1\n\
         rt:\n  protocol: openai_realtime\n  base_url: http://127.0.0.1:1\n",
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the shared plane fixtures' provider catalog parses");
    // Served on the native admin listener, in the production boot's order, where the operator
    // credential is judged: a plain `axum::serve` of `build_router` has no native admin authority
    // and answers every operator call 401 (FIX-ADMIN-401-FIXTURE). A deployment boots once per
    // process (this child), so the census probes the one served deployment over the actual Store,
    // its overlay and its node journal; every write it sends carries a malformed body or names a
    // resource that does not exist.
    eprintln!("OpenAPI census: booting the actual Store and admin application natively");
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .providers(providers),
    )
    .await;
    let app = served.current();
    for declaration in busbar_kernel::plane_driver::registry::plane_decls() {
        assert!(
            declaration.fallback
                || app
                    .plane_sections
                    .as_ref()
                    .is_some_and(|sections| sections.contains(declaration.config_section)),
            "the actual root must configure every plane for the full route/document census: {}",
            declaration.config_section
        );
    }
    eprintln!("OpenAPI census: shared actual Store and node journal activated");
    let addr = served.addr;
    use std::collections::{BTreeMap, BTreeSet};
    const PREFIX: &str = busbar_core_admin::v1::contract::ADMIN_PREFIX;
    const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
    const OAS_OPERATION_STATUSES: &str = include_str!(
        "../../../../busbar-core-admin/tests/fixtures/openapi_operation_statuses_key.txt"
    )
    .trim_ascii();
    const JSON_ROUTER: &str = include_str!("../../../../busbar-core-admin/src/v1/json/mod.rs");

    let literal = literal_admin_routes(JSON_ROUTER);
    let literal_get_paths: Vec<&str> = literal
        .iter()
        .filter(|(method, _)| method == "GET")
        .map(|(_, path)| path.as_str())
        .collect();
    // A stuck route fails independently of the larger complete-census child budget.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("the bounded census client builds");
    let ask = |addr: std::net::SocketAddr, token: &str, method: &str, path: &str| {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let req = client
            .request(method.clone(), format!("http://{addr}{path}"))
            .header("authorization", format!("Bearer {token}"));

        let req = if method == reqwest::Method::GET {
            req
        } else {
            req.header("content-type", "application/json").body("{")
        };
        let asked = format!("{method} {path}");
        async move {
            // Test-only diagnostic: name the method a closed connection answered.
            let resp = req
                .send()
                .await
                .unwrap_or_else(|e| panic!("{asked}: no complete answer: {e:?}"));
            // A live event stream (audit/stream) has no end: its verdict is the status and
            // content type already received, so the body is not read to completion.
            let is_stream = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("text/event-stream"));
            if is_stream {
                return (resp.status().as_u16(), String::new());
            }
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };

    let (status, body) = ask(addr, "admintok", "GET", &format!("{PREFIX}/openapi.json")).await;
    let doc = json::parse_value(body.as_bytes()).expect("the served openapi.json parses");
    assert_eq!(
        doc["openapi"], "3.1.0",
        "GET openapi.json: {status}: {body}"
    );
    assert_eq!(doc["info"]["title"], "Busbar Admin API");
    let codes = doc["components"]["schemas"]["Error"]["properties"]["error"]["properties"]["code"]
        ["x-busbar-known-values"]
        .as_array()
        .unwrap();
    assert!(codes.iter().any(|c| c == "not_found"));

    let mut documented: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for (path, item) in doc["paths"].as_object().expect("paths") {
        for (key, op) in item.as_object().expect("path item") {
            if key.starts_with("x-") {
                continue;
            }
            let method = key.to_ascii_uppercase();
            assert!(
                METHODS.contains(&method.as_str()),
                "{path} documents `{key}`, which is no admin operation method"
            );
            let statuses = op[OAS_OPERATION_STATUSES]
                .as_object()
                .unwrap_or_else(|| panic!("{method} {path} documents no status"))
                .iter()
                .map(|(status, _)| status.to_owned())
                .collect();
            documented.insert((method, path.to_owned()), statuses);
        }
    }

    for rel in &literal_get_paths {
        assert!(
            documented.contains_key(&("GET".to_string(), format!("{PREFIX}{rel}"))),
            "GET {PREFIX}{rel} is missing from the served document"
        );
    }
    for m in METHODS {
        assert!(
            documented.keys().any(|(dm, _)| dm == m),
            "the served document documents no {m} operation at all"
        );
    }

    let loop_verbs: BTreeSet<&'static str> = busbar_core_admin::verb::NEW_VERBS
        .iter()
        .chain(busbar_core_admin::verb::LEDGER_VERBS)
        .chain(busbar_core_admin::verb::AUDIT_VERBS)
        .filter_map(|v| busbar_core_admin::verb::verb_name(*v))
        .collect();
    let kernel_loop: BTreeSet<(String, String)> = busbar_core_admin::admin_codec::verbs::table()
        .into_iter()
        .filter(|row| loop_verbs.contains(row.verb))
        .map(|row| (row.method.to_string(), row.template.to_string()))
        .collect();
    let documented_operations: BTreeSet<(String, String)> = documented.keys().cloned().collect();
    let expected_skipped: BTreeSet<(String, String)> = documented_operations
        .intersection(&kernel_loop)
        .cloned()
        .collect();
    let expected_probed: BTreeSet<(String, String)> = documented_operations
        .difference(&expected_skipped)
        .cloned()
        .collect();
    let concrete = |path: &str| {
        path.split('/')
            .map(|seg| {
                if seg.starts_with('{') {
                    "resolve-probe"
                } else {
                    seg
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    };
    let paths: BTreeSet<&String> = documented.keys().map(|(_, p)| p).collect();
    let unmatched = format!("{PREFIX}/no-such-admin-route/resolve");
    // The documented probe and scrape paths (`/healthz`, `/metrics`, ...) sit outside the admin
    // surface. A method nothing mounts there is no admin route miss (the admin surface's 404
    // envelope) but the admin listener's unrouted answer (listener_native_unrouted.rs: no data
    // chain on this listener, so every caller receives the one unverified answer). Each path is
    // compared against the control of its own side, so the root side is still held to the exact
    // unrouted answer and a documented root path answering it is still a phantom.
    let unmatched_root = "/no-such-admin-listener-route/resolve".to_owned();
    let unmatched_of = |path: &str| -> String {
        if path.starts_with(PREFIX) {
            unmatched.clone()
        } else {
            unmatched_root.clone()
        }
    };

    // The admin gate spends a principal's mutation budget BEFORE routing, failed attempts and 405s
    // included (docs/admin-api.md: config 10/min, CRUD 60/min, plugin-inspect 30/min, per
    // principal, fixed one-minute windows), and the budgets are fixed, not an operator setting.
    // An over-budget request is answered 429 by the gate, which says nothing of the router, so
    // every request below is planned onto a principal whose budget in its class still holds it,
    // by the gate's own spend rule and classifier. No principal is planned past any budget even
    // if the whole census lands in one window; a 429 below is therefore a census failure.
    let mut plan: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut spent: Vec<std::collections::HashMap<busbar_kernel::ratelimit::MutationClass, u32>> =
        vec![Default::default()];
    {
        let mut assign = |method: &str, path: &str| -> usize {
            if !busbar_kernel::ratelimit::admin_request_spends_budget(&app.port_seats, method, path)
            {
                return 0;
            }
            let class =
                busbar_kernel::ratelimit::classify_admin_mutation(&app.port_seats, method, path);
            assert!(
                class.limit() > 0,
                "{method} {path} spends the {} class, which admits nothing",
                class.label()
            );
            let room = spent
                .iter()
                .position(|used| used.get(&class).copied().unwrap_or(0) < class.limit());
            let at = match room {
                Some(at) => at,
                None => {
                    spent.push(Default::default());
                    spent.len() - 1
                }
            };
            *spent[at].entry(class).or_insert(0) += 1;
            at
        };
        for control in [&unmatched, &unmatched_root] {
            for m in METHODS {
                plan.insert((m.to_string(), control.clone()), assign(m, control));
            }
        }
        for path in &paths {
            for m in METHODS {
                let op = (m.to_string(), (*path).clone());
                if documented.contains_key(&op) && kernel_loop.contains(&op) {
                    continue;
                }
                let at = assign(m, &concrete(path));
                plan.insert(op, at);
            }
        }
    }
    // Each census principal is a full-scope admin key, minted once by the operator (one CRUD
    // mutation of the operator's budget each).
    let mut tokens: Vec<String> = Vec::with_capacity(spent.len());
    for (index, used) in spent.iter().enumerate() {
        let mut counts: Vec<String> = used
            .iter()
            .map(|(class, n)| format!("{}={n}/{}", class.label(), class.limit()))
            .collect();
        counts.sort();
        eprintln!("OpenAPI census principal {index}: {}", counts.join(" "));
        let response = client
            .post(format!("http://{addr}{PREFIX}/keys"))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "name": format!("openapi-census-{index}"),
                    "admin": { "scope": "full" },
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let text = response.text().await.unwrap();
        assert_eq!(
            status, 201,
            "the operator mints census principal {index}: {text}"
        );
        let minted = json::parse_value(text.as_bytes()).expect("the minted key is JSON");
        tokens.push(
            minted["token"]
                .as_str()
                .expect("the mint returns the admin key's credential once")
                .to_owned(),
        );
    }
    let principal_of = |op: &(String, String)| -> usize {
        *plan
            .get(op)
            .unwrap_or_else(|| panic!("the census planned no principal for {op:?}"))
    };

    let mut fallback: BTreeMap<(&str, String), (u16, String)> = BTreeMap::new();
    for control in [&unmatched, &unmatched_root] {
        for m in METHODS {
            let token = &tokens[principal_of(&(m.to_string(), control.clone()))];
            fallback.insert((m, control.clone()), ask(addr, token, m, control).await);
        }
    }
    assert_eq!(
        fallback[&("GET", unmatched.clone())].0,
        404,
        "the unmatched-path control is the router's 404"
    );
    for m in METHODS {
        let (status, body) = &fallback[&(m, unmatched_root.clone())];
        assert!(
            (400..500).contains(status),
            "{m} {unmatched_root}: the admin listener's unrouted control serves nothing: {status} {body}"
        );
    }
    // Diagnostic: the fallback each method answers, so a mismatch below can be read against it.
    for ((m, control), (status, body)) in &fallback {
        eprintln!("OpenAPI census unmatched-path fallback {m} {control}: {status} {body}");
    }

    let mut failures: Vec<String> = Vec::new();

    let mut probed = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    let census_started = std::time::Instant::now();
    for path in paths {
        eprintln!(
            "OpenAPI route batch {path} at {:?}",
            census_started.elapsed()
        );
        for m in METHODS {
            let op = (m.to_string(), path.clone());
            let answer = match documented.get(&op) {
                Some(_) if kernel_loop.contains(&op) => {
                    assert!(
                        skipped.insert(op.clone()),
                        "documented kernel-loop operation skipped twice: {op:?}"
                    );
                    continue;
                }
                _ => ask(addr, &tokens[principal_of(&op)], m, &concrete(path)).await,
            };
            if answer.0 == 429 {
                if documented.contains_key(&op) {
                    assert!(
                        probed.insert(op.clone()),
                        "documented operation probed twice: {op:?}"
                    );
                }
                failures.push(format!(
                    "{m} {path} was shed 429 before routing: the census overspent its \
                     principal's mutation budget, so the router's answer is unknown: {}",
                    answer.1
                ));
                continue;
            }
            let Some(statuses) = documented.get(&op) else {
                if answer.0 != 405 && !is_fallback(&answer, &fallback[&(m, unmatched_of(path))]) {
                    failures.push(format!(
                        "{m} {path} is NOT documented but the router serves it ({}): {}",
                        answer.0, answer.1
                    ));
                }
                continue;
            };

            assert!(
                probed.insert(op.clone()),
                "documented operation probed twice: {op:?}"
            );
            if is_fallback(&answer, &fallback[&(m, unmatched_of(path))]) {
                failures.push(format!(
                    "{m} {path} is documented but the router answers its unmatched-path \
                     fallback: nothing serves it (phantom endpoint)"
                ));
            } else if answer.0 == 405 {
                failures.push(format!(
                    "{m} {path} is documented but the router mounts the path without this method"
                ));
            } else if !statuses.contains(&answer.0.to_string()) {
                failures.push(format!(
                    "{m} {path} answered {} which its documented statuses {statuses:?} do not \
                     list: {}",
                    answer.0, answer.1
                ));
            }
        }
    }
    served.stop().await;
    assert_eq!(
        skipped, expected_skipped,
        "only documented operations in the closed kernel-loop table may be skipped"
    );
    assert_eq!(
        probed, expected_probed,
        "every published operation outside the closed kernel-loop table must be probed exactly once"
    );
    assert_eq!(
        probed.len() + skipped.len(),
        documented_operations.len(),
        "the exact operation census must cover the entire published document"
    );
    println!(
        "OpenAPI operation census: documented={}, probed={}, skipped_documented_kernel_loop={}",
        documented_operations.len(),
        probed.len(),
        skipped.len()
    );

    assert!(
        literal.len() >= 50,
        "only {} literal admin routes were read out of v1/json/mod.rs — the scanner lost the \
         router",
        literal.len()
    );
    for (method, rel) in &literal {
        let path = format!("{PREFIX}{rel}");
        if !documented.contains_key(&(method.clone(), path.clone())) {
            failures.push(format!(
                "{method} {path} is mounted by v1/json/mod.rs but is in NO served document"
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "admin router / OpenAPI document disagree:\n  {}",
        failures.join("\n  ")
    );
    println!("{WITNESS}");
}

/// The error identity of an answer: its status and, when the body is an admin error envelope, its
/// `error.code`, `error.reason` and `error.message`. Every body carries its own `request_id`, so
/// whole bodies never compare equal even when both are the router's unmatched-path fallback. The
/// message is part of the identity because a mounted handler answering 404 `unknown_resource` for
/// an item it does not hold (for example "group `resolve-probe` not found") shares the fallback's
/// status, code and reason; only the fallback says `resource not found`.
fn error_identity(answer: &(u16, String)) -> (u16, Option<String>, Option<String>, Option<String>) {
    let parsed = json::parse_value(answer.1.as_bytes()).ok();
    let field = |key: &str| {
        parsed
            .as_ref()
            .and_then(|body| body["error"][key].as_str().map(str::to_owned))
    };
    (answer.0, field("code"), field("reason"), field("message"))
}

/// Whether `answer` is the router's unmatched-path fallback `fallback`: the same status, error code,
/// error reason and error message. An empty or non-envelope body is never the fallback unless the
/// fallback's is too.
fn is_fallback(answer: &(u16, String), fallback: &(u16, String)) -> bool {
    let fallback_identity = error_identity(fallback);
    if fallback_identity.1.is_none()
        && fallback_identity.2.is_none()
        && fallback_identity.3.is_none()
    {
        return answer == fallback;
    }
    error_identity(answer) == fallback_identity
}

#[test]
fn a_mounted_handlers_unknown_item_404_is_not_the_unmatched_path_fallback() {
    let fallback = (
        404,
        r#"{"code":"BUSBAR-8101","error":{"code":"not_found","details":{},"message":"resource not found","reason":"unknown_resource","request_id":"r_1","retryable":false}}"#
            .to_owned(),
    );
    let unmounted = (
        404,
        r#"{"code":"BUSBAR-8101","error":{"code":"not_found","details":{},"message":"resource not found","reason":"unknown_resource","request_id":"r_2","retryable":false}}"#
            .to_owned(),
    );
    let handler = (
        404,
        r#"{"code":"BUSBAR-8101","error":{"code":"not_found","details":{},"message":"group `resolve-probe` not found","reason":"unknown_resource","request_id":"r_3","retryable":false}}"#
            .to_owned(),
    );
    assert!(
        is_fallback(&unmounted, &fallback),
        "the exact fallback envelope under another request_id is the fallback"
    );
    assert!(
        !is_fallback(&handler, &fallback),
        "a mounted handler's 404 for an item it does not hold is not the fallback"
    );
}

fn literal_admin_routes(src: &str) -> Vec<(String, String)> {
    use busbar_core_admin::v1::contract as c;
    let consts: [(&str, &str); 5] = [
        ("PATH_HOOKS", c::PATH_HOOKS),
        ("PATH_GROUPS", c::PATH_GROUPS),
        ("PATH_PLUGINS_INSPECT", c::PATH_PLUGINS_INSPECT),
        ("PATH_ADMIN_AUTH", c::PATH_ADMIN_AUTH),
        ("PATH_CONFIG_VALIDATE", c::PATH_CONFIG_VALIDATE),
    ];
    let start = src
        .find("impl AdminTransport for JsonV1")
        .expect("v1/json/mod.rs implements the JSON transport");
    let body = &src[start..];
    let body = &body[..body
        .find(".fallback(")
        .expect("the router ends in its fallback")];
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(at) = rest.find(".route(") {
        let after = &rest[at + ".route(".len()..];

        let mut depth = 1usize;
        let mut end = 0usize;
        for (i, ch) in after.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let args = &after[..end];
        rest = &after[end..];
        let (first, second) = args.split_once(',').expect(".route(path, method_router)");
        let first = first.trim();
        let rel = if let Some(lit) = first.strip_prefix('"') {
            lit.trim_end_matches('"').to_string()
        } else {
            consts
                .iter()
                .find(|(name, _)| *name == first)
                .unwrap_or_else(|| {
                    panic!("v1/json/mod.rs mounts a route at `{first}`, a path this scanner cannot resolve — name its value here")
                })
                .1
                .to_string()
        };

        let mut depth = 0usize;
        let mut ident = String::new();
        let mut methods = Vec::new();
        for ch in second.chars() {
            match ch {
                '(' => {
                    if depth == 0
                        && ["get", "post", "put", "patch", "delete"].contains(&ident.as_str())
                    {
                        methods.push(ident.to_ascii_uppercase());
                    }
                    depth += 1;
                    ident.clear();
                }
                ')' => {
                    depth = depth.saturating_sub(1);
                    ident.clear();
                }
                c if c.is_ascii_alphanumeric() || c == '_' => ident.push(c),
                _ => ident.clear(),
            }
        }
        assert!(
            !methods.is_empty(),
            "the route at {rel} mounts no method this scanner recognises: {second}"
        );
        for m in methods {
            out.push((m, rel.clone()));
        }
    }
    out
}
