// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};
use std::collections::HashSet;
use std::sync::Arc;

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn test_admin_v1_openapi_paths_all_resolve() {
    const CHILD: &str = "BUSBAR_ADMIN_OPENAPI_F1310C32";
    const WITNESS: &str = "actual hook case test_admin_v1_openapi_paths_all_resolve completed";
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let name = std::thread::current()
            .name()
            .expect("the test runner names its exact test thread")
            .to_string();
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated actual-root case"),
        );
        // Each path composes an isolated router over the actual Store. The bounded child
        // budget must grow with the complete document, not stop a progressing census halfway.
        let document = json::parse_value(
            include_str!("../../../../busbar-core-admin/src/v1/json/openapi.json").as_bytes(),
        )
        .expect("the committed administrative document parses");
        let path_count = document["paths"].as_object().expect("document paths").len();
        let budget = std::time::Duration::from_secs(30 + 5 * path_count as u64);
        let until = std::time::Instant::now() + budget;
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                use std::io::Read;
                let mut output = String::new();
                child
                    .0
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_string(&mut output)
                    .unwrap();
                assert!(
                    status.success(),
                    "the actual-root child failed: {status}: {output}"
                );
                assert!(
                    output.contains(WITNESS),
                    "the exact child did not complete its assertions: {output}"
                );
                return;
            }
            assert!(
                std::time::Instant::now() < until,
                "the actual-root child timed out"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    // main's register_root installs the admin mount and verb table; without them the kernel
    // router mounts no /api/v1/admin route and the census reads no served document.
    busbar_core_admin::install();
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
    let operator = crate::root::test_plugins::bind_operator();
    let mut document = serde_json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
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
            .replace("{agent_port}", "0"),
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
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual admin deployment parses");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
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
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the actual admin deployment resolves");
    eprintln!("OpenAPI census: opening the shared actual Store");
    let crate::root::min3_boot::fixture::Fixture {
        backend,
        rules,
        owners: _owners,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual Store opens the configuration authority");
    let anchor = crate::root::real_store::core_over(backend).await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional configuration records");

    let compose = async |established: Option<&busbar_kernel::state::App>| {
        let config = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the actual admin deployment resolves");
        let (mut app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
            crate::root::test_plugins::plaintext_listeners(config),
            plugin_config.clone(),
            Some(overlay.clone()),
            HashSet::new(),
            HashSet::new(),
            (None, None),
            None,
            &rules,
            Some(anchor.clone()),
            true,
        )
        .await
        .expect("the real root composes the configured Store and admin application");
        if let Some(established) = established {
            app.governance = established.governance.clone();
            app.cost = established.cost.clone();
            app.amendments = established.amendments.clone();
        }
        for declaration in busbar_kernel::plane_driver::registry::plane_decls() {
            assert!(
                declaration.fallback
                    || app
                        .plane_sections
                        .as_ref()
                        .is_some_and(|sections| { sections.contains(declaration.config_section) }),
                "the actual root must configure every plane for the full route/document census: {}",
                declaration.config_section
            );
        }
        (app, rotate, limits)
    };
    let (app, rotate, limits) = compose(None).await;
    limits.stage_boot();
    eprintln!("OpenAPI census: binding the one actual node journal");
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the actual limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    eprintln!("OpenAPI census: shared actual Store and node journal activated");
    let spawn = async || {
        let (fresh, rotate, limits) = compose(Some(&app)).await;
        limits.stage_boot();
        limits.keep().await.expect("the actual batch limits commit");
        if let Some(rotate) = rotate {
            rotate.await;
        }
        let router = busbar_kernel::build_router(Arc::new(fresh));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (addr, handle)
    };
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
    let ask = |addr: std::net::SocketAddr, method: &str, path: &str| {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let req = client
            .request(method.clone(), format!("http://{addr}{path}"))
            .header("authorization", "Bearer admintok");

        let req = if method == reqwest::Method::GET {
            req
        } else {
            req.header("content-type", "application/json").body("{")
        };
        async move {
            let resp = req.send().await.unwrap();
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };

    let (addr, handle) = spawn().await;
    let doc = json::parse_value(
        ask(addr, "GET", &format!("{PREFIX}/openapi.json"))
            .await
            .1
            .as_bytes(),
    )
    .expect("the served openapi.json parses");
    assert_eq!(doc["openapi"], "3.1.0");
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
    let mut fallback: BTreeMap<&str, (u16, String)> = BTreeMap::new();
    for m in METHODS {
        fallback.insert(
            m,
            ask(addr, m, &format!("{PREFIX}/no-such-admin-route/resolve")).await,
        );
    }
    assert_eq!(
        fallback["GET"].0, 404,
        "the unmatched-path control is the router's 404"
    );

    let mut failures: Vec<String> = Vec::new();

    handle.abort();
    let _ = handle.await;

    let mut probed = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    let paths: BTreeSet<&String> = documented.keys().map(|(_, p)| p).collect();
    let census_started = std::time::Instant::now();
    for path in paths {
        eprintln!(
            "OpenAPI route batch {path} at {:?}",
            census_started.elapsed()
        );
        let (addr, handle) = spawn().await;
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
                _ => ask(addr, m, &concrete(path)).await,
            };
            let Some(statuses) = documented.get(&op) else {
                if answer.0 != 405 && answer != fallback[m] {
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
            if answer == fallback[m] {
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
        handle.abort();
        let _ = handle.await;
    }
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
