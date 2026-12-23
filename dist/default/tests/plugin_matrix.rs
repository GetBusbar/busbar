// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-MATRIX (ONE-PATH: core runs on its own with zero plugins, and with any combination of
//! planes; a missing kind or plane is never an error unless the config references it). The real
//! binary is booted on fourteen deployments: {zero planes, llm, mcp, a2a, decisions, streaming, all
//! five} x {no auth (the documented explicit anonymous chain), the `keys` chain}. Each config
//! (`fixtures/plugin_matrix/<case>-<auth>.yaml`) references ONLY its planes, and only the store,
//! secret and auth plugins it names; the zero-plane anonymous case names no store, secret or
//! transport plugin at all. For each case:
//!
//! 1. the process boots and stays up (no panic, no error exit);
//! 2. `/healthz` answers 200;
//! 3. the served set is exactly the routes the loaded planes register: read from the engine's own
//!    route listing (the admin discovery, `GET /api/v1/admin/kinds?category=plane` and each plane
//!    instance's `runtime.plane.data_routes`), the case serves exactly its own planes and each with the
//!    routes the same plane registers in the all-five deployment. No route is written down here;
//! 4. one probe of every route of every ABSENT plane (the routes the all-five deployment lists for
//!    it) is answered the router's one not-found, byte for byte as an unknown path is: never a 5xx
//!    and never another plane's answer;
//! 5. with auth, a caller with no credential is refused 401 on every principal route served (the
//!    Bedrock dialect's routes: its own 403), and a keyed caller is served; with no auth, the
//!    anonymous caller is served (never 401, but for the A2A push receiver, which is addressed by
//!    its push token: 401), and a config with no `auth:` block and no anonymous opt-in is still
//!    refused at validate (once);
//! 6. the log holds no ERROR line about a plugin, plane, pool, model or provider.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, Value};
use e2e_support::{bearer, chat_answer, forget_kept, send_kept, Reply, Scripted, ADMIN_TOKEN};

/// The root terms of the five planes the default distribution links: what a case's config
/// references, one section per plane.
const ALL: &[&str] = &["pools", "tools", "agents", "decisions", "streams"];

/// A path no plane and no core route serves: what the router's one not-found answer is read from.
const NO_SUCH_ROUTE: &str = "/plugin-matrix/no-such-route";

/// The A2A plane's push receiver: addressed by the push token busbar registered with the agent.
const A2A_PUSH: &str = "/a2a/push";

/// The path prefix of the llm plane's Bedrock-dialect routes (`/model/{model}/...`).
const BEDROCK_PREFIX: &str = "/model/";

/// What a route parameter is filled with when a route is probed.
const PARAMETER: &str = "plugin-matrix";

/// The nouns an ERROR line must not name: a deployment that does not reference a kind or plane is
/// never told one is missing.
const MISSING_NOUNS: &[&str] = &["plugin", "plane", "pool", "model", "provider"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Auth {
    /// `auth.chain: [anonymous]` with a scoped `role_bindings.anonymous`.
    Anonymous,
    /// `auth.chain: [keys]`, keys minted through the admin API.
    Keys,
}

/// One deployment of the matrix.
struct Case {
    tag: &'static str,
    auth: Auth,
    /// The root terms of the planes its config references.
    terms: &'static [&'static str],
    config: &'static str,
    /// The provider catalog (`providers.yaml`) written beside the config; `None` writes none.
    providers: Option<&'static str>,
}

macro_rules! fixture {
    ($name:expr) => {
        include_str!(concat!("fixtures/plugin_matrix/", $name))
    };
}

fn all_five(auth: Auth) -> Case {
    Case {
        tag: "all",
        auth,
        terms: ALL,
        config: match auth {
            Auth::Anonymous => fixture!("all-anonymous.yaml"),
            Auth::Keys => fixture!("all-keys.yaml"),
        },
        providers: Some(fixture!("all.providers.yaml")),
    }
}

/// One route as the engine's listing states it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Route {
    method: String,
    path: String,
    /// The route's effective auth classes, as listed (`principal`, `optional`, ...).
    auth: Vec<String>,
}

/// The served routes, by the root term of the plane that registered them.
type Listing = BTreeMap<String, BTreeSet<Route>>;

/// A booted node. Dropping it stops the process; a failing test prints its log.
struct Node {
    child: Child,
    dir: PathBuf,
    data: u16,
    admin: u16,
    log: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        forget_kept(self.data);
        forget_kept(self.admin);
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "--- the node's log ({}):\n{}",
                self.dir.display(),
                self.log()
            );
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn operator(&self, method: &str, path: &str, body: Option<&Value>) -> Reply {
        let body = body.map(Value::to_string).unwrap_or_default();
        let authorization = bearer(ADMIN_TOKEN);
        send_kept(
            self.admin,
            method,
            path,
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
            ],
            body.as_bytes(),
        )
    }

    /// One data-listener request as `caller` (a key's token, or none).
    fn ask(&self, method: &str, path: &str, caller: Option<&str>) -> Reply {
        let authorization = caller.map(bearer);
        let mut headers = vec![("Content-Type", "application/json")];
        if let Some(authorization) = &authorization {
            headers.push(("Authorization", authorization.as_str()));
        }
        let body: &[u8] = if method == "GET" { b"" } else { b"{}" };
        send_kept(self.data, method, path, &headers, body)
    }
}

fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-plugin-matrix-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the case's directory");
    dir
}

/// The case's config as written for these ports (and its provider catalog beside it).
fn write(case: &Case, dir: &std::path::Path, data: u16, admin: u16, upstream: u16) -> PathBuf {
    let signing = match case.auth {
        Auth::Keys => common::chat_spend::signing_key(dir).display().to_string(),
        Auth::Anonymous => String::new(),
    };
    let fill = |text: &str| {
        text.replace("{data_port}", &data.to_string())
            .replace("{admin_port}", &admin.to_string())
            .replace("{upstream_port}", &upstream.to_string())
            .replace("{signing_key}", &signing)
    };
    if let Some(providers) = case.providers {
        std::fs::write(dir.join("providers.yaml"), fill(providers)).expect("write providers.yaml");
    }
    let config = dir.join("config.yaml");
    std::fs::write(&config, fill(case.config)).expect("write config.yaml");
    config
}

/// The real binary on `config`, its own environment only: no provider file named, no secret given.
fn busbar(config: &std::path::Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env_remove("BUSBAR_ADMIN_TOKEN")
        // `info`: the readiness wait reads the two `busbar listening` lines, logged at info.
        .env("RUST_LOG", "info")
        .stdin(Stdio::null());
    command
}

/// Write the case, start the real binary on it and wait until both listeners serve.
fn boot(case: &Case, upstream: &Scripted) -> Node {
    let dir = scratch(&format!("{}-{:?}", case.tag, case.auth).to_ascii_lowercase());
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let config = write(case, &dir, data, admin, upstream.port);
    let log = dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let child = busbar(&config)
        .stdout(out.try_clone().expect("the node's log, twice"))
        .stderr(out)
        .spawn()
        .expect("spawn busbar");
    let mut node = Node {
        child,
        dir,
        data,
        admin,
        log,
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.child.try_wait().expect("try_wait") {
            panic!(
                "{} ({:?}): busbar exited before serving ({status:?})",
                case.tag, case.auth
            );
        }
        if common::boot::log_shows_data_and_admin_listening(&node.log())
            && common::boot::healthz_answers(node.data)
        {
            return node;
        }
        assert!(
            Instant::now() < deadline,
            "{} ({:?}): busbar never served",
            case.tag,
            case.auth
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The admin API's JSON answer to `GET path`.
fn read(node: &Node, path: &str) -> Value {
    let reply = node.operator("GET", path, None);
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    reply.json()
}

fn items(page: &Value) -> Vec<Value> {
    page["items"]
        .as_array()
        .unwrap_or_else(|| panic!("a page has items: {page}"))
        .iter()
        .cloned()
        .collect()
}

fn words(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|word| word.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// The engine's own route listing: every plane kind the admin discovery lists, each instance's
/// registered routes, keyed by the plane's root term.
fn listing(node: &Node) -> Listing {
    let mut out = Listing::new();
    for kind in items(&read(node, "/api/v1/admin/kinds?category=plane")) {
        let name = kind["kind"]
            .as_str()
            .unwrap_or_else(|| panic!("a kind row names its kind: {kind}"))
            .to_owned();
        let term = kind["root_term"]
            .as_str()
            .unwrap_or_else(|| panic!("a plane kind row names its root term: {kind}"))
            .to_owned();
        // A plane kind the build links but the config does not reference has no instance: it is
        // not served and is not listed (no section, no plane).
        let instances = items(&read(
            node,
            &format!("/api/v1/admin/kinds/{name}/instances"),
        ));
        if instances.is_empty() {
            continue;
        }
        let routes = out.entry(term).or_default();
        for instance in instances {
            let id = instance["id"]
                .as_str()
                .unwrap_or_else(|| panic!("an instance row names its id: {instance}"));
            let described = read(node, &format!("/api/v1/admin/kinds/{name}/instances/{id}"));
            let listed = described["runtime"]["plane"]["data_routes"]
                .as_array()
                .unwrap_or_else(|| panic!("a plane instance lists its routes: {described}"))
                .iter()
                .cloned()
                .collect::<Vec<Value>>();
            for route in listed {
                let path = route["path"]
                    .as_str()
                    .unwrap_or_else(|| panic!("a listed route states its path: {route}"))
                    .to_owned();
                for method in words(&route["methods"]) {
                    routes.insert(Route {
                        method,
                        path: path.clone(),
                        auth: words(&route["auth"]),
                    });
                }
            }
        }
    }
    out
}

/// A concrete path for `pattern`: every `{name}` and `{*rest}` parameter filled.
fn concrete(pattern: &str) -> String {
    pattern
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                PARAMETER
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `path` is one `pattern` matches: literal segments equal, `{name}` one segment,
/// `{*rest}` the rest (at least one segment).
fn matches(pattern: &str, path: &str) -> bool {
    let (mut want, mut have) = (pattern.split('/'), path.split('/'));
    loop {
        match (want.next(), have.next()) {
            (None, None) => return true,
            (Some(segment), Some(_)) if segment.starts_with("{*") => return true,
            (Some(segment), Some(_)) if segment.starts_with('{') && segment.ends_with('}') => {}
            (Some(segment), Some(got)) if segment == got => {}
            _ => return false,
        }
    }
}

/// Two answers are the same refusal: the same bytes but for the request id each carries.
fn same_refusal(a: &Reply, b: &Reply) -> bool {
    fn without_request_id(body: &[u8]) -> String {
        let text = String::from_utf8_lossy(body).into_owned();
        match text.split_once("\"request_id\":\"") {
            Some((head, rest)) => format!("{head}{}", rest.split_once('"').map_or("", |r| r.1)),
            None => text,
        }
    }
    a.status == b.status && without_request_id(&a.body) == without_request_id(&b.body)
}

/// The caller a case's probes present: a key granted every plane the case references (a key
/// reaches only what it is granted), or none under the anonymous chain.
fn caller(case: &Case, node: &Node) -> Option<String> {
    match case.auth {
        Auth::Anonymous => None,
        Auth::Keys => {
            let mut spec = busbar_contract::json::Map::new();
            spec.insert("name".to_owned(), Value::from("plugin-matrix"));
            for term in case.terms {
                spec.insert(format!("allowed_{term}"), json!(["*"]));
            }
            let reply = node.operator("POST", "/api/v1/admin/keys", Some(&Value::from(spec)));
            assert!(
                reply.status < 300,
                "the operator mints a key: {} {}",
                reply.status,
                reply.text()
            );
            let minted = reply.json();
            Some(
                minted["token"]
                    .as_str()
                    .unwrap_or_else(|| panic!("a minted key states its token: {minted}"))
                    .to_owned(),
            )
        }
    }
}

fn run(case: Case) {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    // What each plane registers when every plane is loaded: the routes an absent plane would serve.
    let reference = if case.terms == ALL {
        None
    } else {
        let all = boot(&all_five(case.auth), &upstream);
        Some(listing(&all))
    };
    let mut node = boot(&case, &upstream);
    let label = format!("{} ({:?})", case.tag, case.auth);
    let mut failures: Vec<String> = Vec::new();

    // (2) health answers.
    let health = send_kept(node.data, "GET", "/healthz", &[], &[]);
    if health.status != 200 {
        failures.push(format!("{label}: /healthz did not answer 200"));
    }

    // (3) the served set is exactly the case's planes, each with the routes it registers.
    let served = listing(&node);
    let reference = reference.unwrap_or_else(|| served.clone());
    let wanted: BTreeSet<&str> = case.terms.iter().copied().collect();
    let listed: BTreeSet<&str> = served.keys().map(String::as_str).collect();
    if listed != wanted {
        failures.push(format!(
            "{label}: the engine lists the planes {listed:?}; the config references {wanted:?}"
        ));
    }
    for term in case.terms {
        let mine = served.get(*term).cloned().unwrap_or_default();
        if mine.is_empty() {
            failures.push(format!("{label}: the plane `{term}` lists no served route"));
        }
        if Some(&mine) != reference.get(*term) {
            failures.push(format!(
                "{label}: the plane `{term}` serves {mine:?}; with every plane loaded it registers \
                 {:?}",
                reference.get(*term)
            ));
        }
    }

    let caller = caller(&case, &node);
    let caller = caller.as_deref();
    let mut not_found: BTreeMap<String, Reply> = BTreeMap::new();
    let mut router_not_found = |node: &Node, method: &str| {
        not_found
            .entry(method.to_owned())
            .or_insert_with(|| node.ask(method, NO_SUCH_ROUTE, caller))
            .clone()
    };

    // (4) every route of every absent plane is the router's one not-found.
    let served_routes: Vec<&Route> = served.values().flatten().collect();
    for (term, routes) in &reference {
        if wanted.contains(term.as_str()) {
            continue;
        }
        for route in routes {
            let path = concrete(&route.path);
            if served_routes
                .iter()
                .any(|own| own.method == route.method && matches(&own.path, &path))
            {
                continue;
            }
            let none = router_not_found(&node, &route.method);
            if none.status != 404 {
                failures.push(format!(
                    "{label}: an unknown path is answered {} {}, not 404",
                    none.status,
                    none.text()
                ));
            }
            let got = node.ask(&route.method, &path, caller);
            if got.status >= 500 || !same_refusal(&got, &none) {
                failures.push(format!(
                    "{label}: the absent plane `{term}`'s {} {path} is answered {} {}; the router's \
                     not-found is {} {}",
                    route.method,
                    got.status,
                    got.text(),
                    none.status,
                    none.text()
                ));
            }
        }
    }

    // (5) served routes: served to the case's caller; with auth, never open to a caller with none.
    for route in &served_routes {
        let path = concrete(&route.path);
        let none = router_not_found(&node, &route.method);
        let got = node.ask(&route.method, &path, caller);
        if same_refusal(&got, &none) {
            failures.push(format!(
                "{label}: the served {} {path} is answered the router's not-found",
                route.method
            ));
        }
        match case.auth {
            // The A2A push receiver is addressed by the push token busbar registered with the
            // agent, never by the data chain: the anonymous caller presents none and is refused 401
            // there (PM D-ENGINE-OWNER-Q-2).
            Auth::Anonymous if route.method == "POST" && route.path == A2A_PUSH => {
                if got.status != 401 {
                    failures.push(format!(
                        "{label}: the anonymous caller is answered {} on the served POST {path}, \
                         not the push receiver's 401: {}",
                        got.status,
                        got.text()
                    ));
                }
            }
            Auth::Anonymous => {
                if got.status == 401 {
                    failures.push(format!(
                        "{label}: the anonymous caller is refused 401 on the served {} {path}: {}",
                        route.method,
                        got.text()
                    ));
                }
            }
            Auth::Keys => {
                if route.auth == ["principal"] {
                    let open = node.ask(&route.method, &path, None);
                    // The Bedrock dialect's routes refuse a caller with no credential in that
                    // dialect's own words, 403 `AccessDeniedException` (PM D-ENGINE-OWNER-Q-2);
                    // every other principal route answers the one 401.
                    let refusal = if route.path.starts_with(BEDROCK_PREFIX) {
                        403
                    } else {
                        401
                    };
                    if open.status != refusal {
                        failures.push(format!(
                            "{label}: the principal route {} {path} answers a caller with no \
                             credential {} {}",
                            route.method,
                            open.status,
                            open.text()
                        ));
                    }
                }
            }
        }
    }

    // (6) no ERROR about a missing plugin, plane, pool, model or provider.
    for line in node.log().lines().filter(|line| line.contains("ERROR")) {
        let lower = line.to_ascii_lowercase();
        if MISSING_NOUNS.iter().any(|noun| lower.contains(noun)) {
            failures.push(format!("{label}: the log has an ERROR: {line}"));
        }
    }

    // (1) the process is still up after every probe.
    if let Some(status) = node.child.try_wait().expect("try_wait") {
        failures.push(format!("{label}: busbar exited while serving ({status:?})"));
    }

    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

macro_rules! case {
    ($test:ident, $tag:literal, $auth:ident, [$($term:literal),*], $providers:expr) => {
        #[test]
        fn $test() {
            run(Case {
                tag: $tag,
                auth: Auth::$auth,
                terms: &[$($term),*],
                config: match Auth::$auth {
                    Auth::Anonymous => fixture!(concat!($tag, "-anonymous.yaml")),
                    Auth::Keys => fixture!(concat!($tag, "-keys.yaml")),
                },
                providers: $providers,
            });
        }
    };
}

case!(zero_planes_no_auth, "zero", Anonymous, [], None);
case!(zero_planes_keys, "zero", Keys, [], None);
case!(
    llm_only_no_auth,
    "llm",
    Anonymous,
    ["pools"],
    Some(fixture!("llm.providers.yaml"))
);
case!(
    llm_only_keys,
    "llm",
    Keys,
    ["pools"],
    Some(fixture!("llm.providers.yaml"))
);
case!(mcp_only_no_auth, "mcp", Anonymous, ["tools"], None);
case!(mcp_only_keys, "mcp", Keys, ["tools"], None);
case!(a2a_only_no_auth, "a2a", Anonymous, ["agents"], None);
case!(a2a_only_keys, "a2a", Keys, ["agents"], None);
case!(
    decisions_only_no_auth,
    "decisions",
    Anonymous,
    ["decisions"],
    Some(fixture!("decisions.providers.yaml"))
);
case!(
    decisions_only_keys,
    "decisions",
    Keys,
    ["decisions"],
    Some(fixture!("decisions.providers.yaml"))
);
case!(
    streaming_only_no_auth,
    "streaming",
    Anonymous,
    ["streams"],
    Some(fixture!("streaming.providers.yaml"))
);
case!(
    streaming_only_keys,
    "streaming",
    Keys,
    ["streams"],
    Some(fixture!("streaming.providers.yaml"))
);

#[test]
fn all_five_no_auth() {
    run(all_five(Auth::Anonymous));
}

#[test]
fn all_five_keys() {
    run(all_five(Auth::Keys));
}

/// The open-relay refusal stays: a config with no `auth:` block and no anonymous opt-in is refused
/// at validate, with the remedy.
#[test]
fn no_auth_block_and_no_anonymous_opt_in_is_refused_at_validate() {
    let dir = scratch("open-relay");
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        fixture!("open-relay.yaml")
            .replace("{data_port}", &common::boot::free_port().to_string())
            .replace("{admin_port}", &common::boot::free_port().to_string()),
    )
    .expect("write config.yaml");
    let out = busbar(&config)
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let _ = std::fs::remove_dir_all(&dir);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(
        out.status.code(),
        Some(0),
        "an open relay validates:\n{text}"
    );
    assert!(
        text.contains("no `auth:` block") && text.contains("auth: { chain: [anonymous] }"),
        "the refusal names the open relay and its remedy:\n{text}"
    );
}
