// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EXPORT KIND'S ROUTES ON THE NATIVE LISTENER (card EXPORT-ROUTES: NEEDS 257 and 101,
//! OWED-095 E:156, LEDGER S-R35).
//!
//! An export instance's declared routes are served by the native listener the declaration names:
//! a public route (a well-known scrape path such as `/metrics`) on the data listener, an `admin`
//! route on the operator listener, and a route in the instance's own namespace (`/exports/<name>/*`,
//! not public) never on the data listener. Core authenticates first: on the data listener an export
//! route is a keyed core route whatever it declared, so the configured data chain verifies the
//! caller before any sink is called. The sink a request reaches is resolved from the route table of
//! the App the request arrived under, so a configuration swap is seen by the next request on the
//! same listener and connection.
//!
//! The fixture is the data listener's own assembly over the application Store with
//! `auth.chain: [keys]` (`min3_auth::tests::physical_app`): `serve::data_mounts` and
//! [`assemble_slot`] as the listener plan calls them, installed on the App and selected by a
//! `PhysicalListener`. A keyed core request is completed as `listener_native_corekey::prepare`
//! completes it: the slot's data chain verifies the head (`verify_core_key`); a verified caller's
//! request runs on the slot's prepared router (`complete_core_key`, `http_response`); a refused one
//! is answered its refusal row. The sinks are kind-neutral fakes that answer with their own label:
//! every judgement under test is core's.

use std::time::Duration;

use super::*;

use busbar_contract::kinds::codes::endpoint::{EndpointRequest, EndpointResponse};
use busbar_contract::route::Route;
use busbar_contract::secure::SecureVec;
use busbar_kernel::auth::native_data::verify_core_key;
use busbar_kernel::governance::{GovState, NewKeySpec};
use busbar_kernel::inbound::native::{
    AcceptedConnection, Arrival, CompletingPhysicalRequest, PhysicalConnection, PhysicalListener,
    StreamOwner,
};
use busbar_kernel::inbound::Head;
use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
use busbar_kernel::plugin_records::StoreRecords;
use busbar_kernel::plugin_routes::{
    build_route_table, PluginHttpDispatch, PluginRouteTable, RouteDecl, RouteKind,
};
use busbar_kernel::state::AppHandle;
use busbar_ports::CallCx;

use crate::root::serve::Served;

/// The scrape sink's well-known exposition path (the export loader declares a scope route as
/// `GET` with no auth of its own).
const SCRAPE: &str = "/metrics";
/// A route in the observer instance's own namespace: not public.
const OWN: &str = "/exports/observer/private";
/// The observer instance's operator route.
const OPERATOR: &str = "/exports/observer/status";

/// A sink that answers every request with its own label: which sink a request reached.
struct Sink(&'static str);

impl PluginHttpDispatch for Sink {
    fn handle_http(&self, _: &EndpointRequest) -> EndpointResponse {
        EndpointResponse {
            status: 200,
            headers: vec![(
                "content-type".to_owned(),
                "text/plain; version=0.0.4".to_owned(),
            )],
            body: self.0.as_bytes().to_vec(),
        }
    }
}

fn declared(
    kind: RouteKind,
    owner: &str,
    instance: &str,
    path: &str,
    auth: RouteAuth,
    scrape: bool,
    sink: &'static str,
) -> RouteDecl {
    RouteDecl {
        owner: owner.to_owned(),
        source_instance: instance.to_owned(),
        dispatch_available: true,
        kind,
        route: Route {
            path: path.to_owned(),
            method: RouteMethod::Get,
            auth,
        },
        scrape,
        persistent: false,
        dispatch: Arc::new(Sink(sink)),
    }
}

/// One generation's plugin route table: the scrape sink's public `/metrics` (answered by `sink`),
/// and the observer instance's own keyed route and operator route.
fn table(sink: &'static str) -> PluginRouteTable {
    build_route_table(vec![
        declared(
            RouteKind::Export,
            "scrape-module",
            "metrics",
            SCRAPE,
            RouteAuth::None,
            true,
            sink,
        ),
        declared(
            RouteKind::Export,
            "observer",
            "observer",
            OWN,
            RouteAuth::Key,
            false,
            "own",
        ),
        declared(
            RouteKind::Export,
            "observer",
            "observer",
            OPERATOR,
            RouteAuth::Admin,
            false,
            "operator",
        ),
    ])
    .expect("the export routes are confined and distinct")
}

fn bearer(token: &str) -> Vec<(String, Vec<u8>)> {
    vec![(
        "authorization".to_owned(),
        format!("Bearer {token}").into_bytes(),
    )]
}

struct Rig {
    handle: Arc<AppHandle>,
    transport: Arc<dyn TransportPort>,
    /// Kept: the listener every arrival of the rig is bound through.
    _listener: PhysicalListener,
    connection: PhysicalConnection,
    budget: Arc<ProcessAdmission>,
    gov: Arc<GovState>,
    auth: Arc<AuthSet>,
    keys: Arc<UnitKeyMint>,
}

impl Rig {
    async fn new() -> Self {
        busbar_core_admin::install();
        let base = crate::root::min3_auth::tests::physical_app().await;
        let gov = base
            .governance
            .clone()
            .expect("the application Store governs keys");
        let (_directory, holds, _refresh) = busbar_kernel::directory::KernelDirectory::prepare(
            crate::root::real_store::core().await,
            Arc::new(busbar_kernel::directory::LogEvents),
            Vec::new(),
        )
        .await
        .expect("the directory prepares");
        let auth_owners = crate::root::min3_admin_auth::owners(
            &base,
            &busbar_kernel::config::min3::Min3Config::default(),
            &[],
            Arc::new(StoreRecords::new(crate::root::real_store::core().await)),
        )
        .expect("the Store-backed credential and replay owners");
        let auth = Arc::new(
            AuthSet::new(Vec::new(), &holds, auth_owners, Duration::from_secs(30))
                .expect("the candidate's auth set"),
        );
        let keys = Arc::new(UnitKeyMint::default());
        let transport = crate::root::min3_boot::transports::tests::framer(&["http"]);
        let first = assemble(&base, table("first"), &auth, &keys, &transport);
        let handle = Arc::new(AppHandle::new(first));
        let listener = PhysicalListener::new(
            Arc::clone(&handle),
            "listen".into(),
            Arc::clone(&transport),
            AdmissionClass::Data,
            Arc::new(|app, name| {
                crate::root::serve::native_slot(app, name).map(|slot| slot.prepared().clone())
            }),
        )
        .expect("the listener selects the installed slot");
        // A Data listener only: no Operator reserve, so every byte of the budget is Data's.
        let budget = ProcessAdmission::with_limits(64, 1 << 22, 0);
        let connection = listener.connect(
            AcceptedConnection::capture(
                &budget.connection_storage(AdmissionClass::Data),
                "192.0.2.1",
                "192.0.2.2",
                "http/1.1",
                &[],
            )
            .expect("the connection facts are captured"),
        );
        Self {
            handle,
            transport,
            _listener: listener,
            connection,
            budget,
            gov,
            auth,
            keys,
        }
    }

    /// A configuration swap: the next generation, with `routes` as its plugin route table, its
    /// data slot assembled and installed, published on the same handle.
    async fn reload(&self, routes: PluginRouteTable) -> Arc<App> {
        let base = (*self.handle.load()).clone();
        let next = assemble(&base, routes, &self.auth, &self.keys, &self.transport);
        self.handle.swap(Arc::clone(&next)).await;
        next
    }

    async fn mint(&self, name: &str) -> String {
        let now = busbar_kernel::store::now();
        let (_key, token) = self
            .gov
            .mint_signed_async(
                NewKeySpec {
                    name: name.into(),
                    ..Default::default()
                },
                now + 3600,
                now,
            )
            .await
            .expect("the application Store mints the key");
        token.expose(&busbar_kernel::seal::lend()).clone()
    }

    /// One physical `GET` arrival on the rig's connection: its head, its empty body, and its
    /// completion latch.
    fn arrive(
        &self,
        stream: u64,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (CompletingPhysicalRequest, StreamOwner) {
        let arrival = Arrival::at(
            busbar_kernel::store::monotonic_ns(),
            Duration::from_secs(30),
        )
        .expect("the arrival's deadline");
        let mut head = Head::default();
        head.method = "GET".into();
        head.target = path.into();
        head.fields = fields;
        let Ok((request, owner)) = self.connection.head(
            stream,
            head,
            self.budget
                .try_enter(AdmissionClass::Data)
                .expect("the request is admitted to the process"),
            Some(arrival),
        ) else {
            panic!("{path}: the head is bound to a route of the data slot")
        };
        let credit = request
            .binding()
            .request()
            .try_reserve(0)
            .expect("the empty body is charged");
        let Ok(input) = request.finish_input(SecureVec::new(), credit) else {
            panic!("{path}: the body is retained")
        };
        let Ok(request) = input.begin_completion() else {
            panic!("{path}: the request completes its input")
        };
        (request, owner)
    }

    /// The listener's answer on a keyed core route, as `listener_native_corekey::prepare` gives
    /// it: the status, and the body of a served request.
    async fn scrape(
        &self,
        stream: u64,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (u16, Vec<u8>) {
        let presented = !fields.is_empty();
        let (request, _owner) = self.arrive(stream, path, fields);
        let binding = request.binding().clone();
        assert!(
            matches!(
                binding.route().target(),
                RouteTarget::Core(RouteAuth::Key)
            ),
            "{path}: core authenticates first: an export route on the data listener is a keyed core route"
        );
        let chain = crate::root::serve::native_slot(binding.app(), "listen")
            .and_then(|slot| slot.data_chain())
            .expect("the data slot judges with the configured chain");
        let cx = CallCx {
            deadline: binding.deadline().expect("the arrival deadline"),
            request_id: binding.invocation().request_id().get(),
            stack: Default::default(),
            mono_ns: binding.mono_ns().expect("the arrival reading"),
        };
        match verify_core_key(&chain, &binding, cx).await {
            Ok(authorization) => {
                let Ok(owner) = request.complete_core_key(authorization) else {
                    panic!("{path}: the verified caller's request completes")
                };
                let Ok(response) = owner.http_response().await else {
                    panic!("{path}: the verified request runs on its prepared router")
                };
                let status = response.status().as_u16();
                let body = axum::body::to_bytes(response.into_body(), 1 << 16)
                    .await
                    .expect("the answer reads")
                    .to_vec();
                (status, body)
            }
            Err(reason) => {
                assert!(
                    !reason.after_verification(),
                    "{path}: refused before verification: {reason:?}"
                );
                let row = reason
                    .refusal(presented)
                    .expect("the refusal has its row")
                    .row(false);
                assert!(
                    request.refuse_core_key(reason).is_ok(),
                    "{path}: the refusal is the request's own"
                );
                (row.status, Vec::new())
            }
        }
    }

    /// Whether a `GET` on `path` binds to no route of the data slot (the unrouted binding).
    fn unrouted(&self, stream: u64, path: &str) -> bool {
        let (request, _owner) = self.arrive(stream, path, Vec::new());
        matches!(request.binding().route().target(), RouteTarget::Unrouted)
    }
}

/// The data listener's assembly over one App, as the listener plan assembles it: the data mounts
/// over the configured chain (`[keys]`: the built-in member, no opened instance) and the slot,
/// installed on a candidate of `base` whose plugin route table is `routes`.
fn assemble(
    base: &App,
    routes: PluginRouteTable,
    auth: &Arc<AuthSet>,
    keys: &Arc<UnitKeyMint>,
    transport: &Arc<dyn TransportPort>,
) -> Arc<App> {
    let mut app = base.clone();
    app.plugin_routes = Arc::new(routes);
    let served = Served::default();
    let owners = SlotOwners {
        auth: Arc::clone(auth),
        epoch: app
            .config_generation
            .load(std::sync::atomic::Ordering::Acquire),
        inventories: Arc::default(),
        keys: Arc::clone(keys),
        core: crate::root::min3_listener_plan::core_lines(&app, &served).into(),
    };
    let mounts = crate::root::serve::data_mounts(
        served,
        &[],
        &["keys".to_owned()],
        &Default::default(),
        &owners.core,
    )
    .expect("the data mounts seal");
    let guests = mounts.data.guests.clone();
    let slot = assemble_slot(
        &app,
        "listen",
        Arc::clone(transport),
        guests,
        mounts,
        &owners,
        None,
    )
    .expect("the data slot assembles with the export instances' routes");
    crate::root::serve::install_native_slots(
        &mut app,
        BTreeMap::from([("listen".to_owned(), slot)]),
    )
    .expect("the slot installs");
    Arc::new(app)
}

/// OWED-095 E:156. An export instance's route on the native listener resolves the live table: the
/// sink a scrape reaches is the one the App it arrived under names, so after a configuration swap
/// the next request on the same listener and connection reaches the new sink, and once the swap
/// removes the route the next request reaches no route at all.
#[tokio::test]
async fn actual_export_dispatch_resolves_the_live_table_on_the_same_listener() {
    let rig = Rig::new().await;
    let token = rig.mint("live-table-scraper").await;
    assert_eq!(
        rig.scrape(1, SCRAPE, bearer(&token)).await,
        (200, b"first".to_vec()),
        "the first generation's sink serves the scrape"
    );

    let second = rig.reload(table("second")).await;
    let (request, _owner) = rig.arrive(3, SCRAPE, Vec::new());
    assert!(
        Arc::ptr_eq(request.binding().app(), &second),
        "a request after the swap arrives under the published generation"
    );
    drop(request);
    assert_eq!(
        rig.scrape(5, SCRAPE, bearer(&token)).await,
        (200, b"second".to_vec()),
        "the same listener and connection reach the swapped-in sink"
    );

    rig.reload(PluginRouteTable::empty()).await;
    assert!(
        rig.unrouted(7, SCRAPE),
        "a route the live table no longer declares is not served"
    );
}

/// LEDGER S-R35 / P075's rule, the listener's half. With an auth chain configured, a scrape is
/// served only to a caller the chain verifies, whatever the sink's route declared: no credential,
/// and a credential the chain does not verify, are both the one 401; a minted key is served.
#[tokio::test]
async fn an_unauthenticated_scrape_under_a_keys_chain_is_401() {
    let rig = Rig::new().await;
    assert_eq!(
        rig.scrape(1, SCRAPE, Vec::new()).await,
        (401, Vec::new()),
        "a scrape with no credential is refused"
    );
    assert_eq!(
        rig.scrape(3, SCRAPE, bearer("bbk_not-a-key")).await,
        (401, Vec::new()),
        "a scrape with a credential the chain does not verify is refused"
    );
    let token = rig.mint("authenticated-scraper").await;
    assert_eq!(
        rig.scrape(5, SCRAPE, bearer(&token)).await,
        (200, b"first".to_vec()),
        "an authenticated scrape is served"
    );
}

/// An export route is mounted only on the listener its declaration names: the public scrape route
/// on the data listener; the instance's own (non-public) route and its operator route never on the
/// data listener; the operator route on the operator listener as an operator core route, where the
/// instance's other routes are not mounted. A hook's routes are unchanged: an operator route of the
/// hook kind still refuses the operator slot.
#[tokio::test]
async fn an_export_route_is_mounted_only_on_the_listener_its_declaration_names() {
    let rig = Rig::new().await;
    assert!(
        rig.unrouted(1, OWN),
        "a non-public export route is never mounted on the data listener"
    );
    assert!(
        rig.unrouted(3, OPERATOR),
        "an operator export route is never mounted on the data listener"
    );

    let app = rig.handle.load();
    let slot = assemble_admin_slot(&app, "admin_listen", Arc::clone(&rig.transport))
        .expect("the operator slot assembles with the export instance's operator route");
    let listener = PhysicalListener::new(
        Arc::new(AppHandle::new(Arc::clone(&app))),
        "admin_listen".into(),
        Arc::clone(&rig.transport),
        AdmissionClass::Operator,
        Arc::new(move |_, name| (name == slot.slot()).then(|| slot.prepared().clone())),
    )
    .expect("the operator listener selects its slot");
    let budget = ProcessAdmission::with_limits(64, 1 << 22, 1 << 22);
    let connection = listener.connect(
        AcceptedConnection::capture(
            &budget.connection_storage(AdmissionClass::Operator),
            "192.0.2.1",
            "192.0.2.2",
            "http/1.1",
            &[],
        )
        .expect("the connection facts are captured"),
    );
    let operator_head = |stream: u64, path: &str| {
        let mut head = Head::default();
        head.method = "GET".into();
        head.target = path.into();
        connection
            .head(
                stream,
                head,
                budget
                    .try_enter(AdmissionClass::Operator)
                    .expect("the request is admitted to the process"),
                Some(
                    Arrival::at(
                        busbar_kernel::store::monotonic_ns(),
                        Duration::from_secs(30),
                    )
                    .expect("the arrival's deadline"),
                ),
            )
            .map(|(request, _owner)| {
                (
                    matches!(
                        request.binding().route().target(),
                        RouteTarget::Core(RouteAuth::Admin)
                    ),
                    matches!(request.binding().route().target(), RouteTarget::Unrouted),
                    request.binding().route().line().claimant.clone(),
                )
            })
    };
    let Ok((admin, _, claimant)) = operator_head(1, OPERATOR) else {
        panic!("the operator export route is mounted on the operator listener")
    };
    assert!(
        admin,
        "it is an operator core route: the admin chain judges it"
    );
    assert_eq!(claimant, Claimant::Clean("export/observer".to_owned()));
    let Ok((own_admin, own_unrouted, _)) = operator_head(3, OWN) else {
        panic!("a head off the operator table is answered, never dropped")
    };
    assert!(
        own_unrouted && !own_admin,
        "the instance's non-operator route is not mounted on the operator listener: it is unrouted"
    );

    let mut hooked = (*app).clone();
    hooked.plugin_routes = Arc::new(
        build_route_table(vec![declared(
            RouteKind::Hook,
            "gate",
            "gate",
            "/hooks/gate/status",
            RouteAuth::Admin,
            false,
            "hook",
        )])
        .expect("the hook route is confined"),
    );
    assert_eq!(
        assemble_admin_slot(&hooked, "admin_listen", Arc::clone(&rig.transport)).err(),
        Some("native plugin admin Need routes have no complete physical producer".to_owned()),
        "a hook's operator route is not given a producer by the export kind's"
    );
}

/// Runs the named test of this module again in its own child process (`--exact`, [`CHILD`] naming
/// it) and judges the child here: true in the child (run the case), false in the parent once the
/// child passed. The loader keeps what each admitted image declared in a process table keyed by the
/// image's bytes, so a case about what an image's own admission declares needs a process in which
/// no other test admitted that image first.
async fn in_own_process(name: &str) -> bool {
    const CHILD: &str = "BUSBAR_EXPORT_DECLARATION_CHILD";
    let module = module_path!().split_once("::").unwrap().1;
    let test = format!("{module}::{name}");
    let witness = format!("export declaration case entered its own process: {test}");
    if std::env::var(CHILD).ok().as_deref() == Some(test.as_str()) {
        println!("{witness}");
        return true;
    }
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--nocapture"])
        .env(CHILD, &test)
        .kill_on_drop(true)
        .output()
        .await
        .expect("the isolated export declaration case starts");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains(&witness),
        "{stdout}\n{stderr}"
    );
    false
}

/// Stage the separately built image `variable` names (`scripts/test-libs.sh`) under `directory` as
/// a fixture-signed `kind` archive, as an operator drops it in; its stamp names the module. Unset
/// is a failure naming the variable, never a skip.
fn stage_dropped_in(directory: &std::path::Path, kind: &str, variable: &str) -> String {
    let path = std::path::PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the image under test (. scripts/test-libs.sh && test_libs); this test never skips")
    }));
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} must name an existing image file, got {}",
        path.display()
    );
    let manifest = crate::root::test_plugins::native_manifest(
        kind,
        &path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let module = manifest.name.clone();
    let bytes = std::fs::read(&path).expect("read the separately built image");
    let archive =
        crate::root::test_plugins::signed(&crate::root::test_plugins::key(0x5a), manifest, &bytes);
    std::fs::write(directory.join(format!("{module}.tar.gz")), archive)
        .expect("stage the signed archive");
    module
}

/// OWED-095 P095-19 E:44 (cut-root/TESTS.tsv:127), SECURITY. The two dropped-in export images a
/// 1.5.5 deployment's otlp and request-log-webhook sinks become declare, to the registry the
/// configuration is validated against (the root's registry build over the operator's `plugins:`,
/// once the start stage described them and before any instance opens), exactly the reference positions their describes state: otlp `url`
/// reference-capable and nothing secret; request-log-webhook `auth_header.value` (and its
/// two-element spelling `auth_header.1`) secret and `url` reference-capable. So a 1.5.5 `{env: …}`
/// at those positions is resolved as a secret or a reference, and one anywhere else stays refused.
#[tokio::test]
async fn the_export_sinks_declare_url_reference_capable_and_the_auth_header_value_secret() {
    use busbar_contract::plugin_rows::PluginRows as _;
    if !in_own_process(
        "the_export_sinks_declare_url_reference_capable_and_the_auth_header_value_secret",
    )
    .await
    {
        return;
    }
    crate::dist_root_install::install();
    let directory = crate::root::test_plugins::scratch("export-sink-declarations");
    let otlp = stage_dropped_in(&directory, "export", "BUSBAR_TEST_EXPORT_OTLP_CDYLIB");
    let webhook = stage_dropped_in(&directory, "export", "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB");
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    // The start stage describes the operator's images before any configuration is read
    // (`register_root` -> `boot::images::publish_start`; no instance opens): a native image's
    // declared positions are what its own admission described, for exactly those bytes, and an
    // image no admission described declares nothing (`plugin-loader` `cold::rows`).
    let process = crate::root::boot::images::process().expect("the process plugin resources");
    let _admitted = crate::root::boot::images::fixture(&process, &plugins)
        .expect("the dropped-in export images are admitted and described");
    let build = busbar_kernel::preflight::root_rows()
        .registry_build
        .expect("the actual root installs its registry builder");
    let registry = build(
        busbar_kernel::preflight::RegistryIn {
            plugins: Some(&plugins),
            data_dir: None,
            inventory_only: true,
        },
        &mut |_| {},
    )
    .expect("the dropped-in export images resolve");
    let declared = |module: &str| {
        (
            registry.secret_slots(module),
            registry.reference_slots(module),
        )
    };
    assert_eq!(
        declared(&otlp),
        (Vec::<String>::new(), vec!["url".to_owned()]),
        "otlp: `url` reference-capable, nothing secret"
    );
    assert_eq!(
        declared(&webhook),
        (
            vec!["auth_header.value".to_owned(), "auth_header.1".to_owned()],
            vec!["url".to_owned()]
        ),
        "request-log-webhook: `auth_header.value` secret, `url` reference-capable"
    );
}
