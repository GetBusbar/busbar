// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHARED NATIVE-LISTENER FIXTURE: the real native data listener served over the application
//! Store and its money book, composed in-process in the production boot's own order (`main.rs`):
//! `min3_boot::prepare_bootstrap` (S5/S6: the Store), `min3_boot::prepare_serving`, the boot App
//! (`appbuild::build_boot_app`) and its money book, `min3_boot::finish` (every configured plane,
//! auth, secret and transport instance opened through the admitted registry), the export routes,
//! the native admin authority (`min3_admin_auth::install`), the served seats and their billing,
//! and the listener slots (`min3_listener_plan`, `min3_physical::SlotOwners`).
//!
//! - the application Store: the separately built Store image (`BUSBAR_TEST_SQLITE_CDYLIB`), signed
//!   and admitted through ordinary configured-publisher trust, as the distribution rig stages it;
//! - the planes: every plane section the deployment states is opened from its admitted image (the
//!   linked plane images of this build, or a dropped-in one) and served through its seat, so a
//!   data request reaches `Node::install_native` exactly as at boot; nothing configured is omitted;
//! - the transport: the carrier the build assigns (`LINKED_CARRIERS`), opened by `finish` through
//!   the admitted registry; the source names no plugin;
//! - the money book: the `NodeBook` the Store binds (rate-card history, usage recovery, journal,
//!   response intents), bound to the process `Node` (`plane_node::node`), which every unit posts
//!   to, the served seats bill through and the GovState hands its fee captures to; each fixture
//!   test runs alone in its own process, as a deployment boots once per process;
//! - the auth: the deployment's own `auth:` chain, opened by `finish`; the admin chain is the
//!   native admin authority over Store-backed credential owners.
//!
//! MONEY: the fixture states no price. A test states its [`RateCard`] (the llm plane's own
//! `rate_card:` and `fees: { per_request }`, inside its `pools:` block) and the fixture writes it
//! verbatim into that block; the resolved card is handed back so a test compares against what it
//! stated, never against a number the fixture chose.
//!
//! Entry point: [`with_native_fixture`] over a [`Deployment`]. Serve with [`NativeFixture::spawn`].

use super::*;

use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};

/// The llm plane's instance name: its card and fees are keyed by it, and its lanes are qualified
/// by it.
const LLM_INSTANCE: &str = "llm";
/// The llm plane's root term (its D_ROOT_TERM): the top-level key its block is written under. The
/// plane's word, spelled by the test; core spells none.
const LLM_TERM: &str = "pools";

/// The prices a test states, written verbatim into the llm plane's block of the fixture's
/// deployment.
pub(crate) struct RateCard {
    /// The plane's `rate_card:` map, as the document writes it: model -> entry (`units:
    /// { input, output, cache_read, cache_write, .. }`).
    pub(crate) lanes: busbar_contract::json::Value,
    /// The plane's `fees: { per_request }` (flat cents per request).
    pub(crate) per_request_fee: i64,
}

impl RateCard {
    /// The card of a deployment that configures no model ([`Deployment::bare`]): no lane (a rate
    /// entry is keyed by a model defined under `pools.models`, or config apply refuses it) and no
    /// flat fee, so the deployment writes no llm block at all.
    pub(crate) fn unpriced() -> Self {
        Self {
            lanes: busbar_contract::json::json!({}),
            per_request_fee: 0,
        }
    }
}

/// What a test deploys on the fixture beyond its Store and plugin policy, which the fixture
/// stages itself.
pub(crate) struct Deployment {
    /// The test's prices.
    pub(crate) card: RateCard,
    /// Every other top-level section, as the operator writes `config.yaml` (YAML): `auth:`,
    /// `providers:`, plane blocks (the llm plane's `pools:` with its `models:` and groups ...),
    /// `identity-providers:`.
    pub(crate) sections: String,
    /// The provider catalog (`providers.yaml`) the deployment resolves against.
    pub(crate) catalog: String,
}

impl Deployment {
    /// A deployment that configures no plane and no provider, and whose data chain admits only
    /// the anonymous caller with no grant (an empty chain is refused: nobody could be admitted):
    /// the listener serves core's own public routes only.
    pub(crate) fn bare(card: RateCard) -> Self {
        Self {
            card,
            sections: "providers: {}\nauth: { chain: [anonymous] }\n".into(),
            catalog: "{}\n".into(),
        }
    }
}

/// One real native data listener over the application Store, its money book and its App. Every
/// [`NativeFixture::spawn`] serves the same listener on a fresh local socket.
pub(crate) struct NativeFixture {
    native: Arc<root::listener_native::NativeListener>,
    /// The node the listener posts every unit to, bound to [`NativeFixture::book`].
    pub(crate) node: Arc<root::plane_node::Node>,
    /// The money book the application Store bound before activation: its durability (journal,
    /// rate-card history), its response-intent service and its runtime journal.
    pub(crate) book: root::durability::NodeBook,
    /// The published App the listener serves (its governance mints and resolves keys).
    pub(crate) app: Arc<busbar_kernel::state::AppHandle>,
    /// What the served seats bill through and post to (the fixture node's end post).
    pub(crate) served: root::serve::Served,
    /// The llm plane's lanes of the resolved card, by model: exactly the test's
    /// [`RateCard::lanes`].
    pub(crate) rate_card: Option<std::collections::BTreeMap<String, config::RateEntryCfg>>,
    /// The llm plane's resolved per-request fee: exactly the test's [`RateCard::per_request_fee`].
    pub(crate) per_request_fee: i64,
    /// The boot's one request admission (`limits.max_inbound_concurrent`): its places and bytes.
    pub(crate) admission: Arc<ProcessAdmission>,
}

impl NativeFixture {
    /// The real native data listener the fixture serves: a test inside the listener's own module
    /// (`root::listener_native`) arrives a request on it in-process, as its connection would.
    pub(crate) fn listener(&self) -> &Arc<root::listener_native::NativeListener> {
        &self.native
    }

    /// Serve the listener on a new local socket until `shutdown` resolves.
    pub(crate) fn spawn(
        &self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = Listening::bind_stream("127.0.0.1:0", root_bind_limits())
            .expect("bind the fixture's local socket");
        let addr = listener.local_addr();
        let serving = tokio::spawn(serve_listener(
            listener,
            Arc::clone(&self.native),
            Arc::clone(&self.node),
            None,
            "test".into(),
            shutdown,
            None,
            true,
        ));
        (addr, serving)
    }

    /// A bearer for a fresh virtual data key named `name`, granted exactly the pools `pools`
    /// (`allowed_pools`; a key that states no grant reaches nothing, the deny-by-default grant
    /// rule), minted by the App's governance as the admin API mints one, valid for the mint
    /// policy's default key lifetime. The data chain's `keys` arm verifies it.
    pub(crate) async fn mint(&self, name: &str, pools: &[&str]) -> String {
        self.mint_key(name, pools).await.1
    }

    /// [`NativeFixture::mint`], with the key record the governance stored for it: a test that
    /// reads the key's own usage or its group names it by this record.
    pub(crate) async fn mint_key(
        &self,
        name: &str,
        pools: &[&str],
    ) -> (busbar_contract::records::VirtualKey, String) {
        let app = self.app.load();
        let governance = app
            .governance
            .as_ref()
            .expect("the App governs keys on the application Store");
        let now = busbar_kernel::store::now();
        let (key, secret) = governance
            .mint_signed_async(
                busbar_kernel::governance::NewKeySpec {
                    name: name.to_owned(),
                    plane_scopes: Some(
                        pools
                            .iter()
                            .map(|pool| busbar_contract::records::ScopeRef::of("pool", *pool))
                            .collect(),
                    ),
                    ..Default::default()
                },
                now + busbar_kernel::governance::mint_policy::DEFAULT_KEY_TTL_SECS,
                now,
            )
            .await
            .expect("mint a data key");
        let bearer = secret
            .expose(&busbar_kernel::seal::lend())
            .as_str()
            .to_owned();
        (key, bearer)
    }
}

/// The served seats of `native`, their billing and the node's posting site, composed over the
/// process `node` as a serving generation composes them (`min3_candidate::native_served`;
/// the initial boot's `serve::compose_native` is the same over the process node).
fn served_over(
    native: &Arc<root::min3_boot::Booted>,
    app: &busbar_kernel::state::App,
    node: &Arc<root::plane_node::Node>,
) -> root::serve::Served {
    let governance = app
        .governance
        .as_ref()
        .expect("the App governs its money on the application Store");
    let post = Arc::new(root::plane_node::NodeEndPost::new(Arc::clone(node)));
    let money = Arc::new(busbar_kernel::plane_driver::PlaneMoney::new(
        Arc::clone(governance),
        Arc::clone(&post) as Arc<dyn busbar_kernel::plane_driver::EndPost>,
    ));
    node.bind_native_money(&money);
    root::serve::Served {
        ports: native.seats.clone(),
        native: Some(Arc::clone(native)),
        billing: Some(
            busbar_kernel::plane_driver::port_billing::PortBilling::new(
                money,
                Arc::clone(governance),
                node.kernel_and_keys().1,
                Arc::new(busbar_kernel::plane_driver::CoreAudit),
            )
            .with_journal(Arc::clone(&post) as Arc<dyn busbar_kernel::plane_driver::HookJournal>),
        ),
        post: Some(post),
    }
}

/// Set in the child process a fixture test re-executes itself in ([`in_own_process`]).
const CHILD: &str = "BUSBAR_NATIVE_LISTENER_FIXTURE_CHILD";
/// What the child prints once its exercise returned: a child that ran no test never prints it.
const WITNESS: &str = "native-listener-fixture: exercised";
/// How long one fixture child may run, boot included.
const CHILD_TIMEOUT: Duration = Duration::from_secs(120);
/// How long one fixture step (an answer, a join at teardown) may take, the bound this file's
/// waits already use: well inside [`CHILD_TIMEOUT`], so a stuck step is named by its own
/// refusal instead of timing the whole child out.
const STEP: Duration = Duration::from_secs(10);

/// A fixture boots one whole deployment, and a process boots once: its process-wide rows (the
/// deployment id the host vtable keeps once, the connector's carrier hand-over) belong to that
/// one boot. So the calling test re-executes itself, alone, in a child process (`--exact` on the
/// test thread's name, [`CHILD`] set), and here judges the child: it must exit successfully
/// within [`CHILD_TIMEOUT`] and print [`WITNESS`]. Returns `true` in the child, which runs the
/// fixture.
///
/// The child's output is read while it runs, on its own thread: a child whose log outgrows the
/// pipe would otherwise block on its next write and be judged timed out, and a child that does
/// time out is judged with everything it printed, so the step it stopped at is named.
fn in_own_process() -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let name = std::thread::current()
        .name()
        .expect("the test runner names the fixture test's thread")
        .to_owned();
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().expect("the test binary's path"))
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("start the fixture test in its own process"),
    );
    // Each pipe is read on its own thread; a read ends when the child's end of the pipe closes:
    // at its exit, or once it is killed.
    fn drain(mut pipe: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut output = Vec::new();
            pipe.read_to_end(&mut output)
                .expect("read the fixture child's output");
            String::from_utf8_lossy(&output).into_owned()
        })
    }
    let reader = drain(child.0.stdout.take().expect("the fixture child's output"));
    let errors = drain(
        child
            .0
            .stderr
            .take()
            .expect("the fixture child's error output"),
    );
    let until = std::time::Instant::now() + CHILD_TIMEOUT;
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll the fixture child") {
            break Some(status);
        }
        if std::time::Instant::now() >= until {
            child.0.kill().expect("stop the timed-out fixture child");
            child.0.wait().expect("reap the timed-out fixture child");
            break None;
        }
        std::thread::park_timeout(Duration::from_millis(5));
    };
    let output = reader.join().expect("the fixture child's output reader");
    let errors = errors
        .join()
        .expect("the fixture child's error output reader");
    // The child's first panic, location and message, leads a failure: it is why the child failed.
    let mut lines = errors.lines();
    let why = lines
        .find(|line| line.contains("panicked at"))
        .map_or_else(String::new, |at| {
            format!("{} {}", lines.next().unwrap_or(""), at)
        });
    let status = status.unwrap_or_else(|| {
        panic!("the fixture child timed out after {CHILD_TIMEOUT:?}: {why}\n{output}\n{errors}")
    });
    assert!(
        status.success(),
        "the fixture child failed: {status}: {why}\n{output}\n{errors}"
    );
    assert!(
        output.contains(WITNESS)
            || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
        "the fixture child did not complete its exercise: {output}\n{errors}"
    );
    // What the child printed (a gate's measured counts) reaches the calling test's output.
    print!("{output}");
    eprint!("{errors}");
    false
}

/// Stage the application Store, boot the deployment in the production order, bind its money
/// book to the fixture node and serve the native data listener; hand them to `exercise`, then
/// join the generation workers and remove the staged directory. The calling test runs in its own
/// process ([`in_own_process`]).
pub(crate) async fn with_native_fixture<F, Fut>(deployment: Deployment, exercise: F)
where
    F: FnOnce(NativeFixture) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    with_native_fixture_mounting(deployment, Vec::new(), exercise).await;
}

/// [`with_native_fixture`], its data listener also serving `core_mounts` beside core's own routes
/// (`NativeListenerPlan::with_core_mounts`): the test's own handlers, sealed, admitted, routed
/// and answered by the real listener as core's own routes are.
pub(crate) async fn with_native_fixture_mounting<F, Fut>(
    deployment: Deployment,
    core_mounts: Vec<root::serve::CoreMount>,
    exercise: F,
) where
    F: FnOnce(NativeFixture) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    if !in_own_process() {
        return;
    }
    crate::dist_root_install::install();
    busbar_core_admin::install();
    // The operator credential's binding, installed as the production boot installs it.
    busbar_kernel::preflight::install_operator(root::auth_bindings::operator_binding());
    // A present rate card is judged against what the admitted plane images declared they bill,
    // as `main`'s `register_root` installs it: a card production refuses as incomplete never
    // boots here.
    busbar_kernel::config_validate::install_declared_units(root::migrate::declared_units);
    root::connector::install_io_reactor();

    let library = root::test_plugins::application_store_library();
    let module = root::test_plugins::native_image(&library).name;
    let manifest = root::test_plugins::native_manifest(
        "store",
        &library,
        root::test_plugins::FIXTURE_PUBLISHER,
    );
    let directory = root::test_plugins::scratch("native-listener-fixture");
    std::fs::write(
        directory.join("store.tar.gz"),
        root::test_plugins::signed(
            &crate::dist_root_install::release_key(),
            manifest,
            &std::fs::read(&library).expect("the application Store image reads"),
        ),
    )
    .expect("stage the signed application Store");
    let plugins = root::test_plugins::trusted_config(&directory);
    // JSON is YAML: the staged Store settings and plugin policy are written as flow values. The
    // document states the very plugin policy the Store is admitted under, so the grammar
    // admission gives at open is the one the document was read under (BUSBAR-3170).
    let document = format!(
        "store: {{ module: {module:?}, settings: {settings} }}\nplugins: {policy}\n{sections}",
        settings = busbar_contract::json::to_string(
            &root::test_plugins::application_store_settings(&directory)
        )
        .expect("the Store settings serialize"),
        policy = busbar_contract::json::to_string(&root::test_plugins::trusted_config_document(
            &directory
        ))
        .expect("the plugin policy serializes"),
        sections = priced_sections(&deployment.card, &deployment.sections),
    );

    // The start stage's images: every linked image of this build and the staged Store.
    let process = root::min3_boot::fixture::resources().expect("the test process's resources");
    let images = root::boot::images::fixture(process, &plugins)
        .expect("the fixture's admitted images supply its grammar");
    // The document is typed under the read that holds the admitted images, as the boot types it:
    // the attached read is what retains the resolved provider catalogs, which the lane tables
    // (`/stats`, the admin pool views, the scrape's lane series) are built from. A document only
    // bound to the grammar keeps no catalogs, and the App then holds no lane at all.
    let read = Arc::new(
        images
            .prepared_read(&config::grammar::PhaseOneIn::of(&plugins))
            .expect("the admitted images' prepared read"),
    );
    let mut deploy = config::deploy_from_yaml_str(&document, read.grammar())
        .expect("the fixture deployment parses");
    read.attach(&mut deploy)
        .expect("the read attaches to the document parsed under it");
    let defs = config::providers::catalog_from_str(&deployment.catalog, &images.grammar)
        .expect("the fixture's provider catalog parses");
    let provider_planes = root::min3_provider_plan::descriptors(&images)
        .expect("the admitted planes describe their providers");
    // RootCfg is not Clone (3e5b860ca5): each owner takes its own resolution of the one document.
    let resolve = || {
        let resolved = config::resolve_with_provider_planes(&deploy, &defs, &provider_planes)
            .expect("the fixture deployment resolves");
        (
            root::test_plugins::plaintext_listeners(resolved.config),
            resolved.catalogs,
        )
    };
    let (cfg, catalogs) = resolve();
    // The plane's native dials select their TLS configuration from the process connector's trust
    // store, which `main` installs from `outbound.tls` before it boots (`install_trust_store`). A
    // deployment that states `outbound.tls` (an https upstream under a private CA) installs it the
    // same way, or every verified dial is refused and the walk finds no upstream. One deployment
    // per process ([`in_own_process`]); a deployment stating nothing keeps the connector as is.
    if !cfg.outbound_tls.is_default() {
        let _ = root::connector::the();
        root::connector::install_trust_store(&cfg, false);
    }
    let guard = root::connector::dest_judge(&cfg).guard().clone();
    // The boot's one request admission (`limits.max_inbound_concurrent`): the process node's
    // terminal book is funded from it before any plane, book or listener exists, and the
    // listener admits under it, as at boot. The node is the process's own (`plane_node::node`):
    // the native dial charges its account; this process boots this one deployment ([`in_own_process`]).
    let budget = ProcessAdmission::new(cfg.limits.max_inbound_concurrent);
    let node = root::plane_node::node();
    node.rebind_terminal_storage(&budget);

    let (bootstrap, startup) = root::min3_boot::prepare_bootstrap(
        tokio::runtime::Handle::current(),
        process,
        images.clone(),
        &cfg,
        guard.clone(),
        None,
    )
    .await
    .expect("admit the signed application Store")
    .expect("the configured Store is an admitted MIN-3 image");
    let serving =
        root::min3_boot::prepare_serving(bootstrap, process, images, &cfg, &catalogs, guard)
            .await
            .expect("prepare every configured instance of the fixture deployment");
    let core = startup.store().expect("S6 retained the admitted Store");

    let rules =
        Arc::new(root::door_steps::Rules::default()) as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotation, limits) =
        busbar_kernel::appbuild::build_boot_app(busbar_kernel::appbuild::BootBuild {
            cfg: resolve().0,
            judged: None,
            plugins_cfg: plugins,
            overlay_path: None,
            base_hook_names: Default::default(),
            base_group_names: Default::default(),
            config_paths: (None, None),
            rules: &rules,
            boot_store: Arc::clone(&core),
            secret_resolver: serving.resolver(),
            narrator: Some(&serving.narration()),
        })
        .await
        .expect("build the boot App over the application Store");
    assert!(
        rotation.is_none(),
        "an initial boot prepares no credential rotation"
    );
    // The boot App's own preparation, in `boot_app::prepare`'s order: the money book, then the
    // App's hydration (the native audit owner over the Store, the planes' hydrate hooks), then
    // the rate activation.
    limits.stage_boot();
    let app = Arc::new(app);
    let book = root::boot::book(&app, &module)
        .await
        .expect("the application Store binds the money book before activation");
    busbar_kernel::admin::seam::record_boot(&app);
    busbar_kernel::boot::hydrate_all(&app)
        .await
        .expect("hydrate the boot App");
    let limits = limits
        .prepare_rates()
        .await
        .expect("prepare the fixture's rates")
        .confirm_activation()
        .await
        .expect("confirm the fixture's limits");

    node.bind_book(Arc::clone(&book.durability));
    // The node receives the original signed pages before any native admission, as at boot.
    node.bind_native_notary()
        .expect("bind the native audit notary to the money book");
    node.bind_response_intents(
        &core,
        book.response_intents
            .as_ref()
            .expect("the money book's response-intent signer")
            .clone(),
    )
    .expect("bind the same Store, journal and incarnation");
    let flusher = tokio::spawn(Arc::clone(&node).run_core_flusher());
    // The same durably confirmed generation becomes live before any producer starts.
    limits.keep().notify();

    let services = root::serve::compose(
        root::connector::dest_judge(&cfg) as Arc<dyn busbar_kernel::host_services::DestJudge>,
        &app,
        Arc::clone(&core),
    );
    let observers = root::export_observer::ExportObservers::new();
    let reservation = observers
        .reserve(serving.export_names())
        .expect("reserve the fixture's export observers");
    let (startup, mut workers, exports, native) = root::min3_boot::finish(
        serving,
        startup,
        services.kernel(),
        busbar_kernel::plane_driver::port_work::governed_binder(
            app.governance.clone(),
            app.role_bindings().clone(),
        ),
        Some(root::min3_boot::ServingEnvironment::new(&app)),
        &reservation,
    )
    .await
    .expect("open every configured plane, auth and transport instance");
    let export_registry = busbar_kernel::export::plugin::open_prepared(
        &cfg.export,
        &exports.calls(),
        Arc::clone(&app.amendments),
    )
    .expect("compose the fixture's export projections");
    let mut app = Arc::unwrap_or_clone(app);
    app.secret_resolver = Arc::clone(&native.resolver);
    // `/stats` and the admin member-set rows read the served path through the breakers these
    // seats record into (D5008), as the boot does.
    app.breaker_readout = Some(Arc::clone(&native.breakers));
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    root::min3_admin_auth::install(&mut app, Arc::clone(&native.auth), epoch)
        .expect("install the native admin authority");
    let mut app = busbar_kernel::export::plugin::assemble_routes(
        app,
        &cfg.export,
        native.seats.clone(),
        export_registry,
    )
    .expect("assemble the fixture's routes");

    let served = served_over(&native, &app, &node);
    // The core policy the listener is assembled under: core's own lines, then the mounted ones.
    let mut core_policy = root::min3_listener_plan::core_lines(&app, &served);
    core_policy.extend(
        core_mounts
            .iter()
            .map(|(path, method, auth, _)| (path.clone(), *method, *auth)),
    );
    let plan = root::min3_listener_plan::NativeListenerPlan::new(
        root::boot::ListenerNeeds {
            root_required: true,
            needs: Vec::new(),
            binds: vec![root::loader::boot::InboundBind {
                owner: root::loader::boot::BindOwner::Root,
                transport: String::new(),
                at: "listen".into(),
                listen: "127.0.0.1:0".parse().expect("a loopback socket address"),
                tls: None,
                max_conns: root_bind_limits().max_conns as u64,
            }],
        },
        &native.framers,
    )
    .expect("plan the fixture's one data listener")
    .with_core_mounts(core_mounts);
    let owners = root::min3_physical::SlotOwners {
        auth: Arc::clone(&native.auth),
        epoch,
        inventories: Arc::clone(&native.inventories),
        keys: node.kernel_and_keys().1,
        core: core_policy.into(),
    };
    let slots = plan
        .assemble(&app, &served, &owners)
        .expect("assemble every canonical public route before publishing the App");
    root::serve::install_native_slots(&mut app, slots).expect("install the listener slots");
    root::min3_candidate::install_initial(&mut app, Arc::clone(&native), Arc::clone(&services))
        .expect("retain the native generation's owners on the App");
    let port = Arc::clone(
        &plan
            .supplier("listen")
            .expect("the build assigns the data listener a transport")
            .port,
    );
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(Arc::new(app)));
    let native_listener = Arc::new(
        root::listener_native::NativeListener::new(
            Arc::clone(&handle),
            "listen".into(),
            Arc::clone(&port),
            root::listener_native::NativeAdmission {
                budget: Arc::clone(&budget),
                class: AdmissionClass::Data,
            },
            Arc::new(root::serve::native_slot),
            root::listener_native::NativeLimits {
                max_connections: root_bind_limits().max_conns,
                body_bytes: cfg.limits.request_body_max_bytes,
                stall_ms: None,
                handshake_timeout: root_bind_limits().handshake_timeout,
                request_timeout: Duration::from_secs(cfg.limits.request_body_read_timeout_secs),
                write_timeout: Duration::from_secs(cfg.limits.upstream_request_timeout_secs),
                drain_grace: busbar_kernel::detached::DETACHED_DRAIN_GRACE,
            },
            None,
        )
        .expect("validate the native socket factory"),
    );
    // After `Ready`, as at boot: the budget flusher (it confirms each unit's money checkpoint and
    // enters the fee-debt association), the planes, and the audit notary over the money book.
    let drain_clock = busbar_kernel::governance::drain::DrainClock::new(
        busbar_kernel::governance::drain::DRAIN_TIMEOUT,
    );
    let governance = handle.load().governance.clone();
    let (flusher_stop, _) = tokio::sync::broadcast::channel::<()>(1);
    let budget_flusher = governance.clone().map(|gov| {
        tokio::spawn(busbar_kernel::governance::run_budget_flusher(
            gov,
            flusher_stop.subscribe(),
            Some(Arc::clone(&handle)),
            Some(Arc::clone(&drain_clock)),
            None,
        ))
    });
    busbar_kernel::boot::start_planes(&handle).expect("start the fixture's planes");
    if let Some(audit) = &book.audit {
        // As at boot: no custody floor (unit custody is gone, main.rs).
        let floor: Option<root::durability::notary::FloorHints> = None;
        audit.start_notary(
            deploy.audit.seal_every,
            Arc::clone(&drain_clock),
            floor,
            Arc::clone(&book.durability),
        );
    }
    services.prepare_workers(&mut workers);
    let workers = workers.start();
    // The node's process pulse, as at boot: journal custody retries, the audit queue, the store
    // settle and the drive that advances and retires every installed native unit.
    served.spawn_ticks();
    exercise(NativeFixture {
        native: native_listener,
        node,
        book,
        app: handle,
        served,
        rate_card: llm_lanes(cfg.rate_card.as_ref()),
        per_request_fee: cfg
            .plane_fees
            .get(LLM_INSTANCE)
            .map_or(0, |fees| fees.per_request),
        admission: budget,
    })
    .await;
    tracing::info!("native listener fixture: the exercise returned; tearing the deployment down");
    tokio::time::timeout(STEP, workers.stop())
        .await
        .expect("the fixture's generation workers join within a step")
        .expect("join the fixture's generation workers");
    flusher.abort();
    if let Some(budget_flusher) = budget_flusher {
        // The shutdown drain's money order (`root::shutdown`): the stop broadcast starts the money
        // driver's drain passes; once the requests are done it is told to stop (`money_stop`),
        // runs the final budget and metering flushes and returns. Without the stop it would pass
        // until the drain clock's budget expired.
        let _ = flusher_stop.send(());
        drain_clock.set_requests_done();
        drain_clock.stop_money();
        tokio::time::timeout(STEP, budget_flusher)
            .await
            .expect("the budget flusher joins within a step")
            .expect("the budget flusher joins after its final flush");
    }
    drop(exports);
    drop(native);
    drop(startup);
    drop(core);
    std::fs::remove_dir_all(&directory).expect("remove the fixture's staged directory");
    println!("{WITNESS}");
}

/// The deployment's `sections` with the test's `card` written into the llm plane's block (its
/// `rate_card:` and `fees: { per_request }`), exactly as stated. A deployment that writes no llm
/// block and prices nothing is handed back unchanged: a card alone never configures the plane.
fn priced_sections(card: &RateCard, sections: &str) -> String {
    use busbar_contract::json::JsonContainerTrait as _;
    use busbar_contract::yaml::{MappingExt as _, Pairs, Value};
    let priced =
        card.lanes.as_object().is_none_or(|lanes| !lanes.is_empty()) || card.per_request_fee != 0;
    let mut document = match busbar_contract::yaml::from_str::<Value>(sections)
        .expect("the deployment's sections are YAML")
    {
        Value::Map(document) => document,
        Value::Null => Pairs::new(),
        other => panic!("the deployment's sections are a mapping: {other:?}"),
    };
    if document.get_key(LLM_TERM).is_none() && !priced {
        return sections.to_owned();
    }
    // JSON is YAML: the stated card is read as the document would read it, figure for figure.
    let lanes: Value = busbar_contract::yaml::from_str(&card.lanes.to_string())
        .expect("the stated rate card is YAML");
    let mut fees = Pairs::new();
    fees.insert_key(
        Value::from("per_request"),
        Value::from(card.per_request_fee),
    );
    if document.get_key(LLM_TERM).is_none() {
        document.insert_key(Value::from(LLM_TERM), Value::Map(Pairs::new()));
    }
    let block = document
        .get_key_mut(LLM_TERM)
        .expect("the llm block is written");
    if matches!(block, Value::Null) {
        *block = Value::Map(Pairs::new());
    }
    let Value::Map(block) = block else {
        panic!("the llm plane's `{LLM_TERM}:` block is a mapping: {block:?}");
    };
    assert!(
        block.get_key("rate_card").is_none() && block.get_key("fees").is_none(),
        "a test states its card through its RateCard, never in its sections"
    );
    block.insert_key(Value::from("rate_card"), lanes);
    block.insert_key(Value::from("fees"), Value::Map(fees));
    busbar_contract::yaml::to_string(&Value::Map(document)).expect("the priced sections write")
}

/// The llm plane's lanes of the resolved (composed) card, by model: each lane the card keys
/// `llm<SEP>model`, the plane's own card as the document stated it.
fn llm_lanes(
    card: Option<&std::collections::BTreeMap<String, config::RateEntryCfg>>,
) -> Option<std::collections::BTreeMap<String, config::RateEntryCfg>> {
    let prefix = format!(
        "{LLM_INSTANCE}{}",
        busbar_kernel::governance::PLANE_LANE_SEP
    );
    card.map(|card| {
        card.iter()
            .filter_map(|(lane, entry)| {
                lane.strip_prefix(prefix.as_str())
                    .filter(|model| !model.is_empty())
                    .map(|model| (model.to_owned(), entry.clone()))
            })
            .collect()
    })
}

/// The rate card a test states, parsed as the document reads it.
fn stated(
    lanes: &busbar_contract::json::Value,
) -> std::collections::BTreeMap<String, config::RateEntryCfg> {
    serde::Deserialize::deserialize(lanes).expect("the stated rate card is a card")
}

/// The fixture serves: its public liveness route answers over a real socket, the resolved rate
/// card is exactly the one the test stated, and a public probe leaves the money book empty.
#[tokio::test]
async fn native_listener_fixture() {
    // The listener's own refusals reach the test output.
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    // The prices this test states: the fixture configures no model, so its card prices no lane
    // (a rate entry is keyed by a configured model) and no request carries a flat fee.
    const PER_REQUEST_FEE: i64 = 0;
    let lanes = busbar_contract::json::json!({});
    let stated = stated(&lanes);
    with_native_fixture(
        Deployment::bare(RateCard {
            lanes,
            per_request_fee: PER_REQUEST_FEE,
        }),
        |fixture| async move {
            // An absent card and an empty one price the same: nothing.
            assert_eq!(
                fixture.rate_card.clone().unwrap_or_default(),
                stated,
                "the resolved rate card is exactly the stated one"
            );
            assert_eq!(fixture.per_request_fee, PER_REQUEST_FEE);
            assert!(
                fixture.book.response_intents.is_some(),
                "the money book carries the response-intent service the node is bound to"
            );
            assert!(
                fixture.app.load().governance.is_some(),
                "the App governs keys on the application Store"
            );

            let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
            let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
            let probe = reqwest::Client::new()
                .get(format!("http://{addr}{}", busbar_kernel::auth::LIVEZ_PATH))
                .send();
            let resp = tokio::time::timeout(STEP, probe)
                .await
                .expect("the native listener answers its liveness probe within a step")
                .expect("the native listener answers a real HTTP request");
            assert_eq!(resp.status(), 200);
            let body = tokio::time::timeout(STEP, resp.text())
                .await
                .expect("the liveness body arrives within a step")
                .expect("the liveness body reads");
            assert_eq!(body, "ok");
            assert_eq!(
                fixture.node.native_pending(),
                0,
                "a public probe opens no native unit"
            );
            assert_eq!(
                fixture.node.terminal_pending(),
                0,
                "a public probe leaves nothing in the terminal book"
            );

            shutdown_tx.send(()).expect("signal the listener to stop");
            tokio::time::timeout(std::time::Duration::from_secs(2), serving)
                .await
                .expect("the listener stops once shutdown fires")
                .expect("the listener task joins");
        },
    )
    .await;
}

/// A loopback upstream that answers every request with one OpenAI chat answer and counts the
/// POSTs it was sent.
pub(crate) struct ScriptedUpstream {
    pub(crate) port: u16,
    pub(crate) posts: Arc<std::sync::atomic::AtomicUsize>,
}

impl ScriptedUpstream {
    pub(crate) fn start(answer: String) -> Self {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind the scripted upstream");
        let port = listener.local_addr().expect("its address").port();
        let posts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&posts);
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let counted = Arc::clone(&counted);
                let answer = answer.clone();
                std::thread::spawn(move || {
                    let Some((head, _)) = crate::test_common::upstream::read_request(&mut conn)
                    else {
                        return;
                    };
                    if head.starts_with("POST ") {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    crate::test_common::upstream::respond(&mut conn, 200, &answer);
                });
            }
        });
        Self { port, posts }
    }
}

/// The plane deployment's one model, the only lane its card prices.
pub(crate) const MODEL: &str = "fixture-model";
/// The plane deployment's one pool, the anonymous caller's whole grant.
pub(crate) const POOL: &str = "fixture";
/// The serving fixture's one pool ([`with_native_fixture_serving`]): a request names it.
pub(crate) const SERVING_POOL: &str = "served";
/// The serving fixture's second pool over the same model: its own breaker cell, so a bench the
/// first pool's lane earned does not reach it (`docs/circuit-breaker.md`: one cell per pool and lane).
pub(crate) const SECOND_SERVING_POOL: &str = "served-apart";

/// A test's card entry `units` (class -> rate) completed with every other open class the linked
/// llm plane image declares (`D_USAGE_CLASS`), each at an explicit 0. A present card prices every
/// class its plane declares or is refused at boot (fail closed, #42), so a test that bills only
/// its own classes states the rest free through this call. The classes are read from the image,
/// never listed here (the one shared list, `native_admin::declared_lane_classes`, which the admin
/// fixture's `RateEntryCfg` form reads too); a class the test priced keeps its rate.
pub(crate) fn the_rest_free(
    mut units: busbar_contract::json::Value,
) -> busbar_contract::json::Value {
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueMutTrait as _};
    let entry = units
        .as_object_mut()
        .expect("a card entry's units are a mapping");
    for class in crate::distribution::rig::native_admin::declared_lane_classes()
        .iter()
        .map(String::as_str)
    {
        if !entry.contains_key(&class) {
            entry.insert(&class, busbar_contract::json::json!(0));
        }
    }
    units
}

/// The card the plane deployment states: [`MODEL`] per token, every other declared class
/// explicitly free ([`the_rest_free`]), no flat fee.
pub(crate) fn plane_card() -> RateCard {
    RateCard {
        lanes: busbar_contract::json::json!({ MODEL: {
            "units": the_rest_free(busbar_contract::json::json!({
                "input": 2000, "output": 8000, "cache_read": 0, "cache_write": 2000
            })),
        } }),
        per_request_fee: 0,
    }
}

/// One whole `units:` entry of an llm lane, as production accepts it: the four token classes at
/// the stated prices and every other class the plane declares stated explicitly free (0).
pub(crate) fn llm_lane_units(
    input: i64,
    output: i64,
    cache_read: i64,
    cache_write: i64,
) -> busbar_contract::json::Value {
    the_rest_free(busbar_contract::json::json!({
        "input": input, "output": output, "cache_read": cache_read, "cache_write": cache_write
    }))
}

/// One configured instance of the linked LLM plane (OpenAI dialect), its block under its root term
/// [`LLM_TERM`]: the provider `upstream` at the loopback `base_url` (plaintext, under the plane's
/// own audited acceptance) and `model` on it, with the deployment's `auth` section and any further
/// `groups` of the block (written at the block's indentation).
fn llm_deployment(
    card: RateCard,
    model: &str,
    base_url: &str,
    auth: &str,
    groups: &str,
) -> Deployment {
    Deployment {
        card,
        sections: format!(
            "{auth}providers:\n  upstream:\n    api_key: none\n{LLM_TERM}:\n  models:\n    \
             {model}:\n      provider: upstream\n  insecure_transport: {{ accept: plaintext, \
             reason: \"loopback scripted upstream\" }}\n{groups}"
        ),
        catalog: format!(
            "upstream:\n  protocol: openai\n  base_url: {base_url:?}\n  error_map: {{}}\n"
        ),
    }
}

/// The plane deployment of this file's own tests: [`MODEL`] on the loopback `upstream`, the
/// pool [`POOL`], and the anonymous caller granted exactly that pool.
pub(crate) fn plane_deployment(upstream: &ScriptedUpstream) -> Deployment {
    llm_deployment(
        plane_card(),
        MODEL,
        &format!("http://127.0.0.1:{}", upstream.port),
        &format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ \
             allowed_pools: [{POOL}] }}\n"
        ),
        &format!("  {POOL}:\n    members:\n      - {{ model: {MODEL} }}\n"),
    )
}

/// The fixture serving one configured instance of the linked LLM plane (OpenAI dialect): the
/// provider at the loopback `upstream` URL and `model` on it, priced by `card`, with the `keys`
/// data chain over a configured signing key (`auth.signing_key: { file: .. }`, the documented
/// reference) so [`NativeFixture::mint`] keys are verified, and two pools ([`SERVING_POOL`],
/// [`SECOND_SERVING_POOL`]) over `model`: a request names the pool, as callers address the gateway. Served and billed as
/// production composes it ([`served_over`]).
pub(crate) async fn with_native_fixture_serving<F, Fut>(
    card: RateCard,
    model: &str,
    upstream: &str,
    exercise: F,
) where
    F: FnOnce(NativeFixture) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    with_native_fixture_serving_keyed(card, model, upstream, None, exercise).await;
}

/// [`with_native_fixture_serving`] with the upstream provider carrying `upstream_key` as its api key
/// (a `file:` secret reference to a scratch file holding it) instead of `api_key: none`; `None` is
/// the keyless upstream.
pub(crate) async fn with_native_fixture_serving_keyed<F, Fut>(
    card: RateCard,
    model: &str,
    upstream: &str,
    upstream_key: Option<&str>,
    exercise: F,
) where
    F: FnOnce(NativeFixture) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    serving_keyed(card, model, upstream, upstream_key, None, |fixture, _| {
        exercise(fixture)
    })
    .await;
}

/// [`with_native_fixture_serving_keyed`] to an `https://` upstream whose private CA the operator trusts:
/// the provider carries no `insecure_transport` (so production's verified TLS is what dials) and
/// `allow_private: true` (a loopback origin), and `outbound.tls` lists `ca_pem` as a trust anchor for
/// `127.0.0.1` from a file in the fixture's scratch directory. `exercise` is also given the path of
/// the upstream key's secret file, to rewrite as an operator rotating the key does.
pub(crate) async fn with_native_fixture_serving_https<F, Fut>(
    card: RateCard,
    model: &str,
    upstream: &str,
    ca_pem: &str,
    upstream_key: &str,
    exercise: F,
) where
    F: FnOnce(NativeFixture, std::path::PathBuf) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    serving_keyed(
        card,
        model,
        upstream,
        Some(upstream_key),
        Some(ca_pem),
        exercise,
    )
    .await;
}

async fn serving_keyed<F, Fut>(
    card: RateCard,
    model: &str,
    upstream: &str,
    upstream_key: Option<&str>,
    trusted_ca: Option<&str>,
    exercise: F,
) where
    F: FnOnce(NativeFixture, std::path::PathBuf) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    if !in_own_process() {
        return;
    }
    let (keys, auth) = keyed_auth();
    let secret_file = keys.join("upstream-key");
    let mut deployment = llm_deployment(
        card,
        model,
        upstream,
        &auth,
        &format!(
            "  {SERVING_POOL}:\n    members:\n      - {{ model: {model} }}\n  \
             {SECOND_SERVING_POOL}:\n    members:\n      - {{ model: {model} }}\n"
        ),
    );
    if let Some(secret) = upstream_key {
        std::fs::write(&secret_file, secret).expect("write the upstream key");
        deployment.sections = deployment.sections.replace(
            "api_key: none",
            &format!(
                "api_key: {{ file: {:?} }}",
                secret_file.display().to_string()
            ),
        );
    }
    if let Some(ca_pem) = trusted_ca {
        // An https upstream under production's verified TLS: no plaintext acceptance, the origin
        // is loopback (`allow_private`), and the operator's private CA is a trust anchor for it.
        let ca_file = keys.join("upstream-ca.pem");
        std::fs::write(&ca_file, ca_pem).expect("write the upstream CA");
        let acceptance =
            "  insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n";
        assert!(
            deployment.sections.contains(acceptance),
            "the plaintext acceptance is stated"
        );
        deployment.sections = deployment
            .sections
            .replace(acceptance, "")
            .replace("    api_key:", "    allow_private: true\n    api_key:");
        deployment.sections.push_str(&format!(
            "outbound:\n  tls:\n    destinations:\n      - match: 127.0.0.1\n        trust_anchors: [ \
             {{ file: {:?} }} ]\n",
            ca_file.display().to_string()
        ));
    }
    with_native_fixture(deployment, move |fixture| exercise(fixture, secret_file)).await;
    std::fs::remove_dir_all(&keys).expect("remove the signing key's directory");
}

/// The fixture serving no plane and no provider, its data listener serving `core_mounts` beside
/// core's own routes ([`with_native_fixture_mounting`]), under the keyed data chain of
/// [`with_native_fixture_serving`] ([`keyed_auth`]): a [`NativeFixture::mint`] key is a verified
/// caller.
pub(crate) async fn with_native_fixture_keyed_mounting<F, Fut>(
    core_mounts: Vec<root::serve::CoreMount>,
    exercise: F,
) where
    F: FnOnce(NativeFixture) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    if !in_own_process() {
        return;
    }
    let (keys, auth) = keyed_auth();
    let deployment = Deployment {
        card: RateCard {
            lanes: busbar_contract::json::json!({}),
            per_request_fee: 0,
        },
        sections: format!("providers: {{}}\n{auth}"),
        catalog: "{}\n".into(),
    };
    with_native_fixture_mounting(deployment, core_mounts, exercise).await;
    std::fs::remove_dir_all(&keys).expect("remove the signing key's directory");
}

/// The keyed data chain of the serving fixtures: a scratch directory holding the signing key, and
/// the deployment's `identity-providers:` and `auth:` sections for the `keys` chain over it
/// (`auth.signing_key: { file: .. }`, the documented reference), so [`NativeFixture::mint`] keys
/// are verified. The caller removes the directory once the fixture returned.
fn keyed_auth() -> (std::path::PathBuf, String) {
    let keys = root::test_plugins::scratch("native-listener-fixture-signing-key");
    let signing_key = keys.join("signing-key");
    // A 32-byte key, hex, the form `--generate-signing-key` writes (the test key the SECREF-BOOT
    // fixture uses).
    std::fs::write(&signing_key, hex::encode([0x5a_u8; 32])).expect("write the signing key");
    // `keys` on the data chain needs an admin credential that can mint (BUSBAR-3115): the
    // first-party operator credential, named in `auth.admin_auth` with its 1.6 settings.
    let auth = format!(
        "identity-providers:\n  {operator}: {{ module: {operator}, settings: {{ sha256: \
         {digest:?} }} }}\nauth:\n  chain: [keys]\n  admin_auth: [{operator}]\n  \
         signing_key: {{ file: {key:?} }}\n",
        operator = busbar_kernel::test_hooks::operator::PROVIDER,
        digest = busbar_kernel::test_hooks::operator::SETTINGS_SHA256,
        key = signing_key.display().to_string()
    );
    (keys, auth)
}

/// The fixture booting `config`, a whole `config.yaml` as an operator or an upgrade wrote it, over
/// its provider `catalog`. Every section the document states boots as written, its prices
/// included, except the ones the fixture owns: the staged application Store and its plugin policy
/// stand in for the document's `store:` and `plugins:` (the money book lives in that Store), and
/// the keyed data chain of [`with_native_fixture_serving`] ([`keyed_auth`]) stands in for its
/// `identity-providers:` and `auth:`, so a [`NativeFixture::mint_key`] key is the account a
/// request is charged to. The llm plane's `rate_card:` and `fees:` are read out of the document's
/// block into the [`RateCard`] the fixture writes back figure for figure, so
/// [`NativeFixture::rate_card`] and [`NativeFixture::per_request_fee`] are the document's own.
pub(crate) async fn with_native_fixture_from_config<F, Fut>(
    config: &str,
    catalog: &str,
    exercise: F,
) where
    F: FnOnce(NativeFixture) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    if !in_own_process() {
        return;
    }
    let (keys, auth) = keyed_auth();
    with_native_fixture(configured(config, catalog, &auth), exercise).await;
    std::fs::remove_dir_all(&keys).expect("remove the signing key's directory");
}

/// The [`Deployment`] of [`with_native_fixture_from_config`]: `config` with the fixture's own
/// sections taken out and `auth` (YAML sections) written in, its llm card lifted into the
/// [`RateCard`].
fn configured(config: &str, catalog: &str, auth: &str) -> Deployment {
    use busbar_contract::yaml::{MappingExt as _, Value, ValueExt as _};
    let Value::Map(mut document) =
        busbar_contract::yaml::from_str::<Value>(config).expect("the config is YAML")
    else {
        panic!("the config is a mapping:\n{config}");
    };
    for owned in ["store", "plugins", "identity-providers", "auth"] {
        document.remove_key(owned);
    }
    let Value::Map(auth) =
        busbar_contract::yaml::from_str::<Value>(auth).expect("the auth is YAML")
    else {
        panic!("the auth sections are a mapping:\n{auth}");
    };
    for (section, value) in auth {
        document.insert_key(section, value);
    }
    let (lanes, per_request_fee) = match document.get_key_mut(LLM_TERM) {
        Some(Value::Map(block)) => {
            let lanes = block.remove_key("rate_card").map_or_else(
                || busbar_contract::json::json!({}),
                |lanes| {
                    busbar_contract::json::to_value(&lanes).expect("the document's card is JSON")
                },
            );
            let fees = block.remove_key("fees").unwrap_or(Value::Null);
            assert!(
                fees.as_mapping().is_none_or(|fees| fees
                    .iter()
                    .all(|(name, _)| name.as_str() == Some("per_request"))),
                "the llm plane's fees are its per-request fee alone: {fees:?}"
            );
            let fee = fees.at("per_request");
            let fee = if fee.is_null() {
                0
            } else {
                fee.as_i64()
                    .unwrap_or_else(|| panic!("the per-request fee is whole cents: {fee:?}"))
            };
            (lanes, fee)
        }
        None => (busbar_contract::json::json!({}), 0),
        Some(other) => panic!("the llm plane's `{LLM_TERM}:` block is a mapping: {other:?}"),
    };
    Deployment {
        card: RateCard {
            lanes,
            per_request_fee,
        },
        sections: busbar_contract::yaml::to_string(&Value::Map(document))
            .expect("the configured sections write"),
        catalog: catalog.to_owned(),
    }
}

/// The key's whole-life bucket as the money book holds it, once every pending budget is
/// flushed: its admission count, its token count and its spend (cents, the flat fee included).
pub(crate) async fn charged(
    fixture: &NativeFixture,
    key: &str,
) -> (u64, busbar_contract::Count, i64) {
    let app = fixture.app.load();
    let governance = app
        .governance
        .as_ref()
        .expect("the App governs its money on the application Store");
    let usage = governance
        .derived_bucket_usage_async(
            &app.cost,
            key,
            busbar_kernel::governance::WINDOW_TOTAL,
            true,
            busbar_kernel::store::now(),
        )
        .await
        .expect("the key's bucket reads");
    (
        usage.requests,
        usage.unit_count("tokens"),
        usage.spend_cents,
    )
}

/// The chat answer the scripted upstream gives every call.
pub(crate) const CHAT_ANSWER: &str = r#"{"id":"chatcmpl-fixture","object":"chat.completion","created":1,"model":"fixture-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}"#;

/// One anonymous OpenAI chat call naming `model`, over a real socket: its status and body.
async fn chat(addr: std::net::SocketAddr, model: &str) -> (u16, String) {
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"model":"{model}","messages":[{{"role":"user","content":"ping"}}]}}"#
        ))
        .send()
        .await
        .expect("the native listener answers the chat call");
    let status = resp.status().as_u16();
    (status, resp.text().await.expect("the chat answer reads"))
}

/// Wait until no native unit is installed on the node and its terminal book is empty.
pub(crate) async fn retired(node: &root::plane_node::Node) {
    let gone = tokio::time::timeout(Duration::from_secs(10), async {
        while node.native_pending() != 0 || node.terminal_pending() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        gone.is_ok(),
        "the unit retires: {} installed, {} in the terminal book, {} money units open",
        node.native_pending(),
        node.terminal_pending(),
        node.native_open_unit_count()
    );
}

/// The sealed audit records the money book holds.
fn sealed(fixture: &NativeFixture) -> Vec<busbar_contract::caps::Outcome> {
    fixture
        .book
        .durability
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .audit_records()
        .iter()
        .map(|record| record.outcome.unit_end.clone())
        .collect()
}

/// Wait until the money book holds more than `before` sealed records; then exactly the ones
/// sealed since.
async fn sealed_since(
    fixture: &NativeFixture,
    before: usize,
) -> Vec<busbar_contract::caps::Outcome> {
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while sealed(fixture).len() <= before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    // Anything still in flight is sealed by now, so a second record cannot hide behind the first.
    tokio::time::sleep(Duration::from_millis(200)).await;
    sealed(fixture).split_off(before)
}

/// The fixture serves a configured plane: an anonymous OpenAI chat call on the deployment's one
/// pool is admitted through the native data listener, installed on the fixture node
/// (`Node::install_native`), served by the linked LLM plane image from the loopback upstream
/// exactly once, sealed once as completed, and retired: nothing stays installed, open or in the
/// terminal book.
#[tokio::test]
async fn native_listener_fixture_serves_a_configured_plane() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    let posts = Arc::clone(&upstream.posts);
    with_native_fixture(plane_deployment(&upstream), |fixture| async move {
        assert_eq!(
            fixture.rate_card.clone().unwrap_or_default(),
            stated(&plane_card().lanes),
            "the resolved rate card is exactly the stated one"
        );
        assert_eq!(fixture.per_request_fee, plane_card().per_request_fee);
        assert!(
            !fixture.served.ports.is_empty(),
            "the configured plane is served through its seat"
        );
        assert!(
            fixture.served.billing.is_some(),
            "the served seats bill through the money book"
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = sealed(&fixture).len();
        let (status, body) = chat(addr, POOL).await;
        assert_eq!(status, 200, "the configured plane serves the call: {body}");
        assert_eq!(
            posts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the call reached the upstream exactly once"
        );
        retired(&fixture.node).await;
        let records = sealed_since(&fixture, before).await;
        assert!(
            matches!(
                records.as_slice(),
                [busbar_contract::caps::Outcome::Completed]
            ),
            "the served unit seals exactly one completed record: {records:?}"
        );
        assert_eq!(fixture.node.native_open_unit_count(), 0, "its money closed");

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// CONSUMER ROW, LEDGER M-1 (OWED-095 F:107, PROOF-093-F:107; the cut
/// `an_unknown_route_is_refused_before_admission_and_opens_no_hold`), end to end through the
/// fixture: a chat call naming a model no route serves is refused not-found, reaches no upstream,
/// leaves no native unit installed, no money open and no node hold, and is sealed exactly once as
/// a refusal with no destination.
#[tokio::test]
async fn native_listener_fixture_refuses_an_unknown_route_before_admission_and_opens_no_hold() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    let posts = Arc::clone(&upstream.posts);
    with_native_fixture(plane_deployment(&upstream), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = sealed(&fixture).len();
        let (status, body) = chat(addr, "nowhere").await;
        assert_eq!(
            posts.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no upstream is dialled"
        );
        retired(&fixture.node).await;
        assert_eq!(
            fixture.node.native_open_unit_count(),
            0,
            "its money facts closed at its end"
        );
        assert_eq!(
            fixture
                .served
                .post
                .as_ref()
                .expect("the fixture's end post")
                .open_units(),
            0,
            "no node hold remains"
        );
        let records = sealed_since(&fixture, before).await;
        assert!(
            matches!(
                records.as_slice(),
                [busbar_contract::caps::Outcome::Refused(
                    _,
                    busbar_contract::caps::ReasonCode::NoDestination
                )]
            ),
            "the refusal is sealed once, with no destination: {records:?}"
        );
        // The caller is told no route serves the model (404 no_destination), never that an
        // upstream failed (502): nothing was dialled.
        assert_eq!(status, 404, "no route serves the model: {body}");

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// A pool the plane deployment serves ([`MODEL`] is its member) and grants nobody.
const UNGRANTED_POOL: &str = "ungranted";

/// The 403 twin of the unknown-route refusal: a chat call naming a pool the deployment serves
/// but the anonymous caller holds no grant of is refused not-granted (403 scope_denied) before
/// any money, reaches no upstream, leaves no native unit installed, no money open and no node
/// hold, and is sealed exactly once as a scope refusal.
#[tokio::test]
async fn native_listener_fixture_refuses_an_ungranted_pool_before_admission_and_opens_no_hold() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    let posts = Arc::clone(&upstream.posts);
    let deployment = llm_deployment(
        plane_card(),
        MODEL,
        &format!("http://127.0.0.1:{}", upstream.port),
        &format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ \
             allowed_pools: [{POOL}] }}\n"
        ),
        &format!(
            "  {POOL}:\n    members:\n      - {{ model: {MODEL} }}\n  \
             {UNGRANTED_POOL}:\n    members:\n      - {{ model: {MODEL} }}\n"
        ),
    );
    with_native_fixture(deployment, |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = sealed(&fixture).len();
        let (status, body) = chat(addr, UNGRANTED_POOL).await;
        assert_eq!(
            posts.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no upstream is dialled"
        );
        retired(&fixture.node).await;
        assert_eq!(
            fixture.node.native_open_unit_count(),
            0,
            "its money facts closed at its end"
        );
        assert_eq!(
            fixture
                .served
                .post
                .as_ref()
                .expect("the fixture's end post")
                .open_units(),
            0,
            "no node hold remains"
        );
        let records = sealed_since(&fixture, before).await;
        assert!(
            matches!(
                records.as_slice(),
                [busbar_contract::caps::Outcome::Refused(
                    _,
                    busbar_contract::caps::ReasonCode::ScopeDenied
                )]
            ),
            "the refusal is sealed once, as not granted: {records:?}"
        );
        // The caller is told its key may not use the pool (403), never that it does not exist
        // (it does) nor that an upstream failed (nothing was dialled).
        assert_eq!(status, 403, "the pool is not granted: {body}");

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// Calls of the admission-return run: many times the 64 entries one native pulse examines.
const RETURN_CALLS: usize = 2048;
/// Kept-alive clients the run's calls are spread over, so they finish faster than one pulse a
/// second could ever retire them.
const RETURN_CLIENTS: usize = 32;
/// How long after the last answer every finished call must have given its admission back: a few
/// of the node's one-second ticks, far less than `RETURN_CALLS / 64` of them.
const RETURN_WITHIN: Duration = Duration::from_secs(4);
/// The correctness half's bound on the same give-back: generous (well above the old 64-a-second
/// pace's `RETURN_CALLS / 64` seconds), so only an admission that is never given back fails it.
const RETURN_EVENTUALLY: Duration = Duration::from_secs(60);

/// SPEED-CHATCAP (perf STATEMENT-5 blocker): the admission-return run, shared by its correctness
/// half and its timing half (the perf cap).
///
/// Every native unit stays installed on the node, holding its request's admission (one of the
/// data listeners' `max_inbound_concurrent` places), until the node's pulse retires it. The pulse
/// ran once a second over at most 64 entries, and the journal-progress pulse it is also woken by
/// was lost whenever it fired during a drive (the drive's own journal confirmations fire it), so
/// the node retired at most 64 finished calls a second. A kept-alive chat run faster than that
/// filled the 8,160 data places with finished calls: on 1.6.0 release every call from about call
/// 8,672 (8,160 + 64 a second) on was answered 503 "The gateway is at capacity", and each further
/// second let 64 more through.
///
/// The perf fixture's shape (the anonymous caller, the llm plane on a loopback upstream, the
/// default limits): [`RETURN_CALLS`] chat calls over [`RETURN_CLIENTS`] kept-alive clients, each
/// call answered whole before that client's next. Every call is answered 200; within `within` of
/// the last answer nothing is installed on the node and its terminal book is empty (every
/// admission was given back), and no unit's money is left open.
async fn run_admission_return(within: Duration) {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    with_native_fixture(plane_deployment(&upstream), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let started = std::time::Instant::now();
        let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut clients = tokio::task::JoinSet::new();
        for _ in 0..RETURN_CLIENTS {
            let next = Arc::clone(&next);
            clients.spawn(async move {
                let client = reqwest::Client::new();
                loop {
                    let call = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    if call > RETURN_CALLS {
                        return;
                    }
                    let resp = client
                        .post(format!("http://{addr}/v1/chat/completions"))
                        .header("content-type", "application/json")
                        .body(format!(
                            r#"{{"model":"{POOL}","messages":[{{"role":"user","content":"hi"}}]}}"#
                        ))
                        .send()
                        .await
                        .expect("the native listener answers the chat call");
                    let status = resp.status().as_u16();
                    let body = resp.text().await.expect("the chat answer reads");
                    assert_eq!(
                        status, 200,
                        "call {call} of {RETURN_CALLS} is served, not refused for want of the \
                         places finished calls still hold: {body}"
                    );
                }
            });
        }
        while let Some(joined) = clients.join_next().await {
            joined.expect("every client's calls are served");
        }
        let served = started.elapsed();
        let last = std::time::Instant::now();
        while fixture.node.native_pending() != 0 || fixture.node.terminal_pending() != 0 {
            assert!(
                last.elapsed() < within,
                "{RETURN_CALLS} calls answered in {served:?}; {:?} after the last answer {} \
                 finished calls are still installed and {} entries are in the terminal book, each \
                 holding its request's admission",
                last.elapsed(),
                fixture.node.native_pending(),
                fixture.node.terminal_pending()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            fixture.node.native_open_unit_count(),
            0,
            "their money closed"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// The correctness half of the admission-return run (gating): every one of [`RETURN_CALLS`]
/// kept-alive chat calls is answered 200, every finished call gives its admission back (bounded
/// only by the generous [`RETURN_EVENTUALLY`]), and no unit's money is left open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_listener_fixture_serves_every_call_and_gives_back_every_admission() {
    run_admission_return(RETURN_EVENTUALLY).await;
}

/// The timing half of the admission-return run: a finished call gives its process admission back
/// promptly, however many calls finished before it, within [`RETURN_WITHIN`] of the last answer.
// PERF-CAP: wall-clock bound on admission give-back after the last of 2,048 calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_listener_fixture_gives_back_every_finished_calls_admission_promptly() {
    run_admission_return(RETURN_WITHIN).await;
}

/// A loopback upstream that holds its one session open: on the POST it signals `arrived`, then
/// answers [`CHAT_ANSWER`] only once the test sends on `release`.
struct HeldUpstream {
    port: u16,
    arrived: std::sync::mpsc::Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
}

impl HeldUpstream {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the held upstream");
        let port = listener.local_addr().expect("its address").port();
        let (arrived_tx, arrived) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let Some(mut conn) = listener.incoming().flatten().next() else {
                return;
            };
            let Some((head, _)) = crate::test_common::upstream::read_request(&mut conn) else {
                return;
            };
            if head.starts_with("POST ") && arrived_tx.send(()).is_ok() && release_rx.recv().is_ok()
            {
                crate::test_common::upstream::respond(&mut conn, 200, &CHAT_ANSWER);
            }
        });
        Self {
            port,
            arrived,
            release,
        }
    }
}

/// Every line the process's subscriber writes, kept for the test to read and echoed to stderr.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // Echoed, so a failing child still prints every line it logged.
        std::io::Write::write_all(&mut std::io::stderr(), bytes)?;
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// LEDGER M-13, the session-unit half (cut-root SWEEP:463, the cut
/// `a_session_terminal_stage_refusal_fails_finish`), end to end through the fixture: a session
/// unit is admitted and its upstream session held open; the journal then stops staging, and the
/// session ends. Its terminal stage is refused, so its finish fails (the connection ends with the
/// terminal-stage failure), no audit line is sealed, the audit chain does not advance, and the
/// unit is never retired as finished: its custody stays on the Node for the pulse.
#[tokio::test]
async fn a_session_terminal_stage_refusal_fails_finish() {
    if !in_own_process() {
        return;
    }
    let captured = Captured::default();
    let lines = captured.clone();
    tracing_subscriber::fmt()
        .with_writer(move || lines.clone())
        .with_ansi(false)
        .init();
    let upstream = HeldUpstream::start();
    let deployment = plane_deployment(&ScriptedUpstream {
        port: upstream.port,
        posts: Arc::default(),
    });
    with_native_fixture(deployment, |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = sealed(&fixture).len();
        let next_seq = || {
            fixture
                .book
                .durability
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record
                .next_seq()
        };
        // The boot notary certifies its live key with one chain line staged after boot. Its boot
        // gate ends only once that line is confirmed, so no boot line is in flight once the
        // session starts.
        let audit = fixture
            .book
            .audit
            .as_ref()
            .expect("the fixture runs the audit notary");
        let settled = tokio::time::timeout(STEP, async {
            while !audit.boot_ready() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            settled.is_ok(),
            "the notary's boot gate ends before the session"
        );
        let call = tokio::spawn(chat(addr, POOL));
        let HeldUpstream {
            arrived, release, ..
        } = upstream;
        tokio::task::spawn_blocking(move || arrived.recv_timeout(STEP))
            .await
            .expect("the arrival wait joins")
            .expect("the session reaches its upstream and is held open");
        assert_ne!(
            fixture.node.native_pending(),
            0,
            "the session unit is installed on the node while its session is open"
        );

        fixture
            .book
            .runtime_journal
            .stop_staging()
            .expect("the journal stops staging");
        // The chain's position once nothing more can stage. Boot keeps linking lines of its own
        // while the session is open (the notary's certificate of this boot's live key is a chain
        // line, `Durability::stage_notary_key`, and enters no unit's sealed ring), so a position
        // read before the stop is not the one the session's terminal stage was refused at.
        let chain = next_seq();
        release.send(()).expect("release the held session");
        let (status, body) = call.await.expect("the call joins");
        assert_eq!(
            status, 200,
            "the answer was delivered before its end: {body}"
        );

        assert!(
            sealed_since(&fixture, before).await.is_empty(),
            "a refused terminal stage seals no line"
        );
        assert_eq!(
            next_seq(),
            chain,
            "a refused terminal stage does not advance the chain"
        );
        assert_ne!(
            fixture.node.native_pending() + fixture.node.terminal_pending(),
            0,
            "a unit whose terminal stage was refused is not retired as finished"
        );
        let failed = tokio::time::timeout(STEP, async {
            loop {
                let text = String::from_utf8_lossy(
                    &captured
                        .0
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                )
                .into_owned();
                if text.contains("native unit terminal stage refused") {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            failed.is_ok(),
            "the session unit's finish fails with its refused terminal stage"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
