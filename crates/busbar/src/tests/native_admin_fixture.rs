// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHARED NATIVE ADMIN SERVING FIXTURE (ADMIN-SERVED-HARNESS): a test's whole deployment
//! booted in-process in the production boot's own order (`main.rs`, as the native-listener
//! fixture `native_listener_fixture::with_native_fixture` composes it) and served on its native
//! listeners, so every admin request arrives exactly as at boot: through the `admin_listen`
//! native listener, with its charged request snapshot and request lease, judged by the native
//! admin authority (`min3_admin_auth::install`) over the deployment's opened auth instances.
//!
//! An App served by `build_router` under a plain `axum::serve` has no native admin authority,
//! so the operator credential is judged by the legacy chain, which cannot verify an operator
//! auth instance (401); installing the authority alone answers 503, because the per-request
//! native context exists only on a request the native listener admitted. Nothing here relaxes
//! either: the fixture serves what the product serves.
//!
//! The order: `min3_boot::prepare_bootstrap` (the Store), the plugin floor and the principal
//! transition guard, `min3_boot::prepare_serving`, the boot App over the Store's overlay
//! (`appbuild::build_boot_app`), its money book, startup hydration, `min3_boot::finish` (every
//! configured plane, auth, secret and transport instance), the native admin authority, the
//! listener plan of the deployment's own binds (`door_steps::listener_needs`) and its slots, the
//! native candidate factory every admin apply prepares its next generation through, the admin
//! router with its node routes, and one native listener per bind on a fresh loopback socket.
//!
//! A deployment boots once per process (its process-wide rows belong to that one boot): a caller
//! runs in a process of its own, as every served admin test does.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::JsonValueTrait as _;
use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};

/// The stored audit chain verified end to end as a third party would (hash links, stamp signatures).
#[path = "support/audit_chain.rs"]
pub(crate) mod audit_chain;

/// The 2 s stall rule (BUSBAR-2060) driven on tokio virtual time over a real node and flusher.
#[cfg(test)]
#[path = "support/flusher_stall.rs"]
pub(crate) mod flusher_stall;

/// An edit applied to the built boot App before its admin authority and listener slots are
/// assembled over it (what the files it was started from say, a section it serves).
type Edit = Box<dyn FnOnce(&mut busbar_kernel::state::App)>;

/// A decorator over the persistence backend the boot opens for the configured Store.
type StoreDecorator = Arc<
    dyn Fn(
            busbar_contract::persistence::axis::OpenedBackend,
        ) -> busbar_contract::persistence::axis::OpenedBackend
        + Send
        + Sync,
>;

/// A wrapper over the root rules the served App is published with (a test that observes or
/// shapes one rule's answer while every other rule is the deployment's own).
type WrapRules = Box<
    dyn FnOnce(
        Arc<dyn busbar_kernel::appbuild::RootRules>,
    ) -> Arc<dyn busbar_kernel::appbuild::RootRules>,
>;

/// Author the auth section before a deployment is cloned into boot input, base files or an
/// apply body. The data listener requires core-issued credentials; admin admission retains
/// the bound operator instance. No implicit open relay is introduced by the serving fixture.
pub(crate) fn operator_auth(
    operator: &str,
    signing_key: &std::path::Path,
) -> busbar_contract::json::Value {
    busbar_contract::json::json!({
        "chain": ["keys"],
        "admin_auth": [operator],
        "signing_key": {"file": signing_key},
    })
}

/// What a test serves: its whole configuration document and plugin policy, and the boot inputs
/// the production boot derives from the files it was started from.
pub(crate) struct AdminServing {
    document: busbar_contract::json::Value,
    plugins: busbar_kernel::config::PluginsCfg,
    overlay: bool,
    base_hook_names: HashSet<String>,
    base_group_names: HashSet<String>,
    config_paths: (Option<PathBuf>, Option<PathBuf>),
    providers: Option<std::collections::HashMap<String, busbar_kernel::config::ProviderDef>>,
    book: bool,
    /// Bind each listener at the address the document configures (`listen`, `admin_listen`)
    /// instead of a fresh loopback port.
    configured_binds: bool,
    edits: Vec<Edit>,
    route_edits: Vec<Edit>,
    wrap_rules: Option<WrapRules>,
    store_decorator: Option<StoreDecorator>,
}

impl AdminServing {
    /// The configuration `document` (every top-level section, `store:` and `plugins:` included)
    /// under the plugin policy `plugins`, with the Store's configuration overlay, as a writable
    /// deployment boots.
    pub(crate) fn new(
        document: impl serde::Serialize,
        plugins: busbar_kernel::config::PluginsCfg,
    ) -> Self {
        let mut document = busbar_contract::json::to_value(&document)
            .expect("the deployment document is a JSON value");
        exact_numbers(&mut document);
        Self {
            document,
            plugins,
            overlay: true,
            base_hook_names: HashSet::new(),
            base_group_names: HashSet::new(),
            config_paths: (None, None),
            providers: None,
            book: true,
            configured_binds: false,
            edits: Vec::new(),
            route_edits: Vec::new(),
            wrap_rules: None,
            store_decorator: None,
        }
    }

    /// Boot with no configuration overlay (a locked configuration).
    #[must_use]
    pub(crate) fn without_overlay(mut self) -> Self {
        self.overlay = false;
        self
    }

    /// The hook names the base configuration files define.
    #[must_use]
    pub(crate) fn base_hooks(mut self, names: HashSet<String>) -> Self {
        self.base_hook_names = names;
        self
    }

    /// The group names the base configuration files define.
    #[must_use]
    pub(crate) fn base_groups(mut self, names: HashSet<String>) -> Self {
        self.base_group_names = names;
        self
    }

    /// The `config.yaml` and `providers.yaml` the App was started from.
    #[must_use]
    pub(crate) fn config_paths(
        mut self,
        config: Option<PathBuf>,
        providers: Option<PathBuf>,
    ) -> Self {
        self.config_paths = (config, providers);
        self
    }

    /// Bind no money book at preparation: the test binds the rate-card history (`ROOT_RATE_CARD`)
    /// itself, and [`Prepared::serve`] then binds the book over that kept history
    /// (`boot::book_over_kept_prices`) and confirms the limits.
    #[must_use]
    pub(crate) fn without_book(mut self) -> Self {
        self.book = false;
        self
    }

    /// Bind each listener at the address the document configures (`listen`, `admin_listen`), as
    /// the production boot does, instead of a fresh loopback port: for a deployment whose
    /// configuration publishes its own addresses (`public_url`, the issuer's approval pages on
    /// `admin_listen`), so what it publishes is where it is reached.
    #[must_use]
    pub(crate) fn at_configured_binds(mut self) -> Self {
        self.configured_binds = true;
        self
    }

    /// The provider catalog (`providers.yaml`) the deployment resolves against (default: none).
    #[must_use]
    pub(crate) fn providers(
        mut self,
        definitions: std::collections::HashMap<String, busbar_kernel::config::ProviderDef>,
    ) -> Self {
        self.providers = Some(definitions);
        self
    }

    /// The serving App configures the plane section `section` (a fixture plane's).
    #[must_use]
    #[allow(dead_code)] // TODO(lint-debt): test helper with no remaining caller; delete with its callers.
    pub(crate) fn probe_plane(self, section: &'static str) -> Self {
        self.edit(move |app| {
            app.plane_sections
                .get_or_insert_with(Default::default)
                .insert(section);
        })
    }

    /// The files the App was started from, in `directory`, are edited on disk into a document
    /// that cannot be read: what a reload reads is that, not the serving generation.
    #[must_use]
    #[allow(dead_code)] // TODO(lint-debt): test helper with no remaining caller; delete with its callers.
    pub(crate) fn broken_disk(self, directory: &std::path::Path) -> Self {
        let config_path = directory.join("config.yaml");
        let providers_path = directory.join("providers.yaml");
        std::fs::write(&config_path, "this: [is not: valid: yaml\n").expect("write config");
        std::fs::write(&providers_path, "providers: {}\n").expect("write providers");
        self.edit(move |app| {
            app.config_path = Some(config_path);
            app.providers_path = Some(providers_path);
        })
    }

    /// Apply `edit` to the built boot App before it is served.
    #[must_use]
    pub(crate) fn edit(
        mut self,
        edit: impl FnOnce(&mut busbar_kernel::state::App) + 'static,
    ) -> Self {
        self.edits.push(Box::new(edit));
        self
    }

    /// Apply `edit` to the App once its export routes are assembled (`assemble_routes`, which
    /// rebuilds the route table from the opened export instances): a route the test states as an
    /// admitted export instance would declare it.
    #[must_use]
    pub(crate) fn edit_routes(
        mut self,
        edit: impl FnOnce(&mut busbar_kernel::state::App) + 'static,
    ) -> Self {
        self.route_edits.push(Box::new(edit));
        self
    }

    /// Publish the served App with its root rules wrapped by `wrap`: [`Prepared::serve`] hands
    /// it the deployment's own rules (already over the native listeners and candidate factory)
    /// and installs what it returns. The wrapper must forward every rule it does not shape.
    #[must_use]
    pub(crate) fn wrap_rules(
        mut self,
        wrap: impl FnOnce(
                Arc<dyn busbar_kernel::appbuild::RootRules>,
            ) -> Arc<dyn busbar_kernel::appbuild::RootRules>
            + 'static,
    ) -> Self {
        self.wrap_rules = Some(Box::new(wrap));
        self
    }

    /// Admit the configured Store over the backend `decorate` returns for the one the boot opens
    /// (a test observes or shapes every persistence call the served deployment makes, the admin
    /// requests' commits among them).
    #[must_use]
    pub(crate) fn decorate_store(
        mut self,
        decorate: impl Fn(
                busbar_contract::persistence::axis::OpenedBackend,
            ) -> busbar_contract::persistence::axis::OpenedBackend
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.store_decorator = Some(Arc::new(decorate));
        self
    }
}

/// The struct name the old lexeme-keeping JSON library (`arbitrary_precision`, the workspace row)
/// serializes every number under, with one field of the same name holding the lexeme. A document
/// built with that library reaches the facade's writer, which keeps only its own token, as this
/// one-entry map instead of a number.
const OLD_LEXEME_NUMBER: &str = "$serde_json::private::Number";

/// Every old-library number token map in `value` becomes the number its lexeme spells, exactly
/// (the facade reads the lexeme), so the deployment reads `budget: 20000` as 20000 whichever
/// library built the document. No configuration key is spelled like the token.
fn exact_numbers(value: &mut busbar_contract::json::Value) {
    use busbar_contract::json::JsonValueMutTrait as _;
    let lexeme = value
        .as_object()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.get(&OLD_LEXEME_NUMBER))
        .and_then(|lexeme| lexeme.as_str())
        .map(str::to_owned);
    if let Some(lexeme) = lexeme {
        *value = busbar_contract::json::parse_value(lexeme.as_bytes())
            .expect("the old library writes a JSON number lexeme");
    } else if let Some(items) = value.as_array_mut() {
        items.iter_mut().for_each(exact_numbers);
    } else if let Some(members) = value.as_object_mut() {
        members
            .iter_mut()
            .for_each(|(_, member)| exact_numbers(member));
    }
}

/// `document` as the deployment boots it ([`AdminServing::new`]): the JSON value with every
/// old-library number token read as its exact number. A test writing the `config.yaml` its
/// deployment reads writes this, so the file states the numbers the boot read, not token maps.
pub(crate) fn exact_document(document: impl serde::Serialize) -> busbar_contract::json::Value {
    let mut document = busbar_contract::json::to_value(&document)
        .expect("the deployment document is a JSON value");
    exact_numbers(&mut document);
    document
}

/// The served deployment: its admin listener's address, its data listener's address, the admin
/// serving task, and (through [`Kept`]) the published App, the money book and every owner kept
/// for as long as it serves.
pub(crate) struct ServedAdmin {
    /// The `admin_listen` native listener's socket: every admin request goes here.
    pub(crate) addr: std::net::SocketAddr,
    /// The `listen` (data) native listener's socket.
    pub(crate) data_addr: std::net::SocketAddr,
    /// The admin listener's serving task (abort it to stop serving admin).
    pub(crate) handle: tokio::task::JoinHandle<()>,
    kept: Kept,
}

/// What the served deployment keeps alive while it serves: the published App, the money book,
/// the node, the generation workers, the listeners and every boot owner.
pub(crate) struct Kept {
    app: Arc<busbar_kernel::state::AppHandle>,
    /// What every generation of this deployment resolves its configuration from.
    resolution: Resolution,
    /// The plugin policy the deployment's document states (what an apply of it reads).
    plugins: busbar_kernel::config::PluginsCfg,
    book: Option<crate::root::durability::NodeBook>,
    node: Arc<crate::root::plane_node::Node>,
    workers: Arc<crate::root::min3_candidate::Workers>,
    /// The boot the deployment serves: the owner of the retained upstream breakers.
    #[allow(dead_code)]
    // TODO(lint-debt): test helper with no remaining caller; delete with its callers.
    booted: Arc<crate::root::min3_boot::Booted>,
    /// The key replay cache the admin surface answers mints and rotations from.
    replays: Arc<busbar_core_admin::keys::KeyReplayCache>,
    _owners: Vec<Box<dyn std::any::Any>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    shutdown: tokio::sync::broadcast::Sender<()>,
    /// The one drain clock the budget flusher and the audit notary were started with (as `main`
    /// shares one clock between them and its `ShutdownDrain`).
    drain_clock: Arc<busbar_kernel::governance::drain::DrainClock>,
    /// The readiness probes bound on the handle (the drain's coordinator marks them stopping).
    probes: Arc<busbar_kernel::endpoints::ProbeState>,
    /// The core audit flusher (`Node::run_core_flusher`); taken by [`ServedAdmin::stop_gracefully`].
    core_flusher: Option<tokio::task::JoinHandle<()>>,
    /// The budget flusher (the money driver in drain mode); taken by
    /// [`ServedAdmin::stop_gracefully`].
    budget_flusher: Option<tokio::task::JoinHandle<()>>,
    /// The stops the core flusher and the upkeep tick watch (main's control and worker shutdown
    /// watches). Never dropped, so they fire only through [`ServedAdmin::stop_gracefully`].
    stops: &'static WorkerStops,
}

/// The two worker-shutdown watches `main` registers on its control runtime
/// (`busbar_kernel::detached::set_worker_shutdown`): the control drain's (the core flusher reads
/// it) and the drain coordinator's worker stop (the native upkeep tick reads it). The fixture
/// runs on a multi-thread runtime, so each task registers its watch on its own first poll
/// ([`under_worker_shutdown`]).
pub(crate) struct WorkerStops {
    control: tokio::sync::watch::Sender<bool>,
    workers: tokio::sync::watch::Sender<bool>,
}

impl WorkerStops {
    /// Leaked: a dropped sender would fire every watcher (`shutdown_fired` ends on a closed
    /// watch), and only the graceful stop may fire them.
    fn leaked() -> &'static Self {
        Box::leak(Box::new(Self {
            control: tokio::sync::watch::channel(false).0,
            workers: tokio::sync::watch::channel(false).0,
        }))
    }
}

/// `task` with `stop` registered as the worker-shutdown watch of the thread that first polls it.
/// The task reads that watch synchronously on its first poll (`run_core_flusher`,
/// `LeaseTick::ticks`), so it reads `stop`.
async fn under_worker_shutdown<F: std::future::Future>(
    stop: tokio::sync::watch::Receiver<bool>,
    task: F,
) -> F::Output {
    busbar_kernel::detached::set_worker_shutdown(stop);
    task.await
}

impl Drop for Kept {
    fn drop(&mut self) {
        let _ = self.shutdown.send(());
        for task in &self.tasks {
            task.abort();
        }
        for task in [&self.core_flusher, &self.budget_flusher]
            .into_iter()
            .flatten()
        {
            task.abort();
        }
    }
}

impl Kept {
    /// The published App handle (an admin apply publishes its next generation here).
    pub(crate) fn handle(&self) -> &Arc<busbar_kernel::state::AppHandle> {
        &self.app
    }

    /// Take every upstream lane the deployment serves down at Unix second `now`, through the
    /// retained breakers `/readyz` and `/info` read (an upstream that refuses every call).
    #[allow(dead_code)] // TODO(lint-debt): test helper with no remaining caller; delete with its callers.
    pub(crate) fn hard_down_every_lane(&self, now: u64) {
        self.booted.hard_down_every_lane(now);
    }

    /// The key replay cache the served admin surface answers mints and rotations from.
    pub(crate) fn replays(&self) -> &Arc<busbar_core_admin::keys::KeyReplayCache> {
        &self.replays
    }

    /// The App currently published.
    pub(crate) fn current(&self) -> Arc<busbar_kernel::state::App> {
        self.app.load()
    }

    /// Publish the served deployment's next generation with `edit` applied (a field a test varies:
    /// its plugin directory, its plugin admission), on the same native listeners, and return it.
    ///
    /// The generation is the one an admin apply of the served documents builds: the boot's
    /// document read again under the document's own plugin policy through the serving App's root
    /// rules (an admitted read, whose image owner the candidate factory opens from), built over the serving App
    /// (`build_app_from_config` with it as prior) through the deployment's native candidate
    /// factory, so it carries native owners of its own (its dormant workers, its listener slots,
    /// its admin authority bound to its own reserved epoch). The build and its publication run in
    /// one configuration transaction (`config_reload_transaction`, as `plugins/reload` runs them):
    /// the transaction reserves the candidate's durable epoch the factory binds its owners to
    /// (`prepared_generation`; outside one the factory refuses, "no durable publication
    /// reservation"), and its commit with the generation's limits publishes it, whose worker
    /// callback starts those workers and retires the serving generation's. Never a clone of the
    /// serving App: a clone carries the serving generation's native owners, whose workers its own
    /// publication already started, and the publication callback refuses to start them twice.
    pub(crate) async fn publish_variant(
        &self,
        edit: impl FnOnce(&mut busbar_kernel::state::App) + Send + 'static,
    ) -> Arc<busbar_kernel::state::App> {
        self.publish_document(|_| {}, edit).await
    }

    /// [`Self::publish_variant`] whose commit awaits `persist` before it publishes: a test holds
    /// the configuration transaction open there and releases it when its assertion is made.
    pub(crate) async fn publish_variant_persisting(
        &self,
        edit: impl FnOnce(&mut busbar_kernel::state::App) + Send + 'static,
        persist: impl std::future::Future<Output = Result<(), String>> + Send + 'static,
    ) -> Arc<busbar_kernel::state::App> {
        self.publish_document_persisting(|_| {}, edit, persist)
            .await
    }

    /// [`Self::publish_variant`] over the served document with `amend` applied to it first (a price
    /// a test moves between generations): the next generation reads the amended document through
    /// the same admitted read and native candidate factory.
    pub(crate) async fn publish_document(
        &self,
        amend: impl FnOnce(&mut busbar_contract::json::Value),
        edit: impl FnOnce(&mut busbar_kernel::state::App) + Send + 'static,
    ) -> Arc<busbar_kernel::state::App> {
        self.publish_document_persisting(amend, edit, async { Ok(()) })
            .await
    }

    /// [`Self::publish_document`] whose commit awaits `persist` before it publishes.
    async fn publish_document_persisting(
        &self,
        amend: impl FnOnce(&mut busbar_contract::json::Value),
        edit: impl FnOnce(&mut busbar_kernel::state::App) + Send + 'static,
        persist: impl std::future::Future<Output = Result<(), String>> + Send + 'static,
    ) -> Arc<busbar_kernel::state::App> {
        self.try_publish_document_persisting(amend, edit, persist)
            .await
            .expect("build and publish the variant generation through the native candidate factory")
    }

    /// [`Self::publish_document_persisting`] answering the configuration transaction's refusal
    /// instead of panicking on it: run under an admin effect context (as an admin apply runs its
    /// publication), the caller's authority may refuse it.
    pub(crate) async fn try_publish_document_persisting(
        &self,
        amend: impl FnOnce(&mut busbar_contract::json::Value),
        edit: impl FnOnce(&mut busbar_kernel::state::App) + Send + 'static,
        persist: impl std::future::Future<Output = Result<(), String>> + Send + 'static,
    ) -> Result<Arc<busbar_kernel::state::App>, busbar_kernel::config::transaction::TxnError> {
        use busbar_kernel::config::transaction::{Outcome, TxnError};
        let mut document = self.resolution.document.clone();
        amend(&mut document);
        let document = &document;
        let published: Result<Arc<busbar_kernel::state::App>, TxnError> =
            busbar_kernel::config::transaction::config_reload_transaction(&self.app, |txn| {
                let current = Arc::clone(txn.app());
                let cfg =
                    self.resolution
                        .resolve_admitted(document, &self.plugins, &*current.root_rules);
                let plugins = self.plugins.clone();
                Ok(txn.store_write_async(async move {
                    let (mut next, rotation, limits) =
                        Box::pin(busbar_kernel::build_app_from_config(
                            cfg,
                            plugins,
                            current.overlay_path.clone(),
                            current.base_hook_names.clone(),
                            current.base_group_names.clone(),
                            (current.config_path.clone(), current.providers_path.clone()),
                            Some(&*current),
                            &current.root_rules,
                        ))
                        .await
                        .map_err(TxnError::Validation)?;
                    edit(&mut next);
                    let next = Arc::new(next);
                    let value = Arc::clone(&next);
                    Ok(Outcome::commit_rates_async_then(
                        next,
                        persist,
                        limits,
                        "served admin fixture variant".to_owned(),
                        // A document with a signing key yields the governance credential rotation
                        // on every build over a prior generation; it runs once the generation is
                        // published, as every production apply runs it (keys.rs group.provision).
                        async move {
                            if let Some(rotation) = rotation {
                                rotation.await;
                            }
                            Ok(Outcome::Value(value))
                        },
                    ))
                }))
            })
            .await;
        published
    }

    /// The money book the application Store bound before activation.
    #[allow(dead_code)] // TODO(lint-debt): test helper with no remaining caller; delete with its callers.
    pub(crate) fn book(&self) -> &crate::root::durability::NodeBook {
        self.book
            .as_ref()
            .expect("the served deployment bound its money book")
    }

    /// The node the listeners post every unit to.
    pub(crate) fn node(&self) -> &Arc<crate::root::plane_node::Node> {
        &self.node
    }

    /// Stop the listeners, join the generation workers, then abort and JOIN every task the
    /// deployment keeps (its flushers and its data listener), so none of them is still running
    /// when the caller's runtime shuts down (see [`join_aborted`]).
    pub(crate) async fn stop(mut self) {
        let _ = self.shutdown.send(());
        self.workers
            .stop()
            .await
            .expect("join the served deployment's generation workers");
        for task in &mut self.tasks {
            join_aborted(task).await;
        }
    }
}

impl std::ops::Deref for ServedAdmin {
    type Target = Kept;

    fn deref(&self) -> &Kept {
        &self.kept
    }
}

impl ServedAdmin {
    /// The admin address, the admin serving task, and everything else the deployment keeps (the
    /// book among it), for a caller that holds them apart.
    pub(crate) fn into_parts(self) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>, Kept) {
        (self.addr, self.handle, self.kept)
    }

    /// Edit the App the deployment serves, as a runtime swap of its published handle does: the
    /// boot completes over the App the document built (its policy, hooks and governance owner
    /// agree with the document), then this edit replaces what is served.
    pub(crate) async fn edit_app(&self, edit: impl FnOnce(&mut busbar_kernel::state::App)) {
        let mut later = (*self.kept.app.load()).clone();
        edit(&mut later);
        self.kept.app.swap(Arc::new(later)).await;
    }

    /// Stop serving: abort and JOIN the admin serving task, then stop everything [`Kept`] holds.
    /// When this returns no listener of the deployment is serving, so a test that ends here
    /// cannot meet its own runtime's shutdown inside a listener (see [`join_aborted`]).
    pub(crate) async fn stop(self) {
        let ServedAdmin {
            mut handle, kept, ..
        } = self;
        join_aborted(&mut handle).await;
        kept.stop().await;
    }

    /// THE GRACEFUL STOP `main` makes, in-process: an operator shutdown request (SIGTERM) to the
    /// drain coordinator (`ShutdownDrain::start_deregister`, zero deregistration delay), then
    /// `root::shutdown::finish`, the one shutdown sequence `main` runs, over this deployment's
    /// owners: the listeners' joins, the generation workers, `DrainClock::stop_money` and the
    /// money driver's join, the notary's stop and the journal's final flush, then retirement of
    /// the Store writer. Nothing is aborted. Returns the exit code `main` would exit with (0: the
    /// writer retired).
    ///
    /// What the fixture does not have and `main` does, passed as `finish`'s idle values (as
    /// `native_export_lifecycle` passes them): no line server, no data threads (the data listener
    /// is a task here, joined with the admin listener), no work-recovery scanner, no node lease
    /// task, no predecessor task, and a control drain that only fires the control stop (the
    /// fixture registers no detached-task set).
    pub(crate) async fn stop_gracefully(self) -> i32 {
        use crate::root::shutdown::{ExportRetry, PostServe, ShutdownDrain, ShutdownSignals};
        let ServedAdmin {
            handle: admin,
            mut kept,
            ..
        } = self;
        let mut owners = std::mem::take(&mut kept._owners);
        let exports = take_owner::<crate::root::exports::ports::Exports>(&mut owners);
        let startup = take_owner::<busbar_kernel::persistence::startup::Startup>(&mut owners);
        let observers = kept_owner::<Arc<crate::root::export_observer::ExportObservers>>(&owners);
        let services = kept_owner::<Arc<crate::root::serve::Services>>(&owners);
        let listeners = std::mem::take(&mut kept.tasks);
        let stops = kept.stops;
        let (export_captures, governance) = {
            let app = kept.app.load();
            (app.exports.clone(), app.governance.clone())
        };

        let drain = ShutdownDrain::on_node(Arc::clone(&kept.drain_clock), Arc::clone(&kept.node));
        // Persistence's safety input: held open, so only the operator request below starts the
        // drain (as a SIGTERM does in `main`).
        let (_safety_tx, safety) = tokio::sync::watch::channel(false);
        let request = drain.start_deregister(
            Duration::ZERO,
            Arc::clone(&kept.probes),
            ShutdownSignals {
                safety,
                support: stops.control.clone(),
                workers: stops.workers.clone(),
                listeners: kept.shutdown.clone(),
            },
        );
        request.request(busbar_kernel::governance::drain::ShutdownIntent::Operator);

        let post = PostServe {
            admin: Some(Box::pin(async move {
                let _ = admin.await;
                for listener in listeners {
                    let _ = listener.await;
                }
            })),
            lines: None,
            threads: Vec::new(),
            work_recovery: tokio::spawn(async {}),
            generation_workers: Arc::clone(&kept.workers),
            exports,
            export_captures,
            export_observer_retry: ExportRetry::start(Arc::clone(&observers)),
            export_observers: observers,
            control_drain: Box::pin(async move {
                stops.control.send_replace(true);
                true
            }),
            node_lease: None,
            core_flusher: kept
                .core_flusher
                .take()
                .expect("the deployment runs its core audit flusher"),
            flusher: kept.budget_flusher.take(),
            governance,
            late: services,
            book: kept.book.take(),
            startup,
            predecessor: None,
        };
        let code = crate::root::shutdown::finish(post, &drain).await;
        drop(owners);
        drop(kept);
        code
    }
}

/// Abort a serving task of the fixture and wait until it is gone.
///
/// A listener's serving task that is still draining its connections when the test's runtime
/// shuts down sees a connection task cancelled by that shutdown (`task N was cancelled`) and,
/// exactly as the product does for any failed connection task, ends the process through
/// `die` (exit 1, BUSBAR-9007): a test that already passed every assertion then fails
/// (FLAKE-CUSTODY-9007). An aborted task that is joined is dropped before the runtime ends, so
/// it never observes the runtime's shutdown. A panic of the task is not swallowed: it is raised
/// here, in the test that owns the deployment.
async fn join_aborted(task: &mut tokio::task::JoinHandle<()>) {
    task.abort();
    match task.await {
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        // Cancelled by this abort, or it had already ended: either way it is gone.
        Ok(()) | Err(_) => {}
    }
}

/// Move the one owner of type `T` out of a deployment's kept owners.
fn take_owner<T: 'static>(owners: &mut Vec<Box<dyn std::any::Any>>) -> T {
    let at = owners
        .iter()
        .position(|owner| (**owner).is::<T>())
        .unwrap_or_else(|| panic!("the deployment keeps a {}", std::any::type_name::<T>()));
    *owners
        .remove(at)
        .downcast::<T>()
        .unwrap_or_else(|_| unreachable!("the owner's type was checked"))
}

/// A clone of the one owner of type `T` among a deployment's kept owners.
fn kept_owner<T: Clone + 'static>(owners: &[Box<dyn std::any::Any>]) -> T {
    owners
        .iter()
        .find_map(|owner| (**owner).downcast_ref::<T>())
        .unwrap_or_else(|| panic!("the deployment keeps a {}", std::any::type_name::<T>()))
        .clone()
}

/// The deployment booted up to its built boot App (its Store admitted, every instance prepared,
/// the App built over the Store, its money book bound unless the test binds its own): the
/// caller may edit that App before [`Prepared::serve`] completes the boot and serves it.
pub(crate) struct Prepared {
    resolution: Resolution,
    plugins: busbar_kernel::config::PluginsCfg,
    cfg: busbar_kernel::config::RootCfg,
    shared: Arc<busbar_plugin_loader::process::ProcessResources>,
    sources: Arc<crate::root::min3_boot::BootstrapSources>,
    ready: crate::root::min3_boot::ServingReady,
    startup: busbar_kernel::persistence::startup::Startup,
    core: Arc<busbar_kernel::persistence::facade::CoreStore>,
    rules: Arc<crate::root::door_steps::Rules>,
    book: Option<crate::root::durability::NodeBook>,
    /// The limits still to confirm: only when the test binds the rate-card history itself.
    limits: Option<busbar_kernel::InstalledLimits>,
    wrap_admin: Option<Box<dyn FnOnce(axum::Router) -> axum::Router>>,
    /// The edits applied once the export routes are assembled ([`AdminServing::edit_routes`]).
    route_edits: Vec<Edit>,
    /// Bind at the document's configured addresses ([`AdminServing::at_configured_binds`]).
    configured_binds: bool,
    wrap_rules: Option<WrapRules>,
}

/// The deployment's one document as boot read it, its provider catalog and the admitted planes'
/// provider descriptions: the boot and every later generation resolve their configuration here.
struct Resolution {
    /// The document as written (an admin apply reads it again under its own admission).
    document: busbar_contract::json::Value,
    deploy: busbar_kernel::config::DeployCfg,
    defs: std::collections::HashMap<String, busbar_kernel::config::ProviderDef>,
    provider_planes: Vec<busbar_kernel::plane_driver::provider_catalog::ProviderPlane>,
}

impl Resolution {
    /// The document read again as an admin apply reads its body (`read_apply_body`): phase 1 over
    /// `plugins` through the serving generation's root `rules` (the admitted images checked against
    /// the boot's and retained as the read's owner), the typed parse under that read's grammar, the
    /// read attached to the parse, then resolved. The native candidate factory opens the next
    /// generation's instances from exactly that retained read; a merely bound grammar carries none.
    fn resolve_admitted(
        &self,
        document: &busbar_contract::json::Value,
        plugins: &busbar_kernel::config::PluginsCfg,
        rules: &dyn busbar_kernel::appbuild::RootRules,
    ) -> busbar_kernel::config::RootCfg {
        let read = Arc::new(
            busbar_kernel::config::grammar::prepare_read_for(
                &busbar_kernel::config::grammar::PhaseOneIn::of(plugins),
                rules,
            )
            .expect("the serving generation's rules admit the document's plugins again"),
        );
        let mut deploy = read_boot_document(document, read.grammar());
        read.attach(&mut deploy)
            .expect("the read attaches to the document parsed under it");
        let resolved = busbar_kernel::config::resolve_with_provider_planes(
            &deploy,
            &self.defs,
            read.provider_planes(),
        )
        .expect("the served admin deployment resolves under its admitted read");
        crate::root::test_plugins::plaintext_listeners(resolved.config)
    }

    fn resolve(
        &self,
    ) -> (
        busbar_kernel::config::RootCfg,
        busbar_kernel::plane_driver::provider_catalog::ProviderCatalogs,
    ) {
        let resolved = busbar_kernel::config::resolve_with_provider_planes(
            &self.deploy,
            &self.defs,
            &self.provider_planes,
        )
        .expect("the served admin deployment resolves");
        (
            crate::root::test_plugins::plaintext_listeners(resolved.config),
            resolved.catalogs,
        )
    }
}

/// The fixture boots a configuration file. Read its JSON-authored document as YAML, as a later
/// disk reload does, so opaque settings contain the same scalars on both reads. Exact-number
/// transport maps from a JSON deserializer are not authored plugin settings.
fn read_boot_document(
    document: &busbar_contract::json::Value,
    grammar: &busbar_kernel::config::Grammar,
) -> busbar_kernel::config::DeployCfg {
    let document =
        busbar_contract::json::to_yaml(document).expect("the boot document has exact YAML scalars");
    busbar_kernel::config::deploy_from_yaml_value(document, grammar)
        .expect("the served admin deployment parses under its admitted read")
}

/// The process's start stage over the staged `plugins` (the linked AND dropped-in images' words,
/// hook facts, scope kinds, operator claims and native auth images: a dropped-in auth image answers
/// its module word), then the operator's binding; returns the operator's provider key. Once per
/// process, as at boot: a test that names the operator in its document calls this before it
/// writes the document, and [`prepare`] calls it otherwise; a later call returns the same key.
pub(crate) fn bind_operator(plugins: &busbar_kernel::config::PluginsCfg) -> &'static str {
    static BOUND: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    BOUND.get_or_init(|| {
        // A caller that ran the start stage itself (`bind_operator_with_plugins`) bound already.
        let bound = busbar_kernel::config::operator_provider();
        if bound.is_empty() {
            crate::root::test_plugins::bind_operator_with_plugins(plugins)
        } else {
            bound
        }
    })
}

/// Every class an unqualified rate card lane prices under `units:`: the classes the linked plane
/// image owning the unqualified (1.5.5) lanes declares at describe (`D_USAGE_CLASS`, less core's
/// fee units), read from the image once, never listed here.
pub(crate) fn declared_lane_classes() -> &'static [String] {
    static CLASSES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    CLASSES.get_or_init(|| {
        let planes = crate::root::migrate::declared_units(None)
            .expect("the linked plane images describe the classes they bill");
        planes
            .iter()
            .find(|plane| plane.legacy)
            .expect("a linked plane image owns the unqualified rate card lanes")
            .priced_classes()
            .map(str::to_owned)
            .collect()
    })
}

/// `entry` as a whole entry of an unqualified lane, as production accepts it: the classes it
/// prices keep their rates and every other class [`declared_lane_classes`] names is stated
/// explicitly free (0). A present card prices every price-required class its plane declares or
/// is refused at config apply (BUSBAR-3118, INTERFACE-MOVE row 10), so a test that bills only its
/// own classes states the rest free through this call.
pub(crate) fn the_rest_free(
    entry: busbar_kernel::config::RateEntryCfg,
) -> busbar_kernel::config::RateEntryCfg {
    let mut whole = busbar_kernel::config::RateEntryCfg::of(
        declared_lane_classes()
            .iter()
            .map(|class| (class.as_str(), 0)),
    );
    whole.units.extend(entry.units);
    whole
}

/// Every class a rate card entry of the installed plane `plane` prices under `units:`: its
/// declared billable classes less the fee units `fees:` prices, as the config validator judges a
/// lane of that plane's own card (BUSBAR-3118). Read from the declaration, never listed here. The
/// plane declarations must already be installed.
pub(crate) fn declared_plane_classes(plane: &str) -> Vec<&'static str> {
    let rows = busbar_kernel::plane_driver::registry::plane_decls();
    let decl = rows
        .iter()
        .find(|row| row.key == plane)
        .unwrap_or_else(|| panic!("plane {plane} is installed"));
    decl.billable_classes
        .iter()
        .map(|class| class.class)
        .filter(|class| !decl.fee_units.contains(class))
        .collect()
}

/// `entry` as a whole lane of plane `plane`'s own rate card: the classes it prices keep their
/// rates and every other class the plane declares ([`declared_plane_classes`]) is stated
/// explicitly free (0), as [`the_rest_free`] does for the llm plane's unqualified lanes.
pub(crate) fn the_rest_free_of_plane(
    plane: &str,
    entry: busbar_kernel::config::RateEntryCfg,
) -> busbar_kernel::config::RateEntryCfg {
    let mut whole = busbar_kernel::config::RateEntryCfg::of(
        declared_plane_classes(plane)
            .into_iter()
            .map(|class| (class, 0)),
    );
    whole.units.extend(entry.units);
    whole
}

/// The admin door the served generation answers one `method path` request presenting `bearer`
/// with, judged as the admin listener judges a request: the request's charged snapshot handed to
/// the published generation's native admin authority (`admin_verdict_for`). A header-only verdict
/// (`admin_verdict`) never admits through a native position: it owns no admission to charge.
pub(crate) async fn admin_door(
    kept: &Kept,
    method: &str,
    path: &str,
    bearer: &str,
) -> busbar_kernel::auth::AdminDoor {
    use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    let value = format!("Bearer {bearer}");
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        axum::http::HeaderValue::from_str(&value).expect("a header value"),
    );
    let process = ProcessAdmission::new(2);
    let lease = process
        .try_enter(AdmissionClass::Operator)
        .expect("an operator admission");
    let request = ChargedRequestSnapshot::capture(
        SnapshotInput {
            method,
            path,
            query: "",
            query_present: false,
            authority: "",
            headers: std::iter::once(("authorization", value.as_bytes())),
            peer: "",
            tls_peer_cert: &[],
            body: b"",
            now_s: busbar_kernel::store::now(),
        },
        &lease,
    )
    .expect("the request snapshot");
    let app = kept.current();
    let id = busbar_kernel::state::InvocationId::from_request_id(
        std::num::NonZeroU64::new(app.next_request_id()).expect("a request id"),
    );
    let invocation = busbar_kernel::auth::native_admin::Invocation {
        handle: Arc::clone(kept.handle()),
        selected: app,
        id,
        cx: busbar_kernel::auth::admin_call_context(id),
        request,
    };
    busbar_kernel::auth::admin_verdict_for(invocation, &headers)
        .await
        .door
}

/// Boot `serving` in the production order and serve it on its native listeners.
pub(crate) async fn serve(serving: AdminServing) -> ServedAdmin {
    let (app, prepared) = prepare(serving).await;
    prepared.serve(app).await
}

/// Boot `serving` in the production order up to its built boot App, with every requested edit
/// applied to it.
pub(crate) async fn prepare(serving: AdminServing) -> (busbar_kernel::state::App, Prepared) {
    // The served deployments grant member sets as the default image's llm plane names them (root
    // term `pools`, kind `pool`): declared as that plane's describe would, since no plane image is
    // staged here.
    busbar_kernel::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let AdminServing {
        mut document,
        plugins,
        overlay,
        base_hook_names,
        base_group_names,
        config_paths,
        providers,
        book,
        configured_binds,
        edits,
        route_edits,
        wrap_rules,
        store_decorator,
    } = serving;
    // The document states the very plugin policy its Store is admitted under, so the grammar
    // admission gives at open is the one the document was read under (BUSBAR-3170).
    if document["plugins"].is_null() {
        document["plugins"] = crate::root::test_plugins::config_document(&plugins);
    }
    // A test that serves only the admin plane writes an empty data chain, which the boot refuses
    // (nobody could be admitted on the data listener). It names the deliberate posture the boot
    // asks for: the anonymous caller with no grant. Admin requests are judged by `admin_auth`
    // alone, so this admits nothing on the admin listener and relaxes nothing.
    if document["auth"]["chain"]
        .as_array()
        .is_some_and(|chain| chain.is_empty())
    {
        document["auth"]["chain"] = busbar_contract::json::json!(["anonymous"]);
    }
    crate::dist_root_install::install();
    busbar_core_admin::install();
    // main stamps the process start once, before the admin surface can answer /info.
    busbar_core_admin::mark_start();
    // The start stage over the staged plugins and the operator credential's binding, as the
    // production boot runs them before any configuration is read.
    bind_operator(&plugins);
    crate::root::connector::install_io_reactor();

    // The start stage's images: every linked image of this build and the staged plugins.
    let process =
        crate::root::min3_boot::fixture::resources().expect("the test process's resources");
    let shared = crate::root::boot::images::process().expect("the process's one loader resources");
    let images = crate::root::boot::images::fixture(process, &plugins)
        .expect("the deployment's admitted images supply its grammar");
    // The document is typed under the read that holds the admitted images, as the boot types it
    // (`typed_prepared`): the attached read is what retains the resolved catalogs that the
    // configuration readback and the routing views are built from.
    let read = Arc::new(
        images
            .prepared_read(&busbar_kernel::config::grammar::PhaseOneIn::of(&plugins))
            .expect("the admitted images' prepared read"),
    );
    let mut deploy = read_boot_document(&document, read.grammar());
    read.attach(&mut deploy)
        .expect("the read attaches to the document parsed under it");
    let defs = match providers {
        Some(defs) => defs,
        None => busbar_kernel::config::providers::catalog_from_str("{}\n", &images.grammar)
            .expect("the empty provider catalog parses"),
    };
    let resolution = Resolution {
        document: document.clone(),
        deploy,
        defs,
        provider_planes: crate::root::min3_provider_plan::descriptors(&images)
            .expect("the admitted planes describe their providers"),
    };
    // RootCfg is not Clone (3e5b860ca5): each owner takes its own resolution of the one document.
    let (cfg, catalogs) = resolution.resolve();
    let module = cfg
        .store
        .as_ref()
        .expect("the served admin deployment configures its Store")
        .module
        .clone();
    let guard = crate::root::connector::dest_judge(&cfg).guard().clone();
    // The root's own configuration reader, as main builds it: the start stage's grammar over the
    // loader's process, the booted images protected and the boot's instances captured, so an admin
    // verb that reads the configuration file (a plugin rollback's bootstrap check) reads it under
    // the deployment's grammar.
    let config_rules = crate::root::boot_app::ProtectedRules {
        reader: crate::root::boot_app::ConfigRules {
            process: Arc::clone(&shared),
        },
        images: images
            .protect(&cfg)
            .expect("the booted images protect the boot's configuration"),
        instances: Arc::new(crate::root::boot::inputs::BootInstances::capture(&cfg)),
        booted: Default::default(),
    };

    // The boot's own I/O executor (`process_io.handle()` in `main.rs`), not the test's runtime:
    // a configured secret reference resolves synchronously onto it, so on a current-thread test
    // runtime it would wait on the one thread that is waiting (`auth.signing_key` never resolves).
    let (bootstrap, startup) = crate::root::min3_boot::prepare_bootstrap_over(
        crate::root::connector::io_reactor(),
        process,
        images.clone(),
        &cfg,
        guard.clone(),
        None,
        move |backend| match &store_decorator {
            Some(decorate) => decorate(backend),
            None => backend,
        },
    )
    .await
    .expect("admit the staged application Store")
    .expect("the configured Store is an admitted MIN-3 image");
    let sources = bootstrap.sources();
    let ready =
        crate::root::min3_boot::prepare_serving(bootstrap, process, images, &cfg, &catalogs, guard)
            .await
            .expect("prepare every configured instance of the served admin deployment");
    let core = startup.store().expect("S6 retained the admitted Store");
    busbar_kernel::governance::principal_transition::pending_guard_native(Arc::clone(&core))
        .await
        .expect("no principal transition is pending on the Store");
    crate::root::boot::bind_plugin_floor(Arc::clone(&core))
        .await
        .expect("bind the Store's plugin-floor authority");
    let overlay = overlay.then(|| {
        busbar_kernel::config::overlay::OverlayStore::from_core(Arc::clone(&core))
            .expect("the Store supports conditional configuration records")
    });

    // The deployment's one destination guard hears each committed configuration's
    // destinations through the rules, as at boot.
    let rules = Arc::new(crate::root::door_steps::Rules::with_reader(
        Some(crate::root::connector::dest_judge(&cfg)
            as Arc<dyn busbar_kernel::host_services::DestJudge>),
        Arc::new(config_rules),
    ));
    // Boot is a disk read: the built App holds the document's operator definitions as the operator
    // file-policy reference, as `main` sets it (OPERATOR-FROM-ADMITTED-AUTH §000.1).
    // Read under the admitted grammar, as boot reads it: that read retains the provider catalogs
    // the App's lane tables are built from (a merely bound grammar retains none: no lanes).
    let mut boot_cfg = resolution.resolve_admitted(&resolution.document, &plugins, &*rules);
    boot_cfg.operator_file_defs = Some(Arc::new(busbar_kernel::config::OperatorFileDefs::of(
        &resolution.deploy.identity_providers,
    )));
    let (mut app, rotation, limits) =
        busbar_kernel::appbuild::build_boot_app(busbar_kernel::appbuild::BootBuild {
            cfg: boot_cfg,
            judged: None,
            plugins_cfg: plugins.clone(),
            overlay_path: overlay,
            base_hook_names,
            base_group_names,
            config_paths,
            rules: &(Arc::clone(&rules) as Arc<dyn busbar_kernel::appbuild::RootRules>),
            boot_store: Arc::clone(&core),
            secret_resolver: ready.resolver(),
            narrator: Some(&ready.narration()),
        })
        .await
        .expect("build the boot App over the application Store");
    assert!(
        rotation.is_none(),
        "an initial boot prepares no credential rotation"
    );
    limits.stage_boot();
    // With the book bound the limits are confirmed now, as at boot; a test that binds the
    // rate-card history itself has them confirmed by [`Prepared::serve`], after its binding.
    let (book, limits) = if book {
        let book = crate::root::boot::book(&app, &module)
            .await
            .expect("the application Store binds the money book before activation");
        limits
            .keep()
            .await
            .expect("confirm the deployment's limits");
        (Some(book), None)
    } else {
        (None, Some(limits))
    };
    busbar_kernel::config::readback::ConfiguredView::capture_documents(
        &mut app,
        &resolution.deploy,
        &resolution.defs,
    );
    for edit in edits {
        edit(&mut app);
    }
    (
        app,
        Prepared {
            resolution,
            plugins,
            cfg,
            shared,
            sources,
            ready,
            startup,
            core,
            rules,
            book,
            limits,
            wrap_admin: None,
            route_edits,
            configured_binds,
            wrap_rules,
        },
    )
}

/// The native candidate factory a deployment's rules prepare every next generation through
/// (`Rules::with_native_candidate`), built once here for every fixture that serves a native
/// deployment.
#[allow(clippy::too_many_arguments)] // test fixture builder; each argument is a distinct boot input
pub(crate) fn native_candidate_factory(
    shared: Arc<busbar_plugin_loader::process::ProcessResources>,
    sources: Arc<crate::root::min3_boot::BootstrapSources>,
    core: &Arc<busbar_kernel::persistence::facade::CoreStore>,
    native: &crate::root::min3_boot::Booted,
    plan: &Arc<crate::root::min3_listener_plan::NativeListenerPlan>,
    node: &Arc<crate::root::plane_node::Node>,
    observers: &Arc<crate::root::export_observer::ExportObservers>,
    services: &Arc<crate::root::serve::Services>,
) -> Arc<crate::root::min3_candidate::Factory> {
    crate::root::min3_candidate::Factory::new(
        shared,
        sources,
        Arc::clone(core),
        native,
        Arc::clone(plan),
        Arc::clone(node),
        Arc::clone(observers),
        services
            .kernel()
            .expect("the serving kernel the admin trust verbs decide in"),
    )
}

impl Prepared {
    /// The admitted application Store the App is built over.
    pub(crate) fn core(&self) -> Arc<busbar_kernel::persistence::facade::CoreStore> {
        Arc::clone(&self.core)
    }

    /// The deployment document as boot read it.
    pub(crate) fn deploy(&self) -> &busbar_kernel::config::DeployCfg {
        &self.resolution.deploy
    }

    /// Serve the admin router wrapped by `wrap` (a layer a test observes its requests through).
    #[must_use]
    pub(crate) fn wrap_admin(
        mut self,
        wrap: impl FnOnce(axum::Router) -> axum::Router + 'static,
    ) -> Self {
        self.wrap_admin = Some(Box::new(wrap));
        self
    }

    /// Complete the boot of `app` (this deployment's built boot App, as [`prepare`] handed it
    /// back, edited or not) in the production order and serve it on its native listeners.
    pub(crate) async fn serve(self, app: busbar_kernel::state::App) -> ServedAdmin {
        let Self {
            resolution,
            plugins,
            cfg,
            shared,
            sources,
            ready,
            startup,
            core,
            rules,
            book,
            limits,
            wrap_admin,
            route_edits,
            configured_binds,
            wrap_rules,
        } = self;
        // A test that bound the rate-card history itself still serves over a money book: the
        // native listener answers nothing without the book's response-intent signer, and the admin
        // node (its units, their audit) mounts only over a book. The book is bound now, over the
        // history the test kept, with every other phase as at boot.
        let book = match (book, &limits) {
            (Some(book), _) => Some(book),
            (None, Some(_)) => Some(
                crate::root::boot::book_over_kept_prices(
                    &app,
                    &cfg.store
                        .as_ref()
                        .expect("the served admin deployment configures its Store")
                        .module,
                )
                .await
                .expect("the application Store binds the money book over the kept rate history"),
            ),
            (None, None) => None,
        };
        if let Some(limits) = limits {
            limits
                .keep()
                .await
                .expect("confirm the limits once the test bound the rate-card history");
        }
        // Startup restoration on the exact App that serves, as the boot completes it.
        let app = Arc::new(app);
        busbar_kernel::admin::seam::record_boot(&app);
        busbar_kernel::boot::hydrate_all(&app)
            .await
            .expect("the served App completes normal startup hydration");
        let mut app = Arc::unwrap_or_clone(app);

        // The boot's one request admission (`limits.max_inbound_concurrent`): the node's terminal book
        // is funded from it before anything enters, and both listeners admit under it, as at boot.
        // The node is the process's own (`plane_node::node`), as `main` serves on it.
        let budget = ProcessAdmission::new(cfg.limits.max_inbound_concurrent);
        let node = crate::root::plane_node::node();
        node.rebind_terminal_storage(&budget);
        if let Some(book) = &book {
            node.bind_book(Arc::clone(&book.durability));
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
        }
        // The core flusher stops on the control drain's watch, as `main`'s does (registered on its
        // control runtime before the spawn); only the graceful stop fires it.
        let stops = WorkerStops::leaked();
        let flusher = tokio::spawn(under_worker_shutdown(
            stops.control.subscribe(),
            Arc::clone(&node).run_core_flusher(),
        ));

        let services = crate::root::serve::compose(
            crate::root::connector::dest_judge(&cfg)
                as Arc<dyn busbar_kernel::host_services::DestJudge>,
            &app,
            Arc::clone(&core),
        );
        let observers = crate::root::export_observer::ExportObservers::new();
        let reservation = observers
            .reserve(ready.export_names())
            .expect("reserve the deployment's export observers");
        let (startup, mut workers, exports, native) = crate::root::min3_boot::finish(
            ready,
            startup,
            services.kernel(),
            busbar_kernel::plane_driver::port_work::governed_binder(
                app.governance.clone(),
                app.role_bindings().clone(),
            ),
            Some(crate::root::min3_boot::ServingEnvironment::new(&app)),
            &reservation,
        )
        .await
        .expect("open every configured plane, auth and transport instance");
        let plan = Arc::new(
            crate::root::min3_listener_plan::NativeListenerPlan::new(
                crate::root::door_steps::listener_needs(&cfg)
                    .expect("the deployment's listener needs"),
                &native.framers,
            )
            .expect("plan the deployment's native listeners"),
        );
        let export_registry = busbar_kernel::export::plugin::open_prepared(
            &cfg.export,
            &exports.calls(),
            Arc::clone(&app.amendments),
        )
        .expect("compose the deployment's export projections");
        app.secret_resolver = Arc::clone(&native.resolver);
        // `/stats` and the admin member-set rows read the served path through the breakers these
        // seats record into (D5008), as the boot does.
        app.breaker_readout = Some(Arc::clone(&native.breakers));
        let epoch = app
            .config_generation
            .load(std::sync::atomic::Ordering::Acquire);
        crate::root::min3_admin_auth::install(&mut app, Arc::clone(&native.auth), epoch)
            .expect("install the native admin authority");
        let mut app = busbar_kernel::export::plugin::assemble_routes(
            app,
            &cfg.export,
            native.seats.clone(),
            export_registry,
        )
        .expect("assemble the deployment's routes");
        for edit in route_edits {
            edit(&mut app);
        }

        let served = served_over(&native, &app, &node);
        // Every admin apply prepares its next generation through the native candidate factory over
        // these listeners, as the production boot's rules do.
        let factory = native_candidate_factory(
            shared, sources, &core, &native, &plan, &node, &observers, &services,
        );
        let native_rules = Arc::new(
            rules
                .with_native_listeners(Arc::clone(&plan))
                .with_native_candidate(factory),
        ) as Arc<dyn busbar_kernel::appbuild::RootRules>;
        app.root_rules = match wrap_rules {
            Some(wrap) => wrap(native_rules),
            None => native_rules,
        };
        let owners = crate::root::min3_physical::SlotOwners {
            auth: Arc::clone(&native.auth),
            epoch,
            inventories: Arc::clone(&native.inventories),
            keys: node.kernel_and_keys().1,
            core: crate::root::min3_listener_plan::core_lines(&app, &served).into(),
        };
        // THE ADMIN PLANE'S ORDER: the auth instances opened by `finish`, the admin chain installed
        // above, and only now the listener slots assembled over that chain.
        let slots = plan
            .assemble(&app, &served, &owners)
            .expect("assemble every listener slot before publishing the App");
        crate::root::serve::install_native_slots(&mut app, slots)
            .expect("install the listener slots");
        crate::root::min3_candidate::install_initial(
            &mut app,
            Arc::clone(&native),
            Arc::clone(&services),
        )
        .expect("retain the native generation's owners on the App");
        let (admin_trust_decide, admin_trust_read) = crate::root::serve::admin_trust(&services);
        let handle = Arc::new(
            busbar_kernel::state::AppHandle::new(Arc::new(app)).with_trust(admin_trust_read),
        );
        let export_generation = reservation.commit();
        services.prepare_workers(&mut workers);
        let probes = Arc::new(busbar_kernel::endpoints::ProbeState::new(
            book.as_ref().map(|book| book.runtime_journal.clone()),
        ));
        assert!(
            handle.set_probes(Arc::clone(&probes)).is_ok(),
            "the readiness probes bind once"
        );
        let body_max = cfg.limits.request_body_max_bytes;
        let admin_router = busbar_kernel::router::build_admin_router_on_with_dispatch_layer(
            &handle,
            body_max,
            resolution.deploy.telemetry.response_headers.server_timing,
            crate::root::units_admin::live::admin_dispatch_layer,
        )
        .layer(axum::Extension(Arc::clone(&probes)));
        let workers = crate::root::min3_candidate::Workers::start(&handle.load(), workers)
            .expect("start the native generation's workers");
        workers.bind(&handle);
        // The key replay cache the mounted surface answers mints and rotations from, kept with the
        // deployment so a test meets the very cache the served surface reads.
        let replays = Arc::new(busbar_core_admin::keys::KeyReplayCache::new());
        // A test's wrap goes on the router the admin unit dispatches to: over the money book every
        // admin request runs as its unit's own spawned task (`units_admin::mount_node`, custody
        // through client cancellation), so a layer on the outer door ran outside the task the
        // handlers run in and its task-local scope (a capture-time observer) never reached them.
        let admin_router = match wrap_admin {
            Some(wrap) => wrap(admin_router),
            None => admin_router,
        };
        // main's install of this build's admin API document (the mount below installs it too; a
        // deployment without a money book serves its admin router unmounted).
        crate::install_admin_openapi();
        // The node routes mount over the money book, as at boot (none without one).
        let admin_router = match &book {
            Some(book) => crate::root::units_admin::mount_node(
                admin_router,
                body_max,
                &handle,
                Arc::clone(&core),
                book,
                None,
                admin_trust_decide,
                crate::root::adapters::BreakerPolicy::new(),
                Arc::clone(&replays),
            )
            .expect("admit the admin node routes over the Store"),
            None => admin_router,
        };

        // After `Ready`, as at boot (`main.rs`): the budget flusher (it confirms each unit's money
        // checkpoint and enters the fee-debt association, without which an admitted native unit
        // never retires from the node book), then the planes start and the audit notary signs the
        // money book.
        let (shutdown, _) = tokio::sync::broadcast::channel::<()>(1);
        let drain_clock = busbar_kernel::governance::drain::DrainClock::new(
            busbar_kernel::governance::drain::DRAIN_TIMEOUT,
        );
        let budget_flusher = handle.load().governance.clone().map(|gov| {
            tokio::spawn(busbar_kernel::governance::run_budget_flusher(
                gov,
                shutdown.subscribe(),
                Some(Arc::clone(&handle)),
                Some(Arc::clone(&drain_clock)),
                None,
            ))
        });
        busbar_kernel::boot::start_planes(&handle).expect("start the deployment's planes");
        if let Some((audit, book)) = book
            .as_ref()
            .and_then(|book| Some((book.audit.as_ref()?, book)))
        {
            // As at boot: no custody floor (unit custody is gone, main.rs).
            let floor: Option<crate::root::durability::notary::FloorHints> = None;
            audit.start_notary(
                resolution.deploy.audit.seal_every,
                Arc::clone(&drain_clock),
                floor,
                Arc::clone(&book.durability),
            );
        }
        // `served.spawn_ticks()`, with the drain's worker stop registered for the upkeep tick (it
        // ends at the listeners' stop, as in `main`; only the graceful stop fires it).
        if let Some(node) = served.post.as_ref().and_then(|post| post.node()) {
            tokio::spawn(under_worker_shutdown(
                stops.workers.subscribe(),
                crate::root::serve::LeaseTick { node }.ticks(),
            ));
        }

        // One native listener per planned bind, each on a fresh loopback socket.
        let mut admin = None;
        let mut data = None;
        let mut tasks = Vec::new();
        for bind in plan.binds() {
            let supplier = plan
                .supplier(&bind.at)
                .expect("the build assigns every planned bind a transport");
            let class = match bind.at.as_str() {
                "listen" => AdmissionClass::Data,
                "admin_listen" => AdmissionClass::Operator,
                other => panic!("unsupported native listener slot {other}"),
            };
            let listener_native = Arc::new(
                crate::root::listener_native::NativeListener::new(
                    Arc::clone(&handle),
                    bind.at.clone().into_boxed_str(),
                    Arc::clone(&supplier.port),
                    crate::root::listener_native::NativeAdmission {
                        budget: Arc::clone(&budget),
                        class,
                    },
                    Arc::new(crate::root::serve::native_slot),
                    crate::root::listener_native::NativeLimits {
                        max_connections: crate::root_bind_limits().max_conns,
                        body_bytes: body_max,
                        stall_ms: None,
                        handshake_timeout: crate::root_bind_limits().handshake_timeout,
                        request_timeout: Duration::from_secs(
                            cfg.limits.request_body_read_timeout_secs,
                        ),
                        write_timeout: Duration::from_secs(
                            cfg.limits.upstream_request_timeout_secs,
                        ),
                        drain_grace: busbar_kernel::detached::DETACHED_DRAIN_GRACE,
                    },
                    (bind.at == "admin_listen").then(|| admin_router.clone()),
                )
                .expect("validate the native socket factory"),
            );
            let at = match (configured_binds, bind.at.as_str()) {
                (true, "listen") => cfg.listen.as_str(),
                (true, "admin_listen") => cfg.admin_listen.as_str(),
                (true, other) => panic!("unsupported native listener slot {other}"),
                (false, _) => "127.0.0.1:0",
            };
            let listener = busbar_core_connector::listen::Listening::bind_stream(
                at,
                crate::root_bind_limits(),
            )
            .expect("bind the listener's loopback socket");
            let addr = listener.local_addr();
            let task = tokio::spawn(crate::serve_listener(
                listener,
                listener_native,
                Arc::clone(&node),
                None,
                addr.to_string(),
                crate::recv_shutdown(shutdown.subscribe()),
                None,
                true,
            ));
            if bind.at == "admin_listen" {
                admin = Some((addr, task));
            } else {
                data = Some(addr);
                tasks.push(task);
            }
        }
        let (addr, admin_task) = admin.expect("the deployment binds its admin listener");
        ServedAdmin {
            addr,
            data_addr: data.expect("the deployment binds its data listener"),
            handle: admin_task,
            kept: Kept {
                app: handle,
                resolution,
                plugins,
                book,
                node,
                workers,
                replays,
                booted: Arc::clone(&native),
                _owners: vec![
                    Box::new(exports),
                    Box::new(native),
                    Box::new(startup),
                    Box::new(core),
                    Box::new(observers),
                    Box::new(services),
                    Box::new(export_generation),
                ],
                tasks,
                shutdown,
                drain_clock,
                probes,
                core_flusher: Some(flusher),
                budget_flusher,
                stops,
            },
        }
    }
}

/// The served seats of `native`, their billing and the node's posting site, composed over the
/// fixture's own `node` as a serving generation composes them (`min3_candidate::native_served`).
fn served_over(
    native: &Arc<crate::root::min3_boot::Booted>,
    app: &busbar_kernel::state::App,
    node: &Arc<crate::root::plane_node::Node>,
) -> crate::root::serve::Served {
    let governance = app
        .governance
        .as_ref()
        .expect("the App governs its money on the application Store");
    let post = Arc::new(crate::root::plane_node::NodeEndPost::new(Arc::clone(node)));
    let money = Arc::new(busbar_kernel::plane_driver::PlaneMoney::new(
        Arc::clone(governance),
        Arc::clone(&post) as Arc<dyn busbar_kernel::plane_driver::EndPost>,
    ));
    node.bind_native_money(&money);
    crate::root::serve::Served {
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

#[cfg(test)]
mod native_candidate_factory_tests {
    use super::*;
    use crate::root::test_plugins as plugins;

    /// The rules a native deployment serves under, built with the shared factory helper
    /// (`with_native_candidate`), yield a candidate preparation: the kernel no longer says the
    /// native read has no candidate preparation producer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rules_with_the_shared_factory_yield_a_candidate_preparation() {
        crate::dist_root_install::install();
        let library_path = plugins::application_store_library();
        let module = plugins::native_image(&library_path).name;
        let manifest = plugins::native_manifest("store", &library_path, plugins::FIXTURE_PUBLISHER);
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch(&format!(
            "native-candidate-factory-{}",
            busbar_kernel::door::op_id().counter()
        ));
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = plugins::application_store_settings(&directory);
        let operator_token = directory.join("operator-token");
        let signing_key = directory.join("signing-key");
        std::fs::write(&operator_token, "admintok").expect("write the operator token");
        std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the signing key");
        let trusted = plugins::trusted_config(&directory);
        let operator = bind_operator(&trusted);
        let mut document = busbar_contract::json::json!({
            "providers": {},
            "groups": {},
            "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
            "identity-providers": {},
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        });
        document["identity-providers"][operator] = busbar_contract::json::json!({
            "module": operator,
            "settings": { "sha256": plugins::operator_sha256_of(&operator_token) }
        });
        let served = serve(AdminServing::new(document, trusted)).await;
        let current = served.current();
        let cfg = served.resolution.resolve_admitted(
            &served.resolution.document,
            &served.plugins,
            &*current.root_rules,
        );
        let preparation = current
            .root_rules
            .prepare_candidate(&cfg, &served.plugins)
            .await
            .expect("the native candidate factory prepares the candidate");
        assert!(
            preparation.is_some(),
            "a native deployment's rules carry a candidate preparation producer"
        );
        served.stop().await;
    }
}

/// SW-ATTACH (SWITCH-2 defect): the run-once join's work (the published generation's StoreWork
/// and the node's governance) reaches the node's money tick when the generation is PUBLISHED,
/// decided once at config apply, never on the 30 s recovery scheduler. This fixture never runs
/// that scheduler (`Served::spawn_work_recovery` is main's alone), so a run create right after
/// boot finds its run work already on the money tick, and the tick's next pass (within one flush
/// interval) drives its binding and commit; a reload's generation is attached at its publication.
mod run_work_attach_tests {
    use super::*;
    use crate::root::test_plugins as plugins;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_published_generation_drives_its_run_work_from_publication_with_no_recovery_pass() {
        crate::dist_root_install::install();
        let library_path = plugins::application_store_library();
        let module = plugins::native_image(&library_path).name;
        let manifest = plugins::native_manifest("store", &library_path, plugins::FIXTURE_PUBLISHER);
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch(&format!(
            "run-work-attach-{}",
            busbar_kernel::door::op_id().counter()
        ));
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = plugins::application_store_settings(&directory);
        let operator_token = directory.join("operator-token");
        let signing_key = directory.join("signing-key");
        std::fs::write(&operator_token, "admintok").expect("write the operator token");
        std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the signing key");
        let trusted = plugins::trusted_config(&directory);
        let operator = bind_operator(&trusted);
        let mut document = busbar_contract::json::json!({
            "providers": {},
            "groups": {},
            "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
            "identity-providers": {},
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        });
        document["identity-providers"][operator] = busbar_contract::json::json!({
            "module": operator,
            "settings": { "sha256": plugins::operator_sha256_of(&operator_token) }
        });
        let served = serve(AdminServing::new(document, trusted)).await;

        // Right after boot: no recovery pass has run, no tick awaited.
        let booted = served.current();
        assert!(
            booted.governance.is_some(),
            "a deployment over a Store has governance: its run work has a governance to raise"
        );
        let first = crate::root::min3_candidate::generation(&booted)
            .expect("the boot generation is published")
            .native
            .clone();
        assert!(
            first.runs_attached(),
            "the boot generation's run work is on the money tick from its publication, not after \
             the first 30 s recovery pass"
        );

        // A reload: its generation is attached at its own publication.
        let next = served.publish_variant(|_| {}).await;
        let second = crate::root::min3_candidate::generation(&next)
            .expect("the reload generation is published")
            .native
            .clone();
        assert!(
            !Arc::ptr_eq(&first, &second),
            "the reload built a generation of its own"
        );
        assert!(
            second.runs_attached(),
            "the reload's run work is on the money tick from its publication"
        );
        served.stop().await;
    }
}

/// The graceful stop of [`ServedAdmin::stop_gracefully`] flushes every count: a deployment over a
/// Store directory serves a few billable requests under a 30 s usage interval (no timed flush
/// falls inside the run), stops gracefully, and a second process booted over the same Store counts
/// every one of them. Each phase is its own process (a deployment boots once per process).
///
/// This is sentence 6 of the durability contract ("A graceful shutdown flushes fully") on the
/// seam the contract tests need; it may be RED on today's dev if the shutdown sequence itself
/// leaves counts unflushed. That would be a product finding, not a fixture one.
#[cfg(test)]
pub(crate) mod graceful_stop_tests {
    use super::*;
    use busbar_contract::json;

    /// Which phase a child process runs (`serve` or `restart`).
    const PHASE: &str = "BUSBAR_FIXTURE_GRACEFUL_PHASE";
    /// The Store directory both phases share.
    const STORE: &str = "BUSBAR_FIXTURE_GRACEFUL_STORE";
    /// What the first phase answered, handed to the second.
    const ANSWERED: &str = "BUSBAR_FIXTURE_GRACEFUL_ANSWERED";
    /// The first phase reports `<MARK><answered> code=<exit code>`.
    const MARK: &str = "graceful-stop: answered=";
    /// A phase that ran its body to the end prints this.
    const DONE: &str = "graceful-stop: done";
    pub(crate) const OPERATOR: &str = "admintok";
    /// A made-up pool; every call on it pays a flat per-request fee, so every answer is billable.
    const POOL: &str = "widgets";
    const ANSWER: &str = r#"{"id":"chatcmpl-graceful","object":"chat.completion","created":1,"model":"m0","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}"#;
    const BODY: &str = r#"{"model":"widgets","messages":[{"role":"user","content":"hi"}]}"#;

    /// A loopback upstream answering every call with [`ANSWER`]; its base URL.
    fn upstream() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the upstream");
        let url = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("its address").port()
        );
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    if crate::test_common::upstream::read_request(&mut conn).is_some() {
                        crate::test_common::upstream::respond(&mut conn, 200, &ANSWER);
                    }
                });
            }
        });
        url
    }

    /// Serve a priced deployment (pool [`POOL`], a flat per-request fee, a 30 s usage interval)
    /// over the Store in `store` (staged again on a restart). Operator token: [`OPERATOR`].
    pub(crate) async fn deploy(store: &std::path::Path) -> ServedAdmin {
        crate::dist_root_install::install();
        let [module] = <[String; 1]>::try_from(crate::root::test_plugins::stage(
            store,
            &[crate::root::test_plugins::STORE_IMAGE],
        ))
        .expect("one staged Store");
        let settings = crate::root::test_plugins::application_store_settings(store);
        let (signing_key, operator_token, provider_key) = (
            store.join("signing-key"),
            store.join("operator-token"),
            store.join("provider-key"),
        );
        std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the signing key");
        std::fs::write(&operator_token, OPERATOR).expect("write the operator token");
        std::fs::write(&provider_key, "unused").expect("write the provider key");
        let trusted = crate::root::test_plugins::trusted_config(store);
        let operator = bind_operator(&trusted);
        let protocol = crate::dist_root_install::llm_dialects()
            .into_iter()
            .find(|protocol| *protocol == "openai")
            .expect("the distribution declares its OpenAI provider dialect");
        let definitions = std::collections::HashMap::from([(
            "test-provider".to_owned(),
            json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
                "protocol": protocol, "base_url": upstream(),
            }))
            .expect("the provider definition parses"),
        )]);
        let rate = super::the_rest_free(busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1_000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1_000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1_000),
        ]));
        let mut document = json::json!({
            "providers": { "test-provider": { "api_key": { "file": provider_key } } },
            "auth": operator_auth(operator, &signing_key),
            "store": { "module": module, "settings": settings },
            "plugins": crate::root::test_plugins::config_document(&trusted),
            "advanced": { "usage_flush_interval_ms": 30_000 },
            "identity-providers": {},
            "pools": {
                "models": { "m0": { "provider": "test-provider", "max_concurrent": 16 } },
                POOL: { "members": [{ "model": "m0" }] },
                "rate_card": json::to_value(&std::collections::BTreeMap::from([("m0", rate)]))
                    .expect("serialize the card"),
                "fees": { "per_request": 1 },
                "insecure_transport": { "accept": "plaintext", "reason": "loopback upstream" },
            },
        });
        document["identity-providers"][operator] = json::json!({
            "module": operator,
            "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
        });
        serve(AdminServing::new(document, trusted).providers(definitions)).await
    }

    /// A data key granted [`POOL`], minted through the admin API.
    pub(crate) async fn mint(client: &reqwest::Client, served: &ServedAdmin) -> String {
        let response = client
            .post(format!("http://{}/api/v1/admin/keys", served.addr))
            .bearer_auth(OPERATOR)
            .header("content-type", "application/json")
            .body(json::json!({ "name": "graceful", "allowed_pools": [POOL] }).to_string())
            .send()
            .await
            .expect("the admin API answers the mint");
        let status = response.status().as_u16();
        let body = response.bytes().await.expect("the mint body reads");
        assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
        let minted = json::parse_value(&body[..]).expect("the mint answer is JSON");
        minted["token"]
            .as_str()
            .expect("the mint's token")
            .to_owned()
    }

    /// One billable call on [`POOL`] that must be answered 200.
    pub(crate) async fn chat_ok(client: &reqwest::Client, served: &ServedAdmin, bearer: &str) {
        let response = client
            .post(format!("http://{}/v1/chat/completions", served.data_addr))
            .bearer_auth(bearer)
            .header("content-type", "application/json")
            .body(BODY)
            .send()
            .await
            .expect("the data listener answers");
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        assert_eq!(status, 200, "the billable call is served: {body}");
    }

    /// The requests the admin usage view counts.
    async fn usage_requests(client: &reqwest::Client, served: &ServedAdmin) -> u64 {
        let response = client
            .get(format!("http://{}/api/v1/admin/usage", served.addr))
            .bearer_auth(OPERATOR)
            .send()
            .await
            .expect("the admin API answers the usage read");
        assert_eq!(response.status().as_u16(), 200, "the usage read answers");
        let body = response.bytes().await.expect("the usage body reads");
        let usage = json::parse_value(&body[..]).expect("the usage answer is JSON");
        usage["total"]["requests"].as_u64().unwrap_or(0)
    }

    /// Run this test's `phase` in a child process over `store`; its standard output.
    fn run_phase(phase: &str, store: &std::path::Path, answered: &str) -> String {
        let name = std::thread::current()
            .name()
            .expect("the test runner names the test's thread")
            .to_owned();
        let output = std::process::Command::new(std::env::current_exe().expect("this binary"))
            .args(["--exact", &name, "--nocapture"])
            .env(PHASE, phase)
            .env(STORE, store)
            .env(ANSWERED, answered)
            .output()
            .expect("run the phase in its own process");
        let out = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success() && out.contains(DONE),
            "phase {phase} failed ({}):\n{out}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        out
    }

    #[test]
    fn a_graceful_stop_then_a_restart_on_the_same_store_counts_every_request() {
        let Some(phase) = std::env::var(PHASE).ok() else {
            let store = crate::root::test_plugins::scratch(&format!(
                "fixture-graceful-{}",
                std::process::id()
            ));
            let out = run_phase("serve", &store, "");
            let answered = out
                .lines()
                .find_map(|line| line.strip_prefix(MARK))
                .and_then(|rest| rest.split_whitespace().next())
                .expect("the serve phase reports what it answered")
                .to_owned();
            run_phase("restart", &store, &answered);
            let _ = std::fs::remove_dir_all(&store);
            return;
        };
        let store = std::path::PathBuf::from(std::env::var_os(STORE).expect("the phase's Store"));
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .try_init();
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("the phase's runtime")
            .block_on(async move {
                let client = reqwest::Client::new();
                let served = deploy(&store).await;
                if phase == "restart" {
                    let answered: u64 = std::env::var(ANSWERED)
                        .ok()
                        .and_then(|n| n.parse().ok())
                        .expect("the restart is given what was answered");
                    let until = std::time::Instant::now() + Duration::from_secs(5);
                    let mut counted = usage_requests(&client, &served).await;
                    while counted < answered && std::time::Instant::now() < until {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        counted = usage_requests(&client, &served).await;
                    }
                    assert_eq!(
                        counted, answered,
                        "A GRACEFUL STOP DID NOT FLUSH EVERY COUNT: {answered} answered before \
                         the stop, {counted} counted after the restart"
                    );
                    return;
                }
                const N: u64 = 3;
                let bearer = mint(&client, &served).await;
                for _ in 0..N {
                    chat_ok(&client, &served, &bearer).await;
                }
                let code = tokio::time::timeout(Duration::from_secs(40), served.stop_gracefully())
                    .await
                    .expect("the graceful stop ends within the drain budget");
                println!("{MARK}{N} code={code}");
            });
        println!("{DONE}");
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
        // No teardown: the deployment's process-wide rows belong to this one boot.
        #[allow(clippy::disallowed_methods)]
        // a test child process exits without the first-start handover
        std::process::exit(0);
    }
}
