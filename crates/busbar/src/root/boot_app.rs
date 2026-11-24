// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The boot's configuration reader and its one application build (MIGRATE-ON-BOOT r42 §3 step 2).
//!
//! [`ConfigRules`] are the rules every boot read of config.yaml and its providers library document runs under:
//! an unstamped boot reads the document the migrate seam planned in memory ([`crate::root::migrate::held`]),
//! every other read reads the file. The gateway reads only current bytes: conversion runs in the seam, before
//! the re-exec. [`BootApp`] builds the one `App` over the store admission the boot holds and retains the
//! build and its readiness checks until the boot adopts the ready candidate.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use busbar_contract::crypto::Sha256;
use busbar_contract::secure::SecureString;
use busbar_kernel::{
    appbuild::{self, ConfirmedLimits, InstalledLimits, RootRules},
    config::{self, overlay::OverlayStore, DeployCfg, PluginsCfg, ProviderDef, RootCfg},
    persistence::{
        facade::{CoreStore, WriterAuthority},
        startup::Startup,
    },
    state::App,
};
use tokio::{
    sync::{watch, Mutex},
    task::JoinHandle,
};

use crate::root::{durability::NodeBook, linked::Compose};

/// The rules of the boot's configuration reads: the held plan in place of config.yaml (and of the planned
/// providers library document) on an unstamped boot, the file otherwise. The build judges the configuration itself.
pub(crate) struct ConfigRules {
    pub(crate) process: Arc<busbar_plugin_loader::process::ProcessResources>,
}

impl RootRules for ConfigRules {
    fn prepare_read(
        &self,
        input: &config::grammar::PhaseOneIn<'_>,
    ) -> Result<config::grammar::PreparedConfigRead, config::GrammarRefusal> {
        crate::root::boot::images::prepare(&self.process, input)?.prepared_read(input)
    }

    fn grammar(
        &self,
        input: &config::grammar::PhaseOneIn<'_>,
    ) -> Result<config::Grammar, config::GrammarRefusal> {
        crate::root::boot::phase_one(&self.process, input)
    }
    fn check(&self, _: &RootCfg) -> Result<(), String> {
        Ok(())
    }
    fn held_document(&self, path: &Path) -> Option<SecureString> {
        crate::root::migrate::held(path)
    }
    fn fee_debt_owner(
        &self,
    ) -> Option<std::sync::Weak<dyn busbar_kernel::governance::fee_debt::FeeDebtAssociate>> {
        Some(crate::root::plane_node::fee_debt_owner())
    }
}

/// Reads after the bootstrap Store opens must preserve the images and inputs that opened it.
pub(crate) struct ProtectedRules {
    pub(crate) reader: ConfigRules,
    pub(crate) images: crate::root::boot::images::BootImages,
    pub(crate) instances: Arc<crate::root::boot::inputs::BootInstances>,
    pub(crate) booted: BootedPlanes,
}

/// The plane sections the boot's own build wrote: those planes were opened by the running image. A
/// later configuration that writes the section of a plane the boot left unopened takes effect at the
/// next restart, so that plane is listed as awaiting one.
#[derive(Default)]
pub(crate) struct BootedPlanes(std::sync::OnceLock<std::collections::BTreeSet<&'static str>>);

impl BootedPlanes {
    /// The first build is the boot's: it latches the written sections. `decls` are the plane
    /// declarations as (section, always-open); an always-open plane is never awaiting.
    pub(crate) fn awaiting(
        &self,
        written: &std::collections::BTreeSet<&'static str>,
        decls: impl Iterator<Item = (&'static str, bool)>,
    ) -> Vec<&'static str> {
        let booted = self.0.get_or_init(|| written.clone());
        let mut out: Vec<&'static str> = decls
            .filter(|(section, fallback)| {
                !fallback && written.contains(section) && !booted.contains(section)
            })
            .map(|(section, _)| section)
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

impl ProtectedRules {
    /// Root owns the exact effective admission through typed parsing and later instance opens.
    pub(crate) fn read_under_store(
        &self,
        config_path: &Path,
        providers: Option<&Path>,
        doc: &config::overlay::OverlayDoc,
    ) -> Result<
        (
            appbuild::LoadedConfig,
            crate::root::boot::images::FileImages,
        ),
        String,
    > {
        let mut patch = doc.document_patch.clone();
        let mut providers_patch = doc.providers_patch.clone();
        let raw = appbuild::read_config_documents(
            config_path,
            providers,
            false,
            config::EnvSubst::Strict,
            self,
            appbuild::DocumentPatchLoad {
                patch: patch.as_mut(),
                providers_patch: providers_patch.as_mut(),
                admission: None,
            },
        )?;
        let plugins = raw.plugins_block()?;
        let input = config::grammar::PhaseOneIn {
            plugins: &plugins,
            dir: Path::new(&plugins.dir),
            pins: &doc.plugin_versions,
            fetch: config::grammar::Fetch::None,
        };
        let images = crate::root::boot::images::prepare(&self.reader.process, &input)
            .map_err(|error| error.0)?;
        self.images.check(&images).map_err(|error| error.0)?;
        let read = images.prepared_read(&input).map_err(|error| error.0)?;
        let loaded = raw.typed_prepared(Arc::new(read))?;
        Ok((loaded, images))
    }
}

impl RootRules for ProtectedRules {
    fn restart_reader(&self) -> Option<&dyn RootRules> {
        Some(&self.reader)
    }

    fn prepare_read(
        &self,
        input: &config::grammar::PhaseOneIn<'_>,
    ) -> Result<config::grammar::PreparedConfigRead, config::GrammarRefusal> {
        let candidate = crate::root::boot::images::prepare(&self.reader.process, input)?;
        self.images.check(&candidate)?;
        candidate.prepared_read(input)
    }

    fn grammar(
        &self,
        input: &config::grammar::PhaseOneIn<'_>,
    ) -> Result<config::Grammar, config::GrammarRefusal> {
        let candidate = crate::root::boot::images::prepare(&self.reader.process, input)?;
        self.images.check(&candidate)?;
        Ok(candidate.grammar)
    }

    fn check(&self, cfg: &RootCfg) -> Result<(), String> {
        self.instances.check(cfg)
    }

    fn held_document(&self, path: &Path) -> Option<SecureString> {
        self.reader.held_document(path)
    }

    fn planes_awaiting_restart(&self, cfg: &RootCfg) -> Vec<&'static str> {
        self.booted.awaiting(
            &cfg.plane_sections,
            busbar_kernel::plane_driver::registry::plane_decls()
                .iter()
                .map(|decl| (decl.config_section, decl.fallback)),
        )
    }

    fn fee_debt_owner(
        &self,
    ) -> Option<std::sync::Weak<dyn busbar_kernel::governance::fee_debt::FeeDebtAssociate>> {
        self.reader.fee_debt_owner()
    }
}

/// THE STORE BOOTSTRAP: the non-serving projection of the deployment the store opens under, before the
/// effective configuration resolves. The deployment is current bytes (the seam converted any 1.5.5 shape
/// before this read), so it is the kernel's projection with nothing narrowed.
pub(crate) fn store_bootstrap(deploy: &DeployCfg) -> Result<RootCfg, Vec<String>> {
    config::bootstrap::resolve_store_bootstrap(deploy)
}

pub(crate) struct Preparation {
    pub secret_resolver: Arc<config::secret::SecretResolver>,
    pub startup: Startup,
    pub config: RootCfg,
    /// The semantic pass's one result when boot already judged `config` (the fresh-instance
    /// principal transition); construction consumes it instead of judging again.
    pub judged: Option<busbar_kernel::config_validate::Judged>,
    pub plugins: PluginsCfg,
    pub overlay: Option<Arc<OverlayStore>>,
    pub deploy: DeployCfg,
    pub definitions: HashMap<String, ProviderDef>,
    /// The boot's admitted planes and its registrations' references, joined onto its library view.
    pub library_join: busbar_kernel::config::library_view::LibraryJoin,
    /// D295: the boot's plane instances, narrating its boot lines.
    pub narration: crate::root::min3_boot::PlaneNarration,
    pub base_hook_names: HashSet<String>,
    pub base_group_names: HashSet<String>,
    pub config_path: PathBuf,
    pub providers_path: PathBuf,
    pub providers_override: Option<PathBuf>,
    pub rules: Arc<dyn RootRules>,
    pub shutdown_rx: watch::Receiver<bool>,
    pub shutdown_tx: watch::Sender<bool>,
}

/// Moving this value into serving transfers the actual validated owners.
/// No field is rebuilt or reopened after readiness is validated.
pub(crate) struct ReadyCandidate {
    pub startup: Startup,
    pub core: Arc<CoreStore>,
    pub app: Arc<App>,
    pub book: NodeBook,
    pub limits: ConfirmedLimits,
    pub node_lease_task: Option<JoinHandle<Result<(), String>>>,
    pub overlay: Option<Arc<OverlayStore>>,
    pub configuration_fingerprint: [u8; 32],
}

/// A failed preparation keeps every owner it has constructed. This type cannot
/// be adopted as a serving candidate; disposal owns the real shutdown path.
pub(crate) struct PreparationFailure {
    reason: String,
    pub startup: Option<Startup>,
    pub app: Option<Arc<App>>,
    pub book: Option<NodeBook>,
    pub limits: Option<InstalledLimits>,
    pub node_lease_task: Option<JoinHandle<Result<(), String>>>,
    pub book_failure: Option<Box<crate::root::boot::BookFailure>>,
}
impl PreparationFailure {
    fn new(startup: Startup) -> Self {
        Self {
            reason: String::new(),
            startup: Some(startup),
            app: None,
            book: None,
            limits: None,
            node_lease_task: None,
            book_failure: None,
        }
    }
    fn refused(mut self, reason: impl Into<String>) -> Box<Self> {
        self.reason = reason.into();
        if let Some(task) = &self.node_lease_task {
            task.abort();
        }
        Box::new(self)
    }
    pub(crate) fn reason(&self) -> &str {
        &self.reason
    }
}
impl Drop for PreparationFailure {
    fn drop(&mut self) {
        if let Some(task) = &self.node_lease_task {
            task.abort();
        }
    }
}
impl std::fmt::Display for PreparationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.reason)
    }
}
impl std::fmt::Debug for PreparationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PreparationFailure([retained owners])")
    }
}
impl std::error::Error for PreparationFailure {}

/// The one application-building segment of the boot.
/// Call through [`BootApp`] so cancellation retains this future.
pub(crate) async fn prepare(input: Preparation) -> Result<ReadyCandidate, Box<PreparationFailure>> {
    Box::pin(prepare_inner(input)).await
}

async fn prepare_inner(input: Preparation) -> Result<ReadyCandidate, Box<PreparationFailure>> {
    let Preparation {
        secret_resolver,
        startup,
        config,
        judged,
        plugins,
        overlay,
        deploy,
        definitions,
        library_join,
        narration,
        base_hook_names,
        base_group_names,
        config_path,
        providers_path,
        providers_override,
        rules,
        shutdown_rx,
        shutdown_tx,
    } = input;
    let mut failed = PreparationFailure::new(startup);
    let Some(core) = failed.startup.as_ref().and_then(Startup::store) else {
        return Err(failed.refused("startup preparation requires admitted persistence"));
    };
    if overlay.as_ref().is_some_and(|overlay| {
        !overlay
            .core_store_handle()
            .is_ok_and(|owner| Arc::ptr_eq(&owner, &core))
    }) {
        return Err(failed.refused("startup overlay belongs to another persistence owner"));
    }
    let Some(source) = deploy.document_source_fingerprints else {
        return Err(failed.refused("startup configuration source fingerprints are missing"));
    };
    let mut configuration_binding = Sha256::new();
    configuration_binding.update(b"busbar.startup-configuration.v1\0");
    configuration_binding.update(&source.binding_digest()[..]);
    let configuration_fingerprint = configuration_binding.finish();
    if *shutdown_rx.borrow() {
        return Err(failed.refused("startup was stopped before application preparation"));
    }
    for on_config in crate::ROOT_UNITS.iter().filter_map(|unit| unit.on_config) {
        on_config(&config.limits);
    }
    let composes: Vec<Compose> = crate::LINKED
        .compose
        .iter()
        .filter_map(|capture| capture(&config))
        .collect();
    // UD-09: a config that names no store has none; core runs on its admitted process table.
    let store_module = config
        .store
        .as_ref()
        .map(|store| store.module.clone())
        .unwrap_or_default();
    let (mut app, rotation, limits) =
        match Box::pin(appbuild::build_boot_app(appbuild::BootBuild {
            secret_resolver,
            cfg: config,
            judged,
            plugins_cfg: plugins,
            overlay_path: overlay.clone(),
            base_hook_names,
            base_group_names,
            config_paths: (Some(config_path), Some(providers_path)),
            rules: &rules,
            boot_store: core.clone(),
            narrator: Some(&narration),
        }))
        .await
        {
            Ok(built) => built,
            Err(reason) => return Err(failed.refused(reason)),
        };
    if rotation.is_some() {
        failed.app = Some(Arc::new(app));
        failed.limits = Some(limits);
        return Err(failed.refused("initial startup unexpectedly prepared a credential rotation"));
    }
    app.providers_override = providers_override;
    app.retired_launch_env = crate::root::retired_env::upstream_flag_names().collect();
    config::readback::ConfiguredView::capture_documents(&mut app, &deploy, &definitions);
    config::readback::ConfiguredView::join_library(&mut app, &library_join);
    limits.stage_boot();
    let app = Arc::new(app);
    failed.app = Some(app.clone());
    failed.limits = Some(limits);
    match Box::pin(crate::root::boot::book_with_lease_watch(
        &app,
        &store_module,
        shutdown_rx,
        shutdown_tx,
    ))
    .await
    {
        Ok((book, node_lease_task)) => {
            failed.book = Some(book);
            failed.node_lease_task = node_lease_task;
        }
        Err(book_failure) => {
            let reason = book_failure.reason().to_owned();
            failed.book_failure = Some(Box::new(book_failure));
            return Err(failed.refused(reason));
        }
    }
    for compose in composes {
        compose(&*app.secret_resolver);
    }
    busbar_kernel::admin::seam::record_boot(&app);
    if let Err(reason) = busbar_kernel::boot::hydrate_all(&app).await {
        return Err(failed.refused(reason));
    }
    let installed = failed.limits.take().expect("retained configured limits");
    let prepared = match installed.prepare_rates().await {
        Ok(prepared) => prepared,
        Err(reason) => return Err(failed.refused(reason)),
    };
    let limits = match prepared.confirm_activation().await {
        Ok(confirmed) => confirmed,
        Err(reason) => return Err(failed.refused(reason)),
    };
    Ok(ReadyCandidate {
        startup: failed.startup.take().expect("retained admitted startup"),
        core,
        app,
        book: failed.book.take().expect("retained native book"),
        limits,
        node_lease_task: failed.node_lease_task.take(),
        overlay,
        configuration_fingerprint,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Reopening,
    Hydrating,
    Validating,
    Ready,
}

type Preparing =
    Pin<Box<dyn Future<Output = Result<ReadyCandidate, Box<PreparationFailure>>> + Send>>;
#[derive(Clone, Copy)]
struct Readiness {
    digest: [u8; 32],
    authority: WriterAuthority,
}
#[derive(Clone, Copy)]
enum ValidationError {
    Retryable(&'static str),
    Permanent(&'static str),
}
type Validating = Pin<Box<dyn Future<Output = Result<Readiness, ValidationError>> + Send>>;

struct State {
    phase: Phase,
    preparing: Option<Preparing>,
    candidate: Option<Arc<Mutex<ReadyCandidate>>>,
    validating: Option<Validating>,
    receipt: Option<Readiness>,
    failure: Option<String>,
    failed_preparation: Option<Box<PreparationFailure>>,
    pending_reason: Option<&'static str>,
    taken: bool,
}

impl Drop for State {
    fn drop(&mut self) {
        // Drop a suspended validator before inspecting its locked candidate.
        self.validating = None;
        self.preparing = None;
        if let Some(candidate) = &self.candidate {
            if let Ok(candidate) = candidate.try_lock() {
                if let Some(task) = &candidate.node_lease_task {
                    task.abort();
                }
            }
        }
    }
}

/// Owns both pending futures and their candidate. A bounded-out caller cannot
/// restart application construction or initialize the global owners a second time.
pub(crate) struct BootApp {
    state: Mutex<State>,
}

impl BootApp {
    /// The boot's one application build over its store admission: the MIN-3 walk's (its store's own open
    /// converted its data; core's records step ran after admission) or the old ABI's current dataset.
    pub(crate) fn new(input: Preparation) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                phase: Phase::Reopening,
                preparing: Some(Box::pin(prepare(input))),
                candidate: None,
                validating: None,
                receipt: None,
                failure: None,
                failed_preparation: None,
                pending_reason: None,
                taken: false,
            }),
        })
    }
    #[cfg(test)]
    pub(crate) async fn phase(&self) -> Phase {
        self.state.lock().await.phase
    }

    #[cfg(test)]
    pub(crate) async fn pending_reason(&self) -> Option<&'static str> {
        self.state.lock().await.pending_reason
    }

    /// One bounded wait. Timeout leaves the same future in custody for the next call.
    pub(crate) async fn readiness(&self) -> Result<Option<[u8; 32]>, String> {
        let mut state = self.state.lock().await;
        if state.taken {
            return Err("startup candidate was already adopted".into());
        }
        if let Some(failure) = &state.failure {
            return Err(failure.clone());
        }
        if let Some(receipt) = state.receipt {
            return Ok(Some(receipt.digest));
        }
        if state.preparing.is_some() {
            state.phase = Phase::Hydrating;
            let result = tokio::time::timeout(
                Duration::from_secs(30),
                state
                    .preparing
                    .as_mut()
                    .expect("retained preparation")
                    .as_mut(),
            )
            .await;
            match result {
                Err(_) => return Ok(None),
                Ok(Err(error)) => {
                    state.preparing = None;
                    let reason = error.reason().to_owned();
                    state.failure = Some(reason.clone());
                    state.failed_preparation = Some(error);
                    return Err(reason);
                }
                Ok(Ok(candidate)) => {
                    state.preparing = None;
                    state.candidate = Some(Arc::new(Mutex::new(candidate)));
                }
            }
        }
        if state.validating.is_none() {
            let candidate = state
                .candidate
                .as_ref()
                .ok_or("startup candidate missing")?
                .clone();
            state.validating = Some(Box::pin(async move {
                let mut candidate = candidate.lock().await;
                loop {
                    match Box::pin(validate(&mut candidate)).await {
                        Err(ValidationError::Retryable(_)) => {
                            // The same validator and serving candidate retain custody while
                            // their typed native owners resolve the original operations.
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        result => return result,
                    }
                }
            }));
        }
        state.phase = Phase::Validating;
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            state
                .validating
                .as_mut()
                .expect("retained validation")
                .as_mut(),
        )
        .await;
        match result {
            Err(_) => Ok(None),
            Ok(Err(ValidationError::Retryable(reason))) => {
                state.validating = None;
                state.pending_reason = Some(reason);
                Ok(None)
            }
            Ok(Err(ValidationError::Permanent(reason))) => {
                state.validating = None;
                if let Some(candidate) = &state.candidate {
                    if let Some(task) = &candidate.lock().await.node_lease_task {
                        task.abort();
                    }
                }
                state.failure = Some(reason.into());
                Err(reason.into())
            }
            Ok(Ok(receipt)) => {
                state.validating = None;
                state.receipt = Some(receipt);
                state.pending_reason = None;
                state.phase = Phase::Ready;
                Ok(Some(receipt.digest))
            }
        }
    }
    /// The ready candidate, once [`Self::readiness`] answered: checked live again, and handed over once.
    pub(crate) async fn take(&self) -> Result<Option<ReadyCandidate>, String> {
        let mut state = self.state.lock().await;
        if state.taken {
            return Err("startup candidate was already adopted".into());
        }
        if let Some(failure) = &state.failure {
            return Err(failure.clone());
        }
        let receipt = state
            .receipt
            .ok_or("startup candidate has no readiness receipt")?;
        let candidate = state
            .candidate
            .as_ref()
            .ok_or("startup candidate missing")?
            .clone();
        let checked = {
            let candidate = candidate.lock().await;
            check_live(&candidate).and_then(|()| {
                let authority = candidate.core.authority().map_err(|_| {
                    ValidationError::Permanent("candidate authority observation refused")
                })?;
                if authority != receipt.authority {
                    return Err(ValidationError::Permanent(
                        "candidate writer changed after readiness validation",
                    ));
                }
                Ok(())
            })
        };
        drop(candidate);
        match checked {
            Ok(()) => {}
            Err(ValidationError::Retryable(reason)) => {
                state.pending_reason = Some(reason);
                return Ok(None);
            }
            Err(ValidationError::Permanent(reason)) => {
                if let Some(candidate) = &state.candidate {
                    if let Some(task) = &candidate.lock().await.node_lease_task {
                        task.abort();
                    }
                }
                state.failure = Some(reason.into());
                return Err(reason.into());
            }
        }
        let candidate = state.candidate.take().ok_or("startup candidate missing")?;
        let candidate = match Arc::try_unwrap(candidate) {
            Ok(candidate) => candidate.into_inner(),
            Err(candidate) => {
                state.candidate = Some(candidate);
                state.pending_reason = Some("startup candidate validator remains active");
                return Ok(None);
            }
        };
        state.taken = true;
        state.phase = Phase::Ready;
        Ok(Some(candidate))
    }
}

fn check_owners(candidate: &ReadyCandidate) -> Result<(), ValidationError> {
    use ValidationError::Permanent;
    let admitted = candidate
        .startup
        .store()
        .ok_or(Permanent("candidate startup is not admitted"))?;
    let book_journal = candidate
        .book
        .durability
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .runtime_journal();
    if !Arc::ptr_eq(&admitted, &candidate.core)
        || !Arc::ptr_eq(&candidate.book.runtime_journal, &book_journal)
        || !candidate.book.runtime_journal.is_bound_to(&candidate.core)
    {
        return Err(Permanent("candidate persistence owners do not match"));
    }
    if candidate
        .node_lease_task
        .as_ref()
        .is_some_and(JoinHandle::is_finished)
    {
        return Err(Permanent(
            "candidate node lease task ended before publication",
        ));
    }
    let governance = candidate
        .app
        .governance
        .as_ref()
        .ok_or(Permanent("candidate governance is missing"))?;
    if !Arc::ptr_eq(
        &governance
            .core_store_handle()
            .map_err(|_| Permanent("candidate governance observation refused"))?,
        &candidate.core,
    ) {
        return Err(Permanent("candidate governance owner does not match"));
    }
    for overlay in [
        candidate.overlay.as_ref(),
        candidate.app.overlay_path.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if !overlay
            .core_store_handle()
            .is_ok_and(|store| Arc::ptr_eq(&store, &candidate.core))
        {
            return Err(Permanent("candidate overlay owner does not match"));
        }
    }
    let prices = crate::root::kernel::ROOT_RATE_CARD
        .rate_card_store()
        .ok_or(Permanent("candidate prices were not hydrated"))?;
    if !prices.is_bound_to(&candidate.core) {
        return Err(Permanent("candidate price owner does not match"));
    }
    Ok(())
}

fn check_live(candidate: &ReadyCandidate) -> Result<(), ValidationError> {
    use ValidationError::{Permanent, Retryable};
    check_owners(candidate)?;
    if candidate.book.runtime_journal.pending_records() != 0
        || candidate
            .core
            .pending_operations()
            .map_err(|_| Permanent("candidate pending state observation refused"))?
            != 0
    {
        return Err(Retryable("candidate native originals remain pending"));
    }
    let governance = candidate
        .app
        .governance
        .as_ref()
        .ok_or(Permanent("candidate governance is missing"))?;
    let prices = crate::root::kernel::ROOT_RATE_CARD
        .rate_card_store()
        .ok_or(Permanent("candidate prices were not hydrated"))?;
    if governance.has_unsettled_persistence() || prices.has_unconfirmed_operations() {
        return Err(Retryable("candidate semantic recovery remains pending"));
    }
    Ok(())
}

fn price_observation_failure(
    error: busbar_kernel::governance::persistence::prices::Error,
) -> ValidationError {
    use busbar_contract::persistence::Failure;
    use busbar_kernel::governance::persistence::prices::Error;
    match error {
        Error::Backend(
            Failure::Unknown | Failure::Unavailable | Failure::Overloaded | Failure::StaleScan,
        ) => ValidationError::Retryable("candidate price verification remains pending"),
        _ => ValidationError::Permanent("candidate price verification refused"),
    }
}

async fn validate(candidate: &mut ReadyCandidate) -> Result<Readiness, ValidationError> {
    use ValidationError::Permanent;
    check_owners(candidate)?;
    let governance = candidate
        .app
        .governance
        .as_ref()
        .ok_or(Permanent("candidate governance is missing"))?;
    // THE SWITCH (D1): no custody to resume or flush. Corrections commit as their own candidate
    // with their receipt (C1), unit checkpoints have no sink, and the shared budget and metering
    // cells are never written after the switch (a write here would sit beside the node rows every
    // reader sums: a double count). Ticket operations are idempotent and settle on the tick.
    let _settled_tickets = governance.settle_ticket_operations().await;
    let prices = crate::root::kernel::ROOT_RATE_CARD
        .rate_card_store()
        .ok_or(Permanent("candidate prices were not hydrated"))?;
    prices
        .retry_pending()
        .await
        .map_err(|_| Permanent("candidate price recovery refused"))?;
    prices.observe().await.map_err(|error| {
        use busbar_kernel::governance::persistence::prices::runtime::ObservationError;
        match error {
            ObservationError::Store(cause) => price_observation_failure(cause),
            ObservationError::Conflict(_) => Permanent("candidate price observation refused"),
        }
    })?;
    candidate
        .app
        .demotion_record
        .snapshot()
        .await
        .map_err(|_| Permanent("candidate trust observation refused"))?;
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .map_err(|_| Permanent("candidate audit flush refused"))?;
    candidate
        .book
        .runtime_journal
        .flush()
        .await
        .map_err(|error| {
            use busbar_contract::persistence::Failure;
            use busbar_kernel::persistence::journal::runtime::RuntimeError;
            match error {
                RuntimeError::Pending
                | RuntimeError::Backend(
                    Failure::Unknown | Failure::Unavailable | Failure::Overloaded,
                ) => ValidationError::Retryable("candidate journal original remains pending"),
                _ => Permanent("candidate journal flush refused"),
            }
        })?;
    let chain = candidate
        .book
        .durability
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .chain_at();
    let records = chain
        .read()
        .await
        .map_err(|_| Permanent("candidate journal observation refused"))?
        .map_err(|_| Permanent("candidate journal verification refused"))?;
    let identity = candidate
        .core
        .identity()
        .snapshot()
        .await
        .map_err(|_| Permanent("candidate identity observation refused"))?;
    let price_head = candidate
        .core
        .prices()
        .snapshot()
        .await
        .map_err(price_observation_failure)?
        .head;
    let now = busbar_kernel::store::now();
    for credential in &identity.credentials {
        if !credential.meta.is_live(now)
            || credential.meta.secret_form != busbar_contract::records::SecretForm::Recoverable
        {
            continue;
        }
        let (key, _) = governance
            .lookup_credential(&credential.meta.kind, &credential.meta.public_id)
            .ok_or(Permanent("candidate live credential is not hydrated"))?;
        if key.enabled
            && !key.expires_at.is_some_and(|expiry| now > expiry)
            && !governance.is_revoked_at(&key.id, now)
            && !governance
                .credential_secret(&credential.meta.kind, &credential.meta.public_id, now)
                .1
        {
            return Err(Permanent("candidate live credential cannot be opened"));
        }
    }
    check_live(candidate)?;
    let authority = candidate
        .core
        .authority()
        .map_err(|_| Permanent("candidate writer observation refused"))?;
    let mut proof = Sha256::new();
    proof.update(b"busbar.startup-readiness.v1\0");
    proof.update(&candidate.core.info().dataset.0[..]);
    proof.update(&candidate.core.info().atomic_domain[..]);
    proof.update(&candidate.core.info().clock_authority[..]);
    proof.update(&candidate.core.info().physical_version.to_le_bytes());
    proof.update(&candidate.configuration_fingerprint[..]);
    proof.update(&authority.writer[..]);
    proof.update(&authority.writer_epoch.to_le_bytes());
    proof.update(&authority.execution_epoch.to_le_bytes());
    proof.update(&identity.revision.to_le_bytes());
    if let Some(head) = price_head {
        proof.update(head.to_string().as_bytes());
    }
    for record in records {
        proof.update(&record.node.to_le_bytes());
        proof.update(&record.node_seq.to_le_bytes());
        proof.update(&record.hash[..]);
    }
    Ok(Readiness {
        digest: proof.finish(),
        authority,
    })
}

#[cfg(test)]
mod awaiting_restart_tests {
    use super::BootedPlanes;

    #[test]
    fn candidate_price_observation_retries_transient_storage_errors() {
        use super::{price_observation_failure, ValidationError};
        use busbar_contract::persistence::Failure;
        use busbar_kernel::governance::persistence::prices::Error;
        for transient in [
            Failure::Unknown,
            Failure::Unavailable,
            Failure::Overloaded,
            Failure::StaleScan,
        ] {
            assert!(matches!(
                price_observation_failure(Error::Backend(transient)),
                ValidationError::Retryable(_)
            ));
        }
        assert!(matches!(
            price_observation_failure(Error::Conflict),
            ValidationError::Permanent(_)
        ));
    }
    use std::collections::BTreeSet;

    const DECLS: [(&str, bool); 3] = [("pools", true), ("tools", false), ("agents", false)];

    fn written(sections: &[&'static str]) -> BTreeSet<&'static str> {
        sections.iter().copied().collect()
    }

    /// RELOAD-FIRST-SECTION: the first section of a plane the boot did not open is awaiting a restart.
    #[test]
    fn a_config_apply_writing_the_first_section_of_an_unopened_plane_awaits_restart() {
        let booted = BootedPlanes::default();
        assert!(booted
            .awaiting(&written(&["pools"]), DECLS.iter().copied())
            .is_empty());
        assert_eq!(
            booted.awaiting(&written(&["pools", "tools"]), DECLS.iter().copied()),
            vec!["tools"]
        );
    }

    /// A plane the boot opened serves under its image and is not awaiting; a fallback plane is always open.
    #[test]
    fn a_plane_the_boot_opened_is_not_awaiting_restart() {
        let booted = BootedPlanes::default();
        assert!(booted
            .awaiting(&written(&["tools"]), DECLS.iter().copied())
            .is_empty());
        assert!(booted
            .awaiting(&written(&["tools", "pools"]), DECLS.iter().copied())
            .is_empty());
    }
}

/// THE SWITCH (D1, B5D's NEEDS): the boot's answer to the pre-release custody scan, before the
/// cold path writes anything. `Ok(None)`: the store holds no 1.6.0-dev custody. `Ok(Some(_))`:
/// refused with BUSBAR-9029 and its two ways out. `Err(_)` (a store failure, or a StaleScan after
/// the scan's bounded retries): refused too, as a scan that could not complete, never read as
/// "none found". The caller's boot refusal codes it (BUSBAR-9007 at `main::die`).
#[cfg_attr(not(test), expect(dead_code, reason = "wired by THE FLIP part B"))]
pub(crate) fn refuse_leftover_custody(
    scanned: Result<
        Option<busbar_kernel::governance::persistence::custody_leftover::CustodyLeftover>,
        busbar_contract::kinds::StoreError,
    >,
) -> Result<(), String> {
    match scanned {
        Ok(None) => Ok(()),
        Ok(Some(leftover)) => Err(leftover.refusal().to_string()),
        Err(error) => Err(format!(
            "pre-release custody scan could not complete, so the store cannot be proven free of \
             1.6.0-dev custody (nothing was found because nothing could be read): {error:?}"
        )),
    }
}

#[cfg(test)]
#[path = "tests/switch_boot.rs"]
mod switch_boot_tests;
