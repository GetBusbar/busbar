// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use super::loader::{boot::*, PluginRegistry};
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::plugin_rows::PluginRows;
use busbar_kernel::config::{FetchTarget, PluginsCfg};
use busbar_kernel::config_validate::deal::Document;
use busbar_kernel::preflight::{BuildNote, Fetched, RegistryIn};

/// A host-owned pairing of the admitted archive and the exact retained library allocation.
/// Weak ownership follows the caller's generation without keeping retired images alive forever.
#[derive(Clone)]
struct NativeImage {
    bytes: std::sync::Weak<Vec<u8>>,
    row: busbar_contract::plugin_rows::Row,
    archive: String,
    release_keys_version: Option<u64>,
    plugins: Arc<PluginsCfg>,
    floor: Option<Arc<busbar_kernel::persistence::plugin_floor::AdmissionProof>>,
}

static NATIVE_IMAGES: std::sync::Mutex<Vec<NativeImage>> = std::sync::Mutex::new(Vec::new());

fn remember_native_images(registry: &PluginRegistry, plugins: &PluginsCfg) {
    let plugins = Arc::new(plugins.clone());
    let fresh: Vec<_> = registry
        .loadable()
        .iter()
        .filter_map(|image| {
            Some(NativeImage {
                bytes: Arc::downgrade(&image.lib_bytes),
                row: PluginRows::resolve(registry, &image.manifest.name)?,
                archive: image.archive_sha256.clone()?,
                release_keys_version: image.release_keys_version(),
                plugins: Arc::clone(&plugins),
                floor: None,
            })
        })
        .collect();
    let mut remembered = NATIVE_IMAGES.lock().unwrap_or_else(|p| p.into_inner());
    remembered.retain(|image| image.bytes.strong_count() != 0);
    remembered.extend(fresh);
}

pub(crate) fn install_native_load_guard() -> Result<(), &'static str> {
    super::loader::install_native_load_guard(authorize_native_image)
}

fn authorize_native_image(bytes: &[u8], display: &str) -> Result<(), String> {
    let snapshots = NATIVE_IMAGES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    // The bytes being opened are those of a retained, scanned image: the same allocation, or (on
    // the admission path, which stages a sealed memfd and opens the verified copy it reads back)
    // byte-for-byte the same content. The paired archive is validated below either way.
    let image = snapshots.into_iter().find_map(|image| {
        let held = image.bytes.upgrade()?;
        (held.as_slice() == bytes).then_some((image, held))
    });
    let (image, _held) = image.ok_or_else(|| {
        format!("native plugin '{display}' has no retained admitted archive proof")
    })?;
    if let Some(authority) = PLUGIN_FLOOR.get() {
        super::durability::check_prepared_plugin_floor_candidate(
            image
                .floor
                .as_deref()
                .ok_or("native image lacks completed Store floor admission")?,
            &authority.host,
            &image.row,
            image.release_keys_version,
            &image.plugins.first_party_floors,
            &image.archive,
        )
    } else {
        busbar_kernel::appbuild::validate_bootstrap_archive(
            &image.row.name,
            &image.row.file,
            Some(&image.archive),
            &image.plugins,
        )
    }
}

/// Admit the store's record format, converting an older one this release reads (#319 r4 §5).
pub(crate) async fn admit_format(
    backend: busbar_contract::persistence::axis::OpenedBackend,
    initialize_empty: bool,
) -> Result<busbar_kernel::persistence::startup::Startup, String> {
    use busbar_kernel::persistence::{
        facade::Limits,
        startup::{Progress, Startup},
    };
    let stored = backend.clone();
    // Core's READ budgets. M16: the store's declared commit bound does not lower them (a record
    // readable before stays readable); commit groups are sized under it where they are built
    // (`journal::runtime::within_commit_bound`, `RuntimeJournal::commit_limits`).
    let limits = Limits {
        pending_operations: 4096,
        conflict_retries: 16,
        scan_items: 4096,
        // Include framing above the existing 16-MiB issuer logical cell.
        scan_bytes: 32 * 1024 * 1024,
    };
    // THE SWITCH (SW-BRICK; designer 1A-switch 15:39 BLOCKER 1): a store at an older record
    // format is scanned for pre-release custody BEFORE any step opens. A step advances the
    // manifest, and the build that wrote the store refuses it after that (`Format::Newer`), so a
    // store refused BUSBAR-9029 only later (OpenJournal) could be settled by no build. Refused
    // here, nothing was written: the store stays at its format and its own build can settle it.
    let fleet = refuse_older_format_custody(&stored, limits).await?;
    let mut startup = Startup::new(
        backend,
        limits,
        // The configured adapter may initialize only a proven wholly empty
        // dataset. An existing legacy or incomplete dataset is never relabelled.
        initialize_empty,
    )
    .map_err(|error| format!("Store format admission refused: {error:?}"))?
    // An older record format this release converts is opened and converted here, before any
    // ordinary admission, overlay read, hydration or listener (#319 r4 §5).
    .with_format_chain(Arc::new(super::migrate_records::Chain))
    // THE SWITCH, freeze bars 1 + 3 (LEASE): every node-registry lease row observed when no
    // other node was live is an exact predicate of the one-way opening, so a node that renews or
    // takes a lease between that read and the opening fails it (refused below, nothing written).
    .with_opening_predicates(fleet);
    let mut waits = 0u32;
    loop {
        let advanced = match startup.advance().await {
            Err(busbar_kernel::persistence::startup::Error::UnsupportedFormat) => {
                return Err(stored_format_refusal(stored.as_ref()).await);
            }
            Err(_) if startup.opening_refused() => {
                return Err(format!(
                    "{}: Store format admission refused: a lease row of this store's node \
                     registry changed after the check found no other node live (a node of the \
                     older build renewed its lease or started); stop every node of the older \
                     build first, then retry; nothing was written",
                    busbar_kernel::diagnostics::FORMAT_MIGRATION_WAITING.banner()
                ));
            }
            other => other,
        };
        match advanced.map_err(|error| format!("Store format admission refused: {error:?}"))? {
            Progress::Advanced => {}
            Progress::Admitted => return Ok(startup),
            Progress::Pending => {
                if let Some(waiting) = startup.waiting_on() {
                    if waits.is_multiple_of(40) {
                        log_first_start_wait(waiting);
                    }
                    waits = waits.wrapping_add(1);
                }
                // The same Startup owns the original candidate throughout uncertainty.
                // Advancing it reconciles that candidate; it never allocates a replacement.
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            Progress::Reconcile => {
                return Err(
                    "Store admission has an unresolved original operation; serving remains closed"
                        .into(),
                );
            }
            Progress::Draining | Progress::Retired => {
                return Err("Store admission entered an invalid boot state".into());
            }
            Progress::Migrate => {
                let owner = startup
                    .migration()
                    .ok_or("Store admission lost its record-format migration owner")?;
                tracing::info!(
                    target: "busbar::migrate",
                    "converting this store's records from format {} (the whole fleet must be stopped)",
                    owner.format()
                );
                let rows = super::migrate_records::evolve(owner).await?;
                tracing::info!(
                    target: "busbar::migrate",
                    "the store's records were converted ({rows} rows); admitting"
                );
                startup
                    .migration_finished()
                    .map_err(|error| format!("Store format admission refused: {error:?}"))?;
            }
        }
    }
}

/// THE SWITCH (SW-BRICK): the pre-release custody scan (BUSBAR-9029, `refuse_leftover_custody`)
/// of a store whose records the record-format step would convert, run on the store as it is, before any step
/// opens. Only a manifest reading an older format, or a step under way that does not yet end at
/// this build's format, is scanned: a current store is scanned at OpenJournal as before, an empty
/// one holds nothing, and any other manifest is the admission's own refusal. The scan reads
/// through a read-only attachment and writes nothing; a scan that cannot complete refuses too.
/// Before it, the step is refused while another node's lease is live (freeze bar 1, BAR13); after
/// it, the node registry must read exactly as before it (LEASE). Returns the lease rows observed,
/// as exact predicates the opening carries (empty when no step is due).
///
/// # Errors
/// The manifest could not be read (or was answered under another clock authority), another
/// node's lease is live (or the node registry could not be read), the node registry changed
/// during the custody scan, or the store holds (or could not be proven free of) pre-release
/// custody: refused, nothing written.
async fn refuse_older_format_custody(
    backend: &busbar_contract::persistence::axis::OpenedBackend,
    limits: busbar_kernel::persistence::facade::Limits,
) -> Result<Vec<busbar_contract::persistence::Predicate>, String> {
    use busbar_kernel::persistence::startup::{classify, Format, RECORD_FORMAT};
    let read = backend
        .read(Arc::new(busbar_contract::persistence::Read {
            dataset: backend.info().dataset,
            addresses: vec![busbar_kernel::persistence::import_target::target::manifest_address()],
            time: None,
        }))
        .await
        .map_err(|error| {
            format!(
                "Store format admission refused: the format record could not be read \
                 ({error:?}); nothing was written"
            )
        })?;
    let busbar_contract::persistence::ReadResult::Values {
        observed_at,
        values,
    } = read
    else {
        return Err(
            "Store format admission refused: the format record read answered no values; \
             nothing was written"
                .into(),
        );
    };
    // As every other raw read (SW-BRICK CHANGE, designer 1A-switch): an answer stamped by another
    // clock authority than the store's own is not this store's answer; never classified from it.
    if observed_at.authority != backend.info().clock_authority {
        return Err(
            "Store format admission refused: the format record read answered under another \
             clock authority than the store's own; nothing was written"
                .into(),
        );
    }
    if values.len() != 1 {
        return Err(
            "Store format admission refused: the format record read answered the wrong shape; \
             nothing was written"
                .into(),
        );
    }
    let Some(manifest) = values.into_iter().next().flatten() else {
        return Ok(Vec::new());
    };
    // The admission's own rule (`Startup::supports`): the chain converts `from` all the way.
    let converts = |from: u32| {
        from < RECORD_FORMAT && (from..RECORD_FORMAT).all(busbar_migrate::records::has_step)
    };
    let older = match classify(manifest.expose(&busbar_kernel::seal::lend()), converts) {
        Format::Older(_) => true,
        Format::Migrating { to, .. } => to < RECORD_FORMAT,
        Format::Current | Format::Newer | Format::Unsupported | Format::Corrupt => false,
    };
    // FORMATS (VERSIONS-ARE-155-PLUS-ONE): 1.6.0 has no record-format step (`has_step` is false
    // for every format), so no store is older here and the checks below guard the next release's
    // first step. A store a 1.6.0 development build wrote never reaches them: admission refuses it
    // by its retired manifest namespace (`stored_format_refusal`, PRE-RELEASE).
    if !older {
        return Ok(Vec::new());
    }
    // THE SWITCH, freeze bar 1 (designer 1A-switch, SW-BRICK CHANGE): the scan below is bound to
    // the step only if no node of the build that wrote the store still runs: such a node could
    // commit custody after the scan and before the opening, which then fences it, strands its
    // custody at the new format and loses its unsaved counts. So the one-way step is refused while
    // another node's lease is live in the node registry: the ONE function the principal
    // transition's apply uses too. Nothing was written.
    let leases = busbar_kernel::governance::principal_transition::node_leases_before_admission(
        Arc::clone(backend),
        limits,
    )
    .await
    .map_err(|error| {
        format!(
            "Store format admission refused: the node registry could not be read, so no \
                 node of the older build can be proven stopped ({error}); nothing was written"
        )
    })?;
    if let Some(refusal) = leases.refusal("Store format admission") {
        return Err(format!(
            "{}: {refusal}",
            busbar_kernel::diagnostics::FORMAT_MIGRATION_WAITING.banner()
        ));
    }
    // Recovery heads count as custody only WITHOUT a ledger receipt (designer 1A-switch 16:23:
    // ACCEPTED; the receipt is put in the same commit as the ledger change). The owed note on
    // child chains: an ADOPTED chain carries the SAME operation id as the head it adopts
    // (`AdoptionProof::validate_compact`, kernel `persistence/recovery.rs`: `operation_id ==
    // child.link.operation_id`), so it has the same receipt address and is decided exactly when its
    // root is. A LINKED child (a correction handoff, `RecoveryChild`) has its OWN operation id and
    // its own head in `busbar.recover1`, which the scan judges on its own receipt, whatever its
    // root's: a child undecided under a decided root is still refused. Not covered (BAR13 ledger,
    // NOT VERIFIED): a handoff named only in a decided parent's payload whose child head was never
    // written; the scan reads keys, never head payloads.
    let scanned = with_progress(
        "scanning the store for pre-release custody before the record-format step (one pass \
         over every recovery head, settled ones included)",
        busbar_kernel::governance::persistence::custody_leftover::leftover_custody_before_admission(
            Arc::clone(backend),
            limits,
        ),
    )
    .await;
    super::boot_app::refuse_leftover_custody(scanned)
        .map_err(|refusal| format!("{refusal}; nothing was written"))?;
    // LEASE (freeze bars 1 + 3; BAR13 NEEDS, now bound): the check above is a READ, and the scan
    // between it and the opening can be long. So the registry is read again after the scan and
    // must read exactly as before it: a node that renewed, took a lease, or STARTED during the
    // scan (even on a host never seen, whose new rows no exact predicate can name in advance; even
    // one that started and stopped again) could have committed custody the scan did not see.
    // Then every lease row observed is an exact predicate of the opening itself
    // (`Startup::with_opening_predicates`): a node that writes one between this read and the
    // opening fails it, and the step is refused with nothing written.
    let again = busbar_kernel::governance::principal_transition::node_leases_before_admission(
        Arc::clone(backend),
        limits,
    )
    .await
    .map_err(|error| {
        format!(
            "Store format admission refused: the node registry could not be read again after the \
             custody scan, so no node of the older build can be proven stopped ({error}); nothing \
             was written"
        )
    })?;
    if let Some(refusal) = again.refusal("Store format admission") {
        return Err(format!(
            "{}: {refusal}",
            busbar_kernel::diagnostics::FORMAT_MIGRATION_WAITING.banner()
        ));
    }
    if !leases.same_rows(&again) {
        return Err(format!(
            "{}: Store format admission refused: this store's node registry changed during the \
             custody scan (a node of the older build renewed its lease or started); stop every \
             node of the older build first, then retry; nothing was written",
            busbar_kernel::diagnostics::FORMAT_MIGRATION_WAITING.banner()
        ));
    }
    Ok(again.observed)
}

/// `work`, with a progress line when it starts, every 10 s while it runs, and when it ends: the
/// custody scan before the record-format step is O(all recovery heads), settled ones included, so
/// a store with many heads must show it is working, not hung.
async fn with_progress<T>(what: &str, work: impl std::future::Future<Output = T>) -> T {
    let started = std::time::Instant::now();
    tracing::info!(target: "busbar::migrate", "{what}: started");
    tokio::pin!(work);
    let mut ticks = tokio::time::interval(std::time::Duration::from_secs(10));
    // The first tick completes at once: the start line above already said so.
    ticks.tick().await;
    loop {
        tokio::select! {
            done = &mut work => {
                tracing::info!(
                    target: "busbar::migrate",
                    elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "{what}: finished"
                );
                return done;
            }
            _ = ticks.tick() => {
                tracing::info!(
                    target: "busbar::migrate",
                    elapsed_s = started.elapsed().as_secs(),
                    "{what}: still running"
                );
            }
        }
    }
}

/// The wait line (FIRST-START-TAKEOVER §2.2; #319 r4 §8 for a record-format conversion): on the
/// first wait and every 10 s after.
fn log_first_start_wait(waiting: busbar_kernel::persistence::startup::Waiting) {
    let owner = busbar_kernel::persistence::startup::writer_hex(&waiting.owner);
    let since = waiting.since_change.as_secs();
    let left = waiting
        .window
        .saturating_sub(waiting.since_change)
        .as_secs();
    if waiting.migrating {
        tracing::warn!(
            diag = %busbar_kernel::diagnostics::FORMAT_MIGRATION_WAITING.banner(),
            owner = %owner,
            since_change_s = since,
            claim_in_s = left,
            "waiting on the record-format conversion of this dataset by writer {owner}: last change \
             {since} s ago, claimed in {left} s if it stays unchanged. A record-format upgrade \
             needs the whole fleet stopped (docs/migration-1.6.md)."
        );
        return;
    }
    tracing::warn!(
        diag = %busbar_kernel::diagnostics::FIRST_START_WAITING.banner(),
        owner = %owner,
        since_change_s = since,
        takeover_in_s = left,
        "waiting on first start of this dataset by writer {owner}: last change {since} s ago, \
         takeover in {left} s if it stays unchanged. Do not stop or restart this process before \
         then: a restart resets the wait (startupProbe budget: docs/operations.md \"First start \
         with several replicas\")."
    );
}

struct PluginFloorAuthority {
    owner: busbar_kernel::persistence::plugin_floor::PluginFloor,
    host: String,
    release_keys: std::sync::atomic::AtomicU64,
}

static PLUGIN_FLOOR: std::sync::OnceLock<PluginFloorAuthority> = std::sync::OnceLock::new();

pub(crate) async fn bind_plugin_floor(
    core: Arc<busbar_kernel::persistence::facade::CoreStore>,
) -> Result<(), String> {
    let owner = busbar_kernel::persistence::plugin_floor::PluginFloor::new(core.clone())?;
    // The floor is scoped to the deployment, not the host: a rollout's fresh pod name must find
    // the floor its predecessors raised, and rows must not pile up per pod name (UPG-7).
    let host = busbar_kernel::persistence::boot_identity::BootIdentity::new(core)?
        .keep_deployment_id()
        .await?;
    // Migrate-on-boot (PRD-4/ARC-5): floors an earlier 1.6 build kept under host names move into
    // the deployment slot, folding several hosts into the highest floor.
    let carried = owner.adopt_host_floors(&host).await?;
    if carried > 0 {
        tracing::info!(
            carried,
            "carried host-keyed plugin floors into the deployment floor"
        );
    }
    let release_keys = owner.release_keys_floor(&host).await?;
    PLUGIN_FLOOR
        .set(PluginFloorAuthority {
            owner,
            host,
            release_keys: std::sync::atomic::AtomicU64::new(release_keys),
        })
        .map_err(|_| "the plugin floor Store is already bound".to_string())
}

async fn hold_plugin_floor(rows: &dyn PluginRows, plugins: &PluginsCfg) -> Result<(), String> {
    if let Some(authority) = PLUGIN_FLOOR.get() {
        super::durability::hold_plugin_floor(
            &authority.owner,
            &authority.host,
            rows,
            &plugins.first_party_floors,
        )
        .await?;
        let floor = authority.owner.release_keys_floor(&authority.host).await?;
        authority
            .release_keys
            .fetch_max(floor, std::sync::atomic::Ordering::AcqRel);
        // Each native image receives an exact archive-bound admission observation.
        // The synchronous dlopen guard checks this proof; it performs no Store I/O.
        if let Some(registry) = super::loader::rows::registry_of(rows) {
            let mut prepared = Vec::with_capacity(registry.loadable().len());
            let shared_plugins = std::cell::OnceCell::new();
            for image in registry.loadable() {
                let row = PluginRows::resolve(registry, &image.manifest.name)
                    .ok_or("admitted native image lost its registry row")?;
                let archive = image
                    .archive_sha256
                    .clone()
                    .ok_or("native image lacks archive digest")?;
                let proof = super::durability::prepare_plugin_floor_candidate(
                    &authority.owner,
                    &authority.host,
                    &row,
                    image.release_keys_version(),
                    &plugins.first_party_floors,
                    &archive,
                )
                .await?;
                prepared.push(NativeImage {
                    bytes: Arc::downgrade(&image.lib_bytes),
                    row,
                    archive,
                    release_keys_version: image.release_keys_version(),
                    plugins: Arc::clone(shared_plugins.get_or_init(|| Arc::new(plugins.clone()))),
                    floor: Some(Arc::new(proof)),
                });
            }
            let mut images = NATIVE_IMAGES.lock().unwrap_or_else(|p| p.into_inner());
            for image in prepared {
                images.retain(|old| !old.bytes.ptr_eq(&image.bytes));
                images.push(image);
            }
        }
    }
    Ok(())
}

pub(crate) async fn admit_recovered_plugins(plugins: &PluginsCfg) -> Result<(), String> {
    if let Some(registry) = REGISTRY.get() {
        hold_plugin_floor(registry, plugins).await?;
    }
    Ok(())
}

fn registry_with_floor(
    plugins: Option<&PluginsCfg>,
    _check_floor: bool,
    note: &mut dyn FnMut(Note<'_>),
) -> Result<PluginRegistry, String> {
    let scan = match plugins {
        None => None,
        Some(p) => Some(Scan {
            policy: trust_policy(p, busbar_contract::release::RELEASE)
                .map_err(|e| format!("plugins.trust is invalid: {e}"))?,

            data_dir: None,
            dir: p.enabled.then_some(std::path::Path::new(&p.dir)),
        }),
    };
    let registry = super::loader::boot::registry(Build { scan }, note)?;
    if let Some(plugins) = plugins {
        remember_native_images(&registry, plugins);
    }

    Ok(registry)
}

pub(crate) fn registry_rows(
    i: RegistryIn<'_>,
    note: &mut dyn FnMut(BuildNote<'_>),
) -> Result<Arc<dyn PluginRows>, String> {
    let registry = registry_with_floor(i.plugins, !i.inventory_only, &mut |n| match n {
        Note::FloorUnreadable(detail) => note(BuildNote::FloorUnreadable(detail)),
        Note::Off => note(BuildNote::Off),
        // No linked row is copied by a dropped-in image: the old interface's linked rows are gone.
        Note::Scanned(scanned) => {
            note(BuildNote::Scanned {
                rows: scanned,
                copies: &[],
            });
        }
        Note::FloorUnwritable(e) => note(BuildNote::FloorUnwritable(e)),
    })?;
    Ok(Arc::new(registry))
}

pub fn trust_policy(
    cfg: &PluginsCfg,
    binary_version: &str,
) -> Result<super::loader::sign::TrustPolicy, String> {
    let mut policy =
        super::loader::sign::TrustPolicy::from_config(super::loader::sign::TrustInput {
            publishers: &cfg.publisher_keys(),
            allow_untrusted: cfg.trust.allow_untrusted,
            min_versions: &cfg.min_versions,
            first_party_floors: &cfg.first_party_floors,
            binary_version,
        })?;
    if let Some(authority) = PLUGIN_FLOOR.get() {
        policy.release_keys_floor = authority
            .release_keys
            .load(std::sync::atomic::Ordering::Acquire);
    }
    #[cfg(feature = "test-harness")]
    if let Some(key) =
        harness_first_party_key(std::env::var(HARNESS_FIRST_PARTY_KEY_ENV).ok().as_deref())?
    {
        policy.first_party_key = Some(key);
        policy.first_party_keys = vec![super::loader::sign::FirstPartyKey::unnamed(key)];
    }
    Ok(policy)
}

#[cfg(feature = "test-harness")]
pub const HARNESS_FIRST_PARTY_KEY_ENV: &str = "BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY";

#[cfg(feature = "test-harness")]
pub(crate) fn harness_first_party_key(
    raw: Option<&str>,
) -> Result<Option<super::loader::sign::VerifyingKey>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(hex_key) => super::loader::sign::public_key_from_hex(hex_key)
            .map(Some)
            .map_err(|e| format!("{HARNESS_FIRST_PARTY_KEY_ENV} is not a usable key: {e}")),
    }
}

pub(crate) fn plugins_fetch(
    dir: &std::path::Path,
    targets: &[FetchTarget],
    fatal_on_miss: bool,
    blocked: &[String],
) -> Result<Vec<Fetched>, Vec<String>> {
    let download = super::plugin_fetch::downloader(blocked);
    let specs: Vec<super::loader::FetchSpec> = targets
        .iter()
        .map(|t| super::loader::FetchSpec {
            url: t.url.clone(),
            sha256: t.sha256.clone(),
            filename: t.filename.clone(),
        })
        .collect();
    let outcomes = super::loader::fetch_plugins(dir, &specs, fatal_on_miss, &download)?;
    Ok(outcomes
        .into_iter()
        .map(|o| match o {
            super::loader::FetchOutcome::Cached { filename } => Fetched::Cached { filename },
            super::loader::FetchOutcome::Fetched { filename } => Fetched::Fetched { filename },
            super::loader::FetchOutcome::Warned { url, error } => Fetched::Warned { url, error },
        })
        .collect())
}

pub fn document(path: &std::path::Path) -> Option<Document> {
    let raw = std::fs::read_to_string(path).ok()?;
    let text = busbar_kernel::config::interpolate_env_with(
        &raw,
        busbar_kernel::config::EnvSubst::Lenient,
        &mut Vec::new(),
    )
    .ok()?;
    Document::parse(text).ok()
}

pub fn discover(registry: &PluginRegistry) -> Result<Vec<Candidate>, String> {
    discovered(registry, |_| true)
}

/// The dropped-in candidates whose declared inbound needs the listener plan reads. No linked row
/// is a door any more: every linked plugin is a MIN-3 image.
pub(crate) fn listener_candidates() -> Result<Vec<Candidate>, String> {
    dropped_registry()
        .map(discover)
        .transpose()
        .map(Option::unwrap_or_default)
}

/// A declared inbound need and the physical listener on which it is served.
#[derive(Debug, Clone, PartialEq)]
pub struct ListenerNeed {
    /// The selected instance name; planes use their canonical door name.
    pub instance: String,
    /// The canonical declaring module, retained for boot-dispatch provenance.
    pub module: String,
    /// The declaring kind.
    pub kind: KindCode,
    /// The index in the Statement's needs.
    pub need: u32,
    /// The selected framing scheme.
    pub transport: String,
    /// The declared default authentication style, used only without an operator chain.
    pub auth: String,
    /// The physical bind's setting name.
    pub at: String,
}

/// Physical binds and the declarations assigned to them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ListenerNeeds {
    /// An operator supplied the root data bind or its TLS policy.
    pub root_required: bool,
    /// Root binds followed by additional plugin binds.
    pub binds: Vec<InboundBind>,
    /// Assignments, including needs sharing the root data bind.
    pub needs: Vec<ListenerNeed>,
}

pub fn configured_listener_needs(
    cfg: &busbar_kernel::config::RootCfg,
    sections: &std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
) -> Result<ListenerNeeds, String> {
    let mut listeners = listener_projection(
        listener_candidates()?,
        &cfg.hooks,
        &cfg.export_defs,
        sections,
        configured_root_binds(cfg)?,
    )?;
    listeners.root_required = cfg.listen_explicit
        || cfg.listen != busbar_kernel::config::DEFAULT_LISTEN_ADDR
        || cfg.tls.is_some();
    Ok(listeners)
}

pub(crate) fn configured_root_binds(
    cfg: &busbar_kernel::config::RootCfg,
) -> Result<Vec<InboundBind>, String> {
    let authoring_seal = busbar_kernel::seal::acquire();
    let doc = serde_json::json!({"tls": serde_json::to_value(cfg.tls.as_ref().map(|tls| tls.authoring(&authoring_seal))).map_err(|e| e.to_string())?,
        "admin_tls": serde_json::to_value(cfg.admin_tls.as_ref().map(|tls| tls.authoring(&authoring_seal))).map_err(|e| e.to_string())?});
    let binds = root_binds(
        &doc,
        &RootListens {
            listen: &cfg.listen,
            admin_listen: &cfg.admin_listen,
        },
    )?;
    for (setting, addr) in [("listen", &cfg.listen), ("admin_listen", &cfg.admin_listen)] {
        if !binds.iter().any(|bind| bind.at == setting) {
            return Err(format!(
                "cannot bind listen address '{addr}': it resolves to no socket address"
            ));
        }
    }
    Ok(binds)
}

fn listener_projection(
    candidates: Vec<Candidate>,
    hooks: &std::collections::HashMap<String, busbar_kernel::config::HookCfg>,
    exports: &busbar_kernel::config::ExportDefs,
    sections: &std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
    root: Vec<InboundBind>,
) -> Result<ListenerNeeds, String> {
    let mut uses = Uses::default();
    uses.roots.extend(sections.keys().map(|s| (*s).to_string()));
    uses.modules.extend(
        hooks
            .iter()
            .map(|(name, hook)| (KindCode::Hook, name.clone(), hook.plugin.clone())),
    );
    uses.modules.extend(
        exports
            .iter()
            .map(|(name, export)| (KindCode::Export, name.clone(), export.module.clone())),
    );
    let selected = select(&uses, &candidates);
    listener_needs_from(
        &candidates,
        &selected,
        root,
        false,
        |candidate, instance| {
            let (settings, base) = match candidate.kind {
                KindCode::Plane => {
                    let settings = sections
                        .get(instance)
                        .map(|source| {
                            busbar_contract::yaml::from_value(source.clone())
                                .map_err(|_| format!("{instance}: settings must be an object"))
                        })
                        .transpose()?
                        .unwrap_or_default();
                    (settings, instance.to_owned())
                }
                KindCode::Hook => (
                    hooks
                        .get(instance)
                        .map(|hook| hook.settings.clone())
                        .unwrap_or_default(),
                    format!("hooks.{instance}.settings"),
                ),
                KindCode::Export => (
                    exports
                        .get(instance)
                        .map(|export| export.settings.clone())
                        .unwrap_or_default(),
                    format!("export.{instance}.settings"),
                ),
                _ => return Err(format!("{instance}: unsupported inbound kind")),
            };
            Ok((settings, base))
        },
    )
}

pub(crate) fn listener_needs(
    doc: &serde_json::Value,
    candidates: &[Candidate],
    selected: &[Selected],
    root: Vec<InboundBind>,
) -> Result<ListenerNeeds, String> {
    listener_needs_from(
        candidates,
        selected,
        root,
        doc.get("listen").is_some() || doc.get("tls").is_some_and(|v| !v.is_null()),
        |candidate, instance| {
            Ok(listener_settings(doc, candidate.kind, instance)?
                .unwrap_or_else(|| (Default::default(), instance.to_owned())))
        },
    )
}

fn listener_needs_from(
    candidates: &[Candidate],
    selected: &[Selected],
    root: Vec<InboundBind>,
    root_required: bool,
    mut settings: impl FnMut(
        &Candidate,
        &str,
    )
        -> Result<(busbar_contract::plugin_settings::Settings, String), String>,
) -> Result<ListenerNeeds, String> {
    use busbar_contract::conn::codes::DIRECTION_INBOUND;
    let seal = busbar_kernel::seal::acquire();
    let mut binds = root;
    let mut shared = Vec::new();
    for selection in selected {
        let candidate = candidates
            .get(selection.candidate)
            .ok_or_else(|| format!("{}: no such candidate", selection.instance))?;
        if candidate.kind == KindCode::Plane
            && !candidate
                .needs
                .iter()
                .any(|need| need.direction == DIRECTION_INBOUND && need.target_from == "ingress")
        {
            let (settings, base) = settings(candidate, &selection.instance)?;
            if settings.key_names().iter().any(|key| key == "ingress") {
                return Err(format!(
                    "{base}.ingress: names a listener that never opens; plane `{}` declares no \
                     inbound listener on `ingress`. Remove the block, or serve it on the root \
                     `listen` address",
                    candidate.name
                ));
            }
        }
        if !candidate
            .needs
            .iter()
            .any(|need| need.direction == DIRECTION_INBOUND)
        {
            continue;
        }
        if !matches!(
            candidate.kind,
            KindCode::Plane | KindCode::Hook | KindCode::Export
        ) {
            return Err(format!(
                "{}: {:?} inbound needs have no SERVE consumer",
                selection.instance, candidate.kind
            ));
        }
        let (settings, base) = settings(candidate, &selection.instance)?;
        let claims = busbar_contract::conn::inbound::admit(&seal, &settings, &candidate.needs)
            .map_err(|why| format!("{base}.{why}"))?;
        for claim in claims {
            let declared = &candidate.needs[claim.need as usize];
            let instance = if candidate.kind == KindCode::Plane {
                &candidate.name
            } else {
                &selection.instance
            };
            let at = if let Some(binding) = claim.binding {
                let bind = InboundBind {
                    owner: BindOwner::Need {
                        instance: instance.clone(),
                        kind: candidate.kind,
                        need: claim.need,
                    },
                    transport: declared.transport.clone(),
                    at: format!("{base}.{}", claim.path),
                    listen: binding.listen,
                    tls: binding.tls,
                    max_conns: binding.max_conns,
                };
                let collision = binds.iter().find(|old| {
                    bind.listen.port() != 0
                        && old.listen.port() == bind.listen.port()
                        && (old.listen.ip() == bind.listen.ip()
                            || old.listen.ip().is_unspecified()
                            || bind.listen.ip().is_unspecified())
                });
                if let Some(old) = collision {
                    if old.at == "admin_listen"
                        || old.listen != bind.listen
                        || (old.owner != BindOwner::Root || binding.tls_explicit)
                            && old.tls != bind.tls
                        || (old.owner != BindOwner::Root || binding.max_conns_explicit)
                            && old.max_conns != bind.max_conns
                    {
                        return Err(format!(
                            "{}: inbound declaration is incompatible with physical listener {}; configure a different listen address or matching TLS and connection limits",
                            bind.at, old.at
                        ));
                    }
                    old.at.clone()
                } else {
                    let at = bind.at.clone();
                    binds.push(bind);
                    at
                }
            } else {
                let inherits = declared.target_from == "listen"
                    || candidate.kind == KindCode::Plane && declared.target_from == "ingress";
                if !inherits {
                    return Err(format!(
                        "{base}.{}: not set; an inbound listener needs `listen`",
                        claim.path
                    ));
                }
                binds
                    .iter()
                    .find(|bind| bind.owner == BindOwner::Root && bind.at == "listen")
                    .ok_or_else(|| {
                        format!(
                            "{}: inbound need {} names an unavailable root listen bind",
                            selection.instance, claim.need
                        )
                    })?
                    .at
                    .clone()
            };
            shared.push(ListenerNeed {
                module: candidate.name.clone(),
                instance: instance.clone(),
                kind: candidate.kind,
                need: claim.need,
                transport: declared.transport.clone(),
                auth: declared.auth.clone(),
                at,
            });
        }
    }
    Ok(ListenerNeeds {
        root_required,
        binds,
        needs: shared,
    })
}

fn discovered(
    registry: &PluginRegistry,
    keep: impl Fn(&str) -> bool,
) -> Result<Vec<Candidate>, String> {
    let mut out = Vec::new();
    for row in registry
        .loadable()
        .iter()
        .filter(|r| keep(&r.manifest.kind))
    {
        out.extend(row.candidate()?);
    }
    Ok(out)
}

pub struct Stages {
    pub candidates: Vec<Candidate>,

    pub selected: Vec<Selected>,

    pub inbound: Vec<InboundBind>,
}

impl Stages {
    pub fn lines(&self) -> Vec<String> {
        self.candidates
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let used: Vec<&str> = self
                    .selected
                    .iter()
                    .filter(|s| s.candidate == i)
                    .map(|s| s.instance.as_str())
                    .collect();
                let status = if used.is_empty() {
                    "not used by this config".to_string()
                } else {
                    format!("selected as {}", used.join(", "))
                };
                format!("    plugin: {} ({}) — {status}", c.name, kind_word(c.kind))
            })
            .chain(
                self.inbound
                    .iter()
                    .filter(|b| b.owner != BindOwner::Root)
                    .map(|b| {
                        let tls = if b.tls.is_some() { "tls" } else { "clear" };
                        format!(
                            "    listens: {} on {} over {} ({tls}, at most {} connections)",
                            b.at, b.listen, b.transport, b.max_conns
                        )
                    }),
            )
            .collect()
    }
}

fn kind_word(k: KindCode) -> String {
    format!("{k:?}").to_ascii_lowercase()
}

pub fn validate(
    path: &std::path::Path,
    registry: &PluginRegistry,
    root: &RootListens<'_>,
    root_required: bool,
) -> Result<Stages, String> {
    let doc = document(path)
        .map(|d| d.value().clone())
        .unwrap_or_default();
    let root_required = root_required
        || doc.get("listen").is_some()
        || doc.get("tls").is_some_and(|v| !v.is_null())
        || root.listen != busbar_kernel::config::DEFAULT_LISTEN_ADDR;
    let binds = root_binds(&doc, root)?;
    for (slot, address) in [("listen", root.listen), ("admin_listen", root.admin_listen)] {
        if !binds.iter().any(|bind| bind.at == slot) {
            return Err(format!(
                "cannot bind listen address '{address}': it resolves to no socket address"
            ));
        }
    }
    let mut stages = stages(&doc, discover(registry)?, binds)?;
    // Validation calls no lifecycle OPEN: the data listener is kept when the configuration states
    // it or a selected plugin needs an inbound connection.
    let data_required = stages.selected.iter().any(|selection| {
        stages.candidates[selection.candidate]
            .needs
            .iter()
            .any(|need| need.direction == busbar_contract::conn::codes::DIRECTION_INBOUND)
    });
    if !root_required && !data_required {
        stages.inbound.retain(|bind| bind.at != "listen");
    }
    Ok(stages)
}

/// The addresses the host's own listeners take, as the resolved configuration states them.
#[derive(Debug, Clone, Copy)]
pub struct RootListens<'a> {
    /// The data door (`listen`).
    pub listen: &'a str,
    /// The admin surface (`admin_listen`).
    pub admin_listen: &'a str,
}

pub(crate) fn root_binds(
    doc: &serde_json::Value,
    root: &RootListens<'_>,
) -> Result<Vec<InboundBind>, String> {
    [
        ("listen", root.listen, "tls"),
        ("admin_listen", root.admin_listen, "admin_tls"),
    ]
    .into_iter()
    .map(|(setting, addr, tls)| {
        Ok(InboundBind {
            owner: BindOwner::Root,
            transport: String::new(),
            at: setting.to_string(),
            listen: addr
                .parse()
                .ok()
                .or_else(|| std::net::ToSocketAddrs::to_socket_addrs(addr).ok()?.next())
                .ok_or_else(|| {
                    format!("cannot bind listen address '{addr}': it resolves to no socket address")
                })?,
            tls: doc
                .get(tls)
                .filter(|v| !v.is_null())
                .map(serde::Deserialize::deserialize)
                .transpose()
                .map_err(|_| format!("{tls}: invalid TLS configuration"))?,
            max_conns: u64::MAX,
        })
    })
    .collect()
}

pub fn stages(
    doc: &serde_json::Value,
    candidates: Vec<Candidate>,
    root: Vec<InboundBind>,
) -> Result<Stages, String> {
    let uses = Uses::of(doc);
    let selected = select(&uses, &candidates);
    let inbound = listener_needs(doc, &candidates, &selected, root)?.binds;
    Ok(Stages {
        candidates,
        selected,
        inbound,
    })
}

/// Process start, stage 1 (SECRET-SHORTHAND-BOOT §3.6): the configured `plugins:` block, and
/// `plugins.dir` scanned and judged by the same function phase 1 uses for every read. Pure: it sets
/// no global, fetches nothing, admits nothing and reads no plane list.
pub(crate) struct StartScan {
    /// The configured block, when it is present and enabled.
    plugins: Option<PluginsCfg>,
    /// The scan of `plugins.dir` and its judgement (`None`: nothing to scan).
    scanned: Result<Option<Judged>, String>,
}

/// One scan of `plugins.dir` and the secret modules it admits, judged with the linked rows.
pub(crate) struct Judged {
    registry: PluginRegistry,
    sugars: busbar_contract::secret_ref::Sugars,
}

/// Publish the startup images and judge the captured registry using their secret words.
pub(crate) fn start_scan() -> (StartScan, Option<String>) {
    let plugins = configured_block();
    let published = images::publish_start(plugins.as_ref());
    judge_start(plugins, published)
}

fn judge_start(
    plugins: Option<PluginsCfg>,
    published: Result<PluginRegistry, String>,
) -> (StartScan, Option<String>) {
    let (registry, refusal) = match published {
        Ok(registry) => (Ok(plugins.as_ref().map(|_| registry)), None),
        Err(refusal) => (
            plugins.as_ref().map(scanned_registry).transpose(),
            Some(refusal),
        ),
    };
    let scanned = registry.map(|registry| {
        registry.map(|registry| Judged {
            registry,
            sugars: crate::root::native_secrets::NATIVE.sugars(),
        })
    });
    (StartScan { plugins, scanned }, refusal)
}

/// Stage 2: the start installation, every duty the start scan had except one: it admits no
/// dropped-in secret module onto the live axis (a read takes its grammar from phase 1; bootstrap
/// admission puts the set on the axis). `prepare_refused` is the start-stage image prepare's refusal: when
/// the scan itself did not refuse, it is the start refusal, so nothing is admitted and every reader answers it.
pub(crate) fn install_start(
    scan: StartScan,
    prepare_refused: Option<String>,
) -> Option<&'static crate::root::loader::PluginRegistry> {
    let StartScan { plugins, scanned } = scan;
    if let Some(plugins) = &plugins {
        plugins.warn_invalid_floors();
    }
    let judged = scanned.unwrap_or_else(|refusal| {
        let _ = START_REFUSAL.set(refusal);
        None
    });
    let judged = match prepare_refused {
        Some(refusal) => {
            let _ = START_REFUSAL.set(refusal);
            None
        }
        None => judged,
    };
    let (registry, sugars) = match judged {
        Some(Judged { registry, sugars }) => {
            let _ = START_SKIPS.set(skip_lines(registry.skipped()));
            if let Some(plugins) = plugins {
                remember_native_images(&registry, &plugins);
                let _ = BASE_BOOTSTRAP_PLUGINS.set(plugins);
            }
            (Some(registry), Some(sugars))
        }
        None => (None, None),
    };
    let grammar = match (START_REFUSAL.get(), sugars) {
        (Some(refusal), _) => Err(busbar_kernel::config::GrammarRefusal(refusal.clone())),
        (None, Some(sugars)) => Ok(busbar_kernel::config::Grammar::new(
            sugars,
            registry.as_ref().map(owners_of).unwrap_or_default(),
            START_SKIPS.get().cloned().unwrap_or_default(),
        )),
        (None, None) => Ok(linked_grammar()),
    };
    let _ = START_JUDGED.set(StartJudged { grammar });
    let registry = registry?;
    Some(REGISTRY.get_or_init(|| registry))
}

/// Stage 3, after `install_planes`: publish the start grammar ([`start_grammar`]). Every CLI reader
/// and the boot reader run after it.
pub(crate) fn bind_start_grammar() {
    if let Some(judged) = START_JUDGED.get() {
        // The plane list is installed now: the start grammar's sections and styles are what this
        // process registered, judged by the same rule every later read is (§3.6).
        let empty;
        let registry = match REGISTRY.get() {
            Some(registry) => registry,
            None => {
                empty = crate::root::loader::PluginRegistry::empty();
                &empty
            }
        };
        let grammar = judged
            .grammar
            .clone()
            .map(|grammar| grammar.with_items(classify(registry, BASE_BOOTSTRAP_PLUGINS.get())));
        let _ = START.set(grammar);
    }
}

/// What start judged: the secret modules its scan found (for `--validate`'s read-scoped view) and
/// the grammar stage 3 publishes.
struct StartJudged {
    grammar: Result<busbar_kernel::config::Grammar, busbar_kernel::config::GrammarRefusal>,
}

static START_JUDGED: std::sync::OnceLock<StartJudged> = std::sync::OnceLock::new();

static START: std::sync::OnceLock<
    Result<busbar_kernel::config::Grammar, busbar_kernel::config::GrammarRefusal>,
> = std::sync::OnceLock::new();

/// The start grammar: the words the configured `plugins:` block admits, as process start judged
/// them, or why start judged nothing (the reader prints it with its own code).
pub(crate) fn start_grammar() -> Result<&'static busbar_kernel::config::Grammar, String> {
    match START.get() {
        Some(Ok(grammar)) => Ok(grammar),
        Some(Err(refusal)) => Err(start_refusal().unwrap_or_else(|| refusal.0.clone())),
        None => Err("the start grammar is not bound yet (process start stage 3)".to_owned()),
    }
}

/// Phase 1 for one read ([`busbar_kernel::config::grammar::grammar_for`], installed as
/// `RootInstall.grammar`): the registry build's own scan and judgement of the read's directory
/// under the read's policy (its `plugins:` block with the read's pins), with the same linked rows
/// the build links. Pure: no dlopen, no high-water write, no axis mutation, no fetch.
pub(crate) fn phase_one(
    process: &busbar_plugin_loader::process::ProcessResources,
    input: &busbar_kernel::config::grammar::PhaseOneIn<'_>,
) -> Result<busbar_kernel::config::Grammar, busbar_kernel::config::GrammarRefusal> {
    images::prepare(process, input).map(|prepared| prepared.grammar)
}

/// The registry build's scan, alone: no data dir (the high-water marks are neither read nor
/// written), no native-image record, no admission.
///
/// Pin first (docs/plugins.md, "Bootstrap artifacts need an operator archive pin"): every archive
/// in the directory that `plugins.fetch` pins is compared with its pin, by the `plugins.fetch`
/// check itself, before the scan reads it. An archive whose bytes are not the pinned ones refuses
/// the scan there: its signature is never checked, and nothing of it is described, probed,
/// opened or listed as admitted. Order per archive: pin, then signature, then load. Nothing is
/// fetched or written here.
fn scanned_registry(plugins: &PluginsCfg) -> Result<PluginRegistry, String> {
    let policy = trust_policy(plugins, busbar_contract::release::RELEASE)
        .map_err(|e| format!("plugins.trust is invalid: {e}"))?;
    let dir = plugins
        .enabled
        .then_some(std::path::Path::new(&plugins.dir));
    let mut pinned = Vec::new();
    if let Some(dir) = dir {
        let mut refused = Vec::new();
        let targets = plugins
            .fetch_targets()
            .map_err(|e| format!("plugins.fetch is invalid: {e}"))?;
        for target in targets {
            if target.sha256.is_none() || !dir.join(&target.filename).is_file() {
                continue;
            }
            let file = target.filename.escape_debug().to_string();
            let spec = super::loader::FetchSpec {
                url: target.url,
                sha256: target.sha256,
                filename: target.filename,
            };
            // The pinned branch answers from the installed bytes alone when they match the pin;
            // only a mismatch reaches the download, which the scan never makes.
            let not_fetched = |_: &str| -> Result<Vec<u8>, String> {
                Err(
                    "the installed archive is not the one its sha256 pin names, and the scan \
                     fetches nothing: remove it so plugins.fetch downloads the pinned archive, \
                     or install the intended signed archive and update its sha256 pin together"
                        .to_owned(),
                )
            };
            match super::loader::fetch_plugins(dir, std::slice::from_ref(&spec), true, &not_fetched)
            {
                Ok(_) => pinned.push(spec.filename),
                Err(errors) => refused.extend(
                    errors
                        .into_iter()
                        .map(|error| format!("\"{file}\": {error}")),
                ),
            }
        }
        if !refused.is_empty() {
            return Err(format!(
                "plugins.fetch failed before plugins.dir was scanned: an archive is not the one \
                 its sha256 pin names, so it is refused before its signature is checked and \
                 nothing of it is read further:\n  - {}",
                refused.join("\n  - ")
            ));
        }
    }
    let registry = super::loader::boot::registry(
        Build {
            scan: Some(Scan {
                policy,
                data_dir: None,
                dir,
            }),
        },
        &mut |_| {},
    )?;
    // The scan keeps each archive's own bytes: a pinned file replaced between its pin check and
    // the scan is refused by the digest of the bytes the scan retained.
    for row in registry
        .loadable()
        .iter()
        .filter(|row| pinned.contains(&row.file))
    {
        busbar_kernel::appbuild::validate_bootstrap_archive(
            &row.manifest.name,
            &row.file,
            row.archive_sha256.as_deref(),
            plugins,
        )
        .map_err(|refusal| {
            format!(
                "plugins.fetch failed after plugins.dir was scanned: \"{}\" changed after its \
                 sha256 pin was checked, so it is refused: {refusal}",
                row.file.escape_debug()
            )
        })?;
    }
    Ok(registry)
}

/// Test fixtures that read a document outside any read path: the words the live secret axis
/// declares (the linked rows, plus whatever a test admitted), passed explicitly.
#[cfg(test)]
pub(crate) fn axis_test_grammar() -> busbar_kernel::config::Grammar {
    crate::root::min3_boot::fixture::grammar(&PluginsCfg {
        enabled: false,
        ..Default::default()
    })
    .expect("the actual linked images describe the fixture grammar")
}

/// The grammar of a read that loads no plugin: the linked secret rows' words alone.
pub(crate) fn linked_grammar() -> busbar_kernel::config::Grammar {
    let sugars = crate::root::native_secrets::NATIVE.sugars();
    busbar_kernel::config::Grammar::new(sugars, std::collections::BTreeMap::new(), Vec::new())
}

/// Every admitted module of `registry` by name: its version, where it comes from and its trust.
fn owners_of(
    registry: &PluginRegistry,
) -> std::collections::BTreeMap<String, busbar_kernel::config::grammar::Owner> {
    registry
        .loadable()
        .iter()
        .map(|row| {
            let trust = match &row.verdict {
                super::loader::sign::Verdict::Trusted {
                    first_party: true, ..
                } => "first-party",
                super::loader::sign::Verdict::Trusted { .. } => "third-party",
                super::loader::sign::Verdict::Allowed { .. } => "allowed by opt-in",
            };
            (
                row.manifest.name.clone(),
                busbar_kernel::config::grammar::Owner {
                    version: row.manifest.version.clone(),
                    origin: row.file.clone(),
                    trust: trust.to_owned(),
                },
            )
        })
        .collect()
}

/// Why a read does not admit the dropped-in file `file` a running module came from: the scan's own
/// fixed reason class when it skipped the file, else that the file is gone or the scan is off.
fn not_admitted(registry: &PluginRegistry, plugins: Option<&PluginsCfg>, file: &str) -> String {
    if plugins.is_some_and(|p| !p.enabled) {
        return "plugins.enabled is false".to_owned();
    }
    registry
        .skipped()
        .iter()
        .find(|skipped| skipped.file == file)
        .and_then(crate::root::loader::SkippedPlugin::skip_line)
        .unwrap_or_else(|| format!("\"{}\" is no longer in plugins.dir", file.escape_debug()))
}

/// What this process registered at start (SECRET-SHORTHAND-BOOT §3.6): its plane images (name and
/// the dropped-in file, `None` for a linked one), and the start registry the dropped-in images are
/// read from.
pub(crate) struct Registered<'a> {
    pub(crate) planes: Vec<(String, Option<String>)>,
    pub(crate) start: Option<&'a PluginRegistry>,
}

/// This process's start registration, once process start admitted its registry.
fn registered() -> Option<Registered<'static>> {
    let start = REGISTRY.get()?;
    let planes = start
        .loadable()
        .iter()
        .filter(|row| row.manifest.kind == "plane")
        .map(|row| (row.manifest.name.clone(), Some(row.file.clone())))
        .collect();
    Some(Registered {
        planes,
        start: Some(start),
    })
}

/// The process-lifetime items of one read (SECRET-SHORTHAND-BOOT §3.6): every plane section and
/// outbound auth style, judged by `registry` (the read's scan, or the registry a build admits)
/// against what this process registered at start. Before process start registered its planes
/// there is nothing to judge against, and no item is listed.
fn classify(
    registry: &PluginRegistry,
    plugins: Option<&PluginsCfg>,
) -> Vec<busbar_kernel::config::grammar::Item> {
    registered().map_or_else(Vec::new, |registered| {
        classify_against(&registered, registry, plugins)
    })
}

/// [`classify`] against an explicit start registration. A linked module always counts. A
/// dropped-in one counts when `registry` admits the same image, counts under the running image when
/// its file was replaced in place (restart-to-apply), and is refused when used if `registry` no
/// longer admits it, or if start did not register it.
pub(crate) fn classify_against(
    registered: &Registered<'_>,
    registry: &PluginRegistry,
    plugins: Option<&PluginsCfg>,
) -> Vec<busbar_kernel::config::grammar::Item> {
    use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
    let judged = |kind: &str, name: &str, file: &str| -> (String, Standing) {
        let running = registered
            .start
            .and_then(|start| start.dropped_image(kind, name))
            .unwrap_or_default();
        let standing = match registry.dropped_image(kind, name) {
            Some(now) if now == running => Standing::Counts,
            Some(_) => Standing::Replaced,
            None => Standing::NotAdmitted(not_admitted(registry, plugins, file)),
        };
        (running, standing)
    };
    let mut items = Vec::with_capacity(registered.planes.len());
    for (name, file) in &registered.planes {
        let (image, standing) = match file {
            None => ("linked".to_owned(), Standing::Counts),
            Some(file) => judged("plane", name, file),
        };
        // The instance name this plane was bound under at its admission: the running registry's
        // recorded manifest alias, else its identity (r34 section 12.23 rule 1). It is never
        // guessed: a plane the running registry does not record is judged NotAdmitted, naming the
        // missing field.
        let recorded = registered.start.and_then(|start| {
            start
                .loadable()
                .iter()
                .find(|row| row.manifest.kind == "plane" && row.is_module(name))
                .map(|row| match row.manifest.alias.as_str() {
                    "" => name.clone(),
                    alias => alias.to_owned(),
                })
        });
        let (instance, standing) = match recorded {
            Some(instance) => (instance, standing),
            None => (
                name.clone(),
                Standing::NotAdmitted(format!(
                    "the running registry records no instance name (manifest `alias`) for plane `{name}`"
                )),
            ),
        };
        items.push(Item {
            kind: ItemKind::Section,
            name: instance,
            module: name.clone(),
            image,
            standing,
        });
    }
    for row in registry.loadable().iter().filter(|row| {
        row.manifest.kind == "plane"
            && !registered
                .planes
                .iter()
                .any(|(name, _)| row.is_module(name))
    }) {
        // Every admitted plane image this process did not register at start is judged, whatever
        // names it: a MIN-3 image is named by its stamp and carries no door Statement, so gating on
        // a Statement would let a first section of a dropped-in native plane escape the restart
        // refusal.
        let image = row.archive_sha256.clone().unwrap_or_default();
        let instance = match row.manifest.alias.as_str() {
            "" => row.manifest.name.clone(),
            alias => alias.to_owned(),
        };
        items.push(Item {
            kind: ItemKind::Section,
            name: instance,
            module: row.manifest.name.clone(),
            image,
            standing: Standing::Unregistered,
        });
    }
    items
}

/// The grammar of a registry a build admits (`RootInstall.admitted_grammar`): the same judgement
/// phase 1 makes, over the registry admission put on the axis, so the grammar pin (BUSBAR-3170)
/// compares like with like. `None`: the rows are not a registry this root built.
pub(crate) fn admitted_grammar(
    rows: &dyn PluginRows,
) -> Result<Option<busbar_kernel::config::Grammar>, busbar_kernel::config::GrammarRefusal> {
    let Some(registry) = super::loader::rows::registry_of(rows) else {
        return Ok(None);
    };
    let sugars = crate::root::native_secrets::NATIVE.sugars();
    // The shorthand resolves through the native source that declares it: without the sources the published
    // sugar names nothing, and `{ env: .. }` was refused (BUSBAR-3121) on every default install.
    Ok(Some(
        busbar_kernel::config::Grammar::new(sugars, owners_of(registry), Vec::new())
            .with_secret_sources(crate::root::native_secrets::NATIVE.sources())
            .with_items(classify(registry, None)),
    ))
}

pub(crate) static REGISTRY: std::sync::OnceLock<crate::root::loader::PluginRegistry> =
    std::sync::OnceLock::new();

static BASE_BOOTSTRAP_PLUGINS: std::sync::OnceLock<PluginsCfg> = std::sync::OnceLock::new();

pub(crate) fn dropped_registry() -> Option<&'static crate::root::loader::PluginRegistry> {
    REGISTRY.get()
}

/// Why process start's scan of `plugins.dir` admitted nothing. Process start never refuses on it
/// (actions that read no configuration run as before); every reader that reads configuration
/// refuses with it before its parse, so no read judges a document against the linked rows alone.
static START_REFUSAL: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// One line per `kind: secret | plane | auth` file the start scan did not admit, capped: a read
/// that refuses appends them, so a skipped module's word, section or style names its file.
static START_SKIPS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// The most skip lines a refusal carries; the rest are counted.
const SKIP_LINES: usize = 16;

fn skip_lines(skipped: &[crate::root::loader::SkippedPlugin]) -> Vec<String> {
    let mut relevant = skipped.iter().filter(|entry| entry.has_skip_line());
    let mut lines: Vec<_> = relevant
        .by_ref()
        .take(SKIP_LINES)
        .filter_map(|entry| entry.skip_line())
        .collect();
    let more = relevant.count();
    if more > 0 {
        lines.push(format!("\u{2026} and {more} more (busbar --list-plugins)"));
    }
    lines
}

/// The configured `plugins:` block process start judged and admitted a registry from. `None`: no
/// block, `enabled: false`, or the start scan admitted nothing.
pub(crate) fn start_plugins() -> Option<&'static PluginsCfg> {
    BASE_BOOTSTRAP_PLUGINS.get()
}

/// The start scan's line for the dropped-in `kind` archive that answers to `module` and was not
/// admitted: which file, which check refused it (its signature and trust check: an archive whose
/// pin does not match refuses process start before any signature is checked), the fixed reason
/// class and the remedy. Never the plugin-controlled reason text, a key or a digest. `None`: the
/// start scan skipped no such archive.
pub(crate) fn not_admitted_line(kind: &str, module: &str) -> Option<String> {
    let skipped = REGISTRY
        .get()?
        .skipped()
        .iter()
        .find(|skipped| skipped.manifest.kind == kind && skipped.manifest.answers_to(module))?;
    let line = skipped.skip_line().unwrap_or_else(|| {
        format!(
            "\"{}\" (kind {kind}) was not admitted: {}",
            skipped.file.escape_debug(),
            skipped.kind.code()
        )
    });
    Some(format!(
        "{line} (refused by its signature and trust check: install an archive signed by a \
         publisher plugins.trust.publishers trusts for it; busbar --list-plugins shows each \
         archive's standing)"
    ))
}

/// The refusal a configuration reader answers when process start's scan of `plugins.dir` failed:
/// the scan's own error (an invalid archive, an invalid trust policy, a conflict), not the parse
/// error it would otherwise cause.
#[must_use]
pub(crate) fn start_refusal() -> Option<String> {
    START_REFUSAL.get().map(|refusal| {
        with_skip_lines(format!(
            "the plugins directory was refused at process start, before the configuration was \
             read, so no dropped-in module's words, sections or styles are available: {refusal}"
        ))
    })
}

/// `refusal`, then one line per dropped-in secret, plane or auth file process start did not
/// admit.
#[must_use]
pub(crate) fn with_skip_lines(mut refusal: String) -> String {
    for line in START_SKIPS.get().map_or(&[][..], Vec::as_slice) {
        refusal.push_str("\n  - ");
        refusal.push_str(line);
    }
    refusal
}

/// Whether process start found a `plugins:` block that does not read as the current shape: the
/// startup upgrade's, whose converted view binds the operator credential (OPERATOR-FROM-ADMITTED-AUTH
/// §3.4.1).
static HISTORICAL_PLUGINS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether the start scan deferred a pre-1.6 `plugins:` block to the startup upgrade.
pub(crate) fn plugins_block_is_historical() -> bool {
    HISTORICAL_PLUGINS.load(std::sync::atomic::Ordering::Acquire)
}

/// The configured `plugins:` block process start judges. `None`: no block, or `enabled: false`.
/// Deferred to the reader, which reports them itself (`None`): an unreadable file, an
/// interpolation or YAML error, and a `plugins:` block that does not read as the current shape (a
/// historical block is the startup upgrade's). Only `plugins:` is read here; the scan's own
/// refusals (an invalid trust policy, an invalid archive, a conflict) come from [`scanned_registry`].
fn configured_block() -> Option<PluginsCfg> {
    use busbar_contract::yaml::ValueExt;
    let path = crate::root::cli::resolve_config_path(crate::root::cli::argv().config.as_deref());
    let raw = std::fs::read_to_string(path).ok()?;
    let text = busbar_kernel::config::interpolate_env_with(
        &raw,
        busbar_kernel::config::EnvSubst::Lenient,
        &mut Vec::new(),
    )
    .ok()?;
    let doc = busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(&text).ok()?;
    let block = doc.get("plugins")?;
    let Ok(plugins) =
        busbar_contract::yaml::from_value::<busbar_kernel::config::PluginsCfg>(block.clone())
    else {
        HISTORICAL_PLUGINS.store(true, std::sync::atomic::Ordering::Release);
        return None;
    };
    plugins.enabled.then_some(plugins)
}

/// What `--list-plugins` inventories when process start refused the plugins directory: the `plugins:`
/// block (the default block when none is written) and `store.module` of the config at `path`, read
/// without any module's words (it is manifest-only, docs/plugins.md "Inspecting and validating").
/// `None` when the file does not read as YAML or its `plugins:` block is not the current shape.
pub(crate) fn inventory_block(path: &std::path::Path) -> Option<(PluginsCfg, Option<String>)> {
    use busbar_contract::yaml::ValueExt;
    // An unstamped config.yaml whose upgrade planned is read as the planned document (UD-66).
    let raw = match crate::root::migrate::held(path) {
        Some(held) => String::from(&*held),
        None => std::fs::read_to_string(path).ok()?,
    };
    let text = busbar_kernel::config::interpolate_env_with(
        &raw,
        busbar_kernel::config::EnvSubst::Lenient,
        &mut Vec::new(),
    )
    .ok()?;
    let doc = busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(&text).ok()?;
    let plugins = match doc.get("plugins") {
        Some(block) => busbar_contract::yaml::from_value::<PluginsCfg>(block.clone()).ok()?,
        None => PluginsCfg::default(),
    };
    let store = doc
        .get("store")
        .and_then(|store| store.get("module"))
        .and_then(|module| module.as_str())
        .map(str::to_owned);
    Some((plugins, store))
}

#[cfg(test)]
pub(crate) async fn compose_book(
    journal: Arc<busbar_kernel::persistence::journal::RuntimeJournal>,
    identity: &busbar_kernel::persistence::boot_identity::BootIdentity,
    node: u64,
    now: u64,
    token: &busbar_contract::caps::Grant<busbar_contract::caps::DurableWrite>,
) -> Result<super::durability::Durability, String> {
    let mut durability = super::durability::build_on_store(
        &super::durability::DurabilityConfig::default(),
        node,
        journal,
        Some(&crate::root::kernel::ROOT_RATE_CARD),
        journal_history_budget(),
    )
    .await
    .map_err(|e| format!("the native boot journal could not be opened: {e}"))?;
    // A composed test book is a legacy-signing book (SEALING-FIX §3.2): its fixtures read
    // per-line signatures. Production binds through `bind_boot_keyset`.
    loop {
        match super::keyset::bind(
            &mut durability,
            identity,
            token,
            busbar_contract::caps::StepName::Meter,
            now,
        )
        .await
        {
            Ok(_) => break,
            Err(super::keyset::KeysetError::PendingOriginal { .. }) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(durability)
}

fn journal_history_budget() -> busbar_kernel::persistence::journal::BufferBudget {
    busbar_kernel::persistence::journal::BufferBudget {
        records: 1_048_576,
        bytes: 512 * 1024 * 1024,
    }
}

pub(crate) type NodeLeaseTask = tokio::task::JoinHandle<Result<(), String>>;
pub(crate) type WatchedBook = (super::durability::NodeBook, Option<NodeLeaseTask>);

/// Construction retains the actual owners before every asynchronous crossing.
/// A pending native original suspends this same preparation; it never restarts
/// node allocation, global price binding, or application construction.
pub(crate) struct BookPreparation {
    core: Arc<busbar_kernel::persistence::facade::CoreStore>,
    governance: Arc<busbar_kernel::governance::GovState>,
    identity: Arc<busbar_kernel::persistence::boot_identity::BootIdentity>,
    taken: Option<busbar_kernel::persistence::boot_identity::TakenNode>,
    journal: Option<Arc<busbar_kernel::persistence::journal::RuntimeJournal>>,
    durability: Option<super::durability::Durability>,
    shared: Option<Arc<std::sync::Mutex<super::durability::Durability>>>,
    token: Option<busbar_contract::caps::Grant<busbar_contract::caps::DurableWrite>>,
    phase: BookPhase,
    lease_watch: Option<LeaseWatch>,
    node_lease_task: Option<NodeLeaseTask>,
    node_lease: Option<Arc<busbar_kernel::persistence::boot_identity::NodeLease>>,
    /// Whether this book binds and boots the rate-card history (`ROOT_RATE_CARD`) itself: always,
    /// but for a test that bound that history over its own Store calls first
    /// ([`book_over_kept_prices`]).
    binds_prices: bool,
}
struct LeaseWatch {
    stop: tokio::sync::watch::Receiver<bool>,
    failure: tokio::sync::watch::Sender<bool>,
}
impl Drop for BookPreparation {
    fn drop(&mut self) {
        if let Some(task) = &self.node_lease_task {
            task.abort();
        }
    }
}
#[derive(Debug, Clone, Copy)]
enum BookPhase {
    AllocateNode,
    OpenJournal,
    BindPrices,
    BuildDurability,
    BootPrices,
    BindKeyset,
    SealAfterRestart,
    RestoreAmendments,
    Hydrate,
    Ready,
}
/// A terminal refusal owns the interrupted preparation for explicit disposal.
/// Dropping a displayed error is not permission to construct a replacement book.
pub struct BookFailure {
    reason: String,
    _preparation: Option<Box<BookPreparation>>,
}
impl BookFailure {
    pub fn reason(&self) -> &str {
        &self.reason
    }
    fn unstarted(reason: String) -> Self {
        Self {
            reason,
            _preparation: None,
        }
    }
}
impl std::fmt::Display for BookFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}
impl std::fmt::Debug for BookFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BookFailure")
            .field("reason", &self.reason)
            .field("phase", &self._preparation.as_ref().map(|p| p.phase))
            .finish_non_exhaustive()
    }
}
impl std::error::Error for BookFailure {}
impl BookPreparation {
    fn new(app: &busbar_kernel::state::App) -> Result<Self, String> {
        let governance = app
            .governance
            .clone()
            .ok_or("the boot book requires admitted core persistence")?;
        let core = governance
            .core_store_handle()
            .map_err(|error| error.to_string())?;
        // The deployment keyset is kept sealed under the at-rest key of auth.signing_key (SA-1).
        let identity = Arc::new(
            busbar_kernel::persistence::boot_identity::BootIdentity::new(core.clone())?
                .sealing_keyset_with(&governance),
        );
        Ok(Self {
            core,
            governance,
            identity,
            taken: None,
            journal: None,
            durability: None,
            shared: None,
            token: Some(super::kernel::new_kernel().durability_token()),
            phase: BookPhase::AllocateNode,
            lease_watch: None,
            node_lease_task: None,
            node_lease: None,
            binds_prices: true,
        })
    }
    async fn finish(
        mut self,
        app: &busbar_kernel::state::App,
        store: &str,
    ) -> Result<WatchedBook, BookFailure> {
        let result = if let Some(mut stop) =
            self.lease_watch.as_ref().map(|watch| watch.stop.clone())
        {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stopping| *stopping) => Err("startup stopped during boot book preparation".to_owned()),
                result = Box::pin(self.run(app, store)) => result,
            }
        } else {
            Box::pin(self.run(app, store)).await
        };
        match result {
            Ok(book) => Ok((book, self.node_lease_task.take())),
            Err(reason) => {
                if let Some(task) = &self.node_lease_task {
                    task.abort();
                }
                Err(BookFailure {
                    reason,
                    _preparation: Some(Box::new(self)),
                })
            }
        }
    }
    async fn run(
        &mut self,
        app: &busbar_kernel::state::App,
        store: &str,
    ) -> Result<super::durability::NodeBook, String> {
        use busbar_kernel::persistence::journal::{BufferBudget, RuntimeJournal};
        let host = super::durability::host_identity();
        // THE SWITCH (D1): before the book writes anything (its node, the deployment id, the
        // config generation; then the cold path), a store still holding pre-release custody (unit
        // checkpoints, undecided recovery heads, correction custody, pre-release fleet records)
        // refuses the boot, coded BUSBAR-9029 with its two ways out (B6, designer full read 23:00
        // area 6: the one custody scan of the boot; the book's first write comes after it). A
        // scan that cannot complete (a store failure, or StaleScan after its bounded retries)
        // refuses too: it is never read as "none found". A store a pre-release build wrote never
        // reaches here: admission refuses it by its retired manifest namespace
        // (`stored_format_refusal`, PRE-RELEASE) before anything is written.
        super::boot_app::refuse_leftover_custody(
            busbar_kernel::governance::persistence::custody_leftover::leftover_custody(&self.core)
                .await,
        )?;
        self.taken = Some(super::durability::take_node(&self.identity, &host).await?);
        self.node_lease = self.taken.as_mut().unwrap().lease.take().map(Arc::new);
        if self.lease_watch.is_some() && self.node_lease.is_none() {
            return Err("the admitted startup node has no writer lease".into());
        }
        // Recovery may wait for foreign writers' leases. Renew our actual writer
        // before any journal, keyset, price or recovery await can outlast its lease.
        // The refresh runs until the drain retires the writer, not until the first
        // shutdown signal: a drain may outlast the lease TTL (SHUTDOWN-HANG F4 "Lease").
        // A preparation that fails still aborts the task on its way out.
        if let (Some(watch), Some(lease)) = (&self.lease_watch, self.node_lease.clone()) {
            self.node_lease_task = Some(tokio::spawn(crate::refresh_node_lease(
                lease,
                super::shutdown::retire_rx(),
                watch.failure.clone(),
            )));
        }
        let node = self.taken.as_ref().expect("retained node result").id;
        let deployment_id = self.identity.keep_deployment_id().await?;
        busbar_kernel::persistence::boot_identity::publish_live(
            self.identity.clone(),
            node,
            deployment_id,
        );
        // ADMIN-API-1.6 17: the node announces itself in the audit feed, naming the explicit open
        // posture (`auth: { chain: [anonymous] }`: the built-in `anonymous` member alone; an
        // empty chain is refused at load) it booted in (#358).
        let mut posture: Vec<&str> = Vec::new();
        if app.auth.is_open() {
            posture.push("open_relay");
        }
        // #359 SEC-L1: each root listener served in the clear under its acceptance, once per setting.
        posture.extend(app.plaintext_listeners.iter().map(|_| "plaintext_listener"));
        busbar_kernel::audit::events::engine_event(busbar_kernel::audit::events::node_boot(
            &posture,
        ));
        // #331: a Store found behind this node's restore witness was restored to an older backup.
        let restore = self.taken.as_ref().map(|taken| taken.restore);
        if let Some(check) = restore {
            if let Some(rewind) = check.rewind {
                tracing::error!(
                    restore_epoch = check.band.epoch,
                    detected_at = check.band.at,
                    witnessed_seq = rewind.witnessed_seq,
                    stored_seq = rewind.stored_seq,
                    recorded_here = rewind.recorded_here,
                    "the Store was restored to an older backup: everything it held after the \
                     backup point is gone. The config generation moves to the restore epoch's \
                     band and single-use claims issued before now are refused; re-apply the lost \
                     admin changes from the exported audit stream (operations guide, restoring \
                     from a backup)"
                );
                if rewind.recorded_here {
                    busbar_kernel::audit::events::engine_event(
                        busbar_kernel::audit::events::store_restored(check, rewind),
                    );
                }
            }
        }
        // ADMIN-API-1.6 6.1: boot publishes through the same compare-and-set as every later
        // publication, so a restart never repeats a generation the previous process served.
        if let Some(live) = busbar_kernel::persistence::boot_identity::live() {
            let prior = app
                .config_generation
                .load(std::sync::atomic::Ordering::Acquire);
            let generation = live.advance_generation(prior).await.map_err(|why| {
                format!(
                    "{}: {why}",
                    busbar_kernel::config::transaction::GENERATION_REFUSED
                )
            })?;
            app.config_generation
                .store(generation, std::sync::atomic::Ordering::Release);
        }
        self.phase = BookPhase::OpenJournal;
        self.journal = Some(
            RuntimeJournal::open(
                self.core.clone(),
                node,
                BufferBudget {
                    records: 65_536,
                    bytes: 64 * 1024 * 1024,
                },
            )
            .await
            .map_err(|error| format!("native journal admission refused: {error:?}"))?,
        );
        // THE SWITCH (owner rule AUDIT-FINAL: money decoupled from audit): the node's OWN money
        // commit (per-node rows and watermark row, its own candidate; MW), opened for this
        // process's fresh node. The audit journal above carries no money.
        let tails = super::plane_node::node().tails.clone();
        let latch = super::durability::money_tails::new_latch();
        let money = busbar_kernel::governance::batch::final_flush::commit::MoneyWriter::open(
            self.core.clone(),
            node,
            Arc::clone(&latch),
        )
        .await
        .map_err(|error| format!("money writer admission refused: {error:?}"))?
        // M16: one bound for both writers, decided once when the journal opened.
        .with_commit_limits(self.journal.as_ref().unwrap().commit_limits());
        tails.bind(money, latch)?;
        // THE ONE FLAG: from here every applier reports and every finished tail goes to the
        // node's book. Installed before any admission (listeners bind after Ready).
        let sink = Arc::clone(&tails);
        busbar_kernel::governance::batch::seam::install_sink(Arc::new(move |built| {
            sink.hand(built)
        }))?;
        self.phase = BookPhase::BindPrices;
        if self.binds_prices {
            super::kernel::ROOT_RATE_CARD.keep_in_store(self.core.clone(), node)?;
        }
        self.phase = BookPhase::BuildDurability;
        self.durability = Some(
            super::durability::build_on_store(
                &super::durability::DurabilityConfig::default(),
                node,
                self.journal.as_ref().unwrap().clone(),
                None,
                journal_history_budget(),
            )
            .await
            .map_err(|error| format!("the native boot journal could not be opened: {error}"))?,
        );
        self.phase = BookPhase::BootPrices;
        if self.binds_prices {
            super::kernel::ROOT_RATE_CARD.boot_bound_store().await?;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.phase = BookPhase::BindKeyset;
        let bound = bind_boot_keyset(
            self.durability.as_mut().unwrap(),
            &self.identity,
            self.token.as_ref().unwrap(),
            now,
        )
        .await?;
        busbar_kernel::auth_bindings::caller_source::warn_if_no_fingerprint_key();
        // Preserve the genuinely verified Bootstrap public half before transferring signing
        // authority. The exact Bootstrap signer key selects it; no active-key/cardinality
        // fallback. The live Notary holds this boot's delegated key, certified by that signer.
        let notary = busbar_kernel_audit::Notary::new(bound.notary);
        let bootstrap = busbar_kernel_audit::BootstrapSigner::new(bound.bootstrap);
        let trusted_bootstrap_key = bound
            .verification_keys
            .get(bootstrap.key_id())
            .cloned()
            .ok_or("the Bootstrap signer has no verified Bootstrap public key")?;
        // Signer threads may serve boot recovery; the live notary baseline is bound only
        // after all recovery appends below and before NodeBook can be published.
        super::durability::response_intent::verify_history(
            self.durability.as_ref().unwrap(),
            &bound.verification_keys,
        )
        .map_err(|error| format!("response intent history: {error}"))?;
        let (audit, _checkpoint) = {
            let durability = self.durability.as_ref().unwrap();
            let (services, checkpoint) = super::durability::audit_services::AuditServices::spawn(
                notary,
                bootstrap,
                durability.record.node(),
                durability.journal.clone(),
                Arc::clone(&durability.head),
                durability.notary_start(),
            )
            .map_err(|error| format!("the audit signer threads did not start: {error}"))?;
            (Arc::new(services), checkpoint)
        };
        // SEALING-FIX §3.6.1: seal this node's own crash leftover (a same-holder re-take) from the
        // records read at reopen, on the Bootstrap thread, before the notary or recovery runs.
        self.phase = BookPhase::SealAfterRestart;
        {
            let durability = self.durability.as_mut().unwrap();
            let records = durability.take_boot_records();
            let key_hex = durability.record.public_key_hex();
            let key = key_hex
                .as_deref()
                .and_then(|hex| busbar_kernel_audit::AuditVerifyingKey::from_hex(hex).ok());
            if let Some(handle) = audit.take_boot_handle() {
                let pending = if let Some(key) = key {
                    let (sealed, pending) = super::durability::restart_seal::prepare_own_node(
                        durability, &records, &handle, &key, &host,
                    )
                    .await;
                    tracing::debug!(node, ?sealed, "own-node restart seal");
                    pending
                } else {
                    None
                };
                audit.defer_boot(handle, pending);
            }
            drop(records);
            if let Some(key_hex) = key_hex {
                audit.set_predecessor_inputs(super::durability::predecessor::PredecessorInputs {
                    own: node,
                    taken_at_ms: self.taken.as_ref().map_or(0, |taken| taken.taken_at_ms),
                    key_hex,
                });
            }
        }
        self.phase = BookPhase::RestoreAmendments;
        let durability = self.durability.as_mut().unwrap();
        durability
            .restore_amendments(&app.amendments, self.token.as_ref().unwrap())
            .await?;
        super::durability::report_operator_breaks(durability).await;
        if let Some((check, rewind)) = restore
            .and_then(|check| check.rewind.map(|rewind| (check, rewind)))
            .filter(|(_, rewind)| rewind.recorded_here)
        {
            let node_seq =
                super::durability::record_store_restore(durability, check, rewind).await?;
            tracing::warn!(
                node_seq,
                restore_epoch = check.band.epoch,
                "journal carries the StoreRestore record of the detected restore"
            );
        }
        self.governance.bind_deployment_caller_ref(bound.caller_ref);
        super::records_capture::warn_unkeyed();
        self.shared = Some(Arc::new(std::sync::Mutex::new(
            self.durability.take().unwrap(),
        )));
        let shared = self.shared.as_ref().unwrap();
        // THE SWITCH (D1): no recovery sink and no unit checkpoint sink: nothing takes custody.
        self.phase = BookPhase::Hydrate;
        // B4: the cells come back as the frozen shared base plus every node's signed rows (plus
        // correction rows), summed through one checked total; this node is fresh.
        let cold_reads = self
            .governance
            .hydrate_node_budgets(&app.cost, node, now)
            .await
            .map_err(|error| format!("budget hydration: {error}"))?;
        super::durability::bind_amendments(shared, &app.amendments).await?;
        {
            let recovered = shared.lock().unwrap_or_else(|poison| poison.into_inner());
            audit
                .bind_original_bootstrap(&recovered, trusted_bootstrap_key)
                .map_err(|error| format!("original audit binding: {error}"))?;
        }
        let token = self.token.take().unwrap();
        let verb_store = super::durability::node_verb_store(shared.clone(), token, store);
        let mut book = super::durability::NodeBook {
            response_intents: None,
            durability: self.shared.take().unwrap(),
            runtime_journal: self.journal.take().unwrap(),
            node_lease: self.node_lease.take(),
            verb_store,
            audit: Some(Arc::clone(&audit)),
            cold_reads: Some(cold_reads),
        };
        if !book.runtime_journal.is_bound_to(&self.core) {
            return Err("response intent journal belongs to another Store attachment".into());
        }
        let incarnation = book
            .durability
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .incarnation;
        book.response_intents = Some(
            super::durability::response_intent::ResponseIntentService::new(
                Arc::clone(&book.runtime_journal),
                incarnation,
            ),
        );
        self.phase = BookPhase::Ready;
        Ok(book)
    }
}
async fn bind_boot_keyset(
    durability: &mut super::durability::Durability,
    identity: &busbar_kernel::persistence::boot_identity::BootIdentity,
    token: &busbar_contract::caps::Grant<busbar_contract::caps::DurableWrite>,
    now: u64,
) -> Result<super::keyset::BoundKey, String> {
    loop {
        match super::keyset::bind_split(
            durability,
            identity,
            token,
            busbar_contract::caps::StepName::Meter,
            now,
        )
        .await
        {
            Ok((_, bound)) => return Ok(bound),
            Err(super::keyset::KeysetError::PendingOriginal { .. }) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}
#[cfg(test)]
pub async fn book(
    app: &busbar_kernel::state::App,
    store: &str,
) -> Result<super::durability::NodeBook, BookFailure> {
    Box::pin(
        BookPreparation::new(app)
            .map_err(BookFailure::unstarted)?
            .finish(app, store),
    )
    .await
    .map(|(book, _)| book)
}

/// The boot book over a rate-card history the caller already bound and booted (`ROOT_RATE_CARD`,
/// over its own Store calls, as a test that injects price-history faults does): every other phase
/// is the production book's, so the node it serves has its journal, response-intent signer and
/// audit. A history that is not bound yet is refused: a book never serves without one.
#[cfg(test)]
pub(crate) async fn book_over_kept_prices(
    app: &busbar_kernel::state::App,
    store: &str,
) -> Result<super::durability::NodeBook, BookFailure> {
    if !super::kernel::ROOT_RATE_CARD.keeps_store() {
        return Err(BookFailure::unstarted(
            "the caller has not bound the rate-card history".into(),
        ));
    }
    let mut preparation = BookPreparation::new(app).map_err(BookFailure::unstarted)?;
    preparation.binds_prices = false;
    Box::pin(preparation.finish(app, store))
        .await
        .map(|(book, _)| book)
}

/// Start the existing lease watcher before boot recovery, then transfer that
/// exact task alongside the book into the retained serving candidate.
pub(crate) async fn book_with_lease_watch(
    app: &busbar_kernel::state::App,
    store: &str,
    stop: tokio::sync::watch::Receiver<bool>,
    failure: tokio::sync::watch::Sender<bool>,
) -> Result<WatchedBook, BookFailure> {
    let mut preparation = BookPreparation::new(app).map_err(BookFailure::unstarted)?;
    preparation.lease_watch = Some(LeaseWatch { stop, failure });
    Box::pin(preparation.finish(app, store)).await
}

#[cfg(test)]
#[path = "tests/boot.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/start_scan_tests.rs"]
mod start_scan_tests;

/// A provider destination by core's one scheme table (deletion plan E6; dial decision v2 section 3): the URL's
/// scheme gives its security, its default port and the carrier it rides, and the build must assign that carrier
/// to a transport image. No plugin is asked what a URL means and nothing is opened. `rows` is the configuration's
/// admitted plugins; the build's carrier assignment is read from its own generated tables, a separately installed
/// carrier's image counting only when `rows` admits it (so a ws:// provider with no carrier image for that scheme installed is
/// refused here, at configuration, never at request time).
pub(crate) fn locate_provider_destination(
    rows: &Arc<dyn PluginRows>,
    target: &str,
) -> Result<busbar_kernel::config_validate::ProviderDestination, String> {
    locate_provider_destination_with(
        target,
        crate::LINKED_CARRIERS,
        crate::INSTALLED_CARRIERS,
        &|identity| rows.resolve(identity).is_some(),
    )
}

fn locate_provider_destination_with(
    target: &str,
    assigned: &[crate::root::min3_framers::LinkedCarrier],
    installed: &[crate::root::min3_framers::InstalledCarrier],
    present: &dyn Fn(&str) -> bool,
) -> Result<busbar_kernel::config_validate::ProviderDestination, String> {
    let located = busbar_core_connector::native_dial::locate(target)
        .map_err(|refused| refused.to_string())?;
    let carriers = crate::root::min3_framers::assignment(assigned, installed, present)?;
    carriers
        .get(located.carrier)
        .map_err(|refused| format!("the destination's carrier: {refused}"))?;
    let name = located.name().map(str::to_owned);
    Ok(busbar_kernel::config_validate::ProviderDestination {
        authority: located.authority.as_str().to_owned(),
        secure: located.secure,
        name,
    })
}

/// Resolve a record-bootstrap store witness through a compiled core schema only (MIGRATE-ON-BOOT
/// r42 §7 D14). A plugin instance's row, and any unknown schema, is never guessed into a namespace.
pub(crate) fn bootstrap_witness(
    schema: &str,
    key: &[u8],
    value: &[u8],
) -> Result<busbar_contract::persistence::Address, &'static str> {
    busbar_kernel::persistence::import_target::records::builtin_record_address(schema, key, value)
        .map_err(|_| "unsupported bootstrap witness record")?
        .ok_or("bootstrap witness requires a compiled core schema record")
}

/// Step 3's refusal of a manifest that is not current (MIGRATE-ON-BOOT r42 §3 3, §6a): admission
/// classifies the stored format record and names the word, so a store a newer busbar wrote is
/// refused NEWER, never relabelled. A store whose manifest is still where every pre-release (1.6.0
/// development) build kept it is named as such (FORMATS, VERSIONS-ARE-155-PLUS-ONE): its format
/// numbers are not this release's. Nothing was written.
pub(crate) async fn stored_format_refusal(
    backend: &dyn busbar_contract::persistence::PersistenceBackend,
) -> String {
    use busbar_kernel::persistence::import_target::target::{
        manifest_address, retired_manifest_address,
    };
    use busbar_kernel::persistence::startup::{classify, Format};
    let read = backend
        .read(std::sync::Arc::new(busbar_contract::persistence::Read {
            dataset: backend.info().dataset,
            addresses: vec![manifest_address(), retired_manifest_address()],
            time: None,
        }))
        .await;
    if let Ok(busbar_contract::persistence::ReadResult::Values { values, .. }) = &read {
        if values.get(1).is_some_and(Option::is_some) {
            return "Store format admission refused: PRE-RELEASE: a pre-release (1.6.0 \
                    development) build wrote this store; its records are not a format this \
                    release reads. Recreate the store and import the 1.5.5 data, or run the \
                    development build that wrote it; nothing was written"
                .to_owned();
        }
    }
    let format = match read {
        Ok(busbar_contract::persistence::ReadResult::Values { values, .. }) => {
            values.into_iter().next().flatten().map(|bytes| {
                classify(
                    bytes.expose(&busbar_kernel::seal::lend()),
                    busbar_migrate::records::has_step,
                )
            })
        }
        _ => None,
    };
    let word = match format {
        Some(Format::Newer) => {
            "NEWER: a newer busbar wrote or began migrating this store's records; run that version"
        }
        Some(Format::Unsupported) => {
            "UNSUPPORTED: this store's records are not a format this busbar reads; upgrade through \
             the release that last read it first"
        }
        Some(Format::Corrupt) => "CORRUPT: the store's format record disagrees with itself",
        _ => "UNSUPPORTED: the store's format record is not this busbar's",
    };
    format!("Store format admission refused: {word}; nothing was written")
}

/// Which admission the boot's store runs under (COORD-STORE-C2; MIGRATE-ON-BOOT r42 §3 2b, 3). `walked` is the
/// MIN-3 boot's answer: `true` when the walk opened the configured store through the registry and admitted it, and
/// `take` hands that admission over (once). Then it is the boot's store admission, and the old ABI's preparation is
/// never entered (a store built only for the new ABI has no v4 statement to prepare). `Ok(None)`: no MIN-3 store
/// image, the old ABI path until #274 deletes it.
///
/// # Errors
/// The walk reported a store it did not admit.
#[cfg(test)]
pub(crate) fn walk_admission<T>(
    walked: bool,
    take: impl FnOnce() -> Option<T>,
) -> Result<Option<T>, String> {
    if !walked {
        return Ok(None);
    }
    take().map(Some).ok_or_else(|| {
        "the MIN-3 boot opened the store but handed over no admission; serving remains closed"
            .to_owned()
    })
}

#[cfg(test)]
#[path = "tests/boot_walk.rs"]
mod boot_walk_tests;

/// Root-owned deployment ordering and instance opening.
pub(crate) mod walk;

pub(crate) mod images;

/// Store opening for the root's integration fixtures. Production opens through MIN-3 bootstrap.
#[cfg(test)]
pub(crate) mod store;

pub(crate) mod process;

pub(crate) mod inputs;

pub(crate) mod restricted;
pub(crate) mod workers;

#[cfg(test)]
#[path = "tests/generation_workers.rs"]
mod generation_workers_tests;
