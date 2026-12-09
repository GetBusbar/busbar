// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::count::Count;
use busbar_contract::settings_public::MAX_SETTINGS_SCHEMA_BYTES as MAX_INSPECT_SCHEMA_JSON_BYTES;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use busbar_kernel::diagnostics::{
    diag_debug, diag_error, diag_warn, ADMIN_STORE_OPERATION_FAILED, ADMIN_STORE_TASK_JOIN_FAILED,
    GROUP_DELETE_KEY_READ_FAILED, PLUGINS_DIR_FINGERPRINT_FAILED, PLUGIN_CATALOG_SCAN_GATE_TIMEOUT,
};
use busbar_kernel::state::App;

use crate::v1::contract::taxonomy::Cond;
use crate::v1::contract::{
    AdminAuthView, AdminError, AuthView, BuildInfo, ClassUsage, ConfigValidateView,
    EffectiveConfigView, GroupView, HookHealthView, HookTransportView, HookView, InfoCrypto,
    InfoReadiness, InfoReadinessReason, InfoView, InfoWarning, KeyUsageView, LoadedPlugin,
    MemberSetDetailView, MemberStatusView, MemberUsageView, NamedDefView, Page, PluginView,
    ProviderView, UsageBreakdown, UsageView, UsageWindow,
};
use busbar_kernel::config::named_map::NamedMapSection;
use busbar_kernel::config::{HookCfg, HookKind, HookStage, PromptAccess, UserAccess};

pub(crate) fn settings_keys(settings: &busbar_contract::plugin_settings::Settings) -> Vec<String> {
    let mut keys = settings.key_names();
    keys.sort();
    keys
}

/// A root-section projection that has been through [`redact_settings_bags`]: every secret
/// position (a secret-named field, an undeclared plugin settings key) is `{set, secret_ref}` by
/// the secret rule. Only that step constructs it, so an admin view cannot carry an unredacted
/// overlay.
#[derive(Debug, serde::Serialize)]
#[serde(transparent)]
pub struct RedactedRootSettings(serde_json::Value);

/// Project a root-section overlay for an admin response through the secret rule, against the
/// shorthand the running generation admits.
pub(crate) fn redact_settings_bags(
    mut v: serde_json::Value,
    sugars: &busbar_contract::secret_ref::Sugars,
) -> RedactedRootSettings {
    redact_settings_bags_with(
        &mut v,
        sugars,
        &busbar_kernel::config::settings_public::public,
    );
    RedactedRootSettings(v)
}

/// The secret rule over a `serde_json` tree. Fails closed: a tree that cannot cross the bridge
/// is served empty, never as written.
pub(crate) fn redact_settings_bags_with(
    v: &mut serde_json::Value,
    sugars: &busbar_contract::secret_ref::Sugars,
    public: &(dyn Fn(&str) -> std::collections::BTreeSet<String> + Sync),
) {
    let projected = serde_json::to_vec(v)
        .ok()
        .and_then(|bytes| busbar_contract::json::parse_value(&bytes).ok())
        .and_then(|mut doc| {
            crate::v1::secret_rule::Rule { sugars, public }.project(&mut doc);
            busbar_contract::json::to_vec(&doc).ok()
        })
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    *v = projected.unwrap_or_else(|| serde_json::json!({}));
}

use super::named_def_views::{export_def_view, identity_provider_view, unparseable_def_view};

pub fn derive_spend_micros_row(
    cost: &busbar_kernel::cost::CostBasis,
    lane: &str,
    b: &UsageBreakdown,
) -> Result<i64, busbar_kernel::cost::MoneyError> {
    metered_row(
        cost,
        lane,
        b,
        &std::collections::BTreeMap::<String, Count>::new(),
    )
    .spend_micros_at_rate_card(cost.rate_card())
}

pub fn derive_spend_micros_row_classes<C: Copy + Into<Count>>(
    cost: &busbar_kernel::cost::CostBasis,
    lane: &str,
    b: &UsageBreakdown,
    classes: &std::collections::BTreeMap<String, C>,
) -> Result<i64, busbar_kernel::cost::MoneyError> {
    metered_row(cost, lane, b, classes).spend_micros_at_rate_card(cost.rate_card())
}

fn metered_row<'a, C: Copy + Into<Count>>(
    cost: &'a busbar_kernel::cost::CostBasis,
    lane: &'a str,
    b: &UsageBreakdown,
    classes: &std::collections::BTreeMap<String, C>,
) -> busbar_kernel::cost::MeteredRow<'a> {
    busbar_kernel::cost::MeteredRow::exact(
        cost.resolve_lane_alias(lane),
        row_counts(b)
            .map(|(class, quantity)| (class.to_string(), quantity))
            .collect(),
        b.requests,
        classes
            .iter()
            .map(|(class, count)| (class.clone(), (*count).into()))
            .collect(),
    )
}

pub fn row_lane<'a>(member: &'a str, provider: &str) -> std::borrow::Cow<'a, str> {
    busbar_kernel::governance::metering_lane(member, provider)
}

pub fn fold_adjustments(
    rows: &mut [busbar_kernel::governance::MeteringRow],
    adjustments: &[busbar_kernel::governance::UsageAdjustment],
) -> Result<(), String> {
    let exact = adjustments
        .iter()
        .map(|row| {
            let delta = row
                .delta
                .iter()
                .map(|(class, value)| {
                    Ok((
                        class.clone(),
                        Count::from_integer(*value).map_err(|e| e.to_string())?,
                    ))
                })
                .collect::<Result<_, String>>()?;
            Ok(busbar_kernel::governance::UsageAdjustment {
                key_id: row.key_id.clone(),
                lane: row.lane.clone(),
                era: row.era,
                entry_id: row.entry_id,
                delta,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    fold_adjustments_exact(rows, &exact)
}

pub fn fold_adjustments_exact(
    rows: &mut [busbar_kernel::governance::MeteringRow],
    adjustments: &[busbar_kernel::governance::UsageAdjustment<Count>],
) -> Result<(), String> {
    let mut staged = rows.to_vec();
    fold_adjustments_inner(&mut staged, adjustments)?;
    rows.clone_from_slice(&staged);
    Ok(())
}

fn fold_adjustments_inner(
    rows: &mut [busbar_kernel::governance::MeteringRow],
    adjustments: &[busbar_kernel::governance::UsageAdjustment<Count>],
) -> Result<(), String> {
    // Every class is a `usage_units` entry: none is held apart.
    fn column<'r>(
        row: &'r mut busbar_kernel::governance::MeteringRow,
        class: &str,
    ) -> &'r mut i128 {
        row.usage_units.entry(class.to_string()).or_insert(0)
    }
    for row in rows.iter_mut() {
        row.normalize_scale6()
            .map_err(|e| format!("invalid metering count: {e}"))?;
    }
    for adj in adjustments {
        let slot: Vec<usize> = (0..rows.len())
            .filter(|&i| {
                let r = &rows[i];
                let same_entry = match (
                    adj.entry_id,
                    busbar_kernel::cost::EntryId::parse_metering_version(&r.pricing_version),
                ) {
                    (Some(expected), Some(Some(actual))) => expected == actual,
                    (None, None) => true,
                    _ => false,
                };
                r.key_id == adj.key_id
                    && r.priced_from_ms == adj.era
                    && same_entry
                    && row_lane(&r.lane, &r.provider) == adj.lane.as_str()
            })
            .collect();
        let Some(&first) = slot.first() else {
            return Err(format!(
                "an adjustment of key {} lane {:?} era {} has no metering row",
                adj.key_id, adj.lane, adj.era
            ));
        };
        for (class, d) in &adj.delta {
            if *d >= Count::ZERO {
                let c = column(&mut rows[first], class);
                *c = c
                    .checked_add(d.micros())
                    .ok_or_else(|| format!("an adjustment of {class} leaves the range"))?;
                continue;
            }
            // Keep the negative magnitude unsigned: i128::MIN is a valid Count
            // delta and can be paid by several individually representable rows.
            let mut owed = d.micros().unsigned_abs();
            for &i in &slot {
                let c = column(&mut rows[i], class);
                let available = u128::try_from(*c)
                    .map_err(|_| format!("an adjustment of {class} has a negative row"))?;
                let take = owed.min(available);
                let signed_take = i128::try_from(take)
                    .map_err(|_| format!("an adjustment of {class} leaves the range"))?;
                *c = c
                    .checked_sub(signed_take)
                    .ok_or_else(|| format!("an adjustment of {class} leaves the range"))?;
                owed -= take;
            }
            if owed != 0 {
                return Err(format!(
                    "an adjustment of {class} on key {} takes the count below zero",
                    adj.key_id
                ));
            }
        }
        for &i in &slot {
            rows[i].usage_units.retain(|_, n| *n != 0);
        }
    }
    Ok(())
}

pub(crate) fn usage_refusal(
    operation: &'static str,
    e: &busbar_kernel::cost::MoneyError,
) -> AdminError {
    use busbar_kernel::cost::MoneyError;
    match e {
        MoneyError::ClassUnpriced { lane, class, .. } => AdminError::UnpricedClass {
            lane: lane.clone(),
            class: Some(class.clone()),
        },
        MoneyError::LaneUnpriced { lane, .. } => AdminError::UnpricedClass {
            lane: lane.clone(),
            class: None,
        },
        MoneyError::NoRateCardInForce { .. }
        | MoneyError::UnresolvedRateEra { .. }
        | MoneyError::Overflow => {
            diag_error!(ADMIN_STORE_OPERATION_FAILED, operation, error = %e, "admin store operation failed");
            AdminError::Internal
        }
    }
}

fn dated_rate_history() -> Option<Arc<busbar_kernel::cost::History>> {
    busbar_kernel::rate_apply::dated_history()
}

pub fn row_priced_at_ms(bucket_start_secs: u64, priced_from_ms: u64) -> u64 {
    bucket_start_secs.saturating_mul(1_000).max(priced_from_ms)
}

fn row_rate_card<'a>(
    view: &'a busbar_kernel::cost::HistoryView<'_>,
    row: &busbar_contract::records::MeteringRow,
    wall_at: u64,
) -> Result<
    (
        busbar_kernel::cost::EntryKey,
        &'a busbar_kernel::cost::RateCard,
    ),
    busbar_kernel::cost::MoneyError,
> {
    use busbar_kernel::cost::{EntryId, MoneyError};
    let entry_id = match EntryId::parse_metering_version(&row.pricing_version) {
        Some(Some(id)) => Some(id),
        Some(None) => return Err(MoneyError::NoRateCardInForce { at: wall_at }),
        None => None,
    };
    // The one rule `/records` prices a sealed unit by, too (ADMIN-API-1.6 §3.2).
    busbar_kernel::cost::price_era(view, entry_id, row.priced_from_ms, wall_at)
        .ok_or(MoneyError::NoRateCardInForce { at: wall_at })
}

/// The breakdown's own nonzero counts, class by class under the names its plane declared: core
/// names no class. The read path prices a row before it fills `classes`, so a priced row's counts
/// arrive through the separate class map alone, never twice.
fn row_counts(b: &UsageBreakdown) -> impl Iterator<Item = (&str, Count)> + '_ {
    b.classes
        .iter()
        .map(|(class, usage)| (class.as_str(), usage.count))
        .filter(|(_, quantity)| !quantity.is_zero())
}

pub fn derive_spend_micros_row_at_rate_card(
    view: &busbar_kernel::cost::HistoryView<'_>,
    arrived_ms: u64,
    _rate_card: &busbar_kernel::cost::RateCard,
    cost: &busbar_kernel::cost::CostBasis,
    lane: &str,
    b: &UsageBreakdown,
) -> Result<i64, busbar_kernel::cost::MoneyError> {
    metered_row(
        cost,
        lane,
        b,
        &std::collections::BTreeMap::<String, Count>::new(),
    )
    .spend_micros_in_view(arrived_ms, view)
}

pub fn derive_spend_micros_row_classes_at_rate_card<C: Copy + Into<Count>>(
    view: &busbar_kernel::cost::HistoryView<'_>,
    arrived_ms: u64,
    _rate_card: &busbar_kernel::cost::RateCard,
    cost: &busbar_kernel::cost::CostBasis,
    lane: &str,
    b: &UsageBreakdown,
    classes: &std::collections::BTreeMap<String, C>,
) -> Result<i64, busbar_kernel::cost::MoneyError> {
    metered_row(cost, lane, b, classes).spend_micros_in_view(arrived_ms, view)
}

#[cfg(any(test, feature = "test-support"))]
pub mod read_path_money {
    pub use super::{
        derive_spend_micros_row, derive_spend_micros_row_at_rate_card,
        derive_spend_micros_row_classes, derive_spend_micros_row_classes_at_rate_card, row_lane,
        row_priced_at_ms,
    };

    pub use crate::v1::contract::{ClassUsage, UsageBreakdown};
}

/// Epoch milliseconds the process started, stamped once by [`mark_start`].
static PROCESS_START_MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// The running image's SHA-256 (`/info` `build.executable_sha256`) from `/proc/self/exe`: `None` when
/// that read failed or the platform has no `/proc/self/exe`.
static EXECUTABLE_SHA256: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// [`EXECUTABLE_SHA256`], hashed by its first caller; a concurrent caller blocks until that hash
/// completes, so the image is read once. Blocking: call it off the async executor.
pub(crate) fn executable_sha256() -> Option<String> {
    EXECUTABLE_SHA256
        .get_or_init(|| {
            cfg!(any(target_os = "linux", target_os = "android"))
                .then(busbar_kernel::governance::principal_transition::executable_sha256)
                .and_then(Result::ok)
        })
        .clone()
}

/// Stamp the process start and begin the boot read of the running image on its own thread, so
/// the executor never waits on it (`/info` awaits it off the executor if it is still running).
pub fn mark_start() {
    let _ = PROCESS_START_MS.set(busbar_kernel::store::now_ms());
    let _ = std::thread::Builder::new()
        .name("busbar-executable-sha256".into())
        .spawn(executable_sha256);
}

/// Epoch seconds the process started, once [`mark_start`] ran.
pub(crate) fn started_at() -> Option<u64> {
    started_at_ms().map(|ms| ms / 1000)
}

/// Epoch milliseconds the process started, once [`mark_start`] ran (`/info.started_at_ms`).
pub(crate) fn started_at_ms() -> Option<u64> {
    PROCESS_START_MS.get().copied()
}

struct CatalogCacheEntry {
    key: u64,
    rows: Vec<PluginView>,

    misses: u64,

    inserted_at: u64,
}

const CATALOG_CACHE_TTL_SECS: u64 = 120;

static CATALOG_CACHE: OnceLock<Mutex<HashMap<PathBuf, CatalogCacheEntry>>> = OnceLock::new();

fn prune_catalog_cache(cache: &mut HashMap<PathBuf, CatalogCacheEntry>, now: u64) {
    cache.retain(|_, entry| {
        entry.inserted_at <= now && now.saturating_sub(entry.inserted_at) < CATALOG_CACHE_TTL_SECS
    });
}

fn catalog_cache() -> &'static Mutex<HashMap<PathBuf, CatalogCacheEntry>> {
    CATALOG_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

static CATALOG_SCAN_GATE: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

const CATALOG_SCAN_GATE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The shared plugin scan gate, within its bound. A prior scan that is not returning (a stale or
/// hung `plugins.dir` mount) answers this caller with a retryable `Unavailable`, before anything
/// changed, rather than hanging it too.
pub(crate) async fn scan_gate(
    operation: &'static str,
) -> Result<tokio::sync::MutexGuard<'static, ()>, AdminError> {
    match tokio::time::timeout(CATALOG_SCAN_GATE_WAIT, CATALOG_SCAN_GATE.lock()).await {
        Ok(guard) => Ok(guard),
        Err(_elapsed) => {
            diag_warn!(
                PLUGIN_CATALOG_SCAN_GATE_TIMEOUT,
                operation,
                wait = ?CATALOG_SCAN_GATE_WAIT,
                "plugin scan gate could not be acquired within the wait bound; a prior scan is \
                 not returning (e.g. a stale/hung plugins_dir mount). Answering with a retryable \
                 error rather than hanging this request too."
            );
            Err(AdminError::Unavailable(
                "the plugin directory scan is taking too long; try again shortly".to_string(),
            ))
        }
    }
}

/// The grammar the serving generation was read under: what a candidate's security fields are
/// read under for the authority pre-check (SECRET-SHORTHAND-BOOT §3.12). A generation decoded
/// without one (a fixture) admits no word, so a candidate that uses one counts as changed.
pub(crate) fn running_grammar(app: &App) -> busbar_kernel::config::Grammar {
    app.grammar.get().cloned().unwrap_or_else(|_| {
        busbar_kernel::config::Grammar::new(
            busbar_contract::secret_ref::Sugars::default(),
            std::collections::BTreeMap::new(),
            Vec::new(),
        )
    })
}

/// PHASE 1 FOR AN ADMIN READ (SECRET-SHORTHAND-BOOT §3.12, §3.14): with `Fetch::Reload`,
/// `plugins.fetch` is downloaded first, OUTSIDE the scan gate, so a download never holds
/// `GET /plugins` or validate behind it; then `plugins.dir` is scanned and judged INSIDE the gate,
/// on a blocking worker. The caller ran the authority pre-check before calling this. The grammar
/// is trimmed for an admin response: a refusal names the item and its cause, never a file.
pub(crate) async fn read_grammar(
    rules: std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>,
    plugins: busbar_kernel::config::PluginsCfg,
    blocked_metadata_hosts: Vec<String>,
    fetch: busbar_kernel::config::grammar::Fetch,
    operation: &'static str,
) -> Result<Arc<busbar_kernel::config::grammar::PreparedConfigRead>, AdminError> {
    read_grammar_pinned(
        rules,
        plugins,
        std::collections::BTreeMap::new(),
        blocked_metadata_hosts,
        fetch,
        operation,
    )
    .await
}

/// [`read_grammar`] for a read whose `plugins` block carries the Store's version `pins`: the
/// admission records them, as boot's does, so the typed read's own block (the pins not folded in)
/// and the build's block (folded or not) are judged against the same effective policy.
pub(crate) async fn read_grammar_pinned(
    rules: std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>,
    plugins: busbar_kernel::config::PluginsCfg,
    pins: std::collections::BTreeMap<String, String>,
    blocked_metadata_hosts: Vec<String>,
    fetch: busbar_kernel::config::grammar::Fetch,
    operation: &'static str,
) -> Result<Arc<busbar_kernel::config::grammar::PreparedConfigRead>, AdminError> {
    let joined = |join_err: tokio::task::JoinError| {
        diag_error!(
            ADMIN_STORE_TASK_JOIN_FAILED,
            operation,
            error = %join_err,
            "admin blocking task failed"
        );
        AdminError::Internal
    };
    if fetch == busbar_kernel::config::grammar::Fetch::Reload {
        let fetched = plugins.clone();
        tokio::task::spawn_blocking(move || {
            busbar_kernel::appbuild::fetch_for_read(&fetched, &blocked_metadata_hosts)
        })
        .await
        .map_err(joined)?
        .map_err(AdminError::Validation)?;
    }
    let gate = scan_gate(operation).await?;
    tokio::task::spawn_blocking(move || {
        let _gate = gate;
        phase_one(&plugins, &pins, fetch, operation, rules.as_ref())
    })
    .await
    .map_err(joined)?
}

/// Phase 1 over `plugins` (its own directory) with the Store's version `pins` (empty when the
/// caller already applied them to `plugins`), trimmed for an admin response. A refused scan is
/// logged in full for the operator and answered with its class.
pub(crate) fn phase_one(
    plugins: &busbar_kernel::config::PluginsCfg,
    pins: &std::collections::BTreeMap<String, String>,
    fetch: busbar_kernel::config::grammar::Fetch,
    operation: &'static str,
    rules: &dyn busbar_kernel::appbuild::RootRules,
) -> Result<Arc<busbar_kernel::config::grammar::PreparedConfigRead>, AdminError> {
    busbar_kernel::config::grammar::prepare_read_for(&busbar_kernel::config::grammar::PhaseOneIn {
        plugins,
        dir: Path::new(&plugins.dir),
        pins,
        fetch,
    }, rules)
    .map(busbar_kernel::config::grammar::PreparedConfigRead::trimmed)
    .map(Arc::new)
    .map_err(|refusal| {
        tracing::warn!(operation, refusal = %refusal, "the plugins: block's modules cannot be judged");
        AdminError::Validation(format!(
            "plugins: the modules this configuration's plugins: block admits cannot be judged; \
             {}",
            busbar_kernel::config::grammar::ADMIN_REPORT
        ))
    })
}

/// The serving generation's Store overlay, or why a reload-class read of an unlocked `config.yaml`
/// has none to reopen.
pub(crate) fn overlay_anchor(
    app: &App,
) -> Result<Arc<busbar_kernel::config::overlay::OverlayStore>, String> {
    app.overlay_path.clone().ok_or_else(|| {
        "running config has no Store overlay anchor; restart to bootstrap it".to_string()
    })
}

/// A RELOAD-CLASS READ OF THE DISK DOCUMENTS (SECRET-SHORTHAND-BOOT §3.11-3.12): `config.yaml` with
/// the Store's durable patches and plugin pins; the authority pre-check over its security fields,
/// before any fetch or scan; then its own phase 1 (`Fetch::Reload`); then the documents typed under
/// that grammar. `overlay` is the Store to reopen, or why there is none.
pub(crate) async fn read_disk_generation(
    current: &App,
    config_path: &Path,
    overlay: Result<Arc<busbar_kernel::config::overlay::OverlayStore>, String>,
    operation: &'static str,
) -> Result<busbar_kernel::appbuild::LoadedConfig, AdminError> {
    let env = busbar_kernel::config::EnvSubst::Strict;
    let read = busbar_kernel::appbuild::read_disk_candidate(
        config_path,
        current.providers_override.as_deref(),
        env,
        &*current.root_rules,
        overlay,
        &running_grammar(current),
    )
    .await
    .map_err(AdminError::Validation)?;
    busbar_kernel::config::security_policy::precheck(current, &read.candidate)?;
    let grammar = read_grammar_pinned(
        current.root_rules.clone(),
        read.candidate.plugins.clone(),
        read.pins().clone(),
        read.candidate.blocked_metadata_hosts.clone(),
        busbar_kernel::config::grammar::Fetch::Reload,
        operation,
    )
    .await?;
    read.typed_prepared(
        config_path,
        current.providers_override.as_deref(),
        env,
        &*current.root_rules,
        grammar,
    )
    .map_err(AdminError::Validation)
}

/// A file changed this recently may still change within the same timestamp tick, so its stat cannot
/// vouch for its bytes yet (git's "racy clean" rule); such a file is hashed by content.
#[cfg(any(unix, test))]
const FINGERPRINT_RACY_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

/// What identifies one archive's bytes without reading them: device, inode, length, mtime and
/// ctime (both to the nanosecond). A rewrite changes ctime (userspace cannot set it) and a
/// replace changes the inode, so equal keys mean equal bytes once the file is past the racy window.
///
/// The window is judged at `reference` (epoch seconds), the clock reading that keys the catalog
/// entry being proven, never a fresh reading per file: an unchanged archive then has one identity
/// for every read that proves that entry. Judged at each read's own clock, a just-written archive
/// switched from its content digest to its stat as it aged out of the window, so an unchanged
/// directory looked changed (an extra scan, or a torn-read retry inside one scan). `reference` is
/// at or before the read, so an archive settled at it is settled at the read.
#[cfg(unix)]
fn archive_stat_key(meta: &std::fs::Metadata, reference: u64) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;
    let changed = std::time::UNIX_EPOCH
        + std::time::Duration::new(
            u64::try_from(meta.ctime()).ok()?,
            u32::try_from(meta.ctime_nsec()).ok()?,
        );
    let settled = (std::time::UNIX_EPOCH + std::time::Duration::from_secs(reference))
        .duration_since(changed)
        .is_ok_and(|age| age >= FINGERPRINT_RACY_WINDOW);
    settled.then(|| {
        format!(
            "stat:{}:{}:{}:{}.{}:{}.{}",
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec()
        )
    })
}

#[cfg(not(unix))]
fn archive_stat_key(_: &std::fs::Metadata, _: u64) -> Option<String> {
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!(
            audit = "plugin_catalog_content_fingerprint",
            "no ctime on this platform; the plugin catalog fingerprint hashes archive bytes"
        );
    }
    None
}

/// One consistent catalog scan (DES-359 r3 L9): the directory fingerprint read before (`before`)
/// and after `scan` must agree, so the rows describe one directory state. A change between the two
/// reads retries the scan once; a second change answers 409. A fingerprint that cannot be read
/// after the scan leaves the rows unproven: they are returned with no settled fingerprint, so the
/// caller does not cache them.
fn consistent_scan<T>(
    before: u64,
    mut fingerprint: impl FnMut() -> std::io::Result<u64>,
    mut scan: impl FnMut() -> T,
) -> Result<(T, Option<u64>), AdminError> {
    let mut before = before;
    for _ in 0..2 {
        let rows = scan();
        match fingerprint() {
            Ok(after) if after == before => return Ok((rows, Some(after))),
            Ok(after) => before = after,
            Err(_) => return Ok((rows, None)),
        }
    }
    Err(AdminError::Conflict(
        "the plugins directory changed during the catalog read; retry the read".into(),
    ))
}

// Fingerprint only archives the admission scans. Unrelated files (including a Store's journal)
// must not invalidate inventory; archive bytes must, even with preserved size and mtime. A settled
// archive is keyed by its stat (no read); one changed within the racy window, or on a platform
// without ctime, is hashed by content (WASTE-CORE-LIFECYCLE W7). This runs on the transaction's
// blocking worker. `reference` is the clock reading the racy window is judged at (see
// `archive_stat_key`).
fn plugins_dir_fingerprint_at(
    dir: &Path,
    is_tarball: &dyn Fn(&str) -> bool,
    max_bytes: u64,
    reference: u64,
) -> std::io::Result<u64> {
    use busbar_contract::confined_path::{ConfinedPathError, ConfinedRoot, TrustedPath};
    let mut entries = Vec::new();
    // The plugins dir itself is operator configuration; every name listed in it is confined to
    // it, so an archive-named link planted there is never stat'ed or read through.
    let root = match ConfinedRoot::new(TrustedPath::internal(dir).as_path()) {
        Ok(root) => Some(root),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(root) = root {
        for entry in std::fs::read_dir(root.as_path())? {
            let entry = entry?;
            let name = entry.file_name();
            let file = name.to_str().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 plugin filename")
            })?;
            // `file_type` does not follow links: a link, dir or special file is not an archive.
            if !is_tarball(file) || !entry.file_type()?.is_file() {
                continue;
            }
            // `DirEntry::metadata` does not follow links either (no stat of a link target).
            let meta = entry.metadata()?;
            if !meta.is_file() {
                continue;
            }
            let identity = match archive_stat_key(&meta, reference) {
                Some(stat) => stat,
                None => {
                    let archive = match root.open(file) {
                        Ok(archive) => archive,
                        Err(ConfinedPathError::Symlink | ConfinedPathError::Escapes) => continue,
                        Err(e) => return Err(e.into()),
                    };
                    let bytes = operations::read_bounded(archive, max_bytes)?;
                    format!("sha256:{}", busbar_contract::redacted::sha256_hex(&bytes))
                }
            };
            entries.push((name, identity));
        }
    }
    entries.sort();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    entries.hash(&mut hasher);
    Ok(hasher.finish())
}

/// The fingerprint judged at the caller's current clock reading.
#[cfg(test)]
fn plugins_dir_fingerprint(
    dir: &Path,
    is_tarball: &dyn Fn(&str) -> bool,
    max_bytes: u64,
) -> std::io::Result<u64> {
    plugins_dir_fingerprint_at(dir, is_tarball, max_bytes, busbar_kernel::store::now())
}

pub fn auth_modules_compiled_in() -> Vec<&'static str> {
    vec![busbar_kernel::config::KEYS_MODULE]
}

const MAX_PLUGIN_FILENAME_LEN: usize = 256;

fn validate_plugin_filename(app: &App, file: &str) -> Result<String, AdminError> {
    validate_plugin_filename_judged(file, |file| {
        operations::admission(app)
            .map(|admission| admission.is_tarball(file))
            .map_err(AdminError::Validation)
    })
}

#[cfg(test)]
fn validate_plugin_filename_with(
    file: &str,
    is_tarball: impl FnOnce(&str) -> bool,
) -> Result<String, AdminError> {
    validate_plugin_filename_judged(file, |file| Ok(is_tarball(file)))
}

fn validate_plugin_filename_judged(
    file: &str,
    is_tarball: impl FnOnce(&str) -> Result<bool, AdminError>,
) -> Result<String, AdminError> {
    if file.is_empty() || file.len() > MAX_PLUGIN_FILENAME_LEN {
        return Err(AdminError::Validation(format!(
            "plugin filename must be 1..={MAX_PLUGIN_FILENAME_LEN} chars"
        ))
        .declared(Cond::InvalidFilename));
    }

    if file.contains('/') || file.contains('\\') || file.contains("..") {
        return Err(AdminError::Validation(
            "plugin filename must be a bare filename (no path separators or `..`)".into(),
        )
        .declared(Cond::InvalidFilename));
    }

    let path = std::path::Path::new(file);
    let mut comps = path.components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(c)), None) if c == std::ffi::OsStr::new(file) => {}
        _ => {
            return Err(AdminError::Validation(
                "plugin filename must be a single, normal path component".into(),
            )
            .declared(Cond::InvalidFilename));
        }
    }
    if !is_tarball(file)? {
        return Err(AdminError::Validation(
            "plugin filename must be a `.tar.gz` (or `.tgz`) signed plugin tarball".into(),
        )
        .declared(Cond::InvalidFilename));
    }
    Ok(file.to_string())
}

fn hook_health_projection(
    name: &str,
    cfg: Option<&HookCfg>,
    global_hooks: &[String],
    resolved_kind: Option<&str>,
    skipped_reason: Option<&str>,
) -> Result<HookHealthView, AdminError> {
    let cfg = cfg.ok_or_else(|| AdminError::not_found(format!("hook `{name}`")))?;
    let view = project_hook_view(name, cfg, global_hooks);
    let (reachable, detail) = match resolved_kind {
        Some("hook") => (Some(true), None),
        Some(kind) => (
            Some(false),
            Some(format!(
                "plugin '{}' resolves to kind '{}', not 'hook'",
                cfg.plugin, kind
            )),
        ),
        None => (
            Some(false),
            Some(match skipped_reason {
                Some(reason) => {
                    format!("plugin '{}' present but not loaded: {}", cfg.plugin, reason)
                }
                None => format!("plugin '{}' is not installed", cfg.plugin),
            }),
        ),
    };
    Ok(HookHealthView {
        name: name.to_string(),
        transport: view.transport,
        reachable,
        detail,
    })
}

#[cfg(test)]
#[path = "tests/hook_health_projection.rs"]
mod hook_health_projection_tests;

pub(crate) const MAX_SETTINGS_BYTES: usize = 64 * 1024;
pub(crate) const MAX_SETTINGS_KEYS: usize = 256;

pub(crate) const MAX_HOOK_NAME_LEN: usize = 256;

pub(crate) use busbar_kernel::governance::group_provision::build_with_group;

pub(crate) fn validate_hook_settings_size(
    settings: &busbar_contract::plugin_settings::Settings,
) -> Result<(), AdminError> {
    let count = settings.key_names().len();
    if count > MAX_SETTINGS_KEYS {
        return Err(AdminError::Validation(format!(
            "settings has too many keys ({}, max {MAX_SETTINGS_KEYS})",
            count
        )));
    }
    if let Ok(bytes) = settings.encode() {
        let seal = busbar_kernel::seal::lend();
        let bytes = bytes.expose(&seal);
        if bytes.len() > MAX_SETTINGS_BYTES {
            return Err(AdminError::Validation(format!(
                "settings too large ({} bytes, max {MAX_SETTINGS_BYTES})",
                bytes.len()
            )));
        }
    }
    Ok(())
}

/// A hook write's surface: the whole hook registry and global wiring the change leaves.
pub type HookSurface = (HashMap<String, HookCfg>, Vec<String>);

/// Judge a hook register or replace against the serving App and answer the hook surface it leaves.
/// It builds nothing: a file-backed busbar publishes the surface only as a fresh configuration
/// generation ([`build_with_registry`]), never as a clone of the serving App, whose native owners
/// no other generation may reuse.
pub fn build_with_hook(current: &App, name: &str, cfg: HookCfg) -> Result<HookSurface, AdminError> {
    if name.trim().is_empty() {
        return Err(AdminError::Validation("hook name must not be empty".into()));
    }

    if name.len() > MAX_HOOK_NAME_LEN {
        return Err(AdminError::Validation(format!(
            "hook name is {} chars; must be <= {MAX_HOOK_NAME_LEN}",
            name.len()
        )));
    }

    if busbar_kernel::config::is_reserved_hook_name(name) {
        return Err(AdminError::Validation(format!(
            "hook name `{name}` is reserved (an on_error terminal, the operator's auth word, or a \
             word an admitted hook image declares); pick another name"
        )));
    }

    validate_hook_settings_size(&cfg.settings)?;
    busbar_kernel::config_validate::validate_hook_timeout(name, cfg.timeout_ms)
        .map_err(AdminError::Validation)?;
    busbar_kernel::config_validate::validate_output_gate(name, &cfg)
        .map_err(AdminError::Validation)?;

    if cfg.plugin.trim().is_empty() {
        return Err(AdminError::Validation(
            "a hook must name a `kind: hook` plugin via `module:`".into(),
        ));
    }

    if cfg.kind == HookKind::Tap && cfg.prompt == PromptAccess::Rw {
        return Err(AdminError::Validation(
            "`prompt: rw` is invalid on a `kind: tap` hook (a tap cannot rewrite)".into(),
        ));
    }

    if let Some(existing) = current.hook_registry.get(name) {
        if existing.kind != cfg.kind || existing.prompt != cfg.prompt || existing.user != cfg.user {
            return Err(AdminError::Conflict(format!(
                "hook `{name}` already exists with different kind/prompt/user grants; grants are \
                 immutable — delete and re-register to change them"
            ))
            .declared(Cond::GrantChange));
        }
    }

    let mut registry = current.hook_registry.clone();
    let mut global_hooks = current.global_hooks.clone();
    let is_global = cfg.global;
    registry.insert(name.to_string(), cfg);
    if is_global {
        if !global_hooks.iter().any(|n| n == name) {
            global_hooks.push(name.to_string());
        }
    } else {
        global_hooks.retain(|n| n != name);
    }
    Ok((registry, global_hooks))
}

/// A hook surface over a busbar started without config files (ephemeral mode), which has no disk
/// base to build a fresh generation on: the serving App with `surface` installed, judged by the
/// root's rules exactly as before. A native root refuses it there (its rules reject any copy of
/// the serving generation), so it never reaches publication.
pub fn ephemeral_hook_candidate(current: &App, surface: HookSurface) -> Result<App, AdminError> {
    let mut next = current.clone();
    next.config_version = current.config_version.wrapping_add(1);
    (next.hook_registry, next.global_hooks) = surface;
    Arc::clone(&next.root_rules)
        .check_built(&mut next)
        .map_err(AdminError::Validation)?;
    Ok(next)
}

/// Judge a hook delete against the serving App and answer the hook surface it leaves (built and
/// published as [`build_with_hook`]'s is).
pub fn build_without_hook(current: &App, name: &str) -> Result<HookSurface, AdminError> {
    if !current.hook_registry.contains_key(name) {
        return Err(AdminError::not_found(format!("hook `{name}`")));
    }
    let mut registry = current.hook_registry.clone();
    let mut global_hooks = current.global_hooks.clone();
    registry.remove(name);
    global_hooks.retain(|n| n != name);
    Ok((registry, global_hooks))
}

pub(crate) async fn count_keys_bound_to(app: &App, group: &str) -> Result<usize, AdminError> {
    let Some(gov) = &app.governance else {
        return Ok(0);
    };

    Ok(gov
        .all_keys_async().await
        .map_err(|e| {
            diag_error!(GROUP_DELETE_KEY_READ_FAILED, group = %group, error = %e, "group delete: cannot read keys to check bindings");
            AdminError::Internal
        })?
        .into_iter()
        .filter(|k| k.group.as_deref() == Some(group))
        .count())
}

pub(crate) fn build_without_group(
    current: &App,
    name: &str,
    bound_keys: usize,
) -> Result<App, AdminError> {
    if !current.groups_registry.contains_key(name) {
        return Err(AdminError::not_found(format!("group `{name}`")));
    }

    if bound_keys > 0 {
        return Err(AdminError::Conflict(format!(
            "cannot delete group `{name}`: {bound_keys} key(s) are still bound to it; rebind those \
             keys to another group (PATCH /api/v1/admin/keys/{{id}} with `group`) or delete them \
             first"
        ))
        .declared(Cond::BoundKeys));
    }
    let mut groups = current.groups_registry.clone();
    groups.remove(name);

    let mut errors = Vec::new();
    busbar_kernel::config::groups::validate_groups(
        &groups,
        &|p| busbar_kernel::governance::group_provision::member_set_known(current, p),
        &mut errors,
    );
    if !errors.is_empty() {
        return Err(AdminError::Conflict(format!(
            "cannot delete group `{name}`: {} (re-parent or remove the referencing group first)",
            errors.join("; ")
        ))
        .declared(Cond::StillParent));
    }
    let mut next = current.clone();
    next.config_version = current.config_version.wrapping_add(1);
    next.replace_groups(groups).map_err(|errors| {
        AdminError::Validation(format!(
            "cannot delete group `{name}`: {}",
            errors.join("; ")
        ))
    })?;
    Ok(next)
}

fn validate_hook_registry(
    registry: &std::collections::HashMap<String, HookCfg>,
    global_hooks: &[String],
) -> Result<(), AdminError> {
    for (name, cfg) in registry {
        if cfg.plugin.trim().is_empty() {
            return Err(AdminError::Validation(format!(
                "hook `{name}` must name a `kind: hook` plugin via `module:`"
            )));
        }
        if cfg.kind == HookKind::Tap && cfg.prompt == PromptAccess::Rw {
            return Err(AdminError::Validation(format!(
                "hook `{name}` sets `prompt: rw` on a `kind: tap` (a tap cannot rewrite)"
            )));
        }
    }
    let defaults: Vec<&str> = registry
        .iter()
        .filter(|(_, h)| h.default)
        .map(|(n, _)| n.as_str())
        .collect();
    if defaults.len() > 1 {
        return Err(AdminError::Validation(format!(
            "snapshot has more than one `default: true` hook: {}",
            defaults.join(", ")
        )));
    }
    for g in global_hooks {
        if !registry.contains_key(g) {
            return Err(AdminError::Validation(format!(
                "snapshot wires unknown global hook `{g}`"
            )));
        }
    }
    Ok(())
}

/// What a hook write answers when the configuration candidate it built was refused
/// (DES-NATIVE-HOOKS-PARITY r3 B.2(2)): the edited hook's own refused open is `hook_no_ack`
/// with the hook's words; another instance's refused open is `config_candidate_refused`, cause
/// `instance_open_failed`, naming it (never blaming the edited hook); any other refusal of the
/// candidate is `config_candidate_refused`, cause `candidate_invalid`. `edited` is the hook the
/// write opens (`None` for a delete, which opens nothing of its own). Nothing was committed.
pub(crate) fn hook_candidate_refusal(edited: Option<&str>, refused: AdminError) -> AdminError {
    use busbar_kernel::config::open_refusal;
    let AdminError::Validation(text) = refused else {
        return refused;
    };
    let hook = busbar_plugin_sdk::types::KindCode::Hook.word();
    if let Some(own) = edited.and_then(|name| open_refusal::own(&text, hook, name)) {
        return AdminError::plugin_text(
            crate::v1::contract::taxonomy::Cond::HookNoAck,
            Some(own.to_owned()),
            None,
            None,
        );
    }
    match open_refusal::first(&text) {
        Some(line) => AdminError::CandidateRefused {
            cause: "instance_open_failed",
            detail: line.to_owned(),
        },
        None => AdminError::CandidateRefused {
            cause: "candidate_invalid",
            detail: text,
        },
    }
}

/// A hook surface change's candidate (a config rollback's retained surface; a hook register,
/// replace, settings edit or delete): the hook surface over the current disk documents and Store
/// overlay, read, resolved, built and judged exactly as a reload is. It is never a clone of the
/// serving generation: a clone carries that generation's native owners, which the root's rules
/// refuse for any other version, and it would skip the build's validation of the new surface
/// against current reality.
pub(crate) async fn build_with_registry(
    current: &App,
    registry: std::collections::HashMap<String, HookCfg>,
    global_hooks: Vec<String>,
    operation: &'static str,
) -> Result<
    (
        App,
        Option<busbar_kernel::GovCredentialRotation>,
        busbar_kernel::InstalledLimits,
    ),
    AdminError,
> {
    validate_hook_registry(&registry, &global_hooks)?;
    let (Some(config_path), Some(_)) =
        (current.config_path.clone(), current.providers_path.as_ref())
    else {
        return Err(AdminError::Validation(format!(
            "this busbar was started without config files (ephemeral mode); `{operation}` has \
             no disk base to build the hook surface's configuration generation on"
        )));
    };
    let mut loaded =
        read_disk_generation(current, &config_path, overlay_anchor(current), operation).await?;
    let mut cfg = loaded.disk_candidate().map_err(AdminError::Validation)?;
    let base_hook_names = loaded.resource_ownership.hook_names().clone();
    let base_group_names = loaded.resource_ownership.group_names().clone();
    if let Some(doc) = loaded.overlay_doc.take() {
        busbar_kernel::config::overlay::merge_into(&mut cfg, doc);
    }
    cfg.hooks = registry;
    cfg.global_hooks = global_hooks;
    let (mut next, rotate, limits) = Box::pin(busbar_kernel::build_app_from_config(
        cfg,
        loaded.deploy.plugins.clone(),
        loaded.overlay_path,
        base_hook_names,
        base_group_names,
        (Some(config_path), Some(loaded.providers_path)),
        Some(current),
        &current.root_rules,
    ))
    .await
    .map_err(AdminError::Validation)?;
    busbar_kernel::config::readback::ConfiguredView::capture_documents(
        &mut next,
        &loaded.deploy,
        &loaded.defs,
    );
    Ok((next, rotate, limits))
}

/// A group change's candidate (admin group create, replace, patch and delete; mint
/// auto-provisioning): the candidate group tree over the current disk documents and Store overlay,
/// read, resolved, built and judged exactly as a reload is. `groups` is the whole tree the change
/// leaves, already judged by [`build_with_group`] / [`build_without_group`]. Never a clone of the
/// serving App: a clone carries the serving generation's native owners (its workers already
/// running, its auth chains bound to the serving epoch), which no publication may reuse.
pub(crate) async fn build_with_groups(
    current: &App,
    groups: std::collections::BTreeMap<String, busbar_kernel::config::GroupCfg>,
    operation: &'static str,
) -> Result<
    (
        App,
        Option<busbar_kernel::GovCredentialRotation>,
        busbar_kernel::InstalledLimits,
    ),
    AdminError,
> {
    let (Some(config_path), Some(_)) =
        (current.config_path.clone(), current.providers_path.as_ref())
    else {
        return Err(AdminError::Validation(
            "this busbar was started without config files (ephemeral mode); a group change has \
             no disk base to build its configuration generation on"
                .into(),
        ));
    };
    let mut loaded =
        read_disk_generation(current, &config_path, overlay_anchor(current), operation).await?;
    let mut cfg = loaded.disk_candidate().map_err(AdminError::Validation)?;
    let base_hook_names = loaded.resource_ownership.hook_names().clone();
    let base_group_names = loaded.resource_ownership.group_names().clone();
    if let Some(doc) = loaded.overlay_doc.take() {
        busbar_kernel::config::overlay::merge_into(&mut cfg, doc);
    }
    cfg.groups = groups;
    let (mut next, rotate, limits) = Box::pin(busbar_kernel::build_app_from_config(
        cfg,
        loaded.deploy.plugins.clone(),
        loaded.overlay_path,
        base_hook_names,
        base_group_names,
        (Some(config_path), Some(loaded.providers_path)),
        Some(current),
        &current.root_rules,
    ))
    .await
    .map_err(AdminError::Validation)?;
    busbar_kernel::config::readback::ConfiguredView::capture_documents(
        &mut next,
        &loaded.deploy,
        &loaded.defs,
    );
    Ok((next, rotate, limits))
}

/// An admin-chain change's candidate (`PUT /admin-auth`): the current disk documents and Store
/// overlay with `admin_auth` as the chain, read, resolved (each name joined to its definition, as
/// at boot), built and judged exactly as a reload is. Never a clone of the serving App: the clone's
/// native admin chains are bound to the serving generation, so a chain change needs its own
/// generation, whose native admin positions are installed for the new chain.
pub(crate) async fn build_with_admin_auth(
    current: &App,
    admin_auth: Vec<String>,
) -> Result<
    (
        App,
        Option<busbar_kernel::GovCredentialRotation>,
        busbar_kernel::InstalledLimits,
    ),
    AdminError,
> {
    let (Some(config_path), Some(_)) =
        (current.config_path.clone(), current.providers_path.as_ref())
    else {
        return Err(AdminError::Validation(
            "this busbar was started without config files (ephemeral mode); an admin_auth change \
             has no disk base to build its configuration generation on"
                .into(),
        ));
    };
    let mut loaded = read_disk_generation(
        current,
        &config_path,
        overlay_anchor(current),
        "auth.admin_chain_put",
    )
    .await?;
    let Some(auth) = loaded.deploy.auth.as_mut() else {
        return Err(AdminError::Validation(
            "config.yaml has no `auth:` block; set `auth.admin_auth` in config.yaml and restart"
                .into(),
        ));
    };
    auth.admin_auth.clone_from(&admin_auth);
    // The overlay's root section carries the chain (the one the handler then stores): the disk
    // candidate applies that root over the file, so a chain an earlier PUT stored never wins
    // over this one.
    loaded
        .overlay_doc
        .get_or_insert_with(Default::default)
        .root
        .get_or_insert_with(Default::default)
        .admin_auth = Some(admin_auth);
    let mut cfg = loaded.disk_candidate().map_err(AdminError::Validation)?;
    let base_hook_names = loaded.resource_ownership.hook_names().clone();
    let base_group_names = loaded.resource_ownership.group_names().clone();
    if let Some(doc) = loaded.overlay_doc.take() {
        busbar_kernel::config::overlay::merge_into(&mut cfg, doc);
    }
    let (mut next, rotate, limits) = Box::pin(busbar_kernel::build_app_from_config(
        cfg,
        loaded.deploy.plugins.clone(),
        loaded.overlay_path,
        base_hook_names,
        base_group_names,
        (Some(config_path), Some(loaded.providers_path)),
        Some(current),
        &current.root_rules,
    ))
    .await
    .map_err(AdminError::Validation)?;
    busbar_kernel::config::readback::ConfiguredView::capture_documents(
        &mut next,
        &loaded.deploy,
        &loaded.defs,
    );
    Ok((next, rotate, limits))
}

const MAX_INSPECT_SCHEMA_JSON_DEPTH: u32 = 64;

fn schema_json_within_bounds(text: &str) -> Result<(), String> {
    if text.len() > MAX_INSPECT_SCHEMA_JSON_BYTES {
        return Err(format!(
            "manifest settings_schema is {} bytes, exceeding the {}-byte cap",
            text.len(),
            MAX_INSPECT_SCHEMA_JSON_BYTES
        ));
    }
    let mut depth: u32 = 0;
    let mut in_string = false;
    let mut escape = false;
    for b in text.bytes() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_INSPECT_SCHEMA_JSON_DEPTH {
                    return Err(format!(
                        "manifest settings_schema nests deeper than the {MAX_INSPECT_SCHEMA_JSON_DEPTH}-level cap"
                    ));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn manifest_schema_url_and_error(
    name: &str,
    settings_schema: Option<&str>,
) -> (Option<String>, Option<String>) {
    let Some(s) = settings_schema else {
        return (None, None);
    };
    let url = Some(format!(
        "{}/plugins/{name}/schema",
        crate::v1::contract::ADMIN_PREFIX
    ));
    (url, manifest_schema(Some(s)).1)
}

pub(crate) fn manifest_schema(text: Option<&str>) -> (Option<serde_json::Value>, Option<String>) {
    let Some(text) = text else {
        return (None, None);
    };
    if let Err(error) = schema_json_within_bounds(text) {
        return (None, Some(error));
    }
    match serde_json::from_str(text) {
        Ok(schema) => (Some(schema), None),
        Err(error) => (
            None,
            Some(format!(
                "manifest settings_schema is not valid JSON: {error}"
            )),
        ),
    }
}

fn check_inspect_tarball_size(size: usize, cap: u64) -> Result<(), AdminError> {
    if size as u64 > cap {
        return Err(AdminError::Validation(format!(
            "decoded tarball is {} bytes, exceeding the {cap}-byte cap",
            size
        )));
    }
    Ok(())
}

pub(crate) fn inspect_plugin_view(
    manifest: busbar_kernel::admission::Stated,
    judged: busbar_kernel::admission::Judged,
    restart_default: impl FnOnce(&str) -> bool,
) -> serde_json::Value {
    use busbar_kernel::admission::Judged;
    let declaration_available = !matches!(&judged, Judged::Rejected { .. });
    let trust = match judged {
        Judged::Trusted { .. } => "trusted",
        Judged::Allowed => "unverified",
        Judged::Rejected { .. } => "rejected",
    };

    let (schema, schema_error) = manifest_schema(manifest.settings_schema.as_deref());

    serde_json::json!({
        "configuration": super::plugin_configuration::configuration(&manifest.kind, manifest.configuration.as_ref(), "manifest", declaration_available),
        "name": manifest.name,
        "version": manifest.version,
        "kind": manifest.kind,
        "schema": schema,
        "schema_error": schema_error,
        "trust": crate::v1::contract::PluginTrustView::from_verification(manifest.signature_present, trust, &Default::default()),
        "source": "manifest",
        "restart_required_default": restart_default(&manifest.kind),
    })
}

fn plugin_inventory_view(row: busbar_kernel::admission::Inventoried) -> PluginView {
    let trust = if row.status == "ready" {
        if row.signature == "first-party" || row.signature.starts_with("publisher:") {
            Some("trusted")
        } else {
            Some("unverified")
        }
    } else if row.stated.is_some() {
        Some("rejected")
    } else {
        None
    };
    let name = row
        .stated
        .as_ref()
        .map(|m| m.name.clone())
        .unwrap_or_else(|| row.file.clone());

    let r#type = match row.stated.as_ref().map(|m| m.kind.as_str()) {
        Some("secret") => "secret",
        Some("auth") => "auth",
        Some("hook") => "hook",
        Some("export") => "export",
        Some("transport") => "transport",
        Some("plane") => "plane",
        Some("store") => "store",
        _ => "unknown",
    };

    let (schema_url, schema_error) = match row.stated.as_ref() {
        Some(m) => manifest_schema_url_and_error(&name, m.settings_schema.as_deref()),
        None => (None, None),
    };
    PluginView {
        name,
        r#type,
        loader: "dynamic-library",
        active: None,
        target: Some(row.file.clone()),
        file: Some(row.file.clone()),
        archive_sha256: None,
        has_schema: schema_url.is_some(),
        fips: None,
        version: row.stated.as_ref().map(|m| m.version.clone()),
        publisher: row.stated.as_ref().map(|m| m.publisher.clone()),
        interface_version: row.stated.as_ref().map(|m| m.abi_version),
        trust: trust.map(|verdict| {
            crate::v1::contract::PluginTrustView::from_verification(
                row.stated.as_ref().is_some_and(|m| m.signature_present),
                verdict,
                &Default::default(),
            )
        }),
        valid: Some(row.status == "ready"),
        error: (row.status != "ready").then(|| row.status.clone()),
        schema_url,
        schema_error,
        configuration: Some(super::plugin_configuration::configuration(
            row.stated.as_ref().map_or("", |m| m.kind.as_str()),
            row.stated.as_ref().and_then(|m| m.configuration.as_ref()),
            "installed_archive",
            row.status == "ready" && r#type != "unknown",
        )),
    }
}

enum PluginQuery {
    Auth,
    Hooks,
    Store,
    Secret,
    Catalog(&'static str),
}

fn plugin_query(ptype: &str) -> Result<PluginQuery, AdminError> {
    match ptype {
        "auth" => Ok(PluginQuery::Auth),
        "hooks" => Ok(PluginQuery::Hooks),
        "store" | "db" => Ok(PluginQuery::Store),
        "secret" => Ok(PluginQuery::Secret),
        "export" => Ok(PluginQuery::Catalog("export")),
        "plane" => Ok(PluginQuery::Catalog("plane")),
        "transport" => Ok(PluginQuery::Catalog("transport")),
        "" => Err(AdminError::Validation(
            "the `type` query parameter is required: `auth`, `hooks`, `secret`, `store`, \
             `export`, `plane`, or `transport`"
                .into(),
        )
        .declared(Cond::MissingRequiredQuery)),
        other => Err(AdminError::Validation(format!(
            "unknown plugin type `{other}`: expected `auth`, `hooks`, `secret`, `store`, `export`, `plane`, or `transport`"
        ))),
    }
}

fn catalog_rows_of_kind(
    rows: Vec<PluginView>,
    kind: &'static str,
) -> impl Iterator<Item = PluginView> {
    rows.into_iter().filter(move |row| row.r#type == kind)
}

fn validated_snapshot(
    history: Option<&busbar_kernel::cost::History>,
    key: busbar_kernel::cost::EntryKey,
) -> Result<busbar_kernel::cost::EntryKey, AdminError> {
    let history = history
        .filter(|history| !history.is_empty())
        .ok_or_else(|| {
            AdminError::Validation(
                "as_of names a rate-card history snapshot; this node has resolved no \
             rate-card history to snapshot"
                    .into(),
            )
        })?;
    if history.entry(&key).is_none() {
        return Err(AdminError::Validation(format!(
            "as_of {} does not name a known rate-card history entry; an unknown snapshot \
             is refused, never interpreted as a list position",
            key.hex()
        )));
    }
    Ok(key)
}

pub(crate) struct AdminService {
    app: Arc<App>,

    rate_history: Option<Arc<busbar_kernel::cost::History>>,
}

#[path = "service_operations.rs"]
mod operations;
#[cfg(test)]
pub(crate) use operations::library_entry_views;
#[cfg(test)]
pub(crate) use operations::refused as admission_refused;
pub(crate) use operations::{parse_utc_day, SeriesSpec, UsageDim};

pub(crate) fn project_hook_view(name: &str, cfg: &HookCfg, global_hooks: &[String]) -> HookView {
    {
        let (transport_kind, target) = if cfg.plugin.trim().is_empty() {
            ("none", None)
        } else {
            ("plugin", Some(cfg.plugin.clone()))
        };
        HookView {
            name: name.to_string(),
            kind: match cfg.kind {
                HookKind::Tap => "tap",
                HookKind::Gate => "gate",
            },
            transport: HookTransportView {
                kind: transport_kind,
                target,
            },
            prompt: match cfg.prompt {
                PromptAccess::No => "no",
                PromptAccess::Ro => "ro",
                PromptAccess::Rw => "rw",
            },
            user: match cfg.user {
                UserAccess::No => "no",
                UserAccess::Ro => "ro",
            },
            priority: cfg.priority,

            phase: cfg.phase.iter().copied().map(HookStage::as_str).collect(),
            fires_at: cfg
                .resolved_stages()
                .into_iter()
                .map(HookStage::as_str)
                .collect(),
            on_error: cfg.on_error().to_owned(),
            on_empty: cfg.on_empty.as_ref().map(|fallback| match fallback {
                busbar_kernel::config::PolicyOnError::Weighted => "weighted",
                busbar_kernel::config::PolicyOnError::Reject => "reject",
                busbar_kernel::config::PolicyOnError::First => "first",
            }),
            signals: cfg.signals.iter().map(|signal| signal.name()).collect(),
            timeout_ms: cfg.timeout_ms,
            settings_keys: settings_keys(&cfg.settings),
            global: cfg.global || global_hooks.iter().any(|n| n == name),
            default: cfg.default,
            groups: cfg.groups.clone(),
            attachments: Vec::new(),
            status: None,
            health: None,
        }
    }
}

fn plane_named_def_list(
    section: NamedMapSection,
    app: &busbar_kernel::state::App,
) -> Vec<NamedDefView> {
    busbar_kernel::plane_driver::registry::plane_decl_for_config_section(section.key())
        .and_then(|d| d.named_def_list.map(|f| (d, f)))
        .map_or_else(Vec::new, |(d, f)| {
            f(
                d,
                app as &dyn busbar_kernel::plane_driver::slots::PlaneSlots,
            )
        })
}

fn plane_named_def_get(
    section: NamedMapSection,
    app: &busbar_kernel::state::App,
    name: &str,
) -> Option<NamedDefView> {
    busbar_kernel::plane_driver::registry::plane_decl_for_config_section(section.key())
        .and_then(|d| d.named_def_get.map(|f| (d, f)))
        .and_then(|(d, f)| {
            f(
                d,
                app as &dyn busbar_kernel::plane_driver::slots::PlaneSlots,
                name,
            )
        })
}

#[cfg(test)]
#[path = "tests/service_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
mod filename_policy_order_tests {
    use super::*;

    #[test]
    fn unsafe_plugin_names_are_refused_before_admission_is_consulted() {
        let consulted = std::cell::Cell::new(false);
        for file in [
            "",
            "../plain.tar.gz",
            "sub/plain.tar.gz",
            "sub\\plain.tar.gz",
        ] {
            let error = validate_plugin_filename_judged(file, |_| {
                consulted.set(true);
                Err(AdminError::Internal)
            });
            assert!(
                matches!(&error, Err(e) if matches!(e.bare(), AdminError::Validation(_))),
                "{file}"
            );
            assert!(
                !consulted.get(),
                "unsafe names never reach the policy lookup"
            );
        }
    }

    #[test]
    fn a_safe_plugin_name_reports_the_missing_installed_policy() {
        let cfg = busbar_kernel::config::PluginsCfg::default();
        let error = validate_plugin_filename_judged("plain.tar.gz", |file| {
            operations::resolve_admission(&cfg, None)
                .map(|admission| admission.is_tarball(file))
                .map_err(AdminError::Validation)
        });
        assert!(matches!(error, Err(AdminError::Validation(ref message))
            if message == "no plugin trust policy is installed (the composition root's)"));
    }
}

#[cfg(test)]
#[path = "tests/usage_series_tests.rs"]
mod usage_series_tests;
