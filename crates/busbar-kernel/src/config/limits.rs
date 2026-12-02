// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

use super::hooks::default_policy_timeout_ms;
use super::sections::{AdvancedCfg, OutboundCfg};

pub const DEFAULT_UPSTREAM_REQUEST_TIMEOUT_SECS: u64 = 300;

pub const DEFAULT_REQUEST_BODY_MAX_BYTES: usize = 32 * 1024 * 1024;

pub const REQUEST_BODY_MAX_BYTES_FLOOR: usize = 64 * 1024;

pub const REQUEST_BODY_MAX_BYTES_CEIL: usize = 1024 * 1024 * 1024;

pub const DEFAULT_IDLE_CONNS_PER_HOST: usize = DEFAULT_MAX_INBOUND_CONCURRENT;

const _: () = assert!(
    DEFAULT_IDLE_CONNS_PER_HOST >= DEFAULT_MAX_INBOUND_CONCURRENT,
    "the default idle cap must cover the admissible working set"
);

pub const DEFAULT_IDLE_CONN_TIMEOUT_SECS: u64 = 300;

pub const DEFAULT_MAX_INBOUND_CONCURRENT: usize = 8192;

pub const DEFAULT_HARD_DOWN_COOLDOWN_SECS: u64 = 1800;

pub const DEFAULT_MAX_HONORED_RETRY_AFTER_SECS: u64 = 86_400;

pub const DEFAULT_UPSTREAM_ERROR_BODY_MAX_BYTES: usize =
    busbar_kernel_egress::upstream::UPSTREAM_ERROR_BODY_MAX_BYTES_DEFAULT;

pub const DEFAULT_PLUGIN_FETCH_MAX_BYTES: usize = 256 * 1024 * 1024;

pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;

pub const DEFAULT_REQUEST_BODY_READ_TIMEOUT_SECS: u64 = 30;

pub const DEFAULT_KEY_GAUGE_LIMIT: usize = 2000;

pub const DEFAULT_USAGE_FLUSH_INTERVAL_MS: u64 = 100;

/// The least `advanced.usage_flush_interval_ms` the writer can honour. The writer loop
/// (`governance::run_budget_flusher`) waits `tokio::time::sleep(interval)` between passes, and
/// Tokio's timer has a resolution of one millisecond (`runtime/time/mod.rs`: "The driver has a
/// resolution of one millisecond"). A wait of 0 completes at once, so the loop would run its store
/// passes back to back, and the same tick is the engine's housekeeping tick and the bound on what a
/// crash can lose. The interval is written in whole milliseconds, so 1 is the shortest wait there
/// is. The store has no commit period of its own that would set a higher floor.
pub const MIN_USAGE_FLUSH_INTERVAL_MS: u64 = 1;

/// The interval the writer uses for the configured `advanced.usage_flush_interval_ms`, and the one
/// log line when it was converted (a value below [`MIN_USAGE_FLUSH_INTERVAL_MS`] becomes it). The
/// caller logs the line; boot and every configuration apply say the same thing.
#[must_use]
pub fn effective_usage_flush_interval_ms(configured: u64) -> (u64, Option<String>) {
    if configured < MIN_USAGE_FLUSH_INTERVAL_MS {
        (
            MIN_USAGE_FLUSH_INTERVAL_MS,
            Some(format!(
                "advanced.usage_flush_interval_ms: {configured} is below the shortest wait the \
                 flush loop can make ({MIN_USAGE_FLUSH_INTERVAL_MS} ms); using \
                 {MIN_USAGE_FLUSH_INTERVAL_MS} ms"
            )),
        )
    } else {
        (configured, None)
    }
}

/// Longest rest of a claim retention scope after a complete sweep pass. It
/// bounds how long a lapsed claim's row may linger; redeem refuses a lapsed
/// claim by its own TimeGuard whatever the sweep timing.
pub const DEFAULT_CLAIM_SWEEP_MAX_REST_SECS: u64 = 60;

pub const DEFAULT_PROBE_INTERVAL_SECS: u64 = 30;

pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 5;

pub fn default_upstream_request_timeout_secs() -> u64 {
    DEFAULT_UPSTREAM_REQUEST_TIMEOUT_SECS
}
pub fn default_request_body_max_bytes() -> usize {
    DEFAULT_REQUEST_BODY_MAX_BYTES
}
pub fn default_idle_conns_per_host() -> usize {
    DEFAULT_IDLE_CONNS_PER_HOST
}
pub fn default_idle_conn_timeout_secs() -> u64 {
    DEFAULT_IDLE_CONN_TIMEOUT_SECS
}
pub fn default_max_inbound_concurrent() -> usize {
    DEFAULT_MAX_INBOUND_CONCURRENT
}

pub fn default_max_keys_per_principal() -> usize {
    0
}

pub fn default_max_auto_provisioned_groups() -> usize {
    0
}
pub fn default_hard_down_cooldown_secs() -> u64 {
    DEFAULT_HARD_DOWN_COOLDOWN_SECS
}
pub fn default_max_honored_retry_after_secs() -> u64 {
    DEFAULT_MAX_HONORED_RETRY_AFTER_SECS
}
pub fn default_upstream_error_body_max_bytes() -> usize {
    DEFAULT_UPSTREAM_ERROR_BODY_MAX_BYTES
}
pub fn default_tls_handshake_timeout_secs() -> u64 {
    DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS
}
pub fn default_request_body_read_timeout_secs() -> u64 {
    DEFAULT_REQUEST_BODY_READ_TIMEOUT_SECS
}
pub fn default_key_gauge_limit() -> usize {
    DEFAULT_KEY_GAUGE_LIMIT
}
pub fn default_usage_flush_interval_ms() -> u64 {
    DEFAULT_USAGE_FLUSH_INTERVAL_MS
}
pub fn default_probe_interval_secs() -> u64 {
    DEFAULT_PROBE_INTERVAL_SECS
}
pub fn default_probe_timeout_secs() -> u64 {
    DEFAULT_PROBE_TIMEOUT_SECS
}

pub fn default_caller_watch_reauth_s() -> u64 {
    60
}

pub fn default_plane_watch_lines() -> usize {
    256
}
pub fn default_watch_memory_bytes() -> usize {
    16 << 20
}

/// The `limits:` block — global operational caps. Each field defaults to its historical behavior,
/// so an absent field (or an absent block) changes nothing. Optional opt-in caps default to unset.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LimitsCfg {
    #[serde(default = "default_caller_watch_reauth_s")]
    pub caller_watch_reauth_s: u64,
    #[serde(default = "default_plane_watch_lines")]
    pub plane_watch_lines: usize,
    #[serde(default = "default_watch_memory_bytes")]
    pub watch_memory_bytes: usize,
    #[serde(default = "default_upstream_request_timeout_secs")]
    pub upstream_request_timeout_secs: u64,
    /// Max accepted inbound body (bytes). COUPLED: also drives the egress translate-body cap
    /// (`limits::translate_body_max_bytes`) — one knob feeds both so an accepted request is
    /// always buffer-translatable on egress.
    #[serde(default = "default_request_body_max_bytes")]
    pub request_body_max_bytes: usize,
    #[serde(default = "default_idle_conns_per_host")]
    pub idle_conns_per_host: usize,
    /// Idle keep-alive lifetime (seconds) for idle upstream connections; the default's doc gives the
    /// 300s (vs reqwest's implicit 90s) rationale.
    #[serde(default = "default_idle_conn_timeout_secs")]
    pub idle_conn_timeout_secs: u64,
    /// Data requests in flight; the admin listener keeps up to 32 more (one per 16 data places, at
    /// least 1), so an operator is still served while data is full. As in 1.5.5, where the cap
    /// wrapped the data router alone. Omission uses 8192. At most `Semaphore::MAX_PERMITS`.
    /// Set `0` for unlimited request count.
    #[serde(default = "default_max_inbound_concurrent")]
    pub max_inbound_concurrent: usize,
    /// Cap on how many keys may be BOUND TO ONE GROUP — the anti-sprawl mitigation for self-service
    /// minting. Because a `user:<sub>` leaf group IS the principal, this is
    /// effectively "max keys per principal": a self-issued mint into a group already holding this
    /// many keys is a `409`. `0` (default) = UNLIMITED (today's behavior — an absent knob changes
    /// nothing). Enforced at `POST /keys` only; keys already present are never retroactively revoked.
    #[serde(default = "default_max_keys_per_principal")]
    pub max_keys_per_principal: usize,
    /// Cap on how many groups `POST /keys` may AUTO-PROVISION (`parent:` self-service). The
    /// key-count cap bounds keys per group but says nothing about the number of GROUPS, so a
    /// `mint`-scope credential could grow the limit tree without bound — every new `user:<sub>`
    /// leaf is a new bucket in the enforcement chain, the version log and the persisted overlay
    /// Counted over the WHOLE runtime (overlay) group set, since that is what
    /// auto-provisioning grows. `0` (default) = UNLIMITED (an absent knob changes nothing).
    /// Explicitly configured groups are unaffected: the ceiling gates auto-provisioning only.
    #[serde(default = "default_max_auto_provisioned_groups")]
    pub max_auto_provisioned_groups: usize,
    #[serde(default = "default_hard_down_cooldown_secs")]
    pub hard_down_cooldown_secs: u64,
    #[serde(default = "default_upstream_error_body_max_bytes")]
    pub upstream_error_body_max_bytes: usize,
    #[serde(default = "default_tls_handshake_timeout_secs")]
    pub tls_handshake_timeout_secs: u64,
    /// Max time (seconds) allowed BETWEEN inbound request-body frames before the connection is
    /// dropped - the slow-loris body defense the header-read timeout does not cover. See
    /// `DEFAULT_REQUEST_BODY_READ_TIMEOUT_SECS`.
    #[serde(default = "default_request_body_read_timeout_secs")]
    pub request_body_read_timeout_secs: u64,
    #[serde(default = "default_max_honored_retry_after_secs")]
    pub max_honored_retry_after_secs: u64,
}

impl Default for LimitsCfg {
    fn default() -> Self {
        Self {
            caller_watch_reauth_s: default_caller_watch_reauth_s(),
            plane_watch_lines: default_plane_watch_lines(),
            watch_memory_bytes: default_watch_memory_bytes(),
            upstream_request_timeout_secs: default_upstream_request_timeout_secs(),
            request_body_max_bytes: default_request_body_max_bytes(),
            idle_conns_per_host: default_idle_conns_per_host(),
            idle_conn_timeout_secs: default_idle_conn_timeout_secs(),
            max_inbound_concurrent: default_max_inbound_concurrent(),
            max_keys_per_principal: default_max_keys_per_principal(),
            max_auto_provisioned_groups: default_max_auto_provisioned_groups(),
            hard_down_cooldown_secs: default_hard_down_cooldown_secs(),
            upstream_error_body_max_bytes: default_upstream_error_body_max_bytes(),
            tls_handshake_timeout_secs: default_tls_handshake_timeout_secs(),
            request_body_read_timeout_secs: default_request_body_read_timeout_secs(),
            max_honored_retry_after_secs: default_max_honored_retry_after_secs(),
        }
    }
}

/// The `health:` block — process-wide active-probe fallbacks (per-lane `health.interval_secs` /
/// `timeout_secs` still override these).
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct HealthDefaultsCfg {
    #[serde(default = "default_probe_interval_secs")]
    pub default_probe_interval_secs: u64,
    #[serde(default = "default_probe_timeout_secs")]
    pub default_probe_timeout_secs: u64,
}

impl Default for HealthDefaultsCfg {
    fn default() -> Self {
        Self {
            default_probe_interval_secs: default_probe_interval_secs(),
            default_probe_timeout_secs: default_probe_timeout_secs(),
        }
    }
}

/// Default `telemetry.retention_seconds`.
pub(crate) const DEFAULT_TELEMETRY_RETENTION_SECONDS: u64 = 300;

/// Default `telemetry.max_lane_series`: lanes that get their own `busbar_lane_request_duration_seconds`
/// series before the rest fold into `target="other"`.
pub const DEFAULT_TELEMETRY_MAX_LANE_SERIES: usize = 1024;

fn default_telemetry_enabled() -> bool {
    true
}

fn default_telemetry_retention_seconds() -> u64 {
    DEFAULT_TELEMETRY_RETENTION_SECONDS
}

fn default_telemetry_max_lane_series() -> usize {
    DEFAULT_TELEMETRY_MAX_LANE_SERIES
}

/// The `telemetry:` block: the in-process metric registry. On by default, whatever the `export:`
/// instances are; an export recorder only raises the retention. An explicit `enabled: false` is
/// the one way to turn it off, and `/metrics` then answers 503 `telemetry_disabled`.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TelemetryCfg {
    #[serde(default = "default_telemetry_enabled")]
    pub enabled: bool,
    #[serde(default = "default_telemetry_retention_seconds")]
    pub retention_seconds: u64,
    #[serde(default = "default_telemetry_max_lane_series")]
    pub max_lane_series: usize,
    /// Opt-in busbar-injected response headers (`telemetry.response_headers`; 1.6 development
    /// builds read it as `advanced.response_headers`). Boot-time: restart to apply.
    #[serde(default)]
    pub response_headers: super::sections::ResponseHeadersCfg,
}

impl Default for TelemetryCfg {
    fn default() -> Self {
        Self {
            enabled: default_telemetry_enabled(),
            retention_seconds: default_telemetry_retention_seconds(),
            max_lane_series: default_telemetry_max_lane_series(),
            response_headers: super::sections::ResponseHeadersCfg::default(),
        }
    }
}

/// The `routing:` block — the global default policy timeout (per-policy `policy.timeout_ms` still
/// overrides).
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RoutingCfg {
    #[serde(default = "default_policy_timeout_ms")]
    pub default_policy_timeout_ms: u64,
}

impl Default for RoutingCfg {
    fn default() -> Self {
        Self {
            default_policy_timeout_ms: default_policy_timeout_ms(),
        }
    }
}

/// The per-scrape key gauge cap projected from the resolved `export:` block.
/// `Default` supplies the cap used when no metrics export instance configures it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportLimits {
    /// Max per-key gauge series emitted per `/metrics` scrape: the metrics export instance's `key_gauge_limit` setting,
    /// or the historical default with no instance configured.
    pub key_gauge_limit: usize,
}

impl Default for ExportLimits {
    fn default() -> Self {
        Self {
            key_gauge_limit: default_key_gauge_limit(),
        }
    }
}

/// Fully-resolved operational limits, projected onto `RootCfg` by `resolve`. Grouped here so the
/// startup wiring (`limits::install` + the explicit main.rs/store threading) reads a flat
/// struct rather than re-walking optional config sections.
#[derive(Debug, Clone)]
pub struct LimitsResolved {
    pub caller_watch_reauth_s: u64,
    pub plane_watch_lines: usize,
    pub watch_memory_bytes: usize,
    pub upstream_request_timeout_secs: u64,
    pub request_body_max_bytes: usize,
    pub idle_conns_per_host: usize,
    pub idle_conn_timeout_secs: u64,
    pub max_inbound_concurrent: usize,
    /// Max keys bound to one group (0 = unlimited) — the self-service mint anti-sprawl cap.
    pub max_keys_per_principal: usize,
    /// Max groups a mint may AUTO-PROVISION (0 = unlimited) — the sibling anti-sprawl cap on the
    /// SHAPE of the limit tree, not just its contents.
    pub max_auto_provisioned_groups: usize,
    pub hard_down_cooldown_secs: u64,
    pub upstream_error_body_max_bytes: usize,
    pub tls_handshake_timeout_secs: u64,
    pub request_body_read_timeout_secs: u64,
    pub max_honored_retry_after_secs: u64,
    pub key_gauge_limit: usize,
    pub usage_flush_interval_ms: u64,
    /// `advanced.wait_for_commit`: answer only after the request's records are committed.
    pub wait_for_commit: bool,
    /// `outbound.http1_only`: speak only HTTP/1.1 upstream. BOOT-TIME knob read once at client
    /// build. Carried here so the client-build wiring reads a flat struct.
    pub upstream_http1_only: bool,
    /// `outbound.h2_prior_knowledge`: HTTP/2 without negotiation upstream. BOOT-TIME, default off.
    pub upstream_h2_prior_knowledge: bool,
    pub default_probe_interval_secs: u64,
    pub default_probe_timeout_secs: u64,
    pub default_policy_timeout_ms: u64,
}

impl Default for LimitsResolved {
    fn default() -> Self {
        Self::from_sections(
            &LimitsCfg::default(),
            &AdvancedCfg::default(),
            &OutboundCfg::default(),
            ExportLimits::default(),
            &HealthDefaultsCfg::default(),
            &RoutingCfg::default(),
        )
    }
}

impl LimitsResolved {
    pub fn from_sections(
        limits: &LimitsCfg,
        advanced: &AdvancedCfg,
        outbound: &OutboundCfg,
        export: impl Into<ExportLimits>,
        health: &HealthDefaultsCfg,
        routing: &RoutingCfg,
    ) -> Self {
        let ExportLimits { key_gauge_limit } = export.into();
        Self {
            upstream_request_timeout_secs: limits.upstream_request_timeout_secs,
            caller_watch_reauth_s: limits.caller_watch_reauth_s,
            plane_watch_lines: limits.plane_watch_lines,
            watch_memory_bytes: limits.watch_memory_bytes,
            request_body_max_bytes: limits.request_body_max_bytes,
            idle_conns_per_host: limits.idle_conns_per_host,
            idle_conn_timeout_secs: limits.idle_conn_timeout_secs,
            max_inbound_concurrent: limits.max_inbound_concurrent,
            max_keys_per_principal: limits.max_keys_per_principal,
            max_auto_provisioned_groups: limits.max_auto_provisioned_groups,
            hard_down_cooldown_secs: limits.hard_down_cooldown_secs,
            upstream_error_body_max_bytes: limits.upstream_error_body_max_bytes,
            tls_handshake_timeout_secs: limits.tls_handshake_timeout_secs,
            request_body_read_timeout_secs: limits.request_body_read_timeout_secs,
            max_honored_retry_after_secs: limits.max_honored_retry_after_secs,
            key_gauge_limit,
            usage_flush_interval_ms: effective_usage_flush_interval_ms(
                advanced.usage_flush_interval_ms,
            )
            .0,
            wait_for_commit: advanced.wait_for_commit,
            upstream_http1_only: outbound.http1_only,
            upstream_h2_prior_knowledge: outbound.h2_prior_knowledge,
            default_probe_interval_secs: health.default_probe_interval_secs,
            default_probe_timeout_secs: health.default_probe_timeout_secs,
            default_policy_timeout_ms: routing.default_policy_timeout_ms,
        }
    }
}

/// The effective `advanced.usage_flush_interval_ms` of the PUBLISHED configuration, mirrored at
/// [`publish`] (each config apply) so a hot path reads it with one load and no lock.
static FLUSH_INTERVAL_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DEFAULT_USAGE_FLUSH_INTERVAL_MS);

/// THE ONE EFFECTIVE FLUSH INTERVAL (designer 1A-switch 15:33 points 4 and 9): decided at config
/// apply ([`effective_usage_flush_interval_ms`], then [`publish`]), read lock-free by the money
/// flusher and the money latch (its stall limit is `stall_limit(flush_interval())`), the same
/// value audit's stall limit reads. No reader clamps it again. Inside a [`BuildScope`] on this
/// thread it is the CANDIDATE's interval (as [`installed`] answers), otherwise the published one.
#[must_use]
pub fn flush_interval() -> std::time::Duration {
    let candidate = BUILDING
        .try_with(|b| b.borrow().as_ref().map(|l| l.usage_flush_interval_ms))
        .ok()
        .flatten();
    std::time::Duration::from_millis(
        candidate.unwrap_or_else(|| FLUSH_INTERVAL_MS.load(std::sync::atomic::Ordering::Relaxed)),
    )
}

static FLUSH_INTERVAL_TX: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> =
    std::sync::OnceLock::new();

fn flush_interval_tx() -> &'static tokio::sync::watch::Sender<u64> {
    FLUSH_INTERVAL_TX.get_or_init(|| tokio::sync::watch::channel(DEFAULT_USAGE_FLUSH_INTERVAL_MS).0)
}

/// Wakes when a [`publish`] changes the published flush interval (the money flusher ticks at once
/// and sleeps the new period). The receiver starts with the current value seen.
#[must_use]
pub fn flush_interval_changes() -> tokio::sync::watch::Receiver<u64> {
    flush_interval_tx().subscribe()
}

static INSTALLED: std::sync::RwLock<Option<LimitsResolved>> = std::sync::RwLock::new(None);

pub fn installed() -> Option<LimitsResolved> {
    if let Some(candidate) = BUILDING.with(|b| b.borrow().clone()) {
        return Some(candidate);
    }
    INSTALLED.read().unwrap_or_else(|e| e.into_inner()).clone()
}

std::thread_local! {
    /// The limits of the configuration being built ON THIS THREAD, if one is ([`BuildScope`]).
    static BUILDING: std::cell::RefCell<Option<LimitsResolved>> =
        const { std::cell::RefCell::new(None) };
}

#[must_use = "the candidate's limits are visible to the build only while the scope is held"]
pub struct BuildScope {
    outer: Option<LimitsResolved>,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl BuildScope {
    pub fn enter(resolved: &LimitsResolved) -> Self {
        let outer = BUILDING.with(|b| b.borrow_mut().replace(resolved.clone()));
        Self {
            outer,
            _not_send: std::marker::PhantomData,
        }
    }
}

impl Drop for BuildScope {
    fn drop(&mut self) {
        let outer = self.outer.take();
        BUILDING.with(|b| *b.borrow_mut() = outer);
    }
}

pub fn publish(resolved: &LimitsResolved) {
    *INSTALLED.write().unwrap_or_else(|e| e.into_inner()) = Some(resolved.clone());
    mirror_derived_caps(Some(resolved));
}

#[cfg(test)]
pub fn install(resolved: &LimitsResolved) {
    *INSTALLED.write().unwrap_or_else(|e| e.into_inner()) = Some(resolved.clone());
    mirror_derived_caps(Some(resolved));
}

fn mirror_derived_caps(slot: Option<&LimitsResolved>) {
    FLUSH_INTERVAL_MS.store(
        slot.map_or(DEFAULT_USAGE_FLUSH_INTERVAL_MS, |l| {
            l.usage_flush_interval_ms
        }),
        std::sync::atomic::Ordering::Relaxed,
    );
    // Store first, then notify, so a woken flusher reads the new value.
    let published = FLUSH_INTERVAL_MS.load(std::sync::atomic::Ordering::Relaxed);
    flush_interval_tx().send_if_modified(|seen| {
        if *seen == published {
            false
        } else {
            *seen = published;
            true
        }
    });
    let translate_cap = slot
        .map(|l| l.request_body_max_bytes)
        .unwrap_or(DEFAULT_REQUEST_BODY_MAX_BYTES);
    busbar_kernel_egress::upstream::set_max_translate_body_bytes(translate_cap);
}
