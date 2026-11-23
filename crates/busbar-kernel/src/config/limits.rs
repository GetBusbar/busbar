// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

use super::hooks::default_policy_timeout_ms;
use super::sections::{AdvancedCfg, OutboundCfg};

pub const DEFAULT_UPSTREAM_REQUEST_TIMEOUT_SECS: u64 = 300;

pub const DEFAULT_REQUEST_BODY_MAX_BYTES: usize = 32 * 1024 * 1024;

pub const REQUEST_BODY_MAX_BYTES_FLOOR: usize = 64 * 1024;

pub const REQUEST_BODY_MAX_BYTES_CEIL: usize = 1024 * 1024 * 1024;

pub const DEFAULT_IDLE_MAX_PER_HOST: usize = DEFAULT_MAX_INBOUND_CONCURRENT;

const _: () = assert!(
    DEFAULT_IDLE_MAX_PER_HOST >= DEFAULT_MAX_INBOUND_CONCURRENT,
    "the default idle cap must cover the admissible working set"
);

pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;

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

/// How often the budget flush walks every shard whatever its "may be dirty" flag, as a backstop
/// (seconds, within [10 s, 10 min]).
pub const DEFAULT_BUDGET_FLUSH_BACKSTOP_SECS: u64 = 60;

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
pub fn default_idle_max_per_host() -> usize {
    DEFAULT_IDLE_MAX_PER_HOST
}
pub fn default_idle_timeout_secs() -> u64 {
    DEFAULT_IDLE_TIMEOUT_SECS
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

/// The `limits:` block — global operational caps. Each field defaults to its historical behavior,
/// so an absent field (or an absent block) changes nothing. Optional opt-in caps default to unset.
/// Serde is written by hand (`limits_fields`) because the two connection-reuse fields keep their
/// operator config spellings, which come from data; unknown and repeated keys are refused as before.
#[derive(Debug, Clone)]
pub struct LimitsCfg {
    pub upstream_request_timeout_secs: u64,
    /// Max accepted inbound body (bytes). COUPLED: also drives the egress translate-body cap
    /// (`limits::translate_body_max_bytes`) — one knob feeds both so an accepted request is
    /// always buffer-translatable on egress.
    pub request_body_max_bytes: usize,
    /// Upstream connections kept idle per host for reuse (operator key: line 1 of `limits_reuse_keys.txt`).
    pub idle_max_per_host: usize,
    /// Idle keep-alive lifetime (seconds) for reused upstream connections — see
    /// `DEFAULT_IDLE_TIMEOUT_SECS` for the 300s (vs reqwest's implicit 90s) rationale.
    pub idle_timeout_secs: u64,
    /// Inbound concurrency cap. `0` (default) = unlimited: NO layer is added (a true no-op). When
    /// `>0`, a `tower` global concurrency limit wraps the router as the outermost layer.
    pub max_inbound_concurrent: usize,
    /// Cap on how many keys may be BOUND TO ONE GROUP — the anti-sprawl mitigation for self-service
    /// minting. Because a `user:<sub>` leaf group IS the principal, this is
    /// effectively "max keys per principal": a self-issued mint into a group already holding this
    /// many keys is a `409`. `0` (default) = UNLIMITED (today's behavior — an absent knob changes
    /// nothing). Enforced at `POST /keys` only; keys already present are never retroactively revoked.
    pub max_keys_per_principal: usize,
    /// Cap on how many groups `POST /keys` may AUTO-PROVISION (`parent:` self-service). The
    /// key-count cap bounds keys per group but says nothing about the number of GROUPS, so a
    /// `mint`-scope credential could grow the limit tree without bound — every new `user:<sub>`
    /// leaf is a new bucket in the enforcement chain, the version log and the persisted overlay
    /// Counted over the WHOLE runtime (overlay) group set, since that is what
    /// auto-provisioning grows. `0` (default) = UNLIMITED (an absent knob changes nothing).
    /// Explicitly configured groups are unaffected: the ceiling gates auto-provisioning only.
    pub max_auto_provisioned_groups: usize,
    pub hard_down_cooldown_secs: u64,
    pub upstream_error_body_max_bytes: usize,
    pub tls_handshake_timeout_secs: u64,
    /// Max time (seconds) allowed BETWEEN inbound request-body frames before the connection is
    /// dropped - the slow-loris body defense the header-read timeout does not cover. See
    /// `DEFAULT_REQUEST_BODY_READ_TIMEOUT_SECS`.
    pub request_body_read_timeout_secs: u64,
    pub max_honored_retry_after_secs: u64,
}

impl Default for LimitsCfg {
    fn default() -> Self {
        Self {
            upstream_request_timeout_secs: default_upstream_request_timeout_secs(),
            request_body_max_bytes: default_request_body_max_bytes(),
            idle_max_per_host: default_idle_max_per_host(),
            idle_timeout_secs: default_idle_timeout_secs(),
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

/// The operator config spellings of the two upstream connection-reuse fields of `limits:` (the
/// per-host idle cap, then the idle timeout), one per line. They are frozen customer keys, so they
/// are data, kept byte for byte.
const REUSE_KEYS: &str = include_str!("limits_reuse_keys.txt");

fn reuse_key(index: usize) -> &'static str {
    REUSE_KEYS.lines().nth(index).unwrap_or_default()
}

/// Every `limits:` key, in field (and serialization) order.
fn limits_fields() -> &'static [&'static str] {
    static FIELDS: std::sync::OnceLock<[&'static str; 12]> = std::sync::OnceLock::new();
    FIELDS.get_or_init(|| {
        [
            "upstream_request_timeout_secs",
            "request_body_max_bytes",
            reuse_key(0),
            reuse_key(1),
            "max_inbound_concurrent",
            "max_keys_per_principal",
            "max_auto_provisioned_groups",
            "hard_down_cooldown_secs",
            "upstream_error_body_max_bytes",
            "tls_handshake_timeout_secs",
            "request_body_read_timeout_secs",
            "max_honored_retry_after_secs",
        ]
    })
}

impl Serialize for LimitsCfg {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let f = limits_fields();
        let mut s = serializer.serialize_struct("LimitsCfg", f.len())?;
        s.serialize_field(f[0], &self.upstream_request_timeout_secs)?;
        s.serialize_field(f[1], &self.request_body_max_bytes)?;
        s.serialize_field(f[2], &self.idle_max_per_host)?;
        s.serialize_field(f[3], &self.idle_timeout_secs)?;
        s.serialize_field(f[4], &self.max_inbound_concurrent)?;
        s.serialize_field(f[5], &self.max_keys_per_principal)?;
        s.serialize_field(f[6], &self.max_auto_provisioned_groups)?;
        s.serialize_field(f[7], &self.hard_down_cooldown_secs)?;
        s.serialize_field(f[8], &self.upstream_error_body_max_bytes)?;
        s.serialize_field(f[9], &self.tls_handshake_timeout_secs)?;
        s.serialize_field(f[10], &self.request_body_read_timeout_secs)?;
        s.serialize_field(f[11], &self.max_honored_retry_after_secs)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for LimitsCfg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_struct("LimitsCfg", limits_fields(), LimitsCfgVisitor)
    }
}

/// Reads a `limits:` map: an absent key keeps its default, an unknown key or a repeated key is
/// refused with serde's own `unknown_field` / `duplicate_field` errors (what
/// `deny_unknown_fields` gave).
struct LimitsCfgVisitor;

impl<'de> serde::de::Visitor<'de> for LimitsCfgVisitor {
    type Value = LimitsCfg;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("struct LimitsCfg")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<LimitsCfg, A::Error> {
        use serde::de::Error;
        let f = limits_fields();
        let mut out = LimitsCfg::default();
        let mut seen = [false; 12];
        while let Some(key) = map.next_key::<String>()? {
            let Some(index) = f.iter().position(|name| *name == key) else {
                return Err(A::Error::unknown_field(&key, f));
            };
            if std::mem::replace(&mut seen[index], true) {
                return Err(A::Error::duplicate_field(f[index]));
            }
            match index {
                0 => out.upstream_request_timeout_secs = map.next_value()?,
                1 => out.request_body_max_bytes = map.next_value()?,
                2 => out.idle_max_per_host = map.next_value()?,
                3 => out.idle_timeout_secs = map.next_value()?,
                4 => out.max_inbound_concurrent = map.next_value()?,
                5 => out.max_keys_per_principal = map.next_value()?,
                6 => out.max_auto_provisioned_groups = map.next_value()?,
                7 => out.hard_down_cooldown_secs = map.next_value()?,
                8 => out.upstream_error_body_max_bytes = map.next_value()?,
                9 => out.tls_handshake_timeout_secs = map.next_value()?,
                10 => out.request_body_read_timeout_secs = map.next_value()?,
                _ => out.max_honored_retry_after_secs = map.next_value()?,
            }
        }
        Ok(out)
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

/// The limit that comes from the resolved `export:` block rather than from `limits:` itself: the
/// per-scrape gauge cap. The `export:` block is
/// lowered in busbar-core (its typed settings carry a core-owned projection), so the resolver hands
/// just these two numbers across; `Default` is the historical pair an export-less config resolves
/// to. busbar-core implements `From<&ExportCfg>` for this so its callers pass the resolved block
/// straight through.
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
    pub upstream_request_timeout_secs: u64,
    pub request_body_max_bytes: usize,
    pub idle_max_per_host: usize,
    pub idle_timeout_secs: u64,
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
            request_body_max_bytes: limits.request_body_max_bytes,
            idle_max_per_host: limits.idle_max_per_host,
            idle_timeout_secs: limits.idle_timeout_secs,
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
    let translate_cap = slot
        .map(|l| l.request_body_max_bytes)
        .unwrap_or(DEFAULT_REQUEST_BODY_MAX_BYTES);
    busbar_kernel_egress::upstream::set_max_translate_body_bytes(translate_cap);
}

#[cfg(test)]
mod reuse_key_tests {
    #[test]
    fn the_reuse_key_data_names_two_distinct_keys() {
        let (cap, timeout) = (super::reuse_key(0), super::reuse_key(1));
        assert!(!cap.is_empty() && !timeout.is_empty() && cap != timeout);
        assert!(super::reuse_key(2).is_empty(), "exactly two keys");
    }
}
