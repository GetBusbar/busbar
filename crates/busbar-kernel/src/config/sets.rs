// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::Deserialize;

use super::hooks::ON_ERROR_WEIGHTED;

pub fn is_strategy_name(name: &str) -> bool {
    matches!(
        name,
        ON_ERROR_WEIGHTED
            | STRATEGY_CHEAPEST
            | STRATEGY_FASTEST
            | STRATEGY_LEAST_BUSY
            | STRATEGY_USAGE
    )
}

pub fn parse_strategy(name: &str) -> MemberSetPolicy {
    match name {
        STRATEGY_CHEAPEST => MemberSetPolicy::Cheapest,
        STRATEGY_FASTEST => MemberSetPolicy::Fastest,
        STRATEGY_LEAST_BUSY => MemberSetPolicy::LeastBusy,
        STRATEGY_USAGE => MemberSetPolicy::Usage,
        ON_ERROR_WEIGHTED => MemberSetPolicy::Weighted,
        _ => MemberSetPolicy::Named(name.to_string()),
    }
}

/// A member set's native ordering STRATEGY — the base ordering strategy named in a member set's `hooks:` list
/// (the retired `policy:` key). `weighted` (default / absent) is today's smooth-weighted-round-robin:
/// ZERO added cost, no policy object constructed, the byte-identical hot path. The others resolve a
/// Busbar-native ordering policy that runs once before the failover loop. This is the member set's ordering
/// FLOOR; a gate named in the member set's `hooks:` list can override it per-request.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MemberSetPolicy {
    /// Smooth-weighted-round-robin (SWRR). Default and also the absent case. Zero added cost.
    #[default]
    Weighted,
    Cheapest,
    Fastest,
    LeastBusy,
    Usage,
    /// A strategy word declared by an admitted hook plugin. New words use the structured form
    /// `hooks: [{ strategy: word }]`, preserving every existing bare hook reference.
    Named(String),
}

impl MemberSetPolicy {
    pub fn native_name(&self) -> Option<&str> {
        match self {
            MemberSetPolicy::Weighted => None,
            MemberSetPolicy::Cheapest => Some(STRATEGY_CHEAPEST),
            MemberSetPolicy::Fastest => Some(STRATEGY_FASTEST),
            MemberSetPolicy::LeastBusy => Some(STRATEGY_LEAST_BUSY),
            MemberSetPolicy::Usage => Some(STRATEGY_USAGE),
            MemberSetPolicy::Named(name) => Some(name),
        }
    }
}

pub const STRATEGY_CHEAPEST: &str = "cheapest";
pub const STRATEGY_FASTEST: &str = "fastest";
pub const STRATEGY_LEAST_BUSY: &str = "least_busy";
pub const STRATEGY_USAGE: &str = "usage";

pub fn default_weight() -> u32 {
    1
}

/// Trip mode for breaker configuration.
#[derive(Debug, Deserialize, serde::Serialize, Clone, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BreakerTripMode {
    #[default]
    ErrorRate,
    Consecutive,
}

/// Trip configuration parameters (ADR-0002 defaults).
#[derive(Debug, Deserialize, serde::Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BreakerTripConfig {
    #[serde(default = "default_trip_mode")]
    pub mode: BreakerTripMode,
    /// Sliding-window length in seconds (one canonical name; the pre-1.0 `window_s` alias is
    /// GONE - an unknown key fails boot).
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default = "default_min_requests")]
    pub min_requests: usize,
    /// Consecutive-failure threshold for `BreakerTripMode::Consecutive` (one canonical name;
    /// the pre-1.0 `n` alias is GONE).
    #[serde(default = "default_consecutive_n")]
    pub consecutive_n: u32,
}

impl Default for BreakerTripConfig {
    fn default() -> Self {
        Self {
            mode: default_trip_mode(),
            window_secs: default_window_secs(),
            threshold: default_threshold(),
            min_requests: default_min_requests(),
            consecutive_n: default_consecutive_n(),
        }
    }
}

pub fn default_trip_mode() -> BreakerTripMode {
    BreakerTripMode::ErrorRate
}

pub const DEFAULT_BREAKER_WINDOW_SECS: u64 = busbar_kernel_breaker::cfg::DEFAULT_WINDOW_SECS;

pub const DEFAULT_BREAKER_THRESHOLD: f64 = busbar_kernel_breaker::cfg::DEFAULT_THRESHOLD;

pub const DEFAULT_BREAKER_MIN_REQUESTS: usize = busbar_kernel_breaker::cfg::DEFAULT_MIN_REQUESTS;

pub const DEFAULT_BREAKER_CONSECUTIVE_N: u32 = busbar_kernel_breaker::cfg::DEFAULT_CONSECUTIVE_N;

pub fn default_window_secs() -> u64 {
    DEFAULT_BREAKER_WINDOW_SECS
}

pub fn default_threshold() -> f64 {
    DEFAULT_BREAKER_THRESHOLD
}

pub fn default_min_requests() -> usize {
    DEFAULT_BREAKER_MIN_REQUESTS
}

pub fn default_consecutive_n() -> u32 {
    DEFAULT_BREAKER_CONSECUTIVE_N
}

/// Breaker configuration per member set with full trip settings (ADR-0002).
#[derive(Debug, Deserialize, serde::Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BreakerCfg {
    #[serde(default = "default_cooldown")]
    pub base_cooldown_secs: u64,
    #[serde(default = "default_max_cooldown")]
    pub max_cooldown_secs: u64,
    #[serde(default)]
    pub trip: Option<BreakerTripConfig>,
}

impl Eq for BreakerTripConfig {}
impl Eq for BreakerCfg {}

impl Default for BreakerCfg {
    fn default() -> Self {
        Self {
            base_cooldown_secs: default_cooldown(),
            max_cooldown_secs: default_max_cooldown(),
            trip: Some(BreakerTripConfig::default()),
        }
    }
}

pub const DEFAULT_BREAKER_BASE_COOLDOWN_SECS: u64 =
    busbar_kernel_breaker::cfg::DEFAULT_BASE_COOLDOWN_SECS;

pub const DEFAULT_BREAKER_MAX_COOLDOWN_SECS: u64 =
    busbar_kernel_breaker::cfg::DEFAULT_MAX_COOLDOWN_SECS;

pub fn default_cooldown() -> u64 {
    DEFAULT_BREAKER_BASE_COOLDOWN_SECS
}

pub fn default_max_cooldown() -> u64 {
    DEFAULT_BREAKER_MAX_COOLDOWN_SECS
}

/// One plugin instance's `plugins.breakers.<instance>` block: a PARTIAL overlay on the instance's
/// kind default ([`busbar_kernel_breaker::cfg::plugin_cell_cfg`]). Every key is optional, and a key
/// the block omits is the KIND's default, never the upstream member set's. It takes only the keys a
/// plugin cell reads: the two cooldowns and the trip count. A plugin's healthy call records nothing,
/// so its cell always trips on a streak (no `trip.mode`, `window_secs`, `threshold` or
/// `min_requests`); any other key fails the parse, naming it.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginBreakerCfg {
    /// The cooldown a trip arms, in seconds (>= 1). Default: 2 for an auth or store instance, 15
    /// for every other kind.
    #[serde(default)]
    pub base_cooldown_secs: Option<u64>,
    /// The ceiling each failed recovery probe's doubling stops at, in seconds (>= the base).
    /// Default 120.
    #[serde(default)]
    pub max_cooldown_secs: Option<u64>,
    /// The trip rule: always consecutive faults.
    #[serde(default)]
    pub trip: Option<PluginBreakerTripCfg>,
}

/// The `trip:` of a [`PluginBreakerCfg`]: the count of faults in a row that opens the cell.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginBreakerTripCfg {
    /// Faults in a row that open the cell (>= 1). Default 3.
    #[serde(default)]
    pub consecutive_n: Option<u32>,
}

/// A plugin instance's cell configuration: its `plugins.breakers.<instance>` block merged over its
/// kind's default ([`busbar_kernel_breaker::cfg::plugin_cell_cfg`]), field by field. With no block,
/// or an empty one, it is exactly the kind's default. Judged by
/// `config_validate::check_plugin_breakers` on this merged value, so an omitted key is judged at
/// its kind default too.
#[must_use]
pub fn plugin_breaker_cfg(
    kind: busbar_contract::plugin::Kind,
    block: Option<&PluginBreakerCfg>,
) -> busbar_kernel_breaker::cfg::BreakerCfg {
    let mut cfg = busbar_kernel_breaker::cfg::plugin_cell_cfg(kind);
    let Some(block) = block else {
        return cfg;
    };
    if let Some(base) = block.base_cooldown_secs {
        cfg.base_cooldown_secs = base;
    }
    if let Some(max) = block.max_cooldown_secs {
        cfg.max_cooldown_secs = max;
    }
    if let Some(n) = block.trip.as_ref().and_then(|trip| trip.consecutive_n) {
        cfg.trip.consecutive_n = n;
    }
    cfg
}

/// Every plugin instance's breaker cell configuration, resolved ONCE where a configuration is
/// resolved (boot, every apply, `--validate`) and carried on the generation
/// ([`super::RootCfg::plugin_breakers`]). An instance's cell is built from [`Self::cell_cfg`] when
/// the instance is built; nothing re-reads the written block after resolve.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PluginBreakers {
    /// The merged configuration of each instance a `plugins.breakers` block names, by (kind,
    /// instance name). Each named instance is a configured one (an unknown name is refused).
    written: std::collections::BTreeMap<
        (busbar_contract::plugin::Kind, String),
        busbar_kernel_breaker::cfg::BreakerCfg,
    >,
    /// Each resolved block as the operator wrote it, under the same key: what the effective
    /// read-back shows beside the merged value (`config::readback`).
    blocks: std::collections::BTreeMap<(busbar_contract::plugin::Kind, String), PluginBreakerCfg>,
    /// Every `plugins.breakers` block as the operator wrote it, by instance name, placed or not: what
    /// the composition root's one enumerator of configured plugin instances judges and resolves
    /// (`config::judge_plugin_breakers`, N3 point 3). The resolve step places only the instances a
    /// config section names; a transport (no section) is placed by that enumerator alone.
    as_written: std::collections::BTreeMap<String, PluginBreakerCfg>,
}

impl PluginBreakers {
    /// Every `plugins.breakers` block as written, by instance name, whether the resolve step placed
    /// its instance or not: what the root's one enumerator judges.
    #[must_use]
    pub fn as_written(&self) -> &std::collections::BTreeMap<String, PluginBreakerCfg> {
        &self.as_written
    }

    /// This resolution, carrying `blocks` as the blocks written.
    #[must_use]
    pub(crate) fn with_as_written(
        mut self,
        blocks: std::collections::BTreeMap<String, PluginBreakerCfg>,
    ) -> Self {
        self.as_written = blocks;
        self
    }

    /// Resolve every written block of `breakers` whose instance `instances` names, merged over its
    /// kind's default. A block naming no configured instance is refused by
    /// `config_validate::check_plugin_breakers` before a generation is built; it is not carried.
    #[must_use]
    pub fn resolve(
        breakers: &std::collections::BTreeMap<String, PluginBreakerCfg>,
        instances: &std::collections::BTreeMap<&str, busbar_contract::plugin::Kind>,
    ) -> Self {
        let blocks: std::collections::BTreeMap<_, _> = breakers
            .iter()
            .filter_map(|(instance, block)| {
                let kind = *instances.get(instance.as_str())?;
                Some(((kind, instance.clone()), block.clone()))
            })
            .collect();
        let written = blocks
            .iter()
            .map(|((kind, instance), block)| {
                (
                    (*kind, instance.clone()),
                    plugin_breaker_cfg(*kind, Some(block)),
                )
            })
            .collect();
        Self {
            written,
            blocks,
            as_written: breakers.clone(),
        }
    }

    /// Every resolved block: its kind, its instance name, the block as written and the cell
    /// configuration it resolved to, in (kind, name) order. Read by the effective read-back only.
    pub fn resolved(
        &self,
    ) -> impl Iterator<
        Item = (
            busbar_contract::plugin::Kind,
            &str,
            &PluginBreakerCfg,
            &busbar_kernel_breaker::cfg::BreakerCfg,
        ),
    > + '_ {
        self.written.iter().filter_map(|((kind, instance), cfg)| {
            let block = self.blocks.get(&(*kind, instance.clone()))?;
            Some((*kind, instance.as_str(), block, cfg))
        })
    }

    /// The cell configuration of instance `instance` of `kind`: its resolved block, else the kind's
    /// default (an instance no block names, including one a plugin names itself).
    #[must_use]
    pub fn cell_cfg(
        &self,
        kind: busbar_contract::plugin::Kind,
        instance: &str,
    ) -> busbar_kernel_breaker::cfg::BreakerCfg {
        self.written
            .get(&(kind, instance.to_owned()))
            .cloned()
            .unwrap_or_else(|| busbar_kernel_breaker::cfg::plugin_cell_cfg(kind))
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct FailoverCfg {
    /// Failover wall-clock budget in seconds (one canonical name; the pre-1.0 `deadline_secs`
    /// alias is GONE).
    #[serde(default = "default_failover_timeout")]
    pub timeout_secs: u64,
    /// Member names excluded from this member set's candidate set — never selected (primary or
    /// failover). A per-member set blocklist for temporarily benching a member without editing `members`.
    #[serde(default)]
    pub exclusions: Option<Vec<String>>,
    /// Maximum failover hops per request (one canonical name; the pre-1.0 `cap` alias is GONE).
    #[serde(default = "default_max_hops")]
    pub max_hops: usize,
}

pub fn default_failover_timeout() -> u64 {
    DEFAULT_FAILOVER_DEADLINE_SECS
}

pub fn default_max_hops() -> usize {
    DEFAULT_FAILOVER_CAP
}

/// Core's kind word inside [`FALLBACK_KEY`], used to word the reader's refusals.
const FALLBACK_KEY_WORD: &str = "set";

/// THE ONE structured key that names a fallback member set: `fallback_` followed by core's kind
/// word, the same on every plane (it is NOT derived from a plane's declared member-set noun; the
/// 1.5.5 spelling is moved to it once by the migrator's key-move data, never read here). The
/// reader below, the request-admission walker and the admin schema generator all name this one
/// constant, so the served schema cannot accept a key the reader refuses, or refuse one it accepts.
pub const FALLBACK_KEY: &str = "fallback_set";

/// A member set's STRUCTURED `on_exhausted:` (a keyword stays bare, a reference is structured):
///
/// ```yaml
/// on_exhausted: reject                       # 503 + Retry-After (the default)
/// on_exhausted: least_bad                    # degraded: soonest-recovering member
/// on_exhausted: { fallback_set: cold }       # route to another member set
/// on_exhausted: { queue: { max_ms: 250 } }   # bounded wait for a freed permit, then reject
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnExhaustedCfg {
    Reject,
    LeastBad,
    FallbackMemberSet(String),
    /// Bounded wait for a concurrency permit to free on an at-capacity member, then fall through to
    /// reject. `max_ms` is the wait ceiling in milliseconds (validated `> 0` and `<= resolved
    /// failover.timeout_secs * 1000` at `--validate`).
    Queue {
        max_ms: u64,
    },
}

impl OnExhaustedCfg {
    pub fn to_runtime(&self) -> OnExhausted {
        match self {
            OnExhaustedCfg::Reject => OnExhausted::Status503,
            OnExhaustedCfg::LeastBad => OnExhausted::LeastBad,
            OnExhaustedCfg::FallbackMemberSet(name) => OnExhausted::FallbackMemberSet(name.clone()),
            OnExhaustedCfg::Queue { max_ms } => OnExhausted::Queue { max_ms: *max_ms },
        }
    }
}

impl<'de> Deserialize<'de> for OnExhaustedCfg {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct QueueInner {
            max_ms: u64,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct QueueBody {
            queue: QueueInner,
        }

        let noun = FALLBACK_KEY_WORD;
        let fallback_key = FALLBACK_KEY;
        let shapes = format!(
            "on_exhausted is `reject`, `least_bad`, `{{ {fallback_key}: <{noun}> }}`, or \
             `{{ queue: {{ max_ms: <ms> }} }}`"
        );
        let is_fallback_key = |key: &str| key == fallback_key;

        let value = busbar_contract::yaml::untyped(deserializer)?;
        match value {
            busbar_contract::yaml::Value::Text(word) => match word.as_str() {
                "reject" => Ok(OnExhaustedCfg::Reject),
                "least_bad" => Ok(OnExhaustedCfg::LeastBad),
                other => Err(serde::de::Error::custom(format!(
                    "unknown on_exhausted keyword '{other}': the bare keywords are `reject` | \
                     `least_bad`; a fallback {noun} is referenced structured: \
                     `on_exhausted: {{ {fallback_key}: <{noun}> }}`, a bounded wait as \
                     `on_exhausted: {{ queue: {{ max_ms: <ms> }} }}`"
                ))),
            },
            busbar_contract::yaml::Value::Map(entries) => {
                let has_queue = entries
                    .iter()
                    .any(|(key, _)| key.as_text() == Some("queue"));
                let fallback: Vec<(String, busbar_contract::yaml::Value)> = entries
                    .iter()
                    .filter_map(|(key, target)| key.as_text().map(|key| (key, target)))
                    .filter(|(key, _)| is_fallback_key(key))
                    .map(|(key, target)| (key.to_string(), target.clone()))
                    .collect();
                match (fallback.as_slice(), has_queue, entries.len()) {
                    ([(key, _)], true, _) => Err(serde::de::Error::custom(format!(
                        "on_exhausted takes exactly one of `{key}` | `queue`, not both"
                    ))),
                    ([(key, target)], false, 1) => {
                        let target: String = busbar_contract::yaml::from_value(target.clone())
                            .map_err(serde::de::Error::custom)?;
                        if target.trim().is_empty() {
                            return Err(serde::de::Error::custom(format!(
                                "on_exhausted: {{ {key}: … }} must name a non-empty {noun}"
                            )));
                        }
                        Ok(OnExhaustedCfg::FallbackMemberSet(target))
                    }
                    ([], true, _) => {
                        let body: QueueBody = busbar_contract::yaml::from_value(
                            busbar_contract::yaml::Value::Map(entries),
                        )
                        .map_err(serde::de::Error::custom)?;
                        Ok(OnExhaustedCfg::Queue {
                            max_ms: body.queue.max_ms,
                        })
                    }
                    _ => Err(serde::de::Error::custom(shapes)),
                }
            }
            _ => Err(serde::de::Error::custom(shapes)),
        }
    }
}

/// Member set exhaustion mode - the executable behavior when all members are tripped/excluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnExhausted {
    /// Status503: return 503 Service Unavailable with Retry-After header
    /// set to the soonest member's cooldown expiry.
    Status503,
    /// FallbackMemberSet(name): route to a configured fallback member set by name.
    /// Guard against loops via depth cap (max 1) or visited member set tracking.
    FallbackMemberSet(String),
    /// LeastBad: send to the member with soonest cooldown expiry even though Open.
    /// Log loudly that this is a degraded path.
    LeastBad,
    /// Queue{max_ms}: wait up to `max_ms` (bounded also by the failover budget) for a concurrency
    /// permit to free on an at-capacity member, dispatch on the freed lane, else fall through to a
    /// 503 + Retry-After. Handled by the engine's on_exhausted dispatch, never inside the member
    /// pick.
    Queue { max_ms: u64 },
}

/// Affinity mode. `session` is the default and only supported mode. Modelled as a (currently
/// single-variant) enum so an unrecognized spelling (e.g. `sticky`) is a deserialize error rather
/// than a silently-accepted value that degrades to default behaviour. The wire string (`session`)
/// is unchanged from the pre-enum `String` field.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AffinityMode {
    #[default]
    Session,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AffinityCfg {
    /// Affinity mode. `session` (the default and only supported mode) pins a session to a lane
    /// using the header named by `header_name`.
    #[serde(default)]
    pub mode: AffinityMode,
    /// Request header carrying the session id (defaults to `x-session-id` when unset).
    #[serde(default)]
    pub header_name: Option<String>,
}

pub const DEFAULT_FAILOVER_DEADLINE_SECS: u64 = 120;

pub const MAX_FAILOVER_DEADLINE_SECS: u64 = 86_400;

pub const DEFAULT_FAILOVER_CAP: usize = 3;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod limit_bounds {
    use super::*;
    use busbar_kernel_breaker::cell::{BreakerCell, FailureEffect};

    const T0: u64 = 1_800_000_000;

    #[test]
    fn default_breaker_window_secs_holds_at_its_boundary() {
        assert_eq!(DEFAULT_BREAKER_WINDOW_SECS, 30);
        // A member set's `breaker.trip` that states no window takes 30 s, and the runtime cell
        // it builds reads that window.
        let stated: BreakerCfg =
            busbar_contract::yaml::from_str("trip: {}\n").expect("a breaker block");
        assert_eq!(stated.trip.as_ref().map(|t| t.window_secs), Some(30));
        let cfg = crate::store::set_breaker_cfg(Some(&stated));
        assert_eq!(cfg.trip.window_s, 30);
        assert_eq!(crate::store::set_breaker_cfg(None).trip.window_s, 30);
        // Four failures at T0 and a fifth 30 s later are all in the window: the error rate trips.
        let within = BreakerCell::new();
        for _ in 0..4 {
            assert_ne!(
                within.record_failure(T0, &cfg, None, 0),
                FailureEffect::Tripped
            );
        }
        assert_eq!(
            within.record_failure(T0 + 30, &cfg, None, 0),
            FailureEffect::Tripped
        );
        // A fifth 31 s later finds the four gone from the window: below min_requests, no trip.
        let past = BreakerCell::new();
        for _ in 0..4 {
            assert_ne!(
                past.record_failure(T0, &cfg, None, 0),
                FailureEffect::Tripped
            );
        }
        assert_eq!(
            past.record_failure(T0 + 31, &cfg, None, 0),
            FailureEffect::Benched
        );
    }
}
