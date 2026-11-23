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

pub const DEFAULT_BREAKER_WINDOW_SECS: u64 = 30;

pub const DEFAULT_BREAKER_THRESHOLD: f64 = 0.5;

pub const DEFAULT_BREAKER_MIN_REQUESTS: usize = 5;

pub const DEFAULT_BREAKER_CONSECUTIVE_N: u32 = 3;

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

pub const DEFAULT_BREAKER_BASE_COOLDOWN_SECS: u64 = 15;

pub const DEFAULT_BREAKER_MAX_COOLDOWN_SECS: u64 = 120;

pub fn default_cooldown() -> u64 {
    DEFAULT_BREAKER_BASE_COOLDOWN_SECS
}

pub fn default_max_cooldown() -> u64 {
    DEFAULT_BREAKER_MAX_COOLDOWN_SECS
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct FailoverCfg {
    /// Failover wall-clock budget in seconds (one canonical name; the pre-1.0 `deadline_secs`
    /// alias is GONE).
    #[serde(default = "default_failover_timeout")]
    pub timeout_secs: u64,
    /// Member model names excluded from this member set's candidate set — never selected (primary or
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

/// A member set's STRUCTURED `on_exhausted:` (a keyword stays bare, a reference is structured):
///
/// ```yaml
/// on_exhausted: reject                       # 503 + Retry-After (the default)
/// on_exhausted: least_bad                    # degraded: soonest-recovering member
/// on_exhausted: { fallback_pool: cold }      # route to another member set
/// on_exhausted: { queue: { max_ms: 250 } }   # bounded wait for a freed permit, then reject
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnExhaustedCfg {
    Reject,
    LeastBad,
    FallbackPool(String),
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
            OnExhaustedCfg::FallbackPool(name) => OnExhausted::FallbackPool(name.clone()),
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
        struct FallbackBody {
            fallback_pool: String,
        }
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

        let value = busbar_contract::yaml::untyped(deserializer)?;
        match value {
            busbar_contract::yaml::Value::Text(word) => match word.as_str() {
                "reject" => Ok(OnExhaustedCfg::Reject),
                "least_bad" => Ok(OnExhaustedCfg::LeastBad),
                other => Err(serde::de::Error::custom(format!(
                    "unknown on_exhausted keyword '{other}': the bare keywords are `reject` | \
                     `least_bad`; a fallback pool is referenced structured: \
                     `on_exhausted: {{ fallback_pool: <pool> }}`, a bounded wait as \
                     `on_exhausted: {{ queue: {{ max_ms: <ms> }} }}`"
                ))),
            },
            v @ busbar_contract::yaml::Value::Map(_) => {
                let has_fallback =
                    busbar_contract::yaml::ValueExt::get(&v, "fallback_pool").is_some();
                let has_queue = busbar_contract::yaml::ValueExt::get(&v, "queue").is_some();
                match (has_fallback, has_queue) {
                    (true, true) => Err(serde::de::Error::custom(
                        "on_exhausted takes exactly one of `fallback_pool` | `queue`, not both",
                    )),
                    (true, false) => {
                        let body: FallbackBody = busbar_contract::yaml::from_value(v)
                            .map_err(serde::de::Error::custom)?;
                        if body.fallback_pool.trim().is_empty() {
                            return Err(serde::de::Error::custom(
                                "on_exhausted: { fallback_pool: … } must name a non-empty pool",
                            ));
                        }
                        Ok(OnExhaustedCfg::FallbackPool(body.fallback_pool))
                    }
                    (false, true) => {
                        let body: QueueBody = busbar_contract::yaml::from_value(v)
                            .map_err(serde::de::Error::custom)?;
                        Ok(OnExhaustedCfg::Queue {
                            max_ms: body.queue.max_ms,
                        })
                    }
                    (false, false) => Err(serde::de::Error::custom(
                        "on_exhausted is `reject`, `least_bad`, `{ fallback_pool: <pool> }`, or \
                         `{ queue: { max_ms: <ms> } }`",
                    )),
                }
            }
            _ => Err(serde::de::Error::custom(
                "on_exhausted is `reject`, `least_bad`, `{ fallback_pool: <pool> }`, or \
                 `{ queue: { max_ms: <ms> } }`",
            )),
        }
    }
}

/// Member set exhaustion mode - the executable behavior when all members are tripped/excluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnExhausted {
    /// Status503: return 503 Service Unavailable with Retry-After header
    /// set to the soonest member's cooldown expiry.
    Status503,
    /// FallbackPool(name): route to a configured fallback member set by name.
    /// Guard against loops via depth cap (max 1) or visited member set tracking.
    FallbackPool(String),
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

/// ONE MEMBER SET OF INTERCHANGEABLE UPSTREAMS, as the operator writes it — the ENTIRE config vocabulary
/// this feature adds, and it is CORE's rather than a plugin's.
///
/// ```yaml
/// pool_name:                        # one upstream image, deployed twice
///   members: [instance-a, instance-b]
///   repeatable: [read_only_operation]  # operations safe to perform TWICE. Default: none.
/// ```
///
/// ## Why it is ONE type shared by every plugin
///
/// A member set already means *"these members are interchangeable for this request; use whichever is
/// healthy"*. That is the same sentence for every resident plugin, so an operator learns the concept
/// ONCE — a member list keyed by a member set name, referenced by bare name, never crossing a plugin
/// boundary. Plugin-local copies of this struct would be several grammars for one idea and would
/// diverge the first time any one of them grew a key; there is one, in core, and each plugin's section
/// merely says which registry the bare names are resolved against.
///
/// ## It is OPT-IN and the default is UNCHANGED
///
/// Owner's steer: *"maybe in a config we dont allow it or maybe we dont suggest it be done."* An
/// absent section is no member sets, which is exactly the behaviour of every deployment that exists today:
/// one registration, one destination, no failover, nothing to reason about. Nothing here turns on by
/// itself.
///
/// ## `repeatable:` is a LIST OF OPERATIONS and there is no key that disables the safety rule
///
/// The dangerous half of this feature is repeating a call that already went out, so the declaration
/// is per OPERATION and enumerated by hand. There is deliberately NO `repeatable: all` and no
/// `retry: always`: an operator who wants `send_email` repeated has to write `send_email` down next
/// to the operations they thought about, which is a different act from flipping a switch (the failover walk's `Stage`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidatePoolCfg {
    /// The interchangeable registrations, by bare name, resolved against whichever registry the
    /// owning plugin keeps its own registrations in. ORDERED: the first is the
    /// PRIMARY, and its approved fingerprint is the one every other member must match.
    ///
    /// Naming a member is NOT what makes two upstreams interchangeable — busbar checks the pins it
    /// already computed and refuses the member set at dispatch if they disagree. The operator is asserting
    /// *"these names are the same deployment"*, a claim busbar can and does verify.
    #[serde(default)]
    pub members: Vec<String>,
    /// The operations that may be performed TWICE — reads, searches, queries. An operation not named
    /// here is never repeated after a dispatch has gone out.
    ///
    /// EMPTY BY DEFAULT, which is the fail-safe posture: an operator who says nothing gets
    /// reroute-before-first-byte (which duplicates nothing) and no retries at all.
    #[serde(default)]
    pub repeatable: Vec<String>,
    /// The member set's `breaker:` block, written under the member set in its section's `pools` sub-key with the
    /// same keys as a top-level `pools:` entry's (`PoolCfg::breaker`): the same validation
    /// (`config_validate`'s Rule 6) and the same defaults when it is absent. BUSBAR-1.6.0.md THE
    /// DESIGN §1: "Any plugin gets all functionality" — a member set's breaker is tunable whichever plane
    /// its members belong to. Core-owned: the host's egress reads it, and the plane is never handed
    /// it (`serve::plane_settings` strikes it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaker: Option<BreakerCfg>,
}
