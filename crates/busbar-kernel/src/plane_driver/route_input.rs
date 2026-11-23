// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// Active health-probe mode — a neutral mirror of `busbar_kernel::config::HealthMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HealthModeInput {
    /// No active probing (`none`).
    #[default]
    None,
    /// Re-probe only tripped lanes (`dead`).
    Dead,
    /// Probe every lane (`active`).
    Active,
}

/// ONE resolved lane (one per member), flattened to the scalars the route tables and the boot banner read.
#[derive(Clone)]
pub struct LaneInput {
    /// The member name (config key) — the lane's stable identity and `by_member` key.
    pub member: String,
    /// The provider name this lane routes through.
    pub provider: String,
    /// The provider's upstream base URL, already trailing-slash-trimmed, its userinfo stripped.
    pub base_url: String,
    /// The realized concurrency cap (`Semaphore::MAX_PERMITS` for an omitted / unbounded cap).
    pub max_concurrent: usize,
}

/// ONE member set member: the resolved lane index and the member weight.
#[derive(Clone, Debug)]
pub struct SetMemberInput {
    /// The resolved lane index (into the build's lane rows, `lanes[i]` is lane `i`).
    pub lane_idx: usize,
    /// The member weight (configured, default 1).
    pub weight: u32,
}

/// A member set's `on_exhausted:` policy — a neutral mirror of `busbar_kernel::config::OnExhausted`.
#[derive(Clone, Debug, Default)]
pub enum OnExhaustedInput {
    /// `503` + Retry-After (the default).
    #[default]
    Status503,
    /// Route to the named fallback member set.
    FallbackMemberSet(String),
    /// Send to the least-bad (soonest-cooldown) Open member.
    LeastBad,
    /// Wait up to `max_ms` for a permit, else fall through to 503.
    Queue {
        /// The queue wait ceiling in milliseconds.
        max_ms: u64,
    },
}

/// ONE member set, flattened to neutral scalars. Its routing POLICY / gates / rewrites are NOT here — those
/// stay resolved-and-read core-side behind the app's member set resolvers.
#[derive(Clone, Debug)]
pub struct MemberSetInput {
    /// The member set name.
    pub name: String,
    /// The member set's members, in config order.
    pub members: Vec<SetMemberInput>,
    /// The member set's `on_exhausted:` policy.
    pub on_exhausted: OnExhaustedInput,
}

impl std::fmt::Debug for LaneInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaneInput")
            .field("member", &self.member)
            .field("provider", &self.provider)
            .field("base_url", &"<redacted>")
            .field("max_concurrent", &self.max_concurrent)
            .finish()
    }
}
