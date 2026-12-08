// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RESOLVED LIMITS: `auth.login_limits`, the per-provider `browser_login` overrides and the
//! `advanced` client-address keys, validated once per config generation.

use std::collections::BTreeMap;

use super::source::TrustedProxies;

/// One failure ceiling: at most `max` failures per `window_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// The ceiling.
    pub max: u32,
    /// The sliding window, seconds.
    pub window_secs: u64,
}

/// The per-source limits (`auth.login_limits.per_source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourcePolicy {
    /// `false`: only for sites behind a WAF doing this (BUSBAR-4037 at every boot).
    pub enabled: bool,
    /// Failures per window for one IPv4 address or one IPv6 /64.
    pub failures: Limit,
    /// The IPv6 /48 aggregate's ceiling over the same window.
    pub aggregate_48: u32,
    /// The IPv6 /32 aggregate's ceiling over the same window.
    pub aggregate_32: u32,
    /// Submissions per minute from one source, whatever their outcome.
    pub submissions_per_minute: u32,
}

/// The global alarm (`auth.login_limits.global`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalPolicy {
    /// `false`: no alarm and no tightening (BUSBAR-4037 at every boot).
    pub enabled: bool,
    /// Failures per minute on this node that trip the alarm.
    pub failures_per_minute: u32,
}

/// Everything the limiter reads from config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginLimitsPolicy {
    /// The default per-account ceiling. Cannot be disabled.
    pub account: Limit,
    /// Per-provider overrides of [`Self::account`] (`identity-providers.<n>.browser_login`).
    pub per_method: BTreeMap<String, Limit>,
    /// Per-source limits.
    pub source: SourcePolicy,
    /// The global alarm.
    pub global: GlobalPolicy,
    /// The admin door: presented-and-refused credentials per source.
    pub admin: Limit,
    /// Who may state a client address for another.
    pub proxies: TrustedProxies,
}

/// Owner-signed defaults (design Revision 2, R2.1).
const DEFAULT_ACCOUNT: Limit = Limit {
    max: 3,
    window_secs: 15 * 60,
};
/// Per source: 20 per 15 minutes per address or /64.
const DEFAULT_SOURCE: Limit = Limit {
    max: 20,
    window_secs: 15 * 60,
};
/// The /48 aggregate.
const DEFAULT_AGGREGATE_48: u32 = 100;
/// The /32 aggregate.
const DEFAULT_AGGREGATE_32: u32 = 500;
/// Submissions per minute per source.
const DEFAULT_SUBMISSIONS_PER_MINUTE: u32 = 30;
/// The global alarm threshold.
const DEFAULT_GLOBAL_PER_MINUTE: u32 = 600;
/// The admin door.
const DEFAULT_ADMIN: Limit = Limit {
    max: 50,
    window_secs: 5 * 60,
};

/// The node-wide begin ceiling, as a multiple of the per-source budget
/// ([`LoginLimitsPolicy::begin_ceiling_per_minute`]).
pub const BEGIN_CEILING_MULTIPLE: u32 = 20;

/// The `Retry-After` bounds of a throttled sign-in, seconds.
const RETRY_AFTER_MIN_SECS: u64 = 60;
/// See [`RETRY_AFTER_MIN_SECS`].
const RETRY_AFTER_MAX_SECS: u64 = 900;

impl Default for LoginLimitsPolicy {
    fn default() -> Self {
        Self {
            account: DEFAULT_ACCOUNT,
            per_method: BTreeMap::new(),
            source: SourcePolicy {
                enabled: true,
                failures: DEFAULT_SOURCE,
                aggregate_48: DEFAULT_AGGREGATE_48,
                aggregate_32: DEFAULT_AGGREGATE_32,
                submissions_per_minute: DEFAULT_SUBMISSIONS_PER_MINUTE,
            },
            global: GlobalPolicy {
                enabled: true,
                failures_per_minute: DEFAULT_GLOBAL_PER_MINUTE,
            },
            admin: DEFAULT_ADMIN,
            proxies: TrustedProxies::default(),
        }
    }
}

impl LoginLimitsPolicy {
    /// The per-account ceiling a submission to `method` is judged against.
    #[must_use]
    pub fn account_for(&self, method: &str) -> Limit {
        self.per_method.get(method).copied().unwrap_or(self.account)
    }

    /// THE NODE-WIDE BEGIN CEILING: the most redirect sign-in begins this node admits in one
    /// minute, whatever their sources: [`BEGIN_CEILING_MULTIPLE`] x the per-source budget
    /// (`per_source.max_submissions_per_minute`), 600 by default. Each begin calls a login plugin
    /// under one of the node's few offload permits; this bounds them when the sources are many or
    /// cannot be told apart.
    ///
    /// THE ONE CAP OF EVERY NODE CEILING (2B-features 17:20, one name): the redirect callbacks,
    /// the credential begins and the credential form submissions each take a ceiling of their
    /// own at this same cap, each its own count, so a flood of one never refuses another.
    #[must_use]
    pub fn begin_ceiling_per_minute(&self) -> u32 {
        self.source
            .submissions_per_minute
            .saturating_mul(BEGIN_CEILING_MULTIPLE)
            .max(1)
    }

    /// The `Retry-After` of EVERY throttled answer for `method`, whichever limiter tripped: its
    /// account window rounded up to whole minutes, within 60..=900. One value per method, so the
    /// answer says neither which limiter tripped nor when anyone else's failures happened.
    #[must_use]
    pub fn retry_after_secs(&self, method: &str) -> u64 {
        let window = self.account_for(method).window_secs;
        window
            .div_ceil(60)
            .saturating_mul(60)
            .clamp(RETRY_AFTER_MIN_SECS, RETRY_AFTER_MAX_SECS)
    }
}

// Resolve `auth.login_limits` (built once per config generation, off the request path).
pub(crate) use crate::off_path::auth::login::resolve;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;
    use crate::auth::login_limits::node::{AlarmChange, GlobalAlarm, SourceRefusal, SourceTable};
    use crate::auth::login_limits::source::SourceBucket;
    use std::net::IpAddr;

    const T0: u64 = 1_800_000_000;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("an address")
    }

    #[test]
    fn default_aggregate_32_admits_n_and_refuses_n_plus_one() {
        assert_eq!(DEFAULT_AGGREGATE_32, 500);
        let policy = LoginLimitsPolicy::default();
        assert_eq!(policy.source.aggregate_32, 500);
        let mut t = SourceTable::default();
        // 500 failures in one /32, each from its own /48 (so no /64 or /48 ceiling is near).
        for i in 0..500u32 {
            let a = format!("2001:db8:{i:x}::1");
            assert!(
                t.reserve(ip(&a), &policy, false, T0).is_ok(),
                "failure {} of 500 is within the /32 aggregate",
                i + 1
            );
        }
        // The 501st, from a /48 and /64 with no failure yet, is refused by the /32 aggregate.
        assert!(matches!(
            t.reserve(ip("2001:db8:ffff::1"), &policy, false, T0),
            Err(SourceRefusal::Failures(SourceBucket::V6(32, _)))
        ));
        // Another /32 is untouched.
        assert!(t.reserve(ip("2001:db9::1"), &policy, false, T0).is_ok());
    }

    #[test]
    fn default_global_per_minute_fires_at_its_published_value() {
        assert_eq!(DEFAULT_GLOBAL_PER_MINUTE, 600);
        let threshold = LoginLimitsPolicy::default().global.failures_per_minute;
        assert_eq!(threshold, 600);
        let mut alarm = GlobalAlarm::default();
        // 599 failures in one minute: not yet.
        for i in 0..599u64 {
            assert_eq!(
                alarm.failure(threshold, T0 + i / 10),
                None,
                "failure {}",
                i + 1
            );
        }
        assert_eq!(alarm.poll(threshold, T0 + 59), (false, None));
        // The 600th within the minute trips it.
        assert_eq!(
            alarm.failure(threshold, T0 + 59),
            Some(AlarmChange::Tripped(600))
        );
        assert_eq!(alarm.poll(threshold, T0 + 59), (true, None));
    }
}
