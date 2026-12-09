// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LOGIN ATTEMPT LIMITER (design `login-attempt-limiter.md`, Revision 2).
//!
//! Every hosted credential sign-in passes here BEFORE the login plugin is called:
//!
//! 1. the method's outage breaker (503, no plugin call, nothing counted);
//! 2. the submission is canonicalised against the method's DECLARED form (declared names only,
//!    each at most once; a duplicate is refused) — the account key is the first Text field;
//! 3. no signing key or no core store: refused 503 (fail closed);
//! 4. per source (memory, this node): submission rate and failure ceilings, /64 /48 /32 for IPv6,
//!    tightened while the global alarm holds;
//! 5. per account (core store, fleet-wide): one claim slot is taken before the call.
//!
//! Then the plugin runs, and its answer settles the reservations: only a `NotRun` (core knows the
//! plugin was never entered) is refunded; a success clears the account; every plugin answer and a
//! fault keep the reservation, because the bind may have been sent.

pub(crate) mod account;
pub mod key;
pub(crate) mod node;
pub mod policy;
pub mod source;

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use busbar_contract::auth::{FieldKind, LoginForm, LoginOutcome, Principal};
use busbar_contract::auth_calls::RejectHint;
use busbar_contract::redacted::Secret;
use foldhash::HashMap;

use crate::auth::login::LoginJudged;
use crate::diagnostics::{
    diag_debug, diag_warn, LOGIN_ACCOUNT_THROTTLE_SUSTAINED, LOGIN_BEGIN_CEILING,
    LOGIN_CALLBACK_THROTTLED, LOGIN_CLIENT_ADDRESS_UNKNOWN, LOGIN_GLOBAL_ALARM,
    LOGIN_LIMITER_DISABLED, LOGIN_LIMITER_NO_KEY, LOGIN_LIMITER_STORE_UNAVAILABLE,
    LOGIN_PROVIDER_BREAKER_OPEN, LOGIN_THROTTLED_ACCOUNT, LOGIN_THROTTLED_SOURCE,
};
use crate::persistence::facade::CoreStore;

pub use policy::LoginLimitsPolicy;
pub use source::{client_source, ClientAddr, ClientSource, TrustedProxies, UnknownSource};

/// A boxed future the limiter's plugin door answers with.
pub type DoorFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where an audit record goes: `(action, resource, outcome, principal)`.
pub type AuditSink = fn(&str, &str, &'static str, &str);

fn ring_audit(action: &str, resource: &str, outcome: &'static str, principal: &str) {
    crate::audit_ring::AUDIT.record_by(action, resource, outcome, principal);
}

/// THE NODE'S LIMITER STATE, carried across config reloads (like the mutation limiter); the
/// policy is re-published by each generation's build.
pub struct LoginGuard {
    policy: RwLock<Arc<LoginLimitsPolicy>>,
    /// The per-source table and the node ceilings of begins, callbacks, credential begins and
    /// credential submissions, under one lock: one take per sign-in step.
    limits: Mutex<node::SignInLimits>,
    alarm: Mutex<node::GlobalAlarm>,
    breakers: Mutex<HashMap<String, node::Breaker>>,
    admin: Mutex<node::AdminTable>,
    /// The node's audit gates under ONE lock: login's and the token-exchange refusal rows'
    /// (`auth::exchange`), each with its own latches and budget, so neither audit's summary nor
    /// budget counts the other's records.
    audit: Mutex<node::AuditGates>,
    sustained: Mutex<node::Sustained>,
    store_degraded: AtomicBool,
    no_key_warned: AtomicBool,
    unknown_warned: AtomicBool,
    sink: AuditSink,
}

impl Default for LoginGuard {
    fn default() -> Self {
        Self::with_sink(ring_audit)
    }
}

impl std::fmt::Debug for LoginGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginGuard(..)")
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `count`'s decimal text, written into `digits` (20 bytes hold any `u64`): the suppressed-records
/// summary's resource, borrowed from the stack instead of owned.
fn count_digits(digits: &mut [u8; 20], count: u64) -> &str {
    let mut cursor: &mut [u8] = &mut digits[..];
    let _ = std::io::Write::write_fmt(&mut cursor, format_args!("{count}"));
    let written = 20 - cursor.len();
    std::str::from_utf8(&digits[..written]).unwrap_or_default()
}

impl LoginGuard {
    /// A guard whose audit records go to `sink` (tests capture them).
    #[must_use]
    pub fn with_sink(sink: AuditSink) -> Self {
        Self {
            policy: RwLock::new(Arc::new(LoginLimitsPolicy::default())),
            limits: Mutex::default(),
            alarm: Mutex::default(),
            breakers: Mutex::default(),
            admin: Mutex::default(),
            audit: Mutex::default(),
            sustained: Mutex::default(),
            store_degraded: AtomicBool::new(false),
            no_key_warned: AtomicBool::new(false),
            unknown_warned: AtomicBool::new(false),
            sink,
        }
    }

    /// Publish this generation's policy; a disabled limiter is logged (BUSBAR-4037) every time.
    pub fn configure(&self, policy: LoginLimitsPolicy) {
        for (on, which) in [
            (policy.source.enabled, "auth.login_limits.per_source"),
            (policy.global.enabled, "auth.login_limits.global"),
        ] {
            if !on {
                diag_warn!(
                    LOGIN_LIMITER_DISABLED,
                    limiter = which,
                    "{which} is disabled: credential sign-ins are not limited by it (the \
                     per-account limiter still applies)"
                );
            }
        }
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(policy);
    }

    /// The policy in force.
    #[must_use]
    pub fn policy(&self) -> Arc<LoginLimitsPolicy> {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Resolve a request's client, raising BUSBAR-4036 (latched) when it cannot be told.
    #[must_use]
    pub fn source_of(
        &self,
        peer: Option<std::net::IpAddr>,
        headers: &axum::http::HeaderMap,
    ) -> ClientSource {
        let source = client_source(peer, headers, &self.policy().proxies);
        if let ClientSource::Unknown(why) = source {
            if !self.unknown_warned.swap(true, Ordering::Relaxed) {
                diag_warn!(LOGIN_CLIENT_ADDRESS_UNKNOWN, reason = ?why,
                    "the client address of a sign-in or admin request is unknown; its sign-in begins, \
                     callbacks and credential submissions share one per-source bucket with every \
                     other unknown source (set client_address.trusted_proxies \
                     when an ingress forwards for clients)");
            } else {
                diag_debug!(LOGIN_CLIENT_ADDRESS_UNKNOWN, reason = ?why,
                    "the client address of a sign-in or admin request is unknown");
            }
        }
        source
    }

    /// Judge and, when the gate admits it, write one record of `action` latched under its
    /// `principal`, spending `budget`; whether it is the first of its window (the warn follows
    /// that, not whether its row fit the budget).
    fn audit(
        &self,
        action: &str,
        resource: &str,
        principal: &str,
        window: u64,
        budget: node::AuditBudget,
        now: u64,
    ) -> bool {
        let decision = self.gate(action, principal, window, budget, now);
        if decision.record {
            self.write_row(action, resource, principal);
        }
        decision.first
    }

    /// [`Self::audit`] in a minute's window, latched in the gate under `subject` instead of the
    /// principal.
    fn audit_as(
        &self,
        action: &str,
        resource: &str,
        principal: &str,
        subject: &str,
        budget: node::AuditBudget,
        now: u64,
    ) -> bool {
        let decision = self.gate(action, subject, 60, budget, now);
        if decision.record {
            self.write_row(action, resource, principal);
        }
        decision.first
    }

    /// Write one admitted record to this guard's sink.
    fn write_row(&self, action: &str, resource: &str, principal: &str) {
        let outcome = match action {
            "auth.login_succeeded" => crate::audit_ring::OUTCOME_APPLIED,
            "auth.login_alarm" => crate::audit_ring::OUTCOME_DEGRADED,
            _ => crate::audit_ring::OUTCOME_REJECTED,
        };
        (self.sink)(action, resource, outcome, principal);
    }

    /// The audit gate's judgement of one record of `action` about `subject`, spending `budget`,
    /// the summary of what earlier minutes suppressed written first.
    fn gate(
        &self,
        action: &str,
        subject: &str,
        window: u64,
        budget: node::AuditBudget,
        now: u64,
    ) -> node::AuditDecision {
        let decision = lock(&self.audit)
            .login
            .admit(action, subject, window, budget, now);
        if let Some(count) = decision.summary {
            self.write_summary(count);
        }
        decision
    }

    /// The login gate's summary row: how many login records the minutes that passed suppressed.
    fn write_summary(&self, count: u64) {
        let mut digits = [0u8; 20];
        (self.sink)(
            "auth.login_throttled.suppressed",
            count_digits(&mut digits, count),
            crate::audit_ring::OUTCOME_REJECTED,
            "login-limiter",
        );
    }

    /// Judge one token-exchange refusal record (`auth::exchange`) in the exchange gate: the gates'
    /// one lock is taken once here and released before the caller writes any row.
    pub(crate) fn admit_exchange_refusal(
        &self,
        action: &str,
        subject: &str,
        window_secs: u64,
        now: u64,
    ) -> node::AuditDecision {
        lock(&self.audit).exchange.admit(
            action,
            subject,
            window_secs,
            node::AuditBudget::Shared,
            now,
        )
    }

    /// Write what the gates owe with no further refusal: login's summary once its minute has
    /// passed (`login_now`, Unix seconds), and each token-exchange key whose window has passed
    /// with its suppressed repeats (`exchange_now`, monotonic seconds). The refresher's sweep calls
    /// it once a minute; the shutdown write with every reading past every window. Rows are
    /// written outside the gates' one lock, which is taken once for both.
    pub(crate) fn write_owed(&self, login_now: u64, exchange_now: u64) {
        // Every exchange suppression is counted on a key (the subject-less one included), so the
        // exchange gate's own summary is the same count again and is not written.
        let (summary, owed) = {
            let mut gates = lock(&self.audit);
            (
                gates.login.take_owed(login_now).summary,
                gates.exchange.take_owed(exchange_now).keys,
            )
        };
        if let Some(count) = summary {
            self.write_summary(count);
        }
        crate::auth::exchange::write_owed_refusals(owed);
    }

    /// The node's guard, kept in the host's refresher: its sweep writes the owed audit counts once
    /// a minute and its last pass (the shutdown write, `refresh::last_pass`) writes every one left.
    /// A refresher that did not start is logged: an owed count is then written only with a later
    /// record of its key or by a full gate's sweep (the shutdown pass is the refresher's too).
    #[must_use]
    pub fn kept() -> Arc<Self> {
        let guard = Arc::new(Self::default());
        let kept = Arc::downgrade(&guard) as std::sync::Weak<dyn crate::refresh::Refreshable>;
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "construction: one clock read when the node's login guard is built and handed to the refresher"
            )
        )]
        if let Err(why) = crate::refresh::keep(kept, std::time::Instant::now() + AUDIT_SWEEP) {
            tracing::error!(
                reason = why,
                "the audit gates' sweep is not running: suppressed login and token-exchange \
                 refusal counts are written only with a later record of their key"
            );
        }
        guard
    }

    fn store_failed(&self, during: &'static str) {
        if !self.store_degraded.swap(true, Ordering::Relaxed) {
            diag_warn!(
                LOGIN_LIMITER_STORE_UNAVAILABLE,
                during,
                "the login attempt limiter cannot reach the core store; credential sign-ins are \
                 refused (503) without calling the login plugin until it answers"
            );
        } else {
            diag_debug!(
                LOGIN_LIMITER_STORE_UNAVAILABLE,
                during,
                "the login attempt limiter cannot reach the core store"
            );
        }
    }

    fn store_answered(&self) {
        if self.store_degraded.swap(false, Ordering::Relaxed) {
            tracing::info!(
                diag = %LOGIN_LIMITER_STORE_UNAVAILABLE.banner(),
                "the login attempt limiter reaches the core store again; credential sign-ins resume"
            );
        }
    }

    fn global_failure(&self, policy: &LoginLimitsPolicy, method: &str, now: u64) {
        if !policy.global.enabled {
            return;
        }
        let change = lock(&self.alarm).failure(policy.global.failures_per_minute, now);
        if let Some(node::AlarmChange::Tripped(rate)) = change {
            diag_warn!(LOGIN_GLOBAL_ALARM, method = %method, failures_per_minute = rate,
                "credential sign-in failures on this node passed the global alarm threshold; \
                 per-source limits are tightened while it holds");
            // A node-wide row, one a minute by its latch: outside every budget.
            let exempt = node::ExemptSubject::Global;
            self.audit(
                "auth.login_alarm",
                method,
                exempt.subject(),
                60,
                node::AuditBudget::Exempt(exempt),
                now,
            );
        }
    }

    fn tightened(&self, policy: &LoginLimitsPolicy, now: u64) -> bool {
        if !policy.global.enabled {
            return false;
        }
        let (on, change) = lock(&self.alarm).poll(policy.global.failures_per_minute, now);
        if change == Some(node::AlarmChange::Cleared) {
            tracing::info!(diag = %LOGIN_GLOBAL_ALARM.banner(),
                "credential sign-in failures fell below the global alarm threshold; per-source \
                 limits are restored");
        }
        on
    }

    /// `Some(retry_after_secs)` when `source` has spent its admin-door budget.
    #[must_use]
    pub fn admin_throttled(&self, source: ClientSource, now: u64) -> Option<u64> {
        let ClientSource::Known(ip) = source else {
            return None;
        };
        let limit = self.policy().admin;
        lock(&self.admin).throttled(ip, limit, now)
    }

    /// THE REDIRECT BEGIN: `Some(retry_after_secs)` when this begin is refused before any plugin
    /// call, else `None` and it is counted. Each begin calls the login plugin under one of the
    /// node's few offload permits, so it is never unlimited:
    ///
    /// 1. THE NODE CEILING: at most [`LoginLimitsPolicy::begin_ceiling_per_minute`] begins a minute
    ///    on this node, whatever their sources (also with the per-source limiter disabled);
    /// 2. PER SOURCE: at most `per_source.max_submissions_per_minute` in the last minute, the
    ///    budget redirect sign-in begins of any method and credential form submissions share. A
    ///    source busbar cannot tell (BUSBAR-4036: no peer, an internal peer forwarding with no
    ///    `trusted_proxies`, an unparseable hop) and a new source while the source table is full
    ///    of live sources share ONE bucket (`unattributed`) of that budget.
    ///
    /// The first throttle of a window is logged (BUSBAR-4070 for the ceiling, BUSBAR-4033 per
    /// source) and audited `auth.login_throttled` under the source (`source:node` for the
    /// ceiling).
    #[must_use]
    pub fn begin_throttled(&self, method: &str, source: ClientSource, now: u64) -> Option<u64> {
        let policy = self.policy();
        let ceiling = policy.begin_ceiling_per_minute();
        // One lock held to the count, so concurrent begins never pass the ceiling together.
        let mut limits = lock(&self.limits);
        if limits.begins.full(ceiling, now) {
            drop(limits);
            return Some(self.throttled_begin(&policy, method, "node", "ceiling", now));
        }
        let ip = match source {
            ClientSource::Known(ip) => Some(ip),
            ClientSource::Unknown(_) => None,
        };
        if let Some(label) = self.source_spent(&mut limits.sources, &policy, ip, now) {
            drop(limits);
            return Some(self.throttled_begin(&policy, method, &label, "begin", now));
        }
        limits.begins.count(now);
        None
    }

    /// The per-source budget (shared by begins, callbacks and credential submissions) of `ip`, or
    /// of the shared bucket for `None`: `Some(label of the bucket)` when it is spent, else `None`
    /// and this step is counted. A disabled per-source limiter spends nothing. `sources` is the
    /// table under the caller's one lock.
    fn source_spent(
        &self,
        sources: &mut node::SourceTable,
        policy: &LoginLimitsPolicy,
        ip: Option<std::net::IpAddr>,
        now: u64,
    ) -> Option<String> {
        if !policy.source.enabled {
            return None;
        }
        let tightened = self.tightened(policy, now);
        if !sources.begin(ip, policy, tightened, now) {
            return None;
        }
        let own = ip
            .map(source::SourceBucket::base)
            .filter(|b| sources.buckets.contains_key(b));
        Some(own.unwrap_or(source::SourceBucket::Shared).label())
    }

    /// THE REDIRECT CALLBACK: `Some(retry_after_secs)` when this callback is refused before the
    /// single-use claim (a store call) and any plugin call; else `None`, and it is counted. Every
    /// callback whose cookie decodes spends one, a replayed or mismatched one included, so it is
    /// never unlimited:
    ///
    /// 1. THE NODE CEILING: at most [`LoginLimitsPolicy::begin_ceiling_per_minute`] callbacks a
    ///    minute on this node, whatever their sources (also with the per-source limiter
    ///    disabled). Its count is the callbacks' own, apart from the begins', so a begin flood
    ///    never refuses an honest callback;
    /// 2. PER SOURCE: the per-source budget begins and credential submissions share (an unknown
    ///    source's is the shared bucket).
    ///
    /// So one cookie replayed for its whole life reaches the store at most the per-source budget a
    /// minute, and at most the node ceiling with the per-source limiter off. Logged (BUSBAR-4071)
    /// and audited as a begin throttle (`limiter=callback`, or `callback_ceiling` under
    /// `source:node`).
    #[must_use]
    pub fn callback_throttled(&self, method: &str, source: ClientSource, now: u64) -> Option<u64> {
        let policy = self.policy();
        let ceiling = policy.begin_ceiling_per_minute();
        // One lock held to the count, so concurrent callbacks never pass the ceiling together.
        let mut limits = lock(&self.limits);
        if limits.callbacks.full(ceiling, now) {
            drop(limits);
            return Some(self.throttled_begin(&policy, method, "node", "callback_ceiling", now));
        }
        let ip = match source {
            ClientSource::Known(ip) => Some(ip),
            ClientSource::Unknown(_) => None,
        };
        if let Some(label) = self.source_spent(&mut limits.sources, &policy, ip, now) {
            drop(limits);
            return Some(self.throttled_begin(&policy, method, &label, "callback", now));
        }
        limits.callbacks.count(now);
        None
    }

    /// THE CREDENTIAL BEGIN: `Some(retry_after_secs)` when this credential sign-in begin is
    /// refused before its begin step (and the login cookie it mints), else `None` and it is
    /// counted:
    ///
    /// 1. THE NODE CEILING: at most [`LoginLimitsPolicy::begin_ceiling_per_minute`] credential
    ///    begins a minute on this node, whatever their sources (also with the per-source limiter
    ///    disabled), counted apart from the redirect begins and callbacks and from the credential
    ///    submissions, so no flood of one refuses another;
    /// 2. PER SOURCE: the per-source budget every begin, callback and credential submission shares
    ///    (`None` or an unknown source: the shared bucket).
    ///
    /// Logged and audited as a begin throttle: BUSBAR-4070 `limiter=credential_begin_ceiling`
    /// under `source:node`, or BUSBAR-4033 `limiter=credential_begin` under the source.
    #[must_use]
    pub fn credential_begin_throttled(
        &self,
        method: &str,
        source: Option<ClientSource>,
        now: u64,
    ) -> Option<u64> {
        let policy = self.policy();
        let ceiling = policy.begin_ceiling_per_minute();
        // One lock held to the count, so concurrent begins never pass the ceiling together.
        let mut limits = lock(&self.limits);
        if limits.credential_begins.full(ceiling, now) {
            drop(limits);
            return Some(self.throttled_begin(
                &policy,
                method,
                "node",
                "credential_begin_ceiling",
                now,
            ));
        }
        let ip = match source {
            Some(ClientSource::Known(ip)) => Some(ip),
            Some(ClientSource::Unknown(_)) | None => None,
        };
        if let Some(label) = self.source_spent(&mut limits.sources, &policy, ip, now) {
            drop(limits);
            return Some(self.throttled_begin(&policy, method, &label, "credential_begin", now));
        }
        limits.credential_begins.count(now);
        None
    }

    /// THE CREDENTIAL SUBMISSION, before its single-use claim (2B-features 17:20 C1, R5-FINDINGS
    /// 11): `Err(retry_after_secs)` when it is refused before the claim (a core store call), the
    /// limiter's per-account store calls and the plugin; else `Ok`, with the sender's per-source
    /// reservation that [`judge_admitted`] settles. In the order the redirect callback takes:
    ///
    /// 1. THE NODE CEILING, checked: at most [`LoginLimitsPolicy::begin_ceiling_per_minute`]
    ///    credential form submissions a minute on this node, whatever their sources (also with the
    ///    per-source limiter disabled), its count apart from every begin and callback;
    /// 2. PER SOURCE: the sender's failure and submission budget ([`node::SourceTable::reserve`];
    ///    an unknown source is charged to the one shared bucket, as its begin and callback are);
    /// 3. only then is the ceiling spent, so a source over its own budget (one cookie replayed for
    ///    its whole life) never spends the node's.
    ///
    /// Logged and audited as a begin throttle: BUSBAR-4071 `limiter=credential_submit_ceiling`
    /// under `source:node`, or BUSBAR-4033 under the source.
    pub fn credential_submit_admitted(
        &self,
        method: &str,
        source: ClientSource,
        now: u64,
    ) -> Result<SourceAdmission, u64> {
        let policy = self.policy();
        let ceiling = policy.begin_ceiling_per_minute();
        // One lock held to the count, so concurrent submissions never pass the ceiling together.
        let mut limits = lock(&self.limits);
        if limits.credential_submits.full(ceiling, now) {
            drop(limits);
            return Err(self.throttled_begin(
                &policy,
                method,
                "node",
                "credential_submit_ceiling",
                now,
            ));
        }
        match self.source_admitted(&mut limits.sources, &policy, source, now) {
            Ok(admitted) => {
                limits.credential_submits.count(now);
                Ok(admitted)
            }
            Err(label) => {
                drop(limits);
                Err(self.source_refused(&policy, method, &label, now))
            }
        }
    }

    /// The per-source step of one credential submission from `source`: its failure reservation
    /// (none with the per-source limiter disabled), or `Err(label of the bucket)` when the source
    /// spent its failure or submission budget. A source busbar cannot tell is charged to the one
    /// shared bucket's submission rate, as its begin and callback are (2B-features 19:10 C6: one
    /// rule for the three doors), and reserves no failure. Writes nothing. `sources` is the table
    /// under the caller's one lock.
    fn source_admitted(
        &self,
        sources: &mut node::SourceTable,
        policy: &LoginLimitsPolicy,
        source: ClientSource,
        now: u64,
    ) -> Result<SourceAdmission, String> {
        if !policy.source.enabled {
            return Ok(SourceAdmission(None));
        }
        let ClientSource::Known(ip) = source else {
            return match self.source_spent(sources, policy, None, now) {
                Some(label) => Err(label),
                None => Ok(SourceAdmission(None)),
            };
        };
        let tightened = self.tightened(policy, now);
        match sources.reserve(ip, policy, tightened, now) {
            Ok(ticket) => Ok(SourceAdmission(Some(ticket))),
            Err(node::SourceRefusal::Failures(b) | node::SourceRefusal::Submissions(b)) => {
                Err(b.label())
            }
        }
    }

    /// Log, audit and count one credential submission a source's budget refused; its
    /// `Retry-After`.
    fn source_refused(
        &self,
        policy: &LoginLimitsPolicy,
        method: &str,
        label: &str,
        now: u64,
    ) -> u64 {
        let retry_after_secs = policy.retry_after_secs(method);
        let first = self.audit(
            "auth.login_throttled",
            method,
            &crate::cold::auth::login::source_principal(label),
            policy.source.failures.window_secs,
            node::AuditBudget::Shared,
            now,
        );
        if first {
            diag_warn!(LOGIN_THROTTLED_SOURCE, method = %method, source = %label,
                retry_after = retry_after_secs,
                "credential sign-in throttled: the source spent its budget");
        } else {
            diag_debug!(LOGIN_THROTTLED_SOURCE, method = %method, source = %label,
                "credential sign-in throttled: the source spent its budget");
        }
        crate::cold::auth::login::throttled_metric(method, "source");
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "throttle refusal, not the admitted path: the metric label is the configured login method name, bounded by configuration"
            )
        )]
        metrics::counter!(
            LOGIN_ATTEMPTS_TOTAL,
            "method" => method.to_owned(),
            "outcome" => "throttled"
        )
        .increment(1);
        retry_after_secs
    }

    /// Return a credential submission's per-source reservation unspent: its claim store could not
    /// answer, which is no failure of the sender's.
    pub fn refund_admission(&self, admitted: &SourceAdmission) {
        if let Some(ticket) = &admitted.0 {
            lock(&self.limits).sources.refund(ticket);
        }
    }

    /// THE LOGIN AUDIT GATE for a row the hosted flow writes itself: `true` when one row of
    /// `action` about `subject` is to be written (the first in its minute and, for a rejection or
    /// throttle row, within the node's 60-a-minute login audit budget; a success row is never
    /// budgeted); else it is counted, and the count is written (to this guard's sink) as one
    /// `auth.login_throttled.suppressed` summary row once its minute has passed, by the next row or
    /// the node's audit sweep.
    #[must_use]
    pub fn admit_audit(&self, action: &str, subject: &str, now: u64) -> bool {
        // The hosted flow writes a success row or a failure row: a success spends no budget.
        let budget = if action == "auth.login_succeeded" {
            node::AuditBudget::Subject
        } else {
            node::AuditBudget::Shared
        };
        self.gate(action, subject, 60, budget, now).record
    }

    /// Log, audit and count one throttled begin or callback (`limiter`); its `Retry-After`.
    fn throttled_begin(
        &self,
        policy: &LoginLimitsPolicy,
        method: &str,
        label: &str,
        limiter: &'static str,
        now: u64,
    ) -> u64 {
        let principal = crate::cold::auth::login::source_principal(label);
        // The code names the limiter that refused: a node begin ceiling, redirect or credential
        // (4070); the node's callback or credential submission ceiling, or a source's callback
        // budget (4071); or a source's begin budget, redirect or credential (4033). The node's
        // ceilings all audit under `source:node`, each with its own latch (no ceiling's refusal
        // hides another's in the same minute). All four ceilings' rows (begin, callback, credential
        // begin, credential submission) are outside every budget: their latches bound them to one
        // row a minute each, and the node-wide refusal is the one row the operator must get. A
        // source's row spends the shared budget.
        // A ceiling's subject is one of the fixed exempt subjects (`node::ExemptSubject`), never
        // derived from the request.
        let exempt = |code: crate::diagnostics::Diagnostic, subject: node::ExemptSubject| {
            (code, node::AuditBudget::Exempt(subject), subject.subject())
        };
        let (code, budget, subject) = match limiter {
            "ceiling" => exempt(LOGIN_BEGIN_CEILING, node::ExemptSubject::Node),
            "callback_ceiling" => {
                exempt(LOGIN_CALLBACK_THROTTLED, node::ExemptSubject::NodeCallback)
            }
            "credential_begin_ceiling" => exempt(
                LOGIN_BEGIN_CEILING,
                node::ExemptSubject::NodeCredentialBegin,
            ),
            "credential_submit_ceiling" => exempt(
                LOGIN_CALLBACK_THROTTLED,
                node::ExemptSubject::NodeCredentialSubmit,
            ),
            "callback" => (
                LOGIN_CALLBACK_THROTTLED,
                node::AuditBudget::Shared,
                principal.as_str(),
            ),
            _ => (
                LOGIN_THROTTLED_SOURCE,
                node::AuditBudget::Shared,
                principal.as_str(),
            ),
        };
        // The warn follows the latch (the first refusal of the minute), not whether its row fit.
        let first = self.audit_as(
            "auth.login_throttled",
            method,
            &principal,
            subject,
            budget,
            now,
        );
        if first {
            diag_warn!(code, method = %method, source = %label, limiter,
                "hosted sign-in begin or callback throttled: the source (or the node) spent its \
                 budget for the minute; the login plugin was not called");
        } else {
            diag_debug!(code, method = %method, source = %label, limiter,
                "hosted sign-in begin or callback throttled: the budget is spent");
        }
        crate::cold::auth::login::throttled_metric(method, limiter);
        policy.retry_after_secs(method)
    }

    /// Count one PRESENTED-AND-REFUSED admin credential from `source` (never a request that
    /// presented none). The refusal that spends the budget is logged and audited once.
    pub fn admin_refused(&self, source: ClientSource, now: u64) {
        let ClientSource::Known(ip) = source else {
            return;
        };
        let limit = self.policy().admin;
        if lock(&self.admin).refused(ip, limit, now) {
            let label = source::SourceBucket::base(ip).label();
            crate::diagnostics::diag_warn!(
                crate::diagnostics::ADMIN_AUTH_THROTTLED_SOURCE,
                source = %label,
                "one source spent its budget of refused admin credentials; it is answered 429 \
                 until the window passes"
            );
            (self.sink)(
                "admin.auth_throttled",
                &label,
                crate::audit_ring::OUTCOME_REJECTED,
                &crate::cold::auth::login::source_principal(&label),
            );
        }
    }
}

/// How often the refresher sweeps the guard's audit gates: an owed count is written at most this
/// long after its window (or minute) has passed.
const AUDIT_SWEEP: std::time::Duration = std::time::Duration::from_secs(60);

impl crate::refresh::Refreshable for LoginGuard {
    fn refresh(&self, now: std::time::Instant) -> std::time::Instant {
        self.write_owed(crate::store::now(), crate::auth::exchange::refusal_now());
        now + AUDIT_SWEEP
    }

    fn last(&self) {
        self.write_owed(u64::MAX, u64::MAX);
    }
}

impl crate::state::App {
    /// The node's login attempt limiter.
    #[must_use]
    pub fn login_guard(&self) -> &LoginGuard {
        &self.login_guard
    }
}

/// One credential submission, as the hosted flow hands it over. Its `Debug` prints no submitted
/// value and not the state (2B-features 17:20 C5).
#[derive(Clone)]
pub struct CredentialAttempt {
    /// The method (`identity-providers.<name>`) the login cookie names.
    pub method: String,
    /// The login's state (already checked against the cookie).
    pub state: String,
    /// The form as posted, `__state` removed, in order, duplicates kept (they are judged here).
    pub form: Vec<(String, String)>,
    /// Who sent it.
    pub source: ClientSource,
}

impl std::fmt::Debug for CredentialAttempt {
    /// The method, the posted field NAMES and the source; never a value or the state.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialAttempt")
            .field("method", &self.method)
            .field("state", &"<redacted>")
            .field("fields", &FieldNames(&self.form))
            .field("source", &self.source)
            .finish()
    }
}

/// The posted field NAMES of a form, printed as a list (the values never): no collected copy.
struct FieldNames<'a>(&'a [(String, String)]);

impl std::fmt::Debug for FieldNames<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(k, _)| k.as_str()))
            .finish()
    }
}

/// A credential submission's per-source step, taken before its single-use claim
/// ([`LoginGuard::credential_submit_admitted`]): the sender's failure reservation (none for an
/// unknown source or with the per-source limiter disabled), settled by [`judge_admitted`] or
/// returned by [`LoginGuard::refund_admission`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceAdmission(Option<node::SourceTicket>);

/// What the limiter and the plugin came to; the hosted flow renders it.
#[derive(Debug, Clone, PartialEq)]
pub enum CredentialVerdict {
    /// Signed in.
    Identified(Principal),
    /// The plugin declined the credential (401), or faulted (401, as before).
    Declined,
    /// The plugin could not reach its directory or IdP (503).
    Outage {
        /// The IdP's stated delay.
        retry_after_secs: Option<u64>,
    },
    /// Any other plugin answer (502 "didn't finish").
    Unfinished,
    /// Refused by a limiter, before the plugin (429).
    Throttled {
        /// The method's window in whole minutes.
        retry_after_secs: u64,
    },
    /// Refused before the plugin because busbar could not judge it safely: the store or the key
    /// is unavailable, the method's breaker is open, or the plugin was never entered (503).
    Unavailable {
        /// The delay to state; `None` = the default.
        retry_after_secs: Option<u64>,
    },
    /// A declared field was posted twice (400), refused before the plugin.
    Malformed,
}

/// The plugin, as the limiter calls it.
pub trait CredentialDoor: Send + Sync {
    /// The form `method` declares.
    fn declared_form<'a>(&'a self, method: &'a str) -> DoorFuture<'a, Option<LoginForm>>;
    /// Hand the canonical submission to `method`'s `complete_login`, each value already in the
    /// wiping holder `complete_login` takes it in.
    fn complete<'a>(
        &'a self,
        method: &'a str,
        state: String,
        submitted: Vec<(String, Secret<String>)>,
    ) -> DoorFuture<'a, (LoginJudged, Option<RejectHint>)>;
}

/// The canonical submission: what is forwarded, and the account identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canonical {
    /// Declared names only, in declared order, each once; each value in its wiping holder.
    pub forwarded: Vec<(String, Secret<String>)>,
    /// The first declared Text field's value; `None` when the form declares no Text field.
    pub account: Option<String>,
}

/// A declared name was posted more than once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateField(pub std::sync::Arc<str>);

/// Reduce a posted form to the declared one.
pub fn canonicalise(
    form: &LoginForm,
    posted: &[(String, String)],
) -> Result<Canonical, DuplicateField> {
    let mut account = None;
    let mut seen_text = false;
    for field in &form.fields {
        let mut values = posted.iter().filter(|(k, _)| k.as_str() == &*field.name);
        let value = values.next();
        if values.next().is_some() {
            return Err(DuplicateField(std::sync::Arc::clone(&field.name)));
        }
        if field.kind == FieldKind::Text && !seen_text {
            seen_text = true;
            account = Some(value.map(|(_, v)| v.clone()).unwrap_or_default());
        }
    }
    // Each declared name is posted at most once (checked above), so the first match is the one.
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "the forwarded list is collected once per credential submission and holds at most one entry per declared field of the configured login form (a duplicate is refused first), so its length is bounded by configuration"
        )
    )]
    let forwarded = form
        .fields
        .iter()
        .filter_map(|field| posted.iter().find(|(k, _)| k.as_str() == &*field.name))
        .map(|(k, v)| (k.clone(), Secret::new(v.clone())))
        .collect();
    Ok(Canonical { forwarded, account })
}

/// What the limiter needs from the running app.
pub struct Context<'a> {
    /// The node's limiter state.
    pub guard: &'a LoginGuard,
    /// The core store; `None` = unavailable.
    pub store: Option<&'a CoreStore>,
    /// The account key; `None` = no signing key.
    pub keyer: Option<key::AccountKeyer>,
    /// The plugin.
    pub door: &'a dyn CredentialDoor,
    /// Now, Unix seconds.
    pub now: u64,
}

/// `busbar_login_attempts_total{method,outcome}`: every credential submission, by outcome.
pub(crate) const LOGIN_ATTEMPTS_TOTAL: &str = "busbar_login_attempts_total";
/// `busbar_login_throttled_total{method,limiter}`: every throttled submission, by limiter.
pub(crate) const LOGIN_THROTTLED_TOTAL: &str = "busbar_login_throttled_total";

fn outcome_label(v: &CredentialVerdict) -> &'static str {
    match v {
        CredentialVerdict::Identified(_) => "identified",
        CredentialVerdict::Declined => "declined",
        CredentialVerdict::Outage { .. } => "outage",
        CredentialVerdict::Unfinished => "unfinished",
        CredentialVerdict::Throttled { .. } => "throttled",
        CredentialVerdict::Unavailable { .. } => "unavailable",
        CredentialVerdict::Malformed => "malformed",
    }
}

/// Judge one credential submission and, when it is admitted, run it: its per-source step, then
/// [`judge_admitted`]. The hosted flow takes the per-source step itself, before the single-use
/// claim ([`LoginGuard::credential_submit_admitted`]), and calls [`judge_admitted`].
pub async fn judge(cx: Context<'_>, attempt: CredentialAttempt) -> CredentialVerdict {
    let policy = cx.guard.policy();
    // The source table under the guard's one lock, released before any audit, store or plugin call.
    let admitted = {
        let mut limits = lock(&cx.guard.limits);
        cx.guard
            .source_admitted(&mut limits.sources, &policy, attempt.source, cx.now)
    };
    match admitted {
        Ok(admitted) => judge_admitted(cx, attempt, admitted).await,
        Err(label) => CredentialVerdict::Throttled {
            retry_after_secs: cx
                .guard
                .source_refused(&policy, &attempt.method, &label, cx.now),
        },
    }
}

/// Judge and, when it is admitted, run one credential submission whose per-source step
/// `admitted` already took: the method's breaker, its declared form, the account's fleet-wide
/// budget, then the plugin. A refusal that is no failure of the sender's returns `admitted`.
pub async fn judge_admitted(
    cx: Context<'_>,
    attempt: CredentialAttempt,
    admitted: SourceAdmission,
) -> CredentialVerdict {
    let method = attempt.method.clone();
    let verdict = judge_inner(cx, attempt, admitted).await;
    metrics::counter!(
        LOGIN_ATTEMPTS_TOTAL,
        "method" => method,
        "outcome" => outcome_label(&verdict)
    )
    .increment(1);
    verdict
}

async fn judge_inner(
    cx: Context<'_>,
    attempt: CredentialAttempt,
    admitted: SourceAdmission,
) -> CredentialVerdict {
    let guard = cx.guard;
    let policy = guard.policy();
    let method = attempt.method.as_str();
    let now = cx.now;
    // The store's own clock, read once for the op: the account slots' expiries.
    let store_now = crate::store::now();
    let retry_after_secs = policy.retry_after_secs(method);
    let window = policy.account_for(method).window_secs;
    // The per-source reservation the submission took before its claim: returned by every refusal
    // that is no failure of the sender's, kept (a failure) by a declined credential.
    let refund_source = |guard: &LoginGuard| guard.refund_admission(&admitted);

    let open = lock(&guard.breakers)
        .get(method)
        .is_some_and(|b| b.open(now));
    if open {
        refund_source(guard);
        return CredentialVerdict::Unavailable {
            retry_after_secs: Some(node::BREAKER_OPEN_SECS),
        };
    }

    let Some(form) = cx.door.declared_form(method).await else {
        refund_source(guard);
        return CredentialVerdict::Unavailable {
            retry_after_secs: None,
        };
    };
    let canonical = match canonicalise(&form, &attempt.form) {
        Ok(c) => c,
        Err(DuplicateField(name)) => {
            tracing::debug!(method = %method, field = %name,
                "credential sign-in refused: a declared field was posted more than once");
            refund_source(guard);
            return CredentialVerdict::Malformed;
        }
    };

    let Some(keyer) = cx.keyer.as_ref() else {
        refund_source(guard);
        if !guard.no_key_warned.swap(true, Ordering::Relaxed) {
            diag_warn!(LOGIN_LIMITER_NO_KEY, method = %method,
                "credential sign-in refused: no auth.signing_key is configured to key the login \
                 attempt limiter");
        } else {
            diag_debug!(LOGIN_LIMITER_NO_KEY, method = %method,
                "credential sign-in refused: no auth.signing_key");
        }
        return CredentialVerdict::Unavailable {
            retry_after_secs: None,
        };
    };
    let Some(store) = cx.store else {
        refund_source(guard);
        guard.store_failed("no core store");
        return CredentialVerdict::Unavailable {
            retry_after_secs: None,
        };
    };
    let fingerprint = canonical.account.as_deref().map(|a| keyer.fingerprint(a));
    // `fp:` and the fingerprint's first eight hex characters, spelled on the stack.
    let mut principal_buf = *b"fp:00000000";
    let principal: &str = match fingerprint.as_deref() {
        None => "fp:none",
        Some(f) => {
            principal_buf[3..].copy_from_slice(&f.as_bytes()[..8]);
            std::str::from_utf8(&principal_buf).unwrap_or("fp:none")
        }
    };

    // Per account, fleet-wide.
    let account_limit = policy.account_for(method);
    let slot = match &fingerprint {
        None => None,
        Some(fp) => match account::reserve(store, fp, account_limit, store_now).await {
            Ok(account::Reserved::Held(ticket)) => {
                guard.store_answered();
                Some(ticket)
            }
            Ok(account::Reserved::Full) => {
                guard.store_answered();
                refund_source(guard);
                // Its own latch per account and no shared count: no number of other lockouts
                // (made-up usernames) hides this one (2B-features 19:02 R2).
                let first = guard.audit(
                    "auth.login_throttled",
                    method,
                    principal,
                    window,
                    node::AuditBudget::Subject,
                    now,
                );
                if first {
                    diag_warn!(LOGIN_THROTTLED_ACCOUNT, method = %method, key = %principal,
                        retry_after = retry_after_secs,
                        "credential sign-in throttled: the account's failure ceiling is reached; \
                         the login plugin was not called");
                } else {
                    diag_debug!(LOGIN_THROTTLED_ACCOUNT, method = %method, key = %principal,
                        "credential sign-in throttled: the account's failure ceiling is reached");
                }
                if lock(&guard.sustained).throttled(fp, window, now) {
                    diag_warn!(LOGIN_ACCOUNT_THROTTLE_SUSTAINED, method = %method, key = %principal,
                        windows = node::SUSTAINED_WINDOWS,
                        "an account has been throttled for more than {} consecutive windows: a \
                         targeted account", node::SUSTAINED_WINDOWS);
                }
                crate::cold::auth::login::throttled_metric(method, "account");
                return CredentialVerdict::Throttled { retry_after_secs };
            }
            Err(account::StoreUnavailable) => {
                refund_source(guard);
                guard.store_failed("reserve");
                return CredentialVerdict::Unavailable {
                    retry_after_secs: None,
                };
            }
        },
    };

    let (judged, hint) = cx
        .door
        .complete(method, attempt.state, canonical.forwarded)
        .await;

    match judged {
        LoginJudged::NotRun => {
            refund_source(guard);
            if let Some(t) = &slot {
                if account::refund(store, t).await.is_err() {
                    guard.store_failed("refund");
                }
            }
            CredentialVerdict::Unavailable {
                retry_after_secs: None,
            }
        }
        LoginJudged::Plugin(LoginOutcome::Identify(principal_id)) => {
            refund_source(guard);
            if let Some(fp) = &fingerprint {
                if account::clear(store, fp, account_limit).await.is_err() {
                    guard.store_failed("clear");
                }
            }
            guard.audit(
                "auth.login_succeeded",
                method,
                principal,
                window,
                node::AuditBudget::Subject,
                now,
            );
            CredentialVerdict::Identified(principal_id)
        }
        LoginJudged::Plugin(LoginOutcome::Reject) | LoginJudged::Faulted => {
            guard.global_failure(&policy, method, now);
            guard.audit(
                "auth.login_failed",
                method,
                principal,
                window,
                node::AuditBudget::Shared,
                now,
            );
            if let (Some(h), Some(fp)) = (hint, &fingerprint) {
                let widest = policy
                    .per_method
                    .values()
                    .copied()
                    .chain([policy.account, account_limit])
                    .max_by_key(|l| l.max)
                    .unwrap_or(account_limit);
                let held = Limit {
                    max: widest.max,
                    window_secs: account_limit.window_secs,
                };
                if account::saturate(store, fp, held, store_now).await.is_err() {
                    guard.store_failed("saturate");
                }
                let action = match h {
                    RejectHint::AccountLocked => "auth.login_account_locked",
                    RejectHint::Throttled => "auth.login_plugin_throttled",
                };
                (guard.sink)(
                    action,
                    method,
                    crate::audit_ring::OUTCOME_REJECTED,
                    principal,
                );
            }
            CredentialVerdict::Declined
        }
        LoginJudged::Plugin(LoginOutcome::Outage { retry_after_secs }) => {
            let opened = {
                let mut breakers = lock(&guard.breakers);
                match breakers.get_mut(method) {
                    Some(breaker) => breaker.outage(now),
                    None => crate::cold::auth::login::first_outage(&mut breakers, method, now),
                }
            };
            if opened {
                diag_warn!(LOGIN_PROVIDER_BREAKER_OPEN, method = %method,
                    outages = node::BREAKER_OUTAGES, open_secs = node::BREAKER_OPEN_SECS,
                    "a credential method's identity provider failed repeatedly; sign-ins to it are \
                     answered 503 for {}s without calling it", node::BREAKER_OPEN_SECS);
            }
            CredentialVerdict::Outage { retry_after_secs }
        }
        LoginJudged::Plugin(_) => CredentialVerdict::Unfinished,
    }
}

use policy::Limit;

/// The running app's plugin door: the method's bound native auth image.
pub(crate) struct AppDoor<'a>(pub(crate) &'a crate::state::App);

impl CredentialDoor for AppDoor<'_> {
    fn declared_form<'a>(&'a self, method: &'a str) -> DoorFuture<'a, Option<LoginForm>> {
        Box::pin(crate::auth::login::declared_login_form(self.0, method))
    }

    /// Core's two fields, `username` and `password`, go to the plugin as `LoginIn::Credential`;
    /// nothing else of the submission does. The login's `state` was checked against the cookie by
    /// the hosted flow; the plugin is handed none.
    fn complete<'a>(
        &'a self,
        method: &'a str,
        _state: String,
        submitted: Vec<(String, Secret<String>)>,
    ) -> DoorFuture<'a, (LoginJudged, Option<RejectHint>)> {
        Box::pin(async move {
            crate::auth::login::complete_credential(self.0, method, &submitted).await
        })
    }
}

/// Judge and run one credential submission against the running app, its per-source step
/// `admitted` already taken before its claim ([`LoginGuard::credential_submit_admitted`]), at
/// `now` (the submission's one clock read).
pub async fn credential_attempt(
    app: &crate::state::App,
    attempt: CredentialAttempt,
    admitted: SourceAdmission,
    now: u64,
) -> CredentialVerdict {
    let gov = app.governance.as_deref();
    let door = AppDoor(app);
    judge_admitted(
        Context {
            guard: &app.login_guard,
            store: gov.and_then(|g| g.core_store().ok()),
            keyer: gov.and_then(|g| g.login_account_keyer()),
            door: &door,
            now,
        },
        attempt,
        admitted,
    )
    .await
}

/// The login-state cookie's MAC key: derived from the signing key, or (no signing key: such a
/// deployment cannot issue keys) one random key per process.
#[must_use]
pub fn state_key(app: &crate::state::App) -> Arc<key::StateKey> {
    static PROCESS: std::sync::LazyLock<Arc<key::StateKey>> = std::sync::LazyLock::new(|| {
        let mut material = [0u8; 32];
        busbar_contract::crypto::fill(&mut material)
            .expect("OS randomness for the login-state key");
        Arc::new(key::StateKey::derive(&material))
    });
    app.governance
        .as_deref()
        .and_then(|g| g.login_state_key())
        .map_or_else(|| PROCESS.clone(), Arc::new)
}

/// The claims owner and kind of single-use login states.
const STATE_OWNER: &str = "busbar.login-state";
const STATE_KIND: &str = "state-v1";

/// What claiming a login state answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateClaim {
    /// First use.
    Fresh,
    /// Already used: a replayed cookie.
    Replayed,
    /// The core store could not say (fail closed).
    Unavailable,
}

/// Make a login state single-use: the first completion of it wins, until `expires_at`. `issued_at`
/// is when the state was issued: after a detected Store restore a state issued before it is
/// answered as replayed (it may have been completed in the window the restore lost).
pub async fn claim_login_state(
    app: &crate::state::App,
    state: &str,
    issued_at: u64,
    expires_at: u64,
) -> StateClaim {
    let Some(store) = app.governance.as_deref().and_then(|g| g.core_store().ok()) else {
        app.login_guard.store_failed("claim login state");
        return StateClaim::Unavailable;
    };
    claim_state_in(&app.login_guard, store, state, issued_at, expires_at).await
}

pub(crate) async fn claim_state_in(
    guard: &LoginGuard,
    store: &CoreStore,
    state: &str,
    issued_at: u64,
    expires_at: u64,
) -> StateClaim {
    let _ = store.register_claim_scope(STATE_OWNER, STATE_KIND);
    let mut attempt = [0u8; 16];
    if busbar_contract::crypto::fill(&mut attempt).is_err() {
        return StateClaim::Unavailable;
    }
    // A distinct attempt per completion: two concurrent replays of one cookie are two attempts,
    // and exactly one of them wins.
    match crate::persistence::claims::Claims::authorized(store, STATE_OWNER, STATE_KIND)
        .redeem_as_since(state, issued_at, expires_at, &attempt)
        .await
    {
        Ok(crate::persistence::claims::Outcome::Claimed) => {
            guard.store_answered();
            StateClaim::Fresh
        }
        Ok(
            crate::persistence::claims::Outcome::AlreadyClaimed
            | crate::persistence::claims::Outcome::Expired,
        ) => {
            guard.store_answered();
            StateClaim::Replayed
        }
        Ok(_) | Err(_) => {
            guard.store_failed("claim login state");
            StateClaim::Unavailable
        }
    }
}

#[cfg(test)]
impl LoginGuard {
    /// The node's audit gates, held (tests read a gate's latches).
    pub(crate) fn audit_gates(&self) -> std::sync::MutexGuard<'_, node::AuditGates> {
        lock(&self.audit)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "../tests/login_limits_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;
    use crate::refresh::Refreshable;

    fn quiet(_: &str, _: &str, _: &'static str, _: &str) {}

    #[test]
    fn audit_sweep_fires_at_its_published_value() {
        assert_eq!(AUDIT_SWEEP, std::time::Duration::from_secs(60));
        let guard = LoginGuard::with_sink(quiet);
        let now = std::time::Instant::now();
        // One sweep pass answers the next exactly one AUDIT_SWEEP later: not sooner, not later.
        let next = guard.refresh(now);
        assert_eq!(next.duration_since(now), std::time::Duration::from_secs(60));
        assert!(next > now + std::time::Duration::from_secs(59));
        // And again from that pass.
        assert_eq!(
            guard.refresh(next).duration_since(next),
            std::time::Duration::from_secs(60)
        );
    }
}
