// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PER-NODE LIMITERS: source buckets, the global alarm, the per-method outage breaker, the
//! admin door and the audit gate. They are about this node's traffic and sit on the hot path, so
//! they live in memory; the per-account limiter, which protects the directory, is fleet-wide in the
//! core store (`super::account`). Every function takes `now` (Unix seconds) so tests drive time.

use std::collections::VecDeque;

use foldhash::HashMap;
use std::net::IpAddr;

use super::policy::{Limit, LoginLimitsPolicy};
use super::source::SourceBucket;

/// The most source buckets one node tracks (per table).
pub(crate) const MAX_TRACKED: usize = 65_536;

/// A failure reservation in the source table, settled after the plugin answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceTicket {
    ip: IpAddr,
    id: u64,
    /// Reserved in the shared bucket (the table was full of live sources).
    shared: bool,
}

/// Why the source table refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceRefusal {
    /// The source's failure ceiling (or an aggregate's) is reached.
    Failures(SourceBucket),
    /// The source's submission rate is reached.
    Submissions(SourceBucket),
}

#[derive(Debug, Default)]
pub(crate) struct Bucket {
    /// (time, ticket id) of each failure, reservations included.
    pub(crate) failures: VecDeque<(u64, u64)>,
    /// Time of each submission in the last minute (base buckets only).
    pub(crate) submissions: VecDeque<u64>,
}

impl Bucket {
    pub(crate) fn prune(&mut self, now: u64, window: u64) {
        while self
            .failures
            .front()
            .is_some_and(|(t, _)| now.saturating_sub(*t) >= window)
        {
            self.failures.pop_front();
        }
        while self
            .submissions
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= 60)
        {
            self.submissions.pop_front();
        }
    }

    pub(crate) fn idle(&self) -> bool {
        self.failures.is_empty() && self.submissions.is_empty()
    }
}

/// The per-source failure and submission table. HARD-BOUNDED: it never holds more than
/// [`MAX_TRACKED`] buckets, and it never evicts a live one (that would hand its source a fresh
/// budget). A source busbar cannot tell, and a new source while the table is full of live
/// sources, is judged in the one [`SourceBucket::Shared`] bucket: limited together, never not at
/// all.
#[derive(Debug, Default)]
pub(crate) struct SourceTable {
    pub(crate) buckets: HashMap<SourceBucket, Bucket>,
    next_id: u64,
    /// The second of the last full-table sweep: at most one sweep a second, so a full table
    /// costs no more than a lookup per request.
    swept_at: Option<u64>,
}

impl SourceTable {
    /// Judge one submission from `ip` and, when admitted, reserve one failure unit in every bucket
    /// of its hierarchy (or, the table full of live sources and `ip` not in it, in the shared
    /// bucket). `tightened`: the global alarm is tripped (a quarter of the failures, a third of
    /// the submissions).
    pub(crate) fn reserve(
        &mut self,
        ip: IpAddr,
        policy: &LoginLimitsPolicy,
        tightened: bool,
        now: u64,
    ) -> Result<SourceTicket, SourceRefusal> {
        let p = policy.source;
        let window = p.failures.window_secs;
        let cut = |n: u32, by: u32| {
            if tightened {
                (n / by).max(1)
            } else {
                n
            }
        };
        let ceilings = [p.failures.max, p.aggregate_48, p.aggregate_32];
        let submissions = cut(p.submissions_per_minute, 3);
        let shared = !self.room_for(&SourceBucket::hierarchy(ip), now, window);
        for (i, b) in judged_buckets(ip, shared).enumerate() {
            let bucket = self.buckets.entry(b).or_default();
            bucket.prune(now, window);
            if i == 0 {
                if bucket.submissions.len() >= submissions as usize {
                    return Err(SourceRefusal::Submissions(b));
                }
                bucket.submissions.push_back(now);
            }
            if bucket.failures.len() >= cut(ceilings[i], 4) as usize {
                return Err(SourceRefusal::Failures(b));
            }
        }
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        for b in judged_buckets(ip, shared) {
            if let Some(bucket) = self.buckets.get_mut(&b) {
                bucket.failures.push_back((now, id));
            }
        }
        Ok(SourceTicket { ip, id, shared })
    }

    /// Judge one redirect sign-in BEGIN from `ip` against the source's submission rate, the one
    /// per-source budget begins share with credential submissions; when admitted it is counted.
    /// `None` (a source busbar cannot tell) and a new source while the table is full of live
    /// sources are judged in the shared bucket. `true` when the budget is spent (the begin is
    /// refused and not counted). `tightened` cuts the budget to a third, as for submissions. A
    /// begin reserves no failure.
    pub(crate) fn begin(
        &mut self,
        ip: Option<IpAddr>,
        policy: &LoginLimitsPolicy,
        tightened: bool,
        now: u64,
    ) -> bool {
        let p = policy.source;
        let submissions = if tightened {
            (p.submissions_per_minute / 3).max(1)
        } else {
            p.submissions_per_minute
        };
        let window = p.failures.window_secs;
        let key = match ip.map(SourceBucket::base) {
            Some(own) if self.room_for(&std::iter::once(own), now, window) => own,
            _ => SourceBucket::Shared,
        };
        let bucket = self.buckets.entry(key).or_default();
        bucket.prune(now, window);
        if bucket.submissions.len() >= submissions as usize {
            return true;
        }
        bucket.submissions.push_back(now);
        false
    }

    /// Return a reservation: the attempt was not a failure.
    pub(crate) fn refund(&mut self, ticket: &SourceTicket) {
        for b in judged_buckets(ticket.ip, ticket.shared) {
            if let Some(bucket) = self.buckets.get_mut(&b) {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "the sweep is bounded by configuration: a bucket holds at most the source policy's configured failure ceilings (failures.max, aggregate_48, aggregate_32; reserve refuses past them), and it runs once per refunded submission"
                    )
                )]
                bucket.failures.retain(|(_, id)| *id != ticket.id);
            }
        }
    }

    /// Whether every bucket of `wanted` is in the table or fits in it (keeping one place for the
    /// shared bucket). A full table first drops its idle buckets (at most one sweep a second,
    /// `cold::auth::login`); a live bucket is never dropped.
    fn room_for(
        &mut self,
        wanted: &(impl Iterator<Item = SourceBucket> + Clone),
        now: u64,
        window: u64,
    ) -> bool {
        let fits = |table: &Self| {
            let missing = wanted
                .clone()
                .filter(|b| !table.buckets.contains_key(b))
                .count();
            let shared = usize::from(!table.buckets.contains_key(&SourceBucket::Shared));
            missing == 0 || table.buckets.len() + missing + shared <= MAX_TRACKED
        };
        if fits(self) {
            return true;
        }
        if self.swept_at != Some(now) {
            self.swept_at = Some(now);
            self.evict(now, window);
        }
        fits(self)
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.buckets.len()
    }
}

/// The buckets a judgement of `ip` is kept in: its own hierarchy, or the shared bucket.
fn judged_buckets(ip: IpAddr, shared: bool) -> impl Iterator<Item = SourceBucket> {
    let own = (!shared).then(|| SourceBucket::hierarchy(ip));
    shared
        .then_some(SourceBucket::Shared)
        .into_iter()
        .chain(own.into_iter().flatten())
}

/// THE GLOBAL ALARM: failures per minute on this node, as one `(second, failures)` entry per
/// second with a failure (at most 60 live) and their running total.
#[derive(Debug, Default)]
pub(crate) struct GlobalAlarm {
    seconds: VecDeque<(u64, u32)>,
    total: u32,
    tripped: bool,
}

/// A change of the alarm's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AlarmChange {
    /// It tripped with this many failures in the last minute.
    Tripped(u32),
    /// It cleared.
    Cleared,
}

impl GlobalAlarm {
    /// Failures in the last minute: the seconds that aged out leave the total as they leave the
    /// queue.
    fn rate(&mut self, now: u64) -> u32 {
        while let Some(&(t, n)) = self.seconds.front() {
            if now.saturating_sub(t) < 60 {
                break;
            }
            self.total = self.total.saturating_sub(n);
            self.seconds.pop_front();
        }
        self.total
    }

    /// Count one failure; `Some` when this one tripped the alarm.
    pub(crate) fn failure(&mut self, threshold: u32, now: u64) -> Option<AlarmChange> {
        self.rate(now);
        let latest = self.seconds.back().map(|last| last.0);
        if latest.is_some_and(|at| at >= now) {
            if let Some(last) = self.seconds.back_mut() {
                last.1 = last.1.saturating_add(1);
            }
        } else {
            self.seconds.push_back((now, 1));
        }
        self.total = self.total.saturating_add(1);
        let rate = self.rate(now);
        if !self.tripped && rate >= threshold {
            self.tripped = true;
            return Some(AlarmChange::Tripped(rate));
        }
        None
    }

    /// Whether the alarm is tripped now; `Some(Cleared)` as it clears.
    pub(crate) fn poll(&mut self, threshold: u32, now: u64) -> (bool, Option<AlarmChange>) {
        if self.tripped && self.rate(now) < threshold {
            self.tripped = false;
            return (false, Some(AlarmChange::Cleared));
        }
        (self.tripped, None)
    }
}

/// A NODE-WIDE CEILING: redirect sign-in begins (or, the guard's second one, callbacks) admitted
/// in the last minute, whatever their sources, as one `(second, admitted)` entry per second with
/// one (at most 60 live) and their running total.
#[derive(Debug, Default)]
pub(crate) struct BeginCeiling {
    seconds: VecDeque<(u64, u32)>,
    total: u32,
}

impl BeginCeiling {
    /// Begins admitted in the last minute.
    fn rate(&mut self, now: u64) -> u32 {
        while let Some(&(t, n)) = self.seconds.front() {
            if now.saturating_sub(t) < 60 {
                break;
            }
            self.total = self.total.saturating_sub(n);
            self.seconds.pop_front();
        }
        self.total
    }

    /// Whether `ceiling` begins were already admitted in the last minute (the next is refused).
    pub(crate) fn full(&mut self, ceiling: u32, now: u64) -> bool {
        self.rate(now) >= ceiling
    }

    /// Count one admitted begin.
    pub(crate) fn count(&mut self, now: u64) {
        self.rate(now);
        match self.seconds.back_mut() {
            Some(last) if last.0 >= now => last.1 = last.1.saturating_add(1),
            _ => self.seconds.push_back((now, 1)),
        }
        self.total = self.total.saturating_add(1);
    }
}

/// THE SIGN-IN DOORS' NODE LIMITS under the guard's ONE lock: the per-source table and the four
/// node ceilings (redirect begins, callbacks, credential begins, credential submissions), each its
/// own count. A begin, callback or credential submission takes this lock once, judges its ceiling
/// and its source budget in it and counts both, so concurrent ones never pass either together.
#[derive(Debug, Default)]
pub(crate) struct SignInLimits {
    pub(crate) sources: SourceTable,
    pub(crate) begins: BeginCeiling,
    /// Redirect callbacks: their own count, so a begin flood never refuses one.
    pub(crate) callbacks: BeginCeiling,
    /// Credential sign-in begins: their own count, apart from the redirect ones.
    pub(crate) credential_begins: BeginCeiling,
    /// Credential form submissions: their own count, apart from every other.
    pub(crate) credential_submits: BeginCeiling,
}

/// THE PER-METHOD OUTAGE BREAKER: [`BREAKER_OUTAGES`] plugin outages within
/// [`BREAKER_WINDOW_SECS`] open it for [`BREAKER_OPEN_SECS`].
#[derive(Debug, Default)]
pub(crate) struct Breaker {
    outages: VecDeque<u64>,
    open_until: u64,
}

/// Outages that open the breaker.
pub const BREAKER_OUTAGES: usize = 5;
/// Their window, seconds.
const BREAKER_WINDOW_SECS: u64 = 60;
/// How long it stays open, seconds (also its `Retry-After`).
pub const BREAKER_OPEN_SECS: u64 = 30;

impl Breaker {
    /// Whether the method is held open now.
    pub(crate) fn open(&self, now: u64) -> bool {
        now < self.open_until
    }

    /// Count one plugin outage; `true` when this one opened the breaker.
    pub(crate) fn outage(&mut self, now: u64) -> bool {
        while self
            .outages
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= BREAKER_WINDOW_SECS)
        {
            self.outages.pop_front();
        }
        self.outages.push_back(now);
        if self.outages.len() >= BREAKER_OUTAGES && !self.open(now) {
            self.outages.clear();
            self.open_until = now + BREAKER_OPEN_SECS;
            return true;
        }
        false
    }
}

/// THE ADMIN DOOR: presented-and-refused credentials per source.
#[derive(Debug, Default)]
pub(crate) struct AdminTable {
    pub(crate) buckets: HashMap<SourceBucket, VecDeque<u64>>,
}

impl AdminTable {
    /// `Some(retry_after_secs)` when `ip` has spent its budget: the time until its oldest refusal
    /// leaves the window.
    pub(crate) fn throttled(&mut self, ip: IpAddr, limit: Limit, now: u64) -> Option<u64> {
        let bucket = self.buckets.get_mut(&SourceBucket::base(ip))?;
        while bucket
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= limit.window_secs)
        {
            bucket.pop_front();
        }
        if bucket.len() < limit.max as usize {
            return None;
        }
        let oldest = *bucket.front()?;
        Some((oldest + limit.window_secs).saturating_sub(now).max(1))
    }

    /// Count one refused credential from `ip`; `true` when it is the one that spent the budget
    /// (the first refusal of the window, which is audited).
    pub(crate) fn refused(&mut self, ip: IpAddr, limit: Limit, now: u64) -> bool {
        if self.buckets.len() >= MAX_TRACKED {
            self.evict(now, limit.window_secs);
        }
        let bucket = self.buckets.entry(SourceBucket::base(ip)).or_default();
        while bucket
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= limit.window_secs)
        {
            bucket.pop_front();
        }
        bucket.push_back(now);
        bucket.len() == limit.max as usize
    }
}

/// The per-node budget of login audit REJECTION records a minute, per gate: failed sign-ins, source
/// throttles, the hosted flow's failure rows, the token-exchange refusals ([`AuditBudget::Shared`]).
const AUDIT_BUDGET_PER_MINUTE: u32 = 60;

/// Which per-minute budget a login audit record spends, decided where the record is written (the
/// writer knows what the row is).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditBudget {
    /// None, and a full gate never holds it under a subject-less latch. A node-wide row (a node
    /// ceiling's refusal under `source:node`, the global alarm): its latch alone bounds it to one a
    /// minute, its subjects are a fixed set ([`ExemptSubject`]), and it is the one row the operator
    /// must get. Only for the subject it names: the gate judges an exempt record about any other
    /// subject as [`AuditBudget::Shared`], so its latches can never grow with caller-derived
    /// subjects.
    Exempt(ExemptSubject),
    /// None: one row per subject per window by its latch, no count shared with other subjects
    /// (2B-features 19:02 R2). An account lockout's row (no number of made-up usernames hides a
    /// real account's) and a success (`auth.login_succeeded`, a real sign-in that already passed
    /// every limiter). Their volume is bounded by the node's credential submission ceiling and the
    /// per-source budgets; when the gate is full of live latches such a row is written unlatched.
    Subject,
    /// The shared budget of every other rejection ([`AUDIT_BUDGET_PER_MINUTE`]).
    Shared,
}

/// THE EXEMPT SUBJECTS: the one fixed set of subjects a node-wide login audit row is latched
/// under ([`AuditBudget::Exempt`]). No caller-derived text can name one, so the latches exempt
/// rows take are bounded by this set times the fixed actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExemptSubject {
    /// The global failure alarm (`auth.login_alarm`).
    Global,
    /// The node's redirect begin ceiling: `source:node`, the principal its row names
    /// (`cold::auth::login::source_principal("node")`).
    Node,
    /// The node's redirect callback ceiling.
    NodeCallback,
    /// The node's credential begin ceiling.
    NodeCredentialBegin,
    /// The node's credential submission ceiling.
    NodeCredentialSubmit,
}

impl ExemptSubject {
    /// The subject this row is latched under.
    pub(crate) const fn subject(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Node => "source:node",
            Self::NodeCallback => "source:node:callback",
            Self::NodeCredentialBegin => "source:node:credential_begin",
            Self::NodeCredentialSubmit => "source:node:credential_submit",
        }
    }
}

/// The longest subject a latch owns; a longer one is counted on its action's subject-less latch.
const MAX_SUBJECT: usize = 256;

/// THE AUDIT GATE: first record per (action, subject) per window, within the per-node budget it
/// spends ([`AuditBudget`]); every suppressed record is counted, never dropped: on its key's latch
/// (written with the key's next record, or taken by a sweep once the key's window has passed) and
/// in the gate's minute summary. A new subject the budget or a full gate holds back is counted
/// under its action's one subject-less latch, so neither rows nor latches grow with a flood of
/// distinct subjects; so is a subject past [`MAX_SUBJECT`] bytes. A full gate holds back neither a
/// node-wide row (it always latches) nor a per-subject row (written unlatched). A spent budget counts without
/// moving a latch's window. The first record of a key's window is answered `first` whether or not
/// its row fits the budget ([`AuditDecision::first`]), so the warn that follows it is never hidden
/// by the budget and never repeated in the window.
#[derive(Debug, Default)]
pub(crate) struct AuditGate {
    /// action -> subject -> its latch.
    pub(crate) latches: HashMap<String, HashMap<String, Latch>>,
    /// How many (action, subject) latches `latches` holds.
    pub(crate) latched: usize,
    /// No keyed (subject-named) latch expires before this (Unix seconds): a lower bound, set
    /// exactly by each sweep of expired latches and lowered by each new keyed latch. A full gate
    /// sweeps once it has passed, so expired latches make room though the action's subject-less
    /// latch exists (2B-features G2), and never rescans a table of live latches on every record.
    /// A subject-less latch is not counted: it may be dated to the window before
    /// ([`AuditGate::admit`]) and would make every record rescan.
    pub(crate) evict_at: u64,
    minute: u64,
    spent: u32,
    suppressed: u64,
}

/// THE NODE'S AUDIT GATES, held under ONE lock (the login guard's): the login gate and the
/// token-exchange refusal gate (`auth::exchange`). Each keeps its own latches, [`MAX_TRACKED`] and
/// per-minute budget, so neither gate's summary nor budget counts the other's records (a login
/// flood never spends the exchange rows). The lock is taken once per judged record and once per
/// sweep for both gates, and never held while a row is written.
#[derive(Debug, Default)]
pub(crate) struct AuditGates {
    /// The login records' gate.
    pub(crate) login: AuditGate,
    /// The token-exchange refusal rows' gate.
    pub(crate) exchange: AuditGate,
}

/// One (action, subject)'s latch: the window its record was last written in (or its count last
/// moved to), that window's length, the records it suppressed since its last record, and the end
/// (Unix seconds, exclusive) of the window whose first record it has already answered `first`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Latch {
    pub(crate) window: u64,
    pub(crate) secs: u64,
    pub(crate) owed: u64,
    pub(crate) first_until: u64,
}

impl Latch {
    /// The end (Unix seconds, exclusive) of the window this latch is open in.
    pub(crate) fn ends(&self) -> u64 {
        window_end(self.window, self.secs)
    }
}

/// What the gate decided for one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditDecision {
    /// Write it.
    pub(crate) record: bool,
    /// It is the first record of its (action, subject) in its window, written or (over its
    /// budget) counted: the warn follows this, not `record`.
    pub(crate) first: bool,
    /// A summary to write first: how many records the previous minutes suppressed.
    pub(crate) summary: Option<u64>,
    /// With `record`: the records of this key suppressed since its last record (written with it).
    pub(crate) carried: u64,
    /// The record (or its count) is held under the action's subject-less latch.
    pub(crate) bucketed: bool,
    /// The expired latches a full gate gave up that owed a count, as `(action, subject, count)`.
    pub(crate) owed: Vec<(String, String, u64)>,
}

/// What a sweep takes from the gate: the summary of the minutes that passed, and every latch whose
/// window has passed while it owed a count, as `(action, subject, count)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Owed {
    /// How many records the minutes that passed suppressed (the gate's summary).
    pub(crate) summary: Option<u64>,
    /// Each expired key's records suppressed since its last record.
    pub(crate) keys: Vec<(String, String, u64)>,
}

/// The end (Unix seconds, exclusive) of `window`, `secs` long.
fn window_end(window: u64, secs: u64) -> u64 {
    window.saturating_add(1).saturating_mul(secs)
}

/// Whether `latch` gives the first record of the window ending at `end`, which it then has.
fn first_of_window(latch: &mut Latch, now: u64, end: u64) -> bool {
    let first = now >= latch.first_until;
    if first {
        latch.first_until = end;
    }
    first
}

impl AuditGate {
    /// The records suppressed since the last summary, taken: what a gate that closes writes, so nothing goes
    /// silent.
    pub(crate) fn take_suppressed(&mut self) -> u64 {
        std::mem::take(&mut self.suppressed)
    }

    /// Judge one record of `action` about `subject` under a latch of `window_secs`, spending
    /// `budget`.
    pub(crate) fn admit(
        &mut self,
        action: &str,
        subject: &str,
        window_secs: u64,
        budget: AuditBudget,
        now: u64,
    ) -> AuditDecision {
        let mut decision = AuditDecision {
            record: false,
            first: false,
            summary: self.roll(now),
            carried: 0,
            bucketed: false,
            owed: Vec::new(),
        };
        let secs = window_secs.max(1);
        let window = now / secs;
        let end = window_end(window, secs);
        // The exemption holds for its own fixed subject only: an exempt record about any other
        // subject is judged as a shared rejection, budgeted and bucketed (2A-sec 21:44 g1).
        let budget = match budget {
            AuditBudget::Exempt(exempt) if exempt.subject() != subject => AuditBudget::Shared,
            budget => budget,
        };
        let mut subject = subject;
        if subject.len() > MAX_SUBJECT {
            // Never truncated into a key (two long subjects must not share a prefix key).
            subject = "";
            decision.bucketed = true;
        }
        // A node-wide row's subjects are a fixed set: it always latches, so a full gate never
        // holds it under a subject-less latch another row already spent (2B-features 19:02 R1).
        if self.latched >= MAX_TRACKED
            && !matches!(budget, AuditBudget::Exempt(_))
            && !self.holds(action, subject)
        {
            // Full: the expired latches go (their counts owed) until the action's subject-less
            // latch exists, and again once a keyed latch may have expired; still full, the new
            // subject is held under that latch.
            if !self.holds(action, "") || now >= self.evict_at {
                decision.owed = self.take_expired(now);
            }
            if self.latched >= MAX_TRACKED {
                if budget == AuditBudget::Subject {
                    // Spends no shared count: written unlatched, and warned (R1, R2).
                    decision.record = true;
                    decision.first = true;
                    return decision;
                }
                subject = "";
                decision.bucketed = true;
            }
        }
        let spent = budget == AuditBudget::Shared && self.spent >= AUDIT_BUDGET_PER_MINUTE;
        match self
            .latches
            .get_mut(action)
            .and_then(|s| s.get_mut(subject))
        {
            Some(latch) if latch.window == window || spent => {
                // Counted on the key; a spent budget never moves its window, so the key's next
                // record after the budget returns is not delayed by other subjects.
                latch.owed = latch.owed.saturating_add(1);
                self.suppressed = self.suppressed.saturating_add(1);
                decision.first = first_of_window(latch, now, end);
            }
            Some(latch) => {
                decision.first = first_of_window(latch, now, end);
                decision.carried = latch.owed;
                *latch = Latch {
                    window,
                    secs,
                    owed: 0,
                    first_until: end,
                };
                self.spend(budget);
                decision.record = true;
            }
            None if spent => {
                // A new subject with no budget left: counted under the action's subject-less latch.
                self.suppressed = self.suppressed.saturating_add(1);
                decision.bucketed = true;
                match self.latches.get_mut(action).and_then(|s| s.get_mut("")) {
                    // Counted without moving the latch's window (as for a key).
                    Some(latch) => {
                        latch.owed = latch.owed.saturating_add(1);
                        decision.first = first_of_window(latch, now, end);
                    }
                    // No record yet: dated to the window before, so the bucket's first record
                    // after the budget returns is not delayed.
                    None => {
                        self.first_latch(
                            action,
                            "",
                            Latch {
                                window: window.saturating_sub(1),
                                secs,
                                owed: 1,
                                first_until: end,
                            },
                        );
                        decision.first = true;
                    }
                }
            }
            None => {
                self.first_latch(
                    action,
                    subject,
                    Latch {
                        window,
                        secs,
                        owed: 0,
                        first_until: end,
                    },
                );
                self.spend(budget);
                decision.record = true;
                decision.first = true;
            }
        }
        decision
    }

    /// Spend one record of `budget`'s per-minute count (only [`AuditBudget::Shared`] has one).
    fn spend(&mut self, budget: AuditBudget) {
        if budget == AuditBudget::Shared {
            self.spent += 1;
        }
    }

    /// Take what the gate owes at `now` with no further record: the summary once its minute has
    /// passed, and every latch whose window has passed (removed), with the count it owed. A
    /// reading past every window (`u64::MAX`, the shutdown write) takes everything.
    pub(crate) fn take_owed(&mut self, now: u64) -> Owed {
        Owed {
            summary: self.roll(now),
            keys: self.take_expired(now),
        }
    }

    /// A new minute at `now`: the budget is restored and the minute's suppressed count answered.
    fn roll(&mut self, now: u64) -> Option<u64> {
        let minute = now / 60;
        if minute == self.minute {
            return None;
        }
        self.minute = minute;
        self.spent = 0;
        let suppressed = std::mem::take(&mut self.suppressed);
        (suppressed > 0).then_some(suppressed)
    }

    fn holds(&self, action: &str, subject: &str) -> bool {
        self.latches
            .get(action)
            .is_some_and(|s| s.contains_key(subject))
    }
}

/// Consecutive account-throttled windows that make a sustained (targeted) throttle.
pub const SUSTAINED_WINDOWS: u32 = 4;

/// Tracks how many consecutive windows each account has been throttled in.
#[derive(Debug, Default)]
pub(crate) struct Sustained {
    pub(crate) accounts: HashMap<String, (u64, u32, bool)>,
}

impl Sustained {
    /// Note a throttle of `fingerprint`; `true` once it has been throttled in more than
    /// [`SUSTAINED_WINDOWS`] consecutive windows (once per window).
    pub(crate) fn throttled(&mut self, fingerprint: &str, window_secs: u64, now: u64) -> bool {
        let window = now / window_secs.max(1);
        if self.accounts.len() >= MAX_TRACKED {
            self.evict(window);
        }
        if !self.accounts.contains_key(fingerprint) {
            self.first_throttle(fingerprint, window);
        }
        let Some(entry) = self.accounts.get_mut(fingerprint) else {
            return false;
        };
        if entry.1 == 0 || window == entry.0 + 1 {
            entry.1 += 1;
            entry.2 = false;
        } else if window != entry.0 {
            entry.1 = 1;
            entry.2 = false;
        }
        entry.0 = window;
        if entry.1 > SUSTAINED_WINDOWS && !entry.2 {
            entry.2 = true;
            return true;
        }
        false
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "../tests/login_limits_node_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn breaker_outages_admits_n_and_refuses_n_plus_one() {
        assert_eq!(BREAKER_OUTAGES, 5);
        let mut b = Breaker::default();
        // Four outages in the window: the method is still served.
        for i in 0..4 {
            assert!(!b.outage(T0 + i), "outage {} does not open it", i + 1);
            assert!(!b.open(T0 + i));
        }
        // The fifth opens it.
        assert!(b.outage(T0 + 4), "the fifth outage opens the breaker");
        assert!(b.open(T0 + 4));
    }

    #[test]
    fn breaker_window_secs_holds_at_its_boundary() {
        assert_eq!(BREAKER_WINDOW_SECS, 60);
        // The first of five outages 59 s before the fifth is still in the window: it opens.
        let mut within = Breaker::default();
        for at in [0, 1, 2, 3] {
            assert!(!within.outage(T0 + at));
        }
        assert!(within.outage(T0 + 59), "five outages within 60 s open it");
        // 60 s after the first, the first has left the window: four remain, it stays closed.
        let mut past = Breaker::default();
        for at in [0, 1, 2, 3] {
            assert!(!past.outage(T0 + at));
        }
        assert!(!past.outage(T0 + 60), "an outage 60 s old no longer counts");
        assert!(!past.open(T0 + 60));
        // One more at that second makes five within 60 s (seconds 1, 2, 3, 60, 60): it opens.
        assert!(past.outage(T0 + 60));
    }
}
