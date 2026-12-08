// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Held push targets (DATA-PUSH-HELD-TARGET; design note and its REVIEW of 24 Nov 13:08).
//!
//! A verified caller's session states PUSH_TARGET: the address a delivery goes to, the task it is for and the
//! headers every delivery presents (the caller's credential among them). Core judges the address (`https`
//! only, no userinfo, then the instance's destination judge, asked only once the setter stands), seals the headers and the
//! address's query under a key derived for (instance, reference) from the node's signing secret, binds the target
//! to the verified subject (and the governed key it was admitted as), the instance and the task, keeps one row of
//! it in the instance's host-private scope (`TARGETS`) and answers its reference: 128 bits from core's generator.
//! The stored row is authenticated whole: one HMAC over every clear field (expiry, task, subject, key, method,
//! base address, roots) and the sealed blob, so a row rewritten in the store does not open: it is counted,
//! reported and never loaded or delivered.
//!
//! A DATA unit (the anonymous callback among them) states only the held PUSH: PUSH_REF = `<reference>.<task>`
//! and a body. [`HeldTable::admit`] resolves it in memory (a per-instance table, loaded and kept current from
//! the cold path by [`StorePushQueue::refresh_targets`]): no store call, no process-wide lock, one clock read.
//! An unknown, expired, malformed or other instance's reference is refused alike ([`Refusal::Unknown`],
//! R_NOT_FOUND: retryable, this node may not have learned it yet); a task that is not the target's, a body over
//! [`BODY_MAX`] and a reference past its rate ([`PER_WINDOW`] in each [`WINDOW_MS`], one atomic per reference)
//! are refused with their own codes. A taken body waits on its target (at most [`PENDING_PER_REF`]) and wakes the
//! instance's delivery worker.
//!
//! Queue shape (for designer 1): the worker drains every target's waiting bodies into the instance's durable
//! push queue in ONE batched store request per round (chunks of [`BATCH`] rows), never one store write per
//! callback, then delivers as every queued push is delivered (the connector's guard judges the address dialled,
//! no redirect is followed, `RetryPolicy(PlanePush)`). A held row names only the reference, the task and the body;
//! the credential is opened from custody when the attempt is built. At delivery the subject's standing is
//! re-checked: a subject that no longer stands delivers nothing and every target of it is removed.
//!
//! Bounded: a mandatory expiry clamped to [`TTL_MAX_S`]; at most [`PER_SUBJECT`] live targets per subject and
//! [`PER_INSTANCE`] per instance. Audited: SET, replace, DELETE and removal write one row each (principal,
//! instance, task, address origin; never the credential, the query or the path). Deliveries are counted;
//! refusals and failed deliveries are reported (log line and audit row) at most once per [`REPORT_MS`] per kind,
//! with the count of repeats.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use busbar_contract::crypto;
use busbar_contract::records::VirtualKey;
use busbar_contract::secure::SecureVec;
use busbar_contract::Secret;
use busbar_plugin_sdk::fail::refused::{
    R_AUTH_REQUIRED, R_CONFLICT, R_DENIED, R_INVALID, R_NOT_FOUND, R_RATE_LIMITED,
};
use busbar_plugin_sdk::host_side::caller::Caller;
use busbar_plugin_sdk::plane::tag as plane;
use busbar_plugin_sdk::plane::DEST_ALLOWED;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer};
use busbar_ports::binder::TrustAnchor;
use tokio::sync::Notify;

use super::StorePushQueue;
use crate::audit::auditlog::AuditRowInput;
use crate::host_services::Standing;
use crate::persistence::scoped::{Expected, Mutation, Predicate, Request, ScopedStore};
use crate::plugin_records::store::{denied, label, operation};
use crate::plugin_records::RecordsDenied;
use crate::retry::PortError;

/// The held targets of one instance (host-private scope, keyed by the 16-byte reference).
pub(crate) const TARGETS: &str = "busbar.plane-push-target.v1";

/// The longest a target is held: a SET's ttl is clamped to it.
pub const TTL_MAX_S: u64 = 7 * 24 * 60 * 60;
/// Live targets one subject holds in one instance.
pub const PER_SUBJECT: usize = 64;
/// Live targets one instance holds.
pub const PER_INSTANCE: usize = 4096;
/// The largest body a held push carries.
pub const BODY_MAX: usize = 64 * 1024;
/// A reference's delivery window and the held pushes it takes in each.
pub const WINDOW_MS: u64 = 60_000;
pub const PER_WINDOW: u32 = 60;
/// Bodies one target holds for the worker.
pub const PENDING_PER_REF: usize = 64;
/// Rows of one batched store request.
pub const BATCH: usize = 32;
/// A refusal or failure kind is reported at most once in this many milliseconds, with its count.
pub const REPORT_MS: u64 = 60_000;
/// How long a drained held push stays queued for delivery, seconds.
const HELD_TTL_S: u64 = 3600;
/// The longest task reference (the key-text bound of the IF's SIGNAL and CHANNEL keys).
const TASK_MAX: usize = super::outcome::MAX_REF;
/// Headers a target presents, and their bytes.
const HEADERS_MAX: usize = 16;
const HEADER_BYTES_MAX: usize = 8 * 1024;
/// The longest address.
const URL_MAX: usize = 2048;

/// The held target row's version: 1 (VERSIONS-ARE-155-PLUS-ONE: the row is born in 1.6.0).
/// A store a 1.6.0 pre-release build wrote is refused at boot by its manifest namespace, so no
/// other version is read; a row stating a later version is a later build's (`Stated::Later`),
/// one stating 0 no build wrote.
pub(super) const ROW_VERSION: u8 = 1;
const SEAL_INFO: &[u8] = b"busbar.plane-push-target.v1";
const IV: usize = 16;
const MAC: usize = 32;

/// Anonymous PUSH_TARGET SETs a DATA unit refused: the count and the report window. One process-wide value
/// (the session holds no instance table); a test makes its own. Atomics only.
pub(super) struct Anonymous {
    /// Refused, monotonic.
    sets: AtomicU64,
    /// Refused since the last report.
    unreported: AtomicU64,
    /// When the last refusal was reported (UNIX ms; 0 = never).
    reported_at: AtomicU64,
}

impl Anonymous {
    pub(super) const fn new() -> Self {
        Self {
            sets: AtomicU64::new(0),
            unreported: AtomicU64::new(0),
            reported_at: AtomicU64::new(0),
        }
    }

    /// One refusal at `now`: counted; reported (its code, the count; a `plane_push_held_refused` row to
    /// `audit`) at most once per [`REPORT_MS`], with the count of repeats.
    pub(super) fn refused(&self, now: u64, audit: &dyn Fn(AuditRowInput)) {
        self.sets.fetch_add(1, Ordering::Relaxed);
        self.unreported.fetch_add(1, Ordering::Relaxed);
        let last = self.reported_at.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < REPORT_MS {
            return;
        }
        if self
            .reported_at
            .compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let repeats = self.unreported.swap(0, Ordering::Relaxed);
        crate::diagnostics::diag_warn!(
            crate::diagnostics::PUSH_TARGET_NOT_STANDING,
            why = "anonymous",
            repeats,
            "an anonymous caller's push target SET was refused (reported once a minute, with its count)"
        );
        audit(AuditRowInput {
            action: "plane_push_held_refused".to_owned(),
            resource: "push_target".to_owned(),
            outcome: "failure".to_owned(),
            principal: "anonymous".to_owned(),
            kind: Some("plane".to_owned()),
            message: format!("not_standing anonymous x{repeats}"),
            ..AuditRowInput::default()
        });
    }
}

/// The process's anonymous SET refusals.
static ANONYMOUS: Anonymous = Anonymous::new();

/// Anonymous PUSH_TARGET SETs a DATA unit refused, process-wide (monotonic).
#[must_use]
pub fn anonymous_sets_refused() -> u64 {
    ANONYMOUS.sets.load(Ordering::Relaxed)
}

/// A DATA unit's anonymous caller stated PUSH_TARGET and its session ended (designer 2A B3, L3). The session
/// holds no instance table, so it is counted process-wide; reported (its code, the count; a
/// `plane_push_held_refused` row) at most once per [`REPORT_MS`], with the count of repeats. Atomics only.
pub(crate) fn anonymous_set_refused() {
    ANONYMOUS.refused(crate::store::now_ms(), &|row| {
        crate::audit_ring::AUDIT.record_row(row);
    });
}

/// Where the held targets' audit rows go (the audit ring; a test captures them).
pub type AuditSink = Arc<dyn Fn(AuditRowInput) + Send + Sync>;

/// The verified caller a SET or DELETE runs as: its subject and the governed key its request was admitted as
/// (what its standing is re-checked by).
#[derive(Clone, Copy, Debug)]
pub struct Setter<'a> {
    pub subject: &'a str,
    pub key_id: &'a str,
}

/// The destination judge a SET's address is judged by (the instance's JUDGE: resolved, private reach refused).
/// It is asked only after the setter is known to stand and the address is one core delivers to (designer 2A
/// B3: a caller who cannot SET costs no resolution). A fixed verdict judges as itself (tests).
pub trait Judge: Send + Sync {
    /// The verdict (`DEST_*`) on `url`.
    fn judge<'a>(&'a self, url: &'a str) -> busbar_plugin_sdk::host_side::caller::BoxFut<'a, u32>;
}

impl Judge for u32 {
    fn judge<'a>(&'a self, _url: &'a str) -> busbar_plugin_sdk::host_side::caller::BoxFut<'a, u32> {
        Box::pin(std::future::ready(*self))
    }
}

/// A PUSH_TARGET judged at a pending admission's screen and not yet written (2A-sec ruling (c), 25 Nov 02:30): the
/// plane is answered its verdict at once (a SET's [`Self::reference`]); [`StorePushQueue::write_judged_target`]
/// writes it at admission, with the request's other held writes. Dropped unwritten (the request was refused later,
/// by a hook or by the money), nothing of it was ever stored.
pub struct JudgedTarget {
    reference: Option<Box<str>>,
    write: Judged,
}

impl JudgedTarget {
    /// The SET's reference, answered to the plane at the screen; None for a DELETE.
    #[must_use]
    pub fn reference(&self) -> Option<&str> {
        self.reference.as_deref()
    }

    /// A target a test host judged, whose write that host keeps itself.
    #[cfg(test)]
    pub(crate) fn by_host(reference: Option<&str>) -> Self {
        Self {
            reference: reference.map(Into::into),
            write: Judged::ByHost,
        }
    }
}

/// What a judged target writes at admission.
enum Judged {
    Set(SetJudged),
    Delete(DeleteJudged),
    /// A test host's: it writes nothing here.
    #[cfg(test)]
    ByHost,
}

/// A judged SET: the target and its sealed row, its reference chosen.
struct SetJudged {
    target: Arc<Target>,
    row: Secret<Vec<u8>>,
}

/// A judged DELETE: the task and the subject whose target it removes.
struct DeleteJudged {
    task: Box<str>,
    subject: Box<str>,
}

/// Whether `subject` may hold the target of `task` in `held` now: Ok = the task's old target (its own, replaced),
/// else the refusal. Another subject's task is answered as unknown (a SET does not learn that it exists); the caps
/// count live targets, a replaced live one not twice.
fn admits(
    held: &HashMap<[u8; 16], Arc<Target>>,
    now: u64,
    task: &str,
    subject: &str,
) -> Result<Option<Arc<Target>>, Refusal> {
    let old = held.values().find(|t| *t.task == *task).cloned();
    if old.as_ref().is_some_and(|old| *old.subject != *subject) {
        return Err(Refusal::Unknown);
    }
    let replaced = usize::from(old.as_ref().is_some_and(|old| old.live(now)));
    let live = held.values().filter(|t| t.live(now));
    let mine = live.clone().filter(|t| *t.subject == *subject).count();
    if mine - replaced >= PER_SUBJECT || live.count() - replaced >= PER_INSTANCE {
        return Err(Refusal::OverCap);
    }
    Ok(old)
}

/// The checks of a DELETE (`recs` = PUSH_REF, the task), as `setter`: a verified caller holding the task's target.
fn judge_delete_in(
    table: &HeldTable,
    setter: Option<&Setter<'_>>,
    recs: &[u8],
) -> Result<DeleteJudged, Refusal> {
    let setter = setter
        .filter(|s| !s.subject.is_empty())
        .ok_or(Refusal::NotStanding)?;
    let task =
        busbar_plugin_sdk::host_side::codec::plane::push::held_ref(recs).ok_or(Refusal::Invalid)?;
    let held = table.by_ref.load();
    if !held
        .values()
        .any(|t| *t.task == *task && *t.subject == *setter.subject)
    {
        return Err(Refusal::Unknown);
    }
    Ok(DeleteJudged {
        task: task.into(),
        subject: setter.subject.into(),
    })
}

/// Why core refused a SET, a DELETE or a held push. Each has its published code (`diag`) and a generic
/// REFUSED status the plane renders ([`Refusal::status`]); none carries a value of the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The address is not one core delivers to (not `https`, userinfo, the destination guard's refusal), or the
    /// node holds no custody key.
    Address,
    /// No verified subject, or one that no longer stands.
    NotStanding,
    /// Over a bound: a cap of live targets, a reference's rate, a body's size, a target's waiting bodies.
    OverCap,
    /// An unknown, expired, malformed or other instance's reference; at SET, a task another subject's
    /// target holds (answered as unknown, so a SET cannot learn that the task exists).
    Unknown,
    /// The task is not the target's.
    Mismatch,
    /// Malformed records or a zero ttl.
    Invalid,
    /// The store could not keep it now.
    Unavailable,
}

impl Refusal {
    const ALL: [Refusal; 7] = [
        Refusal::Address,
        Refusal::NotStanding,
        Refusal::OverCap,
        Refusal::Unknown,
        Refusal::Mismatch,
        Refusal::Invalid,
        Refusal::Unavailable,
    ];

    /// The generic REFUSED code the plane is answered with.
    #[must_use]
    pub fn status(self) -> u32 {
        match self {
            Self::Address | Self::Mismatch => R_DENIED,
            Self::NotStanding => R_AUTH_REQUIRED,
            Self::OverCap => R_RATE_LIMITED,
            Self::Unknown => R_NOT_FOUND,
            Self::Invalid => R_INVALID,
            Self::Unavailable => R_CONFLICT,
        }
    }

    fn index(self) -> usize {
        self as usize
    }

    fn word(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::NotStanding => "not_standing",
            Self::OverCap => "over_bound",
            Self::Unknown => "unknown_reference",
            Self::Mismatch => "task_mismatch",
            Self::Invalid => "invalid",
            Self::Unavailable => "unavailable",
        }
    }

    fn diag(self) -> crate::diagnostics::Diagnostic {
        match self {
            Self::Unknown => crate::diagnostics::PUSH_HELD_REF_REFUSED,
            Self::Mismatch => crate::diagnostics::PUSH_HELD_TASK_MISMATCH,
            Self::OverCap => crate::diagnostics::PUSH_HELD_OVER_BOUND,
            Self::NotStanding => crate::diagnostics::PUSH_TARGET_NOT_STANDING,
            Self::Address | Self::Invalid | Self::Unavailable => {
                crate::diagnostics::PUSH_TARGET_REFUSED
            }
        }
    }
}

/// How a held delivery ended, beside the refusals: counted, and reported at the same cadence.
#[derive(Clone, Copy)]
enum Ended {
    Delivered,
    Failed,
    Refused,
    Expired,
}

/// What a held-target audit row records (its action, a literal in [`HeldTable::row`]).
#[derive(Clone, Copy)]
enum Act {
    /// `plane_push_held_refused`: a SET, DELETE or held push refused (rate-limited, with its count).
    HeldRefused,
    /// `plane_push_target_set`.
    Set,
    /// `plane_push_target_replaced`: a second SET for one task.
    Replaced,
    /// `plane_push_target_deleted`: the setter's DELETE.
    Deleted,
    /// `plane_push_target_removed`: its subject no longer stands.
    Removed,
    /// `plane_push_target_unopened`: stored rows that do not open (one per refresh at most, with its count).
    Unopened,
    /// `plane_push_failed`.
    Failed,
    /// `plane_push_refused`.
    Refused,
    /// `plane_push_expired`.
    Expired,
}

/// The process's held-target custody: every instance's table, the key material, the standing re-check.
pub(super) struct Custody {
    tables: Mutex<HashMap<String, Arc<HeldTable>>>,
    /// The node's signing secret; each target's keys are derived from it for (instance, reference).
    master: Option<SecureVec>,
    standing: Option<Standing>,
    audit: AuditSink,
}

impl Custody {
    pub(super) fn new() -> Self {
        Self {
            tables: Mutex::new(HashMap::new()),
            master: None,
            standing: None,
            audit: Arc::new(|row| crate::audit_ring::AUDIT.record_row(row)),
        }
    }
}

/// One held target, in memory.
struct Target {
    reference: [u8; 16],
    task: Box<str>,
    subject: Box<str>,
    key_id: Box<str>,
    method: Box<str>,
    /// `https://authority/path`: the address without its query.
    base: Box<str>,
    /// The address's query and the headers (PAIR records), opened.
    query: Secret<Vec<u8>>,
    headers: Secret<Vec<u8>>,
    pinned: Option<Arc<TrustAnchor>>,
    /// UNIX milliseconds on the queue's clock.
    expires_at: u64,
    /// The rate window: `window index << 24 | count`.
    window: AtomicU64,
    pending: Mutex<VecDeque<Box<[u8]>>>,
}

impl Target {
    fn live(&self, now: u64) -> bool {
        self.expires_at > now
    }

    /// One held push against the reference's rate: one compare-and-swap on its own word.
    fn spend(&self, now: u64) -> Result<(), Refusal> {
        let window = now / WINDOW_MS;
        let mut current = self.window.load(Ordering::Acquire);
        loop {
            let (at, count) = (current >> 24, current & 0xFF_FFFF);
            let next = if at == window {
                if count >= u64::from(PER_WINDOW) {
                    return Err(Refusal::OverCap);
                }
                current + 1
            } else {
                (window << 24) | 1
            };
            match self.window.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(seen) => current = seen,
            }
        }
    }

    fn hold(&self, body: &[u8]) -> Result<(), Refusal> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.len() >= PENDING_PER_REF {
            return Err(Refusal::OverCap);
        }
        pending.push_back(body.into());
        Ok(())
    }

    /// A copy of the waiting bodies, oldest first; they stay held until [`Self::forget`] (durable, then
    /// forgotten: designer 2A B2).
    fn peek(&self) -> Vec<Box<[u8]>> {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// The oldest `n` waiting bodies are forgotten: a committed write carried them. New bodies are only ever
    /// appended behind them, and one worker drains a table.
    fn forget(&self, n: usize) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let n = n.min(pending.len());
        pending.drain(..n);
    }

    /// The address as the delivery dials it, in a wiping buffer (its query rides the credential's custody).
    fn url(&self, seal: &busbar_contract::caps::Grant<busbar_contract::caps::Sign>) -> SecureVec {
        let query = self.query.expose(seal);
        let base = self.base.as_bytes();
        let len = base.len() + usize::from(!query.is_empty()) + query.len();
        let mut url = SecureVec::zeroed(len);
        url[..base.len()].copy_from_slice(base);
        if !query.is_empty() {
            url[base.len()] = b'?';
            url[base.len() + 1..].copy_from_slice(query);
        }
        url
    }
}

/// Per-kind counts and the last report time, all atomics.
struct Reports {
    counts: [AtomicU64; 12],
    last: [AtomicU64; 12],
}

impl Reports {
    fn new() -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
            last: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Count one of kind `i`; `Some(repeats)` when it is due to be reported now (at most once a window).
    fn count(&self, i: usize, now: u64) -> Option<u64> {
        self.counts[i].fetch_add(1, Ordering::Relaxed);
        let last = self.last[i].load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < REPORT_MS {
            return None;
        }
        self.last[i]
            .compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .ok()?;
        Some(self.counts[i].swap(0, Ordering::Relaxed))
    }
}

/// One instance's held targets: what a DATA unit's held push is resolved against.
pub struct HeldTable {
    name: Box<str>,
    plugin: Box<str>,
    by_ref: ArcSwap<HashMap<[u8; 16], Arc<Target>>>,
    /// Serialises SET, DELETE, removal and refresh (the cold path) across their store calls.
    write: tokio::sync::Mutex<()>,
    /// The references of the rows the last refresh judged unopened: a row is counted once, when first judged
    /// (designer 2A D3).
    unopened: Mutex<HashSet<[u8; 16]>>,
    wake: Arc<Notify>,
    clock: fn() -> u64,
    reports: Reports,
    accepted: AtomicU64,
    delivered: AtomicU64,
    audit: AuditSink,
}

impl HeldTable {
    /// A DATA unit's held push (`recs` = PUSH_REF, BODY): resolved in memory, held for the worker. No store
    /// call, no process-wide lock; one clock read.
    ///
    /// # Errors
    /// The [`Refusal`] the plane is answered with.
    pub fn admit(&self, recs: &[u8]) -> Result<(), Refusal> {
        let now = (self.clock)();
        let taken = self.take(recs, now);
        match taken {
            Ok(()) => {
                self.accepted.fetch_add(1, Ordering::Relaxed);
                self.wake.notify_one();
            }
            Err(refusal) => self.refused(refusal, now),
        }
        taken
    }

    fn take(&self, recs: &[u8], now: u64) -> Result<(), Refusal> {
        let (named, body) = busbar_plugin_sdk::host_side::codec::plane::push::held_take(recs)
            .ok_or(Refusal::Invalid)?;
        let (reference, task) = named.split_once('.').ok_or(Refusal::Unknown)?;
        let reference = parse_ref(reference).ok_or(Refusal::Unknown)?;
        let targets = self.by_ref.load();
        let target = targets
            .get(&reference)
            .filter(|target| target.live(now))
            .ok_or(Refusal::Unknown)?;
        if *target.task != *task {
            return Err(Refusal::Mismatch);
        }
        if body.len() > BODY_MAX {
            return Err(Refusal::OverCap);
        }
        target.spend(now)?;
        target.hold(body)
    }

    /// Live targets held.
    #[must_use]
    pub fn live(&self) -> usize {
        let now = (self.clock)();
        self.by_ref.load().values().filter(|t| t.live(now)).count()
    }

    /// Bodies held for the worker.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.by_ref
            .load()
            .values()
            .map(|t| {
                t.pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len()
            })
            .sum()
    }

    /// Held pushes taken.
    #[must_use]
    pub fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::Relaxed)
    }

    /// Held pushes delivered.
    #[must_use]
    pub fn delivered(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }

    /// A refusal: counted; reported (its code, the instance, the count) at most once a window.
    fn refused(&self, refusal: Refusal, now: u64) {
        let Some(repeats) = self.reports.count(refusal.index(), now) else {
            return;
        };
        crate::diagnostics::diag_warn!(
            refusal.diag(),
            instance = %self.name,
            why = refusal.word(),
            repeats,
            "a held push target refusal (reported once a minute, with its count)"
        );
        self.row(
            Act::HeldRefused,
            "",
            "failure",
            "",
            format!("{} x{repeats}", refusal.word()),
        );
    }

    /// A held delivery left the queue: a delivery is counted; a failure is
    /// reported as a refusal is.
    fn ended(&self, ended: Ended, now: u64) {
        let (i, act, word) = match ended {
            Ended::Delivered => {
                self.delivered.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Ended::Failed => (Refusal::ALL.len(), Act::Failed, "failed"),
            Ended::Refused => (Refusal::ALL.len() + 1, Act::Refused, "refused"),
            Ended::Expired => (Refusal::ALL.len() + 2, Act::Expired, "expired"),
        };
        let Some(repeats) = self.reports.count(i, now) else {
            return;
        };
        tracing::warn!(
            instance = %self.name,
            ended = word,
            repeats,
            "held pushes or targets ended unused (reported once a minute, with their count)"
        );
        self.row(act, "", "failure", "", format!("x{repeats}"));
    }

    /// A refresh's own report of the stored rows that did not open (designer 2A D2): one log line and one
    /// `plane_push_target_unopened` row, written once at the refresh's end, with its counts: the rows this
    /// refresh judged first (each row is counted once, D3), and the rows it kept, left to a later build and
    /// deleted.
    fn unopened_report(&self, judged: usize, kept: usize, later: usize, deleted: usize) {
        tracing::warn!(
            instance = %self.name,
            judged,
            kept,
            later,
            deleted,
            "held push target rows did not open: never loaded (reported once a refresh, with their count)"
        );
        self.row(
            Act::Unopened,
            "",
            "failure",
            "",
            format!("x{judged} kept {kept} later {later} deleted {deleted}"),
        );
    }

    /// One audit row of `act`. Every action is stated here as a literal: the closed-set test of the catalogue
    /// (`audit_action_catalogue_closed`) reads each one, and AUDIT_ACTIONS lists each one.
    fn row(&self, act: Act, task: &str, outcome: &str, principal: &str, message: String) {
        let row = AuditRowInput {
            resource: if task.is_empty() {
                self.name.to_string()
            } else {
                format!("{}/{task}", self.name)
            },
            outcome: outcome.to_owned(),
            principal: if principal.is_empty() {
                self.plugin.to_string()
            } else {
                principal.to_owned()
            },
            kind: Some("plane".to_owned()),
            instance: Some(self.name.to_string()),
            message,
            ..AuditRowInput::default()
        };
        (self.audit)(match act {
            Act::HeldRefused => AuditRowInput {
                action: "plane_push_held_refused".to_owned(),
                ..row
            },
            Act::Set => AuditRowInput {
                action: "plane_push_target_set".to_owned(),
                ..row
            },
            Act::Replaced => AuditRowInput {
                action: "plane_push_target_replaced".to_owned(),
                ..row
            },
            Act::Deleted => AuditRowInput {
                action: "plane_push_target_deleted".to_owned(),
                ..row
            },
            Act::Removed => AuditRowInput {
                action: "plane_push_target_removed".to_owned(),
                ..row
            },
            Act::Unopened => AuditRowInput {
                action: "plane_push_target_unopened".to_owned(),
                ..row
            },
            Act::Failed => AuditRowInput {
                action: "plane_push_failed".to_owned(),
                ..row
            },
            Act::Refused => AuditRowInput {
                action: "plane_push_refused".to_owned(),
                ..row
            },
            Act::Expired => AuditRowInput {
                action: "plane_push_expired".to_owned(),
                ..row
            },
        });
    }

    fn get(&self, reference: &[u8; 16]) -> Option<Arc<Target>> {
        self.by_ref.load().get(reference).cloned()
    }
}

/// The reference as the plane holds it: 32 lower-case hex digits.
fn hex(reference: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(32);
    for b in reference {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn parse_ref(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// `https://authority/path` and the query of an address core delivers to; the fragment is dropped. Anything
/// but `https`, an empty authority, userinfo, whitespace or a control byte is refused.
fn split_url(url: &str) -> Result<(String, &str), Refusal> {
    if url.len() > URL_MAX || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(Refusal::Address);
    }
    let rest = url
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
        .map(|_| &url[8..])
        .ok_or(Refusal::Address)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return Err(Refusal::Address);
    }
    let after = rest[end..].split('#').next().unwrap_or_default();
    let (path, query) = after.split_once('?').unwrap_or((after, ""));
    Ok((format!("https://{authority}{path}"), query))
}

/// The origin of a base address (what an audit row names).
fn origin(base: &str) -> &str {
    let Some(rest) = base.get(8..) else {
        return "";
    };
    let end = rest.find('/').unwrap_or(rest.len());
    base.get(..8 + end).unwrap_or_default()
}

/// A SET's records (after its PUSH_TRUST was resolved): method, address, task, headers.
struct Set<'r> {
    method: &'r str,
    url: &'r str,
    task: &'r str,
    headers: Reply,
}

fn parse_set(recs: &[u8]) -> Result<Set<'_>, Refusal> {
    // The records are read by the sdk (`read_set`); core keeps the bounds it holds a target to.
    let set = busbar_plugin_sdk::host_side::codec::plane::push::read_set(
        recs,
        HEADERS_MAX,
        HEADER_BYTES_MAX,
        TASK_MAX,
    )
    .map_err(|_| Refusal::Invalid)?;
    Ok(Set {
        method: set.method,
        url: set.url,
        task: set.task,
        headers: set.headers,
    })
}

/// The two keys of one target: derived from the node's secret for (instance, reference).
struct Keys {
    enc: SecureVec,
    mac: SecureVec,
}

fn binding(label: &str, reference: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + label.len() + 16);
    out.extend_from_slice(&u32::try_from(label.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(reference);
    out
}

fn keys(master: &SecureVec, binding: &[u8]) -> Option<Keys> {
    let mut enc = SecureVec::zeroed(32);
    let mut mac = SecureVec::zeroed(32);
    let mut info = Vec::with_capacity(4 + binding.len());
    info.extend_from_slice(b"enc\0");
    info.extend_from_slice(binding);
    crypto::hkdf_sha256(SEAL_INFO, master.as_slice(), &info, &mut enc[..]).ok()?;
    info[..4].copy_from_slice(b"mac\0");
    crypto::hkdf_sha256(SEAL_INFO, master.as_slice(), &info, &mut mac[..]).ok()?;
    Some(Keys { enc, mac })
}

/// The MAC of a row (designer 2A B1: the whole row is authenticated): `HMAC-SHA256(binding ‖ u32 BE
/// prefix-len ‖ prefix ‖ iv ‖ ciphertext)`, where `prefix` is every clear field of the row (version, expiry,
/// task, subject, key id, method, base, roots) as stored, each length-delimited. A row whose host, subject,
/// expiry, task, method, key or roots was rewritten in the store does not open.
fn row_mac(keys: &Keys, binding: &[u8], prefix: &[u8], body: &[u8]) -> Option<[u8; MAC]> {
    let len = u32::try_from(prefix.len()).ok()?.to_be_bytes();
    crypto::hmac_sha256_parts(keys.mac.as_slice(), &[binding, &len, prefix, body]).ok()
}

/// `iv ‖ AES-256-CTR(query-len ‖ query ‖ headers) ‖ row MAC` ([`row_mac`] over the row's clear `prefix`).
fn seal(
    keys: &Keys,
    binding: &[u8],
    prefix: &[u8],
    query: &[u8],
    headers: &[u8],
) -> Option<Vec<u8>> {
    let mut plain = SecureVec::zeroed(4 + query.len() + headers.len());
    plain[..4].copy_from_slice(&u32::try_from(query.len()).ok()?.to_be_bytes());
    plain[4..4 + query.len()].copy_from_slice(query);
    plain[4 + query.len()..].copy_from_slice(headers);
    let iv: [u8; IV] = crypto::random::<IV>().ok()?;
    let mut out = Vec::with_capacity(IV + plain.len() + MAC);
    out.extend_from_slice(&iv);
    out.resize(IV + plain.len(), 0);
    crypto::aes_ctr::apply(keys.enc.as_slice(), &iv, plain.as_slice(), &mut out[IV..]).ok()?;
    let tag = row_mac(keys, binding, prefix, &out)?;
    out.extend_from_slice(&tag);
    Some(out)
}

/// The opened (query, headers) of a sealed blob, its MAC verified over the row's clear `prefix` first.
fn open(keys: &Keys, binding: &[u8], prefix: &[u8], sealed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if sealed.len() < IV + MAC + 4 {
        return None;
    }
    let (body, tag) = sealed.split_at(sealed.len() - MAC);
    let len = u32::try_from(prefix.len()).ok()?.to_be_bytes();
    crypto::hmac_sha256_parts_verify(keys.mac.as_slice(), &[binding, &len, prefix, body], tag)
        .ok()?;
    let iv: [u8; IV] = body[..IV].try_into().ok()?;
    let mut plain = SecureVec::zeroed(body.len() - IV);
    crypto::aes_ctr::apply(keys.enc.as_slice(), &iv, &body[IV..], &mut plain[..]).ok()?;
    let plain = plain.as_slice();
    let len = usize::try_from(u32::from_be_bytes(plain.get(..4)?.try_into().ok()?)).ok()?;
    let query = plain.get(4..4 + len)?.to_vec();
    let headers = plain.get(4 + len..)?.to_vec();
    Some((query, headers))
}

/// `u16 BE length ‖ UTF-8`; a text longer than a u16 is refused (never truncated, which would break the framing).
fn put_text(out: &mut Vec<u8>, text: &str) -> Option<()> {
    out.extend_from_slice(&u16::try_from(text.len()).ok()?.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    Some(())
}

fn take_text<'b>(rest: &mut &'b [u8]) -> Option<&'b str> {
    let len = u16::from_be_bytes(super::take(rest, 2)?.try_into().ok()?);
    std::str::from_utf8(super::take(rest, usize::from(len))?).ok()
}

/// The stored row: `prefix ‖ sealed`, where `prefix` = `1 ‖ expires_at (u64 BE, UNIX ms) ‖ task ‖ subject ‖
/// key id ‖ method ‖ base ‖ roots` (each text `u16 BE length ‖ UTF-8`, `roots` as a queued push's) and
/// `sealed` = [`seal`], whose MAC covers the prefix too. `None`: a field does not fit, or the seal failed.
#[allow(clippy::too_many_arguments)]
fn encode_row(
    keys: &Keys,
    binding: &[u8],
    expires_at: u64,
    task: &str,
    subject: &str,
    key_id: &str,
    method: &str,
    base: &str,
    pinned: Option<&TrustAnchor>,
    query: &[u8],
    headers: &[u8],
) -> Option<Secret<Vec<u8>>> {
    let mut out = Vec::with_capacity(96 + base.len() + query.len() + headers.len());
    out.push(ROW_VERSION);
    out.extend_from_slice(&expires_at.to_be_bytes());
    for text in [task, subject, key_id, method, base] {
        put_text(&mut out, text)?;
    }
    super::put_roots(&mut out, pinned);
    let sealed = seal(keys, binding, &out, query, headers)?;
    out.extend_from_slice(&sealed);
    Some(Secret::new(out))
}

/// What a stored row's clear prefix states before (and without) it is opened (designer 2A L2'): its version
/// against this build's, and the expiry it states (`version ‖ expires_at`, the same two fields in every
/// version). Read to judge a row that does not open, and for nothing else.
#[derive(Clone, Copy)]
enum Stated {
    /// A later build's row: never opened, never deleted by this build.
    Later,
    /// This build's version or an earlier one, stating this expiry (UNIX ms).
    Expires(u64),
    /// Too short to state a version and an expiry.
    Unparsed,
}

fn stated(raw: &[u8]) -> Stated {
    let Some((&version, rest)) = raw.split_first() else {
        return Stated::Unparsed;
    };
    if version > ROW_VERSION {
        return Stated::Later;
    }
    rest.get(..8)
        .and_then(|at| <[u8; 8]>::try_from(at).ok())
        .map_or(Stated::Unparsed, |at| {
            Stated::Expires(u64::from_be_bytes(at))
        })
}

impl Stated {
    /// Whether a row that did not open here can be live for NO node (designer 2A L2' b): its prefix does not
    /// parse, or its stated expiry has passed or lies more than [`TTL_MAX_S`] ahead of `now` (no SET states
    /// one). A later build's row is never judged dead (L2' a); any other row may be another node's (another
    /// signing secret, an earlier build) and is kept until its stated expiry, at most [`TTL_MAX_S`].
    fn dead(self, now: u64) -> bool {
        match self {
            Self::Later => false,
            Self::Unparsed => true,
            Self::Expires(at) => at <= now || at > now.saturating_add(TTL_MAX_S * 1000),
        }
    }
}

/// A stored row, opened with `master` for (`label`, `reference`): `None` when it is not this build's version,
/// does not parse or its MAC (over the whole row) fails. Nothing of it is used before the MAC is verified.
fn decode_row(master: &SecureVec, label: &str, reference: [u8; 16], raw: &[u8]) -> Option<Target> {
    let Stated::Expires(expires_at) = stated(raw) else {
        return None;
    };
    if raw.first() != Some(&ROW_VERSION) {
        return None;
    }
    let mut rest = raw.get(9..)?;
    let task = take_text(&mut rest)?;
    let subject = take_text(&mut rest)?;
    let key_id = take_text(&mut rest)?;
    let method = take_text(&mut rest)?;
    let base = take_text(&mut rest)?;
    let pinned = super::roots(&mut rest)?;
    let prefix = raw.get(..raw.len() - rest.len())?;
    let binding = binding(label, &reference);
    let (query, headers) = open(&keys(master, &binding)?, &binding, prefix, rest)?;
    Some(Target {
        reference,
        task: task.into(),
        subject: subject.into(),
        key_id: key_id.into(),
        method: method.into(),
        base: base.into(),
        query: Secret::new(query),
        headers: Secret::new(headers),
        pinned: pinned.map(Arc::new),
        expires_at,
        window: AtomicU64::new(0),
        pending: Mutex::new(VecDeque::new()),
    })
}

/// A held row of the durable queue: PUSH_HELD-shaped (PUSH_REF = `<reference>.<task>`, BODY), never an address.
fn held_row(target: &Target, body: &[u8]) -> Option<Reply> {
    let mut recs = Reply::new();
    recs.put_text(
        plane::PUSH_REF,
        &format!("{}.{}", hex(&target.reference), target.task),
    )
    .ok()?;
    recs.put(plane::BODY, body).ok()?;
    Some(recs)
}

/// Whether a queued row is a held push (its records open with PUSH_REF; an addressed push opens with H_METHOD).
pub(super) fn is_held(recs: &[u8]) -> bool {
    busbar_plugin_sdk::host_side::codec::plane::push::is_held(recs)
}

/// The refusal of a held row whose target is gone (or whose instance holds no targets).
pub(super) fn gone() -> PortError {
    PortError::Refused {
        code: R_NOT_FOUND,
        text: "the held push target is gone".into(),
        error: None,
    }
}

impl StorePushQueue {
    /// Held targets are sealed under keys derived from `signing_key` (the node's `auth.signing_key`; without
    /// one no target is set) and run as subjects `standing` re-checks (without it no target is set).
    #[must_use]
    pub fn with_custody(mut self, signing_key: Option<&[u8]>, standing: Option<Standing>) -> Self {
        self.held.master = signing_key
            .filter(|key| key.len() >= 32)
            .map(SecureVec::from);
        self.held.standing = standing;
        self
    }

    /// Held-target audit rows go to `audit` (tests).
    #[must_use]
    pub fn with_audit(mut self, audit: AuditSink) -> Self {
        self.held.audit = audit;
        self
    }

    /// The store the queue writes (tests read its raw rows).
    #[cfg(test)]
    pub(crate) fn store(&self) -> &Arc<crate::persistence::facade::CoreStore> {
        &self.store
    }

    /// `who`'s held targets if its instance holds any: a table is made only at assembly, for an instance whose
    /// plane declares held push (`KernelIntents::with_held_push`), or by that instance's SET or refresh. None:
    /// the instance has no held push (designer 2A B4: unconfigured = absent); its worker drains nothing.
    pub(super) fn held_existing(&self, who: &Caller<'_>) -> Option<Arc<HeldTable>> {
        self.held
            .tables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&label(who))
            .cloned()
    }

    /// `who`'s held targets: made on first ask (assembly time, the cold path), the same one after.
    pub fn held_table(&self, who: &Caller<'_>) -> Arc<HeldTable> {
        let key = label(who);
        let wake = self.waker(who);
        let mut tables = self
            .held
            .tables
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(tables.entry(key).or_insert_with(|| {
            Arc::new(HeldTable {
                name: who.name.into(),
                plugin: who.plugin.into(),
                by_ref: ArcSwap::from_pointee(HashMap::new()),
                write: tokio::sync::Mutex::new(()),
                unopened: Mutex::new(HashSet::new()),
                wake,
                clock: self.clock,
                reports: Reports::new(),
                accepted: AtomicU64::new(0),
                delivered: AtomicU64::new(0),
                audit: Arc::clone(&self.held.audit),
            })
        }))
    }

    fn targets_scope(&self, who: &Caller<'_>) -> Result<ScopedStore, RecordsDenied> {
        ScopedStore::host_private(Arc::clone(&self.store), &label(who), [TARGETS.to_string()])
            .and_then(|records| self.in_doubt.bind(records))
            .map_err(denied)
    }

    /// One store request of `mutations` in `who`'s target scope: true = applied.
    async fn commit_targets(
        &self,
        who: &Caller<'_>,
        mutations: Vec<Mutation>,
    ) -> Result<bool, RecordsDenied> {
        self.commit_targets_if(who, Vec::new(), mutations).await
    }

    /// [`Self::commit_targets`], applied only where every one of `predicates` holds.
    async fn commit_targets_if(
        &self,
        who: &Caller<'_>,
        predicates: Vec<Predicate>,
        mutations: Vec<Mutation>,
    ) -> Result<bool, RecordsDenied> {
        let records = self.targets_scope(who)?;
        self.in_doubt.settle_one().await;
        let request = Request {
            op: operation(&self.store).await?,
            predicates,
            mutations,
        };
        let first = records.conditional_native(&request).await;
        self.in_doubt.decided(&records, first).await
    }

    /// Whether the subject's governed key `key_id` stands now.
    fn stands(&self, key_id: &str) -> bool {
        let Some(standing) = &self.held.standing else {
            return false;
        };
        let asked = Arc::new(VirtualKey {
            id: key_id.to_owned(),
            ..VirtualKey::default()
        });
        standing(&asked, crate::store::now()).is_some_and(|key| key.id == key_id)
    }

    /// PUSH_TARGET SET, as `setter` (None: no verified caller), the address judged by `judge` (the instance's
    /// destination judge), asked only once the setter stands and the address is one core delivers to (designer
    /// 2A B3: no resolution for a caller who cannot SET). Answers the target's reference. Judged and written at
    /// once: [`Self::judge_set_target`] then [`Self::write_judged_target`] with nothing between.
    ///
    /// # Errors
    /// The [`Refusal`] the plane is answered with; it is counted and reported on the instance's table.
    pub async fn set_target(
        &self,
        who: &Caller<'_>,
        setter: Option<&Setter<'_>>,
        ttl_s: u64,
        recs: &[u8],
        judge: impl Judge,
    ) -> Result<Box<str>, Refusal> {
        let table = self.held_table(who);
        let set = match self
            .judge_set_in(who, &table, setter, ttl_s, recs, &judge)
            .await
        {
            Ok(judged) => {
                let reference: Box<str> = hex(&judged.target.reference).into();
                self.write_set_in(who, &table, judged)
                    .await
                    .map(|()| reference)
            }
            Err(refusal) => Err(refusal),
        };
        if let Err(refusal) = set {
            table.refused(refusal, (self.clock)());
        }
        set
    }

    /// PUSH_TARGET SET judged at a pending admission's screen (2A-sec ruling (c), 25 Nov 02:30): every check
    /// [`Self::set_target`] makes (the setter's standing, the address, the destination judge, the task's owner and
    /// the caps), its reference chosen and its row sealed, and NOTHING written. The plane is answered the
    /// reference now; [`Self::write_judged_target`] writes it at admission, with the request's other held writes.
    /// Dropped unwritten (a request refused later, by a hook or by the money), it leaves no target.
    ///
    /// # Errors
    /// The [`Refusal`] the plane is answered with; it is counted and reported on the instance's table.
    pub async fn judge_set_target(
        &self,
        who: &Caller<'_>,
        setter: Option<&Setter<'_>>,
        ttl_s: u64,
        recs: &[u8],
        judge: impl Judge,
    ) -> Result<JudgedTarget, Refusal> {
        let table = self.held_table(who);
        let judged = self
            .judge_set_in(who, &table, setter, ttl_s, recs, &judge)
            .await;
        match judged {
            Ok(judged) => Ok(JudgedTarget {
                reference: Some(hex(&judged.target.reference).into()),
                write: Judged::Set(judged),
            }),
            Err(refusal) => {
                table.refused(refusal, (self.clock)());
                Err(refusal)
            }
        }
    }

    /// PUSH_TARGET DELETE judged at a pending admission's screen (2A-sec ruling (c)): the setter and the task's
    /// target checked as [`Self::delete_target`] checks them, nothing removed until [`Self::write_judged_target`].
    ///
    /// # Errors
    /// As [`Self::delete_target`]; counted and reported on the instance's table.
    pub async fn judge_delete_target(
        &self,
        who: &Caller<'_>,
        setter: Option<&Setter<'_>>,
        recs: &[u8],
    ) -> Result<JudgedTarget, Refusal> {
        let table = self.held_table(who);
        match judge_delete_in(&table, setter, recs) {
            Ok(judged) => Ok(JudgedTarget {
                reference: None,
                write: Judged::Delete(judged),
            }),
            Err(refusal) => {
                table.refused(refusal, (self.clock)());
                Err(refusal)
            }
        }
    }

    /// Writes a target judged at the screen, at admission. Its owner and the caps are checked again under the
    /// table's write lock: what changed since the screen refuses the write.
    ///
    /// # Errors
    /// The [`Refusal`] of the write, counted and reported on the instance's table (the plane was answered at the
    /// screen; the caller ends the request on it).
    pub async fn write_judged_target(
        &self,
        who: &Caller<'_>,
        judged: JudgedTarget,
    ) -> Result<(), Refusal> {
        let table = self.held_table(who);
        let written = match judged.write {
            Judged::Set(set) => self.write_set_in(who, &table, set).await,
            Judged::Delete(delete) => self.write_delete_in(who, &table, &delete).await,
            #[cfg(test)]
            Judged::ByHost => Ok(()),
        };
        if let Err(refusal) = written {
            table.refused(refusal, (self.clock)());
        }
        written
    }

    /// Every check of a SET, and its target and sealed row made; nothing written.
    async fn judge_set_in(
        &self,
        who: &Caller<'_>,
        table: &HeldTable,
        setter: Option<&Setter<'_>>,
        ttl_s: u64,
        recs: &[u8],
        judge: &dyn Judge,
    ) -> Result<SetJudged, Refusal> {
        // Standing first: a caller who cannot SET costs no parse, no seal and no resolution.
        let setter = setter
            .filter(|s| !s.subject.is_empty() && !s.key_id.is_empty())
            .ok_or(Refusal::NotStanding)?;
        if !self.stands(setter.key_id) {
            return Err(Refusal::NotStanding);
        }
        let master = self.held.master.as_ref().ok_or(Refusal::Address)?;
        if ttl_s == 0 {
            return Err(Refusal::Invalid);
        }
        let kept;
        let (recs, pinned) = match &self.binder {
            Some(binder) => {
                let (tail, anchor) = super::trust::pinned(binder.as_ref(), who, recs)
                    .map_err(|_| Refusal::Invalid)?;
                kept = tail;
                (kept.as_bytes(), anchor)
            }
            None if super::names_trust(recs) => return Err(Refusal::Invalid),
            None => (recs, None),
        };
        let set = parse_set(recs)?;
        let (base, query) = split_url(set.url)?;
        // The address is resolved only now: the setter stands and the address is one core delivers to.
        if judge.judge(set.url).await != DEST_ALLOWED {
            return Err(Refusal::Address);
        }
        let now = (self.clock)();
        // The task's owner and the caps as the table stands now; checked again when the target is written.
        admits(&table.by_ref.load_full(), now, set.task, setter.subject)?;
        let reference: [u8; 16] = crypto::random::<16>().map_err(|_| Refusal::Unavailable)?;
        let label = label(who);
        let binding = binding(&label, &reference);
        let keys = keys(master, &binding).ok_or(Refusal::Unavailable)?;
        let expires_at = now.saturating_add(ttl_s.min(TTL_MAX_S).saturating_mul(1000));
        let row = encode_row(
            &keys,
            &binding,
            expires_at,
            set.task,
            setter.subject,
            setter.key_id,
            set.method,
            &base,
            pinned.as_deref(),
            query.as_bytes(),
            set.headers.as_bytes(),
        )
        .ok_or(Refusal::Invalid)?;
        let target = Arc::new(Target {
            reference,
            task: set.task.into(),
            subject: setter.subject.into(),
            key_id: setter.key_id.into(),
            method: set.method.into(),
            base: base.as_str().into(),
            query: Secret::new(query.as_bytes().to_vec()),
            headers: Secret::new(set.headers.as_bytes().to_vec()),
            pinned,
            expires_at,
            window: AtomicU64::new(0),
            pending: Mutex::new(VecDeque::new()),
        });
        Ok(SetJudged { target, row })
    }

    /// Writes a judged SET: under the table's write lock, its owner and the caps checked again, the row stored
    /// (the task's old target deleted with it), then the table and the row of the act.
    async fn write_set_in(
        &self,
        who: &Caller<'_>,
        table: &HeldTable,
        judged: SetJudged,
    ) -> Result<(), Refusal> {
        let SetJudged { target, row } = judged;
        let _write = table.write.lock().await;
        let now = (self.clock)();
        let held = table.by_ref.load_full();
        let old = admits(&held, now, &target.task, &target.subject)?;
        let mut mutations = vec![Mutation::Put {
            schema: TARGETS.into(),
            key: target.reference.to_vec(),
            value: row,
        }];
        if let Some(old) = &old {
            mutations.push(Mutation::Delete {
                schema: TARGETS.into(),
                key: old.reference.to_vec(),
            });
        }
        if !self
            .commit_targets(who, mutations)
            .await
            .map_err(|_| Refusal::Unavailable)?
        {
            return Err(Refusal::Unavailable);
        }
        let mut next: HashMap<[u8; 16], Arc<Target>> = held
            .iter()
            .filter(|(_, t)| t.live(now))
            .map(|(k, t)| (*k, Arc::clone(t)))
            .collect();
        if let Some(old) = &old {
            next.remove(&old.reference);
        }
        next.insert(target.reference, Arc::clone(&target));
        table.by_ref.store(Arc::new(next));
        let act = if old.is_some() {
            Act::Replaced
        } else {
            Act::Set
        };
        table.row(
            act,
            &target.task,
            "success",
            &target.subject,
            format!("origin {}", origin(&target.base)),
        );
        Ok(())
    }

    /// PUSH_TARGET DELETE (`recs` = PUSH_REF, the task), as `setter`: the task's target is removed.
    ///
    /// # Errors
    /// [`Refusal::Unknown`]: the setter holds no target for the task; [`Refusal::NotStanding`]: no verified
    /// caller; [`Refusal::Unavailable`]: the store could not remove it now.
    pub async fn delete_target(
        &self,
        who: &Caller<'_>,
        setter: Option<&Setter<'_>>,
        recs: &[u8],
    ) -> Result<(), Refusal> {
        let table = self.held_table(who);
        let done = match judge_delete_in(&table, setter, recs) {
            Ok(judged) => self.write_delete_in(who, &table, &judged).await,
            Err(refusal) => Err(refusal),
        };
        if let Err(refusal) = done {
            table.refused(refusal, (self.clock)());
        }
        done
    }

    /// Removes a judged DELETE's target: found again under the table's write lock (gone since: unknown).
    async fn write_delete_in(
        &self,
        who: &Caller<'_>,
        table: &HeldTable,
        judged: &DeleteJudged,
    ) -> Result<(), Refusal> {
        let _write = table.write.lock().await;
        let held = table.by_ref.load_full();
        let target = held
            .values()
            .find(|t| *t.task == *judged.task && *t.subject == *judged.subject)
            .cloned()
            .ok_or(Refusal::Unknown)?;
        self.remove_targets(who, table, &held, &[target], Act::Deleted)
            .await
    }

    /// Remove `gone` from the store and the table (the caller holds `table.write`), one row each.
    async fn remove_targets(
        &self,
        who: &Caller<'_>,
        table: &HeldTable,
        held: &HashMap<[u8; 16], Arc<Target>>,
        gone: &[Arc<Target>],
        act: Act,
    ) -> Result<(), Refusal> {
        let mutations = gone
            .iter()
            .map(|t| Mutation::Delete {
                schema: TARGETS.into(),
                key: t.reference.to_vec(),
            })
            .collect();
        if !self
            .commit_targets(who, mutations)
            .await
            .map_err(|_| Refusal::Unavailable)?
        {
            return Err(Refusal::Unavailable);
        }
        let mut next = held.clone();
        for t in gone {
            next.remove(&t.reference);
            table.row(
                act,
                &t.task,
                "success",
                &t.subject,
                format!("origin {}", origin(&t.base)),
            );
        }
        table.by_ref.store(Arc::new(next));
        Ok(())
    }

    /// The cold path: (re)load `who`'s held targets from the store, keeping the ones this node holds (their rate
    /// windows and waiting bodies) and dropping expired rows. A row that does not open is never loaded; it is
    /// deleted only when it can be live for no node (designer 2A L2'). Answers how many live targets are held.
    ///
    /// # Errors
    /// The store could not be read.
    pub async fn refresh_targets(&self, who: &Caller<'_>) -> Result<usize, RecordsDenied> {
        let table = self.held_table(who);
        let Some(master) = self.held.master.as_ref() else {
            return Ok(0);
        };
        let records = self.targets_scope(who)?;
        let label = label(who);
        let write = table.write.lock().await;
        let now = (self.clock)();
        let held = table.by_ref.load_full();
        let mut next = HashMap::new();
        let mut expired = Vec::new();
        // Rows that did not open: live for no node (deleted), possibly live for another (kept, store order),
        // and a later build's (kept, counted).
        let mut dead = Vec::new();
        let mut kept = Vec::new();
        let mut later = 0usize;
        let mut judged = HashSet::new();
        let mut cursor = None;
        loop {
            let page = records
                .page(TARGETS, &[], cursor.as_ref())
                .await
                .map_err(denied)?;
            for (key, raw) in page.rows {
                let Ok(reference) = <[u8; 16]>::try_from(key.as_slice()) else {
                    continue;
                };
                if let Some(target) = held.get(&reference) {
                    if target.live(now) {
                        next.insert(reference, Arc::clone(target));
                    } else {
                        expired.push(key);
                    }
                    continue;
                }
                let (prefix, opened) = {
                    let seal = crate::seal::lend();
                    let bytes = raw.expose(&seal);
                    (stated(bytes), decode_row(master, &label, reference, bytes))
                };
                match opened {
                    Some(target) if target.live(now) => {
                        next.insert(reference, Arc::new(target));
                    }
                    Some(_) => expired.push(key),
                    // Designer 2A B1, L2' (binding): a row that does not open (its MAC over the whole row fails:
                    // rewritten in the store, or sealed under another signing secret; or its version is not this
                    // build's) is refused: counted and reported, never loaded, never delivered. Another node may
                    // open it (rotation in progress, a rolling upgrade), so it is deleted, on the exact bytes
                    // read, only when it can be live for no node ([`Stated::dead`]); else kept until then. A
                    // later build's row is never deleted.
                    None => {
                        judged.insert(reference);
                        match prefix {
                            Stated::Later => later += 1,
                            prefix if prefix.dead(now) => dead.push((key, raw)),
                            _ => kept.push((key, raw)),
                        }
                    }
                }
            }
            match page.next {
                Some(next_page) => cursor = Some(next_page),
                None => break,
            }
        }
        let count = next.len();
        table.by_ref.store(Arc::new(next));
        // Designer 2A D3: a delete the store refused is warned once a refresh, with the number of rows it left
        // (each kept for the next refresh to judge again).
        let mut failed = 0usize;
        let mut refused = None;
        let mut deleted = 0usize;
        for chunk in expired.chunks(BATCH) {
            let mutations = chunk
                .iter()
                .map(|key| Mutation::Delete {
                    schema: TARGETS.into(),
                    key: key.clone(),
                })
                .collect();
            if let Err(denied) = self.commit_targets(who, mutations).await {
                failed += chunk.len();
                refused = Some(denied);
            }
        }
        // L2' c: no honest population keeps more than PER_INSTANCE unopened rows in one instance; past it the
        // excess of the kept rows (the last in store order) is deleted. A later build's row is never deleted, but
        // it is counted against the bound.
        let excess = (later + kept.len())
            .saturating_sub(PER_INSTANCE)
            .min(kept.len());
        dead.extend(kept.drain(kept.len() - excess..));
        // One conditional delete per row judged dead, each on the exact bytes it was judged on.
        for (key, raw) in dead {
            let predicates = vec![Predicate {
                schema: TARGETS.into(),
                key: key.clone(),
                expected: Expected::Exact(raw),
            }];
            let mutations = vec![Mutation::Delete {
                schema: TARGETS.into(),
                key,
            }];
            match self.commit_targets_if(who, predicates, mutations).await {
                Ok(true) => deleted += 1,
                Ok(false) => tracing::debug!(
                    instance = %who.name,
                    "a push target row that did not open changed since it was read: kept for the next refresh"
                ),
                Err(denied) => {
                    failed += 1;
                    refused = Some(denied);
                }
            }
        }
        if let Some(denied) = refused {
            tracing::warn!(
                instance = %who.name,
                failed,
                ?denied,
                "push target rows were not removed: kept for the next refresh (warned once a refresh, with their number)"
            );
        }
        // Designer 2A D2, D3: each unopened row is counted once, when first judged; the refresh writes its own
        // report once, at its end, when it judged a row first or deleted one.
        let first = {
            let mut last = table
                .unopened
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let first = judged.iter().filter(|r| !last.contains(*r)).count();
            *last = judged;
            first
        };
        if first > 0 || deleted > 0 {
            table.unopened_report(first, kept.len(), later, deleted);
        }
        drop(write);
        // DATA-PUSH-HELD-TARGET point 5: a subject that no longer stands (revoked, disabled, erased) loses its
        // targets here, within one refresh interval, whether or not a callback ever arrives.
        let mut lapsed: Vec<Box<str>> = Vec::new();
        for target in table.by_ref.load().values() {
            if !lapsed.contains(&target.subject) && !self.stands(&target.key_id) {
                lapsed.push(target.subject.clone());
            }
        }
        for subject in &lapsed {
            self.remove_subject(who, &table, subject).await;
        }
        Ok(if lapsed.is_empty() {
            count
        } else {
            table.by_ref.load().len()
        })
    }

    /// The worker's half: every target's waiting bodies into the durable queue, one store request per [`BATCH`]
    /// rows. Durable, then forgotten (designer 2A B2): the bodies are copied out, each batch is written, and only
    /// what a committed write carried is taken from memory. Any error (the scope, the clock, an id, the store)
    /// leaves every body not yet committed held on its target: the next round writes it. A write the store may
    /// have applied but did not confirm is kept too (delivery is at-least-once, never lost).
    pub(super) async fn drain_held(
        &self,
        who: &Caller<'_>,
        table: &HeldTable,
    ) -> Result<(), RecordsDenied> {
        let mut drained: Vec<(Arc<Target>, Box<[u8]>)> = Vec::new();
        for target in table.by_ref.load().values() {
            drained.extend(
                target
                    .peek()
                    .into_iter()
                    .map(|body| (Arc::clone(target), body)),
            );
        }
        if drained.is_empty() {
            return Ok(());
        }
        let records = self.scoped(who)?;
        self.in_doubt.settle_one().await;
        let now = (self.clock)();
        let expires_at = crate::plugin_records::store::expiry(self.ttl_now().await?, HELD_TTL_S);
        for chunk in drained.chunks(BATCH) {
            let mut mutations = Vec::with_capacity(chunk.len());
            let mut unwritable = 0;
            for (target, body) in chunk {
                // Not expressible as a held row (cannot happen within the caps): forgotten with the batch,
                // counted as a failed delivery, so it never blocks the bodies behind it.
                let Some(recs) = held_row(target, body) else {
                    unwritable += 1;
                    continue;
                };
                let key = self
                    .store
                    .next_id()
                    .map_err(|_| RecordsDenied::Unavailable)?
                    .operation;
                mutations.push(Mutation::Put {
                    schema: super::PUSHES.into(),
                    key: key.to_vec(),
                    value: super::envelope(expires_at, now, 0, None, recs.as_bytes()),
                });
            }
            if !mutations.is_empty() {
                let request = Request {
                    op: operation(&self.store).await?,
                    predicates: Vec::new(),
                    mutations,
                };
                let first = records.conditional_native(&request).await;
                if !self.in_doubt.decided(&records, first).await? {
                    return Err(RecordsDenied::Unavailable);
                }
            }
            // Committed: what this batch carried leaves memory, oldest first on each target.
            for (target, _) in chunk {
                target.forget(1);
            }
            for _ in 0..unwritable {
                table.ended(Ended::Failed, now);
            }
        }
        Ok(())
    }

    /// One attempt of a held row: the target resolved in memory, its subject's standing re-checked, the
    /// credential opened from custody into the attempt's records (wiped on drop), the address dialled through the
    /// connector's guard.
    pub(super) async fn deliver_held(
        &self,
        who: &Caller<'_>,
        table: &HeldTable,
        sink: &super::ConnectorPushSink,
        recs: &[u8],
    ) -> Result<(), PortError> {
        let (named, body) = busbar_plugin_sdk::host_side::codec::plane::push::held_named_body(recs)
            .ok_or_else(gone)?;
        let (reference, task) = named.split_once('.').ok_or_else(gone)?;
        let target = parse_ref(reference)
            .and_then(|reference| table.get(&reference))
            .filter(|t| *t.task == *task && t.live((self.clock)()))
            .ok_or_else(gone)?;
        if !self.stands(&target.key_id) {
            self.remove_subject(who, table, &target.subject).await;
            return Err(gone());
        }
        let mut attempt = Reply::new();
        // The seal is held only while the attempt is built, never across the delivery's await.
        let built = {
            let seal = crate::seal::lend();
            (|| {
                attempt.put_text(g::H_METHOD, &target.method).ok()?;
                attempt
                    .put(plane::PUSH_URL, target.url(&seal).as_slice())
                    .ok()?;
                for rec in Records::new(target.headers.expose(&seal)) {
                    let rec = rec.ok()?;
                    attempt.put(rec.tag, rec.body).ok()?;
                }
                attempt.put(plane::BODY, body).ok()
            })()
        };
        built.ok_or_else(gone)?;
        sink.deliver_pinned(who, attempt.as_bytes(), target.pinned.as_deref())
            .await
    }

    /// Every target of `subject` in `who`'s table is removed (it no longer stands).
    async fn remove_subject(&self, who: &Caller<'_>, table: &HeldTable, subject: &str) {
        let _write = table.write.lock().await;
        let held = table.by_ref.load_full();
        let gone: Vec<Arc<Target>> = held
            .values()
            .filter(|t| *t.subject == *subject)
            .cloned()
            .collect();
        if gone.is_empty() {
            return;
        }
        table.refused(Refusal::NotStanding, (self.clock)());
        if let Err(refusal) = self
            .remove_targets(who, table, &held, &gone, Act::Removed)
            .await
        {
            tracing::warn!(instance = %who.name, ?refusal, "a non-standing subject's push targets were not removed");
        }
    }

    /// A held row left the queue (`outcome` = PUSH_*): counted on its table, never one audit row per delivery.
    pub(super) fn held_ended(&self, table: Option<&HeldTable>, outcome: u32) {
        let Some(table) = table else {
            return;
        };
        let ended = match outcome {
            busbar_plugin_sdk::plane::PUSH_DELIVERED => Ended::Delivered,
            busbar_plugin_sdk::plane::PUSH_FAILED => Ended::Failed,
            busbar_plugin_sdk::plane::PUSH_EXPIRED => Ended::Expired,
            _ => Ended::Refused,
        };
        table.ended(ended, (self.clock)());
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;

    /// A SET's records: POST to a fixed address for `task-1`, with `pairs` headers.
    fn set_with(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut recs = Reply::new();
        recs.put_text(g::H_METHOD, "POST").unwrap();
        recs.put_text(plane::PUSH_URL, "https://hook.example/cb")
            .unwrap();
        recs.put_text(plane::PUSH_REF, "task-1").unwrap();
        for (name, value) in pairs {
            recs.put_pair(g::PAIR, name, value).unwrap();
        }
        recs.as_bytes().to_vec()
    }

    /// The bytes `pairs` take as a target holds them (the re-framed header records).
    fn header_bytes(pairs: &[(&str, Vec<u8>)]) -> usize {
        let mut headers = Reply::new();
        for (name, value) in pairs {
            headers.put_pair(g::PAIR, name, value).unwrap();
        }
        headers.as_bytes().len()
    }

    /// HEADERS_MAX is 16: a SET presenting 16 headers is read, one presenting 17 is refused as
    /// invalid.
    #[test]
    fn headers_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(HEADERS_MAX, 16);
        let pairs = |n: usize| -> Vec<(&'static str, Vec<u8>)> {
            (0..n).map(|_| ("x-h", b"v".to_vec())).collect()
        };
        let at = set_with(&pairs(16));
        let set = parse_set(&at).ok().expect("16 headers are read");
        assert_eq!(set.task, "task-1");
        let over = set_with(&pairs(17));
        assert_eq!(parse_set(&over).err(), Some(Refusal::Invalid));
    }

    /// HEADER_BYTES_MAX is 8 KiB (8192): headers whose held records total exactly 8192 bytes are
    /// read, and the next size up the records can take (past 8192) is refused as invalid.
    #[test]
    fn header_bytes_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(HEADER_BYTES_MAX, 8 * 1024);
        const CAP: usize = 8192;
        let padded = |len: usize| vec![("x-pad", vec![b'p'; len])];
        let mut len = CAP - 64;
        while header_bytes(&padded(len)) < CAP {
            len += 1;
        }
        assert_eq!(
            header_bytes(&padded(len)),
            CAP,
            "the headers total exactly 8 KiB"
        );
        let at = set_with(&padded(len));
        assert!(parse_set(&at).is_ok(), "8192 bytes of headers are read");
        let mut over = len + 1;
        while header_bytes(&padded(over)) <= CAP {
            over += 1;
        }
        let over = set_with(&padded(over));
        assert_eq!(parse_set(&over).err(), Some(Refusal::Invalid));
    }
}
