// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The intents a plane answers with, resolved by core (IF §8.6, §12.5, §12.9, §12.19, §12.24; PLANE-DRIVER.md
//! slice 6). A plane states LOOKUP, STORE, DELETE, COMMIT, WORK, PUSH, SIGNAL, WAKE_AT and DETACH inside an answer;
//! it never calls the store. [`Task::resolve`] takes one answer, applies its intents in answer order (STORE, DELETE
//! and COMMIT before LOOKUP and WORK are resolved), and delivers each result kind back as one `piece(FROM_CORE)`
//! before any other call on the session. The answer to such a piece can carry intents of its own, which resolve the
//! same way; a plane that never settles is a [`Violation::IntentStorm`].
//!
//! [`IntentHost`] is the seam: [`KernelIntents`] is its production form over [`PluginRecords`], the push queue and
//! the session signal registry; a test fakes it. A caller-scoped record (`LK_CALLER`, `REC_CALLER`), a WORK and a
//! caller-scoped SIGNAL all need a caller reference: a verified subject, or for the anonymous caller the handle its
//! session stated (HANDLE, [`handle_scope`]). Without one core answers the refusal itself and the host is never
//! asked (it would otherwise answer from the shared namespace).
//!
//! The grant, trust and media intents (`Entitle`, `Judge`, `Issue`, `Sight`, `Trust*`,
//! `Rendezvous`) are driven the same way, each onto its kernel service (`port_services::Services`); a service
//! not installed answers its fail-closed value. WORK is decided by [`DurableDecider`] over [`DurableWork`]; with no
//! decider installed [`NoWork`] answers `R_UNSUPPORTED`, the fail-closed answer the IF defines, so a plane refuses
//! paid dispatch as it does without a recovery runtime. The store-backed [`DurableWork`] over `host_work/` and
//! `host_recovery.rs` is the next piece (it needs the recovery binding the governance standing captures).
//!
//! RUN_USAGE (`RunUsage`) carries a run's final usage to the host's run tail ([`IntentHost::run_usage`]); it is
//! fire and record (no piece), and dark until THE SWITCH (the default host refuses it and nothing is billed).

use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::fail::refused::{
    R_DENIED, R_INVALID, R_NOT_FOUND, R_RATE_LIMITED, R_UNSUPPORTED,
};
use busbar_plugin_sdk::host_side::caller::{BoxFut, CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::plane::tag::{PUSH as PLANE_PUSH, PUSH_TARGET as PLANE_PUSH_TARGET};
use busbar_plugin_sdk::plane::{
    DEST_INTERNAL, DISTRUST_UNKNOWN, FROM_CORE, ISSUE_ONCE, LK_CALLER, LK_CHAIN, LK_PREFIX,
    LK_RETAIN, P_CHANNEL, P_COMMITTED, P_ENTITLE, P_ERROR, P_ISSUED, P_JUDGED, P_LOOKUP,
    P_RENDEZVOUS, P_RV_FAILED, P_SET, P_SIGNAL, P_STORE_FAILED, P_TRUST, P_WORK, RV_ACCEPT,
    RV_REMOTE, SIGNED_MALFORMED_ROOT, TRUST_SERVES, TRUST_STATE, WORK_FIND, WORK_LIVE, WORK_OPEN,
    WORK_SETTLE, WORK_SETTLED,
};
use busbar_plugin_sdk::plane::{PT_DELETE, P_PUSH};
use busbar_plugin_sdk::records::{commit, Records, Reply};
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::codec::plane::encode_push_answers;
use busbar_ports::codec::plane::{
    encode_chain_state, encode_chan_attach, encode_committed, encode_entitle_answers,
    encode_issued, encode_judged, encode_lookup_hits, encode_refusal, encode_set_answers,
    encode_trust_answers, encode_work_answers,
};
use busbar_ports::plane::{MemberSetAnswer, TrustAnswer, TrustItem, WorkAnswer};

use super::plane_judge::{JudgeAllowance, PlaneJudge};
use super::port_channels::{ChannelAttach, ChannelHost, Channels, Held};
use super::port_services::{MediaHeld, Services};
use super::port_session::{
    Answer, Calls, Effects, Forward, SessionError, Task, UsageItem, Violation,
};
use crate::channels::SessionSignals;
use crate::governance::batch::run_tail::{RunBinding, RunId, RunUsage};
use crate::hashing::Sha256;
use crate::plane_grants::TicketMint;
use crate::plugin_records::{
    CommitOp, CommitOutcome, PluginRecords, RecordsDenied, Scope, MAX_KEY, MAX_VALUE,
};
use crate::push::StorePushQueue;

/// How many rounds of intents one answer may chain (an answer's pieces answering with more intents) before the
/// session is cut. A plane's real chains are two or three deep (LOOKUP, then COMMIT, then WORK).
const MAX_ROUNDS: u32 = 64;

/// Where one intent field's bytes sit in its answer's [`Lent`] buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Span {
    at: u32,
    len: u32,
}

/// The bytes an answer's intents name: one buffer per answer, appended as the plane's items are read (the plane's
/// output buffer is reused by its next call, so each item is copied once, here, and never again).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lent {
    bytes: Vec<u8>,
}

impl Lent {
    /// Appends `bytes` and names them. An answer is bounded by the plane's output cap, far below 4 GiB.
    pub fn put(&mut self, bytes: &[u8]) -> Span {
        let at = u32::try_from(self.bytes.len()).unwrap_or(u32::MAX);
        self.bytes.extend_from_slice(bytes);
        Span {
            at,
            len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        }
    }

    /// The bytes `span` names (empty for a span of another buffer).
    #[must_use]
    pub fn bytes(&self, span: Span) -> &[u8] {
        let at = span.at as usize;
        self.bytes
            .get(at..at.saturating_add(span.len as usize))
            .unwrap_or_default()
    }

    /// The text `span` names: what [`Lent::put`] was given as `&str` reads back as it (empty otherwise).
    #[must_use]
    pub fn text(&self, span: Span) -> &str {
        std::str::from_utf8(self.bytes(span)).unwrap_or_default()
    }

    /// The validated nested records `span` names.
    #[must_use]
    pub fn records(&self, span: Span) -> Records<'_> {
        Records::new(self.bytes(span))
    }
}

/// R13-RUNBILL: which USAGE rows of an answer are the answering request's fee report ([`route_run_usage`]): the
/// plane's declared fee units, by their indices in its declared classes, the ONE list assembled as its driver
/// binds ([`super::port::PortDriver::fee_units`], the list every unit's `FeeRefund::PlaneFeeUnits` is drawn
/// from), and whether the answer is a recovery poll's. `Default`: no fee unit, a caller's answer.
#[derive(Debug, Clone, Copy, Default)]
pub struct RunFees<'a> {
    /// The plane's declared usage classes, in its declaration's order (the session's frozen declaration).
    pub classes: &'a [busbar_ports::plane::UsageClass],
    /// The indices in `classes` of the plane's declared fee units.
    pub fee_units: &'a [u32],
    /// The answer is a recovery poll's (`RQ_RECOVERY`): it has no caller, so no request holds a fee.
    pub recovery: bool,
}

impl RunFees<'_> {
    /// Whether `class` is one of the plane's declared fee-unit classes: the declared class at one of the fee
    /// units' indices.
    #[must_use]
    pub fn is_fee(&self, class: &str) -> bool {
        self.fee_units.iter().any(|at| {
            usize::try_from(*at)
                .ok()
                .and_then(|at| self.classes.get(at))
                .is_some_and(|declared| *declared.class == *class)
        })
    }
}

/// RUN-ONCE: routes the USAGE rows of an answer that states RUN_USAGE to the run it names. The rows leave the
/// answer (the stating unit bills none of them: they are the creator's, by the run's binding) and ride the
/// answer's one [`Intent::RunUsage`] instead, one row per thing with its LATEST row (a LEDGER row is a total so far,
/// SDK rc.2), in thing order.
/// R13-RUNBILL: but the rows of the plane's declared fee-unit classes (`fees`) are the answering request's fee
/// report and stay on the answer: the stating unit's fee refund reads them, and they never enter the run's
/// rows nor its receipt digest. An answer without RUN_USAGE keeps its rows; the unit bills them as before. A
/// second RUN_USAGE in one answer is `BadRecords`: a run's final usage is what the far end reported (a LEDGER row has
/// no other source; the unread form is LEDGER_UNREAD); a fee-unit row is judged as every LEDGER row of the request is. A fee-unit row
/// on a recovery poll's answer is `BadRecords`: it has no caller, so no request holds a fee. Called on every
/// answer as it is checked, before its usage reaches the session.
pub fn route_run_usage(answer: &mut Answer, fees: RunFees<'_>) -> Result<(), Violation> {
    if fees.recovery && answer.usage.iter().any(|row| fees.is_fee(&row.class)) {
        return Err(Violation::BadRecords);
    }
    let mut runs = answer
        .intents
        .iter()
        .filter(|intent| matches!(intent, Intent::RunUsage { .. }));
    if runs.next().is_none() {
        return Ok(());
    }
    if runs.next().is_some() {
        return Err(Violation::BadRecords);
    }
    let (kept, moved): (Vec<UsageItem>, Vec<UsageItem>) = std::mem::take(&mut answer.usage)
        .into_iter()
        .partition(|row| fees.is_fee(&row.class));
    answer.usage = kept;
    // LATEST wins per thing (a LEDGER row is the request's total so far): a later row replaces an earlier one.
    let mut last: std::collections::BTreeMap<Box<str>, UsageItem> =
        std::collections::BTreeMap::new();
    for row in moved {
        last.insert(row.class.clone(), row);
    }
    for intent in &mut answer.intents {
        if let Intent::RunUsage { rows, .. } = intent {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per run-usage answer: the Vecs split and move the USAGE rows this one answer already holds (each one record of a plane answer read under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-sdk/src/host_side/out_bufs.rs HostOut::room)), and the kept rows are one per distinct class, so they are at most the held rows; the row count is bounded by bytes only (SECURITY-OWED: per-call row-count cap, PT2); the Vec is the intent's owned rows"
                )
            )]
            let kept_rows = last.into_values().collect();
            *rows = kept_rows;
            break;
        }
    }
    Ok(())
}

/// One run's final usage as core hands it on (RUN-ONCE): `run` is the WK_REF text of the run's work, `rows`
/// its USAGE (reported, one per class), `evidence` the plane's evidence digest, recorded and never compared.
/// The money side builds the run tail from it (IX-D `governance::batch::run_tail::RunTail`: addressed to the
/// binding's cells, once-id = the run id, receipt digest over the run id, class and count only).
/// `caller` is who states it (INTERFACE-MOVE J1, designer 1A-SWITCH ruling (d)): the unit's verified principal,
/// exactly as [`WorkIntent::identity`] carries it, or a recovery poll, which has no caller. An anonymous or a
/// delegated principal states no run: core refuses it before the host is asked (no lookup).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunStatement<'a> {
    pub run: &'a str,
    pub evidence: [u8; 32],
    pub rows: &'a [UsageItem],
    pub caller: RunCaller<'a>,
}

/// Who states a [`RunStatement`] (ruling (d)). Core takes RUN_USAGE only for a run the SAME plugin instance
/// opened; with a caller, only when that caller finds the run (WORK_FIND's predicate, [`WorkDecider`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunCaller<'a> {
    /// A verified principal's request (never the anonymous one, never a delegate): its ID_* identity records,
    /// as [`WorkIntent::identity`].
    Principal(&'a [u8]),
    /// A recovery poll (`RQ_RECOVERY`): no caller. `polled` is the work reference core itself handed this
    /// instance's poll (`PlaneIn::work`, one of the instance's own rows); it is checked by instance alone.
    Recovery { polled: &'a str },
}

/// Whether a [`RunStatement`] names a run of the stating instance that its caller finds (ruling (d)): a future
/// the sink awaits before it takes the statement, and a sink that takes none never polls (no lookup).
pub type RunOwned<'a> = BoxFut<'a, bool>;

/// WHERE A RUN'S MONEY GOES (RUN-ONCE-WIRE ruling (d), (e)): a create's binding and a run's final usage, handed
/// to the node's money book (IX-D's `RunTail` is the money side's). Installed by ASSEMBLY, never checked per
/// statement: the money sink when the node's money book is bound, else [`RefusedRuns`], which also leaves
/// recovery not ready (so no run is opened: WORK_OPEN answers `R_UNSUPPORTED`, nothing dispatched).
pub trait RunUsageSink: Send + Sync + 'static {
    /// Whether this sink bills runs: an assembly fact, read once where recovery is made ready.
    fn bills(&self) -> bool;
    /// A create's binding of `run` (RunOp::Bind), pushed in the call that takes the run's live charge. `false`:
    /// not taken (no money book, or its inbox full): the create is refused, nothing dispatched.
    fn bind(&self, run: RunId, binding: RunBinding) -> bool;
    /// GEMLEAK: `run`'s create never reached the far end (its walk not served, nothing dialled):
    /// its unread close (RunOp::Unsent), one inbox push at the walk's end, no store call. `false`: not
    /// taken (no money book, or its inbox full); the run then closes at its ceiling as before.
    fn unsent(&self, run: RunId) -> bool;
    /// Hands `statement` (`who`'s, its caller found by `owned`) to the run's tail (RunOp::State): one inbox push,
    /// no store call.
    fn state<'a>(
        &'a self,
        who: &'a Namespace,
        statement: &'a RunStatement<'a>,
        owned: RunOwned<'a>,
    ) -> BoxFut<'a, RunStated>;
}

/// THE REFUSING SINK, assembled where the node carries no money book: binds nothing and takes no statement
/// (never polling its ownership check: no lookup). Recovery stays not ready under it ([`RunUsageSink::bills`]).
pub struct RefusedRuns;

impl RunUsageSink for RefusedRuns {
    fn bills(&self) -> bool {
        false
    }

    fn bind(&self, _run: RunId, _binding: RunBinding) -> bool {
        false
    }

    fn unsent(&self, _run: RunId) -> bool {
        false
    }

    fn state<'a>(
        &'a self,
        _who: &'a Namespace,
        _statement: &'a RunStatement<'a>,
        _owned: RunOwned<'a>,
    ) -> BoxFut<'a, RunStated> {
        Box::pin(std::future::ready(RunStated::Refused))
    }
}

impl RunStatement<'_> {
    /// The run's final usage as the money book holds it: `who`'s run named by its WK_REF text, the evidence, and
    /// each USAGE row at the ledger's micro-unit scale. `None`: the run text is no work reference, or a row's
    /// scale is past its bound.
    #[must_use]
    pub fn usage(&self, who: &Namespace) -> Option<RunUsage> {
        let reference = crate::host_work::parse_reference(self.run.as_bytes())?;
        let run = RunId::new(&who.name, reference).ok()?;
        let mut units = std::collections::BTreeMap::new();
        for row in self.rows {
            let (count, _) = super::usage::scaled(row.amount, 6)?;
            units.insert(String::from(&*row.class), count);
        }
        Some(RunUsage {
            run,
            evidence: self.evidence,
            units,
        })
    }
}

/// What became of a [`RunStatement`]. The stating answer never waits on it: a statement that is lost before
/// its batch commits is stated again by the next read of the run, and the receipt decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStated {
    /// Handed to the run's tail.
    Stated,
    /// Not taken (no run-once billing is installed, or the run is not this instance's): nothing is billed,
    /// to the run or to the stating unit; core warns once per statement.
    Refused,
}

/// The (name, digest) items of a SIGHT, read back from its validated pair records.
pub(crate) fn sighted_items(lent: &Lent, items: Span) -> impl Iterator<Item = (&str, [u8; 32])> {
    lent.records(items).filter_map(|rec| {
        let (name, digest) = rec.ok()?.pair().ok()?;
        Some((name, <[u8; 32]>::try_from(digest).ok()?))
    })
}

/// One intent of an answer. Its bytes live in the answer's [`Lent`] buffer (copied there once, as the sink's borrows end
/// with the answer); a [`Span`] names them. A nested record list (SIGHT items, COMMIT
/// ops, PUSH records, a CHANNEL head) keeps the records the adapter validated, read again where they are used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intent {
    Lookup {
        flags: u32,
        limit: u32,
        key: Span,
    },
    Store {
        flags: u32,
        ttl_s: u64,
        key: Span,
        value: Span,
    },
    Delete {
        flags: u32,
        key: Span,
    },
    /// `ops` = the nested REC_PRED*, REC_PUT*, REC_DEL* the adapter validated.
    Commit {
        check: u32,
        ops: Span,
    },
    /// `lifetime_s`: a WORK_OPEN's run lifetime (WK_LIFETIME): the open is a RUN, billed once (RUN-ONCE-WIRE).
    Work {
        check: u32,
        op: u32,
        target: Option<Span>,
        reference: Option<Span>,
        lifetime_s: Option<u32>,
    },
    /// `recs` = the nested records core's push queue copies and owns.
    Push {
        ttl_s: u64,
        recs: Span,
    },
    /// PUSH_TARGET (DATA-PUSH-HELD-TARGET): set (flags 0) or delete (PT_DELETE) the held push target of a task;
    /// `recs` = the nested records the adapter validated. Answered in P_PUSH.
    PushTarget {
        check: u32,
        flags: u32,
        ttl_s: u64,
        recs: Span,
    },
    /// A PUSH_TARGET a pending admission's screen judged and answered (2A-sec ruling (c), 25 Nov 02:30): its write,
    /// held with the request's other writes and made at admission. `slot` = the judged target the session's
    /// [`Resolver`] keeps until then; None: the screen refused it, and it writes nothing. Core's own: no plane
    /// states it.
    PushTargetJudged {
        slot: Option<u32>,
    },
    /// The held PUSH: `recs` = PUSH_REF (`<reference>.<task>`), BODY. Resolved in memory; answered in P_PUSH.
    PushHeld {
        recs: Span,
    },
    Signal {
        flags: u32,
        key: Span,
    },
    /// HANDLE: the server-issued handle the session acts on; the anonymous caller's caller reference
    /// ([`Resolver::with_principal`]), nothing for a verified caller.
    Handle {
        handle: Span,
    },
    /// ENTITLE: does the verified principal hold `grant` (§12.11).
    Entitle {
        check: u32,
        grant: Span,
    },
    /// JUDGE: the destination guard on `dest` (§12.1); `class` <= 4 and `flags` are checked when the answer is read.
    Judge {
        check: u32,
        class: u32,
        flags: u32,
        dest: Span,
    },
    Credential {
        check: u32,
        flags: u32,
        argument: Span,
    },
    /// The set-health intent: the live health of `set`, a member set of the instance's own block, for its admin views.
    MemberSetHealth {
        check: u32,
        set: Span,
    },
    /// I_ISSUE_FOR_RESOURCE: issue a credential for the verified caller, good only for `resource`
    /// (`<kind>:<value>`); `flags` = ISSUE_ONCE?, `record` = IR_RECORD. Answered by I_ISSUED (P_ISSUED).
    Issue {
        check: u32,
        flags: u32,
        ttl_s: u64,
        resource: Span,
        record: Option<Span>,
    },
    /// RENDEZVOUS: `flags` = RV_ACCEPT (a client's offer, accepted as client exchange `exchange`) or RV_REMOTE
    /// (the far end's answer for upstream exchange `exchange`); `description` = the session description (§12.13).
    Rendezvous {
        exchange: u32,
        flags: u32,
        description: Span,
    },
    /// RUN_USAGE (RUN-ONCE): the answer's USAGE rows are the final usage of the run whose work reference is
    /// `run` (WK_REF text). [`route_run_usage`] moves them here from the answer when it is checked, so the
    /// stating unit bills none of them, except the rows of the plane's declared fee-unit classes, which stay on
    /// the answer as the request's fee report; `evidence` is recorded and never compared. No answer piece.
    RunUsage {
        run: Span,
        evidence: [u8; 32],
        rows: Vec<UsageItem>,
    },
    /// SIGHT: the plane observed `party` offering `items` (name, SHA-256 digest); no answer (§12.14).
    Sight {
        party: Span,
        catalog: Option<[u8; 32]>,
        items: Span,
    },
    /// TRUST: `op` = TRUST_SERVES (with its optional item) or TRUST_STATE (§12.14).
    Trust {
        check: u32,
        op: u32,
        party: Span,
        item: Option<(Span, Option<[u8; 32]>)>,
    },
    /// TRUST_VERIFY: `signatures` (a JSON array) over `payload`, against the root core holds for `party`.
    TrustVerify {
        check: u32,
        party: Span,
        payload: Span,
        signatures: Span,
    },
    /// CHANNEL: attach `exchange` to a shared upstream channel (§12.19); `head` = the nested HTTP head records.
    Channel {
        exchange: u32,
        carrier: u32,
        flags: u32,
        framing: u32,
        key: Span,
        head: Span,
    },
    /// CH_READY: the greeting session's greeting is done; `tail` is handed to later attachers.
    ChReady {
        exchange: u32,
        tail: Span,
    },
}

/// DETACH: the session outlives its client response until FINISH or `ttl_s` (clamped), registered under every
/// key its DETACH records named (round 18: keys are not unique, and a listener may watch several). The first
/// DETACH sets `ttl_s` and `flags`; each later one, in that answer or a later one, adds its key, up to
/// [`Detach::MAX_KEYS`] distinct keys (a further key is ignored and logged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detach {
    pub ttl_s: u64,
    pub flags: u32,
    /// Distinct keys, in the order first stated.
    pub keys: Vec<Box<[u8]>>,
}

impl Detach {
    /// The most keys one session registers under.
    pub const MAX_KEYS: usize = 64;

    #[must_use]
    pub fn new(ttl_s: u64, flags: u32, key: &[u8]) -> Self {
        Self {
            ttl_s,
            flags,
            keys: vec![key.into()],
        }
    }

    /// Adds `key` (a key already held is not added twice). `false`: the session already holds
    /// [`Self::MAX_KEYS`] keys and `key` is not one of them, so it is ignored.
    pub fn add(&mut self, key: &[u8]) -> bool {
        if self.keys.iter().any(|held| **held == *key) {
            return true;
        }
        if self.keys.len() >= Self::MAX_KEYS {
            return false;
        }
        self.keys.push(key.into());
        true
    }

    /// Adds every key of a later DETACH; its `ttl_s` and `flags` do not move the first one's.
    pub fn merge(&mut self, later: Detach) {
        for key in later.keys {
            if !self.add(&key) {
                tracing::warn!(
                    max = Self::MAX_KEYS,
                    "a DETACH key past the session's limit was not registered"
                );
            }
        }
    }
}

/// A LOOKUP's result, read into the task's one read buffer: its hits in order, and for `LK_CHAIN` the
/// chain's state (`len`, `broken_at`). The hits' keys and values lie end to end in one run of bytes: a hit
/// read from the store is copied once and nothing is allocated per hit. The buffer is made with its task,
/// cleared per LOOKUP, and released with the task.
#[derive(Debug, Default)]
pub struct Looked {
    bytes: Vec<u8>,
    /// Each hit's key length and value length, in order.
    hits: Vec<(usize, usize)>,
    pub chain: Option<(u64, u64)>,
}

impl Looked {
    /// No hits and no chain state; the buffer keeps its room.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.hits.clear();
        self.chain = None;
    }

    /// One more hit: its key, given as parts laid end to end, and its value.
    pub fn push(&mut self, key: &[&[u8]], value: &[u8]) {
        let before = self.bytes.len();
        for part in key {
            self.bytes.extend_from_slice(part);
        }
        let key_len = self.bytes.len() - before;
        self.bytes.extend_from_slice(value);
        self.hits.push((key_len, value.len()));
    }

    /// Where the buffer stands now, for [`Looked::rewind`].
    #[must_use]
    pub fn mark(&self) -> (usize, usize) {
        (self.bytes.len(), self.hits.len())
    }

    /// Drop every hit pushed since `mark`.
    pub fn rewind(&mut self, mark: (usize, usize)) {
        self.bytes.truncate(mark.0);
        self.hits.truncate(mark.1);
    }

    /// The hits, in order: (key, value).
    pub fn hits(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let mut rest = self.bytes.as_slice();
        self.hits.iter().map(move |&(key_len, value_len)| {
            let (key, after) = rest.split_at(key_len);
            let (value, after) = after.split_at(value_len);
            rest = after;
            (key, value)
        })
    }

    /// How many hits.
    #[must_use]
    pub fn len(&self) -> usize {
        self.hits.len()
    }

    /// No hit.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hits.is_empty()
    }
}

/// One TRUST_STATE item's name length, verdict, approved digest and sighted digest.
type TrustItemState = (usize, u32, Option<[u8; 32]>, Option<[u8; 32]>);

/// A TRUST_STATE's item states, read into the task's one buffer: the names lie end to end in one run of
/// text and nothing is allocated per item. Cleared per TRUST_STATE; released with the task.
#[derive(Debug, Default)]
pub struct TrustItems {
    names: String,
    /// Each item's state, in order.
    items: Vec<TrustItemState>,
}

impl TrustItems {
    /// No items; the buffer keeps its room.
    pub fn clear(&mut self) {
        self.names.clear();
        self.items.clear();
    }

    /// One more item state.
    pub fn push(&mut self, item: &TrustItem<'_>) {
        self.names.push_str(item.name);
        self.items
            .push((item.name.len(), item.verdict, item.approved, item.sighted));
    }

    /// The item states, in order.
    pub fn iter(&self) -> impl Iterator<Item = TrustItem<'_>> {
        let mut rest = self.names.as_str();
        self.items
            .iter()
            .map(move |&(name_len, verdict, approved, sighted)| {
                let (name, after) = rest.split_at(name_len);
                rest = after;
                TrustItem {
                    name,
                    verdict,
                    approved,
                    sighted,
                }
            })
    }

    /// No item.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// What a task's resolver reads into, intent after intent: one LOOKUP's hits, one TRUST_STATE's items and
/// one TRUST_VERIFY's named member. The task owns it ([`Task`]'s `reads`): made empty with the task, each
/// part cleared before the intent that fills it, released with the task.
#[derive(Debug, Default)]
pub struct Reads {
    looked: Looked,
    trust_items: TrustItems,
    named: String,
    /// A media leg still up refused the far end's description (RV_REMOTE): the stage that resolved it takes it.
    remote_refused: bool,
}

/// One WORK intent, the verified principal's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkIntent<'a> {
    pub op: u32,
    pub target: Option<&'a str>,
    pub reference: Option<&'a str>,
    /// The request's identity records (ID_*): the principal the row binds to (§12.24).
    pub identity: &'a [u8],
}

/// What the set-health intent reads of one member set from core's lane state, at one clock reading.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemberSetHealth {
    /// Any member of the set can take a call now.
    pub usable: bool,
    /// The calls now running on the set's members (sum).
    pub inflight: u64,
    /// The set's members' breaker trips (sum).
    pub trip_count: u64,
}

/// One WORK_ANS (§8.6): `status` 0 = done, else a generic REFUSED code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkOutcome<'a> {
    pub status: u32,
    pub state: u32,
    pub reference: Cow<'a, str>,
    pub target: Cow<'a, str>,
}

impl WorkOutcome<'_> {
    /// Core cannot recover here (no store or no recovery runtime, §12.24).
    #[must_use]
    pub fn unsupported() -> Self {
        Self::refused(R_UNSUPPORTED)
    }

    fn refused(status: u32) -> Self {
        Self {
            status,
            state: 0,
            reference: Cow::Borrowed(""),
            target: Cow::Borrowed(""),
        }
    }
}

/// A rendezvous accept answer: the local session description and the bridge the session holds.
pub type RendezvousAnswer = (Box<str>, Box<dyn Held>);

/// A datagram leg's dial on the services' media rendezvous (`Services::media`): the local offer and the dialled
/// bridge held as a [`MediaHeld`]. No media service = `Unavailable`, and nothing is dialled.
pub fn dial_on<'a>(
    media: Option<&'a crate::media::Rendezvous<dyn crate::media::DatagramCarrier>>,
    route: u32,
    opening: &'a [u8],
) -> BoxFut<'a, Result<RendezvousAnswer, RecordsDenied>> {
    Box::pin(async move {
        let media = media.ok_or(RecordsDenied::Unavailable)?;
        let (offer, bridge) = media.dial(route, opening).await?;
        Ok((offer, Box::new(MediaHeld::new(bridge)) as Box<dyn Held>))
    })
}

/// What resolving an intent needs from core. A call that reaches the store, the push queue or a kernel service is
/// awaited on the session's task (`BoxFut`: the host is a trait object the seat holds, so its future is boxed, one
/// allocation per intent the plane states; a session that states none pays none). The pure reads stay synchronous.
pub trait IntentHost: Send + Sync {
    /// This plane instance's refused-FORWARD count and report window (MC3), a field of the instance's own intents.
    /// `None` (the default): the host keeps none, and a session run against it logs each refusal.
    fn walk_refusals(&self) -> Option<&super::port_session::WalkRefusals> {
        None
    }
    /// LOOKUP in the scope the resolver chose. `flags` carries `LK_PREFIX` and `LK_CHAIN` (for `LK_CHAIN` the key
    /// is the chain key followed by the 8-byte `after`). The hits, and a chain's state, are read into `looked`,
    /// which the caller hands in cleared; on an error the caller discards whatever was read.
    fn lookup<'a>(
        &'a self,
        scope: Scope,
        flags: u32,
        limit: u32,
        key: &'a [u8],
        looked: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>>;
    /// [`Self::lookup`], bounded by the request's own `deadline` as well: a host whose calls carry a ceiling of
    /// their own ([`Namespace::caller`]) waits until the earlier of the two. Default: [`Self::lookup`] (a host with
    /// no ceiling of its own is bounded by the request's future, which is dropped at the deadline).
    fn lookup_within<'a>(
        &'a self,
        deadline: Instant,
        scope: Scope,
        flags: u32,
        limit: u32,
        key: &'a [u8],
        looked: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        let _ = deadline;
        self.lookup(scope, flags, limit, key, looked)
    }
    /// STORE. `flags & LK_CHAIN` appends `value` to the host chain `key`.
    fn store<'a>(
        &'a self,
        scope: Scope,
        flags: u32,
        ttl_s: u64,
        key: &'a [u8],
        value: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>>;
    fn delete<'a>(&'a self, scope: Scope, key: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>>;
    fn commit<'a>(
        &'a self,
        scope: Scope,
        ops: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>>;
    /// WORK under the request's verified principal. The default is the fail-closed answer.
    fn work<'a>(&'a self, _intent: &'a WorkIntent<'a>) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(std::future::ready(WorkOutcome::unsupported()))
    }
    /// A WORK_OPEN of a RUN (RUN-ONCE-WIRE): opened, bound to `open`'s payer and recorded before it answers.
    /// The default is the fail-closed answer.
    fn open_run<'a>(
        &'a self,
        _intent: &'a WorkIntent<'a>,
        _open: RunOpen,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(std::future::ready(WorkOutcome::unsupported()))
    }
    fn push<'a>(&'a self, ttl_s: u64, recs: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>>;
    /// PUSH_TARGET as `setter` (None: no verified, non-anonymous caller with a governed key): Ok = the target's
    /// reference (a SET) or None (a DELETE); Err = a generic REFUSED code. The default refuses.
    fn push_target<'a>(
        &'a self,
        _setter: Option<crate::push::held::Setter<'a>>,
        _flags: u32,
        _ttl_s: u64,
        _recs: &'a [u8],
    ) -> BoxFut<'a, Result<Option<Box<str>>, u32>> {
        Box::pin(std::future::ready(Err(R_UNSUPPORTED)))
    }
    /// PUSH_TARGET at a pending admission's screen (2A-sec ruling (c), 25 Nov 02:30): judged as
    /// [`Self::push_target`] judges it (the setter and its admitted key, the address and its destination's trust,
    /// the task's owner and the caps), and nothing written. Ok = the judged target, its reference (a SET) answered
    /// to the plane now; [`Self::write_push_target`] writes it at admission. Err = the generic REFUSED code
    /// [`Self::push_target`] would answer. The default refuses.
    fn judge_push_target<'a>(
        &'a self,
        _setter: Option<crate::push::held::Setter<'a>>,
        _flags: u32,
        _ttl_s: u64,
        _recs: &'a [u8],
    ) -> BoxFut<'a, Result<crate::push::held::JudgedTarget, u32>> {
        Box::pin(std::future::ready(Err(R_UNSUPPORTED)))
    }
    /// Writes a target [`Self::judge_push_target`] judged, at admission, with the request's other held writes.
    /// Err = a generic REFUSED code: it could not be written now. The default refuses.
    fn write_push_target(
        &self,
        _judged: crate::push::held::JudgedTarget,
    ) -> BoxFut<'_, Result<(), u32>> {
        Box::pin(std::future::ready(Err(R_UNSUPPORTED)))
    }
    /// The held PUSH: resolved in memory, never a store call (a DATA unit's push). Err = a generic REFUSED code.
    /// The default refuses.
    fn push_held(&self, _recs: &[u8]) -> Result<(), u32> {
        Err(R_UNSUPPORTED)
    }
    /// SIGNAL: every session of this instance detached under `key` (only `subject`'s when it is Some).
    fn signal(&self, key: &[u8], subject: Option<[u8; 32]>);
    /// A command signal cannot fall back to instance or subject-wide delivery.
    fn signal_command(
        &self,
        _authority: &crate::channels::authority::ChannelAuthority,
        _key: &[u8],
    ) {
    }
    /// ENTITLE: does the verified principal (its ID_* `identity` records) hold `grant`? The default is no.
    fn entitle(&self, _identity: &[u8], _grant: &str) -> bool {
        false
    }
    /// ENTITLE for a principal request admission admitted as the governed key `admitted` (a role-bound principal's
    /// synthesized key, a registry key, a ticket's issuer key); `None`: the request was not admitted as a key. The
    /// default asks [`IntentHost::entitle`] alone, so it never answers yes where `entitle` says no.
    fn entitle_admitted(
        &self,
        identity: &[u8],
        admitted: Option<&Arc<busbar_contract::records::VirtualKey>>,
        grant: &str,
    ) -> bool {
        let _ = admitted;
        self.entitle(identity, grant)
    }
    /// JUDGE: the `DEST_*` verdict for `dest` (the answer the plane renders in its own protocol). The default is
    /// the fail-closed `DEST_INTERNAL`.
    fn judge<'a>(&'a self, _dest: &'a str, _class: u32, _flags: u32) -> BoxFut<'a, u32> {
        Box::pin(std::future::ready(DEST_INTERNAL))
    }
    /// The set-health intent: the live health of `set` for the plane's admin view on `route`, or the generic REFUSED
    /// code (`R_NOT_FOUND`: no such member set of this instance; `R_DENIED`: `route` is not an operator's admin route).
    /// The default is the fail-closed `R_UNSUPPORTED`: no member reported usable, no count.
    fn set_health(&self, _route: u32, _set: &str) -> Result<MemberSetHealth, u32> {
        Err(R_UNSUPPORTED)
    }
    /// Seal a ticket for the verified `m.subject` (I_ISSUE_FOR_RESOURCE): the client-facing ticket text and
    /// its expiry (epoch seconds), or the generic REFUSED code. The default is `R_UNSUPPORTED`.
    fn mint<'a>(&'a self, _m: TicketMint<'a>) -> BoxFut<'a, Result<(Box<str>, u64), u32>> {
        Box::pin(std::future::ready(Err(R_UNSUPPORTED)))
    }
    /// Record one I_ISSUE_FOR_RESOURCE outcome, issued or refused: its audit row and its count
    /// ([`record_issue`]). The default writes the row to the kernel's own audit chain.
    fn issue_recorded(&self, issue: &IssueRecord<'_>) {
        record_issue(&super::CoreAudit, issue);
    }
    /// SIGHT: record that `party` offered `items` (name, digest), under the listing's `catalog` hash. A sighting
    /// the book cannot record is logged; the plane is not told (SIGHT has no answer). The default records nothing.
    fn sight<'a>(
        &'a self,
        _party: &'a str,
        _catalog: Option<[u8; 32]>,
        _items: &'a [(&'a str, [u8; 32])],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    /// TRUST_SERVES: `DISTRUST_NONE` or the `DISTRUST_*` that refuses (digest `None` = the last sighting). The
    /// default refuses as unknown.
    fn trust_serves(&self, _party: &str, _item: Option<(&str, Option<[u8; 32]>)>) -> u32 {
        DISTRUST_UNKNOWN
    }
    /// TRUST_STATE: the counterparty verdict and the listing's catalogue digest; the per-item state is read
    /// into `items`, which the caller hands in cleared. The default refuses as unknown.
    fn trust_state(&self, _party: &str, _items: &mut TrustItems) -> (u32, Option<[u8; 32]>) {
        (DISTRUST_UNKNOWN, None)
    }
    /// TRUST_VERIFY: the `SIGNED_*` verdict; for `SIGNED_ALGORITHM` and `SIGNED_CRITICAL` the named member is
    /// written into `named`, which the caller hands in cleared. The default has no root:
    /// `SIGNED_MALFORMED_ROOT`.
    fn trust_verify(
        &self,
        _party: &str,
        _payload: &[u8],
        _signatures: &[u8],
        _named: &mut String,
    ) -> u32 {
        SIGNED_MALFORMED_ROOT
    }
    /// The media declaration `route` holds (D_ROUTE_MEDIA of the mounted generation), asked before
    /// [`Self::rendezvous_accept`] and before a dial ([`recheck_media_dial`]), so a session gate bug cannot open
    /// a media session on its own. The default holds none: closed.
    fn route_media(&self, _route: u32) -> Option<busbar_ports::plane::RouteMedia> {
        None
    }
    /// RENDEZVOUS(RV_ACCEPT) on `route`: the local session description and the bridge the session holds under the
    /// exchange. The default is unavailable.
    fn rendezvous_accept<'a>(
        &'a self,
        _route: u32,
        _offer: &'a str,
    ) -> BoxFut<'a, Result<RendezvousAnswer, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    /// A datagram leg's dial on `route` with `opening` (an upstream exchange on CARRIER_DATAGRAM, §12.13): the
    /// local offer and the dialled bridge the session holds under the exchange. The default is unavailable.
    fn rendezvous_dial<'a>(
        &'a self,
        _route: u32,
        _opening: &'a [u8],
    ) -> BoxFut<'a, Result<RendezvousAnswer, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    /// RUN_USAGE (RUN-ONCE): hand one run's final usage to its run tail (IX-D's `RunTail`, addressed to the
    /// cells of the run's binding, never to the stating request's). No store call: the tail rides the money
    /// batch, and its receipt makes a second statement of the same run AlreadyApplied. The default, and every
    /// production host until THE SWITCH, is [`RunStated::Refused`]: dark, nothing billed anywhere.
    fn run_usage<'a>(&'a self, _statement: &'a RunStatement<'a>) -> BoxFut<'a, RunStated> {
        Box::pin(std::future::ready(RunStated::Refused))
    }
    /// GEMLEAK: the run `run` (the WK_REF text this session's WORK_OPEN was answered) was opened by a create
    /// whose walk was not served and never dialled the far end: close it unread (`UnreadReason::Unsent`), one
    /// push to the run inbox, no store call. The default keeps nothing (the run closes at its ceiling).
    fn run_unsent(&self, run: &str) {
        let _ = run;
    }
    /// This instance's count and report window of the RUN_USAGE statements refused ([`RunRefusals`], J1b): every
    /// miss is one outcome, counted here. None (the default): the host keeps no count, and nothing is reported.
    fn run_refusals(&self) -> Option<&RunRefusals> {
        None
    }
}

/// The request's subject scope: SHA-256 of its ID_SUBJECT text (IF §12.5).
#[must_use]
pub fn subject_scope(subject: &str) -> [u8; 32] {
    Sha256::digest(subject.as_bytes())
}

/// One result piece core delivers: `piece(FROM_CORE, 0, flags, bytes)`.
pub struct Piece<'i> {
    /// The exchange the piece is for (0 for the client side and most FROM_CORE results).
    pub exchange: u32,
    pub flags: u32,
    pub bytes: PieceBytes<'i>,
}

/// A piece's bytes, never copied to be delivered: the records encoded for it (the reply buffer itself, which wipes
/// on drop), an intent's own bytes, or bytes a host answered with, moved in.
pub enum PieceBytes<'i> {
    Records(Reply),
    Lent(&'i [u8]),
    Owned(Box<[u8]>),
}

impl PieceBytes<'_> {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Records(reply) => reply.as_bytes(),
            Self::Lent(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

/// One answer's result pieces, on the stack up to one of each kind (thirteen) and a few spares.
pub type Pieces<'i> = smallvec::SmallVec<[Piece<'i>; 16]>;

/// A piece of records for core's results, encoded into `reply` (created by the first record).
fn records_piece<'i>(flags: u32, reply: Option<Reply>) -> Option<Piece<'i>> {
    reply.map(|reply| Piece {
        exchange: 0,
        flags,
        bytes: PieceBytes::Records(reply),
    })
}

/// Resolves intents against a host for one request: `subject` is the verified principal's scope, if any.
fn signal_admitted(
    host: &dyn IntentHost,
    request: &super::request_admission::AdmittedRequest,
    flags: u32,
    key: &[u8],
    subject: Option<[u8; 32]>,
) {
    if !request.is_live() {
        return;
    }
    if request.registered_command().is_some() {
        if let Ok(authority) = crate::channels::authority::ChannelAuthority::new(request.clone()) {
            host.signal_command(&authority, key);
        }
    } else if flags & LK_CALLER == 0 {
        host.signal(key, None);
    } else if let Some(subject) = subject {
        host.signal(key, Some(subject));
    }
}

/// One I_ISSUE_FOR_RESOURCE outcome as it is recorded: never the credential text.
#[derive(Debug, Clone, Copy)]
pub struct IssueRecord<'a> {
    /// The resource (`<kind>:<value>`) the credential was asked for.
    pub resource: &'a str,
    /// The verified subject it was asked for (empty when there is none).
    pub principal: &'a str,
    /// `issued`, `denied` (core's own judgement) or `not_trusted` (a DATA unit's issue outside its rule).
    pub outcome: &'static str,
    /// Why, as a closed word.
    pub reason: &'static str,
}

/// The audit action of an I_ISSUE_FOR_RESOURCE outcome ([`record_issue`]).
const ISSUE_AUDIT_ACTION: &str = "credential.issue";
/// [`IssueRecord::outcome`]: core issued the credential.
const ISSUE_ISSUED: &str = "issued";
/// [`IssueRecord::outcome`]: core refused it on its own judgement (no verified caller holding its own
/// seat, the resource not granted, the ticket store refused).
const ISSUE_DENIED: &str = "denied";
/// [`IssueRecord::outcome`]: a DATA unit's issue outside its narrow rule
/// (`port_session::Once::data_issue`), answered with core's not-trusted refusal.
pub const ISSUE_NOT_TRUSTED: &str = "not_trusted";

/// Writes `issue`'s audit row to `audit` (action [`ISSUE_AUDIT_ACTION`], the resource, the outcome,
/// the subject) and counts it on `busbar_credential_issues_total` by outcome and reason: the
/// credential issued and every refusal, on every path. Never the credential text.
pub fn record_issue(audit: &dyn super::AuditSink, issue: &IssueRecord<'_>) {
    audit.record(
        ISSUE_AUDIT_ACTION,
        issue.resource,
        issue.outcome,
        issue.principal,
    );
    metrics::counter!(
        crate::snapshot::CREDENTIAL_ISSUES_TOTAL,
        "outcome" => issue.outcome,
        "reason" => issue.reason
    )
    .increment(1);
}

/// 2A-sec XD-REC259 c2, n1, n1b: a session's refused WORK_OPEN and the FORWARD core dropped on it. Only a dropped
/// FORWARD ends the session as an exhausted walk ([`Resolver::work_refused`]); a plane that answers the refusal
/// itself, stating no FORWARD, keeps its one response.
#[derive(Debug, Default)]
pub(crate) struct RefusedOpen {
    /// The refusal code core answered the session's WORK_OPEN with, set once ([`Resolver::works`]).
    code: std::sync::OnceLock<u32>,
    /// Set once a FORWARD is dropped on that refusal, beside the WORK_OPEN or stated after it (`Task::piece`).
    dropped: std::sync::OnceLock<()>,
}

impl RefusedOpen {
    /// Records the refusal and drops the `forward` beside it.
    fn refuse(&self, code: u32, forward: &mut Option<Forward>) {
        let _ = self.code.set(code);
        self.drop_on(forward);
    }

    /// Drops `forward` once the session's WORK_OPEN was refused, recording that a FORWARD was dropped on it.
    pub(super) fn drop_on(&self, forward: &mut Option<Forward>) {
        if self.code.get().is_some() && forward.take().is_some() {
            let _ = self.dropped.set(());
        }
    }
}

/// Resolves intents against the same admitted request throughout the session.
pub struct Resolver<'h> {
    host: &'h dyn IntentHost,
    credential: Option<super::port_credential::BoundCredential<'h>>,
    subject: Option<[u8; 32]>,
    channels: Option<&'h dyn ChannelHost>,
    principal: Option<Principal<'h>>,
    /// The governed key request admission admitted the principal as, when it was admitted as one: what ENTITLE
    /// judges a role-bound principal (which holds no registry key) by.
    admitted: Option<&'h Arc<busbar_contract::records::VirtualKey>>,
    /// The principal was admitted on a delegated `bbd_` token: its subject names the root key, whose
    /// stored row a recovery binding is captured from and restored as, so it opens no WORK.
    delegated: bool,
    /// The request holds its own seat at its plane instance's ticket desk ([`Self::with_own_seat`]):
    /// without it no credential is issued for it, whoever else of its subject is served.
    own_seat: bool,
    route: u32,
    pending: Option<&'h super::port_admission::Pending>,
    deadline: Option<Instant>,
    /// The principal is the anonymous one every caller of an open chain shares: its caller reference
    /// is the session's handle, never its subject.
    anonymous: bool,
    /// The anonymous caller's scope, from the session's HANDLE (the session's, so it outlives one answer).
    handle: std::sync::Mutex<Handle>,
    /// The session's books ([`Self::with_books`]): where its media rows (`media_session_opened`,
    /// `media_session_refused`) go, the audit chain its `media_session_closed` goes to. `None`: traced only.
    books: Option<&'h dyn super::port_serve::Books>,
    /// A recovery poll's polled work reference ([`Self::with_recovery`]): the session has no caller.
    polled: Option<&'h str>,
    /// R13-RUNBILL: the indices of the plane instance's declared fee units in its declared classes
    /// ([`Self::with_fee_units`]); empty (the default): none.
    fee_units: &'h [u32],
    /// The PUSH_TARGETs the pending admission's screen judged, by [`Intent::PushTargetJudged`] slot: each taken
    /// once, when admission writes it; dropped with the session when the request is refused first.
    judged: std::sync::Mutex<Vec<Option<crate::push::held::JudgedTarget>>>,
    /// GEMLEAK: the run this session's WORK_OPEN opened (its WK_REF text), set once when core answered it.
    opened_run: std::sync::OnceLock<Box<str>>,
    /// This session's refused WORK_OPEN and the FORWARD dropped on it ([`Self::works`], [`Task::piece`]): the end
    /// of its walk ([`Self::work_refused`]).
    refused_open: RefusedOpen,
    /// GEMLEAK: this session's walk dialled the far end ([`Self::reached`]): its create may be running there.
    reached: std::sync::atomic::AtomicBool,
}

/// What the session's HANDLE intents made of the anonymous caller's caller reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handle {
    /// No HANDLE yet: no caller scope.
    Unset,
    /// The scope [`handle_scope`] derived from the session's one handle.
    Bound([u8; 32]),
    /// The session stated two different handles: no caller scope for the rest of it.
    Conflicted,
}

/// The scope of the anonymous caller that presents `handle`: SHA-256 over a prefix no ID_SUBJECT text can
/// start with (0xFF is never a UTF-8 byte) and the handle, so it is never a verified subject's scope
/// ([`subject_scope`]) and depends on the handle alone: whoever presents the handle reaches its records,
/// and nobody else does.
#[must_use]
pub fn handle_scope(handle: &[u8]) -> [u8; 32] {
    const DOMAIN: &[u8] = b"\xffbusbar.anonymous-handle\x00";
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(handle);
    hasher.finalize()
}

/// The verified principal an intent runs as: its ID_SUBJECT text and the ID_* identity records it was admitted with.
#[derive(Clone, Copy)]
struct Principal<'h> {
    subject: &'h str,
    identity: &'h [u8],
}

impl<'h> Resolver<'h> {
    /// The plane instance's refused-FORWARD count and window, from the host the session is resolved against.
    #[must_use]
    pub fn walk_refusals(&self) -> Option<&'h super::port_session::WalkRefusals> {
        let host: &'h dyn IntentHost = self.host;
        host.walk_refusals()
    }

    #[must_use]
    pub fn new(host: &'h dyn IntentHost, subject: Option<[u8; 32]>) -> Self {
        Self {
            host,
            credential: None,
            subject,
            channels: None,
            principal: None,
            admitted: None,
            delegated: false,
            own_seat: false,
            route: 0,
            pending: None,
            deadline: None,
            anonymous: false,
            handle: std::sync::Mutex::new(Handle::Unset),
            books: None,
            polled: None,
            fee_units: &[],
            judged: std::sync::Mutex::new(Vec::new()),
            opened_run: std::sync::OnceLock::new(),
            refused_open: RefusedOpen::default(),
            reached: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The session is a recovery poll (`RQ_RECOVERY`) of the work reference `polled` (`PlaneIn::work`): it has
    /// no caller, so a RUN_USAGE it states is checked by instance alone ([`RunCaller::Recovery`]). `None` (the
    /// default): a caller's request.
    #[must_use]
    pub fn with_recovery(mut self, polled: Option<&'h str>) -> Self {
        self.polled = polled;
        self
    }

    /// R13-RUNBILL: the plane instance's declared fee units, by their indices in its declared classes
    /// ([`super::port::PortDriver::fee_units`], assembled once as its driver binds): the USAGE rows of those classes
    /// are the answering request's fee report, never a run's usage ([`route_run_usage`]).
    #[must_use]
    pub fn with_fee_units(mut self, fee_units: &'h [u32]) -> Self {
        self.fee_units = fee_units;
        self
    }

    /// The plane instance's declared fee units ([`Self::with_fee_units`]) and whether the session is a recovery
    /// poll ([`Self::with_recovery`]): what the session's task routes a RUN_USAGE answer's rows by.
    pub(super) fn run_fees(&self) -> (&'h [u32], bool) {
        (self.fee_units, self.polled.is_some())
    }

    pub(super) fn with_credential(
        mut self,
        data: Option<&'h crate::auth::native_data::NativeDataPending>,
        port: &'h dyn busbar_ports::plane::PlanePort,
    ) -> Self {
        self.credential = data.map(|data| super::port_credential::BoundCredential { data, port });
        self
    }

    /// The request's caller scope: SHA-256 of its ID_SUBJECT for a verified principal; for the anonymous
    /// caller, the scope of the handle its session stated ([`handle_scope`]), if it stated one.
    #[must_use]
    pub fn subject(&self) -> Option<[u8; 32]> {
        if !self.anonymous {
            return self.subject;
        }
        match *self
            .handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Handle::Bound(scope) => Some(scope),
            Handle::Unset | Handle::Conflicted => None,
        }
    }

    /// A HANDLE of the session: for the anonymous caller the first one binds its scope, the same one
    /// again keeps it, and a different one leaves the session with no caller scope (logged). For a
    /// verified caller it changes nothing.
    fn bind_handle(&self, handle: &[u8]) {
        if !self.anonymous {
            return;
        }
        let scope = handle_scope(handle);
        let mut bound = self
            .handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *bound = match *bound {
            Handle::Unset => Handle::Bound(scope),
            Handle::Bound(held) if held == scope => Handle::Bound(held),
            Handle::Bound(_) | Handle::Conflicted => {
                tracing::warn!(
                    audit = "caller_handle_conflict",
                    route = self.route,
                    "an anonymous session stated a second handle: it keeps no caller scope"
                );
                Handle::Conflicted
            }
        };
    }

    /// The mounted route the request arrived on (RENDEZVOUS picks the route's media listener).
    #[must_use]
    pub fn with_route(mut self, route: u32) -> Self {
        self.route = route;
        self
    }

    /// The session's books: its media rows are written there (`Books::audit`), on the same audit chain as the
    /// media session's end.
    #[must_use]
    pub fn with_books(mut self, books: &'h dyn super::port_serve::Books) -> Self {
        self.books = Some(books);
        self
    }

    /// One media row (`crate::media::unit`: opened or refused) on the session's books, and in the trace.
    /// Written to the audit chain at once (`Books::audit_now`), never kept back until the unit retires:
    /// a held session outlives its request, and the operator reads its open while it lasts.
    #[cold]
    fn media_audit(&self, verdict: u32, action: &'static str, resource: String) {
        tracing::info!(audit = action, route = self.route, resource = %resource, "a media session row");
        if let Some(books) = self.books {
            books.audit_now(&super::port_money::AuditRow {
                verdict,
                action: action.into(),
                resource: resource.into(),
            });
        }
    }

    /// `media_session_refused` for `why` (static) on this request's route.
    fn media_refused(&self, why: &'static str) {
        self.media_audit(
            busbar_plugin_sdk::plane::AUDIT_REJECTED,
            crate::media::unit::MEDIA_SESSION_REFUSED,
            crate::media::unit::refused_resource(self.route, why),
        );
    }

    /// `media_session_opened` for the session held under `exchange` on this request's route.
    fn media_opened(&self, exchange: u32) {
        self.media_audit(
            busbar_plugin_sdk::plane::AUDIT_APPLIED,
            crate::media::unit::MEDIA_SESSION_OPENED,
            crate::media::unit::opened_resource(self.route, exchange),
        );
    }

    /// The mounted route the request arrived on ([`Self::with_route`]): the route a media unit is audited on.
    #[must_use]
    pub fn route(&self) -> u32 {
        self.route
    }

    /// D-ANON-MINT-NO-DIAL: whether this session's caller may cause a media session, an accept or a dial
    /// (`crate::media::unit::caller_may_reach_carrier`): a verified principal that is not the anonymous one.
    /// Asked before any carrier is reached; `false` = the carrier is never called.
    #[must_use]
    pub fn media_caller(&self) -> bool {
        crate::media::unit::caller_may_reach_carrier(self.principal.is_some(), self.anonymous)
    }

    pub fn with_admission(mut self, pending: Option<&'h super::port_admission::Pending>) -> Self {
        self.pending = pending;
        self
    }

    /// The request's verified principal: its ID_SUBJECT text and the identity records it was admitted with. It sets
    /// the subject scope as [`subject_scope`] does, and is what ENTITLE and I_ISSUE_FOR_RESOURCE run as; without
    /// one they are refused here and the host is never asked.
    ///
    /// The anonymous principal (`native_chain::ANONYMOUS`) is the one subject every caller of an open chain
    /// shares, so its subject is no caller reference. Its grants are its binding's (`role_bindings.anonymous`),
    /// so ENTITLE runs as it, exactly as on every plane (I_ISSUE_FOR_RESOURCE refuses it). Its caller scope is
    /// the session's handle (a HANDLE intent, [`handle_scope`]): a record one anonymous caller made is reached
    /// only by presenting that handle, and without one every caller-scoped intent is refused (one anonymous
    /// caller never reads another's records). WORK, which binds to the subject itself (a durable work row),
    /// stays refused for it. Matched by subject text, fail-closed.
    #[must_use]
    pub fn with_principal(mut self, subject: &'h str, identity: &'h [u8]) -> Self {
        self.principal = Some(Principal { subject, identity });
        if subject == crate::auth::native_chain::ANONYMOUS {
            self.subject = None;
            self.anonymous = true;
            return self;
        }
        self.subject = Some(subject_scope(subject));
        self
    }

    /// The request's own deadline: a LOOKUP's wait ends at it when it comes before the host's own ceiling
    /// ([`IntentHost::lookup_within`]). `None`: the host's ceiling alone.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Option<Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    /// The governed key request admission admitted the request's principal as (`None`: not admitted as a key).
    /// ENTITLE answers from it as it stands now ([`IntentHost::entitle_admitted`]).
    #[must_use]
    pub fn with_admitted_key(
        mut self,
        admitted: Option<&'h Arc<busbar_contract::records::VirtualKey>>,
    ) -> Self {
        self.admitted = admitted;
        self
    }

    /// Whether request admission admitted the principal on a delegated `bbd_` token: a WORK_OPEN it
    /// asks for is refused before the host hears of it (no recovery binding is captured for it).
    #[must_use]
    pub fn with_delegated(mut self, delegated: bool) -> Self {
        self.delegated = delegated;
        self
    }

    /// Whether the request holds its own seat at its plane instance's ticket desk
    /// (`DataAuthorization::issues_as_itself`, `NativeDataPending::issues_as_itself`): its identity is one
    /// its route's chain verified, not anonymous, not admitted on a ticket, not delegated. An
    /// I_ISSUE_FOR_RESOURCE is issued only for a request that does: the desk's seat is keyed by
    /// subject, so a request a ticket admitted would otherwise be issued one whenever another request
    /// of its subject is served (a ticket would mint the next one). Default: it does not.
    #[must_use]
    pub fn with_own_seat(mut self, seated: bool) -> Self {
        self.own_seat = seated;
        self
    }

    /// CHANNEL intents attach through `channels`; without it every CHANNEL is a `P_ERROR`.
    #[must_use]
    pub fn with_channels(mut self, channels: &'h dyn ChannelHost) -> Self {
        self.channels = Some(channels);
        self
    }

    /// The scope a flag word selects, or `None` when it asks for the caller's scope and there is no subject: the
    /// intent is then refused by core, the host never asked, and the refusal is logged for the audit trail.
    fn scope(&self, caller_bound: bool) -> Option<Scope> {
        if !caller_bound {
            return Some(Scope::default());
        }
        let scope = self.subject().map(|s| Scope { subject: Some(s) });
        if scope.is_none() {
            tracing::warn!(
                audit = "caller_scope_refused",
                route = self.route,
                "a caller-scoped intent was refused: the request has no caller reference"
            );
        }
        scope
    }

    /// Who states a RUN_USAGE (ruling (d)): a recovery poll (no caller), or the request's verified principal,
    /// as WORK binds to it. `Err` names why core refuses the statement itself, before the host is asked (no
    /// lookup): no verified principal, the anonymous one (its subject is every open-chain caller's), or a
    /// delegate (its subject names the root key, as for WORK_OPEN).
    /// The payer of a run this request opens (RUN-ONCE-WIRE ruling (b)): decided at create from the request's
    /// admitted money ([`super::request_admission::AdmittedRequest::run_payer`]). `None`: the request was not
    /// admitted as a governed, charged unit.
    fn run_payer(&self) -> Option<RunBinding> {
        self.pending?.admitted()?.request.run_payer()
    }

    /// GEMLEAK: this session's walk is dialling the far end (an attempt past the plane's decline): a run it
    /// opened may be running there, so it is never closed unsent.
    pub(super) fn reached(&self) {
        self.reached
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// 2A-sec ruling XD-REC259 c2, n1, n1b: the end of a FORWARD core dropped at a WORK_OPEN it refused, beside it or
    /// before it (core decides, never the plane's decline): no member is dialled, the walk ends unsent on the work's
    /// refusal code.
    pub(super) fn work_refused(&self) -> Option<u32> {
        self.refused_open.dropped.get()?;
        self.refused_open.code.get().copied()
    }

    /// 2A-sec XD-REC259 n1: where this session's refused WORK_OPEN is recorded, lent to its task, which drops a
    /// deferred FORWARD stated after it (`Task::piece`).
    pub(super) fn refused_open(&self) -> &RefusedOpen {
        &self.refused_open
    }

    /// GEMLEAK, decided ONCE at the session's end: `unserved` = every end but a served one (the walk exhausted,
    /// or core ended the session: NotDriven, Cut, Violation, a plane failure). A run this session's
    /// WORK_OPEN opened, when the session was not served AND never dialled the far end, is closed unread
    /// (`UnreadReason::Unsent`): one push to the run inbox ([`IntentHost::run_unsent`]), no store call.
    /// A served walk never closes a run.
    pub(super) fn walk_ended(&self, unserved: bool) {
        let unsent = unserved && !self.reached.load(std::sync::atomic::Ordering::Relaxed);
        if let Some(run) = self.opened_run.get().filter(|_| unsent) {
            self.host.run_unsent(run);
        }
    }

    fn run_caller(&self) -> Result<RunCaller<'h>, &'static str> {
        if let Some(polled) = self.polled {
            return Ok(RunCaller::Recovery { polled });
        }
        let Some(principal) = self.principal else {
            return Err("no_principal");
        };
        if self.anonymous || self.subject.is_none() {
            return Err("anonymous");
        }
        if self.delegated {
            return Err("delegated");
        }
        Ok(RunCaller::Principal(principal.identity))
    }

    /// One RUN_USAGE statement was not taken, whatever the cause (J1b: one outcome, no tail, no settle, nothing
    /// written): counted on the instance, and reported as BUSBAR-7117 at most once per window with the repeats held.
    /// The line names the instance, the route and the counts; never the run text, nor the cause. A host that keeps
    /// no count (`IntentHost::run_refusals` None) reports nothing.
    fn run_statement_refused(&self) {
        let Some(refusals) = self.host.run_refusals() else {
            return;
        };
        if let Some(repeats) = refusals.refused(crate::store::now_ms()) {
            crate::diagnostics::diag_warn!(
                crate::diagnostics::RUN_STATEMENT_REFUSED,
                audit = "run_usage_refused",
                instance = refusals.instance(),
                route = self.route,
                repeats,
                refused = refusals.count(),
                "a plane's final-usage statement for a run was refused: nothing is billed for it (reported once a minute, with its count)"
            );
        }
    }

    /// The verified caller a PUSH_TARGET runs as: the principal's subject and the governed key its request was
    /// admitted as (its standing is re-checked by it at every delivery). None for the anonymous caller, a
    /// request with no principal, or one admitted as no key: core refuses the SET (DATA-PUSH-HELD-TARGET).
    fn push_setter(&self) -> Option<crate::push::held::Setter<'h>> {
        if self.anonymous {
            return None;
        }
        let principal = self.principal?;
        let key: &'h Arc<busbar_contract::records::VirtualKey> = self.admitted?;
        Some(crate::push::held::Setter {
            subject: principal.subject,
            key_id: key.id.as_str(),
        })
    }

    /// A pending admission's screen judges the PUSH_TARGETs of one answer (2A-sec ruling (c), 25 Nov 02:30): each
    /// is judged now as the verified setter ([`IntentHost::judge_push_target`]) and answered now, in intent order,
    /// into the P_PUSH records returned; nothing is written. Each is replaced in `intents` by its held write
    /// ([`Intent::PushTargetJudged`]): a judged target's, made only at admission ([`Self::write_judged`]), or a
    /// refused one's, which writes nothing.
    pub(super) async fn judge_push_targets(
        &self,
        intents: &mut [Intent],
        lent: &Lent,
    ) -> Option<Reply> {
        let mut pushed: Option<Reply> = None;
        for intent in intents.iter_mut() {
            let Intent::PushTarget {
                check,
                flags,
                ttl_s,
                recs,
            } = *intent
            else {
                continue;
            };
            let judged = self
                .host
                .judge_push_target(self.push_setter(), flags, ttl_s, lent.bytes(recs))
                .await;
            let (status, reference) = match &judged {
                Ok(judged) => (0, judged.reference().unwrap_or("")),
                Err(status) => (*status, ""),
            };
            let put = encode_push_answers(
                pushed.get_or_insert_with(Reply::new),
                &[(PLANE_PUSH_TARGET, check, status, reference)],
            );
            debug_assert!(put.is_ok(), "PUSH_TARGET answers fit a Reply");
            let slot = judged.ok().map(|judged| {
                let mut kept = self
                    .judged
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let slot = u32::try_from(kept.len()).unwrap_or(u32::MAX);
                kept.push(Some(judged));
                slot
            });
            *intent = Intent::PushTargetJudged { slot };
        }
        pushed
    }

    /// Writes the PUSH_TARGET the screen judged in `slot`, at admission, with the request's other held writes
    /// ([`IntentHost::write_push_target`]). Err = the generic REFUSED code it could not be written with (a slot
    /// is written once: a second ask is `R_INVALID`).
    pub(super) async fn write_judged(&self, slot: u32) -> Result<(), u32> {
        let slot = usize::try_from(slot).unwrap_or(usize::MAX);
        let judged = self
            .judged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(slot)
            .and_then(Option::take);
        match judged {
            Some(judged) => self.host.write_push_target(judged).await,
            None => Err(R_INVALID),
        }
    }

    /// Applies `intents` in answer order and returns the pieces to deliver, in the IF order. `reads` is the
    /// task's read buffer: what a LOOKUP, a TRUST_STATE or a TRUST_VERIFY reads from the host lies there until
    /// it is encoded. With the pieces: whether every STORE, DELETE and COMMIT of `intents` was applied (a
    /// COMMIT that answered a conflict was not), which the answer's EMITs wait on (`EmitQueue::after_writes`).
    pub async fn resolve<'i>(
        &self,
        intents: &[Intent],
        lent: &'i Lent,
        held: &mut Channels,
        reads: &mut Reads,
    ) -> (Pieces<'i>, bool) {
        self.resolve_answered(intents, lent, held, reads, None, &mut None)
            .await
    }

    /// [`Self::resolve`], its P_PUSH piece opened by `pushed`: the PUSH_TARGETs a pending admission's screen
    /// judged in the same answer ([`Self::judge_push_targets`]), delivered in the IF order with its reads.
    /// `forward`: the FORWARD of the answer `intents` came in, dropped by a WORK_OPEN core refuses ([`Self::works`]).
    pub(super) async fn resolve_answered<'i>(
        &self,
        intents: &[Intent],
        lent: &'i Lent,
        held: &mut Channels,
        reads: &mut Reads,
        mut pushed: Option<Reply>,
        forward: &mut Option<Forward>,
    ) -> (Pieces<'i>, bool) {
        // STORE, DELETE, COMMIT, PUSH and SIGNAL first, in answer order; LOOKUP and WORK read what they wrote.
        // A failed write's key is the first kind of piece, so it is delivered from here as it fails.
        let mut pieces = Pieces::new();
        // Every STORE, DELETE and COMMIT applied so far.
        let mut written = true;
        let mut committed: Option<Reply> = None;
        // P_PUSH: the PUSH_TARGET and held PUSH answers, in intent order (DATA-PUSH-HELD-TARGET), after those
        // the screen judged (`pushed`).
        let mut channel_pieces: smallvec::SmallVec<[Piece<'i>; 4]> = smallvec::SmallVec::new();
        let mut rendezvous_pieces: smallvec::SmallVec<[Piece<'i>; 4]> = smallvec::SmallVec::new();
        // HANDLE before everything else: it decides the anonymous caller's scope for every intent here.
        for intent in intents {
            if let Intent::Handle { handle } = intent {
                self.bind_handle(lent.bytes(*handle));
            }
        }
        for intent in intents {
            match intent {
                Intent::Store {
                    flags,
                    ttl_s,
                    key,
                    value,
                } => {
                    let (key, value) = (lent.bytes(*key), lent.bytes(*value));
                    let done = match self.scope(flags & LK_CALLER != 0) {
                        Some(scope) => self.host.store(scope, *flags, *ttl_s, key, value).await,
                        None => Err(RecordsDenied::Invalid),
                    };
                    if done.is_err() {
                        pieces.push(store_failed(key));
                        written = false;
                    }
                }
                Intent::Delete { flags, key } => {
                    let key = lent.bytes(*key);
                    let done = match self.scope(flags & LK_CALLER != 0) {
                        Some(scope) => self.host.delete(scope, key).await,
                        None => Err(RecordsDenied::Invalid),
                    };
                    if done.is_err() {
                        pieces.push(store_failed(key));
                        written = false;
                    }
                }
                Intent::Commit { check, ops } => {
                    let answer = self.commit(*check, lent.bytes(*ops)).await;
                    written &= answer.1 == commit::APPLIED;
                    // A Reply refuses only past its cap; a commit answer is a few words.
                    let put = encode_committed(committed.get_or_insert_with(Reply::new), &[answer]);
                    debug_assert!(put.is_ok(), "COMMITTED answers fit a Reply");
                }
                Intent::Push { ttl_s, recs } => {
                    if let Err(denied) = self.host.push(*ttl_s, lent.bytes(*recs)).await {
                        tracing::warn!(?denied, "a plane push was not queued");
                    }
                }
                Intent::PushTarget {
                    check,
                    flags,
                    ttl_s,
                    recs,
                } => {
                    let answer = self
                        .host
                        .push_target(self.push_setter(), *flags, *ttl_s, lent.bytes(*recs))
                        .await;
                    let (status, reference) = match &answer {
                        Ok(reference) => (0, reference.as_deref().unwrap_or("")),
                        Err(status) => (*status, ""),
                    };
                    let put = encode_push_answers(
                        pushed.get_or_insert_with(Reply::new),
                        &[(PLANE_PUSH_TARGET, *check, status, reference)],
                    );
                    debug_assert!(put.is_ok(), "PUSH_TARGET answers fit a Reply");
                }
                Intent::PushHeld { recs } => {
                    let status = match self.host.push_held(lent.bytes(*recs)) {
                        Ok(()) => 0,
                        Err(status) => status,
                    };
                    let put = encode_push_answers(
                        pushed.get_or_insert_with(Reply::new),
                        &[(PLANE_PUSH, 0, status, "")],
                    );
                    debug_assert!(put.is_ok(), "held PUSH answers fit a Reply");
                }
                Intent::Signal { flags, key } => {
                    let key = lent.bytes(*key);
                    if let Some(pending) = self.pending {
                        if let Some(admitted) = pending.admitted() {
                            signal_admitted(
                                self.host,
                                &admitted.request,
                                *flags,
                                key,
                                self.subject(),
                            );
                        }
                    } else if flags & LK_CALLER == 0 {
                        self.host.signal(key, None);
                    } else if let Some(subject) = self.subject() {
                        self.host.signal(key, Some(subject));
                    }
                }
                Intent::Channel {
                    exchange,
                    carrier,
                    flags,
                    framing,
                    key,
                    head,
                } => {
                    let attach = ChannelAttach {
                        exchange: *exchange,
                        carrier: *carrier,
                        flags: *flags,
                        framing: *framing,
                        key: lent.text(*key),
                        subject: self.subject(),
                        principal: self.principal.filter(|_| !self.anonymous).map(|p| p.subject),
                        head: lent.bytes(*head),
                    };
                    if flags & busbar_plugin_sdk::plane::CH_WATCH != 0 {
                        // A hold never blocks the session (H4): its holder is kept under the exchange at once and
                        // the held pump polls its open beside signals and timers; its CH_ATTACH or P_ERROR comes
                        // later as that exchange's piece.
                        let pending = self
                            .channels
                            .ok_or(RecordsDenied::Unavailable)
                            .and_then(|host| host.hold(&attach));
                        match pending {
                            Ok(pending) if held.len() < 64 && !held.contains_key(exchange) => {
                                held.insert(*exchange, pending);
                            }
                            _ => channel_pieces.push(channel_ready_refused(
                                *exchange,
                                &RecordsDenied::Unavailable,
                            )),
                        }
                    } else {
                        channel_pieces.push(self.channel(held, &attach).await);
                    }
                }
                Intent::ChReady { exchange, tail } => {
                    if let Some(channel) = held.get_mut(exchange) {
                        if let Err(denied) = channel.ready(lent.bytes(*tail)) {
                            // The tail was not kept, so no later attacher of this generation would ever see
                            // one: answer the exchange with the refusal and drop the channel, which detaches
                            // it and hands the greet to the next attacher (IF §8.6).
                            tracing::warn!(?denied, exchange, "a channel ready tail was not kept");
                            held.remove(exchange);
                            channel_pieces.push(channel_ready_refused(*exchange, &denied));
                        }
                    }
                }
                Intent::Rendezvous {
                    exchange,
                    flags,
                    description,
                } => rendezvous_pieces.extend(
                    self.rendezvous(
                        held,
                        *exchange,
                        *flags,
                        lent.text(*description),
                        &mut reads.remote_refused,
                    )
                    .await,
                ),
                Intent::Sight {
                    party,
                    catalog,
                    items,
                } => {
                    let party = lent.text(*party);
                    let mut seen: smallvec::SmallVec<[(&str, [u8; 32]); 16]> =
                        smallvec::SmallVec::new();
                    seen.extend(sighted_items(lent, *items));
                    if let Err(denied) = self.host.sight(party, *catalog, &seen).await {
                        tracing::warn!(?denied, party, "a plane sighting was not recorded");
                    }
                }
                Intent::RunUsage {
                    run,
                    evidence,
                    rows,
                } => {
                    // Fire and record: the stating answer never waits on the run's tail, and gets no piece.
                    // J1b: every miss is ONE outcome (this arm's refusal of a caller that states no run, and the
                    // host's refusal of a run that is not the caller's): counted on the instance, one line per
                    // window, BUSBAR-7117. Nothing here names why, nor the run text.
                    let Ok(caller) = self.run_caller() else {
                        self.run_statement_refused();
                        continue;
                    };
                    let statement = RunStatement {
                        run: lent.text(*run),
                        evidence: *evidence,
                        rows,
                        caller,
                    };
                    if self.host.run_usage(&statement).await == RunStated::Refused {
                        self.run_statement_refused();
                    }
                }
                Intent::Lookup { .. }
                | Intent::Trust { .. }
                | Intent::TrustVerify { .. }
                | Intent::Work { .. }
                | Intent::Entitle { .. }
                | Intent::Judge { .. }
                | Intent::Credential { .. }
                | Intent::MemberSetHealth { .. }
                | Intent::Issue { .. }
                | Intent::Handle { .. }
                // Answered at the screen, and written by the session's stage before its answer is resolved
                // (`Task::resolve_stage`, which ends the request when it cannot be): nothing here.
                | Intent::PushTargetJudged { .. } => {}
            }
        }
        let kinds = [
            records_piece(
                P_LOOKUP,
                self.lookups(intents, lent, &mut reads.looked).await,
            ),
            records_piece(P_COMMITTED, committed),
            records_piece(P_PUSH, pushed),
            records_piece(P_WORK, self.works(intents, lent, forward).await),
            records_piece(P_ENTITLE, self.entitles(intents, lent)),
            records_piece(P_JUDGED, self.judges(intents, lent).await),
            records_piece(P_SET, self.set_health_answers(intents, lent)),
            records_piece(
                busbar_plugin_sdk::plane::P_CREDENTIAL,
                super::port_credential::answers(self.credential.as_ref(), intents, lent).await,
            ),
            records_piece(
                P_TRUST,
                self.trusts(intents, lent, &mut reads.trust_items, &mut reads.named),
            ),
            records_piece(P_ISSUED, self.issues(intents, lent).await),
        ];
        pieces.extend(kinds.into_iter().flatten());
        pieces.extend(channel_pieces);
        pieces.extend(rendezvous_pieces);
        (pieces, written)
    }

    /// One CHANNEL: the attachment as P_CHANNEL, or the P_ERROR the exchange ends with.
    async fn channel<'i>(&self, held: &mut Channels, attach: &ChannelAttach<'_>) -> Piece<'i> {
        let attached = match self.channels {
            Some(host) => host.attach(attach).await,
            None => Err(RecordsDenied::Unavailable),
        };
        let mut reply = Reply::new();
        match attached {
            Ok(a) => {
                held.insert(attach.exchange, a.held);
                let put =
                    encode_chan_attach(&mut reply, a.generation, a.slot, a.greet, &a.ready_tail);
                debug_assert!(put.is_ok(), "a CH_ATTACH fits a Reply");
                Piece {
                    exchange: attach.exchange,
                    flags: P_CHANNEL,
                    bytes: PieceBytes::Records(reply),
                }
            }
            Err(denied) => {
                tracing::warn!(
                    ?denied,
                    exchange = attach.exchange,
                    "a plane channel did not attach"
                );
                let put =
                    encode_refusal(&mut reply, 502, F_UNAVAILABLE, "the channel is unavailable");
                debug_assert!(put.is_ok(), "a REFUSAL fits a Reply");
                Piece {
                    exchange: attach.exchange,
                    flags: P_ERROR,
                    bytes: PieceBytes::Records(reply),
                }
            }
        }
    }

    /// One COMMIT: (check, outcome, failed, status).
    async fn commit(&self, check: u32, raw: &[u8]) -> (u32, u32, u32, u32) {
        let refused = |status| (check, 0, 0, status);
        // At most `commit::MAX_OPS`; the common commit is a few ops, held on the stack.
        let mut ops: smallvec::SmallVec<[CommitOp<'_>; 16]> = smallvec::SmallVec::new();
        let mut caller_bound = false;
        // The ops are read by the sdk (`read_commit_ops`); core keeps the scope and the commit.
        let read = busbar_plugin_sdk::host_side::codec::plane::walk::read_commit_ops(
            raw,
            MAX_KEY,
            &mut |op| {
                use busbar_plugin_sdk::host_side::codec::plane::walk::CommitOpRead as R;
                ops.push(match op {
                    R::Absent { key, caller } => {
                        caller_bound |= caller;
                        CommitOp::Absent { key, caller }
                    }
                    R::Present { key, caller } => {
                        caller_bound |= caller;
                        CommitOp::Present { key, caller }
                    }
                    R::Equals { key, value, caller } => {
                        caller_bound |= caller;
                        CommitOp::Equals { key, value, caller }
                    }
                    R::Put {
                        key,
                        value,
                        ttl_s,
                        caller,
                    } => {
                        caller_bound |= caller;
                        CommitOp::Put {
                            key,
                            value,
                            ttl_s,
                            caller,
                        }
                    }
                    R::Del { key, caller } => {
                        caller_bound |= caller;
                        CommitOp::Del { key, caller }
                    }
                });
            },
        );
        if read.is_err() {
            return refused(R_INVALID);
        }
        if ops.is_empty() || ops.len() > commit::MAX_OPS as usize {
            return refused(R_INVALID);
        }
        let Some(scope) = self.scope(caller_bound) else {
            return refused(R_DENIED);
        };
        match self.host.commit(scope, &ops).await {
            Ok(CommitOutcome::Applied) => (check, commit::APPLIED, 0, 0),
            Ok(CommitOutcome::Conflict { failed }) => (check, commit::CONFLICT, failed, 0),
            Err(denied) => refused(denied_status(&denied)),
        }
    }

    /// The LOOKUP_HIT* (and CHAIN_STATE) of every LOOKUP of the answer, by index; `None` when it has none. Each
    /// record is encoded as its hit is read (the encoders write one record per element, in order). Each LOOKUP
    /// is read whole into `looked` (the task's read buffer) first: a read that fails part way is a miss, with
    /// none of its hits.
    async fn lookups(&self, intents: &[Intent], lent: &Lent, looked: &mut Looked) -> Option<Reply> {
        let mut reply: Option<Reply> = None;
        let mut index = 0u32;
        for intent in intents {
            let Intent::Lookup { flags, limit, key } = intent else {
                continue;
            };
            let reply = reply.get_or_insert_with(Reply::new);
            let at = index;
            index += 1;
            looked.clear();
            if let Some(scope) = self.scope(flags & LK_CALLER != 0) {
                let key = lent.bytes(*key);
                let read = match self.deadline {
                    Some(deadline) => self
                        .host
                        .lookup_within(deadline, scope, *flags, *limit, key, looked),
                    None => self.host.lookup(scope, *flags, *limit, key, looked),
                };
                if let Err(denied) = read.await {
                    tracing::warn!(?denied, "a plane lookup was refused; it reads as a miss");
                    looked.clear();
                }
            }
            for (key, value) in looked.hits().take(*limit as usize) {
                // The reply refuses only past its cap; the host bounds a hit by MAX_VALUE.
                let put = encode_lookup_hits(reply, &[(at, key, value)]);
                debug_assert!(put.is_ok(), "LOOKUP_HITs fit a Reply");
            }
            if let (Some((len, broken_at)), true) = (looked.chain, flags & LK_CHAIN != 0) {
                let put = encode_chain_state(reply, at, len, broken_at);
                debug_assert!(put.is_ok(), "a CHAIN_STATE fits a Reply");
            }
        }
        reply
    }

    /// The ENTITLE_ANS of every ENTITLE of the answer, in intent order; `None` when it has none. Without a
    /// verified principal there is no grant set to ask: not granted, and the host is not asked.
    fn entitles(&self, intents: &[Intent], lent: &Lent) -> Option<Reply> {
        let mut reply: Option<Reply> = None;
        for intent in intents {
            let Intent::Entitle { check, grant } = intent else {
                continue;
            };
            let granted = self.principal.is_some_and(|p| {
                self.host
                    .entitle_admitted(p.identity, self.admitted, lent.text(*grant))
            });
            let put =
                encode_entitle_answers(reply.get_or_insert_with(Reply::new), &[(*check, granted)]);
            debug_assert!(put.is_ok(), "ENTITLE_ANS records fit a Reply");
        }
        reply
    }

    /// The JUDGE_ANS of every JUDGE of the answer, in intent order; `None` when it has none.
    async fn judges(&self, intents: &[Intent], lent: &Lent) -> Option<Reply> {
        let mut reply: Option<Reply> = None;
        for intent in intents {
            let Intent::Judge {
                check,
                class,
                flags,
                dest,
            } = intent
            else {
                continue;
            };
            let verdict = self.host.judge(lent.text(*dest), *class, *flags).await;
            let put = encode_judged(reply.get_or_insert_with(Reply::new), &[(*check, verdict)]);
            debug_assert!(put.is_ok(), "JUDGE_ANS records fit a Reply");
        }
        reply
    }

    /// The set-health answer of every set-health intent of the answer, in intent order; `None` when it has none.
    fn set_health_answers(&self, intents: &[Intent], lent: &Lent) -> Option<Reply> {
        let mut reply: Option<Reply> = None;
        for intent in intents {
            let Intent::MemberSetHealth { check, set } = intent else {
                continue;
            };
            let answer = match self.host.set_health(self.route, lent.text(*set)) {
                Ok(h) => MemberSetAnswer {
                    check: *check,
                    status: 0,
                    usable: h.usable,
                    inflight: h.inflight,
                    trip_count: h.trip_count,
                },
                Err(status) => MemberSetAnswer {
                    check: *check,
                    status,
                    ..MemberSetAnswer::default()
                },
            };
            let put = encode_set_answers(reply.get_or_insert_with(Reply::new), &[answer]);
            debug_assert!(put.is_ok(), "set-health answer records fit a Reply");
        }
        reply
    }

    /// One RENDEZVOUS: RV_ACCEPT answers P_RENDEZVOUS (the local description, the bridge now held under
    /// `exchange`) or P_RV_FAILED; RV_REMOTE goes to the bridge held there and answers only a failure.
    async fn rendezvous<'i>(
        &self,
        held: &mut Channels,
        exchange: u32,
        flags: u32,
        description: &str,
        refused: &mut bool,
    ) -> Option<Piece<'i>> {
        match flags {
            // Defence in depth: the route must hold a declaration, whatever the session gate let through.
            RV_ACCEPT if self.host.route_media(self.route).is_none() => {
                self.media_refused("the route holds no media declaration");
                Some(rv_failed(exchange, &RecordsDenied::Unavailable, None))
            }
            // D-ANON-MINT-NO-DIAL: a caller that is not a verified principal (the anonymous one, or none) never
            // reaches a carrier: its offer is refused here and nothing is accepted or held.
            RV_ACCEPT if !self.media_caller() => {
                self.media_refused("the caller is not a verified principal");
                Some(media_caller_refused(exchange))
            }
            RV_ACCEPT => match self.host.rendezvous_accept(self.route, description).await {
                Ok((local, bridge)) => {
                    self.media_opened(exchange);
                    held.insert(exchange, bridge);
                    Some(Piece {
                        exchange,
                        flags: P_RENDEZVOUS,
                        bytes: PieceBytes::Owned(local.into_boxed_bytes()),
                    })
                }
                Err(denied) => Some(rv_failed(exchange, &denied, None)),
            },
            RV_REMOTE => match held.get_mut(&exchange) {
                Some(bridge) => match bridge.remote(description).await {
                    Ok(()) => None,
                    Err(denied) => {
                        // A leg that had ended answers `Unavailable`: it refused nothing.
                        *refused |=
                            matches!(denied, RecordsDenied::Invalid | RecordsDenied::TooLarge);
                        Some(rv_failed(exchange, &denied, bridge.refusal()))
                    }
                },
                None => Some(rv_failed(exchange, &RecordsDenied::Invalid, None)),
            },
            _ => Some(rv_failed(exchange, &RecordsDenied::Invalid, None)),
        }
    }

    /// The datagram leg of upstream exchange `exchange` (opened on CARRIER_DATAGRAM, §12.13 round 27), its PAIR*
    /// (`pairs`) the opening: `piece(FROM_CORE, exchange, P_RENDEZVOUS)` with the local offer, the dialled
    /// bridge now held under `exchange` (a leg held there before is let go), or P_RV_FAILED in core's fixed
    /// text, nothing dialled. Runs only where an exchange is sent: after the unit's admission.
    pub async fn dial<'i>(
        &self,
        held: &mut Channels,
        exchange: u32,
        pairs: &[(Vec<u8>, Vec<u8>)],
    ) -> Piece<'i> {
        match self.dial_leg(held, exchange, pairs).await {
            Ok((offer, bridge)) => {
                self.media_opened(exchange);
                held.insert(exchange, bridge);
                Piece {
                    exchange,
                    flags: P_RENDEZVOUS,
                    bytes: PieceBytes::Owned(offer.into_boxed_bytes()),
                }
            }
            Err(denied) => {
                tracing::warn!(
                    route = self.route,
                    exchange,
                    ?denied,
                    "a datagram leg was not dialled"
                );
                self.media_refused("the datagram leg was not dialled");
                rv_failed(exchange, &denied, None)
            }
        }
    }

    /// [`Self::dial`]'s checks, in order, then the dial: the opening resolves (`mirror` alone, or lines), the
    /// route declares this leg (row k1's `recheck_media_dial`: D_ROUTE_MEDIA, MS_MIRROR_ONLY refuses lines); a
    /// `mirror` names another exchange of this session holding an accepted media bridge, whose caller lines
    /// have settled into a non-empty opening. Only then the media service is asked.
    async fn dial_leg(
        &self,
        held: &mut Channels,
        exchange: u32,
        pairs: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<RendezvousAnswer, RecordsDenied> {
        let mut named: smallvec::SmallVec<[(&str, &[u8]); 4]> = smallvec::SmallVec::new();
        for (name, value) in pairs {
            let name = core::str::from_utf8(name).map_err(|_| RecordsDenied::Invalid)?;
            named.push((name, value.as_slice()));
        }
        let stated = crate::media::resolve(named)?;
        // Row k1's re-check (D_ROUTE_MEDIA, MS_MIRROR_ONLY, no anonymous dial), before anything is opened: the
        // route itself must declare this leg, whatever the session gate let through.
        self.recheck_media_dial(&stated)?;
        let opening = match stated {
            crate::media::DialOpening::Mirror(of) => {
                let of = u32::try_from(of).map_err(|_| RecordsDenied::Invalid)?;
                if of == exchange {
                    return Err(RecordsDenied::Invalid);
                }
                let accepted = held.get_mut(&of).ok_or(RecordsDenied::Invalid)?;
                accepted.opening().await?
            }
            crate::media::DialOpening::Lines(lines) => lines.write()?,
        };
        // A leg an earlier attempt dialled on this exchange is let go before the next is dialled.
        held.remove(&exchange);
        self.host.rendezvous_dial(self.route, &opening).await
    }

    /// The dial seam's re-check, asked before `media.dial` for a datagram leg of this request's session
    /// ([`recheck_media_dial`] on the request's route), and refusing outright a caller that may not cause a media
    /// session ([`Self::media_caller`], D-ANON-MINT-NO-DIAL: the anonymous caller, or a session with no verified
    /// principal, never causes a dial). `Err` = `Unavailable`; nothing is dialled. [`Self::dial`] audits the
    /// refusal, once.
    pub fn recheck_media_dial(
        &self,
        opening: &crate::media::DialOpening,
    ) -> Result<(), RecordsDenied> {
        if !self.media_caller() {
            tracing::info!(
                route = self.route,
                "a datagram leg refused: its caller is not a verified principal"
            );
            return Err(RecordsDenied::Unavailable);
        }
        recheck_media_dial(self.host, self.route, opening)
    }

    /// The TRUST_ANS of every TRUST and TRUST_VERIFY of the answer, in intent order; `None` when it has none.
    /// A STATE's item states are read into `items` and a VERIFY's named member into `named` (the task's read
    /// buffers), both empty for every other intent.
    fn trusts(
        &self,
        intents: &[Intent],
        lent: &Lent,
        items: &mut TrustItems,
        named: &mut String,
    ) -> Option<Reply> {
        let mut reply: Option<Reply> = None;
        for intent in intents {
            items.clear();
            named.clear();
            // (verdict, the listing's catalog hash)
            let (check, verdict, catalog) = match intent {
                Intent::Trust {
                    check, op, party, ..
                } if *op == TRUST_STATE => {
                    let (verdict, catalog) = self.host.trust_state(lent.text(*party), items);
                    (*check, verdict, catalog)
                }
                Intent::Trust {
                    check,
                    op,
                    party,
                    item,
                } if *op == TRUST_SERVES => {
                    let item = item.map(|(name, digest)| (lent.text(name), digest));
                    let verdict = self.host.trust_serves(lent.text(*party), item);
                    (*check, verdict, None)
                }
                Intent::Trust { check, .. } => {
                    // The adapter admits only SERVES and STATE; anything else does not serve.
                    (*check, DISTRUST_UNKNOWN, None)
                }
                Intent::TrustVerify {
                    check,
                    party,
                    payload,
                    signatures,
                } => {
                    let verdict = self.host.trust_verify(
                        lent.text(*party),
                        lent.bytes(*payload),
                        lent.bytes(*signatures),
                        named,
                    );
                    (*check, verdict, None)
                }
                _ => continue,
            };
            let mut views: smallvec::SmallVec<[TrustItem<'_>; 16]> = smallvec::SmallVec::new();
            views.extend(items.iter());
            let answer = TrustAnswer {
                check,
                verdict,
                catalog,
                items: &views,
                named: named.as_str(),
            };
            let put = encode_trust_answers(reply.get_or_insert_with(Reply::new), &[answer]);
            debug_assert!(put.is_ok(), "TRUST_ANS records fit a Reply");
        }
        reply
    }

    /// The I_ISSUED of every I_ISSUE_FOR_RESOURCE of the answer, in intent order; `None` when it has none.
    ///
    /// Core issues only to a verified caller that is not the anonymous principal, that holds its own seat at its
    /// instance's ticket desk ([`Self::with_own_seat`]: never a request a ticket admitted) and that holds the grant of the
    /// very resource the credential is good for: the ENTITLE judgement, asked here by core whatever the plane
    /// asked before, so a plane can never obtain a credential for a resource its caller is not granted. Anything
    /// else is `R_DENIED` and the ticket store is never asked (deny by default). The credential is sealed to the
    /// caller as its subject and the resource as its scope, for the ticket door; it is handed to the plane in
    /// I_ISSUED and nowhere else: every outcome is recorded ([`IntentHost::issue_recorded`]: the resource, the
    /// subject, the outcome and why), never the text.
    async fn issues(&self, intents: &[Intent], lent: &Lent) -> Option<Reply> {
        let mut reply: Option<Reply> = None;
        for intent in intents {
            let Intent::Issue {
                check,
                flags,
                ttl_s,
                resource,
                record,
            } = intent
            else {
                continue;
            };
            let resource = lent.text(*resource);
            // The request's own seat is asked before the grant: the seat book is keyed by subject,
            // so a request holding none (a ticket admitted it) is never issued for on another
            // request's seat of its subject.
            let judged = match self.principal {
                None => Err("no_principal"),
                Some(_) if self.anonymous => Err("anonymous"),
                Some(_) if !self.own_seat => Err("no_own_seat"),
                Some(p)
                    if self
                        .host
                        .entitle_admitted(p.identity, self.admitted, resource) =>
                {
                    Ok(p)
                }
                Some(_) => Err("not_granted"),
            };
            let granted = judged.ok();
            let issued = match granted {
                None => Err(R_DENIED),
                Some(p) => {
                    self.host
                        .mint(TicketMint {
                            subject: p.subject,
                            scope: resource,
                            audience: crate::auth::native_ticket::TICKET_DOOR,
                            ttl_s: *ttl_s,
                            once: flags & ISSUE_ONCE != 0,
                            prefix: "",
                            record: record.map_or(&[][..], |r| lent.bytes(r)),
                        })
                        .await
                }
            };
            match &issued {
                Ok((_, expires_at_s)) => tracing::info!(
                    audit = "credential_issued",
                    route = self.route,
                    resource,
                    expires_at_s,
                    "a credential was issued for a resource the caller is granted"
                ),
                Err(status) => tracing::warn!(
                    audit = "credential_refused",
                    route = self.route,
                    resource,
                    status,
                    granted = granted.is_some(),
                    "a credential was not issued"
                ),
            }
            self.host.issue_recorded(&IssueRecord {
                resource,
                principal: self.principal.map_or("", |p| p.subject),
                outcome: if issued.is_ok() {
                    ISSUE_ISSUED
                } else {
                    ISSUE_DENIED
                },
                reason: match (&issued, judged) {
                    (Ok(_), _) => ISSUE_ISSUED,
                    (Err(_), Ok(_)) => "store_refused",
                    (Err(_), Err(reason)) => reason,
                },
            });
            let reply = reply.get_or_insert_with(Reply::new);
            let put = match &issued {
                Ok((credential, expires_at_s)) => {
                    encode_issued(reply, &[(*check, 0, *expires_at_s, &**credential)])
                }
                Err(status) => encode_issued(reply, &[(*check, *status, 0, "")]),
            };
            debug_assert!(put.is_ok(), "I_ISSUED records fit a Reply");
        }
        reply
    }

    /// The WORK_ANS of every WORK of the answer, in intent order; `None` when it has none. A WORK_OPEN core
    /// refuses drops the answer's `forward` and records its end ([`Self::work_refused`]).
    async fn works(
        &self,
        intents: &[Intent],
        lent: &Lent,
        forward: &mut Option<Forward>,
    ) -> Option<Reply> {
        let mut reply: Option<Reply> = None;
        for intent in intents {
            let Intent::Work {
                check,
                op,
                target,
                reference,
                lifetime_s,
            } = intent
            else {
                continue;
            };
            let asked = WorkIntent {
                op: *op,
                target: target.map(|t| lent.text(t)),
                reference: reference.map(|r| lent.text(r)),
                identity: self.principal.map_or(&[], |p| p.identity),
            };
            let outcome = if self.subject.is_none() {
                // §12.24: no verified principal (the anonymous one is none), no row to bind.
                WorkOutcome::refused(R_DENIED)
            } else if self.delegated && *op == WORK_OPEN {
                // A delegate's subject names the root key: the binding the host would capture,
                // and the row recovery would restore, are the root's.
                tracing::info!(
                    route = self.route,
                    "{}",
                    crate::host_work::DELEGATED_OPENS_NO_WORK
                );
                WorkOutcome::refused(R_DENIED)
            } else if let (WORK_OPEN, Some(lifetime_s)) = (*op, *lifetime_s) {
                // RUN-ONCE-WIRE: a run is opened only with its payer, decided here from the request's
                // ADMITTED chain (in memory, no store call); none (no admitted, governed request): refused,
                // nothing dispatched.
                match self.run_payer() {
                    Some(payer) => {
                        let open = RunOpen {
                            lifetime_s,
                            payer,
                            deadline: self.deadline,
                        };
                        let opened = self.host.open_run(&asked, open).await;
                        if opened.status == 0 {
                            // GEMLEAK: the run this walk opened, closed unread at the walk's end if its
                            // create never reaches the far end ([`Self::walk_ended`]).
                            let _ = self.opened_run.set(Box::from(&*opened.reference));
                        }
                        opened
                    }
                    None => WorkOutcome::refused(R_UNSUPPORTED),
                }
            } else {
                self.host.work(&asked).await
            };
            // 2A-sec ruling XD-REC259 c2, n1: every WORK_OPEN core refused is recorded for the session; a FORWARD
            // beside it is dropped here, a deferred one where it is stated (`Task::piece`), both ending unwalked.
            if *op == WORK_OPEN && outcome.status != 0 {
                self.refused_open.refuse(outcome.status, forward);
            }
            let answer = WorkAnswer {
                check: *check,
                status: outcome.status,
                state: outcome.state,
                reference: &outcome.reference,
                target: &outcome.target,
            };
            let put = encode_work_answers(reply.get_or_insert_with(Reply::new), &[answer]);
            debug_assert!(put.is_ok(), "WORK_ANS records fit a Reply");
        }
        reply
    }
}

/// A STORE or DELETE the host refused: its key, as the plane sent it (P_STORE_FAILED).
fn store_failed(key: &[u8]) -> Piece<'_> {
    Piece {
        exchange: 0,
        flags: P_STORE_FAILED,
        bytes: PieceBytes::Lent(key),
    }
}

/// The P_ERROR a refused CH_READY tail ends its exchange with: Invalid/TooLarge (over `frame::MAX_MESSAGE`) is a
/// 400, Quota 429, Unavailable (beyond the unit storage budget) 502.
fn channel_ready_refused<'i>(exchange: u32, denied: &RecordsDenied) -> Piece<'i> {
    let (status, code, text) = match denied {
        RecordsDenied::Invalid | RecordsDenied::TooLarge => {
            (400, R_INVALID, "the channel ready tail was refused")
        }
        RecordsDenied::Quota => (
            429,
            R_RATE_LIMITED,
            "the channel ready tail limit is reached",
        ),
        RecordsDenied::Unavailable | RecordsDenied::Refused => {
            (502, F_UNAVAILABLE, "the channel ready tail was not kept")
        }
    };
    let mut reply = Reply::new();
    let put = encode_refusal(&mut reply, status, code, text);
    debug_assert!(put.is_ok(), "a REFUSAL fits a Reply");
    Piece {
        exchange,
        flags: P_ERROR,
        bytes: PieceBytes::Records(reply),
    }
}

/// Whether a route whose media declaration is `policy` may dial a datagram leg opened by `opening`: it declares
/// one, with MS_REMOTE (a dialled leg exists for the far end's answer, RV_REMOTE), and under MS_MIRROR_ONLY the
/// leg opens by `mirror` only. The session gate (`Once::media`) judged the same answer first; this is the
/// resolver-side re-check, so a gate bug cannot dial on its own. `Err` = `Unavailable`.
pub fn media_dial_permitted(
    policy: Option<busbar_ports::plane::RouteMedia>,
    opening: &crate::media::DialOpening,
) -> Result<(), RecordsDenied> {
    use busbar_plugin_sdk::plane::{MS_MIRROR_ONLY, MS_REMOTE};
    let refused = |why: &'static str| {
        // The caller (`Resolver::dial`) writes the one `media_session_refused` row of the refused dial.
        tracing::info!(why, "a datagram leg was refused before its dial");
        Err(RecordsDenied::Unavailable)
    };
    let Some(policy) = policy else {
        return refused("the route holds no media declaration");
    };
    if policy.flags & MS_REMOTE == 0 {
        return refused("the route declares no remote leg");
    }
    if policy.flags & MS_MIRROR_ONLY != 0
        && !matches!(opening, crate::media::DialOpening::Mirror(_))
    {
        return refused("a datagram leg on a mirror-only route opens by lines");
    }
    Ok(())
}

/// The dial seam's re-check before `media.dial` on `route`: [`media_dial_permitted`] over the declaration
/// `host` holds for the route ([`IntentHost::route_media`]). The caller asks it with the leg's resolved
/// opening and dials only on `Ok`.
pub fn recheck_media_dial(
    host: &dyn IntentHost,
    route: u32,
    opening: &crate::media::DialOpening,
) -> Result<(), RecordsDenied> {
    media_dial_permitted(host.route_media(route), opening)
}

/// P_RV_FAILED's bytes: one REFUSAL in core's own fixed text for the cause (§12.15), or `mirrored`'s text when the
/// media bridge says why the far end's answer was refused.
fn rv_failed<'i>(exchange: u32, denied: &RecordsDenied, text: Option<&str>) -> Piece<'i> {
    let (status, code, fixed) = match denied {
        RecordsDenied::Invalid | RecordsDenied::TooLarge => {
            (400, R_INVALID, "the media session description was refused")
        }
        RecordsDenied::Quota => (429, R_RATE_LIMITED, "the media session limit is reached"),
        RecordsDenied::Unavailable | RecordsDenied::Refused => {
            (502, F_UNAVAILABLE, "the media session is unavailable")
        }
    };
    let mut reply = Reply::new();
    let put = encode_refusal(&mut reply, status, code, text.unwrap_or(fixed));
    debug_assert!(put.is_ok(), "a REFUSAL fits a Reply");
    Piece {
        exchange,
        flags: P_RV_FAILED,
        bytes: PieceBytes::Records(reply),
    }
}

/// The P_RV_FAILED of an offer whose caller may not cause a media session (D-ANON-MINT-NO-DIAL).
fn media_caller_refused<'i>(exchange: u32) -> Piece<'i> {
    let mut reply = Reply::new();
    let put = encode_refusal(
        &mut reply,
        403,
        R_DENIED,
        "a media session needs a verified caller",
    );
    debug_assert!(put.is_ok(), "a REFUSAL fits a Reply");
    Piece {
        exchange,
        flags: P_RV_FAILED,
        bytes: PieceBytes::Records(reply),
    }
}

/// The REFUSED code a denied record write answers with (a COMMITTED `status`).
fn denied_status(denied: &RecordsDenied) -> u32 {
    match denied {
        RecordsDenied::Quota => R_RATE_LIMITED,
        RecordsDenied::TooLarge | RecordsDenied::Invalid => R_INVALID,
        RecordsDenied::Unavailable | RecordsDenied::Refused => R_UNSUPPORTED,
    }
}

impl<K: Calls + ?Sized> Task<'_, K> {
    /// Resolve only prerequisites whose results are needed to bind the enforcement stage.
    pub async fn resolve_before_hooks(
        &mut self,
        first: Answer,
        answers: &mut Vec<Answer>,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
    ) -> Result<(), SessionError> {
        self.resolve_stage(first, answers, resolver, effects, Screen::Hooks)
            .await
    }

    /// The screen of a hook-bound route that opens no unit: as [`Self::resolve_before_hooks`],
    /// and a write the plane awaits with nothing else stated (a ticket it mints, then answers) is
    /// held too, unresolved until the hooks allow the request. Nothing is minted for a request a
    /// hook refuses; the hooks are shown the request itself, as on every such route, and an
    /// answer the held write provokes may state no FORWARD they were not shown
    /// (the caller refuses such a FORWARD after them).
    pub async fn resolve_before_unbilled_hooks(
        &mut self,
        first: Answer,
        answers: &mut Vec<Answer>,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
    ) -> Result<(), SessionError> {
        self.resolve_stage(first, answers, resolver, effects, Screen::UnbilledHooks)
            .await
    }

    /// The pending admission's screen on a route that binds no hook: the reads are answered and
    /// every write is held until the unit is open, as for [`Self::resolve_before_hooks`]; a held
    /// write the plane awaits before it says anything more (a record it redeems, then answers) is
    /// held too, since no hook waits between the walk and the money to be shown the request. A read
    /// beside a held write is answered ahead of it only when it cannot see it ([`HeldWrites`]): an
    /// plane session request renews its session record beside the grants and records it reads. The
    /// walk is then resolved from what the plane stated: no FORWARD is a local admission, and a
    /// local admission never acquires a route later.
    ///
    /// The rule (designer 2A-move ~02:35; the interface states it in its next change): an accept
    /// (RV_ACCEPT) sharing a pre-admission answer with a read (LOOKUP, ENTITLE, JUDGE, TRUST, a
    /// WORK find) is refused as `Violation::BadRecords` (502, the image uncharged), never as a hook
    /// prerequisite: nothing is asked, no money is judged and nothing is dialled. A read in a later
    /// pre-admission answer after an accept is the same fault (designer 2A-move ~02:45, a2). The
    /// hooked screens keep `SessionError::HookPrerequisite` for the same answers.
    pub async fn resolve_before_admission(
        &mut self,
        first: Answer,
        answers: &mut Vec<Answer>,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
    ) -> Result<(), SessionError> {
        self.resolve_stage(first, answers, resolver, effects, Screen::Admission)
            .await
    }

    /// Resolves the intents of `first` and of every answer their results provoke. The answers are appended to
    /// `answers` (the caller's buffer, usually the task's own, lent by `Task::lend_answers`) in delivery order,
    /// `first` first, each with its intents taken (resolved), so the caller applies their client items,
    /// forward and facts as it would any answer. Every resolve stage appends the same way.
    pub async fn resolve(
        &mut self,
        first: Answer,
        answers: &mut Vec<Answer>,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
    ) -> Result<(), SessionError> {
        self.resolve_stage(first, answers, resolver, effects, Screen::Off)
            .await
    }

    async fn resolve_stage(
        &mut self,
        first: Answer,
        out: &mut Vec<Answer>,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
        screen: Screen,
    ) -> Result<(), SessionError> {
        let screening = screen != Screen::Off;
        // The task's queue, lent to this stage; an error ends the session, so only a stage that finishes hands it back.
        let mut queue = std::mem::take(&mut self.queue);
        queue.clear();
        queue.push_back(first);
        let mut rounds = 0u32;
        let mut held_writes = HeldWrites::default();
        while let Some(mut answer) = queue.pop_front() {
            if !screening
                && self.is_command()
                && !answer.command_channel
                && answer
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, Intent::Channel { .. }))
            {
                return Err(SessionError::Violation(Violation::BadRecords));
            }
            let mut intents = std::mem::take(&mut answer.intents);
            let lent = std::mem::take(&mut answer.lent);
            if screening && !intents.is_empty() {
                // A HANDLE is neither: it names the scope the answer's own intents run in, so it
                // is asked with the answer's reads and held with its writes.
                let reads = intents.iter().any(prerequisite);
                // A PUSH_TARGET is answered at the screen (below), so no plane awaits it as a held write.
                let awaited = intents.iter().any(|intent| {
                    !prerequisite(intent)
                        && !scopes(intent)
                        && !matches!(intent, Intent::PushTarget { .. })
                });
                if screen == Screen::Hooks
                    && awaited
                    && answer.forward.is_none()
                    && answer.client.is_empty()
                {
                    return Err(SessionError::HookPrerequisite);
                }
                // 2A-sec ruling (c), 25 Nov 02:30 (the push deadlock): a PUSH_TARGET is judged now (the
                // verified setter, its admitted key, the destination's trust) and its verdict answered now, with
                // the answer's reads; its write is held with the other writes and made only at admission, so a
                // request refused later (by a hook, by the money) leaves no target, and a refused target leaves
                // nothing to write. The plane forwards only once it has the answer: held, it would never come.
                // Every target judged leaves its write (`Intent::PushTargetJudged`) in the answer, so its
                // answers (P_PUSH) are delivered below, with the reads, by the answer that holds it.
                let mut pushed = None;
                if intents
                    .iter()
                    .any(|intent| matches!(intent, Intent::PushTarget { .. }))
                {
                    pushed = resolver.judge_push_targets(&mut intents, &lent).await;
                }
                let writes = intents
                    .iter()
                    .any(|intent| !prerequisite(intent) && !scopes(intent));
                // This answer's writes are held with every earlier one before its reads are
                // weighed: the resolver applies an answer's writes before its reads, so a read
                // here that could see a held write would read what the plane did not mean.
                if writes {
                    held_writes.hold(&intents, &lent);
                }
                // ACCEPT-BADRECORDS (designer 2A-move ~02:35, a2 ~02:45): on a hook-less route a
                // read in a pre-admission answer while an accept is held (this answer's, or an
                // earlier answer's: `HeldWrites::accepted`, recorded as the writes are held) is
                // the plane's bad records, not a hook prerequisite (no hook waits here to be shown
                // anything): refused as `Violation::BadRecords` (502, uncharged) before any read
                // is asked. One check covers the same answer and a later one.
                if screen == Screen::Admission && reads && held_writes.accepted {
                    return Err(SessionError::Violation(Violation::BadRecords));
                }
                if reads && !held_writes.unseen_by(&intents, &lent) {
                    return Err(SessionError::HookPrerequisite);
                }
                if writes {
                    if reads || pushed.is_some() {
                        // The reads are answered now, ahead of the writes they cannot see, with the
                        // judged targets' answers; the answer is handed back holding its writes (and
                        // the HANDLE they run in).
                        let now: Vec<Intent> = if reads {
                            #[cfg_attr(
                                not(test),
                                expect(
                                    clippy::disallowed_methods,
                                    reason = "only for an answer holding writes, at most MAX_ROUNDS (64, port_intents.rs, refused as IntentStorm past it) rounds per stage: each Vec is a subset split off one held plane answer's own intents (read under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-sdk/src/host_side/out_bufs.rs HostOut::room)), so at most that answer's size; the intent count is bounded by bytes only (SECURITY-OWED: per-call row-count cap, PT2)"
                                )
                            )]
                            intents
                                .iter()
                                .filter(|intent| prerequisite(intent) || scopes(intent))
                                .cloned()
                                .collect()
                        } else {
                            Vec::new()
                        };
                        rounds += 1;
                        if rounds > MAX_ROUNDS {
                            return Err(SessionError::Violation(Violation::IntentStorm));
                        }
                        let (pieces, _) = resolver
                            .resolve_answered(
                                &now,
                                &lent,
                                &mut self.held,
                                &mut self.reads,
                                pushed.take(),
                                &mut None,
                            )
                            .await;
                        for piece in pieces {
                            let next = self.piece(
                                FROM_CORE,
                                piece.exchange,
                                piece.flags,
                                piece.bytes.as_bytes(),
                                effects,
                            )?;
                            queue.push_back(next);
                        }
                    }
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "only for an answer holding writes, at most MAX_ROUNDS (64, port_intents.rs, refused as IntentStorm past it) rounds per stage: each Vec is a subset split off one held plane answer's own intents (read under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-sdk/src/host_side/out_bufs.rs HostOut::room)), so at most that answer's size; the intent count is bounded by bytes only (SECURITY-OWED: per-call row-count cap, PT2)"
                        )
                    )]
                    let remaining_intents = intents
                        .into_iter()
                        .filter(|intent| !prerequisite(intent))
                        .collect();
                    answer.intents = remaining_intents;
                    answer.lent = lent;
                    // Held with its writes: so are its EMITs, until the unit's stage applies them.
                    out.push(answer);
                    continue;
                }
            }
            let ticket = answer.emit_ticket();
            if intents.is_empty() {
                out.push(answer);
                continue;
            }
            // MEDIA-ANSWER-FIRST R4, money before the answer: an accept on a session that has not forwarded
            // binds a port and leads to an answer before any walk judges the unit's money, so the unit's
            // request-level money gate is judged now, as the hold commit judges it (the unit marked a live
            // session's, its usage judged again). A dried budget: no media session, no port, and the caller
            // is answered the budget refusal.
            if !self.forwarded()
                && intents.iter().any(
                    |intent| matches!(intent, Intent::Rendezvous { flags, .. } if *flags == RV_ACCEPT),
                )
            {
                effects.session_live();
                effects.observed_usage(self.usage());
                if effects.budget_cut() {
                    tracing::warn!(
                        audit = "media_session_refused",
                        why = "the unit's budget is exhausted before its answer",
                        "an offer was refused before it was accepted"
                    );
                    return Err(SessionError::CoreRefused(
                        busbar_plugin_sdk::fail::refused::R_BUDGET,
                    ));
                }
            }
            rounds += 1;
            if rounds > MAX_ROUNDS {
                return Err(SessionError::Violation(Violation::IntentStorm));
            }
            // 2A-sec ruling (c): the admission writes the PUSH_TARGETs its screen judged, with the answer's other
            // held writes. The plane was answered the target at the screen and forwards on it, so one that cannot
            // be written now ends the request: nothing reaches the far peer without its target.
            for intent in &intents {
                if let Intent::PushTargetJudged { slot: Some(slot) } = intent {
                    if let Err(status) = resolver.write_judged(*slot).await {
                        tracing::warn!(
                            status,
                            "a push target judged before admission could not be written at it: the request ends"
                        );
                        return Err(SessionError::CoreRefused(status));
                    }
                }
            }
            let (pieces, written) = resolver
                .resolve_answered(
                    &intents,
                    &lent,
                    &mut self.held,
                    &mut self.reads,
                    None,
                    &mut answer.forward,
                )
                .await;
            out.push(answer);
            // C-45: the far end's description was refused, so the session it answered failed. The money takes what
            // this answer stated, then is told, before the plane is. A leg that had just ended is no failure.
            let failed = std::mem::take(&mut self.reads.remote_refused);
            if let Some(books) = resolver.books.filter(|_| failed) {
                effects.observed_usage(self.usage());
                books.far_end_failed();
            }
            // DESIGN-RULING EMIT-AFTER-WRITES: the answer's EMITs, and every later one queued behind them, leave
            // now its writes are applied, before any answer they provoke; a failed write keeps its own from leaving.
            self.emits.after_writes(ticket, written, effects);
            for piece in pieces {
                let next = self.piece(
                    FROM_CORE,
                    piece.exchange,
                    piece.flags,
                    piece.bytes.as_bytes(),
                    effects,
                )?;
                queue.push_back(next);
            }
        }
        self.queue = queue;
        Ok(())
    }
}

/// Whether a write or wake is bound to the verified caller by its own flags: a STORE or DELETE in the
/// caller's scope (`LK_CALLER`, never the instance-wide host chain `LK_CHAIN` alone), an append to
/// the caller's own host chain (a STORE whose flags are exactly `LK_CALLER | LK_CHAIN`: a plane's
/// per-caller event chain; the resolver keys it by the verified caller's scope as it keys the
/// caller's records, `Resolver::scope`, so a plane can never name another caller's chain), a SIGNAL
/// that wakes only the caller's own held stream (`LK_CALLER`), a COMMIT whose every record is the
/// caller's (`REC_CALLER`). A DATA unit drives no other write: its records are the caller's by the
/// kernel's rule, not by the plane's choice. A chain DELETE, and a chain STORE with any further flag,
/// stay refused. `None` for an intent that is no record write or caller wake. The caller chain append
/// is judged here by its shape alone; it is the caller's own only for a verified subject, which the
/// DATA guard checks beside this ([`caller_chain_append`]).
pub(crate) fn caller_scoped_write(intent: &Intent, lent: &Lent) -> Option<bool> {
    match intent {
        Intent::Store { .. } if caller_chain_append(intent) => Some(true),
        Intent::Store { flags, .. } | Intent::Delete { flags, .. } => {
            Some(flags & LK_CALLER != 0 && flags & LK_CHAIN == 0)
        }
        // A wake of the caller's own held stream (a long-lived HTTP event-stream GET): scoped to the
        // verified subject, so it can wake only that caller's sessions.
        Intent::Signal { flags, .. } => Some(flags & LK_CALLER != 0),
        Intent::Commit { ops, .. } => Some(
            busbar_plugin_sdk::host_side::codec::plane::walk::commit_all_caller(lent.bytes(*ops)),
        ),
        _ => None,
    }
}

/// Whether `intent` appends to the caller's own chain: a STORE whose flags are exactly
/// `LK_CALLER | LK_CHAIN`. A DATA unit drives it only for a verified subject: the anonymous caller's
/// scope is a session handle that whoever presents it shares, so it keeps no caller chain
/// (`SessionError::UnverifiedCallerChain`).
pub(crate) fn caller_chain_append(intent: &Intent) -> bool {
    matches!(intent, Intent::Store { flags, .. } if *flags == LK_CALLER | LK_CHAIN)
}

/// Which screen a stage of a session's intents runs under.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    /// None: every intent is resolved as the plane states it.
    Off,
    /// A pending admission on a route that binds no hook: reads answered, writes held, and a read
    /// that could see a held write refused.
    Admission,
    /// A route whose hooks are shown the request: as `Admission`, and a write the
    /// plane awaits with nothing else stated is refused (the hooks would be shown nothing).
    Hooks,
    /// A hook-bound route that opens no unit: as `Admission` (an awaited write is held, never
    /// resolved before the hooks), the hooks being shown the request itself.
    UnbilledHooks,
}

/// The writes a screen holds until the unit is open, as far as a read answered ahead of them could
/// see them: the record keys a STORE or DELETE names, or (`opaque`) a write whose reach is not one
/// key (a COMMIT, a chain append, any other effect), which every read is taken to see.
#[derive(Default)]
struct HeldWrites {
    opaque: bool,
    /// An RV_ACCEPT is held (this answer's or an earlier one's): ACCEPT-BADRECORDS a2: any read
    /// beside it or after it before admission on the hook-less screen is the plane's bad records.
    accepted: bool,
    /// The held keys, in key order: a read finds a held key under it, or one it lies under, by key.
    keys: std::collections::BTreeSet<Box<[u8]>>,
}

impl HeldWrites {
    /// Holds the writes of one answer's `intents`.
    fn hold(&mut self, intents: &[Intent], lent: &Lent) {
        for intent in intents {
            match intent {
                Intent::Store { flags, key, .. } if flags & LK_CHAIN == 0 => {
                    self.keys.insert(lent.bytes(*key).into());
                }
                Intent::Delete { key, .. } => {
                    self.keys.insert(lent.bytes(*key).into());
                }
                // A judged PUSH_TARGET (2A-sec ruling (c)) writes core's own held-target table, which no read
                // of a plane reaches (no LOOKUP, WORK or TRUST): no read sees it.
                Intent::PushTargetJudged { .. } => {}
                intent if prerequisite(intent) || scopes(intent) => {}
                intent if accepts(intent) => {
                    self.accepted = true;
                    self.opaque = true;
                }
                _ => self.opaque = true,
            }
        }
    }

    /// Whether no read of `intents` can see a held write. Beside an opaque write, none is taken to
    /// be unseen (a SIGHT changes what a TRUST reads). Beside held keys alone: an ENTITLE, JUDGE or
    /// TRUST reads no record; a LOOKUP sees a held key when either is a prefix of the other (an exact
    /// read, a prefix read over it); a chain read or a WORK find is taken to see them.
    fn unseen_by(&self, intents: &[Intent], lent: &Lent) -> bool {
        if self.opaque {
            return false;
        }
        intents.iter().all(|intent| match intent {
            Intent::Lookup { flags, key, .. } => {
                let read = lent.bytes(*key);
                self.keys.is_empty() || (flags & LK_CHAIN == 0 && !self.sees(read))
            }
            Intent::Work { op, .. } => self.keys.is_empty() || *op != WORK_FIND,
            _ => true,
        })
    }

    /// Whether a LOOKUP of `read` sees a held key: one `read` is a prefix of (the first held key
    /// from `read` on, in key order), or one that is a prefix of `read` (each of its shorter
    /// prefixes, found by key).
    fn sees(&self, read: &[u8]) -> bool {
        let under = self
            .keys
            .range::<[u8], _>((std::ops::Bound::Included(read), std::ops::Bound::Unbounded))
            .next()
            .is_some_and(|held| held.starts_with(read));
        under || (0..read.len()).any(|end| self.keys.contains(&read[..end]))
    }
}

/// These operations can discover a deferred route without opening a wire or changing state.
fn prerequisite(intent: &Intent) -> bool {
    matches!(
        intent,
        Intent::Lookup { .. }
            | Intent::Entitle { .. }
            | Intent::Judge { .. }
            | Intent::MemberSetHealth { .. }
            | Intent::Work { op: WORK_FIND, .. }
    ) || verifies_destination(intent)
}

/// An RV_ACCEPT: the caller's offer accepted, a port bound ahead of any walk.
fn accepts(intent: &Intent) -> bool {
    matches!(intent, Intent::Rendezvous { flags, .. } if *flags == RV_ACCEPT)
}

/// HANDLE: the scope the anonymous caller's intents in the same answer run in. It reads nothing
/// and writes nothing; it goes where the answer's other intents go.
fn scopes(intent: &Intent) -> bool {
    matches!(intent, Intent::Handle { .. })
}

/// The one path's Verify step: a read of the operator's approval of a destination (TRUST, whatever
/// its op, and TRUST_VERIFY against the root core holds). It changes no state and opens no wire, so
/// it is asked before the request is admitted, beside the grant (ENTITLE) it precedes, for every
/// plane alike.
pub(crate) fn verifies_destination(intent: &Intent) -> bool {
    matches!(intent, Intent::Trust { .. } | Intent::TrustVerify { .. })
}

/// Who a plane instance is to the store: its record namespace (IF §12.5).
#[derive(Clone)]
pub struct Namespace {
    /// The verified stamp name.
    pub plugin: Arc<str>,
    /// The configured instance name.
    pub name: Arc<str>,
    /// Runtime instance id (the signal registry's key).
    pub instance: u64,
    pub slot: u32,
}

impl Namespace {
    #[must_use]
    pub fn caller(&self) -> Caller<'_> {
        let mono_ns = crate::store::monotonic_ns();
        Caller {
            plugin: &self.plugin,
            kind: KindCode::Plane,
            name: &self.name,
            instance: self.instance,
            slot: self.slot,
            chain: 1,
            // The node's monotonic clock service, read once for this call.
            deadline: busbar_contract::mono_instant::instant_at(mono_ns) + Duration::from_secs(30),
            stack: CallStack::default(),
            out_of_process: false,
            mono_ns,
            limits: InstanceLimits::default(),
        }
    }

    /// [`Self::caller`] for one request: its ceiling cut to the request's `deadline` when that comes first. The
    /// clock is read once, by [`Self::caller`].
    #[must_use]
    pub fn caller_until(&self, deadline: Instant) -> Caller<'_> {
        let mut caller = self.caller();
        caller.deadline = caller.deadline.min(deadline);
        caller
    }
}

/// The production [`IntentHost`]: records through [`PluginRecords`], pushes through the [`StorePushQueue`], signals
/// through the [`SessionSignals`] registry, WORK through the decider (default [`NoWork`]). Its calls are awaited on
/// the session's own task; it holds no runtime handle.
pub struct KernelIntents<R: PluginRecords> {
    records: Arc<R>,
    push: Arc<StorePushQueue>,
    /// This instance's held push targets, resolved once at assembly (`with_held_push`): what a held PUSH is
    /// admitted against, with no lookup on the request (DATA-PUSH-HELD-TARGET). None (the default): the plane
    /// declares no held push (D_HELD_PUSH), and its PUSH_TARGET and held PUSH are R_UNSUPPORTED.
    held: Option<Arc<crate::push::held::HeldTable>>,
    signals: Arc<dyn SessionSignals>,
    work: Arc<dyn WorkDecider>,
    services: Services,
    who: Namespace,
    /// D_RETAIN_MAX: how many LK_RETAIN records this instance keeps; 0 = the plane states none.
    retain_max: u64,
    /// The instance's ROUTE_ADMIN route ids: the set-health intent is answered only on one of them.
    admin_routes: Box<[u32]>,
    /// The instance's routes that declare D_ROUTE_MEDIA, with their declarations: an offer is accepted and a
    /// leg dialled only on one of them. Empty (the default): no route opens a media session.
    media_routes: Box<[(u32, busbar_ports::plane::RouteMedia)]>,
    /// The client-facing prefix of every ticket this instance mints: its own declared prefix, or core's assignment
    /// (empty: none). A mint never takes a prefix from the plane per call.
    ticket_prefix: Box<str>,
    /// This instance's own JUDGE lookup allowance and audit window, made here at instance open (no lock).
    judge_allowance: JudgeAllowance,
    /// This instance's refused-FORWARD count and report window (MC3, `forward_walk_refused`): atomics, made here at
    /// instance open, dropped with the instance.
    walk_refusals: super::port_session::WalkRefusals,
    /// Where a run's money goes ([`Self::with_run_usage`]): installed by assembly, never an `Option` checked per
    /// statement (RUN-ONCE-WIRE ruling (e)). [`RefusedRuns`] (the default) takes nothing, with no lookup.
    run_usage: Arc<dyn RunUsageSink>,
    /// This instance's count of the RUN_USAGE statements refused, and their report window (J1b).
    run_refusals: RunRefusals,
}

/// One plane instance's count of the RUN_USAGE statements core refused (J1b: every miss is one outcome: no caller,
/// no tail, not the caller's run), and its report window: one line per instance per `push::held::REPORT_MS`,
/// carrying the repeats it held. J1c: the count and its window are THE one count-and-window type,
/// [`super::port_session::WalkRefusals`] (MC3), held here beside the instance name the line carries.
/// Atomics only; it lives on the instance's [`KernelIntents`]: no static, no lock, no address key.
#[derive(Debug)]
pub struct RunRefusals {
    /// The plane instance's name (the line names it).
    instance: Box<str>,
    /// The count and its report window.
    window: super::port_session::WalkRefusals,
}

impl RunRefusals {
    #[must_use]
    pub fn new(instance: &str) -> Self {
        Self {
            instance: instance.into(),
            window: super::port_session::WalkRefusals::new(),
        }
    }

    /// The instance these refusals are counted for.
    #[must_use]
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// The statements this instance had refused so far.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.window.count()
    }

    /// One refusal at `now` (UNIX ms): counted; `Some(repeats)` when its line is due (the first of a window, with the
    /// refusals held since the last line), `None` when it is held for the next one.
    pub fn refused(&self, now: u64) -> Option<u64> {
        self.window.refused(now)
    }
}

/// A WORK_OPEN of a RUN (RUN-ONCE-WIRE): the plane-stated lifetime, the payer decided at create from the
/// request's admitted chain, and the request's deadline the create waits to (its run recorded first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOpen {
    pub lifetime_s: u32,
    pub payer: RunBinding,
    /// `None`: the host's own ceiling ([`Namespace::caller`]).
    pub deadline: Option<Instant>,
}

/// Decides WORK intents (§12.24).
pub trait WorkDecider: Send + Sync + 'static {
    fn decide<'a>(
        &'a self,
        who: &'a Namespace,
        intent: &'a WorkIntent<'a>,
    ) -> BoxFut<'a, WorkOutcome<'a>>;
    /// A WORK_OPEN of a RUN ([`RunOpen`]). The default is the fail-closed answer.
    fn open_run<'a>(
        &'a self,
        _who: &'a Namespace,
        _intent: &'a WorkIntent<'a>,
        _open: RunOpen,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(std::future::ready(WorkOutcome::unsupported()))
    }
}

/// Durable paid work (IF §12.24): the store-backed rows over `host_work/` and the recovery runtime over
/// `host_recovery.rs`. Every call is durable before it returns. `principal` = the request's identity records
/// (ID_*); rows are scoped to `plane`'s configured instance name. Errors are generic REFUSED codes
/// (`R_UNSUPPORTED`: core cannot recover here; `R_DENIED`: another principal's row; `R_NOT_FOUND`;
/// `R_RATE_LIMITED`: the instance's live-work cap).
pub trait DurableWork: Send + Sync + 'static {
    /// WORK_OPEN (the target already matched to a ROUTE_RECOVERY route). Ok = the reference text.
    fn open<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        target: &'a str,
    ) -> BoxFut<'a, Result<Box<str>, u32>>;
    /// WORK_FIND: (WORK_LIVE | WORK_SETTLED, the row's target).
    fn find<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(u32, Box<str>), u32>>;
    /// WORK_SETTLE (idempotent).
    fn settle<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(), u32>>;
    /// WORK_OPEN of a RUN (RUN-ONCE-WIRE): the run opened with no store call, its binding pushed to the money book
    /// in the same call that takes its live charge, then the create waits (at most to `deadline`) for its binding
    /// and work row to commit. Ok = the reference text: only then may the paid create go. The default is
    /// `R_UNSUPPORTED` (core cannot bill a run here: nothing is dispatched).
    fn open_run<'a>(
        &'a self,
        _plane: &'a Caller<'_>,
        _principal: &'a [u8],
        _target: &'a str,
        _lifetime_s: u32,
        _payer: RunBinding,
        _deadline: Instant,
    ) -> BoxFut<'a, Result<Box<str>, u32>> {
        Box::pin(std::future::ready(Err(R_UNSUPPORTED)))
    }
    /// The scheduler side (§12.24 step 3): live rows of this instance not held by a running recovery session. Each
    /// `RecoveryWork` releases its hold when it drops.
    fn recoverable<'a>(
        &'a self,
        plane: &'a Caller<'_>,
    ) -> BoxFut<'a, Result<Vec<crate::host_services::RecoveryWork>, &'static str>>;
}

/// The production [`WorkDecider`] (§12.24): the checks core owns, then [`DurableWork`]. OPEN needs a target on one
/// of the instance's ROUTE_RECOVERY routes (`recovers`), else `R_INVALID`; FIND and SETTLE need a reference. FIND
/// and SETTLE answer another principal's reference exactly as an unknown one (`R_NOT_FOUND`). The
/// verified-principal rule is the resolver's: a WORK with no principal never reaches here.
pub struct DurableDecider {
    work: Arc<dyn DurableWork>,
    recovers: Box<dyn Fn(&str) -> bool + Send + Sync>,
}

impl DurableDecider {
    /// `recovers` says whether a path-and-query target matches one of the instance's ROUTE_RECOVERY patterns.
    #[must_use]
    pub fn new(
        work: Arc<dyn DurableWork>,
        recovers: Box<dyn Fn(&str) -> bool + Send + Sync>,
    ) -> Self {
        Self { work, recovers }
    }
}

impl WorkDecider for DurableDecider {
    fn decide<'a>(
        &'a self,
        who: &'a Namespace,
        intent: &'a WorkIntent<'a>,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(self.decided(who, intent))
    }

    /// A RUN's WORK_OPEN: the same target check as any open, then [`DurableWork::open_run`], waiting at most to
    /// the request's deadline (else the host's own ceiling).
    fn open_run<'a>(
        &'a self,
        who: &'a Namespace,
        intent: &'a WorkIntent<'a>,
        open: RunOpen,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(async move {
            let Some(target) = intent.target.filter(|t| (self.recovers)(t)) else {
                return WorkOutcome::refused(R_INVALID);
            };
            let plane = who.caller();
            let deadline = open.deadline.unwrap_or(plane.deadline);
            match self
                .work
                .open_run(
                    &plane,
                    intent.identity,
                    target,
                    open.lifetime_s,
                    open.payer,
                    deadline,
                )
                .await
            {
                Ok(reference) => WorkOutcome {
                    status: 0,
                    state: WORK_LIVE,
                    reference: Cow::Owned(reference.into()),
                    target: Cow::Borrowed(""),
                },
                Err(code) => WorkOutcome::refused(code),
            }
        })
    }
}

impl DurableDecider {
    async fn decided<'a>(
        &'a self,
        who: &'a Namespace,
        intent: &'a WorkIntent<'a>,
    ) -> WorkOutcome<'a> {
        let plane = who.caller();
        match intent.op {
            WORK_OPEN => {
                let Some(target) = intent.target.filter(|t| (self.recovers)(t)) else {
                    return WorkOutcome::refused(R_INVALID);
                };
                match self.work.open(&plane, intent.identity, target).await {
                    Ok(reference) => WorkOutcome {
                        status: 0,
                        state: WORK_LIVE,
                        reference: Cow::Owned(reference.into()),
                        target: Cow::Borrowed(""),
                    },
                    Err(code) => WorkOutcome::refused(code),
                }
            }
            WORK_FIND => {
                let Some(reference) = intent.reference else {
                    return WorkOutcome::refused(R_INVALID);
                };
                match self.work.find(&plane, intent.identity, reference).await {
                    Ok((state, target)) => WorkOutcome {
                        status: 0,
                        state,
                        reference: Cow::Borrowed(reference),
                        target: Cow::Owned(target.into()),
                    },
                    // Another principal's reference answers exactly as one that names no row: FIND is no oracle
                    // for which references exist.
                    Err(R_DENIED | R_NOT_FOUND) => WorkOutcome::refused(R_NOT_FOUND),
                    Err(code) => WorkOutcome::refused(code),
                }
            }
            WORK_SETTLE => {
                let Some(reference) = intent.reference else {
                    return WorkOutcome::refused(R_INVALID);
                };
                match self.work.settle(&plane, intent.identity, reference).await {
                    Ok(()) => WorkOutcome {
                        status: 0,
                        state: WORK_SETTLED,
                        reference: Cow::Borrowed(""),
                        target: Cow::Borrowed(""),
                    },
                    // As FIND: SETTLE is no oracle for which references exist.
                    Err(R_DENIED | R_NOT_FOUND) => WorkOutcome::refused(R_NOT_FOUND),
                    Err(code) => WorkOutcome::refused(code),
                }
            }
            _ => WorkOutcome::refused(R_INVALID),
        }
    }
}

/// No recovery runtime: every WORK is `R_UNSUPPORTED`.
pub struct NoWork;

impl WorkDecider for NoWork {
    fn decide<'a>(
        &'a self,
        _: &'a Namespace,
        _: &'a WorkIntent<'a>,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(std::future::ready(WorkOutcome::unsupported()))
    }
}

impl<R: PluginRecords> KernelIntents<R> {
    #[must_use]
    pub fn new(
        records: Arc<R>,
        push: Arc<StorePushQueue>,
        signals: Arc<dyn SessionSignals>,
        who: Namespace,
    ) -> Self {
        let judge_allowance = JudgeAllowance::new(&who.name);
        let run_refusals = RunRefusals::new(&who.name);
        Self {
            records,
            held: None,
            push,
            signals,
            work: Arc::new(NoWork),
            services: Services::default(),
            who,
            retain_max: 0,
            admin_routes: Box::default(),
            media_routes: Box::default(),
            ticket_prefix: Box::default(),
            judge_allowance,
            walk_refusals: super::port_session::WalkRefusals::new(),
            run_usage: Arc::new(RefusedRuns),
            run_refusals,
        }
    }

    /// The run money sink (RUN-ONCE-WIRE): a RUN_USAGE this instance's run is stated by its finder (or its own
    /// recovery poll) is handed to `sink`. Assembly installs the node's money sink when its money book is bound.
    #[must_use]
    pub fn with_run_usage(mut self, sink: Arc<dyn RunUsageSink>) -> Self {
        self.run_usage = sink;
        self
    }

    /// WORK is decided by `work` instead of refused.
    #[must_use]
    pub fn with_work(mut self, work: Arc<dyn WorkDecider>) -> Self {
        self.work = work;
        self
    }

    /// The kernel services the grant intents run on (ENTITLE, JUDGE, ...); one not installed answers fail-closed.
    #[must_use]
    pub fn with_services(mut self, services: Services) -> Self {
        self.services = services;
        self
    }

    /// The plane's D_RETAIN_MAX: an LK_RETAIN STORE keeps at most `max` such records for this instance, across
    /// every caller scope, the oldest-written out first. 0 (the default) = the plane states none: the STORE fails.
    #[must_use]
    pub fn with_retain_max(mut self, max: u64) -> Self {
        self.retain_max = max;
        self
    }

    /// The instance's ROUTE_ADMIN route ids (the operator's admin routes): a set-health intent on any other route
    /// is `R_DENIED`. None (the default): every set-health intent is denied.
    #[must_use]
    pub fn with_admin_routes(mut self, routes: Box<[u32]>) -> Self {
        self.admin_routes = routes;
        self
    }

    /// The instance's routes that declare D_ROUTE_MEDIA (`PortDriver::media_routes`): an offer on any other
    /// route is P_RV_FAILED before the media service is asked, and no leg is dialled for one. None (the
    /// default): every route is closed.
    #[must_use]
    pub fn with_media_routes(
        mut self,
        routes: Box<[(u32, busbar_ports::plane::RouteMedia)]>,
    ) -> Self {
        self.media_routes = routes;
        self
    }

    /// The instance's own declared ticket prefix (`[A-Za-z0-9_-]`, at most 16 bytes): what leads every ticket it
    /// mints. None (the default): core assigns none, and a mint under any prefix but the empty one is refused.
    #[must_use]
    pub fn with_ticket_prefix(mut self, prefix: &str) -> Self {
        self.ticket_prefix = prefix.into();
        self
    }

    /// The plane declares held push (D_HELD_PUSH, `PortDriver::held_push`): its instance's held-target table is
    /// made here, once (assembly time). Not declared: none, and no table, refresh or drain exists for it.
    #[must_use]
    pub fn with_held_push(mut self, declared: bool) -> Self {
        self.held = declared.then(|| self.push.held_table(&self.who.caller()));
        self
    }
}

/// The instance's destination judge as a SET's address judge: asked only after the setter stands.
struct SetJudge<'k, R: PluginRecords>(&'k KernelIntents<R>);

impl<R: PluginRecords> crate::push::held::Judge for SetJudge<'_, R> {
    fn judge<'a>(&'a self, url: &'a str) -> BoxFut<'a, u32> {
        self.0.judge(
            url,
            busbar_plugin_sdk::need::egress::OPEN_WEB,
            busbar_plugin_sdk::plane::JUDGE_RESOLVE
                | busbar_plugin_sdk::plane::JUDGE_REFUSE_PRIVATE,
        )
    }
}

impl<R: PluginRecords> KernelIntents<R> {
    /// One LOOKUP, asked of the records as `who` (whose deadline bounds the store's wait).
    fn read<'a>(
        &'a self,
        who: Caller<'a>,
        scope: Scope,
        flags: u32,
        limit: u32,
        key: &'a [u8],
        looked: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            if flags & LK_CHAIN != 0 {
                let (chain, after) = busbar_plugin_sdk::host_side::codec::plane::lookup_chain(key)
                    .ok_or(RecordsDenied::Invalid)?;
                // A chain hit's key is the chain key then the entry's sequence number (the sdk's `chain_seq`).
                let read = self
                    .records
                    .chain(&who, scope, chain, after, limit, &mut |seq, entry| {
                        looked.push(
                            &[
                                chain,
                                &busbar_plugin_sdk::host_side::codec::plane::chain_seq(seq),
                            ],
                            entry,
                        );
                    })
                    .await?;
                looked.chain = Some((read.len, read.broken_at));
            } else if flags & LK_PREFIX != 0 {
                self.records
                    .list(&who, scope, key, limit, &mut |k, v| {
                        looked.push(&[k], v);
                    })
                    .await?;
            } else {
                // One hit, and only when the store says found: the value the store handed last.
                let mark = looked.mark();
                let found = self
                    .records
                    .get(&who, scope, key, &mut |v| {
                        looked.rewind(mark);
                        looked.push(&[key], v);
                    })
                    .await?;
                if !found {
                    looked.rewind(mark);
                }
            }
            Ok(())
        })
    }
}

impl<R: PluginRecords> IntentHost for KernelIntents<R> {
    fn walk_refusals(&self) -> Option<&super::port_session::WalkRefusals> {
        Some(&self.walk_refusals)
    }
    fn lookup<'a>(
        &'a self,
        scope: Scope,
        flags: u32,
        limit: u32,
        key: &'a [u8],
        looked: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.read(self.who.caller(), scope, flags, limit, key, looked)
    }

    fn lookup_within<'a>(
        &'a self,
        deadline: Instant,
        scope: Scope,
        flags: u32,
        limit: u32,
        key: &'a [u8],
        looked: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.read(
            self.who.caller_until(deadline),
            scope,
            flags,
            limit,
            key,
            looked,
        )
    }

    fn store<'a>(
        &'a self,
        scope: Scope,
        flags: u32,
        ttl_s: u64,
        key: &'a [u8],
        value: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            if key.len() > MAX_KEY || value.len() > MAX_VALUE {
                return Err(RecordsDenied::TooLarge);
            }
            let who = self.who.caller();
            if flags & LK_CHAIN != 0 {
                if ttl_s != 0 {
                    return Err(RecordsDenied::Invalid);
                }
                return self
                    .records
                    .append(&who, scope, key, value)
                    .await
                    .map(|_| ());
            }
            if flags & LK_RETAIN != 0 {
                if self.retain_max == 0 {
                    return Err(RecordsDenied::Invalid);
                }
                return self
                    .records
                    .put_retained(&who, scope, key, value, ttl_s, self.retain_max)
                    .await;
            }
            self.records.put(&who, scope, key, value, ttl_s).await
        })
    }

    fn delete<'a>(&'a self, scope: Scope, key: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            let who = self.who.caller();
            self.records.del(&who, scope, key).await
        })
    }

    fn commit<'a>(
        &'a self,
        scope: Scope,
        ops: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(async move {
            let who = self.who.caller();
            self.records.commit(&who, scope, ops).await
        })
    }

    fn work<'a>(&'a self, intent: &'a WorkIntent<'a>) -> BoxFut<'a, WorkOutcome<'a>> {
        self.work.decide(&self.who, intent)
    }

    fn open_run<'a>(
        &'a self,
        intent: &'a WorkIntent<'a>,
        open: RunOpen,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        self.work.open_run(&self.who, intent, open)
    }

    fn push<'a>(&'a self, ttl_s: u64, recs: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            let who = self.who.caller();
            self.push.enqueue(&who, ttl_s, recs).await
        })
    }

    fn push_target<'a>(
        &'a self,
        setter: Option<crate::push::held::Setter<'a>>,
        flags: u32,
        ttl_s: u64,
        recs: &'a [u8],
    ) -> BoxFut<'a, Result<Option<Box<str>>, u32>> {
        use crate::push::held::Refusal;
        Box::pin(async move {
            // Unconfigured = absent: a plane that declares no held push holds no target.
            if self.held.is_none() {
                return Err(R_UNSUPPORTED);
            }
            let who = self.who.caller();
            let done = match flags {
                // The address is judged at SET as a plane's JUDGE is (resolved, private reach refused), only once
                // the setter stands (no resolution for a caller who cannot SET), and again at every delivery by
                // the connector's guard on the address dialled.
                0 => self
                    .push
                    .set_target(&who, setter.as_ref(), ttl_s, recs, SetJudge(self))
                    .await
                    .map(Some),
                PT_DELETE => self
                    .push
                    .delete_target(&who, setter.as_ref(), recs)
                    .await
                    .map(|()| None),
                _ => Err(Refusal::Invalid),
            };
            done.map_err(Refusal::status)
        })
    }

    fn judge_push_target<'a>(
        &'a self,
        setter: Option<crate::push::held::Setter<'a>>,
        flags: u32,
        ttl_s: u64,
        recs: &'a [u8],
    ) -> BoxFut<'a, Result<crate::push::held::JudgedTarget, u32>> {
        use crate::push::held::Refusal;
        Box::pin(async move {
            // Unconfigured = absent: a plane that declares no held push holds no target.
            if self.held.is_none() {
                return Err(R_UNSUPPORTED);
            }
            let who = self.who.caller();
            // Judged as `push_target` judges it, the address resolved only once the setter stands; nothing
            // is written until the admission writes it (`write_push_target`).
            let judged = match flags {
                0 => {
                    self.push
                        .judge_set_target(&who, setter.as_ref(), ttl_s, recs, SetJudge(self))
                        .await
                }
                PT_DELETE => {
                    self.push
                        .judge_delete_target(&who, setter.as_ref(), recs)
                        .await
                }
                _ => Err(Refusal::Invalid),
            };
            judged.map_err(Refusal::status)
        })
    }

    fn write_push_target(
        &self,
        judged: crate::push::held::JudgedTarget,
    ) -> BoxFut<'_, Result<(), u32>> {
        Box::pin(async move {
            if self.held.is_none() {
                return Err(R_UNSUPPORTED);
            }
            let who = self.who.caller();
            self.push
                .write_judged_target(&who, judged)
                .await
                .map_err(crate::push::held::Refusal::status)
        })
    }

    fn push_held(&self, recs: &[u8]) -> Result<(), u32> {
        let Some(held) = &self.held else {
            return Err(R_UNSUPPORTED);
        };
        held.admit(recs).map_err(crate::push::held::Refusal::status)
    }

    fn signal(&self, key: &[u8], subject: Option<[u8; 32]>) {
        self.signals
            .signal(self.who.instance, key, subject, P_SIGNAL, key);
    }

    fn signal_command(&self, authority: &crate::channels::authority::ChannelAuthority, key: &[u8]) {
        self.signals
            .signal_command(self.who.instance, authority, key, P_SIGNAL, key);
    }

    fn entitle(&self, identity: &[u8], grant: &str) -> bool {
        self.services
            .entitlements
            .as_ref()
            .is_some_and(|e| e.check(&self.who.caller(), identity, grant))
    }

    fn entitle_admitted(
        &self,
        identity: &[u8],
        admitted: Option<&Arc<busbar_contract::records::VirtualKey>>,
        grant: &str,
    ) -> bool {
        self.services
            .entitlements
            .as_ref()
            .is_some_and(|e| e.check_admitted(&self.who.caller(), identity, admitted, grant))
    }

    fn judge<'a>(&'a self, dest: &'a str, class: u32, flags: u32) -> BoxFut<'a, u32> {
        Box::pin(async move {
            let who = self.who.caller();
            let judge = self
                .services
                .judge
                .clone()
                .unwrap_or_else(PlaneJudge::unavailable);
            judge
                // The intent's one clock reading (`who.mono_ns`) is the allowance's time: none is read here.
                .judge_as(
                    &self.judge_allowance,
                    who.mono_ns,
                    dest,
                    class,
                    flags,
                    who.deadline,
                )
                .await
        })
    }

    fn mint<'a>(&'a self, m: TicketMint<'a>) -> BoxFut<'a, Result<(Box<str>, u64), u32>> {
        Box::pin(async move {
            let tickets = self.services.tickets.as_ref().ok_or(R_UNSUPPORTED)?;
            // The prefix is the instance's own (declared, or core's assignment), never one a mint names per
            // call: empty asks for the instance's own, any other must be it, so no plane mints tickets that look
            // like another's.
            let prefix = match m.prefix {
                "" => &*self.ticket_prefix,
                asked if asked == &*self.ticket_prefix => asked,
                _ => return Err(R_INVALID),
            };
            let who = self.who.caller();
            tickets
                .mint(&who, TicketMint { prefix, ..m })
                .await
                .map_err(|denied| denied_status(&denied))
        })
    }

    fn sight<'a>(
        &'a self,
        party: &'a str,
        catalog: Option<[u8; 32]>,
        items: &'a [(&'a str, [u8; 32])],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            let book = self
                .services
                .trust
                .as_ref()
                .ok_or(RecordsDenied::Unavailable)?;
            let who = self.who.caller();
            book.sight(&who, party, catalog, items).await
        })
    }

    fn trust_serves(&self, party: &str, item: Option<(&str, Option<[u8; 32]>)>) -> u32 {
        match &self.services.trust {
            Some(book) => book.serves(&self.who.caller(), party, item),
            None => DISTRUST_UNKNOWN,
        }
    }

    fn trust_state(&self, party: &str, items: &mut TrustItems) -> (u32, Option<[u8; 32]>) {
        let Some(book) = &self.services.trust else {
            return (DISTRUST_UNKNOWN, None);
        };
        book.state(&self.who.caller(), party, &mut |item| items.push(&item))
    }

    fn trust_verify(
        &self,
        party: &str,
        payload: &[u8],
        signatures: &[u8],
        named: &mut String,
    ) -> u32 {
        let Some(book) = &self.services.trust else {
            return SIGNED_MALFORMED_ROOT;
        };
        book.verify(&self.who.caller(), party, payload, signatures, named)
    }

    fn set_health(&self, route: u32, set: &str) -> Result<MemberSetHealth, u32> {
        if !self.admin_routes.contains(&route) {
            return Err(R_DENIED);
        }
        self.services
            .sets
            .as_ref()
            .ok_or(R_UNSUPPORTED)?
            .set_health(set)
    }

    fn route_media(&self, route: u32) -> Option<busbar_ports::plane::RouteMedia> {
        self.media_routes
            .iter()
            .find(|(declared, _)| *declared == route)
            .map(|(_, policy)| *policy)
    }

    fn rendezvous_accept<'a>(
        &'a self,
        route: u32,
        offer: &'a str,
    ) -> BoxFut<'a, Result<RendezvousAnswer, RecordsDenied>> {
        Box::pin(async move {
            let media = self
                .services
                .media
                .as_ref()
                .ok_or(RecordsDenied::Unavailable)?;
            let (local, bridge) = media.accept(route, offer).await?;
            Ok((local, Box::new(MediaHeld::new(bridge)) as Box<dyn Held>))
        })
    }

    fn rendezvous_dial<'a>(
        &'a self,
        route: u32,
        opening: &'a [u8],
    ) -> BoxFut<'a, Result<RendezvousAnswer, RecordsDenied>> {
        dial_on(self.services.media.as_deref(), route, opening)
    }

    /// GEMLEAK: the unsent run's close, handed to the assembled sink as one inbox push (no store call). A
    /// reference that names no run of this instance, or a sink that takes nothing, leaves it to its ceiling.
    fn run_unsent(&self, run: &str) {
        let Some(run) = crate::host_work::parse_reference(run.as_bytes())
            .and_then(|reference| RunId::new(&self.who.name, reference).ok())
        else {
            return;
        };
        if !self.run_usage.unsent(run) {
            tracing::warn!(
                instance = %self.who.name,
                "a run whose create never reached the far end was not closed now (no money book, or its inbox full): it closes at its ceiling"
            );
        }
    }

    fn run_refusals(&self) -> Option<&RunRefusals> {
        Some(&self.run_refusals)
    }

    /// RUN_USAGE (ruling (d)): taken only for a run THIS plugin instance opened. With a caller, only when that
    /// caller finds the run: the instance's own WORK_FIND, decided by its [`WorkDecider`] on `who` exactly as a
    /// WORK_FIND the caller stated (another instance's run, or another principal's, answers as no run). A
    /// recovery poll has no caller: it is checked by instance alone, the run being the one of this instance's
    /// rows core polled. The check is handed to the assembled sink unpolled: [`RefusedRuns`] (no money book)
    /// refuses with no lookup; the money sink awaits it, then pushes once.
    fn run_usage<'a>(&'a self, statement: &'a RunStatement<'a>) -> BoxFut<'a, RunStated> {
        let owned: RunOwned<'a> = Box::pin(async move {
            match statement.caller {
                RunCaller::Recovery { polled } => !polled.is_empty() && polled == statement.run,
                RunCaller::Principal(identity) => {
                    let find = WorkIntent {
                        op: WORK_FIND,
                        target: None,
                        reference: Some(statement.run),
                        identity,
                    };
                    self.work.decide(&self.who, &find).await.status == 0
                }
            }
        });
        self.run_usage.state(&self.who, statement, owned)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_intents_tests.rs"]
mod tests;

/// RUN-ONCE (IX-B): the USAGE rows of an answer that states RUN_USAGE are the run's, never the stating unit's.
#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod run_usage_tests {
    use super::super::port_session::{Answer, UsageItem, Violation};
    use super::{route_run_usage, Intent, RunFees};

    fn usage(class: &str, amount: u64) -> UsageItem {
        UsageItem {
            class: class.into(),
            amount,
        }
    }

    /// An answer with `rows` as its USAGE and one RUN_USAGE per run id in `runs`.
    fn stating(rows: Vec<UsageItem>, runs: &[&str]) -> Answer {
        let mut answer = Answer::default();
        answer.usage = rows;
        for run in runs {
            let run = answer.lent.put(run.as_bytes());
            answer.intents.push(Intent::RunUsage {
                run,
                evidence: [3; 32],
                rows: Vec::new(),
            });
        }
        answer
    }

    #[test]
    fn the_usage_of_a_run_usage_answer_leaves_the_stating_unit_for_the_run() {
        let rows = vec![usage("widgets", 18), usage("gadgets", 8)];
        let mut answer = stating(rows.clone(), &["wk-1"]);
        route_run_usage(&mut answer, RunFees::default()).expect("one RUN_USAGE with reported rows");
        assert!(
            answer.usage.is_empty(),
            "the stating unit bills none of the run's usage"
        );
        let [Intent::RunUsage {
            run,
            evidence,
            rows: stated,
        }] = answer.intents.as_slice()
        else {
            panic!(
                "the RUN_USAGE intent stays, carrying the rows: {:?}",
                answer.intents
            );
        };
        assert_eq!(answer.lent.text(*run), "wk-1");
        assert_eq!(*evidence, [3; 32]);
        // Every row the answer stated, one per class, in class order (`route_run_usage`).
        assert_eq!(*stated, vec![rows[1].clone(), rows[0].clone()]);
    }

    #[test]
    fn usage_without_run_usage_stays_on_the_stating_unit() {
        let rows = vec![usage("widgets", 18)];
        let mut answer = stating(rows.clone(), &[]);
        route_run_usage(&mut answer, RunFees::default()).expect("no RUN_USAGE");
        assert_eq!(answer.usage, rows);
        assert!(answer.intents.is_empty());
    }

    #[test]
    fn a_second_run_usage_in_one_answer_is_refused() {
        let mut answer = stating(vec![usage("widgets", 18)], &["wk-1", "wk-2"]);
        assert_eq!(
            route_run_usage(&mut answer, RunFees::default()),
            Err(Violation::BadRecords),
            "at most one RUN_USAGE per answer"
        );
    }

    #[test]
    fn a_run_final_is_the_latest_row_of_a_thing_never_a_sum() {
        let mut answer = stating(
            vec![usage("widgets", u64::MAX), usage("widgets", 1)],
            &["wk-1"],
        );
        route_run_usage(&mut answer, RunFees::default())
            .expect("nothing sums, so nothing overflows");
        let [Intent::RunUsage { rows, .. }] = answer.intents.as_slice() else {
            panic!("one RUN_USAGE intent");
        };
        assert_eq!(
            *rows,
            vec![usage("widgets", 1)],
            "the later row replaces the earlier"
        );
    }

    #[test]
    fn a_thing_stated_twice_in_a_run_final_keeps_its_latest_total() {
        let mut answer = stating(
            vec![
                usage("widgets", 10),
                usage("gadgets", 8),
                usage("widgets", 8),
            ],
            &["wk-1"],
        );
        route_run_usage(&mut answer, RunFees::default()).expect("one RUN_USAGE");
        let [Intent::RunUsage { rows, .. }] = answer.intents.as_slice() else {
            panic!("one RUN_USAGE intent");
        };
        assert_eq!(
            *rows,
            vec![usage("gadgets", 8), usage("widgets", 8)],
            "one row per class, its latest total, in class order"
        );
    }

    #[test]
    fn a_run_final_with_no_usage_rows_is_a_zero_final() {
        let mut answer = stating(Vec::new(), &["wk-1"]);
        route_run_usage(&mut answer, RunFees::default()).expect("a terminal run that used nothing");
        let [Intent::RunUsage { rows, .. }] = answer.intents.as_slice() else {
            panic!("one RUN_USAGE intent");
        };
        assert!(rows.is_empty());
    }

    // R13-RUNBILL (Q1, 2A-move c1/c2): the rows of the plane's declared fee-unit classes are the answering
    // request's fee report and stay on it; only the other rows are the run's usage. Executor: none (sync).

    /// The plane's declared classes: the fee unit first, then two usage classes.
    fn declared() -> Vec<busbar_ports::plane::UsageClass> {
        [busbar_contract::plane::PER_REQUEST, "widgets", "gadgets"]
            .into_iter()
            .map(|class| busbar_ports::plane::UsageClass {
                class: class.into(),
                expected_units: None,
            })
            .collect()
    }

    /// The declared fee unit, as its driver binds it: index 0 of [`declared`].
    const FEE_UNITS: &[u32] = &[0];

    fn caller(classes: &[busbar_ports::plane::UsageClass]) -> RunFees<'_> {
        RunFees {
            classes,
            fee_units: FEE_UNITS,
            recovery: false,
        }
    }

    fn recovery(classes: &[busbar_ports::plane::UsageClass]) -> RunFees<'_> {
        RunFees {
            recovery: true,
            ..caller(classes)
        }
    }

    #[test]
    fn a_declared_fee_unit_row_stays_on_the_answering_request_and_only_the_other_rows_are_the_runs()
    {
        let classes = declared();
        let fee = usage(busbar_contract::plane::PER_REQUEST, 1);
        let rows = vec![fee.clone(), usage("widgets", 18), usage("gadgets", 8)];
        let mut answer = stating(rows.clone(), &["wk-1"]);
        route_run_usage(&mut answer, caller(&classes)).expect("one RUN_USAGE with reported rows");
        assert_eq!(
            answer.usage,
            vec![fee],
            "the fee-unit row is the stating request's fee report: it stays on the unit, so its fee is kept"
        );
        let [Intent::RunUsage { rows: stated, .. }] = answer.intents.as_slice() else {
            panic!("one RUN_USAGE intent: {:?}", answer.intents);
        };
        // The run's rows (what its receipt digest is taken over) carry no fee-unit class.
        assert_eq!(*stated, vec![rows[2].clone(), rows[1].clone()]);
    }

    #[test]
    fn the_latest_rule_leaves_the_fee_unit_rows_on_the_request() {
        let classes = declared();
        // Fee-unit rows are the request's to judge (as every LEDGER row is), not the run's.
        let mut answer = stating(
            vec![
                usage(busbar_contract::plane::PER_REQUEST, u64::MAX),
                usage(busbar_contract::plane::PER_REQUEST, 1),
                usage("widgets", 18),
            ],
            &["wk-1"],
        );
        route_run_usage(&mut answer, caller(&classes))
            .expect("the fee-unit rows are not the run's");
        assert_eq!(
            answer.usage,
            vec![
                usage(busbar_contract::plane::PER_REQUEST, u64::MAX),
                usage(busbar_contract::plane::PER_REQUEST, 1),
            ]
        );
        // The run's own rows: the latest of a thing stands.
        let mut answer = stating(
            vec![
                usage(busbar_contract::plane::PER_REQUEST, 1),
                usage("widgets", u64::MAX),
                usage("widgets", 1),
            ],
            &["wk-1"],
        );
        route_run_usage(&mut answer, caller(&classes)).expect("nothing sums");
        let [Intent::RunUsage { rows, .. }] = answer.intents.as_slice() else {
            panic!("one RUN_USAGE intent");
        };
        assert_eq!(*rows, vec![usage("widgets", 1)]);
    }

    #[test]
    fn a_fee_unit_row_on_a_recovery_answer_is_bad_records() {
        let classes = declared();
        for runs in [&["wk-1"][..], &[][..]] {
            let mut answer = stating(
                vec![
                    usage(busbar_contract::plane::PER_REQUEST, 1),
                    usage("widgets", 18),
                ],
                runs,
            );
            assert_eq!(
                route_run_usage(&mut answer, recovery(&classes)),
                Err(Violation::BadRecords),
                "a recovery poll has no caller, so no request to hold a fee (RUN_USAGE: {runs:?})"
            );
        }
    }

    #[test]
    fn a_recovery_answer_with_no_fee_unit_row_hands_the_run_every_row() {
        let classes = declared();
        let rows = vec![usage("widgets", 18)];
        let mut answer = stating(rows.clone(), &["wk-1"]);
        route_run_usage(&mut answer, recovery(&classes)).expect("a recovery final");
        assert!(answer.usage.is_empty());
        let [Intent::RunUsage { rows: stated, .. }] = answer.intents.as_slice() else {
            panic!("one RUN_USAGE intent");
        };
        assert_eq!(*stated, rows);
    }
}
