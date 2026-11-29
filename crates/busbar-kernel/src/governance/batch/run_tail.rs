// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RUN-ONCE BILLING, the money side (design RUN-ONCE-BILLING with its AMENDMENT A-G, row IX-D).
//! Kind-neutral: a RUN is any long-running or background work a plane opened (its run id is the
//! work id); core names no provider and no plane.
//!
//! THE BINDING (amendment A). When a run is created, core appends ONE binding row to the node's
//! money candidate, keyed by the run id, holding the payer: the creator's charge chain (its
//! buckets, in chain order), the lane the create was admitted on and the member (the creator's key
//! id, the metering row's key). The plane never sees it and cannot state another payer. It is
//! written `Absent`: a duplicate create cannot bind twice. It lives in core's money namespace
//! ([`RUN_MONEY`]), never in the plane's work record, so the money candidate never spans the work
//! dataset.
//!
//! THE RUN TAIL (rule 4). The request that reads the run's terminal snapshot states its USAGE rows
//! once (the RUN_USAGE answer record: run id + evidence digest). Core does not put them on that
//! request's bill: [`RunTail::stated`] builds a [`MoneyTail`] ADDRESSED TO THE BINDING'S CELLS
//! (every bucket of the payer chain, on the binding's lane), in the window and cohort of the
//! stating request's admitted reading (amendment G), and its metering row under the member, priced
//! by the stating node's rate card (the version is in the metering identity, rule 6).
//!
//! THE RECEIPT (rule 5, amendment F). Beside the binding, keyed by the same run id, one receipt row
//! is written `Absent` in the SAME candidate as the run tail's deltas. Its digest is
//! (run id, class, count) only ([`receipt_digest`]); the evidence digest is recorded, never
//! compared, so two honest reads of one terminal snapshot never conflict. On a condition conflict
//! the writer reads the receipts ([`read_runs`]) and judges each entry ([`RunEntry::judge`]):
//! - absent: the entry did not cause the conflict; it is sent again;
//! - present with the same digest: ALREADY APPLIED (two polls, two nodes, a retry after a lost
//!   reply): the run tail is dropped, counted, nothing billed twice;
//! - present with a DIFFERENT digest: REFUSED (a final snapshot is final; a later change is an
//!   admin correction): dropped, counted, nothing billed twice, nothing silently replaced;
//! - present and closed unread (the ceiling passed, amendment D; the plane stated the usage
//!   unreadable; or the create never reached the far end, GEMLEAK): any later final is ALREADY
//!   APPLIED, counted, bills nothing.
//!
//! THE CEILING (amendment D). At the run's expiry the tick closes it ONCE with
//! [`RunTail::closed`] (reason [`UnreadReason::Expired`]): no money (the create fee is already
//! billed), a receipt with the usage-unread mark, under the same `Absent` receipt.
//!
//! SETTLE ON COMMIT (amendment E). Core settles the work when its receipt is committed, never the
//! plane: the writer hands every decided entry to [`RunBook`], and the work host takes them with
//! [`RunBook::settle`] (the hook); [`RunEnd::receipted`] says whether a receipt is in the store.
//!
//! A FINAL WITH NO BINDING (review point 7): a statement is held ([`RunBook::state`]) until the
//! tick looks its binding up ([`RunBook::resolve`]); with none committed it is refused, coded
//! `RUN_RECEIPT_REFUSED` and counted, never billed to the stating caller. THE CREATE WAITS ON THE
//! BINDING (point 3): [`RunBook::bound`] answers from the COMMITTED set only.
//!
//! The money candidate itself is MW's (`final_flush::commit::MoneyWriter`): each [`RunEntry`]
//! boards it as one Rider ([`RunBook::board`] -> [`Boarding`]: its `Absent` predicate joins W's,
//! its money folds with the node's tails), and its end is told back by id ([`RunBook::rode`]). A
//! conflicted rider leaves the batch with what was read and is judged alone: it never poisons the
//! batch, and a second close of a run already riding is judged against it, never boarded beside
//! it (one candidate never names a row twice). Every refusal is coded BUSBAR-8035 once.
//!
//! PRODUCTION CALLERS (RUN-ONCE-WIRE): the node's money book (root `durability::money_tails`,
//! `TailBook`) owns the [`RunBook`] beside MW's writer and drives it every tick: the run inbox
//! ([`RunOp`]: a create's binding pushed by `StoreWork::open_billed_run`, a final pushed by the
//! node's run sink `MoneyRuns`) applied with [`RunBook::apply`], the finals resolved with
//! [`RunBook::resolve_with`] (the binding read beside the tick, [`read_bindings`]), and the entries
//! boarded, told back and settled through `run_riders`. The items are `pub` on the lib seam because
//! that caller is in the root crate.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::count::Count;
use busbar_contract::digest::sha256;
use busbar_contract::persistence::{
    Address, ExpectedValue, NamespaceId, Predicate, Read, ReadResult,
};
use busbar_contract::Secret;

use super::tail::{
    CellKey, MeterDelta, MoneyTail, Segment, TailError, MAX_METER_UNITS, MAX_TAIL_TEXT,
};
use crate::governance::{MeterIdentity, MeterKey};
use crate::host_work::{reference_text, Reference};
use crate::persistence::facade::CoreStore;
use crate::persistence::keys;

/// Core's run money rows: the binding and the receipt of every run, keyed by the run id. Written by
/// whichever node creates or states the run; every row is written `Absent`, once.
pub const RUN_MONEY: NamespaceId = NamespaceId(*b"busbar.moneyrun1");
const BINDING_TAG: u8 = b'B';
const RECEIPT_TAG: u8 = b'R';
/// Version 1 (VERSIONS-ARE-155-PLUS-ONE: run money rows are born in 1.6.0): the binding carries its
/// run's ceiling (IX-C REVIEW 15:30 CHANGE 2) and RUN-ONCE-WIRE's payer group, provider and window
/// kinds. The RUN-ONCE-WIRE layout is version 1: the node's money book writes version-1 rows in
/// production, so a later layout change is a new version, never an edit in place. The dev layouts
/// before it were written only by tests or by 1.6.0 pre-release builds; a store a dev build wrote is
/// refused at boot by its manifest namespace, so no other version is ever read.
const BINDING_VERSION: u8 = 1;
const RECEIPT_VERSION: u8 = 1;
/// version | mark | reason | digest 32 | evidence 32 | node be8.
const RECEIPT_BYTES: usize = 1 + 1 + 1 + 32 + 32 + 8;
const RECEIPT_DOMAIN: &[u8] = b"busbar.run.receipt.v1";
const MARK_BILLED: u8 = 1;
const MARK_UNREAD: u8 = 2;
const REASON_NONE: u8 = 0;
const REASON_EXPIRED: u8 = 1;
const REASON_UNREADABLE: u8 = 2;
/// Appended (GEMLEAK): a run whose create never reached the far end. Never renumber the reasons above.
const REASON_UNSENT: u8 = 3;

/// The most buckets one payer chain names.
pub const MAX_RUN_CHAIN: usize = 64;
/// The most run entries (bindings and closes) one money candidate carries; the rest wait a tick.
pub const MAX_RUNS_PER_CANDIDATE: usize = 256;
/// THE BOOK BOUND (IX-D REVIEW 15:26 CHANGE 4): the most run entries one book holds at once
/// (stated finals, held and riding entries). Past it a request's final or binding is refused and
/// counted ([`RunStats::full`]), never dropped silently: the final is stated again by the next GET
/// or poll, and the receipt decides.
pub const MAX_BOOK_RUNS: usize = 4 * MAX_RUNS_PER_CANDIDATE;

/// Why a run row could not be built, read or judged. Nothing is written for any of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunError {
    /// The instance name is empty or too long.
    Instance,
    /// The payer chain is empty, too long, or names a bucket twice or an empty bucket.
    Chain,
    /// A lane, member, bucket or class name is empty or too long.
    Text,
    /// A stated class is negative, or more classes than one metering row carries.
    Units,
    /// A bucket of the payer chain has no window in the stating request's reading.
    Window(String),
    /// The stating node's metering identity names another member or lane than the binding.
    Payer,
    /// Usage stated with no pricing version on the stating node's metering identity (rule 6).
    Unpriced,
    /// The run tail was refused by the tail's own rules.
    Tail(TailError),
    /// A binding or receipt row that is not canonical.
    Corrupt,
    /// A row key could not be framed.
    Key,
    /// One candidate would write the same run row twice.
    Duplicate,
    /// The run rows could not be read.
    Read(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Instance => f.write_str("a run names no instance, or a name past its bound"),
            Self::Chain => {
                f.write_str("a run's payer chain is empty, too long or repeats a bucket")
            }
            Self::Text => f.write_str("a run names an empty name or a name past its bound"),
            Self::Units => f.write_str("a run states a negative class or too many classes"),
            Self::Window(bucket) => write!(
                f,
                "the stating request's reading has no window for the payer bucket {bucket}"
            ),
            Self::Payer => f.write_str("a run's usage names another payer than its binding"),
            Self::Unpriced => f.write_str("a run's usage is stated with no pricing version"),
            Self::Tail(error) => write!(f, "a run tail was refused: {error}"),
            Self::Corrupt => f.write_str("corrupt or unsupported run binding or receipt row"),
            Self::Key => f.write_str("a run row key cannot be framed"),
            Self::Duplicate => f.write_str("one money candidate names a run row twice"),
            Self::Read(error) => write!(f, "the run rows cannot be read: {error}"),
        }
    }
}

impl std::error::Error for RunError {}

fn check_text(text: &str) -> Result<(), RunError> {
    if text.is_empty() || text.len() > MAX_TAIL_TEXT {
        return Err(RunError::Text);
    }
    Ok(())
}

/// A RUN'S IDENTITY: its work id, the instance that opened it and the work reference.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunId {
    instance: String,
    reference: Reference,
}

impl RunId {
    pub fn new(instance: &str, reference: Reference) -> Result<Self, RunError> {
        if instance.is_empty() || instance.len() > MAX_TAIL_TEXT {
            return Err(RunError::Instance);
        }
        Ok(Self {
            instance: String::from(instance),
            reference,
        })
    }

    pub fn instance(&self) -> &str {
        &self.instance
    }

    pub fn reference(&self) -> &Reference {
        &self.reference
    }

    fn key(&self, tag: u8) -> Result<Vec<u8>, RunError> {
        keys::framed(tag, &[self.instance.as_bytes(), self.reference.as_slice()])
            .map_err(|_| RunError::Key)
    }
}

impl std::fmt::Display for RunId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.instance, reference_text(&self.reference))
    }
}

/// The address of `run`'s binding row.
pub fn binding_address(run: &RunId) -> Result<Address, RunError> {
    Ok(Address {
        namespace: RUN_MONEY.0,
        key: run.key(BINDING_TAG)?,
    })
}

/// The address of `run`'s receipt row (beside its binding).
pub fn receipt_address(run: &RunId) -> Result<Address, RunError> {
    Ok(Address {
        namespace: RUN_MONEY.0,
        key: run.key(RECEIPT_TAG)?,
    })
}

fn push_part(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(part);
}

/// A reader over a row value: strict, every read bounded.
struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RunError> {
        if self.bytes.len() < n {
            return Err(RunError::Corrupt);
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8, RunError> {
        self.take(1)?.first().copied().ok_or(RunError::Corrupt)
    }
    fn text(&mut self) -> Result<String, RunError> {
        let len = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| RunError::Corrupt)?);
        let len = usize::try_from(len).map_err(|_| RunError::Corrupt)?;
        if len > MAX_TAIL_TEXT {
            return Err(RunError::Corrupt);
        }
        std::str::from_utf8(self.take(len)?)
            .map(String::from)
            .map_err(|_| RunError::Corrupt)
    }
    fn end(&self) -> Result<(), RunError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(RunError::Corrupt)
        }
    }
}

/// THE BILLING BINDING of one run: who pays for it, fixed at create (decided once, RUN-ONCE-WIRE
/// ruling (b)): the payer's chain and lane and member, and the facts of the payer decided at the
/// create from the ADMITTED chain itself (never parsed from a bucket id): the payer's group (the
/// creator's `key_group` at create: whoever opened the run pays), the metering provider, and each
/// bucket's window kind (`budget_window` period), in chain order. The facts of the SPEND (the
/// window position, the era and its pricing version) are derived at the tick from the statement's
/// time ([`Self::reading_at`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunBinding {
    chain: Vec<String>,
    lane: String,
    member: String,
    /// The run's ceiling (wall ms: opened + its plane-stated lifetime; `u64::MAX` = none stated):
    /// the money writer closes a binding whose work row was never written at it (IX-C REVIEW 15:30
    /// CHANGE 2), so an orphan binding never stays in the book.
    ceiling_ms: u64,
    /// The payer's group at create (`""`: the key has none).
    group: String,
    /// The metering provider of the run's usage (`""`: none).
    provider: String,
    /// Each chain bucket's window kind, in chain order (empty: no facts stated; such a binding
    /// bills no final stated by time, [`Self::reading_at`]).
    periods: Vec<String>,
}

impl RunBinding {
    /// The creator's charge chain (its buckets, in chain order), the create's lane and the member
    /// (the creator's key id). Refused: an empty or repeating chain, an empty or oversized name.
    pub fn new(chain: Vec<String>, lane: &str, member: &str) -> Result<Self, RunError> {
        if chain.is_empty() || chain.len() > MAX_RUN_CHAIN {
            return Err(RunError::Chain);
        }
        for (at, bucket) in chain.iter().enumerate() {
            check_text(bucket).map_err(|_| RunError::Chain)?;
            if chain.iter().skip(at + 1).any(|later| later == bucket) {
                return Err(RunError::Chain);
            }
        }
        check_text(lane)?;
        check_text(member)?;
        Ok(Self {
            chain,
            lane: String::from(lane),
            member: String::from(member),
            ceiling_ms: u64::MAX,
            group: String::new(),
            provider: String::new(),
            periods: Vec::new(),
        })
    }

    /// This binding with the payer's facts decided at create (RUN-ONCE-WIRE ruling (b)): `group`
    /// (`""`: none), the metering `provider` (`""`: none) and one window kind per chain bucket,
    /// in chain order. Refused: a period count other than the chain's, or a name past its bound.
    pub fn billed(
        mut self,
        group: &str,
        provider: &str,
        periods: Vec<String>,
    ) -> Result<Self, RunError> {
        if periods.len() != self.chain.len() {
            return Err(RunError::Chain);
        }
        for period in &periods {
            check_text(period)?;
        }
        if group.len() > MAX_TAIL_TEXT || provider.len() > MAX_TAIL_TEXT {
            return Err(RunError::Text);
        }
        self.group = String::from(group);
        self.provider = String::from(provider);
        self.periods = periods;
        Ok(self)
    }

    /// This binding, for a run whose ceiling is `ceiling_ms` (wall ms: opened + lifetime).
    #[must_use]
    pub fn until(mut self, ceiling_ms: u64) -> Self {
        self.ceiling_ms = ceiling_ms;
        self
    }

    /// The run's ceiling (wall ms; `u64::MAX` when none was stated).
    pub fn ceiling_ms(&self) -> u64 {
        self.ceiling_ms
    }

    pub fn chain(&self) -> &[String] {
        &self.chain
    }

    pub fn lane(&self) -> &str {
        &self.lane
    }

    pub fn member(&self) -> &str {
        &self.member
    }

    pub fn group(&self) -> &str {
        &self.group
    }

    pub fn provider(&self) -> &str {
        &self.provider
    }

    pub fn periods(&self) -> &[String] {
        &self.periods
    }

    /// THE READING OF A FINAL STATED AT `stated_ms` (RUN-ONCE-WIRE ruling (b)), derived at the
    /// tick, never on the request: each bucket's window at that instant (its stored window kind),
    /// the era in force then (`BudgetEra::at(era_at(stated_ms))`) and its pricing version, the
    /// metering row under the member on the binding's lane with the stored provider and group.
    /// Refused ([`RunError::Window`]): a binding with no window kinds stated.
    pub fn reading_at(&self, stated_ms: u64) -> Result<RunReading, RunError> {
        if self.periods.len() != self.chain.len() {
            return Err(RunError::Window(
                self.chain.first().cloned().unwrap_or_default(),
            ));
        }
        let stated_s = stated_ms / 1000;
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "run book on the batch writer's side (beside the money tick, never per request) (derived at the tick, never on the request): one window per bucket of the binding's chain, at most MAX_RUN_CHAIN"
            )
        )]
        let windows = self
            .chain
            .iter()
            .zip(&self.periods)
            .map(|(bucket, period)| {
                (
                    bucket.clone(),
                    crate::governance::budget_window(period, stated_s),
                )
            })
            .collect();
        let raw = crate::rate_apply::era_at(stated_ms);
        let era = crate::governance::BudgetEra::at(raw, stated_s);
        let meter: MeterKey = (
            self.member.clone(),
            crate::governance::metering_bucket(stated_s),
            self.lane.clone(),
            self.provider.clone(),
            raw.effective_from,
            self.group.clone(),
            raw.entry_id
                .map(|id| id.metering_version())
                .unwrap_or_default(),
        );
        Ok(RunReading {
            windows,
            era: super::build::era_tag(era),
            meter,
        })
    }

    /// The row value: version, the chain count and buckets, the lane, the member, the ceiling
    /// (be8 wall ms; `u64::MAX` = none stated), the group, the provider, the period count and
    /// the periods.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.push(BINDING_VERSION);
        bytes.extend_from_slice(
            &u16::try_from(self.chain.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        for bucket in &self.chain {
            push_part(&mut bytes, bucket.as_bytes());
        }
        push_part(&mut bytes, self.lane.as_bytes());
        push_part(&mut bytes, self.member.as_bytes());
        bytes.extend_from_slice(&self.ceiling_ms.to_be_bytes());
        push_part(&mut bytes, self.group.as_bytes());
        push_part(&mut bytes, self.provider.as_bytes());
        bytes.extend_from_slice(
            &u16::try_from(self.periods.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        for period in &self.periods {
            push_part(&mut bytes, period.as_bytes());
        }
        bytes
    }

    /// Strict: the canonical encoding of a valid binding, nothing after it.
    pub fn decode(bytes: &[u8]) -> Result<Self, RunError> {
        let mut cursor = Cursor { bytes };
        if cursor.byte()? != BINDING_VERSION {
            return Err(RunError::Corrupt);
        }
        let count = u16::from_be_bytes(cursor.take(2)?.try_into().map_err(|_| RunError::Corrupt)?);
        let count = usize::from(count);
        if count > MAX_RUN_CHAIN {
            return Err(RunError::Corrupt);
        }
        let mut chain = Vec::with_capacity(count);
        for _ in 0..count {
            chain.push(cursor.text()?);
        }
        let lane = cursor.text()?;
        let member = cursor.text()?;
        let ceiling_ms =
            u64::from_be_bytes(cursor.take(8)?.try_into().map_err(|_| RunError::Corrupt)?);
        let group = cursor.text()?;
        let provider = cursor.text()?;
        let stated = u16::from_be_bytes(cursor.take(2)?.try_into().map_err(|_| RunError::Corrupt)?);
        let stated = usize::from(stated);
        if stated > MAX_RUN_CHAIN {
            return Err(RunError::Corrupt);
        }
        let mut periods = Vec::with_capacity(stated);
        for _ in 0..stated {
            periods.push(cursor.text()?);
        }
        cursor.end()?;
        let binding = Self::new(chain, &lane, &member).map_err(|_| RunError::Corrupt)?;
        let binding = if periods.is_empty() && group.is_empty() && provider.is_empty() {
            binding
        } else {
            binding
                .billed(&group, &provider, periods)
                .map_err(|_| RunError::Corrupt)?
        };
        Ok(binding.until(ceiling_ms))
    }
}

/// Why a run closed with its usage unread (row 11's form).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreadReason {
    /// The run's lifetime passed with no final (amendment D).
    Expired,
    /// The plane stated the run's usage unreadable (fee + zero, marked; never estimated).
    Unreadable,
    /// The run's create never reached the far end: its walk was not served and no attempt dialled it
    /// (GEMLEAK). Nothing ran at the provider, so nothing is billed; closed at the walk's end.
    Unsent,
}

/// How a run's receipt closed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMark {
    /// Its final usage was billed (possibly zero).
    Billed,
    /// Closed with no usage billed.
    Unread(UnreadReason),
}

/// THE RECEIPT of one run: written once, beside the binding, with the run tail's deltas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunReceipt {
    pub mark: RunMark,
    /// [`receipt_digest`]: (run id, class, count) only. The one value compared.
    pub digest: [u8; 32],
    /// The plane's evidence digest: recorded, never compared (amendment F).
    pub evidence: [u8; 32],
    /// The node that stated it (audit; not compared).
    pub node: u64,
}

impl RunReceipt {
    pub fn encode(&self) -> Vec<u8> {
        let (mark, reason) = match self.mark {
            RunMark::Billed => (MARK_BILLED, REASON_NONE),
            RunMark::Unread(UnreadReason::Expired) => (MARK_UNREAD, REASON_EXPIRED),
            RunMark::Unread(UnreadReason::Unreadable) => (MARK_UNREAD, REASON_UNREADABLE),
            RunMark::Unread(UnreadReason::Unsent) => (MARK_UNREAD, REASON_UNSENT),
        };
        let mut bytes = Vec::with_capacity(RECEIPT_BYTES);
        bytes.push(RECEIPT_VERSION);
        bytes.push(mark);
        bytes.push(reason);
        bytes.extend_from_slice(&self.digest);
        bytes.extend_from_slice(&self.evidence);
        bytes.extend_from_slice(&self.node.to_be_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RunError> {
        if bytes.len() != RECEIPT_BYTES {
            return Err(RunError::Corrupt);
        }
        let mut cursor = Cursor { bytes };
        if cursor.byte()? != RECEIPT_VERSION {
            return Err(RunError::Corrupt);
        }
        let mark = match (cursor.byte()?, cursor.byte()?) {
            (MARK_BILLED, REASON_NONE) => RunMark::Billed,
            (MARK_UNREAD, REASON_EXPIRED) => RunMark::Unread(UnreadReason::Expired),
            (MARK_UNREAD, REASON_UNREADABLE) => RunMark::Unread(UnreadReason::Unreadable),
            (MARK_UNREAD, REASON_UNSENT) => RunMark::Unread(UnreadReason::Unsent),
            _ => return Err(RunError::Corrupt),
        };
        let digest: [u8; 32] = cursor.take(32)?.try_into().map_err(|_| RunError::Corrupt)?;
        let evidence: [u8; 32] = cursor.take(32)?.try_into().map_err(|_| RunError::Corrupt)?;
        let node = u64::from_be_bytes(cursor.take(8)?.try_into().map_err(|_| RunError::Corrupt)?);
        cursor.end()?;
        Ok(Self {
            mark,
            digest,
            evidence,
            node,
        })
    }
}

/// THE RECEIPT DIGEST (amendment F): the run id and each stated (class, count), in class order,
/// zero classes left out. Nothing else: no evidence, no node, no window, no price.
pub fn receipt_digest(run: &RunId, units: &BTreeMap<String, Count>) -> [u8; 32] {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(RECEIPT_DOMAIN);
    push_part(&mut bytes, run.instance.as_bytes());
    bytes.extend_from_slice(&run.reference);
    for (class, n) in units {
        if n.is_zero() {
            continue;
        }
        push_part(&mut bytes, class.as_bytes());
        bytes.extend_from_slice(&n.micros().to_be_bytes());
    }
    sha256(&bytes)
}

/// ONE RUN_USAGE STATEMENT: the answer's USAGE rows (class, count) are the final usage of `run`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunUsage {
    pub run: RunId,
    /// The plane's evidence digest (recorded in the receipt, never compared).
    pub evidence: [u8; 32],
    /// The stated USAGE rows by class.
    pub units: BTreeMap<String, Count>,
}

/// The stating request's admitted reading (amendment G: the statement's window): the window each
/// bucket of its chain reads, its cohort tag, and the stating node's metering identity (key id,
/// UTC day, lane, provider, priced-from, group at use, pricing version). The binding decides who
/// pays; the reading decides only where in time and at which price.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunReading {
    pub windows: BTreeMap<String, u64>,
    /// The cohort tag (`cohort_tag`), `None` for the undated legacy-zero cohort.
    pub era: Option<String>,
    /// Required: the metering row of a run's usage, its key carrying the pricing version (rule 6;
    /// ruling Q5: the metering row KEY keeps the pricing version). Its key id and lane must be the
    /// binding's member and lane.
    pub meter: MeterKey,
}

/// How a held final names the time of its spend: the reading its caller built (the IX-D book's
/// own form), or the instant it was stated, whose reading the tick derives from the binding
/// ([`RunBinding::reading_at`]; the request path's form, RUN-ONCE-WIRE).
#[derive(Clone, Debug, PartialEq, Eq)]
enum StatedAt {
    Reading(RunReading),
    Ms(u64),
}

/// ONE REQUEST-SIDE RUN OP (RUN-ONCE-WIRE ruling (c)): what a request hands the node's money book
/// through its bounded inbox, with no store call and no lock the tick holds. Drained by the tick
/// ([`RunBook::apply`]) after its lock, before the binding lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunOp {
    /// A create's binding, pushed by `StoreWork::open_billed_run` in the call that takes the run's
    /// live charge.
    Bind { run: RunId, binding: RunBinding },
    /// A run's final usage, stated at `stated_ms` (the statement's one wall-clock reading).
    State { usage: RunUsage, stated_ms: u64 },
    /// GEMLEAK: a run whose create never reached the far end (its walk not served, nothing
    /// dialled), pushed once at the walk's end: closed unread ([`UnreadReason::Unsent`]), nothing
    /// billed; its receipt settles the work and frees its live-run slot.
    Unsent { run: RunId },
}

impl RunOp {
    /// The run the op names.
    pub fn run(&self) -> &RunId {
        match self {
            Self::Bind { run, .. } => run,
            Self::State { usage, .. } => &usage.run,
            Self::Unsent { run } => run,
        }
    }
}

/// THE RUN TAIL: the money one run's final (or its unread close) moves, addressed to its binding's
/// cells, and the receipt written with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunTail {
    run: RunId,
    receipt: RunReceipt,
    tail: MoneyTail,
}

impl RunTail {
    /// The final usage of a run, billed to its binding: each stated class on the binding's lane
    /// on every bucket of the payer chain, in the reading's window for that bucket and its cohort,
    /// and one metering row under the member (no request: the create counted it).
    pub fn stated(
        binding: &RunBinding,
        usage: &RunUsage,
        reading: &RunReading,
        node: u64,
    ) -> Result<Self, RunError> {
        let mut units = BTreeMap::new();
        for (class, n) in &usage.units {
            check_text(class)?;
            if n.is_negative() {
                return Err(RunError::Units);
            }
            if !n.is_zero() {
                units.insert(class.clone(), *n);
            }
        }
        if units.len() > MAX_METER_UNITS {
            return Err(RunError::Units);
        }
        let mut tail = MoneyTail::new();
        if !units.is_empty() {
            for bucket in &binding.chain {
                let window = *reading
                    .windows
                    .get(bucket)
                    .ok_or_else(|| RunError::Window(bucket.clone()))?;
                for (class, n) in &units {
                    let key = CellKey {
                        bucket: bucket.clone(),
                        window,
                        segment: Segment::Unit {
                            lane: binding.lane.clone(),
                            unit: class.clone(),
                            era: reading.era.clone(),
                        },
                    };
                    tail.add_cell(key, n.micros()).map_err(RunError::Tail)?;
                }
            }
            let meter = &reading.meter;
            if meter.0 != binding.member || meter.2 != binding.lane {
                return Err(RunError::Payer);
            }
            if meter.6.is_empty() {
                return Err(RunError::Unpriced);
            }
            let identity = MeterIdentity {
                common: meter.clone(),
                role: None,
            };
            // `pricing` is selected-session evidence (deleted, rule a): never set. The price is the
            // pricing version in the key above.
            let delta = MeterDelta {
                pricing: None,
                requests: 0,
                usage_units: units.clone(),
            };
            tail.add_meter(identity, delta).map_err(RunError::Tail)?;
        }
        Ok(Self {
            receipt: RunReceipt {
                mark: RunMark::Billed,
                digest: receipt_digest(&usage.run, &units),
                evidence: usage.evidence,
                node,
            },
            run: usage.run.clone(),
            tail,
        })
    }

    /// A run closed ONCE with its usage unread: no money (the create fee is already billed), the
    /// receipt marked with `reason`. The tick's close at the ceiling is `UnreadReason::Expired`.
    pub fn closed(run: RunId, reason: UnreadReason, evidence: [u8; 32], node: u64) -> Self {
        Self {
            receipt: RunReceipt {
                mark: RunMark::Unread(reason),
                digest: receipt_digest(&run, &BTreeMap::new()),
                evidence,
                node,
            },
            run,
            tail: MoneyTail::new(),
        }
    }

    pub fn run(&self) -> &RunId {
        &self.run
    }

    pub fn receipt(&self) -> &RunReceipt {
        &self.receipt
    }

    /// The money it moves (empty for an unread close and for a final of zero usage).
    pub fn tail(&self) -> &MoneyTail {
        &self.tail
    }
}

/// Why a stored run row refused an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunConflict {
    /// The run is bound to another payer: a create cannot bind twice.
    Rebound,
    /// The run's final was already billed with another digest: a final snapshot is final.
    Restated { held: [u8; 32], stated: [u8; 32] },
    /// The stored row is not canonical.
    Corrupt,
    /// A final for a run with no committed binding (never opened by that image, or its binding gone):
    /// refused, never billed to the stating caller.
    Unbound,
    /// A final its binding cannot bill (another payer, a payer bucket with no window, no price).
    Unstatable,
    /// The money candidate refused the run row alone (too large for one request, or its money
    /// leaves the exact range): nothing of it is written.
    Unwritable,
}

/// What a stored run row says about one entry after a condition conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing is stored: the entry did not cause the conflict; send it again.
    Fresh,
    /// The same binding or receipt is stored (or the run is already closed): drop it, counted.
    AlreadyApplied,
    /// Another binding or digest is stored: drop it, refused, counted.
    Refused(RunConflict),
}

/// ONE RUN ROW the money candidate writes `Absent`: a create's binding, or a run's close (its
/// receipt plus the run tail's money).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunEntry {
    Bind { run: RunId, binding: RunBinding },
    Close(RunTail),
}

impl RunEntry {
    pub fn run(&self) -> &RunId {
        match self {
            Self::Bind { run, .. } => run,
            Self::Close(tail) => &tail.run,
        }
    }

    /// The row this entry writes.
    pub fn address(&self) -> Result<Address, RunError> {
        match self {
            Self::Bind { run, .. } => binding_address(run),
            Self::Close(tail) => receipt_address(&tail.run),
        }
    }

    /// The `Absent` predicate on its row and the Put of its row.
    pub fn row(&self) -> Result<(Predicate, Address, Secret<Vec<u8>>), RunError> {
        let address = self.address()?;
        let value = match self {
            Self::Bind { binding, .. } => binding.encode(),
            Self::Close(tail) => tail.receipt.encode(),
        };
        Ok((
            Predicate {
                address: address.clone(),
                expected: ExpectedValue::Absent,
            },
            address,
            Secret::new(value),
        ))
    }

    /// The money the candidate folds with the node's own tails (`None` for a binding).
    pub fn money(&self) -> Option<&MoneyTail> {
        match self {
            Self::Bind { .. } => None,
            Self::Close(tail) => Some(&tail.tail),
        }
    }

    /// The verdict of the stored row `seen` (`None` = absent) on this entry.
    pub fn judge(&self, seen: Option<&[u8]>) -> Verdict {
        let Some(seen) = seen else {
            return Verdict::Fresh;
        };
        match self {
            Self::Bind { binding, .. } => match RunBinding::decode(seen) {
                Ok(held) if held == *binding => Verdict::AlreadyApplied,
                Ok(_) => Verdict::Refused(RunConflict::Rebound),
                Err(_) => Verdict::Refused(RunConflict::Corrupt),
            },
            Self::Close(tail) => match RunReceipt::decode(seen) {
                Err(_) => Verdict::Refused(RunConflict::Corrupt),
                // Closed unread first (the ceiling, or unreadable): any later final bills nothing.
                Ok(held) if matches!(held.mark, RunMark::Unread(_)) => Verdict::AlreadyApplied,
                // A close after the final: the final stands.
                Ok(_) if matches!(tail.receipt.mark, RunMark::Unread(_)) => Verdict::AlreadyApplied,
                Ok(held) if held.digest == tail.receipt.digest => Verdict::AlreadyApplied,
                Ok(held) => Verdict::Refused(RunConflict::Restated {
                    held: held.digest,
                    stated: tail.receipt.digest,
                }),
            },
        }
    }
}

/// The sealed Puts of a run book's rows, each at its address.
pub type RunPuts = Vec<(Address, Secret<Vec<u8>>)>;

/// The `Absent` predicates and the Puts of `entries`, in order: what the money candidate adds.
/// Refused when two entries name one row (the book never holds two; this is the last guard).
pub fn run_rows(entries: &[RunEntry]) -> Result<(Vec<Predicate>, RunPuts), RunError> {
    let mut predicates = Vec::with_capacity(entries.len());
    let mut puts = Vec::with_capacity(entries.len());
    for entry in entries {
        let (predicate, address, value) = entry.row()?;
        if puts.iter().any(|(held, _)| *held == address) {
            return Err(RunError::Duplicate);
        }
        predicates.push(predicate);
        puts.push((address, value));
    }
    Ok((predicates, puts))
}

/// ONE point read of every entry's row, in order (`None` = absent): the conflict read.
pub async fn read_runs(
    store: &CoreStore,
    entries: &[RunEntry],
) -> Result<Vec<Option<Vec<u8>>>, RunError> {
    let mut addresses = Vec::with_capacity(entries.len());
    for entry in entries {
        addresses.push(entry.address()?);
    }
    read_rows(store, addresses).await
}

/// ONE point read of the binding rows of `runs` (`None` = absent), by run: what
/// [`RunBook::resolve_with`] applies. No store call for no run. Holds no book: the node runs it
/// beside its money tick, never inside it (designer 1A-switch 19:40, W2).
pub async fn read_bindings(
    store: &CoreStore,
    runs: &[RunId],
) -> Result<BTreeMap<RunId, Option<Vec<u8>>>, RunError> {
    if runs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut addresses = Vec::with_capacity(runs.len());
    for run in runs {
        addresses.push(binding_address(run)?);
    }
    let read = read_rows(store, addresses).await?;
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "run book on the batch writer's side (beside the money tick, never per request): one answer per unknown binding, at most MAX_BOOK_RUNS"
        )
    )]
    Ok(runs.iter().cloned().zip(read).collect())
}

/// ONE point read of `addresses`, in order (`None` = absent).
async fn read_rows(
    store: &CoreStore,
    addresses: Vec<Address>,
) -> Result<Vec<Option<Vec<u8>>>, RunError> {
    let asked = addresses.len();
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "run book on the batch writer's side (beside the money tick, never per request): one value per asked binding or receipt row (at most MAX_BOOK_RUNS) and one owned error text"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "run book on the batch writer's side (beside the money tick, never per request): one value per asked binding or receipt row (at most MAX_BOOK_RUNS) and one owned error text"
        )
    )]
    let observed = store
        .backend()
        .read(Arc::new(Read {
            dataset: store.info().dataset,
            addresses,
            time: None,
        }))
        .await
        .map_err(|failure| RunError::Read(format!("{failure:?}")))?;
    let ReadResult::Values { values, .. } = observed else {
        return Err(RunError::Read(
            "the run rows read answered no values".into(),
        ));
    };
    if values.len() != asked {
        return Err(RunError::Corrupt);
    }
    let seal = crate::seal::lend();
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "run book on the batch writer's side (beside the money tick, never per request): one value per asked binding or receipt row (at most MAX_BOOK_RUNS) and one owned error text"
        )
    )]
    Ok(values
        .into_iter()
        .map(|value| value.map(|bytes| bytes.into_exposed(&seal)))
        .collect())
}

/// How one run entry ended: what the settle hook is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunEnd {
    /// The binding committed.
    Bound,
    /// The final committed with its receipt.
    Billed,
    /// The unread close committed with its receipt.
    Closed(UnreadReason),
    /// The same row was already stored: nothing written, nothing billed twice.
    AlreadyApplied,
    /// Another row was stored: refused, nothing written.
    Refused(RunConflict),
}

impl RunEnd {
    /// Whether, after this end, a receipt of the run is committed (core settles its work).
    pub fn receipted(&self, entry_was_close: bool) -> bool {
        match self {
            Self::Bound => false,
            Self::Billed | Self::Closed(_) => true,
            Self::AlreadyApplied => entry_was_close,
            Self::Refused(RunConflict::Restated { .. }) => entry_was_close,
            Self::Refused(
                RunConflict::Rebound
                | RunConflict::Corrupt
                | RunConflict::Unbound
                | RunConflict::Unstatable
                | RunConflict::Unwritable,
            ) => false,
        }
    }
}

/// Counters of one book (tests and the flip's metrics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunStats {
    pub bound: u64,
    pub billed: u64,
    pub closed: u64,
    /// Same binding or same digest already stored (or a close of an already closed run).
    pub already_applied: u64,
    /// Another binding or another digest stored, or a final its binding cannot bill: refused
    /// (coded `RUN_RECEIPT_REFUSED`).
    pub refused: u64,
    /// A final for a run with no committed binding: refused (coded `RUN_RECEIPT_REFUSED`).
    pub unbound: u64,
    /// A run row the money candidate refused ALONE (`Unwritable`): for a close, a bill LOST for a
    /// run already served, so its coded line carries the cells, the deltas and the pricing
    /// version for a correction (IX-D REVIEW 15:26 CHANGE 2). Never counted in `refused`.
    pub unwritable: u64,
    /// A final that met the run's EXPIRED receipt (it arrived after the close at the ceiling and
    /// its margin): already applied, nothing billed, and coded with its bill so it is visible and
    /// correctable (IX-C REVIEW 15:30 CHANGE 6). Also counted in `already_applied`.
    pub late: u64,
    /// A final or binding refused because the book was full ([`MAX_BOOK_RUNS`]): not billed, not
    /// settled; the next GET or poll states it again.
    pub full: u64,
    /// A rider end told to the book (an id at or above [`RUN_RIDER_IDS`]) for an id that is not
    /// riding: never issued by this book, or ended twice. Nothing is marked bound, billed or
    /// settled by it; it is counted and logged, never ignored (IX-D REVIEW 15:26 CHANGE 5).
    pub unknown: u64,
}

/// The rider ids the run book hands out ([`Boarding::id`]) are at and above this: the money
/// writer refuses a receipt rider below it alone (IX-D 5b), so a rider end is never misrouted.
pub const RUN_RIDER_IDS: u64 = 1 << 63;

/// ONE RUN ENTRY ON THE MONEY CANDIDATE: MW's `Rider` at the join (kind `Receipt`, the one
/// predicate `(address, Expect::Absent)`, the one Put `(address, value)`, `money` folded with the
/// node's own tails), so the receipt (or binding), the run tail's deltas and `W` commit in ONE
/// candidate. Until its end is told back ([`RunBook::rode`]) the entry is RIDING: not held, not
/// committed (`bound` answers `false`).
#[derive(Clone, Debug)]
pub struct Boarding {
    /// The rider id (at and above [`RUN_RIDER_IDS`]).
    pub id: u64,
    pub address: Address,
    pub value: Secret<Vec<u8>>,
    /// The run tail's money (`None` for a binding; empty money for an unread close is `Some`).
    pub money: Option<MoneyTail>,
}

/// How the money candidate ended one boarded entry (MW's `RiderEnd`, by id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rode {
    /// Its candidate committed (with `W` and the node's tails).
    Committed,
    /// Its `Absent` no longer held: it left the candidate unwritten, and the rest of the batch was
    /// rebuilt without it. What its address read (MW's `seen`, one per predicate).
    Conflicted(Vec<Option<Vec<u8>>>),
    /// Refused alone by the money candidate (why, for the coded report); nothing written.
    Refused(String),
}

/// THE RUN BOOK of one node's money writer: the run entries waiting for the next candidate, and
/// the decided ones waiting for the settle hook. One per writer; the writer owns it (`&mut`).
///
/// BOUNDED (IX-D REVIEW 15:26 CHANGE 4): stated finals, held and riding entries together are at
/// most [`MAX_BOOK_RUNS`] for a request's final or binding (past it the request is refused and
/// counted, [`RunStats::full`]); a held or riding row is found by key, never by a scan; the
/// decided entries drain every tick ([`Self::settle`]); the bound set holds the runs still open (a
/// receipted run leaves it, an unwritten binding is closed at its ceiling, [`Self::expire_bound`]).
#[derive(Debug, Default)]
pub struct RunBook {
    held: Vec<RunEntry>,
    /// Entries on the money candidate, by rider id, until their end is told ([`RunBook::rode`]).
    riding: BTreeMap<u64, RunEntry>,
    /// Every HELD or RIDING row by (run, is a binding), with the value it writes: the keyed lookup
    /// a second binding or close of the same row is judged against.
    pending: BTreeMap<(RunId, bool), Vec<u8>>,
    /// The next rider id, below [`RUN_RIDER_IDS`] (the id handed out is `RUN_RIDER_IDS | next`).
    next_ride: u64,
    /// Finals waiting for their binding to be looked up ([`RunBook::resolve`]).
    stated: Vec<(RunUsage, StatedAt)>,
    /// Bindings known COMMITTED (by this book's own commit, or read back equal) of runs not yet
    /// receipted: the `bound` answer.
    bound: BTreeMap<RunId, RunBinding>,
    decided: Vec<(RunId, RunEnd, bool)>,
    stats: RunStats,
}

/// The key of the one row `entry` writes: its run, and whether it is the binding.
fn row_key(entry: &RunEntry) -> (RunId, bool) {
    (entry.run().clone(), matches!(entry, RunEntry::Bind { .. }))
}

/// The value of the one row `entry` writes.
fn row_value(entry: &RunEntry) -> Vec<u8> {
    match entry {
        RunEntry::Bind { binding, .. } => binding.encode(),
        RunEntry::Close(tail) => tail.receipt.encode(),
    }
}

/// The reason of the run's UNREAD receipt `seen` that `entry`, a FINAL, met (IX-C CHANGE 6: Expired is a
/// late final; GEMLEAK: Unsent is a final for a run whose create never reached the far end). `None`: `entry`
/// is no final, or `seen` no unread receipt.
fn final_met_unread(entry: &RunEntry, seen: &[u8]) -> Option<UnreadReason> {
    let RunEntry::Close(tail) = entry else {
        return None;
    };
    if tail.receipt.mark != RunMark::Billed {
        return None;
    }
    match RunReceipt::decode(seen).ok()?.mark {
        RunMark::Unread(reason) => Some(reason),
        RunMark::Billed => None,
    }
}

/// What `entry` would have written, for a correction: the binding's payer, or the receipt and
/// every cell (bucket, window, segment, delta) and metering row (key with its pricing version,
/// usage) of the run tail.
fn bill_of(entry: &RunEntry) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    match entry {
        RunEntry::Bind { binding, .. } => {
            let _ = write!(
                text,
                "binding chain {:?} lane {} member {} ceiling {}",
                binding.chain, binding.lane, binding.member, binding.ceiling_ms
            );
        }
        RunEntry::Close(tail) => {
            let _ = write!(text, "receipt {:?}", tail.receipt.mark);
            for (key, delta) in tail.tail.cells() {
                let _ = write!(
                    text,
                    "; cell {} window {} {:?} delta {delta}",
                    key.bucket, key.window, key.segment
                );
            }
            for (identity, delta) in tail.tail.meters() {
                let _ = write!(
                    text,
                    "; meter {:?} pricing {} usage {:?}",
                    identity.common, identity.common.6, delta.usage_units
                );
            }
        }
    }
    text
}

impl RunBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stated finals, held and riding entries: what [`MAX_BOOK_RUNS`] bounds.
    fn is_full(&self) -> bool {
        self.stated.len() + self.held.len() + self.riding.len() >= MAX_BOOK_RUNS
    }

    /// The full-book rule: refused, counted, never dropped silently.
    fn refuse_full(&mut self, run: &RunId, what: &str) {
        self.stats.full = self.stats.full.saturating_add(1);
        tracing::warn!(
            run = %run,
            "the run book is full ({MAX_BOOK_RUNS} entries): this {what} is not held; nothing is billed or settled by it"
        );
    }

    /// Hold a create's binding for the next candidate. A second binding of a run already held is
    /// judged against the held one (same: already applied; other: refused), never held twice.
    /// `false`: the book is full ([`MAX_BOOK_RUNS`]); nothing is held, the create's binding never
    /// commits and the create answers the durability refusal (nothing dispatched).
    pub fn bind(&mut self, run: RunId, binding: RunBinding) -> bool {
        if self.is_full() {
            self.refuse_full(&run, "binding");
            return false;
        }
        self.hold(RunEntry::Bind { run, binding });
        true
    }

    /// Hold a run's close (its final, or its unread close) for the next candidate, judged against
    /// a close of the same run already held.
    pub fn close(&mut self, tail: RunTail) {
        self.hold(RunEntry::Close(tail));
    }

    /// Hold `entry`, judged against an entry of the same run row already HELD or RIDING (one
    /// candidate never names a row twice: a second Put on one address invalidates the whole
    /// candidate and would stop the node's money writer). The lookup is by key.
    fn hold(&mut self, entry: RunEntry) {
        let key = row_key(&entry);
        let Some(seen) = self.pending.get(&key).cloned() else {
            self.pending.insert(key, row_value(&entry));
            self.held.push(entry);
            return;
        };
        // The held entry is the one written; its own end settles the run (so `false` here).
        let end = match entry.judge(Some(seen.as_slice())) {
            Verdict::Fresh | Verdict::AlreadyApplied => {
                self.late(&entry, &seen);
                RunEnd::AlreadyApplied
            }
            Verdict::Refused(conflict) => {
                refused_report(
                    entry.run(),
                    format_args!("{conflict:?}: another binding or final of the run is pending"),
                );
                RunEnd::Refused(conflict)
            }
        };
        self.end(entry.run(), end, false);
    }

    /// A final that met the run's expired receipt (IX-C REVIEW 15:30 CHANGE 6): already applied,
    /// nothing billed, counted [`RunStats::late`] and coded once with its bill. A final that met an
    /// UNSENT receipt (GEMLEAK, ruled 07:37): already applied, nothing billed, one warning naming Unsent.
    fn late(&mut self, entry: &RunEntry, seen: &[u8]) {
        match final_met_unread(entry, seen) {
            Some(UnreadReason::Expired) => {}
            Some(UnreadReason::Unsent) => {
                tracing::warn!(
                    run = %entry.run(),
                    "a final met the run's Unsent receipt (closed unread: its create never reached the far end): already applied, nothing billed"
                );
                return;
            }
            Some(UnreadReason::Unreadable) | None => return,
        }
        self.stats.late = self.stats.late.saturating_add(1);
        refused_report(
            entry.run(),
            format_args!(
                "a final met the run's expired receipt (closed past its ceiling and margin): nothing billed; a correction may bill it ({})",
                bill_of(entry)
            ),
        );
    }

    /// Hold a run's FINAL as stated (IX-B's RUN_USAGE answer and the stating request's reading),
    /// until [`Self::resolve`] finds its binding. Never billed to the stating caller. `false`: the
    /// book is full ([`MAX_BOOK_RUNS`]); the final is NOT billed and NOT settled (the stating
    /// request settles nothing; the next GET or poll states it again), counted [`RunStats::full`].
    pub fn state(&mut self, usage: RunUsage, reading: RunReading) -> bool {
        self.hold_final(usage, StatedAt::Reading(reading))
    }

    /// Hold a run's FINAL stated at `stated_ms` (RUN-ONCE-WIRE: the request path takes no reading;
    /// [`RunBinding::reading_at`] derives it from the binding at the tick). As [`Self::state`].
    pub fn state_at(&mut self, usage: RunUsage, stated_ms: u64) -> bool {
        self.hold_final(usage, StatedAt::Ms(stated_ms))
    }

    /// THE BOOK'S INBOX STEP (RUN-ONCE-WIRE ruling (c)): one request-side op, drained by the node's
    /// money tick after its lock and before [`Self::resolve_with`]. `false`: the book is full
    /// ([`MAX_BOOK_RUNS`]), refused and counted. `node` is the writing node (an unsent close's receipt
    /// names it, as the ceiling's close does).
    pub fn apply(&mut self, op: RunOp, node: u64) -> bool {
        match op {
            RunOp::Bind { run, binding } => self.bind(run, binding),
            RunOp::State { usage, stated_ms } => self.state_at(usage, stated_ms),
            RunOp::Unsent { run } => {
                self.close(RunTail::closed(run, UnreadReason::Unsent, [0; 32], node));
                true
            }
        }
    }

    fn hold_final(&mut self, usage: RunUsage, at: StatedAt) -> bool {
        if self.is_full() {
            self.refuse_full(&usage.run, "final");
            return false;
        }
        self.stated.push((usage, at));
        true
    }

    /// THE UNWRITTEN BINDING'S CLOSE (IX-C REVIEW 15:30 CHANGE 2): every COMMITTED binding whose
    /// run is past its ceiling and the close margin ([`crate::host_work::RUN_CLOSE_MARGIN_MS`]) at
    /// `now_ms`, with no close of it pending, is closed ONCE unread (reason expired): one receipt,
    /// nothing billed. A binding whose work row was never written is closed here (no work row,
    /// no scan); a run with a row is closed by whichever comes first, the receipt decides. Returns
    /// the closes held.
    pub fn expire_bound(&mut self, now_ms: u64, node: u64) -> usize {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "run book on the batch writer's side (beside the money tick, never per request): the committed bindings due to close, at most MAX_BOOK_RUNS per tick"
            )
        )]
        let due: Vec<RunId> = self
            .bound
            .iter()
            .filter(|(run, binding)| {
                binding
                    .ceiling_ms
                    .saturating_add(crate::host_work::RUN_CLOSE_MARGIN_MS)
                    <= now_ms
                    && !self.pending.contains_key(&((*run).clone(), false))
            })
            .map(|(run, _)| run.clone())
            .collect();
        for run in &due {
            self.close(RunTail::closed(
                run.clone(),
                UnreadReason::Expired,
                [0; 32],
                node,
            ));
        }
        due.len()
    }

    /// The finals waiting for their binding.
    pub fn stated(&self) -> usize {
        self.stated.len()
    }

    /// THE BINDING LOOKUP in one call: each held final is billed to its run's COMMITTED binding
    /// (known here, else ONE read of every unknown binding row, [`read_bindings`]). A final with
    /// no binding, or one its binding cannot bill, is refused, coded `RUN_RECEIPT_REFUSED` and
    /// counted; nothing is billed. A failed read keeps every final for the next call. The node's
    /// money tick does NOT call this (designer 1A-switch 19:40, W2): it applies a read done beside
    /// it ([`Self::unknown_bindings`], [`read_bindings`], [`Self::resolve_with`]), so no store
    /// read ever runs inside the tick.
    pub async fn resolve(&mut self, store: &CoreStore, node: u64) -> Result<(), RunError> {
        let unknown = self.unknown_bindings();
        let read = read_bindings(store, &unknown).await?;
        self.resolve_with(&read, node);
        Ok(())
    }

    /// The runs of the stated finals whose binding is not known committed here: what a binding
    /// read must ask ([`read_bindings`]). In memory only.
    pub fn unknown_bindings(&self) -> Vec<RunId> {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "run book on the batch writer's side (beside the money tick, never per request): the stated finals' unknown runs, at most MAX_BOOK_RUNS, ordered once per binding read"
            )
        )]
        let mut unknown: Vec<RunId> = self
            .stated
            .iter()
            .filter(|(usage, _)| !self.bound.contains_key(&usage.run))
            .map(|(usage, _)| usage.run.clone())
            .collect();
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "run book on the batch writer's side (beside the money tick, never per request): the stated finals' unknown runs, at most MAX_BOOK_RUNS, ordered once per binding read"
            )
        )]
        unknown.sort();
        unknown.dedup();
        unknown
    }

    /// THE BINDING LOOKUP, IN MEMORY (no store call): each stated final whose binding is known
    /// committed here, or whose binding row `read` answered ([`read_bindings`]: `None` = absent),
    /// is billed to it (held for the next candidate) or refused, coded `RUN_RECEIPT_REFUSED` and
    /// counted, as [`Self::resolve`]. A final whose run `read` did not ask (stated after the read
    /// was sent, or no read answered yet) stays stated for a later lookup.
    pub fn resolve_with(&mut self, read: &BTreeMap<RunId, Option<Vec<u8>>>, node: u64) {
        let mut waiting = Vec::new();
        for (usage, at) in std::mem::take(&mut self.stated) {
            let binding = match self.bound.get(&usage.run) {
                Some(binding) => Ok(binding.clone()),
                None => match read.get(&usage.run) {
                    None => {
                        waiting.push((usage, at));
                        continue;
                    }
                    Some(None) => Err(RunConflict::Unbound),
                    Some(Some(bytes)) => {
                        RunBinding::decode(bytes).map_err(|_| RunConflict::Corrupt)
                    }
                },
            };
            let tail = binding.and_then(|binding| {
                let reading = match at {
                    StatedAt::Reading(reading) => Ok(reading),
                    StatedAt::Ms(stated_ms) => binding.reading_at(stated_ms),
                };
                reading
                    .and_then(|reading| RunTail::stated(&binding, &usage, &reading, node))
                    .map_err(|error| {
                        refused_report(&usage.run, format_args!("{error}"));
                        RunConflict::Unstatable
                    })
            });
            match tail {
                Ok(tail) => self.close(tail),
                Err(conflict) => {
                    if conflict != RunConflict::Unstatable {
                        refused_report(&usage.run, format_args!("{conflict:?}"));
                    }
                    self.end(&usage.run, RunEnd::Refused(conflict), false);
                }
            }
        }
        // Kept in their order, ahead of nothing: no final is stated while this runs (`&mut`).
        self.stated = waiting;
    }

    /// THE "BINDING COMMITTED" ANSWER (IX-C's `bound` for `flush_runs`): `true` only once the
    /// binding is in the store (committed by this book, or read back equal after a conflict),
    /// never when it is merely held or in flight (a lost ack answers `false` until decided).
    pub fn bound(&self, instance: &str, reference: &Reference) -> bool {
        RunId::new(instance, *reference).is_ok_and(|run| self.bound.contains_key(&run))
    }

    /// Forget a run's committed binding (its work row is written and its receipt committed).
    pub fn forget(&mut self, run: &RunId) {
        self.bound.remove(run);
    }

    /// The entries held, in order.
    pub fn held(&self) -> &[RunEntry] {
        &self.held
    }

    /// The entries on the money candidate whose end is not told yet.
    pub fn riding(&self) -> usize {
        self.riding.len()
    }

    /// The entry riding as rider `id` (until [`Self::rode`] tells its end): what the join adapter
    /// reads before it tells a committed end (the run's usage, for the node's admission view).
    pub fn boarded(&self, id: u64) -> Option<&RunEntry> {
        self.riding.get(&id)
    }

    /// The runs whose binding is known COMMITTED, as one owned set: the tick's `bound` answer for
    /// `StoreWork::flush_runs` without a borrow of the book across that await (IX-C REVIEW 15:30).
    pub fn bound_runs(&self) -> std::collections::BTreeSet<RunId> {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "run book on the batch writer's side (beside the money tick, never per request): one owned set per tick of the committed bindings, at most MAX_BOOK_RUNS"
            )
        )]
        self.bound.keys().cloned().collect()
    }

    /// BOARD THE NEXT MONEY CANDIDATE: every held entry (at most [`MAX_RUNS_PER_CANDIDATE`], oldest
    /// first) as one [`Boarding`]; each rides until [`Self::rode`] tells its end.
    pub fn board(&mut self) -> Vec<Boarding> {
        let mut boarded = Vec::new();
        for entry in self.take() {
            match entry.row() {
                Ok((_, address, value)) => {
                    let id = RUN_RIDER_IDS | (self.next_ride & !RUN_RIDER_IDS);
                    self.next_ride = self.next_ride.wrapping_add(1);
                    boarded.push(Boarding {
                        id,
                        address,
                        value,
                        money: entry.money().cloned(),
                    });
                    self.riding.insert(id, entry);
                }
                // Never lost silently: refused, coded, counted, and its end told.
                Err(error) => {
                    let close = matches!(entry, RunEntry::Close(_));
                    self.pending.remove(&row_key(&entry));
                    refused_report(entry.run(), format_args!("{error}"));
                    self.end(entry.run(), RunEnd::Refused(RunConflict::Corrupt), close);
                }
            }
        }
        boarded
    }

    /// THE END OF ONE BOARDED ENTRY (MW's `RiderEnd` for rider `id`). Committed: bound or
    /// receipted. Conflicted: judged with what was read (same row: already applied; other row:
    /// refused, coded; absent: held again); the loser is out of the batch, which commits without
    /// it. Refused alone: `Unwritable`, its own counter, coded with the bill it would have written
    /// (a close's cells, deltas and pricing version: a lost bill is correctable, IX-D REVIEW 15:26
    /// CHANGE 2). An id not riding (never issued by this book, or ended already) is COUNTED
    /// ([`RunStats::unknown`]) and logged, never ignored; it changes nothing else (IX-D REVIEW
    /// 15:26 CHANGE 5).
    pub fn rode(&mut self, id: u64, end: Rode) {
        let Some(entry) = self.riding.remove(&id) else {
            self.stats.unknown = self.stats.unknown.saturating_add(1);
            tracing::warn!(
                rider = id,
                end = ?end,
                "a money rider end names no run entry riding in this book; counted, nothing marked"
            );
            return;
        };
        match end {
            Rode::Committed => self.committed(vec![entry]),
            Rode::Conflicted(seen) => {
                let fresh = self.judge(vec![entry], &seen);
                self.restore(fresh);
            }
            Rode::Refused(why) => {
                let close = matches!(entry, RunEntry::Close(_));
                self.pending.remove(&row_key(&entry));
                refused_report(
                    entry.run(),
                    format_args!(
                        "the money candidate refused the run row alone ({why}); nothing of it is written; a correction may write it ({})",
                        bill_of(&entry)
                    ),
                );
                self.end(entry.run(), RunEnd::Refused(RunConflict::Unwritable), close);
            }
        }
    }

    /// Take the entries for one candidate: at most [`MAX_RUNS_PER_CANDIDATE`], oldest first.
    fn take(&mut self) -> Vec<RunEntry> {
        let n = self.held.len().min(MAX_RUNS_PER_CANDIDATE);
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "run book on the batch writer's side (beside the money tick, never per request): one candidate's entries, at most MAX_RUNS_PER_CANDIDATE"
            )
        )]
        self.held.drain(..n).collect()
    }

    /// Give entries of a candidate that did not apply back, ahead of anything held since.
    fn restore(&mut self, mut entries: Vec<RunEntry>) {
        for entry in &entries {
            self.pending
                .entry(row_key(entry))
                .or_insert_with(|| row_value(entry));
        }
        entries.append(&mut self.held);
        self.held = entries;
    }

    /// The candidate carrying `entries` APPLIED: each binding is bound, each close receipted.
    fn committed(&mut self, entries: Vec<RunEntry>) {
        for entry in entries {
            self.pending.remove(&row_key(&entry));
            let end = match &entry {
                RunEntry::Bind { .. } => RunEnd::Bound,
                RunEntry::Close(tail) => match tail.receipt.mark {
                    RunMark::Billed => RunEnd::Billed,
                    RunMark::Unread(reason) => RunEnd::Closed(reason),
                },
            };
            let close = matches!(entry, RunEntry::Close(_));
            if let RunEntry::Bind { run, binding } = &entry {
                self.bound.insert(run.clone(), binding.clone());
            }
            self.end(entry.run(), end, close);
        }
    }

    /// THE CONFLICT JUDGEMENT: the candidate carrying `entries` was refused on a predicate and the
    /// rows read back `seen` (in order, [`read_runs`]). Entries whose row is stored end here
    /// (already applied or refused); the rest are returned to be sent again. Fewer returned than
    /// given means a run row caused the conflict and the candidate may be rebuilt without it.
    fn judge(&mut self, entries: Vec<RunEntry>, seen: &[Option<Vec<u8>>]) -> Vec<RunEntry> {
        let mut fresh = Vec::with_capacity(entries.len());
        for (at, entry) in entries.into_iter().enumerate() {
            let row = seen.get(at).and_then(Option::as_deref);
            let close = matches!(entry, RunEntry::Close(_));
            match entry.judge(row) {
                Verdict::Fresh => fresh.push(entry),
                Verdict::AlreadyApplied => {
                    self.pending.remove(&row_key(&entry));
                    // The same binding is stored: it is committed.
                    if let RunEntry::Bind { run, binding } = &entry {
                        self.bound.insert(run.clone(), binding.clone());
                    }
                    if let Some(row) = row {
                        self.late(&entry, row);
                    }
                    self.end(entry.run(), RunEnd::AlreadyApplied, close);
                }
                Verdict::Refused(conflict) => {
                    self.pending.remove(&row_key(&entry));
                    refused_report(
                        entry.run(),
                        format_args!("{conflict:?}: another binding or final is stored; nothing billed twice"),
                    );
                    self.end(entry.run(), RunEnd::Refused(conflict), close);
                }
            }
        }
        fresh
    }

    fn end(&mut self, run: &RunId, end: RunEnd, close: bool) {
        let stats = &mut self.stats;
        let slot = match end {
            RunEnd::Bound => &mut stats.bound,
            RunEnd::Billed => &mut stats.billed,
            RunEnd::Closed(_) => &mut stats.closed,
            RunEnd::AlreadyApplied => &mut stats.already_applied,
            RunEnd::Refused(RunConflict::Unbound) => &mut stats.unbound,
            RunEnd::Refused(RunConflict::Unwritable) => &mut stats.unwritable,
            RunEnd::Refused(_) => &mut stats.refused,
        };
        *slot = slot.saturating_add(1);
        // A receipted run is closed: its binding is no longer an open run's (CHANGE 4's bound).
        if end.receipted(close) {
            self.bound.remove(run);
        }
        self.decided.push((run.clone(), end, close));
    }

    /// THE SETTLE HOOK (amendment E): hand every decided entry to `settle` once, in order, with
    /// whether a receipt of its run is now committed (core settles the work on `true`).
    pub fn settle(&mut self, mut settle: impl FnMut(&RunId, RunEnd, bool)) {
        for (run, end, close) in self.decided.drain(..) {
            settle(&run, end, end.receipted(close));
        }
    }

    pub fn stats(&self) -> RunStats {
        self.stats
    }
}

/// The coded report of a refused run row or final (BUSBAR-8035 `RUN_RECEIPT_REFUSED`), logged once
/// per refusal; the counters are [`RunStats::refused`] and [`RunStats::unbound`].
fn refused_report(run: &RunId, detail: std::fmt::Arguments<'_>) {
    let report = crate::diagnostics::coded(
        &crate::diagnostics::RUN_RECEIPT_REFUSED,
        format_args!("run {run}: {detail}"),
    );
    tracing::error!(run = %run, "{report}");
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/run_tail_tests.rs"]
mod tests;
