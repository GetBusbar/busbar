// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE FLEET CAP LEDGER (BUDGET-FLEET-CAP): one record per capped (bucket, window) holding the
//! credit the whole fleet has been GRANTED against that bucket's hard caps. A node spends only
//! credit it was granted here, and credit is granted only by one atomic conditional commit (the
//! record's bytes as read, or its absence, as the predicate) that keeps every granted total at or
//! under its cap. So however many nodes share the store, the fleet never admits past a cap.
//!
//! No new Store capability: every durable Store already decides a conditional candidate
//! (predicates and mutations in one atomic domain), the primitive usage observations use. An
//! ephemeral store is one node's own memory and never carries this ledger.
//!
//! EVERY COUNT BY ITS UNIT'S NAME (2B-UNITS U2, F1/F3). A bucket's caps are requests, spend
//! (money, the cap's minor units) and any number of NAMED units, each a unit a plane declares
//! (core knows no unit of its own, and no count is first or privileged). Each capped unit is one
//! ENTRY of the record, (unit name, granted figure), judged against its own cap by the same rule;
//! the caller lists them as (name, cap) beside the [`Caps`], their figures in [`Figures::units`] in
//! that list's order. No figure is stored by POSITION: an operator who reorders or replaces a
//! bucket's caps mid-window changes the order the caller lists them in, never which unit an entry
//! counts, so a spent cap stays spent and a cap newly listed starts from its own entry.
//!
//! THE STORED FORMAT, version 1: `{"version":1,"requests":..,"spend":..,"units":[{"unit":..,
//! "granted":..}]}`; a member this node does not know is refused. Fleet caps are born in 1.6.0: no
//! 1.5.5 record exists, so the record is version 1 (VERSIONS-ARE-155-PLUS-ONE), kept in
//! `busbar.fleetcaps`, a namespace no build wrote before. The PRE-RELEASE (1.6.0-dev) builds kept
//! theirs in `busbar.fleetcap1`, never written again: a single-figure `{"granted":{..}}`, version 2
//! (a positional `count` member beside the named entries) and version 3 (the dev layout of version
//! 1). A store such a build wrote is refused at boot by its retired manifest namespace, and every
//! row left in `busbar.fleetcap1` counts as pre-release custody ([`pre_release_fleet_records`],
//! BUSBAR-9029). Should a record of a pre-release format ever be read where this build keeps its
//! own, it grants nothing ([`Error::PreRelease`]) and its bucket is refused at admission for the
//! rest of that window (the ruling on pre-release records); the window's end retires it: the next
//! window is a new record.

use super::{
    commit::SubmitResult,
    facade::{AccessError, CoreStore, PendingId},
};
use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, Mutation, NamespaceId, Predicate,
    PreparedCandidate, Read, ReadResult, CANDIDATE_VERSION,
};
use busbar_contract::Secret;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const NS: NamespaceId = NamespaceId(*b"busbar.fleetcaps");

/// Where the pre-release (1.6.0-dev) builds kept their fleet cap records: never written, scanned
/// only to count them as pre-release custody ([`pre_release_fleet_records`]).
const RETIRED_NS: NamespaceId = NamespaceId(*b"busbar.fleetcap1");

/// The `version` of the record this node writes: every count an entry under its unit's name.
const RECORD_VERSION: u32 = 1;

/// The `version`s of the pre-release records: 2 (the first count in a positional slot) and 3 (the
/// dev layout of version 1, written under the retired namespace).
const PRE_RELEASE_VERSIONS: [u32; 2] = [2, 3];

/// FAIL CLOSED on the cap list a claim, release or renewal names. Every name must be a unit name
/// (the one grammar, `off_path::governance::units::is_unit_name`), and no name may appear twice:
/// two caps naming one unit would read and write ONE entry. Configuration already folds two limits
/// on one unit into one cap (`cost.rs` `min_unit_cap`, `min_unit_budget`) and governance lists
/// each unit once (`governance/fleet_cap.rs` `units_of`); this is the ledger's own refusal.
fn check_units(units: &[(&'static str, u128)]) -> Result<(), Error> {
    let is_unit_name = crate::off_path::governance::units::is_unit_name;
    for (at, &(name, _)) in units.iter().enumerate() {
        if !is_unit_name(name) || units[..at].iter().any(|&(earlier, _)| earlier == name) {
            return Err(Error::UnitList(name));
        }
    }
    Ok(())
}

/// The figures of a bucket's named units, in the order of the unit list the caller passes beside
/// its [`Caps`]. A missing figure reads 0.
pub type UnitFigures = smallvec::SmallVec<[u128; 2]>;

/// One bucket's figures in its capped metrics: requests, spend (the cap's own minor units) and
/// each named unit's count (micro-units). Never negative.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Figures {
    pub requests: u64,
    pub spend: u128,
    pub units: UnitFigures,
}

/// The figure at `at` of `units`; a missing figure reads 0.
fn unit_at(units: &UnitFigures, at: usize) -> u128 {
    units.get(at).copied().unwrap_or(0)
}

/// `op` applied per position over the longer of `a` and `b` (a missing figure reads 0).
fn per_unit(a: &UnitFigures, b: &UnitFigures, op: fn(u128, u128) -> u128) -> UnitFigures {
    let mut out = UnitFigures::new();
    for at in 0..a.len().max(b.len()) {
        out.push(op(unit_at(a, at), unit_at(b, at)));
    }
    out
}

impl Figures {
    /// Per metric `self - other`, never below zero.
    #[must_use]
    pub fn less(&self, other: &Figures) -> Figures {
        Figures {
            requests: self.requests.saturating_sub(other.requests),
            spend: self.spend.saturating_sub(other.spend),
            units: per_unit(&self.units, &other.units, u128::saturating_sub),
        }
    }

    /// Per metric `self + other`, saturating.
    #[must_use]
    pub fn plus(&self, other: &Figures) -> Figures {
        Figures {
            requests: self.requests.saturating_add(other.requests),
            spend: self.spend.saturating_add(other.spend),
            units: per_unit(&self.units, &other.units, u128::saturating_add),
        }
    }

    /// Per metric maximum.
    #[must_use]
    pub fn max(&self, other: &Figures) -> Figures {
        Figures {
            requests: self.requests.max(other.requests),
            spend: self.spend.max(other.spend),
            units: per_unit(&self.units, &other.units, u128::max),
        }
    }

    /// Whether every figure is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.requests == 0 && self.spend == 0 && self.units.iter().all(|&n| n == 0)
    }
}

/// A bucket's hard caps on requests and money in the units of [`Figures`]; `None`: that metric is
/// not capped. The named units' caps travel beside it as a list of (unit name, cap in micro-units).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Caps {
    pub requests: Option<u64>,
    pub spend: Option<u128>,
}

/// What one claim asks for, per capped metric: at least `need`, ideally `want` (`want >= need`).
#[derive(Debug, Clone)]
pub struct Ask {
    pub need: Figures,
    pub want: Figures,
}

/// A bucket's capped metrics as a claim judges them: its [`Caps`] and its named units, (unit name,
/// cap in micro-units), whose figures are at their position in [`Figures::units`].
#[derive(Debug, Clone, Copy)]
pub struct Capped<'a> {
    pub caps: Caps,
    pub units: &'a [(&'static str, u128)],
}

/// A claim's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claimed {
    /// This much more credit was granted to the claiming node (each metric `>= need`).
    Granted(Figures),
    /// The fleet has less room than `need` in this metric (a count by its unit's name): nothing
    /// was granted.
    Exhausted(&'static str),
}

#[derive(Debug)]
pub enum Error {
    /// The record's bytes do not decode: no credit is granted over a record nobody can read.
    Corrupt,
    /// The record is of a pre-release (1.6.0-dev) format (single-figure, version 2 or 3): this
    /// build cannot attribute its counts to their units, so nothing is granted over it; its bucket
    /// is refused at admission until the window ends.
    ///
    /// FORMATS2 (designer 1A-switch (c)): KEPT for PT1 because it fails closed (and keeps
    /// BUSBAR-8032 a reachable cause); PT2 row FORMATS-DEAD-ARMS deletes it with the retired
    /// pre-step custody scan (`custody_leftover::leftover_custody_before_admission`).
    PreRelease,
    /// The cap list names this unit twice (or a name no unit can have): two caps would share one
    /// entry, so nothing is granted, returned or written for it.
    UnitList(&'static str),
    /// The commit's outcome is unknown or was refused: nothing is granted to the caller now. A
    /// tick's renewal in doubt is RETAINED and re-driven identically before anything new is
    /// planned ([`FleetCapStore::redrive`]), so its credit is adopted once or never, never granted
    /// twice; credit a commit recorded that no node adopts stays counted against the fleet.
    Unsettled,
    Store(super::facade::AccessError),
    Backend(busbar_contract::persistence::Failure),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreRelease => f.write_str(
                "fleet cap ledger: the record was written by a pre-release build and cannot be \
                 attributed to its units; nothing is granted on this bucket until its window ends",
            ),
            Self::UnitList(name) => write!(
                f,
                "fleet cap ledger: the cap list names the unit `{name}` twice, or a name no unit \
                 can have; nothing is granted on this bucket"
            ),
            _ => write!(f, "fleet cap ledger: {self:?}"),
        }
    }
}
impl std::error::Error for Error {}

impl Error {
    /// Whether this answer refuses its bucket for the rest of the window whatever is retried: a
    /// pre-release record or a cap list naming a unit twice. Governance reports such a refusal once
    /// per bucket per window and stops asking.
    #[must_use]
    pub fn refuses_bucket(&self) -> bool {
        matches!(self, Self::PreRelease | Self::UnitList(_))
    }
}
impl From<super::facade::AccessError> for Error {
    fn from(e: super::facade::AccessError) -> Self {
        Self::Store(e)
    }
}
impl From<busbar_contract::persistence::Failure> for Error {
    fn from(e: busbar_contract::persistence::Failure) -> Self {
        Self::Backend(e)
    }
}

/// The stored record: the fleet's granted total in requests and spend, and per capped unit by
/// the unit's name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Record {
    requests: u64,
    spend: u128,
    /// Every capped unit's entry, in the order first granted.
    units: Vec<UnitEntry>,
}

/// One named unit's entry of a stored record: the fleet's granted count of it (micro-units).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitEntry {
    unit: Box<str>,
    granted: u128,
}

/// A version-1 record, as read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordIn {
    version: u32,
    requests: u64,
    spend: u128,
    units: Vec<UnitEntry>,
}

/// A version-1 record, as written (the entries borrowed).
#[derive(Serialize)]
struct RecordOut<'a> {
    version: u32,
    requests: u64,
    spend: u128,
    units: &'a [UnitEntry],
}

/// What a stored record says it is, before it is read as one: its `version`, and whether it has
/// the pre-release single-figure format's `granted` member.
#[derive(Deserialize)]
struct Shape {
    version: Option<u32>,
    granted: Option<serde::de::IgnoredAny>,
}

impl Record {
    /// A record opened at `floor`: one entry per capped unit, at its floor figure.
    fn opened_at(floor: &Figures, units: &[(&'static str, u128)]) -> Record {
        let mut record = Record {
            requests: floor.requests,
            spend: floor.spend,
            units: Vec::with_capacity(units.len()),
        };
        record.set_named(units, floor);
        record
    }

    /// The granted figure of the unit named `name`, if the record has its entry.
    fn unit(&self, name: &str) -> Option<u128> {
        self.units
            .iter()
            .find(|entry| &*entry.unit == name)
            .map(|entry| entry.granted)
    }

    /// The fleet's granted figures, the named ones in the order of `units`. A unit the record has
    /// no entry for (a record written before the bucket capped it) reads its `floor` figure, as an
    /// absent record opens at the floor.
    fn held(&self, units: &[(&'static str, u128)], floor: &Figures) -> Figures {
        let mut held = Figures {
            requests: self.requests,
            spend: self.spend,
            units: UnitFigures::new(),
        };
        for (at, &(name, _)) in units.iter().enumerate() {
            held.units
                .push(self.unit(name).unwrap_or_else(|| unit_at(&floor.units, at)));
        }
        held
    }

    /// Set the entry of the unit named `name` to `granted`, adding it when absent.
    fn set_unit(&mut self, name: &str, granted: u128) {
        match self.units.iter_mut().find(|entry| &*entry.unit == name) {
            Some(entry) => entry.granted = granted,
            None => self.units.push(UnitEntry {
                unit: Box::from(name),
                granted,
            }),
        }
    }

    /// Set every figure: requests, spend, and each named unit under its name; every other unit's
    /// entry is kept.
    fn set_named(&mut self, units: &[(&'static str, u128)], figures: &Figures) {
        self.requests = figures.requests;
        self.spend = figures.spend;
        for (at, &(name, _)) in units.iter().enumerate() {
            self.set_unit(name, unit_at(&figures.units, at));
        }
    }

    /// THE FLOORED RETURN (FC-r6), the one way credit goes back: every figure becomes
    /// `max(figure - owed, floor)`: requests, spend and each named unit under its name, at its
    /// position in `owed` and `floor`. An entry the record lacks has nothing to return to and is
    /// left absent.
    fn return_floored(&mut self, units: &[(&'static str, u128)], owed: &Figures, floor: &Figures) {
        self.requests = self
            .requests
            .saturating_sub(owed.requests)
            .max(floor.requests);
        self.spend = self.spend.saturating_sub(owed.spend).max(floor.spend);
        for (at, &(name, _)) in units.iter().enumerate() {
            self.return_unit(name, unit_at(&owed.units, at), unit_at(&floor.units, at));
        }
    }

    /// [`Self::return_floored`] on the unit named `name`'s entry.
    fn return_unit(&mut self, name: &str, owed: u128, floor: u128) {
        if let Some(entry) = self.units.iter_mut().find(|entry| &*entry.unit == name) {
            entry.granted = entry.granted.saturating_sub(owed).max(floor);
        }
    }

    /// Read a version-1 record. A pre-release record (single-figure, version 2 or 3) is refused as
    /// [`Error::PreRelease`]; any other version, or a member this node does not know, as
    /// [`Error::Corrupt`]. Nothing is granted over either.
    fn decode(bytes: &[u8]) -> Result<Record, Error> {
        let shape = busbar_contract::json::parse::<Shape>(bytes).map_err(|_| Error::Corrupt)?;
        match (shape.version, shape.granted.is_some()) {
            (Some(RECORD_VERSION), _) => {
                let record =
                    busbar_contract::json::parse::<RecordIn>(bytes).map_err(|_| Error::Corrupt)?;
                debug_assert_eq!(record.version, RECORD_VERSION);
                // One entry per unit: a record holding two entries of one name is not one this
                // node wrote, and reading either would let two caps share a figure.
                for (at, entry) in record.units.iter().enumerate() {
                    if record.units[..at]
                        .iter()
                        .any(|earlier| earlier.unit == entry.unit)
                    {
                        return Err(Error::Corrupt);
                    }
                }
                Ok(Record {
                    requests: record.requests,
                    spend: record.spend,
                    units: record.units,
                })
            }
            (Some(version), _) if PRE_RELEASE_VERSIONS.contains(&version) => Err(Error::PreRelease),
            (None, true) => Err(Error::PreRelease),
            _ => Err(Error::Corrupt),
        }
    }

    /// Write the version-1 record.
    fn encode(&self) -> Result<Vec<u8>, Error> {
        busbar_contract::json::to_vec(&RecordOut {
            version: RECORD_VERSION,
            requests: self.requests,
            spend: self.spend,
            units: &self.units,
        })
        .map_err(|_| Error::Corrupt)
    }
}

/// One claim decided on the record as read (`None`: absent): the answer, the fleet's room once it
/// settled, and the record to write (`None`: nothing to write). Each capped metric grants
/// `min(want, cap - granted)`, and nothing at all unless every capped metric can grant at least
/// `need`; an entry short of `need` refuses the whole claim under its unit's name.
fn decide(
    record: Option<Record>,
    capped: Capped<'_>,
    ask: &Ask,
    floor: &Figures,
) -> (Claimed, Figures, Option<Record>) {
    let Capped { caps, units } = capped;
    let mut record = record.unwrap_or_else(|| Record::opened_at(floor, units));
    let mut held = record.held(units, floor);
    // No capped figure reads below the floor this claim was given: a record opened while the
    // bucket did not cap a metric holds nothing for it (an absent unit entry; requests and spend
    // at whatever they were when written, spend at zero when it was not capped), and the first
    // claim under the cap brings in the window's figure of the newly capped metric, spend as much
    // as a count (FC-r2). Raising a figure only shrinks the room, so it can never grant past a cap.
    if caps.requests.is_some() {
        held.requests = held.requests.max(floor.requests);
    }
    if caps.spend.is_some() {
        held.spend = held.spend.max(floor.spend);
    }
    for (at, figure) in held.units.iter_mut().enumerate() {
        *figure = (*figure).max(unit_at(&floor.units, at));
    }
    let mut room = Figures {
        requests: caps
            .requests
            .map_or(0, |cap| cap.saturating_sub(held.requests)),
        spend: caps.spend.map_or(0, |cap| cap.saturating_sub(held.spend)),
        units: UnitFigures::new(),
    };
    for (at, &(_, cap)) in units.iter().enumerate() {
        room.units
            .push(cap.saturating_sub(unit_at(&held.units, at)));
    }
    let mut granted = Figures {
        units: UnitFigures::from_elem(0, units.len()),
        ..Figures::default()
    };
    macro_rules! grant {
        ($field:ident, $cap:expr, $metric:expr) => {
            if $cap.is_some() {
                if room.$field < ask.need.$field {
                    return (Claimed::Exhausted($metric), room, None);
                }
                granted.$field = ask.want.$field.max(ask.need.$field).min(room.$field);
            }
        };
    }
    grant!(requests, caps.requests, "requests");
    for (at, &(name, _)) in units.iter().enumerate() {
        let (left, need) = (unit_at(&room.units, at), unit_at(&ask.need.units, at));
        if left < need {
            return (Claimed::Exhausted(name), room, None);
        }
        granted.units[at] = unit_at(&ask.want.units, at).max(need).min(left);
    }
    grant!(spend, caps.spend, "budget");
    if granted.is_zero() {
        // Nothing more fits and nothing more is needed: no write.
        return (Claimed::Granted(granted), room, None);
    }
    record.set_named(units, &held.plus(&granted));
    let room = room.less(&granted);
    (Claimed::Granted(granted), room, Some(record))
}

/// The most times [`FleetCapStore::renew`] re-reads and decides again after a conflict in one
/// tick; past it the tick holds nothing new (the next tick tries again).
pub const RENEW_ATTEMPTS: usize = 8;

/// GRANTS RENEW ON THE TICK, IN THEIR OWN CANDIDATE (M10 cold path, ruling 2; live since the
/// switch: the housekeeping tick's `GovState::renew_fleet_grants` builds one per lease it renews
/// and commits them through [`FleetCapStore::renew_retaining`]). One capped (bucket, window)'s
/// renewal: its capped metrics, what it asks and the floor an absent record opens at, exactly as
/// [`FleetCapStore::claim_named`] takes them.
///
/// Grants are the only rows several nodes write under one predicate, so they never ride the line
/// batch: a tick's renewals are one candidate of fleet cap rows alone, keyed by (bucket, window),
/// every count an entry under its unit's name. A node spends only a grant it holds, and a node
/// that holds none refuses. THE STRANDED BOUND: a grant counts against the fleet from the moment
/// it commits. A node that dies holding unspent credit never returns it, so in that window the
/// fleet admits LESS than its cap, by at most what the dead node held unspent, and never more;
/// the window's end retires the record, and the next window starts from nothing granted.
#[derive(Debug, Clone)]
pub struct Renewal<'a> {
    pub bucket: &'a str,
    pub window: u64,
    pub capped: Capped<'a>,
    pub ask: Ask,
    pub floor: Figures,
}

/// One renewal's answer: the claim's answer and the fleet's room once it settled, or why nothing
/// was decided for it (its record is pre-release or unreadable: that bucket alone is refused).
pub type Renewed = Result<(Claimed, Figures), Error>;

/// The tick's grant candidate, planned from the records as read: one conditional row per
/// renewal that grants something (the record's bytes as read, or its absence, as the predicate;
/// the record with the grant as the mutation), and each renewal's answer should it apply, in
/// order. Every row is a fleet cap record: nothing of the line batch.
#[derive(Debug)]
pub struct RenewalPlan {
    pub predicates: Vec<Predicate>,
    pub mutations: Vec<Mutation>,
    pub answers: Vec<Renewed>,
}

/// Plan the tick's renewals on the records as `observed` (one value per renewal, in order), each
/// decided by the rule of [`FleetCapStore::claim_named`]. A renewal whose record does not decode
/// gets that error as its answer and no row; the others are planned. Two renewals of one
/// (bucket, window), or an observation per renewal missing, are refused as [`Error::Corrupt`].
pub fn plan_renewals(
    renewals: &[Renewal<'_>],
    observed: Vec<Option<Secret<Vec<u8>>>>,
) -> Result<RenewalPlan, Error> {
    if observed.len() != renewals.len() {
        return Err(Error::Corrupt);
    }
    let mut plan = RenewalPlan {
        predicates: Vec::new(),
        mutations: Vec::new(),
        answers: Vec::with_capacity(renewals.len()),
    };
    for (at, (renewal, value)) in renewals.iter().zip(observed).enumerate() {
        if renewals[..at]
            .iter()
            .any(|earlier| earlier.bucket == renewal.bucket && earlier.window == renewal.window)
        {
            return Err(Error::Corrupt);
        }
        if let Err(error) = check_units(renewal.capped.units) {
            plan.answers.push(Err(error));
            continue;
        }
        let record = match &value {
            Some(bytes) => match Record::decode(bytes.expose(&crate::seal::lend())) {
                Ok(record) => Some(record),
                Err(error) => {
                    plan.answers.push(Err(error));
                    continue;
                }
            },
            None => None,
        };
        let (claimed, room, write) = decide(record, renewal.capped, &renewal.ask, &renewal.floor);
        if let Some(record) = write {
            let address = address(renewal.bucket, renewal.window);
            plan.predicates.push(Predicate {
                address: address.clone(),
                expected: value.map_or(ExpectedValue::Absent, ExpectedValue::Exact),
            });
            plan.mutations.push(Mutation::Put {
                address,
                value: Secret::new(record.encode()?),
            });
        }
        plan.answers.push(Ok((claimed, room)));
    }
    Ok(plan)
}

/// A tick's renewal sent and not yet settled: the facade's retained attempt (its id; the facade
/// holds the exact candidate under its writer, slot and sequence), the answers it was planned to
/// give, and the caller's context for adopting them.
struct InDoubt<C> {
    id: PendingId,
    answers: Vec<Renewed>,
    context: C,
}

/// THE RETAINED RENEWAL (ruling 4: an uncertain outcome re-drives the IDENTICAL candidate). At
/// most one tick renewal is held here, from just before its first crossing until the store's
/// answer is known, across ticks: [`FleetCapStore::redrive`] re-sends it, and nothing new is
/// planned while it is held ([`FleetCapStore::renew_retaining`] refuses). Its credit is adopted by
/// exactly the one caller the facade hands the decision to (a concurrent re-drive is answered
/// `Busy`), so it is adopted once or never. It lives in memory only and dies with the process: a
/// restart is a new writer and a new node, and a grant that landed but was never adopted stays
/// counted against the fleet until its window ends (under-admission, never past a cap).
pub struct RenewalCustody<C> {
    held: std::sync::Mutex<Option<InDoubt<C>>>,
}

impl<C> Default for RenewalCustody<C> {
    fn default() -> Self {
        Self {
            held: std::sync::Mutex::new(None),
        }
    }
}

impl<C> std::fmt::Debug for RenewalCustody<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewalCustody")
            .field("in_doubt", &self.in_doubt())
            .finish()
    }
}

impl<C> RenewalCustody<C> {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<InDoubt<C>>> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a renewal is held in doubt.
    #[must_use]
    pub fn in_doubt(&self) -> bool {
        self.lock().is_some()
    }

    fn held_id(&self) -> Option<PendingId> {
        self.lock().as_ref().map(|held| held.id)
    }

    /// Hold `attempt`; handed back when another renewal is already held.
    fn retain(&self, attempt: InDoubt<C>) -> Result<(), InDoubt<C>> {
        let mut held = self.lock();
        if held.is_some() {
            return Err(attempt);
        }
        *held = Some(attempt);
        Ok(())
    }

    /// Take the held renewal out, only if it is still the attempt `id`.
    fn settle(&self, id: PendingId) -> Option<InDoubt<C>> {
        let mut held = self.lock();
        if held.as_ref().is_some_and(|held| held.id == id) {
            held.take()
        } else {
            None
        }
    }
}

/// What re-driving the retained renewal settled ([`FleetCapStore::redrive`]).
#[derive(Debug)]
pub enum Redriven<C> {
    /// No renewal was held: plan the tick's renewals.
    Clear,
    /// The identical candidate APPLIED (its first evaluation now, or the store's replay of the
    /// same writer, slot and sequence): adopt `answers` for `context`, once. Nothing else is
    /// planned for them this tick.
    Applied { context: C, answers: Vec<Renewed> },
    /// The store decided the identical candidate did NOT apply (a definite conflict: the store's
    /// slot row is read before any predicate and records every verdict, so a candidate that had
    /// applied replays `Applied`, never a conflict; the record cannot hold its grant). Plan afresh
    /// from the record as stored, under a new attempt id.
    NotApplied,
    /// Still in doubt (unanswered again): it stays held; adopt nothing, plan nothing new.
    InDoubt,
    /// Another caller is driving it right now and adopts its answer: adopt nothing, plan nothing.
    Driven,
    /// The writer was fenced while the renewal was in doubt (a takeover), or the store answered
    /// it some other refusal: STOP, adopt nothing. A fenced writer's renewal is never re-planned:
    /// every later candidate it stamps is refused. A grant it landed stays counted, unadopted.
    Stopped,
}

/// The (bucket, window)s one retained renewal renews.
type RenewedWindows = Vec<(Box<str>, u64)>;

#[derive(Clone)]
pub struct FleetCapStore {
    store: Arc<CoreStore>,
    /// [`Self::renew`]'s retained renewal, keyed by the (bucket, window)s it renews.
    custody: Arc<RenewalCustody<RenewedWindows>>,
}

impl FleetCapStore {
    #[must_use]
    pub fn new(store: Arc<CoreStore>) -> Self {
        Self {
            store,
            custody: Arc::default(),
        }
    }

    /// Grant the claiming node more credit on `(bucket, window)`. An absent record opens at
    /// `floor` (what the fleet already spent in the window before any credit was granted). Each
    /// capped metric grants `min(want, cap - granted)`, and nothing at all unless every capped
    /// metric can grant at least `need`. Uncapped metrics grant nothing.
    ///
    /// A conflicting commit means another claim or return on this record committed first, so
    /// the claim re-reads and decides again until its own commit lands or the cap is reached.
    pub async fn claim(
        &self,
        bucket: &str,
        window: u64,
        caps: Caps,
        ask: Ask,
        floor: Figures,
    ) -> Result<Claimed, Error> {
        self.claim_units(bucket, window, caps, &[], &ask, &floor)
            .await
            .map(|(claimed, _)| claimed)
    }

    /// [`Self::claim_named`] of `caps` beside the named `units`.
    pub async fn claim_units(
        &self,
        bucket: &str,
        window: u64,
        caps: Caps,
        units: &[(&'static str, u128)],
        ask: &Ask,
        floor: &Figures,
    ) -> Result<(Claimed, Figures), Error> {
        self.claim_named(bucket, window, Capped { caps, units }, ask, floor)
            .await
    }

    /// [`Self::claim`] on a bucket that also caps the named `units`, (unit name, cap in
    /// micro-units): every capped unit is an entry of the record under its own name, granted by
    /// the same rule as the other capped metrics; the units' figures are at their position in
    /// `ask`, `floor` and the answer, and an entry short of `need` refuses the whole claim under
    /// its unit's name. An entry the stored record lacks opens at its `floor` figure, and no
    /// capped figure is read below `floor`'s (a record opened before the bucket capped a metric
    /// holds nothing for it). Also answers the fleet's ROOM once the claim settled: per capped
    /// metric, the cap less everything the fleet has been granted (uncapped metrics read 0).
    /// Other nodes' later claims only lower it.
    pub async fn claim_named(
        &self,
        bucket: &str,
        window: u64,
        capped: Capped<'_>,
        ask: &Ask,
        floor: &Figures,
    ) -> Result<(Claimed, Figures), Error> {
        check_units(capped.units)?;
        let address = address(bucket, window);
        loop {
            let (current, record) = self.read(&address).await?;
            let (claimed, room, write) = decide(record, capped, ask, floor);
            let Some(record) = write else {
                return Ok((claimed, room));
            };
            if self.put(address.clone(), current, &record).await? {
                return Ok((claimed, room));
            }
        }
    }

    /// Return credit a node was granted and will never spend, with no floor (every figure
    /// `max(figure - unused, 0)`): [`Self::release_named`]. A failed return only leaves the credit
    /// counted (under-admission).
    pub async fn release(&self, bucket: &str, window: u64, unused: Figures) -> Result<(), Error> {
        self.release_named(bucket, window, &[], &unused, &Figures::default())
            .await
    }

    /// [`Self::release_named`] of the named `units`, with no floor.
    pub async fn release_units(
        &self,
        bucket: &str,
        window: u64,
        units: &[(&'static str, u128)],
        unused: &Figures,
    ) -> Result<(), Error> {
        self.release_named(bucket, window, units, unused, &Figures::default())
            .await
    }

    /// THE ONE WAY CREDIT GOES BACK (FC-r6): the tick's return of what a lease owes and the
    /// graceful shutdown's release alike. On a bucket that caps the named `units`, each figure of
    /// `unused` is given back to its entry FLOORED: the entry becomes `max(entry - unused, floor)`
    /// (the units' figures at their position in `unused` and `floor`; an entry the record lacks
    /// has nothing to return to). The caller's `floor` is at least the store's flushed figures for
    /// the window, so a return never lowers what the ledger holds below what the window has
    /// counted: a claim's floor raise (`held = max(record, floor)`) may already have absorbed the
    /// credit owed, and a plain subtraction would then take it off twice. Atomic in the record's
    /// put loop: a conflicting commit re-reads and decides again. A record left as it was is not
    /// written. A failed return only leaves the credit counted (under-admission).
    pub async fn release_named(
        &self,
        bucket: &str,
        window: u64,
        units: &[(&'static str, u128)],
        unused: &Figures,
        floor: &Figures,
    ) -> Result<(), Error> {
        if unused.is_zero() {
            return Ok(());
        }
        check_units(units)?;
        let address = address(bucket, window);
        loop {
            let (current, record) = self.read(&address).await?;
            let Some(mut record) = record else {
                return Ok(());
            };
            let read = record.clone();
            record.return_floored(units, unused, floor);
            if record == read {
                return Ok(());
            }
            // R10-LEASE2 (1A BLOCKER 1): a failure past the read is answered `Unsettled` (the
            // return may have applied) unless it is known to have written nothing: a record that
            // does not encode, or a backend answer with no effect. The caller never puts credit
            // back on an `Unsettled` return.
            let put =
                self.put(address.clone(), current, &record)
                    .await
                    .map_err(|error| match error {
                        Error::Corrupt | Error::Backend(_) => error,
                        _ => Error::Unsettled,
                    });
            if put? {
                return Ok(());
            }
        }
    }

    /// The fleet's granted requests and spend on `(bucket, window)`, if the record exists; a named
    /// entry: see [`Self::granted_unit`].
    pub async fn granted(&self, bucket: &str, window: u64) -> Result<Option<Figures>, Error> {
        Ok(self
            .read(&address(bucket, window))
            .await?
            .1
            .map(|record| Figures {
                requests: record.requests,
                spend: record.spend,
                units: UnitFigures::new(),
            }))
    }

    /// The fleet's granted count of the named `unit` on `(bucket, window)`, if the record exists
    /// and has the unit's entry.
    pub async fn granted_unit(
        &self,
        bucket: &str,
        window: u64,
        unit: &str,
    ) -> Result<Option<u128>, Error> {
        Ok(self
            .read(&address(bucket, window))
            .await?
            .1
            .and_then(|record| record.unit(unit)))
    }

    /// The records of every renewal's (bucket, window), as stored bytes, in one store read.
    pub async fn observe(
        &self,
        renewals: &[Renewal<'_>],
    ) -> Result<Vec<Option<Secret<Vec<u8>>>>, Error> {
        if renewals.is_empty() {
            return Ok(Vec::new());
        }
        self.read_values(
            renewals
                .iter()
                .map(|renewal| address(renewal.bucket, renewal.window))
                .collect(),
        )
        .await
    }

    /// ONE attempt at the tick's renewal on the records as `observed` ([`Self::observe`]): the
    /// candidate [`plan_renewals`] builds, submitted on its own. `Ok(Some(answers))`: it applied
    /// (or had nothing to write), one answer per renewal in order; `Ok(None)`: another writer
    /// changed a record since it was observed, and NOTHING applied (one atomic candidate). It
    /// retains nothing: an uncertain outcome is [`Error::Unsettled`] and is not re-driven, so the
    /// tick renews through [`Self::renew`] or [`Self::renew_retaining`], never through this.
    pub async fn renew_once(
        &self,
        renewals: &[Renewal<'_>],
        observed: Vec<Option<Secret<Vec<u8>>>>,
    ) -> Result<Option<Vec<Renewed>>, Error> {
        let plan = plan_renewals(renewals, observed)?;
        if plan.mutations.is_empty() {
            return Ok(Some(plan.answers));
        }
        let candidate = PreparedCandidate::new(Candidate {
            id: self.store.next_id()?,
            codec: CANDIDATE_VERSION,
            predicates: plan.predicates,
            mutations: plan.mutations,
            time: None,
            result: Secret::new(b"fleetcap".to_vec()),
        })
        .map_err(|_| Error::Corrupt)?;
        Ok(self.submit(candidate).await?.then_some(plan.answers))
    }

    /// THE TICK'S GRANT RENEWAL (M10 cold path) in this handle's own custody (the live tick,
    /// `GovState::renew_fleet_grants`, calls [`Self::renew_retaining`] with the node's custody and
    /// context; this form is the tests'): every renewal of the tick decided on the records as read and committed as ONE candidate of its own, holding
    /// fleet cap rows only ([`plan_renewals`]). A conflict means another node's grant or return
    /// committed first: the records are read again and the renewals decided again under a new
    /// attempt id, never past a cap, up to [`RENEW_ATTEMPTS`] times; the line batch is never
    /// touched. One answer per renewal, in order.
    ///
    /// EXACTLY ONCE: an uncertain outcome is [`Error::Unsettled`] now and its attempt is RETAINED
    /// by this ledger handle (and its clones). The next call first re-drives that IDENTICAL
    /// candidate ([`Self::redrive`]) before reading or planning anything: applied, it answers that
    /// attempt's planned answers when it renewed the same (bucket, window)s as this call, so a
    /// caller repeating the renewals it was not answered adopts the grant once; a definite
    /// conflict plans afresh; still in doubt, driven elsewhere or fenced, it answers
    /// [`Error::Unsettled`] and plans nothing. A re-driven grant for OTHER (bucket, window)s than
    /// this call names cannot be answered here and stays counted, unadopted (a caller that
    /// changes its renewals between ticks uses [`Self::renew_retaining`] with its own context).
    pub async fn renew(&self, renewals: &[Renewal<'_>]) -> Result<Vec<Renewed>, Error> {
        if renewals.is_empty() {
            return Ok(Vec::new());
        }
        let mut keys = Vec::with_capacity(renewals.len());
        for renewal in renewals {
            keys.push((Box::<str>::from(renewal.bucket), renewal.window));
        }
        match self.redrive(&self.custody).await? {
            Redriven::Clear | Redriven::NotApplied => {}
            Redriven::Applied { context, answers } if context == keys => return Ok(answers),
            Redriven::Applied { .. } | Redriven::InDoubt | Redriven::Driven | Redriven::Stopped => {
                return Err(Error::Unsettled)
            }
        }
        self.renew_retaining(&self.custody, renewals, keys).await
    }

    /// RULING 4, FIRST: re-drive the renewal `custody` holds, the IDENTICAL candidate under its
    /// own writer, slot and sequence ([`CoreStore::retry`]), before anything new is read or
    /// planned for its buckets. See [`Redriven`] for what each answer settles; `Applied` hands the
    /// held answers and context to this caller alone, and takes them out of `custody`.
    pub async fn redrive<C>(&self, custody: &RenewalCustody<C>) -> Result<Redriven<C>, Error> {
        let Some(id) = custody.held_id() else {
            return Ok(Redriven::Clear);
        };
        let submission = match self.store.retry(id).await {
            Ok(submission) => submission,
            // The facade no longer holds it: another caller took its decision and settles it.
            Err(AccessError::UnknownOperation) => return Ok(Redriven::Driven),
            Err(error) => return Err(error.into()),
        };
        Ok(match submission.result {
            SubmitResult::Decided(decision) => match decision.as_ref() {
                Decision::Applied(_) => match custody.settle(id) {
                    Some(held) => Redriven::Applied {
                        context: held.context,
                        answers: held.answers,
                    },
                    None => Redriven::Driven,
                },
                Decision::ConditionConflict => {
                    custody.settle(id);
                    Redriven::NotApplied
                }
                _ => {
                    custody.settle(id);
                    Redriven::Stopped
                }
            },
            // Applied nothing on a send with no earlier uncertainty: the facade freed it.
            SubmitResult::NoEffect(_) => {
                custody.settle(id);
                Redriven::NotApplied
            }
            SubmitResult::Uncertain => Redriven::InDoubt,
            SubmitResult::Busy => Redriven::Driven,
            SubmitResult::Reconcile => Redriven::Stopped,
        })
    }

    /// The tick's renewal as [`Self::renew`] decides it, RETAINED in `custody` with `context`
    /// from just before its first crossing (so a tick abandoned mid-send leaves it held) until
    /// the store's answer is known. Applied: the planned answers, and `custody` is empty again. A
    /// conflict re-reads and decides again under a new attempt id, up to [`RENEW_ATTEMPTS`]
    /// times. Uncertain (or fenced in doubt): [`Error::Unsettled`], and the attempt stays held
    /// for [`Self::redrive`]. A renewal already held: [`Error::Unsettled`], nothing sent (the
    /// caller re-drives it first).
    pub async fn renew_retaining<C>(
        &self,
        custody: &RenewalCustody<C>,
        renewals: &[Renewal<'_>],
        mut context: C,
    ) -> Result<Vec<Renewed>, Error> {
        for _ in 0..RENEW_ATTEMPTS {
            if custody.in_doubt() {
                return Err(Error::Unsettled);
            }
            let observed = self.observe(renewals).await?;
            let plan = plan_renewals(renewals, observed)?;
            if plan.mutations.is_empty() {
                return Ok(plan.answers);
            }
            let candidate = PreparedCandidate::new(Candidate {
                id: self.store.next_id()?,
                codec: CANDIDATE_VERSION,
                predicates: plan.predicates,
                mutations: plan.mutations,
                time: None,
                result: Secret::new(b"fleetcap".to_vec()),
            })
            .map_err(|_| Error::Corrupt)?;
            // The facade keys its retained attempt by the candidate's operation id.
            let id = PendingId(candidate.candidate().id.operation);
            if custody
                .retain(InDoubt {
                    id,
                    answers: plan.answers,
                    context,
                })
                .is_err()
            {
                return Err(Error::Unsettled);
            }
            let submission = match self.store.submit(candidate).await {
                Ok(submission) => submission,
                Err(error) => {
                    // Not admitted: nothing crossed.
                    custody.settle(id);
                    return Err(error.into());
                }
            };
            match submission.result {
                SubmitResult::Decided(decision) => match decision.as_ref() {
                    Decision::Applied(_) => {
                        return custody
                            .settle(id)
                            .map(|held| held.answers)
                            .ok_or(Error::Unsettled);
                    }
                    Decision::ConditionConflict => match custody.settle(id) {
                        Some(held) => context = held.context,
                        None => return Err(Error::Unsettled),
                    },
                    _ => {
                        custody.settle(id);
                        return Err(Error::Unsettled);
                    }
                },
                SubmitResult::NoEffect(failure) => {
                    custody.settle(id);
                    return Err(Error::Backend(failure));
                }
                SubmitResult::Uncertain | SubmitResult::Reconcile | SubmitResult::Busy => {
                    return Err(Error::Unsettled);
                }
            }
        }
        Err(Error::Unsettled)
    }

    /// The values at `addresses`, in order, as one store read.
    async fn read_values(
        &self,
        addresses: Vec<Address>,
    ) -> Result<Vec<Option<Secret<Vec<u8>>>>, Error> {
        let wanted = addresses.len();
        let ReadResult::Values {
            observed_at,
            values,
        } = self
            .store
            .backend()
            .read(Arc::new(Read {
                dataset: self.store.info().dataset,
                addresses,
                time: None,
            }))
            .await?
        else {
            return Err(Error::Corrupt);
        };
        if values.len() != wanted || observed_at.authority != self.store.info().clock_authority {
            return Err(Error::Corrupt);
        }
        Ok(values)
    }

    async fn read(
        &self,
        address: &Address,
    ) -> Result<(Option<Secret<Vec<u8>>>, Option<Record>), Error> {
        let mut values = self.read_values(vec![address.clone()]).await?;
        let value = values.pop().flatten();
        let record = match &value {
            Some(bytes) => Some(Record::decode(bytes.expose(&crate::seal::lend()))?),
            None => None,
        };
        Ok((value, record))
    }

    /// The conditional commit: `true` applied, `false` a concurrent writer changed the record.
    async fn put(
        &self,
        address: Address,
        expected: Option<Secret<Vec<u8>>>,
        record: &Record,
    ) -> Result<bool, Error> {
        self.put_bytes(address, expected, record.encode()?).await
    }

    /// [`Self::put`] of bytes already encoded.
    async fn put_bytes(
        &self,
        address: Address,
        expected: Option<Secret<Vec<u8>>>,
        value: Vec<u8>,
    ) -> Result<bool, Error> {
        let candidate = PreparedCandidate::new(Candidate {
            id: self.store.next_id()?,
            codec: CANDIDATE_VERSION,
            predicates: vec![Predicate {
                address: address.clone(),
                expected: expected.map_or(ExpectedValue::Absent, ExpectedValue::Exact),
            }],
            mutations: vec![Mutation::Put {
                address,
                value: Secret::new(value),
            }],
            time: None,
            result: Secret::new(b"fleetcap".to_vec()),
        })
        .map_err(|_| Error::Corrupt)?;
        self.submit(candidate).await
    }

    /// Submit a conditional candidate: `true` applied, `false` a concurrent writer made a
    /// predicate false (nothing applied).
    async fn submit(&self, candidate: PreparedCandidate) -> Result<bool, Error> {
        match self.store.submit(candidate).await?.result {
            SubmitResult::Decided(decision) => match decision.as_ref() {
                Decision::Applied(_) => Ok(true),
                Decision::ConditionConflict => Ok(false),
                _ => Err(Error::Unsettled),
            },
            SubmitResult::NoEffect(failure) => Err(Error::Backend(failure)),
            _ => Err(Error::Unsettled),
        }
    }
}

/// How many stored fleet cap records were written by a pre-release (1.6.0-dev) build: every row of
/// the namespace those builds kept them in ([`RETIRED_NS`], never written again), and any record of
/// a pre-release format in this build's own. This build cannot attribute or settle them (a
/// pre-release record refuses its bucket until its window rolls, and a lifetime window never
/// rolls), so the boot refusal of pre-release stores (BUSBAR-9029) counts these. One coherent scan
/// of each namespace (pages checked against one generation); a record of this build's namespace
/// that is neither pre-release nor current counts nothing here (claims refuse it as corrupt).
/// A scan the namespace changed under (`Failure::StaleScan`) starts over, at most
/// [`PRE_RELEASE_SCAN_ATTEMPTS`] times; then it is an error, never "none found", so boot refuses
/// rather than passes a store it could not read whole.
pub async fn pre_release_fleet_records(store: &CoreStore) -> Result<usize, Error> {
    let mut attempt = 1;
    loop {
        let found = match pre_release_scan(store, RETIRED_NS).await {
            Ok(retired) => pre_release_scan(store, NS)
                .await
                .map(|current| retired.saturating_add(current)),
            failed => failed,
        };
        match found {
            Err(Error::Backend(busbar_contract::persistence::Failure::StaleScan))
                if attempt < PRE_RELEASE_SCAN_ATTEMPTS =>
            {
                attempt += 1;
            }
            answer => return answer,
        }
    }
}

/// How many times [`pre_release_fleet_records`] starts a scan the namespace changed under.
const PRE_RELEASE_SCAN_ATTEMPTS: usize = 4;

/// One coherent scan of `ns` for [`pre_release_fleet_records`]: in [`RETIRED_NS`] every row counts
/// (only a pre-release build wrote there), in [`NS`] a record of a pre-release format.
async fn pre_release_scan(store: &CoreStore, ns: NamespaceId) -> Result<usize, Error> {
    let limits = store.limits();
    let (mut after, mut generation, mut found) = (None::<Vec<u8>>, None::<u64>, 0_usize);
    loop {
        let page = store
            .backend()
            .scan(Arc::new(busbar_contract::persistence::Scan {
                dataset: store.info().dataset,
                namespace: ns,
                prefix: Vec::new(),
                after: after.clone(),
                generation,
                allow_change: false,
                max_items: limits.scan_items,
                max_bytes: limits.scan_bytes,
            }))
            .await?;
        if generation.is_some_and(|seen| seen != page.generation) {
            return Err(Error::Backend(
                busbar_contract::persistence::Failure::StaleScan,
            ));
        }
        generation = Some(page.generation);
        if page.rows.len() > limits.scan_items
            || page
                .next
                .as_ref()
                .is_some_and(|next| page.rows.last().map(|(at, _)| &at.key) != Some(next))
        {
            return Err(Error::Corrupt);
        }
        let seal = crate::seal::lend();
        for (at, value) in &page.rows {
            if at.namespace != ns.0 {
                return Err(Error::Corrupt);
            }
            if ns == RETIRED_NS
                || matches!(Record::decode(value.expose(&seal)), Err(Error::PreRelease))
            {
                found += 1;
            }
        }
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(found),
        }
    }
}

#[cfg(test)]
impl FleetCapStore {
    /// Test seam: store `bytes` as the record of `(bucket, window)` when it has none (a record a
    /// pre-release build left, say).
    pub(crate) async fn seed_raw(
        &self,
        bucket: &str,
        window: u64,
        bytes: &[u8],
    ) -> Result<bool, Error> {
        self.put_bytes(address(bucket, window), None, bytes.to_vec())
            .await
    }
}

/// Test seam: where the record of `(bucket, window)` is stored.
#[cfg(test)]
pub(crate) fn record_address(bucket: &str, window: u64) -> Address {
    address(bucket, window)
}

fn address(bucket: &str, window: u64) -> Address {
    let mut key = Vec::with_capacity(bucket.len() + 16);
    key.extend_from_slice(&(bucket.len() as u64).to_be_bytes());
    key.extend_from_slice(bucket.as_bytes());
    key.extend_from_slice(&window.to_be_bytes());
    Address {
        namespace: NS.0,
        key,
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "fleet_caps_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "fleet_caps_named_tests.rs"]
mod named_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod limit_bounds {
    use super::*;
    use crate::persistence::contending_backend::{attach, Contending};
    use crate::persistence::test_backend::Backend;
    use busbar_contract::persistence::Failure;

    #[test]
    fn record_version_is_pinned() {
        assert_eq!(RECORD_VERSION, 1);
        let written = Record::default().encode().expect("a record encodes");
        let text = String::from_utf8(written.clone())
            .unwrap()
            .replace([' ', '\n'], "");
        assert!(text.contains("\"version\":1"), "{text}");
        assert!(Record::decode(&written).is_ok());
        // Any other version is not this node's record: 2 and 3 are pre-release, the rest corrupt.
        for (version, pre_release) in [(0, false), (2, true), (3, true), (4, false)] {
            let other = text.replace("\"version\":1", &format!("\"version\":{version}"));
            let decoded = Record::decode(other.as_bytes());
            if pre_release {
                assert!(
                    matches!(decoded, Err(Error::PreRelease)),
                    "version {version}"
                );
            } else {
                assert!(matches!(decoded, Err(Error::Corrupt)), "version {version}");
            }
        }
    }

    #[tokio::test]
    async fn pre_release_scan_attempts_admits_n_and_refuses_n_plus_one() {
        assert_eq!(PRE_RELEASE_SCAN_ATTEMPTS, 4);
        // Three pre-release rows span two scan pages (the double pages two rows at a time); a
        // namespace that changes under the scan's continuation makes that scan stale.
        for (stale, found) in [(3usize, true), (4, false)] {
            let backend = Contending::new(Arc::new(Backend::default()));
            {
                let mut state = backend.inner.state.lock().unwrap();
                for n in 0..3u8 {
                    state.rows.insert(
                        Address {
                            namespace: RETIRED_NS.0,
                            key: vec![n],
                        },
                        Secret::new(b"pre-release".to_vec()),
                    );
                }
            }
            let core = attach(&backend).await;
            backend.arm(0, stale);
            let counted = pre_release_fleet_records(&core).await;
            let starts = backend
                .scan_starts
                .lock()
                .unwrap()
                .iter()
                .filter(|namespace| **namespace == RETIRED_NS.0)
                .count();
            assert_eq!(
                starts, 4,
                "{stale} stale scans: the scan is started 4 times"
            );
            if found {
                assert_eq!(
                    counted.unwrap(),
                    3,
                    "the 4th scan reads the namespace whole"
                );
            } else {
                assert!(
                    matches!(counted, Err(Error::Backend(Failure::StaleScan))),
                    "4 stale scans are an error, never none found"
                );
            }
        }
    }

    #[tokio::test]
    async fn renew_attempts_admits_n_and_refuses_n_plus_one() {
        assert_eq!(RENEW_ATTEMPTS, 8);
        const UNITS: &[(&str, u128)] = &[("limit_probe_points", 10)];
        for (conflicts, lands) in [(7usize, true), (8, false)] {
            let backend = Contending::new(Arc::new(Backend::default()));
            let store = FleetCapStore::new(Arc::new(attach(&backend).await));
            let figures: Figures = Figures {
                units: std::iter::once(1u128).collect(),
                ..Figures::default()
            };
            let renewals = [Renewal {
                bucket: "group:limit-renew@day",
                window: 1,
                capped: Capped {
                    caps: Caps::default(),
                    units: UNITS,
                },
                ask: Ask {
                    need: figures.clone(),
                    want: figures,
                },
                floor: Figures::default(),
            }];
            backend.arm(conflicts, 0);
            let renewed = store.renew(&renewals).await;
            assert_eq!(
                backend.commits.load(std::sync::atomic::Ordering::SeqCst),
                8,
                "{conflicts} conflicts: the renewal decides exactly 8 times"
            );
            if lands {
                assert!(matches!(renewed.unwrap()[0], Ok((Claimed::Granted(_), _))));
            } else {
                assert!(matches!(renewed, Err(Error::Unsettled)));
            }
        }
    }
}
