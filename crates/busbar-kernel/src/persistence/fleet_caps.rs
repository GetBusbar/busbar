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
//! NAMED UNITS. Besides requests, spend and the one count figure the record always held (the
//! bucket's first named count cap, `tokens_micros`), a bucket may cap more units by name: a
//! second named cap, or a budget of a unit. Each such unit is one more ENTRY of the record,
//! (unit name, granted figure), judged against its own cap by the same rule. The caller lists a
//! bucket's further units, (name, cap), beside its [`Caps`]; [`Figures::units`] holds their
//! figures in that list's order.
//!
//! THE STORED FORMAT. A record with no named entry is written exactly as it always was,
//! `{"granted":{"requests":..,"tokens_micros":..,"spend":..}}`, so a node of the release before
//! named entries reads and writes it unchanged. A record with named entries is written as
//! `{"version":2,"requests":..,"count":..,"spend":..,"units":[{"unit":..,"granted":..}]}`: it has
//! no `granted` member, so that older node cannot decode it, grants nothing over it and refuses
//! admission on the bucket until it is upgraded (it can never write back a record that drops the
//! named entries other nodes were granted). A record in the old format reads as the record with
//! no named entry: its one count figure is the entry of the bucket's first named cap.

use super::{commit::SubmitResult, facade::CoreStore};
use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, Mutation, NamespaceId, Predicate,
    PreparedCandidate, Read, ReadResult, CANDIDATE_VERSION,
};
use busbar_contract::Secret;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const NS: NamespaceId = NamespaceId(*b"busbar.fleetcap1");

/// The `version` of a record that carries named entries.
const UNITS_VERSION: u32 = 2;

/// The figures of a bucket's named units beyond its first count cap, in the order of the unit
/// list the caller passes beside its [`Caps`]. A missing figure reads 0.
pub type UnitFigures = smallvec::SmallVec<[u128; 2]>;

/// One bucket's figures in its capped metrics: requests, the first named count (micro-units),
/// spend (the cap's own minor units) and each further named unit's count (micro-units). Never
/// negative.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Figures {
    pub requests: u64,
    pub tokens_micros: u128,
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
            tokens_micros: self.tokens_micros.saturating_sub(other.tokens_micros),
            spend: self.spend.saturating_sub(other.spend),
            units: per_unit(&self.units, &other.units, u128::saturating_sub),
        }
    }

    /// Per metric `self + other`, saturating.
    #[must_use]
    pub fn plus(&self, other: &Figures) -> Figures {
        Figures {
            requests: self.requests.saturating_add(other.requests),
            tokens_micros: self.tokens_micros.saturating_add(other.tokens_micros),
            spend: self.spend.saturating_add(other.spend),
            units: per_unit(&self.units, &other.units, u128::saturating_add),
        }
    }

    /// Per metric maximum.
    #[must_use]
    pub fn max(&self, other: &Figures) -> Figures {
        Figures {
            requests: self.requests.max(other.requests),
            tokens_micros: self.tokens_micros.max(other.tokens_micros),
            spend: self.spend.max(other.spend),
            units: per_unit(&self.units, &other.units, u128::max),
        }
    }

    /// Whether every figure is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.requests == 0
            && self.tokens_micros == 0
            && self.spend == 0
            && self.units.iter().all(|&n| n == 0)
    }
}

/// A bucket's hard caps in the units of [`Figures`]; `None`: that metric is not capped. The
/// further named units' caps travel beside it as a list of (unit name, cap in micro-units).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Caps {
    pub requests: Option<u64>,
    pub tokens_micros: Option<u128>,
    pub spend: Option<u128>,
}

/// What one claim asks for, per capped metric: at least `need`, ideally `want` (`want >= need`).
#[derive(Debug, Clone)]
pub struct Ask {
    pub need: Figures,
    pub want: Figures,
}

/// A claim's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claimed {
    /// This much more credit was granted to the claiming node (each metric `>= need`).
    Granted(Figures),
    /// The fleet has less room than `need` in this metric: nothing was granted.
    Exhausted(&'static str),
}

#[derive(Debug)]
pub enum Error {
    /// The record's bytes do not decode: no credit is granted over a record nobody can read.
    Corrupt,
    /// The commit's outcome is unknown or was refused: treated as nothing granted (credit it may
    /// have recorded stays counted against the fleet, never handed out twice).
    Unsettled,
    Store(super::facade::AccessError),
    Backend(busbar_contract::persistence::Failure),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fleet cap ledger: {self:?}")
    }
}
impl std::error::Error for Error {}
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

/// The stored record: the fleet's granted total per metric, and per named unit beyond the
/// bucket's first count cap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Record {
    requests: u64,
    /// The bucket's first named count cap's entry (the single-figure format's `tokens_micros`).
    count: u128,
    spend: u128,
    /// Every further named unit's entry, in the order first granted.
    units: Vec<UnitEntry>,
}

/// One named unit's entry of a stored record: the fleet's granted count of it (micro-units).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UnitEntry {
    unit: Box<str>,
    granted: u128,
}

/// The single-figure format's figures, member for member as that format writes them.
#[derive(Serialize, Deserialize)]
struct SingleFigures {
    requests: u64,
    tokens_micros: u128,
    spend: u128,
}

/// A record in the single-figure format: the only format before named entries, and the format
/// of every record with no named entry.
#[derive(Serialize, Deserialize)]
struct SingleRecord {
    granted: SingleFigures,
}

/// A record carrying named entries, as read.
#[derive(Deserialize)]
struct UnitsRecord {
    version: u32,
    requests: u64,
    count: u128,
    spend: u128,
    units: Vec<UnitEntry>,
}

/// A record carrying named entries, as written (the entries borrowed).
#[derive(Serialize)]
struct UnitsRecordOut<'a> {
    version: u32,
    requests: u64,
    count: u128,
    spend: u128,
    units: &'a [UnitEntry],
}

impl Record {
    /// A record opened at `floor`: one entry per unit of `units`, at its floor figure.
    fn opened_at(floor: &Figures, units: &[(&'static str, u128)]) -> Record {
        let mut record = Record {
            requests: floor.requests,
            count: floor.tokens_micros,
            spend: floor.spend,
            units: Vec::with_capacity(units.len()),
        };
        for (at, &(name, _)) in units.iter().enumerate() {
            record.units.push(UnitEntry {
                unit: Box::from(name),
                granted: unit_at(&floor.units, at),
            });
        }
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
    /// no entry for (a record written before the bucket capped it) reads its `floor` figure, as
    /// an absent record opens at the floor.
    fn held(&self, units: &[(&'static str, u128)], floor: &Figures) -> Figures {
        let mut held = Figures {
            requests: self.requests,
            tokens_micros: self.count,
            spend: self.spend,
            units: UnitFigures::new(),
        };
        for (at, &(name, _)) in units.iter().enumerate() {
            held.units
                .push(self.unit(name).unwrap_or_else(|| unit_at(&floor.units, at)));
        }
        held
    }

    /// Set the figures, the named ones in the order of `units`; every other unit's entry is kept.
    fn set(&mut self, units: &[(&'static str, u128)], figures: &Figures) {
        self.requests = figures.requests;
        self.count = figures.tokens_micros;
        self.spend = figures.spend;
        for (at, &(name, _)) in units.iter().enumerate() {
            let granted = unit_at(&figures.units, at);
            match self.units.iter_mut().find(|entry| &*entry.unit == name) {
                Some(entry) => entry.granted = granted,
                None => self.units.push(UnitEntry {
                    unit: Box::from(name),
                    granted,
                }),
            }
        }
    }

    /// Read either format. A single-figure record is the record with no named entry; a record of
    /// a version this node does not know is refused (nothing is granted over it).
    fn decode(bytes: &[u8]) -> Result<Record, Error> {
        if let Ok(record) = busbar_contract::json::parse::<UnitsRecord>(bytes) {
            if record.version != UNITS_VERSION {
                return Err(Error::Corrupt);
            }
            return Ok(Record {
                requests: record.requests,
                count: record.count,
                spend: record.spend,
                units: record.units,
            });
        }
        let single =
            busbar_contract::json::parse::<SingleRecord>(bytes).map_err(|_| Error::Corrupt)?;
        Ok(Record {
            requests: single.granted.requests,
            count: single.granted.tokens_micros,
            spend: single.granted.spend,
            units: Vec::new(),
        })
    }

    /// Write the single-figure format when the record has no named entry, else the format with
    /// named entries (which a node of the single-figure release refuses to read).
    fn encode(&self) -> Result<Vec<u8>, Error> {
        let bytes = if self.units.is_empty() {
            busbar_contract::json::to_vec(&SingleRecord {
                granted: SingleFigures {
                    requests: self.requests,
                    tokens_micros: self.count,
                    spend: self.spend,
                },
            })
        } else {
            busbar_contract::json::to_vec(&UnitsRecordOut {
                version: UNITS_VERSION,
                requests: self.requests,
                count: self.count,
                spend: self.spend,
                units: &self.units,
            })
        };
        bytes.map_err(|_| Error::Corrupt)
    }
}

#[derive(Clone)]
pub struct FleetCapStore {
    store: Arc<CoreStore>,
}

impl FleetCapStore {
    #[must_use]
    pub fn new(store: Arc<CoreStore>) -> Self {
        Self { store }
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
        self.claim_with_room(bucket, window, caps, ask, floor)
            .await
            .map(|(claimed, _)| claimed)
    }

    /// [`Self::claim`], also answering the fleet's ROOM once the claim settled: per capped metric,
    /// the cap less everything the fleet has been granted (uncapped metrics read 0). Other nodes'
    /// later claims only lower it, so a node may bound what it can still get by it.
    pub async fn claim_with_room(
        &self,
        bucket: &str,
        window: u64,
        caps: Caps,
        ask: Ask,
        floor: Figures,
    ) -> Result<(Claimed, Figures), Error> {
        self.claim_units(bucket, window, caps, &[], &ask, &floor)
            .await
    }

    /// [`Self::claim_with_room`] on a bucket that also caps the named `units`, (unit name, cap
    /// in micro-units), each an entry of the record: an entry grants by the same rule as the
    /// other capped metrics, its figures are at its position in `ask`, `floor` and the answer,
    /// and an entry short of `need` refuses the whole claim under its unit's name. An entry the
    /// stored record lacks opens at its `floor` figure, and the count figure is never read below
    /// `floor`'s (a record opened before the bucket capped a count holds zero for it).
    pub async fn claim_units(
        &self,
        bucket: &str,
        window: u64,
        caps: Caps,
        units: &[(&'static str, u128)],
        ask: &Ask,
        floor: &Figures,
    ) -> Result<(Claimed, Figures), Error> {
        let address = address(bucket, window);
        loop {
            let (current, record) = self.read(&address).await?;
            let mut record = record.unwrap_or_else(|| Record::opened_at(floor, units));
            let mut held = record.held(units, floor);
            // The count figure never reads below the floor this claim was given: a record opened
            // while the bucket capped no count holds zero for it, and the first claim under a
            // count cap brings in the window's count of the newly capped unit. Raising it only
            // shrinks the room, so it can never grant past a cap.
            if caps.tokens_micros.is_some() {
                held.tokens_micros = held.tokens_micros.max(floor.tokens_micros);
            }
            let mut room = Figures {
                requests: caps
                    .requests
                    .map_or(0, |cap| cap.saturating_sub(held.requests)),
                tokens_micros: caps
                    .tokens_micros
                    .map_or(0, |cap| cap.saturating_sub(held.tokens_micros)),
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
                ($field:ident, $cap:expr, $metric:literal) => {
                    if $cap.is_some() {
                        if room.$field < ask.need.$field {
                            return Ok((Claimed::Exhausted($metric), room));
                        }
                        granted.$field = ask.want.$field.max(ask.need.$field).min(room.$field);
                    }
                };
            }
            grant!(requests, caps.requests, "requests");
            grant!(tokens_micros, caps.tokens_micros, "tokens");
            for (at, &(name, _)) in units.iter().enumerate() {
                let (left, need) = (unit_at(&room.units, at), unit_at(&ask.need.units, at));
                if left < need {
                    return Ok((Claimed::Exhausted(name), room));
                }
                granted.units[at] = unit_at(&ask.want.units, at).max(need).min(left);
            }
            grant!(spend, caps.spend, "budget");
            if granted.is_zero() {
                // Nothing more fits and nothing more is needed: no write.
                return Ok((Claimed::Granted(granted), room));
            }
            record.set(units, &held.plus(&granted));
            if self.put(address.clone(), current, &record).await? {
                let room = room.less(&granted);
                return Ok((Claimed::Granted(granted), room));
            }
        }
    }

    /// Return credit a node was granted and will never spend (graceful shutdown). Never takes
    /// the record below zero; a failed return only leaves the credit counted (under-admission).
    pub async fn release(&self, bucket: &str, window: u64, unused: Figures) -> Result<(), Error> {
        self.release_units(bucket, window, &[], &unused).await
    }

    /// [`Self::release`] on a bucket that also caps the named `units`: each unit's unused figure
    /// is at its position in `unused`, and is returned to that unit's entry (an entry the record
    /// lacks has nothing to return to).
    pub async fn release_units(
        &self,
        bucket: &str,
        window: u64,
        units: &[(&'static str, u128)],
        unused: &Figures,
    ) -> Result<(), Error> {
        if unused.is_zero() {
            return Ok(());
        }
        let address = address(bucket, window);
        loop {
            let (current, record) = self.read(&address).await?;
            let Some(mut record) = record else {
                return Ok(());
            };
            record.requests = record.requests.saturating_sub(unused.requests);
            record.count = record.count.saturating_sub(unused.tokens_micros);
            record.spend = record.spend.saturating_sub(unused.spend);
            for (at, &(name, _)) in units.iter().enumerate() {
                if let Some(entry) = record.units.iter_mut().find(|entry| &*entry.unit == name) {
                    entry.granted = entry.granted.saturating_sub(unit_at(&unused.units, at));
                }
            }
            if self.put(address.clone(), current, &record).await? {
                return Ok(());
            }
        }
    }

    /// The fleet's granted total on `(bucket, window)`, if the record exists (named entries
    /// aside: see [`Self::granted_unit`]).
    pub async fn granted(&self, bucket: &str, window: u64) -> Result<Option<Figures>, Error> {
        Ok(self
            .read(&address(bucket, window))
            .await?
            .1
            .map(|record| Figures {
                requests: record.requests,
                tokens_micros: record.count,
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

    async fn read(
        &self,
        address: &Address,
    ) -> Result<(Option<Secret<Vec<u8>>>, Option<Record>), Error> {
        let ReadResult::Values {
            observed_at,
            mut values,
        } = self
            .store
            .backend()
            .read(Arc::new(Read {
                dataset: self.store.info().dataset,
                addresses: vec![address.clone()],
                time: None,
            }))
            .await?
        else {
            return Err(Error::Corrupt);
        };
        if values.len() != 1 || observed_at.authority != self.store.info().clock_authority {
            return Err(Error::Corrupt);
        }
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
#[path = "fleet_caps_tests.rs"]
mod tests;
