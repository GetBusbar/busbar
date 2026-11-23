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

use super::{commit::SubmitResult, facade::CoreStore};
use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, Mutation, NamespaceId, Predicate,
    PreparedCandidate, Read, ReadResult, CANDIDATE_VERSION,
};
use busbar_contract::Secret;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const NS: NamespaceId = NamespaceId(*b"busbar.fleetcap1");

/// One bucket's figures in the three capped metrics: requests, tokens (micro-units) and spend
/// (the cap's own minor units). Never negative.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Figures {
    pub requests: u64,
    pub tokens_micros: u128,
    pub spend: u128,
}

impl Figures {
    /// Per metric `self - other`, never below zero.
    #[must_use]
    pub fn less(self, other: Figures) -> Figures {
        Figures {
            requests: self.requests.saturating_sub(other.requests),
            tokens_micros: self.tokens_micros.saturating_sub(other.tokens_micros),
            spend: self.spend.saturating_sub(other.spend),
        }
    }

    /// Per metric `self + other`, saturating.
    #[must_use]
    pub fn plus(self, other: Figures) -> Figures {
        Figures {
            requests: self.requests.saturating_add(other.requests),
            tokens_micros: self.tokens_micros.saturating_add(other.tokens_micros),
            spend: self.spend.saturating_add(other.spend),
        }
    }

    /// Per metric maximum.
    #[must_use]
    pub fn max(self, other: Figures) -> Figures {
        Figures {
            requests: self.requests.max(other.requests),
            tokens_micros: self.tokens_micros.max(other.tokens_micros),
            spend: self.spend.max(other.spend),
        }
    }
}

/// A bucket's hard caps in the units of [`Figures`]; `None`: that metric is not capped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Caps {
    pub requests: Option<u64>,
    pub tokens_micros: Option<u128>,
    pub spend: Option<u128>,
}

/// What one claim asks for, per capped metric: at least `need`, ideally `want` (`want >= need`).
#[derive(Debug, Clone, Copy)]
pub struct Ask {
    pub need: Figures,
    pub want: Figures,
}

/// A claim's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// The stored record: the fleet's granted total per metric.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct Record {
    granted: Figures,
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
        let address = address(bucket, window);
        loop {
            let (current, record) = self.read(&address).await?;
            let mut record = record.unwrap_or(Record { granted: floor });
            let room = Figures {
                requests: caps
                    .requests
                    .map_or(0, |cap| cap.saturating_sub(record.granted.requests)),
                tokens_micros: caps
                    .tokens_micros
                    .map_or(0, |cap| cap.saturating_sub(record.granted.tokens_micros)),
                spend: caps
                    .spend
                    .map_or(0, |cap| cap.saturating_sub(record.granted.spend)),
            };
            let mut granted = Figures::default();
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
            grant!(spend, caps.spend, "budget");
            if granted == Figures::default() {
                // Nothing more fits and nothing more is needed: no write.
                return Ok((Claimed::Granted(granted), room));
            }
            record.granted = record.granted.plus(granted);
            if self.put(address.clone(), current, &record).await? {
                return Ok((Claimed::Granted(granted), room.less(granted)));
            }
        }
    }

    /// Return credit a node was granted and will never spend (graceful shutdown). Never takes
    /// the record below zero; a failed return only leaves the credit counted (under-admission).
    pub async fn release(&self, bucket: &str, window: u64, unused: Figures) -> Result<(), Error> {
        if unused == Figures::default() {
            return Ok(());
        }
        let address = address(bucket, window);
        loop {
            let (current, record) = self.read(&address).await?;
            let Some(mut record) = record else {
                return Ok(());
            };
            record.granted = record.granted.less(unused);
            if self.put(address.clone(), current, &record).await? {
                return Ok(());
            }
        }
    }

    /// The fleet's granted total on `(bucket, window)`, if the record exists.
    pub async fn granted(&self, bucket: &str, window: u64) -> Result<Option<Figures>, Error> {
        Ok(self
            .read(&address(bucket, window))
            .await?
            .1
            .map(|record| record.granted))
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
            Some(bytes) => Some(
                busbar_contract::json::parse::<Record>(bytes.expose(&crate::seal::lend()))
                    .map_err(|_| Error::Corrupt)?,
            ),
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
        let value = busbar_contract::json::to_vec(record).map_err(|_| Error::Corrupt)?;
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
