// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A unit's checkpoint snapshot, its targets and its stored form, and the fee result partitions
//! (moved here from `governance::unit_checkpoint`, D5). The custody book that staged, flushed and
//! replayed these snapshots is deleted (D2), and with it the snapshot's terminal operations (D5);
//! the plane driver's ledger post still bills a measured unit from its snapshot
//! (`accrue_measured_terminal`).

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::Count;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};
use serde::{Deserialize, Serialize};

use super::RecordStoreResult;

pub mod partitions;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitTarget {
    pub bucket: String,
    pub window: u64,
    pub group: Option<String>,
}

/// A unit's captured audit facts (up to [`partitions::MAX_AUDIT_BYTES`]), shared. They are captured
/// at admission and again when a preparation or a terminal captures them, and never change in
/// between: every copy of the checkpoint (each accepted update starts from one) shares the one
/// capture instead of copying its bytes. Written and read exactly as the byte array (`Vec<u8>`)
/// they always were, so the stored bytes do not change. The last checkpoint holding them
/// releases them.
#[derive(Clone, PartialEq, Eq)]
#[expect(
    clippy::rc_buffer,
    reason = "the Vec is moved into the Arc so the captured bytes (up to partitions::MAX_AUDIT_BYTES) are never copied; Arc<[u8]> would copy every capture once more on From<Vec<u8>> and on deserialize"
)]
pub struct AuditFacts(Arc<Vec<u8>>);

impl From<Vec<u8>> for AuditFacts {
    /// Moves the capture into the one shared allocation (its bytes are not copied); every later
    /// copy of a checkpoint shares it.
    fn from(bytes: Vec<u8>) -> Self {
        Self(Arc::new(bytes))
    }
}

impl std::ops::Deref for AuditFacts {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for AuditFacts {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for AuditFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl Serialize for AuditFacts {
    /// The byte array encoding (a sequence of bytes), as `Vec<u8>` writes it.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        <[u8]>::serialize(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for AuditFacts {
    /// Read as `Vec<u8>` reads it; the decoded bytes move into the shared allocation.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<u8>::deserialize(deserializer).map(Self::from)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnitCheckpoint {
    pub id: [u8; 16],
    pub revision: u64,
    pub unit: u64,
    pub principal: String,
    pub group: String,
    pub arrived: u64,
    /// New snapshots settle into the arrival day's budget rows. Older signed snapshots omit
    /// this field and must reproduce their original rate-only terminal operation bodies.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub budget_by_arrival_day: bool,
    pub lane: String,
    pub provider: Option<String>,
    pub era_at: u64,
    pub era_entry: Option<[u8; 12]>,
    pub units: BTreeMap<String, Count>,
    pub targets: Vec<UnitTarget>,
    pub metered: bool,
    pub ended: bool,
    pub audit: Option<AuditFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement: Option<crate::host_measurement::MeasurementEvidence>,
    /// The provider answered but its final stated usage was not billed: the `ReasonCode` name that
    /// ended the unit first (`BUSBAR-5046`), the code's own fixed word (a restored checkpoint's is
    /// read in). Absent when nothing went unread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread: Option<busbar_contract::kept::Text>,
}

/// A stored checkpoint as it is read: [`UnitCheckpoint`]'s fields, with its serde names and
/// defaults, plus the retired selected `partitions`. Unknown fields are refused, as before.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitCheckpointRecord {
    id: [u8; 16],
    revision: u64,
    unit: u64,
    principal: String,
    group: String,
    arrived: u64,
    #[serde(default)]
    budget_by_arrival_day: bool,
    lane: String,
    provider: Option<String>,
    era_at: u64,
    era_entry: Option<[u8; 12]>,
    units: BTreeMap<String, Count>,
    targets: Vec<UnitTarget>,
    metered: bool,
    ended: bool,
    /// The terminal operations a pre-release custody record carried: read and ignored (nothing
    /// replays custody any more). Kept under its stored name for the record's shape only.
    #[serde(default, rename = "terminal")]
    _terminal: Option<serde::de::IgnoredAny>,
    audit: Option<AuditFacts>,
    #[serde(default)]
    measurement: Option<crate::host_measurement::MeasurementEvidence>,
    #[serde(default)]
    unread: Option<busbar_contract::kept::Text>,
    /// Never present on a record a released build wrote: reading one is refused by name (the
    /// member has no value: `RetiredSelectedPartitions` refuses it as it is read).
    #[serde(default, rename = "partitions")]
    _partitions: Option<partitions::RetiredSelectedPartitions>,
}

impl<'de> Deserialize<'de> for UnitCheckpoint {
    /// Read as it was always written. A record carrying the retired selected `partitions`
    /// (a pre-release record) is refused by name: never misread, never silently dropped.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let UnitCheckpointRecord {
            id,
            revision,
            unit,
            principal,
            group,
            arrived,
            budget_by_arrival_day,
            lane,
            provider,
            era_at,
            era_entry,
            units,
            targets,
            metered,
            ended,
            _terminal: _,
            audit,
            measurement,
            unread,
            _partitions: _,
        } = UnitCheckpointRecord::deserialize(deserializer)?;
        Ok(Self {
            id,
            revision,
            unit,
            principal,
            group,
            arrived,
            budget_by_arrival_day,
            lane,
            provider,
            era_at,
            era_entry,
            units,
            targets,
            metered,
            ended,
            audit,
            measurement,
            unread,
        })
    }
}

impl UnitCheckpoint {
    pub fn validate(&self) -> RecordStoreResult<()> {
        crate::off_path::governance::runtime::unit_checkpoint_validate(self)
    }

    pub(super) fn budget_era(&self) -> super::BudgetEra {
        if self.budget_by_arrival_day {
            super::BudgetEra::at(self.era(), self.arrived)
        } else {
            self.era().into()
        }
    }

    pub fn era(&self) -> RawRateEra {
        RawRateEra {
            effective_from: self.era_at,
            entry_id: self.era_entry.map(EntryId),
        }
    }
}
