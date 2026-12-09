// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Host-attributed raw measurements: the evidence a measurement checkpoint carries
//! ([`MeasurementEvidence`]), checked whenever a stored checkpoint is read, and the system
//! identity a system measurement is billed to (`system_identity`).
use crate::governance::selected::{UnitCheckpoint, UnitTarget};
use crate::hashing::Sha256;
use busbar_kernel_ledger::cost::measurement_lane;
use serde::{Deserialize, Serialize};

/// The most usage classes one host measurement names (core's own bound; not `unit_sum::MAX_CLASSES`).
pub const MAX_MEASURED_CLASSES: usize = 64;
pub(crate) const MAX_REVISIONS: usize = 4096;
const MAX_TEXT: usize = 1024;
const MAX_CLASS_TEXT: usize = 256;

/// Written internally tagged by `kind`. Read through [`OriginWire`], never through serde's
/// internally tagged reader: that one buffers the object and replays every number through
/// `deserialize_any`, where the exact-number JSON facade hands it as a token map, so a request
/// origin's `unit` and each target's `window` were refused as "a map, expected u64" and a stored
/// measurement checkpoint could not be read back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
#[serde(try_from = "OriginWire")]
enum Origin {
    Request {
        principal: String,
        group: String,
        targets: Vec<UnitTarget>,
        unit: u64,
    },
    System,
}

#[derive(Clone, Copy, Deserialize)]
enum OriginKind {
    Request,
    System,
}

/// The same object [`Origin`] writes, read field by field: the four request members belong to
/// `Request` alone (all required there, all refused on `System`, never `null`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginWire {
    kind: OriginKind,
    #[serde(default, deserialize_with = "present")]
    principal: Option<String>,
    #[serde(default, deserialize_with = "present")]
    group: Option<String>,
    #[serde(default, deserialize_with = "present")]
    targets: Option<Vec<UnitTarget>>,
    #[serde(default, deserialize_with = "present")]
    unit: Option<u64>,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

impl TryFrom<OriginWire> for Origin {
    type Error = &'static str;

    fn try_from(wire: OriginWire) -> Result<Self, Self::Error> {
        let OriginWire {
            kind,
            principal,
            group,
            targets,
            unit,
        } = wire;
        match (kind, principal, group, targets, unit) {
            (OriginKind::Request, Some(principal), Some(group), Some(targets), Some(unit)) => {
                Ok(Self::Request {
                    principal,
                    group,
                    targets,
                    unit,
                })
            }
            (OriginKind::Request, ..) => {
                Err("a request origin requires principal, group, targets and unit")
            }
            (OriginKind::System, None, None, None, None) => Ok(Self::System),
            (OriginKind::System, ..) => Err("a system origin carries no request members"),
        }
    }
}

/// Signed as measurement.accrued, separately from unit admission evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementEvidence {
    version: u32,
    plugin_kind: String,
    namespace: String,
    statement_digest: [u8; 32],
    classes: Vec<String>,
    origin: Origin,
    slot: u32,
    /// The accepted cumulative snapshot's revision; zero means no report.
    reported_revision: u64,
}
impl MeasurementEvidence {
    pub(crate) fn validate(&self, snapshot: &UnitCheckpoint) -> Result<(), Refusal> {
        if snapshot.id == [0; 16]
            || snapshot
                .units
                .values()
                .any(|count| !count.fits_a_64_bit_column())
            || self.version != 1
            || self.namespace.is_empty()
            || self.namespace.len() > MAX_TEXT
            || ![
                "auth",
                "store",
                "secret",
                "export",
                "hook",
                "transport",
                "plane",
            ]
            .contains(&self.plugin_kind.as_str())
            || self.statement_digest == [0; 32]
            || self.classes.is_empty()
            || self.classes.len() > MAX_MEASURED_CLASSES
            || self
                .classes
                .iter()
                .any(|name| name.is_empty() || name.len() > MAX_CLASS_TEXT)
            || self
                .classes
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.classes.len()
            || self.reported_revision == 0
            || self.reported_revision > MAX_REVISIONS as u64
            || snapshot.audit.is_some()
            || snapshot.metered
            || snapshot.provider.is_some()
            || snapshot.lane != measurement_lane(&self.plugin_kind, &self.namespace)
            || snapshot
                .units
                .keys()
                .any(|name| !self.classes.contains(name))
        {
            return Err(Refusal::Malformed);
        }
        match &self.origin {
            Origin::Request {
                principal,
                group,
                targets,
                unit,
            } => {
                if *unit == 0
                    || principal.is_empty()
                    || principal.len() > MAX_TEXT
                    || group.len() > MAX_TEXT
                    || targets.len() > MAX_MEASURED_CLASSES
                    || targets.iter().any(|target| {
                        target.bucket.len() > MAX_TEXT
                            || target
                                .group
                                .as_ref()
                                .is_some_and(|group| group.len() > MAX_TEXT)
                    })
                    || snapshot.unit != *unit
                    || &snapshot.principal != principal
                    || &snapshot.group != group
                    || &snapshot.targets != targets
                {
                    return Err(Refusal::Conflict);
                }
            }
            Origin::System => {
                if snapshot.unit != 0
                    || !snapshot.targets.is_empty()
                    || !snapshot.group.is_empty()
                    || snapshot.principal != system_identity(&self.plugin_kind, &self.namespace)
                {
                    return Err(Refusal::Conflict);
                }
            }
        }
        Ok(())
    }
}
pub(crate) fn system_identity(kind: &str, namespace: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"busbar/system-measurement/v1\0");
    for part in [kind, namespace] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    format!("system-measurement:{}", hex::encode(digest.finalize()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unavailable,
    Malformed,
    Conflict,
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod tests;
