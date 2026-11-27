// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! STORE RESTORE DETECTION (#331). A Store restored off-node from an older backup keeps its dataset
//! identity, so nothing inside it can tell that it went back in time: the config generation, the
//! single-use claims, the anti-downgrade floors and the audit history all rewind with it.
//!
//! The evidence therefore lives outside the Store. A node started with `BUSBAR_RESTORE_WITNESS`
//! naming a node-local file keeps a HIGH-WATER MARK there: a random witness id and a sequence that
//! only grows. The same sequence is written to the Store (`busbar.restore.v1`, `mark:<id>`) first,
//! at boot, at every lease renewal and at a clean stop, and only then to the file, so the file is
//! never ahead of a Store that was not restored. At boot a Store whose mark is behind the file (or
//! missing), or whose restore epoch is behind the one the file last saw, was restored to an older
//! point.
//!
//! A detected rewind bumps the dataset's RESTORE EPOCH once (`busbar.restore.v1`, `band`: the epoch
//! and the store second it was detected at). Every node reads the band at boot:
//! - the config generation is banded: it is at least `restore_epoch << 40` (DES-331 §B3.4), so a
//!   generation, and with it the ETag `"<deployment_id>.<generation>"`, is never repeated across a
//!   restore;
//! - a single-use claim that could have been spent in the window the restore lost (one issued, or
//!   binding back to, before the band's second) is refused as spent;
//! - the node that bumped the epoch writes one `StoreRestore` journal record and one `store.restored`
//!   audit row.

use std::path::{Path, PathBuf};

use busbar_contract::Secret;

/// The environment variable naming this node's restore witness file.
const WITNESS_ENV: &str = "BUSBAR_RESTORE_WITNESS";
/// The restore rows' schema in the boot instance.
pub const RESTORE_SCHEMA: &str = "busbar.restore.v1";
const BAND_KEY: &[u8] = b"band";
const MARK_PREFIX: &[u8] = b"mark:";
const WITNESS_MAGIC: &[u8; 8] = b"BBRWIT01";
const WITNESS_LEN: usize = 8 + 16 + 16 + 8 + 8;
/// A restore epoch moves the config generation to at least `epoch << GENERATION_BAND_SHIFT`
/// (DES-331 §B3.4: `max(max(stored, request) + 1, restore_epoch << 40)`).
const GENERATION_BAND_SHIFT: u32 = 40;

/// The dataset's restore epoch and the store second the restore was detected at. `epoch == 0`: the
/// dataset was never seen restored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreBand {
    pub epoch: u64,
    pub at: u64,
}

impl RestoreBand {
    pub(crate) fn bytes(self) -> Vec<u8> {
        [self.epoch.to_be_bytes(), self.at.to_be_bytes()].concat()
    }

    /// The band a row holds; an absent row is the never-restored band.
    pub(crate) fn of(value: Option<&Secret<Vec<u8>>>) -> Result<Self, String> {
        let Some(value) = value else {
            return Ok(Self::default());
        };
        let bytes = value.expose(&crate::seal::lend());
        if bytes.len() != 16 {
            return Err("malformed restore band row".into());
        }
        let band = Self {
            epoch: u64::from_be_bytes(bytes[..8].try_into().map_err(super::boot_identity::error)?),
            at: u64::from_be_bytes(bytes[8..].try_into().map_err(super::boot_identity::error)?),
        };
        if band.epoch == 0 {
            return Err("restore band row holds epoch zero".into());
        }
        Ok(band)
    }

    /// The lowest config generation this band admits.
    #[must_use]
    pub fn generation_floor(self) -> u64 {
        if self.epoch >> (u64::BITS - GENERATION_BAND_SHIFT) != 0 {
            u64::MAX
        } else {
            self.epoch << GENERATION_BAND_SHIFT
        }
    }

    /// Whether a single-use claim whose earliest binding instant is `issued_at` (store seconds)
    /// may have been spent in the window the restore lost.
    #[must_use]
    pub fn may_have_spent(self, issued_at: u64) -> bool {
        self.epoch != 0 && issued_at < self.at
    }
}

pub(crate) fn band_key() -> Vec<u8> {
    BAND_KEY.to_vec()
}

pub(crate) fn mark_key(witness: &[u8; 16]) -> Vec<u8> {
    [MARK_PREFIX, witness.as_slice()].concat()
}

pub(crate) fn mark_of(value: Option<&Secret<Vec<u8>>>) -> Result<Option<u64>, String> {
    value
        .map(|value| {
            <[u8; 8]>::try_from(value.expose(&crate::seal::lend()).as_slice())
                .map(u64::from_be_bytes)
                .map_err(|_| "malformed restore witness mark row".to_string())
        })
        .transpose()
}

/// One witness file: the dataset it watches, its id, the last sequence written to the Store and
/// the restore epoch the node last saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WitnessRow {
    pub(crate) dataset: [u8; 16],
    pub(crate) id: [u8; 16],
    pub(crate) seq: u64,
    pub(crate) epoch: u64,
}

impl WitnessRow {
    fn bytes(self) -> Vec<u8> {
        [
            WITNESS_MAGIC.as_slice(),
            &self.dataset,
            &self.id,
            &self.seq.to_be_bytes(),
            &self.epoch.to_be_bytes(),
        ]
        .concat()
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != WITNESS_LEN || &bytes[..8] != WITNESS_MAGIC {
            return None;
        }
        let row = Self {
            dataset: bytes[8..24].try_into().ok()?,
            id: bytes[24..40].try_into().ok()?,
            seq: u64::from_be_bytes(bytes[40..48].try_into().ok()?),
            epoch: u64::from_be_bytes(bytes[48..].try_into().ok()?),
        };
        (row.id != [0; 16] && row.seq != 0).then_some(row)
    }
}

/// The witness file this node was started with, if any.
#[must_use]
pub fn witness_path() -> Option<PathBuf> {
    let raw = std::env::var_os(WITNESS_ENV)?;
    (!raw.is_empty()).then(|| PathBuf::from(raw))
}

/// The row a witness file holds; `None` when there is no file yet. A file that does not read is a
/// refusal naming the path: it is the only evidence of a restore, and booting past it would drop
/// that evidence silently.
pub(crate) fn load(path: &Path) -> Result<Option<WitnessRow>, String> {
    match std::fs::read(path) {
        Ok(bytes) => WitnessRow::parse(&bytes).map(Some).ok_or_else(|| {
            format!(
                "the restore witness {} does not read: delete it to start a new baseline (a \
                 restore made before then is not detected)",
                path.display()
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "the restore witness {} could not be read: {error}",
            path.display()
        )),
    }
}

/// Replace the witness file with `row`: written whole to a sibling, flushed, then renamed over it.
pub(crate) fn save(path: &Path, row: WitnessRow) -> Result<(), String> {
    use std::io::Write as _;
    let mut staged = path.as_os_str().to_owned();
    staged.push(".next");
    let staged = PathBuf::from(staged);
    let written = (|| {
        let mut file = std::fs::File::create(&staged)?;
        file.write_all(&row.bytes())?;
        file.sync_all()?;
        std::fs::rename(&staged, path)
    })();
    written.map_err(|error| {
        format!(
            "the restore witness {} could not be written: {error}",
            path.display()
        )
    })
}

/// What a boot found when it compared its witness with the Store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreCheck {
    /// The dataset's restore band after the check.
    pub band: RestoreBand,
    /// `Some` when the Store is behind this node's witness.
    pub rewind: Option<Rewind>,
}

/// A Store found behind this node's witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rewind {
    /// The witness's last sequence and the restore epoch it last saw.
    pub witnessed_seq: u64,
    pub witnessed_epoch: u64,
    /// What the restored Store held for them (`0`: no mark row).
    pub stored_seq: u64,
    pub stored_epoch: u64,
    /// This node bumped the restore epoch, so it writes the restore's one `StoreRestore` record;
    /// `false`: another node already recorded this restore and this one adopted its band.
    pub recorded_here: bool,
}

/// The live witness of one boot identity: its file and the row last written to the Store.
pub(crate) struct Witness {
    pub(crate) path: PathBuf,
    pub(crate) row: std::sync::Mutex<WitnessRow>,
}

impl Witness {
    pub(crate) fn row(&self) -> WitnessRow {
        *self.row.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Record that `row` is now the Store's mark, then bring the file up to it. The file lags the
    /// Store when its write fails, which can hide a restore but never invents one, so the failure
    /// is logged and the node keeps running.
    pub(crate) async fn advanced(&self, row: WitnessRow) {
        *self.row.lock().unwrap_or_else(|p| p.into_inner()) = row;
        let path = self.path.clone();
        let saved = tokio::task::spawn_blocking(move || save(&path, row))
            .await
            .unwrap_or_else(|error| Err(format!("the restore witness writer failed: {error}")));
        if let Err(why) = saved {
            tracing::warn!(
                reason = %why,
                "the restore witness lags the Store; a restore to a point after its last write is not detected"
            );
        }
    }
}

/// The comparison itself: `file` is the witness row for this dataset (`None`: no baseline yet),
/// `mark` the Store's mark for its id and `stored` the Store's band.
#[must_use]
pub(crate) fn judge(
    file: Option<WitnessRow>,
    mark: Option<u64>,
    stored: RestoreBand,
    now_s: u64,
) -> (RestoreBand, Option<Rewind>) {
    let Some(file) = file else {
        return (stored, None);
    };
    let behind = mark.is_none_or(|mark| mark < file.seq) || stored.epoch < file.epoch;
    if !behind {
        return (stored, None);
    }
    let recorded_here = stored.epoch <= file.epoch;
    let band = if recorded_here {
        RestoreBand {
            epoch: stored.epoch.max(file.epoch).saturating_add(1),
            at: now_s,
        }
    } else {
        stored
    };
    (
        band,
        Some(Rewind {
            witnessed_seq: file.seq,
            witnessed_epoch: file.epoch,
            stored_seq: mark.unwrap_or(0),
            stored_epoch: stored.epoch,
            recorded_here,
        }),
    )
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/restore_tests.rs"]
mod tests;
