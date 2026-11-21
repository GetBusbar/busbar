// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const HIGH_WATER_FILE: &str = "plugin-highwater.json";

/// The per-plugin-name high-water marks: `name` -> the highest version of that name this deployment
/// has seen and loaded. Persisted under the fleet data dir when one is configured, memory-only
/// otherwise (`persist` is a no-op without a `data_dir`).
#[derive(Debug, Clone, Default)]
pub struct HighWaterMarks {
    /// The data-dir file backing these marks, or `None` for a memory-only store (no `data_dir`).
    path: Option<PathBuf>,
    pub(crate) marks: BTreeMap<String, String>,
}

impl HighWaterMarks {
    #[must_use]
    pub fn load(data_dir: Option<&Path>) -> (Self, Option<String>) {
        let Some(dir) = data_dir else {
            return (HighWaterMarks::default(), None);
        };
        let (path, marks, note) = crate::cold::highwater::load(dir);
        (
            HighWaterMarks {
                path: Some(path),
                marks,
            },
            note,
        )
    }

    #[must_use]
    pub fn marks(&self) -> BTreeMap<String, String> {
        crate::cold::highwater::copy(&self.marks)
    }

    pub fn persist(&self) -> std::io::Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let body = crate::cold::highwater::body(&self.marks)?;
        crate::durable::write_with(
            path,
            &body,
            crate::durable::DurableOpts { mode: Some(0o600) },
        )
    }
}

#[cfg(test)]
#[path = "tests/highwater_tests.rs"]
mod tests;
