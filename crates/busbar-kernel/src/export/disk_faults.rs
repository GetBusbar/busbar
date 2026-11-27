// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The disk lane's faults for one export instance: counted on every occurrence, logged once per
//! condition (a latch re-armed only by recovery).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

use busbar_contract::services::codes::{
    DISK_APPEND_FAILED, DISK_FAULT_APPEND, DISK_FAULT_OPEN, DISK_FAULT_RENAME,
    DISK_FAULT_RETENTION, DISK_FAULT_SHIFT, DISK_OPEN_FAILED, DISK_RENAME_FAILED,
    DISK_RETENTION_FAILED, DISK_SHIFT_FAILED,
};
use busbar_contract::services::DiskReport;

use crate::host_disk::RotationWords;
use crate::plugin_text::PluginCode;
use crate::snapshot::EXPORT_DISK_FAULTS_TOTAL;

/// One disk-lane fault. Each has a fixed fault number (IF 12.21; the export kind's contract
/// carries the numbers). Core renders a code only when the instance's plugin declared that number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskFault {
    Append,
    Open,
    Retention,
    Shift,
    Rename,
}

impl DiskFault {
    /// The fault's fixed number on the disk lane.
    pub(crate) const fn number(self) -> u16 {
        match self {
            Self::Append => DISK_FAULT_APPEND,
            Self::Open => DISK_FAULT_OPEN,
            Self::Retention => DISK_FAULT_RETENTION,
            Self::Shift => DISK_FAULT_SHIFT,
            Self::Rename => DISK_FAULT_RENAME,
        }
    }

    /// The fault's bounded `fault` label and log field.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Append => "append",
            Self::Open => "open",
            Self::Retention => "retention",
            Self::Shift => "shift",
            Self::Rename => "rename",
        }
    }

    /// Open and append failures drop lines of this export; rotation faults lose nothing.
    const fn lost(self) -> bool {
        matches!(self, Self::Append | Self::Open)
    }

    const fn slot(self) -> usize {
        self as usize
    }
}

/// Per instance: one latch and one occurrence count per [`DiskFault`].
#[derive(Default)]
pub(crate) struct DiskFaults {
    latched: [AtomicBool; 5],
    counts: [AtomicU64; 5],
    /// Per fault, the `busbar_export_disk_faults_total{instance, fault}` handle, kept once the process
    /// recorder is installed so a repeating fault neither allocates its label nor looks up the recorder.
    counters: [OnceLock<metrics::Counter>; 5],
}

impl DiskFaults {
    /// How many times `fault` occurred. Read by the tests only: production readers use
    /// `busbar_export_disk_faults_total`.
    #[cfg(test)]
    pub(crate) fn count(&self, fault: DiskFault) -> u64 {
        self.counts[fault.slot()].load(Ordering::Relaxed)
    }

    /// Record what one `disk.append` reported. Every fault is counted; only a fault whose latch
    /// was clear is logged. A landed append clears the open and append latches; a rotation that
    /// was attempted clears the latch of each rotation step that did not fail.
    #[cfg(test)]
    pub(crate) fn note(
        &self,
        instance: &str,
        path: &str,
        report: &DiskReport,
        code: impl Fn(u16) -> Option<PluginCode>,
    ) {
        self.note_with(instance, path, report, &RotationWords::default(), code);
    }

    /// [`Self::note`] with the host's own record of the rotation's OS words, which the server-log line of a
    /// rotation fault carries. The plugin-facing `report` is not changed by them.
    pub(crate) fn note_with(
        &self,
        instance: &str,
        path: &str,
        report: &DiskReport,
        rotation: &RotationWords,
        code: impl Fn(u16) -> Option<PluginCode>,
    ) {
        match report.step {
            0 => {
                self.clear(DiskFault::Open);
                self.clear(DiskFault::Append);
            }
            DISK_OPEN_FAILED => self.raise(DiskFault::Open, instance, path, report.error, &code),
            DISK_APPEND_FAILED => {
                self.raise(DiskFault::Append, instance, path, report.error, &code);
            }
            _ => {}
        }
        let attempted = report.rotated || report.faults != 0;
        for (fault, bit, words) in [
            (
                DiskFault::Retention,
                DISK_RETENTION_FAILED,
                rotation.retention,
            ),
            (DiskFault::Shift, DISK_SHIFT_FAILED, rotation.shift),
            (DiskFault::Rename, DISK_RENAME_FAILED, rotation.rename),
        ] {
            if report.faults & bit != 0 {
                self.raise(fault, instance, path, words, &code);
            } else if attempted {
                self.clear(fault);
            }
        }
    }

    fn raise(
        &self,
        fault: DiskFault,
        instance: &str,
        path: &str,
        error: &str,
        code: &impl Fn(u16) -> Option<PluginCode>,
    ) {
        self.counts[fault.slot()].fetch_add(1, Ordering::Relaxed);
        self.counter(fault, instance).increment(1);
        if !self.latched[fault.slot()].swap(true, Ordering::AcqRel) {
            crate::diagnostics::export_disk_fault(
                code(fault.number()),
                fault.word(),
                fault.number(),
                fault.lost(),
                instance,
                path,
                error,
            );
        }
    }

    /// The fault's counter handle: the kept one, or a fresh registration (kept only once the process recorder
    /// is installed; a handle taken before that would count into the no-op recorder for good).
    fn counter(&self, fault: DiskFault, instance: &str) -> metrics::Counter {
        let kept = &self.counters[fault.slot()];
        if let Some(counter) = kept.get() {
            return counter.clone();
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "the configured export instance name, owned once per fault kind as the counter's label: the handle is kept after the recorder is installed, so this runs once per (instance, fault kind)"
            )
        )]
        let counter = metrics::counter!(EXPORT_DISK_FAULTS_TOTAL, "instance" => instance.to_owned(), "fault" => fault.word());
        if crate::snapshot::recorder_installed() {
            let _ = kept.set(counter.clone());
        }
        counter
    }

    fn clear(&self, fault: DiskFault) {
        self.latched[fault.slot()].store(false, Ordering::Release);
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/disk_faults_tests.rs"]
mod tests;
