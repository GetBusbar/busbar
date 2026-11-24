// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export kind's ABI words: its version, the frozen record field vocabulary ([`ExportField`]), the
//! check phases ([`CheckPhase`]) and the scrape family kinds (`SCRAPE_KIND_*`). The stream vocabulary is
//! [`ExportStream`](crate::export_stream::ExportStream).

/// Compatibility path only: export plugins pinned to a pre-1.6.0 contract name the stream vocabulary
/// here. The one definition is [`crate::export_stream::ExportStream`]; this line goes when the export
/// plugins repin onto the MIN-3 interface (W1-P-EXPORT-*).
pub use crate::export_stream::ExportStream;

/// The export kind's ABI version: v1.5.5 shipped `2`, so 1.6.0 ships `3`.
pub const ABI_VERSION: u32 = super::versions::EXPORT.raw();

/// The export vocabulary's old path: its definitions live in [`crate::export_calls::codes`].
/// This re-export goes when `abi/` does.
pub use crate::export_calls::codes::{
    CheckPhase, ExportField, CHECK_PHASE_INSTANCES, CHECK_PHASE_LIMITS, SCRAPE_KIND_COUNTER,
    SCRAPE_KIND_GAUGE, SCRAPE_KIND_HISTOGRAM, SCRAPE_KIND_SUMMARY, SCRAPE_KIND_UNTYPED,
};
