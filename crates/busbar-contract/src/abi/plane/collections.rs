// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Collection declarations in `Statement::extensions` (`BLOB_OCTETS`, flags zero).
//! An absent descriptor declares no collections. A present descriptor must use the format below.
//! The value is little-endian u32 version, count, then count triples (kind, mode, parent).
//! Mode 1 is upsert, 2 append; parent `u32::MAX` means none. All indices are local to
//! this instance's record kinds. Unknown versions, fields and modes fail admission.
//! Retention remains the neutral [`RecordRetention`](super::RecordRetention) declaration.

/// Record identity behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionMode {
    /// Replace the record with the same id.
    Upsert,
    /// Append a new sequence entry.
    Append,
}
/// An instance-local collection, with no business-specific kind names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordCollection {
    /// Index into the declaring instance's record kinds.
    pub kind: u32,
    /// Identity behavior.
    pub mode: CollectionMode,
    /// Parent kind index; a parent must itself be declared in upsert mode.
    pub parent: Option<u32>,
}
