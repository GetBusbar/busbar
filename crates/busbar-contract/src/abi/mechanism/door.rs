// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATEMENT VOCABULARY core still reads: the rewrite classes and sugar roles a rendering
//! states, the config sections a plugin owns or reads ([`Section`]) and the head of a kind tail.

use super::call::AbiStr;

/// The rewrite classes, sugar roles and section flags' old path: their definitions live in
/// [`crate::plugin_settings::sugar_words`]. This re-export goes when `abi/` does.
pub use crate::plugin_settings::sugar_words::{
    REWRITE_ALIAS, REWRITE_SUGAR, REWRITE_SUGAR_NAMES, REWRITE_SUGAR_ROLE, REWRITE_SUGAR_SHOWN,
    SECTION_CONSUMED, SECTION_DECLARING, SECTION_REQUIRED, SECTION_SELECTS, SUGAR_ROLE_FILL,
    SUGAR_ROLE_PATH,
};

/// One top-level config section the plugin owns or reads.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Section {
    /// The section's key.
    pub name: AbiStr,
    /// `SECTION_*` bits.
    pub flags: u32,
    /// Alignment padding.
    pub _reserved: u32,
}

/// The head every kind's Statement tail leads with.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KindTailHead {
    /// `size_of` the whole kind tail.
    pub size: u32,
    /// Alignment padding.
    pub _reserved: u32,
}
