// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATEMENT VOCABULARY core still reads: the rewrite classes and sugar roles a rendering
//! states and the flags of the config sections a plugin owns or reads.

/// The rewrite classes, sugar roles and section flags' old path: their definitions live in
/// [`crate::plugin_settings::sugar_words`]. This re-export goes when `abi/` does.
pub use crate::plugin_settings::sugar_words::{
    REWRITE_ALIAS, REWRITE_SUGAR, REWRITE_SUGAR_NAMES, REWRITE_SUGAR_ROLE, REWRITE_SUGAR_SHOWN,
    SECTION_CONSUMED, SECTION_DECLARING, SECTION_REQUIRED, SECTION_SELECTS, SUGAR_ROLE_FILL,
    SUGAR_ROLE_PATH,
};
