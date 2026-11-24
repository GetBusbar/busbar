// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATEMENT VOCABULARY core still reads: the rewrite classes and sugar roles a rendering
//! states, the config sections a plugin owns or reads ([`Section`]) and the head of a kind tail.

use super::call::AbiStr;

/// A rewrite's `class`: `from` is another name config may give the plugin (a module alias). The
pub const REWRITE_ALIAS: u32 = 1;
/// A rewrite's `class`: `from` is a reference key naming the plugin (the `k` in `{k: X}`, a secret
pub const REWRITE_SUGAR: u32 = 2;
/// A rewrite's `class`: `from` is a sugar word the same Statement declares; `to` is the placeholder
pub const REWRITE_SUGAR_SHOWN: u32 = 4;
/// A rewrite's `class`: `from` is a sugar word the same Statement declares; `to` is what its value
pub const REWRITE_SUGAR_NAMES: u32 = 5;
/// A rewrite's `class`: `from` is a sugar word the same Statement declares; `to` is the core role
pub const REWRITE_SUGAR_ROLE: u32 = 6;

/// [`REWRITE_SUGAR_ROLE`]: a config `${VAR}` at a credential position names the value of this
pub const SUGAR_ROLE_FILL: &str = "fill";
/// [`REWRITE_SUGAR_ROLE`]: the value of this sugar is a file path a credential may name in place of
pub const SUGAR_ROLE_PATH: &str = "path";

/// [`Section::flags`]: the plugin's declaring section (a plane's verb).
pub const SECTION_DECLARING: u32 = 1;
/// [`Section::flags`]: a document must carry the section when the plugin is linked.
pub const SECTION_REQUIRED: u32 = 1 << 1;
/// [`Section::flags`]: the plugin reads the section but does not own its grammar.
pub const SECTION_CONSUMED: u32 = 1 << 2;
/// [`Section::flags`]: this section's presence uses the plane (it selects it at boot, Law 7).
pub const SECTION_SELECTS: u32 = 1 << 4;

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
