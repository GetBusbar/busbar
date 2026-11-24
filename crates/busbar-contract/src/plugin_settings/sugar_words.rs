// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shorthand ("sugar") words of a settings statement.
//!
//! These names are core's own. The rewrite classes, sugar roles and section flags are defined here,
//! moved out of the old plugin interface folder `abi/`, whose `abi::mechanism::door` path only
//! re-exports them until `abi/` is deleted. Nothing here is part of the plugin interface. The
//! statement-sections check ([`check_statement_sections`]) lives here over plain `(name, flags)` rows.

pub use crate::abi::mechanism::kind;

use crate::records::size_limits::{fault, Fault, Rule};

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

/// A section's flags: the plugin's declaring section (a plane's verb).
pub const SECTION_DECLARING: u32 = 1;
/// A section's flags: a document must carry the section when the plugin is linked.
pub const SECTION_REQUIRED: u32 = 1 << 1;
/// A section's flags: the plugin reads the section but does not own its grammar.
pub const SECTION_CONSUMED: u32 = 1 << 2;
/// A section's flags: this section's presence uses the plane (it selects it at boot, Law 7).
pub const SECTION_SELECTS: u32 = 1 << 4;

/// Validates a Statement's `(name, flags)` sections, in Statement order: each is named (else
/// [`Rule::Missing`] `section.name`), states only known `SECTION_*` bits (else
/// [`Rule::UnknownCode`] `section.flags`) and is never both declaring and selecting (else
/// [`Rule::Contradiction`] `section.flags`); then at most one is declaring (else
/// [`Rule::NotExactlyOne`] `section.flags`).
pub fn check_statement_sections<S: AsRef<str>>(sections: &[(S, u32)]) -> Result<(), Fault> {
    sections
        .iter()
        .try_for_each(|(name, flags)| check_section(name.as_ref(), *flags))?;
    if sections
        .iter()
        .filter(|(_, flags)| flags & SECTION_DECLARING != 0)
        .count()
        > 1
    {
        return Err(fault(Rule::NotExactlyOne, "section.flags"));
    }
    Ok(())
}

/// One section: named, with known flags, never both declaring and selecting.
fn check_section(name: &str, flags: u32) -> Result<(), Fault> {
    if name.is_empty() {
        return Err(fault(Rule::Missing, "section.name"));
    }
    if flags & !(SECTION_DECLARING | SECTION_REQUIRED | SECTION_CONSUMED | SECTION_SELECTS) != 0 {
        return Err(fault(Rule::UnknownCode, "section.flags"));
    }
    // The declaring section selects its plane already: the selecting bit beside it is
    // redundant, and refused.
    if flags & SECTION_DECLARING != 0 && flags & SECTION_SELECTS != 0 {
        return Err(fault(Rule::Contradiction, "section.flags"));
    }
    Ok(())
}
