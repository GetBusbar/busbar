// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shorthand ("sugar") words of a settings statement.
//!
//! These names are core's own. Until the old plugin interface is deleted they are still defined inside `abi/`;
//! this module is their one path for every caller, and their definitions move here when `abi/` goes
//! (`K0-HOMES.md`). Nothing here is part of the plugin interface. The statement-sections check
//! ([`check_statement_sections`]) lives here over plain `(name, flags)` rows.

pub use crate::abi::mechanism::door::{
    REWRITE_ALIAS, REWRITE_SUGAR, REWRITE_SUGAR_NAMES, REWRITE_SUGAR_ROLE, REWRITE_SUGAR_SHOWN,
    SECTION_CONSUMED, SECTION_DECLARING, SECTION_REQUIRED, SECTION_SELECTS, SUGAR_ROLE_FILL,
    SUGAR_ROLE_PATH,
};
pub use crate::abi::mechanism::kind;

use crate::abi::mechanism::check::{fault, Fault, Rule};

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
