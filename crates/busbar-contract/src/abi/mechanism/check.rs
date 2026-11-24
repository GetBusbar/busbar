// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHARED ANSWER-VALIDATOR HELPERS: the one [`Fault`] and the field checks every kind's
//! answer validator uses.

use super::decl::abi_op;
use super::door::{
    Section, SECTION_CONSUMED, SECTION_DECLARING, SECTION_REQUIRED, SECTION_SELECTS,
};

/// The validator helpers' old path: their definitions live in [`crate::records::size_limits`].
/// This re-export goes when `abi/` does.
pub use crate::records::size_limits::{
    bits, code, fault, listed, named, text, Fault, Rule, HARD_MAX_BYTES, SPAN_ABSENT,
};

/// Validates each section’s name and flags and allows at most one declaring section.
pub fn check_statement_sections(sections: &[Section]) -> Result<(), Fault> {
    sections.iter().try_for_each(check_section)?;
    if sections
        .iter()
        .filter(|s| s.flags & SECTION_DECLARING != 0)
        .count()
        > 1
    {
        return Err(fault(Rule::NotExactlyOne, "section.flags"));
    }
    Ok(())
}

abi_op! {
    /// One section: named, with known flags, never both declaring and selecting.
    fn check_section(s: &Section) as "section" for s {
        named(name);
        bits(flags, SECTION_DECLARING | SECTION_REQUIRED | SECTION_CONSUMED | SECTION_SELECTS);
        // The declaring section selects its plane already: the selecting bit beside it is
        // redundant, and refused.
        deny(s.flags & SECTION_DECLARING != 0 && s.flags & SECTION_SELECTS != 0, Contradiction, "section.flags");
    }
}
