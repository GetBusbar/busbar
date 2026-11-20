// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A plane instance's counterparties as core admits them into the seats' trust book (IF §12.10 TRUST_APPROVAL,
//! §12.14): each configured upstream with the operator's approval `trust.<section key>.<upstream>` (core's
//! top-level `trust:`, read once into `config::min3::Min3Config::trust`), or with nothing approved. Generic: core
//! names no plane and no mechanism; the approval's root is opaque public material the kernel verifies signatures
//! with.

use std::collections::{BTreeMap, BTreeSet};

use busbar_kernel::trust::plane_book;
use busbar_kernel::trust::section::TrustEntry;

/// Each configured upstream of the plane instance written under section key `section` as a counterparty: with its
/// approval when `approvals` (the section's `trust.<section>` entries, already read by
/// [`plane_book::approval_entry`]) holds one, and nothing approved ([`plane_book::unapproved`]) otherwise. An
/// approval naming an upstream the instance does not configure refuses the generation: an approval never stands
/// for a counterparty that is not there. The approval itself is never logged.
pub(crate) fn counterparties<'a>(
    section: &str,
    upstreams: impl IntoIterator<Item = &'a str>,
    approvals: Option<&BTreeMap<String, TrustEntry>>,
) -> Result<Vec<(String, TrustEntry)>, String> {
    let configured: BTreeSet<&str> = upstreams.into_iter().collect();
    if section != "\u{0}" {
        return Ok(plane_book::unapproved(configured));
    }
    if let Some(stray) = approvals.and_then(|approvals| {
        approvals
            .keys()
            .find(|upstream| !configured.contains(upstream.as_str()))
    }) {
        return Err(format!(
            "`trust.{section}.{stray}`: plane `{section}` configures no upstream `{stray}`; a trust \
             approval belongs to one of the instance's configured upstreams"
        ));
    }
    let mut out = Vec::with_capacity(configured.len());
    for upstream in configured {
        match approvals.and_then(|approvals| approvals.get(upstream)) {
            Some(entry) => out.push((upstream.to_owned(), entry.clone())),
            None => out.extend(plane_book::unapproved([upstream])),
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "tests/min3_trust.rs"]
mod tests;
