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
use busbar_kernel::upstreams::{ProgramPin, UpstreamDef, Upstreams};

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

/// The TRUST_APPROVAL fragments a stamped boot's planes handed back beside the conversion of their older sections
/// (the operator's root once written inline), read by the one reader of an approval
/// ([`busbar_kernel::config::min3::trust_entries`]) and keyed as the document files them: by the block's section
/// key, then upstream. What the boot admits those counterparties with once the normalization filed them.
///
/// # Errors
/// The first approval the reader refuses.
pub(crate) fn settled_approvals(
    settled: &[busbar_migrate::Settled],
) -> Result<busbar_kernel::config::min3::TrustEntries, String> {
    let mut written: BTreeMap<String, BTreeMap<String, busbar_contract::yaml::Value>> =
        BTreeMap::new();
    for answer in settled {
        let [section] = answer.path.as_slice() else {
            continue;
        };
        for fragment in &answer.core_cfg {
            if fragment.section == busbar_migrate::core_cfg_section::TRUST_APPROVAL {
                written
                    .entry(section.clone())
                    .or_default()
                    .insert(fragment.name.clone(), (*fragment.value).clone());
            }
        }
    }
    written
        .iter()
        .map(|(section, approvals)| {
            busbar_kernel::config::min3::trust_entries(section, approvals)
                .map(|entries| (section.clone(), entries))
        })
        .collect()
}

/// Refuses every `trust.<section>.<upstream>.items` written for an upstream that has no authenticity root core
/// holds: no `root` in the approval itself, and no key pin (`tls.pin_spki`), operator CA (`tls.trust`) or program
/// pin (`command.pin`) on the configured upstream. Such an upstream is unpinned: it approves nothing, so an item
/// approved there would be served at whatever answers at its address. Run where the approvals are admitted
/// (`--validate` and every generation), after [`counterparties`] refused a stray one. Names the key, never a digest.
pub(crate) fn unrooted_items(
    section: &str,
    upstreams: &dyn Upstreams,
    approvals: Option<&BTreeMap<String, TrustEntry>>,
) -> Result<(), String> {
    for (upstream, entry) in approvals.into_iter().flatten() {
        if entry.approved.is_empty() || entry.pin.as_ref().is_some_and(|pin| pin.root) {
            continue;
        }
        if upstreams.get(upstream).is_some_and(|def| rooted(&def)) {
            continue;
        }
        return Err(format!(
            "`trust.{section}.{upstream}.items`: `{section}.{upstream}` has no authenticity root (no \
             `trust.{section}.{upstream}.root`, and no key pin, operator CA or program pin on the upstream), \
             so it is unpinned and approves nothing; pin the upstream, or remove its item approvals"
        ));
    }
    Ok(())
}

/// Whether core holds out-of-band material that authenticates the configured upstream's far end.
fn rooted(def: &UpstreamDef) -> bool {
    !def.tls.pin_spki.is_empty()
        || def.tls.trust.is_some()
        || def
            .command
            .as_ref()
            .is_some_and(|command| matches!(command.pin, ProgramPin::LocalProgram { .. }))
}

#[cfg(test)]
#[path = "tests/min3_trust.rs"]
mod tests;
