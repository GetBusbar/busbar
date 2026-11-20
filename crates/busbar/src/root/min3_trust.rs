// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A plane instance's counterparties as core admits them into the seats' trust book (IF §12.10 TRUST_APPROVAL,
//! §12.14): each configured upstream with the operator's approval `trust.<plane instance>.<upstream>` (core's
//! top-level `trust:`, `config::TrustApprovals`), or with nothing approved. Generic: core names no plane and no
//! mechanism; the approval's root is opaque public material the kernel verifies signatures with.

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::yaml::Value;
use busbar_kernel::trust::plane_book;
use busbar_kernel::trust::section::TrustEntry;

/// Each configured upstream of plane instance `instance` as a counterparty: with its approval when `approvals`
/// (the instance's `trust.<instance>` mapping) holds one, read by [`plane_book::approval_entry`] (its refusal
/// verbatim), and nothing approved ([`plane_book::unapproved`]) otherwise. An approval naming an upstream the
/// instance does not configure refuses the generation: an approval never stands for a counterparty that is not
/// there. The approval itself is never logged.
pub(crate) fn counterparties<'a>(
    instance: &str,
    upstreams: impl IntoIterator<Item = &'a str>,
    approvals: Option<&BTreeMap<String, Value>>,
) -> Result<Vec<(String, TrustEntry)>, String> {
    let configured: BTreeSet<&str> = upstreams.into_iter().collect();
    let mut out = Vec::with_capacity(configured.len());
    if let Some(approvals) = approvals {
        if let Some(stray) = approvals
            .keys()
            .find(|upstream| !configured.contains(upstream.as_str()))
        {
            return Err(format!(
                "`trust.{instance}.{stray}`: plane `{instance}` configures no upstream `{stray}`; a trust \
                 approval belongs to one of the instance's configured upstreams"
            ));
        }
    }
    for upstream in configured {
        match approvals.and_then(|approvals| approvals.get(upstream)) {
            Some(written) => {
                let at = format!("trust.{instance}.{upstream}");
                let value = busbar_contract::json::to_value(written)
                    .map_err(|_| format!("`{at}` is not a trust approval"))?;
                out.push((
                    upstream.to_owned(),
                    plane_book::approval_entry(&at, &value)?,
                ));
            }
            None => out.extend(plane_book::unapproved([upstream])),
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "tests/min3_trust.rs"]
mod tests;
