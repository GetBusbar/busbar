// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `POST /api/v1/admin/{term}/{name}/approve`: the operator approves the one item a plane sighted
//! at member `{name}` of the plane whose root config term is `{term}`, at the fingerprint the
//! operator reviewed.
//!
//! Approving is core's and only core's: the trust book is not a plane's to write (IF 12.14), and
//! approve is not a plane verb. This route is the trust book's own decision
//! (`POST /api/v1/admin/trust/approve`) addressed the way an operator of a plane's members thinks
//! of it: by the plane's root term and the member's name, with the fingerprint the member's
//! sighting reported. It finds the one item key the plane sighted at that member and approves it at
//! that fingerprint, so an item that changed since it was reviewed is refused as stale, never
//! approved unseen. Core names no plane and no item: the term is whatever root term a plane
//! declares, and the item is whatever word the plane sighted it under. The decision itself is the
//! trust verbs' one path ([`bound::trust_rule_effect`]): the same refusals, the same
//! unknown-outcome receipt, and the kernel's typed audit row as the one row.

use std::sync::atomic::AtomicBool;

use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
use busbar_core_admin::governance::GovernanceError;
use busbar_kernel::host_services::KernelServices;
use busbar_kernel::trust::book::{KeyRow, Reviewed, Ruling};

use crate::root::units_admin::bound::{self, EffectAnswer};
use crate::root::units_admin::AdminAnswer;

const SUFFIX: &str = "approve";

/// The `(term, member)` a request target names: the two path segments between the admin prefix
/// and `/approve`, each non-empty.
pub(crate) fn member_of(target: &str) -> Option<(&str, &str)> {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let rest = path
        .strip_prefix(busbar_kernel::api::ADMIN_PREFIX)?
        .strip_prefix('/')?;
    let mut segments = rest.split('/');
    let (Some(term), Some(member), Some(SUFFIX), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    (!term.is_empty() && !member.is_empty()).then_some((term, member))
}

/// The fingerprint a body carries: `{"fingerprint": "<64 lowercase hex>"}` and nothing else.
pub(crate) fn fingerprint_of(body: &[u8]) -> Result<String, AdminAnswer> {
    let malformed = |message: &str| bound::trust_refused("malformed_body", message);
    let doc: json::Value =
        json::parse_value(body).map_err(|_| malformed("the body must be JSON `{fingerprint}`"))?;
    let object = doc
        .as_object()
        .ok_or_else(|| malformed("the body must be an object `{fingerprint}`"))?;
    if let Some((member, _)) = object.iter().find(|(member, _)| *member != "fingerprint") {
        return Err(malformed(&format!(
            "unknown member `{member}`: the body is `{{fingerprint}}`"
        )));
    }
    let fingerprint = object
        .get(&"fingerprint")
        .and_then(json::Value::as_str)
        .ok_or_else(|| malformed("fingerprint is required: send the one the sighting reported"))?;
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(malformed(
            "fingerprint is the 64 lowercase hex digits the sighting reported",
        ));
    }
    Ok(fingerprint.to_owned())
}

/// The root config term plane instance `instance` is written under, as the start grammar records
/// it (DESIGN-REFINE G2); the instance name when no grammar recorded one.
fn term_of(instance: &str) -> &str {
    crate::root::boot::images::start_images_grammar()
        .map_or(instance, |grammar| grammar.section_key_of(instance))
}

/// The item key of `member` among the book's rows: exactly one item row whose instance is written
/// under `term` (`in_term`) and whose counterparty is `member`. None: no item of that member was
/// ever sighted (404). More than one: two instances of the plane register a member of that name,
/// or the member offers more than one item, and the operator must say which key through the trust
/// book's own route (409).
pub(crate) fn item_key(
    rows: &[KeyRow],
    term: &str,
    member: &str,
    in_term: impl Fn(&str) -> bool,
) -> Result<String, AdminAnswer> {
    let mut items = rows.iter().filter(|row| {
        row.item.is_some() && row.counterparty == member && in_term(row.instance.as_str())
    });
    let Some(found) = items.next() else {
        return Err(bound::trust_refused(
            "unknown_resource",
            &format!("no item of `{term}` member `{member}` has been sighted"),
        ));
    };
    if items.next().is_some() {
        return Err(bound::trust_refused(
            "state_conflict",
            &format!(
                "`{term}` member `{member}` names more than one sighted item key: approve the \
                 one you reviewed through POST /api/v1/admin/trust/approve"
            ),
        ));
    }
    Ok(found.key())
}

/// Approve the item sighted at the member `path` names, at the fingerprint the operator reviewed.
/// `audited` reports to the walk whether the kernel wrote this request's typed audit row.
pub(crate) async fn approve(
    kernel: Option<&KernelServices>,
    path: &str,
    body: &[u8],
    actor: &str,
    operation: Option<&str>,
    audited: &AtomicBool,
) -> Result<EffectAnswer, GovernanceError> {
    let unapplied = |answer: AdminAnswer| Ok(EffectAnswer::unapplied(answer));
    let Some((term, member)) = member_of(path) else {
        return unapplied(bound::trust_refused(
            "unknown_resource",
            "the path names no member",
        ));
    };
    let fingerprint = match fingerprint_of(body) {
        Ok(fingerprint) => fingerprint,
        Err(answer) => return unapplied(answer),
    };
    let Some(kernel) = kernel else {
        return unapplied(bound::trust_refused(
            "service_unavailable",
            "native trust custody is not installed on this node",
        ));
    };
    let key = match item_key(&kernel.trust_rows(), term, member, |instance| {
        term_of(instance) == term
    }) {
        Ok(key) => key,
        Err(answer) => return unapplied(answer),
    };
    // The book keeps a sighted digest as its `sha256:<hex>` text (IF §12.10,
    // `plane_book::digest_text`), the form a plane's SIGHT of an item is recorded in; the sighting
    // reports the bare hex.
    let mut raw = [0u8; 32];
    if hex::decode_to_slice(&fingerprint, &mut raw).is_err() {
        return unapplied(bound::trust_refused(
            "malformed_body",
            "fingerprint is the 64 lowercase hex digits the sighting reported",
        ));
    }
    let reviewed = busbar_kernel::trust::plane_book::digest_text(&raw);
    bound::trust_rule_effect(
        kernel,
        bound::TrustDecision {
            key: &key,
            ruling: Ruling::Approve,
            reviewed: Reviewed::Seen(&reviewed),
            actor,
            operation,
        },
        audited,
        |_| {
            json::to_vec(&json::json!({
                "member": member,
                "key": key.as_str(),
                "fingerprint": fingerprint.as_str(),
                "state": "approved",
            }))
            .map(|body| bound::raw_json_answer(200, body))
            .map_err(|_| GovernanceError::Store)
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn row(instance: &str, counterparty: &str, item: Option<&str>) -> KeyRow {
        KeyRow {
            instance: instance.into(),
            counterparty: counterparty.into(),
            item: item.map(str::to_owned),
            state: busbar_kernel::trust::book::KeyState::New,
            approved: None,
            seen: Some(FP.into()),
        }
    }

    /// A planted grammar: instances `xyz-a` and `xyz-b` are written under the root term `xyz`,
    /// `other` under `qrs`. The words are planted; core reads them back, never names them.
    fn planted_term(instance: &str) -> &str {
        match instance {
            "xyz-a" | "xyz-b" => "xyz",
            "other" => "qrs",
            unknown => unknown,
        }
    }

    #[test]
    fn a_member_approve_path_names_one_term_and_one_member() {
        assert_eq!(
            member_of("/api/v1/admin/xyz/billing/approve"),
            Some(("xyz", "billing"))
        );
        assert_eq!(
            member_of("/api/v1/admin/qrs/billing/approve?x=1"),
            Some(("qrs", "billing"))
        );
        for bad in [
            "/api/v1/admin/xyz//approve",
            "/api/v1/admin//billing/approve",
            "/api/v1/admin/xyz/a/b/approve",
            "/api/v1/admin/xyz/billing/connect",
            "/api/v1/admin/trust/approve",
            "/api/v1/other/xyz/billing/approve",
        ] {
            assert_eq!(member_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_member_approve_body_is_one_fingerprint() {
        let body = format!(r#"{{"fingerprint":"{FP}"}}"#);
        assert_eq!(fingerprint_of(body.as_bytes()).ok(), Some(FP.to_owned()));
        for bad in [
            "",
            "[]",
            "{}",
            r#"{"fingerprint":"abc"}"#,
            r#"{"fingerprint":7}"#,
            &format!(r#"{{"fingerprint":"{}"}}"#, FP.to_uppercase()),
            &format!(r#"{{"fingerprint":"{FP}","force":true}}"#),
        ] {
            let refused = fingerprint_of(bad.as_bytes()).expect_err(bad);
            assert_eq!(refused.status, 400, "{bad}");
        }
    }

    #[test]
    fn a_member_approve_names_the_one_item_key_under_its_term() {
        let rows = [
            row("xyz-a", "billing", None),
            row("xyz-a", "billing", Some("doc")),
            row("xyz-a", "support", Some("doc")),
            row("other", "billing", Some("thing")),
        ];
        let under = |term: &'static str| move |instance: &str| planted_term(instance) == term;
        assert_eq!(
            item_key(&rows, "xyz", "billing", under("xyz")).ok(),
            Some("xyz-a/billing/doc".into())
        );
        assert_eq!(
            item_key(&rows, "qrs", "billing", under("qrs")).ok(),
            Some("other/billing/thing".into()),
            "the same member name under another term is that term's own"
        );
        assert_eq!(
            item_key(&rows, "xyz", "nobody", under("xyz")).map_err(|a| a.status),
            Err(404)
        );
        assert_eq!(
            item_key(&rows, "nope", "billing", under("nope")).map_err(|a| a.status),
            Err(404),
            "a term no plane writes has no member"
        );
        let two_instances = [
            row("xyz-a", "billing", Some("doc")),
            row("xyz-b", "billing", Some("doc")),
        ];
        assert_eq!(
            item_key(&two_instances, "xyz", "billing", under("xyz")).map_err(|a| a.status),
            Err(409)
        );
        let two_items = [
            row("xyz-a", "billing", Some("doc")),
            row("xyz-a", "billing", Some("other-doc")),
        ];
        assert_eq!(
            item_key(&two_items, "xyz", "billing", under("xyz")).map_err(|a| a.status),
            Err(409)
        );
    }
}
