// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The prose and projection of the declared per-endpoint errors (`declared_errors`), moved out of
//! busbar-core-admin's `taxonomy`: the document describes each response status by the conditions the
//! endpoint declares, and the table itself stays with the error taxonomy.

use busbar_core_admin::v1::contract::taxonomy::{declared_errors, Cond, MethodTag};

/// The phrase the document gives a declared condition.
pub(crate) fn phrase(cond: Cond) -> &'static str {
    match cond {
        Cond::ArchiveChanged => "reviewed plugin archive changed or is missing",
        Cond::StaleIfMatch => "stale `If-Match` (re-read and retry)",
        Cond::MalformedIfMatch => "malformed `If-Match` header",
        Cond::MalformedIdempotencyKey => {
            "malformed `Idempotency-Key` header (1..128 of `A-Z a-z 0-9 . _ : -`); nothing was done"
        }
        Cond::UnknownResource => "unknown resource",
        Cond::MalformedBody => "malformed body / unknown field",
        Cond::InvalidTree => "invalid tree: dangling/cyclic parent or depth",
        Cond::BaseDefined => "base-defined (edit config.yaml)",
        Cond::GrantChange => "grant change on an existing definition",
        Cond::BoundKeys => "one or more keys are still bound (rebind/delete them first)",
        Cond::StillParent => "another group still names it as parent",
        Cond::GovernanceOff => "governance is not enabled on this server",
        Cond::NoSigningKey => "no signing key is configured for signed-token minting",
        Cond::RecoveryConflict => {
            "the retained operation, recovery version, verdict or resolution authority conflicts with the request"
        }
        Cond::IdempotencyInFlight => "an `Idempotency-Key` request is already in flight",
        Cond::AtKeyCap => "the group is at the `limits.max_keys_per_principal` cap",
        Cond::KeyRevoked => "the key is revoked, and a revoked key is never re-enabled",
        Cond::ParentWithoutGroup => "`parent` was given without `group`",
        Cond::KeyExpiryFields => "bad `expires_in` / `expires_at`",
        Cond::RebindTargetMissing => "the rebind target group does not exist",
        Cond::HookNoAck => "the hook did not acknowledge; nothing committed",
        Cond::SettingsPush => "a config change landed during the settings push; retry",
        Cond::MalformedCursor => "malformed pagination `cursor`",
        Cond::CursorMismatch => {
            "pagination `cursor` issued for another operation or another set of filters"
        }
        Cond::MissingRequiredQuery => "missing or unknown required query parameter",
        Cond::InvalidQueryValue => "invalid query-parameter value",
        Cond::NonNumericPath => "non-numeric path segment",
        Cond::InvalidConfig => "invalid config; nothing changed",
        Cond::UnknownModule => "unknown module / malformed body",
        Cond::LockoutSelf => "the new chain would lock the caller out",
        Cond::NoDiskBase => {
            "ephemeral busbar: no disk config to read, merge onto, or revert to"
        }
        Cond::UntrustedUpload => "the upload is untrusted and not opted-in",
        Cond::InvalidFilename => "invalid plugin filename",
        Cond::NotLoadable => {
            "the artifact is not loadable: bad archive/manifest, or it fails structure/trust \
             validation"
        }
        Cond::Overlong => "an id or name exceeds its length cap",
        Cond::NoSupervisor => {
            "no process supervisor was detected, so exiting would leave busbar down; re-send \
             with `confirm: true` if a supervisor will restart it"
        }
        Cond::NotRestartable => {
            "this process has no shutdown channel, so it cannot restart itself"
        }
        Cond::UnknownSection => {
            static PROSE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
                format!(
                    "unknown overlay section (expected one of {})",
                    busbar_kernel::config::overlay::OverlaySection::valid_names()
                )
            });
            PROSE.as_str()
        }
        Cond::InvalidLabels => {
            "invalid mint-time `labels`: a reserved or invalid metric label name, or too \
             many/too long"
        }
        Cond::TrustCeilingRaise => {
            "raising `max_admin_scope` is refused over the admin API; the trust ceiling is \
             operator file policy; lower it here, raise it in config.yaml"
        }
        Cond::OperatorFilePolicy => {
            "the operator credential is operator file policy; set or change it in config.yaml \
             and POST /config/reload"
        }
        Cond::StillReferenced => {
            "another config section still references this definition by bare name (remove the \
             reference first)"
        }
        Cond::Unpriced => {
            "a rate card is configured and names no price for a class this usage reached \
             (an unpriced class refuses; it never reads 0)"
        }
        Cond::RestartUnreachable => {
            "restart-only change on an in-memory Store (set it in config.yaml or configure a \
             durable store)"
        }
        Cond::NameCollision => {
            "the plugin name/alias collides with an already-installed plugin under a different \
             filename"
        }
        Cond::PluginRejected => {
            "a plugin refused the request in its own words (its text and condition are in `details`)"
        }
        Cond::TelemetryDisabled => {
            "the operator set telemetry.enabled: false, so the metric registry is off"
        }
        Cond::ConfigCandidateRefused => {
            "the configuration candidate was refused (another instance did not open, or the \
             candidate is invalid); nothing committed"
        }
    }
}

pub(crate) fn declared_responses(method: MethodTag, rel: &str) -> Vec<(String, String)> {
    let declared = declared_errors(method, rel);

    let mut by_status: Vec<(u16, Vec<(&'static str, &'static str)>)> = Vec::new();
    for de in declared {
        let (status, code, phrase) = (de.kind.status(), de.kind.code(), phrase(de.cond));
        let slot = match by_status.iter_mut().find(|(s, _)| *s == status) {
            Some(slot) => &mut slot.1,
            None => {
                by_status.push((status, Vec::new()));
                &mut by_status.last_mut().expect("just pushed").1
            }
        };
        if !slot.contains(&(code, phrase)) {
            slot.push((code, phrase));
        }
    }
    by_status.sort_by_key(|(status, _)| *status);
    by_status
        .into_iter()
        .map(|(status, clauses)| {
            let mut by_code: Vec<(&'static str, Vec<&'static str>)> = Vec::new();
            for (code, phrase) in clauses {
                match by_code.iter_mut().find(|(c, _)| *c == code) {
                    Some((_, phrases)) => phrases.push(phrase),
                    None => by_code.push((code, vec![phrase])),
                }
            }
            let description = by_code
                .into_iter()
                .map(|(code, phrases)| format!("`{code}`: {}", phrases.join(", ")))
                .collect::<Vec<_>>()
                .join(" | ");
            (status.to_string(), description)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_errors_is_total_and_well_formed() {
        use busbar_core_admin::v1::contract::taxonomy::declared_errors;
        let doc = crate::openapi_doc();
        let prefix = busbar_core_admin::v1::contract::ADMIN_PREFIX;
        for (path, methods) in doc["paths"].as_object().expect("paths") {
            let rel = path.strip_prefix(prefix).unwrap_or(path);
            for (key, op) in methods.as_object().expect("methods") {
                let Some(method) = MethodTag::from_op_key(key) else {
                    continue;
                };
                let declared = declared_errors(method, rel);
                let mut seen = std::collections::BTreeSet::new();
                for de in declared {
                    assert!(
                        (400..500).contains(&de.kind.status()),
                        "{key} {rel} declares {:?}, whose status {} is not a 4xx — only client-visible \
                         failures are per-endpoint declarable",
                        de.kind,
                        de.kind.status()
                    );
                    assert!(
                        !phrase(de.cond).is_empty(),
                        "{key} {rel}: {:?} has no phrase",
                        de.cond
                    );
                    assert!(
                        seen.insert((de.kind, de.cond)),
                        "{key} {rel} declares {:?}/{:?} twice",
                        de.kind,
                        de.cond
                    );
                }

                let by_status = op[crate::RESPONSES_KEY]
                    .as_object()
                    .expect("documented statuses");
                for (status, description) in declared_responses(method, rel) {
                    assert_eq!(
                        by_status[&status]["description"].as_str(),
                        Some(description.as_str()),
                        "{key} {rel} {status} is not the projection of its declaration — a response \
                         body was hand-written instead of projected"
                    );
                }
            }
        }
    }
}
