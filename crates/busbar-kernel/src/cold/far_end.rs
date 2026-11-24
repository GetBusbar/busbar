// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The `plane_driver::far_end` section: refusal text the egress far end spells only when it refuses.

/// The audit resource of an upstream dial no `insecure_transport` acceptance covers
/// (`dest:<host>:<instance>`, as the connector writes for a Need), spelled only on that refusal.
#[cold]
pub(crate) fn insecure_dial_resource(destination: &str, member_set: &str) -> String {
    format!("dest:{destination}:{member_set}")
}

/// The audit action of a Caller-source attempt refused because its carrier held no key (BYOK-MODEL rule 7).
pub(crate) const CALLER_CREDENTIAL_REFUSED: &str = "egress.caller_credential_refused";

/// The one sentence a Caller-source walk's 401 names its carrier in (BYOK-MODEL rule 7): the carrier's field
/// name, fixed at assembly from the plane's declaration, never a value or a line the caller sent.
#[cold]
pub(crate) fn caller_key_refusal_text(field: &str) -> String {
    format!("authentication required: present your own upstream key on `{field}` (BUSBAR-4060)")
}

/// The one audit gate the caller-credential refusal rows pass (the login limiter's `AuditGate`: its row budget
/// per minute, its latch per subject, its counted summary of what it suppressed). Entered at most once per
/// seat per minute ([`caller_credential_refused`]), never on every refusal.
static CALLER_AUDIT: std::sync::Mutex<Option<crate::auth::login_limits::node::AuditGate>> =
    std::sync::Mutex::new(None);

/// BYOK-MODEL rules 7-8: a Caller-source attempt the far end refused before anything was dialled because
/// its carrier `field` held no key, on the walk of `member_set` served by `provider`, at the host clock's
/// monotonic `now_ns`. Counted every time; said at WARN and audited at most once per seat per minute: the
/// seat's own atomic latch (`refusals`) decides, so a refusal takes no lock; a due row passes the one audit
/// gate and names the repeats the latch counted since its last row.
#[cold]
pub(crate) fn caller_credential_refused(
    refusals: &crate::plane_driver::CallerRefusals,
    member_set: &str,
    provider: &str,
    field: &str,
    now_ns: u64,
) {
    use std::sync::atomic::Ordering;
    metrics::counter!(crate::snapshot::CALLER_CREDENTIAL_REFUSED_TOTAL).increment(1);
    // Minute numbers start at 1 so a fresh latch (0) is always due.
    // RED SEAM (phase B red commit): the latch never moves past its first minute.
    let minute = now_ns.min(1);
    let last = refusals.minute.load(Ordering::Relaxed);
    if last == minute
        || refusals
            .minute
            .compare_exchange(last, minute, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        refusals.repeats.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let repeats = refusals.repeats.swap(0, Ordering::Relaxed);
    let subject = format!("{member_set}:{provider}");
    let decision = CALLER_AUDIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(Default::default)
        .admit(
            CALLER_CREDENTIAL_REFUSED,
            &subject,
            60,
            now_ns / 1_000_000_000,
        );
    if let Some(suppressed) = decision.summary {
        crate::audit_ring::AUDIT.record_by(
            CALLER_CREDENTIAL_REFUSED,
            &format!("suppressed:{suppressed}"),
            crate::audit_ring::OUTCOME_REJECTED,
            "system",
        );
    }
    if !decision.record {
        refusals
            .repeats
            .fetch_add(repeats.saturating_add(1), Ordering::Relaxed);
        return;
    }
    crate::diagnostics::diag_warn!(
        crate::diagnostics::CALLER_KEY_ABSENT,
        action = CALLER_CREDENTIAL_REFUSED,
        member_set,
        provider,
        carrier = field,
        repeats,
        "a passthrough attempt was refused: the caller presented no upstream key on `{field}` (said once per \
         plane instance per minute; busbar_caller_credential_refused_total counts every refusal)"
    );
    crate::audit_ring::AUDIT.record_by(
        CALLER_CREDENTIAL_REFUSED,
        &format!("caller:{member_set}:{provider}:{field}:repeats={repeats}"),
        crate::audit_ring::OUTCOME_REJECTED,
        "system",
    );
}

/// The words `/stats` names a member by while its last dial was refused as not trusted
/// (`untrusted (<trigger>): <the handshake's own words>`), spelled only on that refusal.
#[cold]
pub(crate) fn untrusted_reason(why: busbar_contract::conn::Untrusted, text: &str) -> String {
    format!("untrusted ({}): {text}", why.word())
}

/// The words `/stats` names `destination` by while its last dial was refused as not trusted, copied out
/// of `held` for an admin read (never the request path).
#[cold]
pub(crate) fn untrusted_held(
    held: &foldhash::HashMap<busbar_kernel_egress::ports::DestinationId, String>,
    destination: busbar_kernel_egress::ports::DestinationId,
) -> Option<String> {
    held.get(&destination).cloned()
}
