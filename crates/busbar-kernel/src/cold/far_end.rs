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

/// The one sentence a Caller-source walk's 401 names its carrier in when the caller presented no key on it
/// (BYOK-MODEL rule 7): the carrier's field name, fixed at assembly from the plane's declaration, never a value or
/// a line the caller sent.
#[cold]
pub(crate) fn caller_key_refusal_text(field: &str) -> String {
    format!(
        "authentication required: present your own upstream key on `{field}` ({})",
        crate::diagnostics::CALLER_KEY_ABSENT.banner()
    )
}

/// The one sentence a Caller-source walk's 401 names its carrier in when the key the caller presented on it was
/// refused, by the upstream or the member's outbound auth (BYOK-MODEL rule 7, BUSBAR-4073): the carrier's field
/// name only, never the key, a line the caller sent or the upstream's own answer.
#[cold]
pub(crate) fn caller_key_refused_text(field: &str) -> String {
    format!(
        "the credential was not accepted: the upstream refused the key presented on `{field}` ({})",
        crate::diagnostics::CALLER_KEY_REFUSED.banner()
    )
}

/// BYOK-MODEL rules 7-8 (with designer 2A-sec-B RB2): a Caller-source attempt refused for the caller's own key on
/// its carrier `field`: none presented (`refused` false, refused before anything was dialled), or the key refused
/// by the upstream or the member's outbound auth (`refused`), on the walk of `member_set` served by `provider`, at
/// the host clock's monotonic `now_ns`, for the unit's verified `principal`. Counted every time, by cause; said at WARN and audited at most once per ROUTE (member set) per
/// minute: that route's own atomic latch (`refusals`, `plane_driver::CallerRoutes::refusals`) decides, so a
/// refusal takes no lock, process-wide or other; a due row names the set it counts and the repeats that set's
/// latch counted since its last row.
#[cold]
pub(crate) fn caller_credential_refused<'r>(
    refusals: impl Into<Option<&'r crate::plane_driver::CallerRefusals>>,
    member_set: &str,
    provider: &str,
    field: &str,
    refused: bool,
    principal: &str,
    now_ns: u64,
) {
    use std::sync::atomic::Ordering;
    let cause = if refused { "refused" } else { "absent" };
    metrics::counter!(crate::snapshot::CALLER_CREDENTIAL_REFUSED_TOTAL, "cause" => cause)
        .increment(1);
    // The set's own latch, which assembly guarantees (`Egress::caller_routes_cover`, RC2): with none (a seat that
    // was never assembled, a test rig) the refusal is counted above and no row is written under another set's latch.
    let Some(refusals) = refusals.into() else {
        return;
    };
    // Minute numbers start at 1 so a fresh latch (0) is always due.
    let minute = now_ns / 60_000_000_000 + 1;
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
    if refused {
        crate::diagnostics::diag_warn!(
            crate::diagnostics::CALLER_KEY_REFUSED,
            action = CALLER_CREDENTIAL_REFUSED,
            member_set,
            provider,
            carrier = field,
            repeats,
            "a passthrough attempt was refused: the key the caller presented on `{field}` was not accepted (said \
             once per member set per minute; busbar_caller_credential_refused_total counts every refusal)"
        );
    } else {
        crate::diagnostics::diag_warn!(
            crate::diagnostics::CALLER_KEY_ABSENT,
            action = CALLER_CREDENTIAL_REFUSED,
            member_set,
            provider,
            carrier = field,
            repeats,
            "a passthrough attempt was refused: the caller presented no upstream key on `{field}` (said once per \
             member set per minute; busbar_caller_credential_refused_total counts every refusal)"
        );
    }
    crate::audit_ring::AUDIT.record_by(
        CALLER_CREDENTIAL_REFUSED,
        &format!("caller:{member_set}:{provider}:{field}:{cause}:repeats={repeats}"),
        crate::audit_ring::OUTCOME_REJECTED,
        principal,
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
