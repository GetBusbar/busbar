// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::fleet_cap` cold code (see `crate::cold::governance`).

use crate::persistence::fleet_caps::Error;

/// The audit action of a fleet cap bucket the ledger refused for its window (BUSBAR-8032).
const BUCKET_REFUSED_ACTION: &str = "fleet_cap.bucket_refused";

/// The `data` of a [`BUCKET_REFUSED_ACTION`] row.
#[derive(serde::Serialize)]
struct Refused<'a> {
    bucket: &'a str,
    window: u64,
    cause: &'static str,
}

/// `fleet_cap::refuse_bucket`: report the ledger's refusal of `bucket_id` for `window`, once per
/// bucket and window (the caller latches it on the lease): BUSBAR-8032 with the bucket, the window
/// and the cause (`pre-release`: a record a pre-release build wrote; `unit-list`: a cap list
/// naming one unit twice or a name no unit can have), and one `fleet_cap.bucket_refused` audit
/// row, rejected.
#[cold]
pub(crate) fn fleet_cap_bucket_refused(bucket_id: &str, window: u64, error: &Error) {
    let cause = match error {
        Error::PreRelease => "pre-release",
        Error::UnitList(_) => "unit-list",
        _ => "other",
    };
    crate::diagnostics::emit(
        &crate::diagnostics::FLEET_CAP_BUCKET_REFUSED,
        tracing::Level::ERROR,
        "fleet cap: the ledger refuses this bucket for its window; admissions on it are refused until the window ends",
        &[
            (String::from("bucket"), String::from(bucket_id)),
            (String::from("window"), window.to_string()),
            (String::from("cause"), String::from(cause)),
            (String::from("error"), error.to_string()),
        ],
    );
    let data = busbar_contract::json::to_string(&Refused {
        bucket: bucket_id,
        window,
        cause,
    })
    .unwrap_or_default();
    crate::audit::events::engine_event(crate::audit::events::EngineEvent {
        action: BUCKET_REFUSED_ACTION,
        instance: Some(format!("{bucket_id}@{window}")),
        severity: "error",
        outcome: Some(crate::audit_ring::OUTCOME_REJECTED),
        message: format!(
            "fleet cap bucket {bucket_id} refused for window {window} ({cause}); admissions on it are refused until the window ends"
        ),
        data,
        ..Default::default()
    });
}
