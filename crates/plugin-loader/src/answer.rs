// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_ports::PortError;

/// Builds a scrubbed `PortError` from a `REFUSED` or `FAILED` answer, or `None` otherwise.
pub fn port_error(
    scrub: &busbar_plugin_sdk::host_side::scrub::Scrub,
    errors: &crate::instance::ErrorBook,
    latch: &core::sync::atomic::AtomicBool,
    answer: &busbar_plugin_sdk::host_side::answer::Answer<'_>,
) -> Option<PortError> {
    use busbar_plugin_sdk::fail::fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S};
    use busbar_plugin_sdk::types::Status;

    let refused = answer.status == Status::REFUSED;
    if !refused && answer.status != Status::FAILED {
        return None;
    }
    let (code, text) = answer.fail()?;
    let error = errors.resolve(answer.fail_error(), latch);
    Some(crate::adapters::hook::port_error(
        scrub,
        !refused,
        code,
        text,
        answer.fail_fact(FACT_RETRY_AFTER_S),
        answer.fail_fact(FACT_BACKEND_STATUS),
        error,
    ))
}

/// Converts a `PortError` into an `OpenError` (`Refused` -> `Config`, `Failed` -> `Failed`, `Call` -> `Call`).
pub fn open_error(error: PortError) -> crate::instance::OpenError {
    use crate::instance::OpenError;

    match error {
        PortError::Refused { code, text, error } => OpenError::Config {
            code,
            text: text.into(),
            error,
        },
        PortError::Failed {
            code, text, error, ..
        } => OpenError::Failed {
            code,
            text: text.into(),
            error,
        },
        PortError::Call(e) => OpenError::Call(e),
    }
}
