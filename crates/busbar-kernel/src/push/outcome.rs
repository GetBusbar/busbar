// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A queued push's outcome (PUSH-CORE): when a push leaves core's queue, core audits how it ended under the plane's
//! own reference (`PUSH_REF`), and hands the outcome back to the plane with `admin(ADMIN_PUSH_OUTCOME)`
//! ([`crate::plane_driver::port::PortDriver::push_outcome`]). Generic: core names no plane; the reference is opaque.

use busbar_plugin_abi::host_side::caller::Caller;
use busbar_plugin_abi::plane::tag as plane;
use busbar_plugin_abi::plane::{PUSH_DELIVERED, PUSH_EXPIRED, PUSH_FAILED, PUSH_REFUSED};
use busbar_plugin_abi::records::{tag as g, Records, Reply, U32Rec, Writer};

/// The longest `PUSH_REF` core reads (the key-text bound of the IF's SIGNAL and CHANNEL keys).
pub const MAX_REF: usize = 128;

/// One push that left the queue: the plane's reference for it (None: it stated none) and how it ended
/// (`PUSH_DELIVERED`..`PUSH_EXPIRED`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    pub reference: Option<Box<str>>,
    pub outcome: u32,
}

/// The `PUSH_REF` of a queued push tail: UTF-8 text, 1..=[`MAX_REF`] bytes, the first one stated. Anything else is
/// no reference (the push is still delivered; the plane is then told nothing).
#[must_use]
pub fn reference(recs: &[u8]) -> Option<Box<str>> {
    Records::new(recs)
        .map_while(Result::ok)
        .find(|rec| rec.tag == plane::PUSH_REF)
        .and_then(|rec| rec.text().ok())
        .filter(|text| !text.is_empty() && text.len() <= MAX_REF)
        .map(Box::from)
}

/// The audit word of an outcome.
#[must_use]
pub fn action(outcome: u32) -> &'static str {
    match outcome {
        PUSH_DELIVERED => "plane_push_delivered",
        PUSH_REFUSED => "plane_push_refused",
        PUSH_FAILED => "plane_push_failed",
        PUSH_EXPIRED => "plane_push_expired",
        _ => "plane_push_dropped",
    }
}

/// Audit `finished` for the plane instance `who`: the action names the outcome, the resource the instance and the
/// plane's reference (`<instance>/<reference>`, or the instance alone), never the callback URL or a credential.
pub fn audit(who: &Caller<'_>, finished: &Finished) {
    let resource = match &finished.reference {
        Some(reference) => format!("{}/{reference}", who.name),
        None => who.name.to_owned(),
    };
    let outcome = if finished.outcome == PUSH_DELIVERED {
        "success"
    } else {
        "failure"
    };
    crate::audit_ring::AUDIT.record_by(action(finished.outcome), &resource, outcome, who.plugin);
}

/// The argument of `admin(ADMIN_PUSH_OUTCOME)`: `U32Rec(outcome)`, then `TEXT(reference)`.
#[must_use]
pub fn outcome_arg(reference: &str, outcome: u32) -> Reply {
    let mut arg = Reply::new();
    arg.put_pod(
        g::TEXT,
        &U32Rec {
            value: outcome,
            _r: 0,
        },
    )
    .expect("one eight-byte record fits an empty reply");
    arg.put_text(g::TEXT, reference)
        .expect("a bounded reference fits");
    arg
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "outcome_tests.rs"]
mod tests;
