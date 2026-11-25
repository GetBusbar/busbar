// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `port.rs`. Lifted out of the implementation file so its line count

use super::*;
use crate::classify::WireFault;
use crate::Outcome;

#[test]
fn client_fault_records_nothing() {
    let (outcome, label) = outcome_and_label(Disposition::ClientFault, Some(30));
    assert_eq!(outcome, Outcome::RecordNothing);
    assert_eq!(label, label::CLIENT_FAULT);
}

#[test]
fn context_length_records_nothing() {
    let (outcome, label) = outcome_and_label(Disposition::ContextLength, None);
    assert_eq!(outcome, Outcome::RecordNothing);
    assert_eq!(label, label::CONTEXT_LENGTH);
}

#[test]
fn transient_upstream_threads_retry_after_through() {
    let (outcome, label) = outcome_and_label(Disposition::TransientUpstream, Some(42));
    assert_eq!(
        outcome,
        Outcome::Transient {
            retry_after: Some(42)
        }
    );
    assert_eq!(label, label::TRANSIENT_UPSTREAM);
}

#[test]
fn transient_upstream_with_no_retry_after() {
    let (outcome, _) = outcome_and_label(Disposition::TransientUpstream, None);
    assert_eq!(outcome, Outcome::Transient { retry_after: None });
}

#[test]
fn hard_down_is_hard_down() {
    let (outcome, label) = outcome_and_label(Disposition::HardDown, None);
    assert_eq!(outcome, Outcome::HardDown);
    assert_eq!(label, label::HARD_DOWN);
}

fn answered(fault: Option<WireFault>, retry_after: Option<u64>) -> Classified {
    classify_upstream(UpstreamStatus {
        reading: Reading::Answered(fault),
        retry_after,
    })
}

/// Each fault reading lands on 1.5.5's disposition for the answers its framer reads that way: a
#[test]
fn every_fault_reading_carries_its_disposition() {
    let hard = answered(Some(WireFault::Hard), Some(9));
    assert_eq!(
        (hard.disposition, hard.outcome, hard.label),
        (Disposition::HardDown, Outcome::HardDown, label::HARD_DOWN)
    );
    let transient = answered(Some(WireFault::Transient), Some(9));
    assert_eq!(
        (transient.disposition, transient.outcome, transient.label),
        (
            Disposition::TransientUpstream,
            Outcome::Transient {
                retry_after: Some(9)
            },
            label::TRANSIENT_UPSTREAM
        )
    );
    let caller = answered(Some(WireFault::Caller), Some(9));
    assert_eq!(
        (caller.disposition, caller.outcome, caller.label),
        (
            Disposition::ClientFault,
            Outcome::RecordNothing,
            label::CLIENT_FAULT
        )
    );
}

/// THE RED ARM'S RUNTIME HALF: an answer whose framer stated no fault reading (a framer with no
#[test]
fn an_answer_with_no_fault_reading_is_the_callers() {
    let got = answered(None, Some(30));
    assert_eq!(got.disposition, Disposition::ClientFault);
    assert_eq!(got.outcome, Outcome::RecordNothing);
}

/// No answer at all is the kernel's own fact, and a failure OF the destination: transient, so it
#[test]
fn no_answer_is_a_transient_failure_that_trips() {
    let got = classify_upstream(UpstreamStatus {
        reading: Reading::NoAnswer,
        retry_after: None,
    });
    assert_eq!(got.disposition, Disposition::TransientUpstream);
    assert_eq!(got.outcome, Outcome::Transient { retry_after: None });
}

/// The stated wait rides through only where the disposition reads it: a hard-down's cooldown is
#[test]
fn the_stated_wait_floors_only_a_transient_fault() {
    assert_eq!(
        answered(Some(WireFault::Hard), Some(7)).outcome,
        Outcome::HardDown
    );
    assert_eq!(
        answered(Some(WireFault::Caller), Some(7)).outcome,
        Outcome::RecordNothing
    );
    assert_eq!(
        answered(Some(WireFault::Transient), None).outcome,
        Outcome::Transient { retry_after: None }
    );
}

/// HEALTHY: the destination answered, whatever the status. Relayed as a
#[test]
fn a_healthy_reading_is_a_relayed_success() {
    let healthy = answered(Some(WireFault::Healthy), Some(30));
    assert_eq!(healthy.disposition, Disposition::ClientFault);
    assert_eq!(healthy.outcome, Outcome::Success);
    assert_eq!(healthy.label, label::HEALTHY);
}

#[test]
fn rate_limit_keeps_transient_health_but_a_distinct_retry_cause() {
    let classify = |fault| {
        classify_upstream(UpstreamStatus {
            reading: Reading::Answered(Some(fault)),
            retry_after: Some(7),
        })
    };
    let rate = classify(WireFault::RateLimit);
    let transient = classify(WireFault::Transient);
    assert_eq!(rate.disposition, transient.disposition);
    assert_eq!(rate.label, transient.label);
    assert_eq!(
        rate.outcome,
        Outcome::RateLimit {
            retry_after: Some(7)
        }
    );
    assert_eq!(
        transient.outcome,
        Outcome::Transient {
            retry_after: Some(7)
        }
    );
}

/// BYOK-MODEL rule 6 (designer 2A-sec P3): a 429 answered to an attempt that presented the caller's OWN key is the
/// caller's quota, not the member's: the owner column reads it as the caller's fault, so it records nothing and one
/// caller's exhausted key never benches a member every BYOK caller shares. The control: on the operator's key a
/// 429 is still the member's rate limit.
#[test]
fn a_rate_limit_answered_to_a_callers_own_key_charges_nothing_to_the_member() {
    use crate::classify::{owned_fault, CredentialOwner};
    let read = |owner| {
        classify_upstream(UpstreamStatus {
            reading: Reading::Answered(owned_fault(Some(WireFault::RateLimit), owner)),
            retry_after: Some(7),
        })
    };
    assert_eq!(
        owned_fault(Some(WireFault::RateLimit), CredentialOwner::Caller),
        Some(WireFault::Caller),
        "a 429 to the caller's own key is the caller's"
    );
    let caller = read(CredentialOwner::Caller);
    assert_eq!(caller.outcome, Outcome::RecordNothing);
    assert_eq!(caller.disposition, Disposition::ClientFault);
    assert_eq!(
        read(CredentialOwner::Operator).outcome,
        Outcome::RateLimit {
            retry_after: Some(7)
        },
        "control: on the operator's key a 429 is the member's rate limit"
    );
}
