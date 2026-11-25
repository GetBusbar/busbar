// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The breaker's reading of one answer, and the disposition it carries.

/// The transport's fault reading, as the contract owns it.
pub use busbar_contract::transport::wire::WireFault;

/// The disposition, as the contract owns it: what [`classify`] answers.
pub use busbar_contract::upstream::Disposition;

use busbar_contract::upstream::StatusClass;

/// What the breaker knows about one attempt's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// No answer came: the destination refused or reset the connection, or the attempt ended with
    /// nothing read. The kernel's own fact, and a failure OF the destination.
    NoAnswer,
    /// An answer came, and the transport read it so (`None`: it stated no reading).
    Answered(Option<WireFault>),
}

/// Whose credential the attempt presented: the table's input column (CALLER-KEY rule 6), read from the
/// member's one upstream credential source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialOwner {
    /// The member's own configured credential (an Operator source), or none.
    Operator,
    /// The caller's own: a key it presented on its carrier (Caller source) or its stored grant
    /// (Connection source).
    Caller,
}

/// The fault the table reads for `fault`, an answer to an attempt that presented `owner`'s credential.
/// The rows "Caller/Connection source + upstream auth refusal (401/403) = not a member fault" and
/// "Caller/Connection source + rate limit (429) = not a member fault": the upstream refusing or
/// throttling the caller's own credential is that caller's, never the member's, so one caller's bad or
/// exhausted key never benches a member every other caller of the set shares. Every other row reads as
/// stated.
#[must_use]
pub const fn owned_fault(fault: Option<WireFault>, owner: CredentialOwner) -> Option<WireFault> {
    match (owner, fault) {
        (CredentialOwner::Caller, Some(WireFault::Hard | WireFault::RateLimit)) => {
            Some(WireFault::Caller)
        }
        (_, fault) => fault,
    }
}

/// The disposition one [`Reading`] carries.
#[must_use]
pub const fn classify(reading: Reading) -> Disposition {
    match reading {
        Reading::NoAnswer => StatusClass::Network.disposition(),
        Reading::Answered(Some(WireFault::Hard)) => Disposition::HardDown,
        Reading::Answered(Some(WireFault::Transient | WireFault::RateLimit)) => {
            Disposition::TransientUpstream
        }
        Reading::Answered(Some(WireFault::Caller | WireFault::Healthy) | None) => {
            Disposition::ClientFault
        }
    }
}
