// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What core judges of a verifying auth instance's answer, beyond WHO it identified: the verdict
//! facts of a `verify` answer (`busbar_plugin_abi::auth::fact::VF_AUDIENCE`, `VF_BOUND`,
//! `VF_LIVE_UNTIL`). Core reads no credential to learn them: it never decodes a token, never
//! reads a confirmation claim and never asks one plugin a side question. The instance that verified
//! the credential states them, and core compares them with what the operator configured.
//!
//! 1. **Audience.** A route bound to an audience (`<term>.routes.<id>`, core config) admits a
//!    verified caller only when the instance states that exact audience, compared as opaque text.
//!    An instance that states none has verified a credential bound to no audience, which is never
//!    enough on a bound route. A route bound to none judges no audience.
//! 2. **Sender constraint.** Whether a credential is sender-constrained, and whether its proof
//!    (a proof carrier the instance declares) verified, is the instance's judgement alone: an
//!    instance that cannot prove a constrained credential refuses it. Core keeps the stated fact
//!    for the record and never decides it.
//! 3. **Standing.** The verdict stands until the instance's stated instant; at or past it the
//!    caller is not verified, and a session that outlives it is verified again or closed.
//!
//! Every refusal here is the route's one 401: which fact failed is never told to the caller.

/// The facts one `verify` answer stated, as core reads them from the identity it decoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerdictFacts<'a> {
    /// The opaque audience the credential is bound to; `None` = bound to none.
    pub audience: Option<&'a str>,
    /// The credential is sender-constrained and its proof verified.
    pub bound: bool,
    /// Seconds since the Unix epoch until which the verdict stands; `None` = no limit stated.
    pub live_until_s: Option<u64>,
}

/// Why a verified caller's verdict facts do not admit it on a route. For the record only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactsRefused {
    /// The route is bound to an audience and the instance stated another, or none.
    Audience,
    /// The verdict's stated standing has ended.
    Lapsed,
}

impl FactsRefused {
    /// The reason's stable word, for the record.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Audience => "audience",
            Self::Lapsed => "lapsed",
        }
    }
}

/// Judge one verdict's facts for a route. `route_audience`: the audience the operator bound the
/// route to (`None` = none). `now_s`: the request's one wall reading.
pub fn judge(
    facts: &VerdictFacts<'_>,
    route_audience: Option<&str>,
    now_s: u64,
) -> Result<(), FactsRefused> {
    if let Some(expected) = route_audience {
        if facts.audience != Some(expected) {
            return Err(FactsRefused::Audience);
        }
    }
    if facts.live_until_s.is_some_and(|until| now_s >= until) {
        return Err(FactsRefused::Lapsed);
    }
    Ok(())
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/verdict_facts_tests.rs"]
mod tests;
