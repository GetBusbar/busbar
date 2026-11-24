// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK-MODEL (pm/designs/BYOK-MODEL.md): every member has ONE upstream credential SOURCE, fixed when
//! configuration is applied. RED STUB: the shape only; the judgements land with the assembly commit.

use busbar_ports::auth::DeclaredCarrier;

/// The scope kind a role binding's `allow_caller_credential` grants a Caller-source member set under.
pub const CALLER_CREDENTIAL_KIND: &str = "caller_credential";

/// The most caller carriers a plane states for one protocol word (D_PROTOCOL_CALLER_CARRIER).
pub const CALLER_CARRIERS_PER_PROTOCOL: usize = 4;

/// The one carrier a Caller-source member reads the caller's upstream credential from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerCarrier(DeclaredCarrier);

impl CallerCarrier {
    /// The head field (lowercase).
    #[must_use]
    pub fn field(&self) -> &str {
        &self.0.field
    }
    /// The carrier as the plane declared it.
    #[must_use]
    pub fn declared(&self) -> &DeclaredCarrier {
        &self.0
    }
}

/// A member's upstream credential source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamCredentialSource {
    /// The configured credential of the binding's own outbound auth instance.
    Operator,
    /// A credential the caller presents on this one carrier (BYOK).
    Caller(CallerCarrier),
    /// The verified caller's stored grant.
    Connection,
}

/// Why no carrier could be chosen for a Caller source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarrierRefusal {
    /// The protocol declares no caller carrier.
    Undeclared,
    /// Every declared carrier is one the route's data chain consumes (the fields, in order).
    Consumed(Vec<Box<str>>),
}

/// RED STUB: picks the first declared carrier, judging nothing.
///
/// # Errors
/// None declared.
pub fn choose_carrier(
    declared: &[DeclaredCarrier],
    _consumed: &[&str],
) -> Result<CallerCarrier, CarrierRefusal> {
    declared
        .first()
        .cloned()
        .map(CallerCarrier)
        .ok_or(CarrierRefusal::Undeclared)
}

/// Why a member set holding a Caller-source member is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetRefusal {
    /// Its Caller members name two providers (the first two, in order).
    TwoProviders(Box<str>, Box<str>),
    /// It mixes Caller members with members of another source.
    Mixed,
}

/// RED STUB: judges nothing.
#[must_use]
pub fn member_set_refusal(
    _members: &[(&str, busbar_contract::config::UpstreamCreds)],
) -> Option<SetRefusal> {
    None
}

/// RED STUB: reads nothing.
#[must_use]
pub fn presented<'h>(_carrier: &CallerCarrier, _head: &'h http::HeaderMap) -> Option<&'h str> {
    None
}

#[cfg(test)]
#[path = "caller_source_tests.rs"]
mod caller_source_tests;

/// The Caller-source attempts' own bindings ([`bind_caller`]).
#[derive(Default)]
pub struct CallerBindings {
    /// One keyless instance per distinct `(provider, wire format, style, settings)`.
    pub implicit: Vec<super::ImplicitInstance>,
    /// `(serving plane instance, provider, wire format)` -> its keyless instance.
    pub by_attempt: std::collections::BTreeMap<super::AttemptKey, Box<str>>,
}

/// RED STUB: binds nothing.
///
/// # Errors
/// None in the stub.
pub fn bind_caller(
    _plan: &super::ProviderPlan<'_>,
    _caller: &dyn Fn(&super::MemberView<'_>) -> bool,
) -> Result<CallerBindings, Vec<String>> {
    Ok(CallerBindings::default())
}
