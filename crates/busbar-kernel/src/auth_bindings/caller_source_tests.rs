// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK-MODEL phase A: the rules judged at assembly (1, 2, 3, 4, 9) and the reading point (5, 7),
//! with the header matrix. Every test here goes green in phase A. The far-end half (the unit lends
//! the admitted head to the one resolution point; records; breaker) is phase B's:
//! `plane_driver/tests/byok_far_end_tests.rs`.

use super::*;
use crate::auth_bindings::*;
use busbar_contract::config::UpstreamCreds;
use busbar_ports::auth::{CarrierPlace, DeclaredCarrier};

fn header(field: &str, scheme: Option<&str>) -> DeclaredCarrier {
    DeclaredCarrier {
        place: CarrierPlace::Header,
        field: field.into(),
        scheme: scheme.map(Box::from),
        proof: false,
    }
}

/// What a provider protocol like an OpenAI-style one declares: `authorization` as `Bearer`, then
/// `x-api-key` whole (preference order).
fn bearer_then_api_key() -> Vec<DeclaredCarrier> {
    vec![
        header("authorization", Some("Bearer")),
        header("x-api-key", None),
    ]
}

fn head(lines: &[(&str, &str)]) -> http::HeaderMap {
    let mut head = http::HeaderMap::new();
    for (name, value) in lines {
        head.append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            http::HeaderValue::from_str(value).unwrap(),
        );
    }
    head
}

fn carrier(field: &str, scheme: Option<&str>) -> CallerCarrier {
    CallerCarrier(header(field, scheme))
}

// ---- rule 1: the carrier is one the provider's protocol declares ----

/// Rule 1: a protocol that declares no caller carrier cannot be a Caller source.
#[test]
fn rule1_a_protocol_that_declares_no_caller_carrier_cannot_be_a_caller_source() {
    assert_eq!(
        choose_carrier(&[], &[]),
        Err(CarrierRefusal::Undeclared),
        "no declared carrier: refused at assembly"
    );
    assert_eq!(
        choose_carrier(&[], &["authorization"]),
        Err(CarrierRefusal::Undeclared)
    );
}

// ---- rule 2: never a consumed credential ----

/// Rule 2: the open relay (`chain: [anonymous]`) consumes nothing, so the first declared carrier is
/// chosen: the 1.5.5 recipe keeps working.
#[test]
fn rule2_the_open_relay_consumes_nothing_so_the_first_declared_carrier_is_chosen() {
    let chosen = choose_carrier(&bearer_then_api_key(), &[]).unwrap();
    assert_eq!(chosen.field(), "authorization");
}

/// Rule 2: a carrier the data chain consumes (the `keys` member reads `authorization`) is never
/// chosen; the next declared one is.
#[test]
fn rule2_a_carrier_the_data_chain_consumes_is_refused_and_the_second_declared_one_chosen() {
    let chosen = choose_carrier(&bearer_then_api_key(), &["authorization"]).unwrap();
    assert_eq!(
        chosen.field(),
        "x-api-key",
        "the gate's carrier is never the upstream credential's carrier"
    );
}

/// Rule 2: every declared carrier consumed: refused, naming them.
#[test]
fn rule2_every_declared_carrier_consumed_is_refused_naming_them() {
    assert_eq!(
        choose_carrier(&bearer_then_api_key(), &["x-api-key", "authorization"]),
        Err(CarrierRefusal::Consumed(vec![
            "authorization".into(),
            "x-api-key".into()
        ]))
    );
}

/// Rule 2 (audit H1): an identity token a third-party chain verifies on `authorization` as the
/// only credential is refused AT ASSEMBLY (that chain consumes the carrier), never at request.
#[test]
fn rule2_an_identity_token_verified_by_a_third_party_chain_is_refused_at_assembly() {
    let only_bearer = [header("authorization", Some("Bearer"))];
    // An OIDC-like auth image declares D_CARRIER `authorization` (scheme Bearer).
    assert_eq!(
        choose_carrier(&only_bearer, &["authorization"]),
        Err(CarrierRefusal::Consumed(vec!["authorization".into()]))
    );
}

/// Rule 2: field names compare as head fields do (any case).
#[test]
fn rule2_a_consumed_field_matches_in_any_case() {
    let chosen = choose_carrier(&bearer_then_api_key(), &["Authorization"]).unwrap();
    assert_eq!(chosen.field(), "x-api-key");
}

// ---- rule 4: one provider per Caller-source member set ----

/// Rule 4 (audit M1): a Caller-source set naming two providers is refused.
#[test]
fn rule4_a_caller_member_set_naming_two_providers_is_refused() {
    assert_eq!(
        member_set_refusal(&[
            ("openai", UpstreamCreds::Passthrough),
            ("anthropic", UpstreamCreds::Passthrough),
        ]),
        Some(SetRefusal::TwoProviders(
            "openai".into(),
            "anthropic".into()
        ))
    );
}

/// Rule 4: a set mixing Caller and Operator members is refused (a caller's key is never replaced
/// by the lane's key on failover).
#[test]
fn rule4_a_caller_and_operator_mixed_member_set_is_refused() {
    assert_eq!(
        member_set_refusal(&[
            ("openai", UpstreamCreds::Passthrough),
            ("openai", UpstreamCreds::Own),
        ]),
        Some(SetRefusal::Mixed)
    );
    assert_eq!(
        member_set_refusal(&[
            ("openai", UpstreamCreds::Connection),
            ("openai", UpstreamCreds::Passthrough),
        ]),
        Some(SetRefusal::Mixed)
    );
}

/// Rule 4 control: one provider, every member Caller: admitted; a set with no Caller member is not
/// judged at all (rule 9).
#[test]
fn rule4_a_one_provider_caller_set_and_a_set_with_no_caller_member_are_admitted() {
    assert_eq!(
        member_set_refusal(&[
            ("openai", UpstreamCreds::Passthrough),
            ("openai", UpstreamCreds::Passthrough),
        ]),
        None
    );
    assert_eq!(
        member_set_refusal(&[
            ("openai", UpstreamCreds::Own),
            ("anthropic", UpstreamCreds::Own),
        ]),
        None
    );
}

// ---- rule 3: the grant ----

fn binding(json: &str) -> Result<crate::config::RoleBindingCfg, String> {
    busbar_contract::json::parse_str(json).map_err(|e| e.to_string())
}

/// Rule 3 (audit M2): `allow_caller_credential` is a role-binding grant, of its own kind: the
/// ordinary reach check (`Grants::permits`) admits the named Caller-source set and only it.
#[test]
fn rule3_allow_caller_credential_is_a_role_binding_grant_of_its_own_kind() {
    let granted = binding(r#"{"allow_caller_credential":["byok"]}"#).expect("the grant parses");
    let scopes = granted.scope_grant();
    let grants = crate::plane_grants::grant::Grants::stated(scopes.as_deref());
    assert!(grants.permits(CALLER_CREDENTIAL_KIND, "byok"));
    assert!(!grants.permits(CALLER_CREDENTIAL_KIND, "other"));
    let every = binding(r#"{"allow_caller_credential":["*"]}"#).expect("the grant parses");
    let scopes = every.scope_grant();
    assert!(
        crate::plane_grants::grant::Grants::stated(scopes.as_deref())
            .permits(CALLER_CREDENTIAL_KIND, "byok")
    );
}

/// Rule 3: a binding without the grant reaches no Caller-source set.
#[test]
fn rule3_a_binding_without_the_grant_does_not_reach_a_caller_source_set() {
    let none = binding("{}").expect("an empty binding parses");
    let scopes = none.scope_grant();
    assert!(
        !crate::plane_grants::grant::Grants::stated(scopes.as_deref())
            .permits(CALLER_CREDENTIAL_KIND, "byok")
    );
    // A typo'd grant key is refused at parse, never inert.
    assert!(binding(r#"{"allow_caller_credentials":["byok"]}"#).is_err());
}

// ---- rule 5 / 7 and the header matrix: the reading point ----

/// The reading point reads the chosen carrier only.
#[test]
fn hm_the_reading_point_reads_the_chosen_carrier_only() {
    let api_key = carrier("x-api-key", None);
    let h = head(&[
        ("x-api-key", "sk-provider"),
        ("authorization", "Bearer bbk_busbar"),
    ]);
    assert_eq!(presented(&api_key, &h), Some("sk-provider"));
}

/// A Busbar key in Authorization + the provider key on the declared carrier: under a `keys` chain
/// assembly chooses `x-api-key`, and the reading point returns the provider key: the Busbar key is
/// never the upstream credential.
#[test]
fn hm_busbar_key_in_authorization_and_provider_key_on_the_declared_carrier() {
    let chosen = choose_carrier(&bearer_then_api_key(), &["authorization"]).unwrap();
    let h = head(&[
        ("authorization", "Bearer bbk_busbar-virtual-key"),
        ("x-api-key", "sk-provider-own-key"),
    ]);
    assert_eq!(presented(&chosen, &h), Some("sk-provider-own-key"));
}

/// `Authorization: Bearer  bbk_...` (two spaces): one defined reading, the auth kind's (the token
/// after the scheme and its spaces). Under any chain that verifies Busbar keys `authorization` is
/// consumed and never chosen (rule 2), so this reading is only ever reached on the open relay.
#[test]
fn hm_a_doubled_space_after_bearer_has_the_gate_reading() {
    let bearer = carrier("authorization", Some("Bearer"));
    let h = head(&[("authorization", "Bearer  sk-two-spaces")]);
    assert_eq!(presented(&bearer, &h), Some("sk-two-spaces"));
    assert_eq!(
        presented(&bearer, &h),
        crate::auth::carried_named(["authorization"], &h),
        "the same reading as the gate's carrier parser"
    );
}

/// A tab after the scheme is not a bearer value (the gate's reading): no credential.
#[test]
fn hm_a_tab_after_bearer_is_no_credential() {
    let bearer = carrier("authorization", Some("Bearer"));
    let h = head(&[("authorization", "Bearer\tsk-tabbed")]);
    assert_eq!(presented(&bearer, &h), None);
}

/// The scheme matches in any case; the field name is a head field (any case on the wire).
#[test]
fn hm_scheme_and_field_case_variants() {
    let bearer = carrier("authorization", Some("Bearer"));
    for value in ["bearer sk-1", "BEARER sk-1", "Bearer sk-1"] {
        let h = head(&[("Authorization", value)]);
        assert_eq!(presented(&bearer, &h), Some("sk-1"), "{value}");
    }
    let api_key = carrier("x-api-key", None);
    let h = head(&[("X-Api-Key", "sk-2")]);
    assert_eq!(presented(&api_key, &h), Some("sk-2"));
    // Another scheme is no bearer value.
    let h = head(&[("authorization", "Basic c2stMQ==")]);
    assert_eq!(presented(&bearer, &h), None);
}

/// Duplicate carrier lines: one defined reading (the first line), never a join of both.
#[test]
fn hm_duplicate_carrier_headers_have_one_defined_reading() {
    let api_key = carrier("x-api-key", None);
    let h = head(&[("x-api-key", "sk-first"), ("x-api-key", "sk-second")]);
    assert_eq!(presented(&api_key, &h), Some("sk-first"));
}

/// Rule 5/7: an absent or empty value is no credential (an empty credential is never sent).
#[test]
fn hm_an_absent_or_empty_value_is_no_credential() {
    let api_key = carrier("x-api-key", None);
    assert_eq!(presented(&api_key, &head(&[])), None);
    assert_eq!(presented(&api_key, &head(&[("x-api-key", "")])), None);
    let bearer = carrier("authorization", Some("Bearer"));
    assert_eq!(
        presented(&bearer, &head(&[("authorization", "Bearer ")])),
        None
    );
    assert_eq!(
        presented(&bearer, &head(&[("authorization", "Bearer")])),
        None
    );
}

// ---- rule 9: nothing of this is assembled for a seat with no Caller-source member ----

fn stated(word: &str) -> ProtocolAuth {
    ProtocolAuth {
        word: word.into(),
        style: "bearer".into(),
        settings: Settings::Stated(format!("{{\"protocol\":\"{word}\"}}").into()),
    }
}

fn provider<'a>(name: &'a str, auth: ProviderAuth<'a>, has_api_key: bool) -> ProviderView<'a> {
    ProviderView {
        name,
        protocol: "openai",
        base_url: None,
        auth,
        has_api_key,
        token_url: None,
        scope: None,
        subject: None,
    }
}

fn member<'a>(member: &'a str, provider: &'a str) -> MemberView<'a> {
    MemberView {
        member,
        plane: "models",
        image: "models",
        provider,
        wire_format: None,
    }
}

fn styles() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![("busbar-auth-header", vec!["bearer"])]
}

/// Rule 9: a seat with no Caller-source member assembles no keyless instance and no attempt key.
#[test]
fn rule9_a_seat_with_no_caller_member_assembles_nothing_of_this() {
    let members = [member("gpt", "openai")];
    let providers = [provider("openai", ProviderAuth::None, true)];
    let rows = vec![("models", vec![stated("openai")])];
    let styles = styles();
    let plan = ProviderPlan {
        members: &members,
        providers: &providers,
        rows: &rows,
        styles: &styles,
        operator: &[],
    };
    let none = bind_caller(&plan, &|_| false).expect("nothing to bind");
    assert!(none.implicit.is_empty());
    assert!(none.by_attempt.is_empty());
}

/// Kept from sec-byok: a Caller-source member's attempt is bound to its OWN keyless instance
/// (`<p>-<d>-caller-outbound`, CredentialFrom::None), never to the instance holding the
/// provider's key.
#[test]
fn a_caller_member_is_bound_to_its_own_keyless_instance() {
    let members = [member("gpt", "openai")];
    let providers = [provider("openai", ProviderAuth::None, true)];
    let rows = vec![("models", vec![stated("openai")])];
    let styles = styles();
    let plan = ProviderPlan {
        members: &members,
        providers: &providers,
        rows: &rows,
        styles: &styles,
        operator: &[],
    };
    let keyed = bind_providers(&plan).expect("the keyed binding");
    let caller = bind_caller(&plan, &|_| true).expect("the caller binding");
    assert_eq!(caller.implicit.len(), 1);
    assert_eq!(caller.implicit[0].credential, CredentialFrom::None);
    let key: AttemptKey = ("models".into(), "openai".into(), "openai".into());
    let name = caller
        .by_attempt
        .get(&key)
        .expect("the caller attempt is bound");
    assert_eq!(&**name, "openai-openai-caller-outbound");
    assert_ne!(Some(name), keyed.by_attempt.get(&key));
}

/// Rule 8 (audit M4), the fingerprint facility: a caller's key is fingerprinted under the deployment-derived key
/// (HMAC-SHA256), so two callers' keys tell apart; the fingerprint never holds the value nor a prefix of it.
#[test]
fn rule8_a_caller_key_fingerprint_is_keyed_and_never_the_value() {
    super::bind_fingerprint_key([7; 32]);
    let one = super::fingerprint(b"sk-caller-one-0123456789").expect("keyed once bound");
    let two = super::fingerprint(b"sk-caller-two-0123456789").expect("keyed once bound");
    assert_ne!(one, two, "two callers' keys are told apart");
    assert_eq!(
        super::fingerprint(b"sk-caller-one-0123456789").as_deref(),
        Some(&*one),
        "one key, one fingerprint"
    );
    for printed in [&one, &two] {
        assert!(
            printed.starts_with("c_") && printed.len() == 34,
            "{printed}"
        );
        assert!(
            !printed.contains("sk-"),
            "never the value nor a prefix: {printed}"
        );
    }
}

// ---- rules 1-4 at the three doors (designer 2A-sec T4) ----
#[path = "caller_source_door_tests.rs"]
mod door_tests;
