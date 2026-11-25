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

/// The credential fields withheld from callers in a build that admits no auth image: the retired operator header
/// the default distribution states, as the root reads it once (`min3_provider_plan::descriptors`).
fn build_stated() -> WithheldFromCallers {
    WithheldFromCallers::stated(
        std::iter::empty::<&[DeclaredCarrier]>(),
        Some(crate::plane_driver::port::distribution_credentials::retired_header()),
    )
    .expect("the default distribution states its retired operator header")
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
    super::bind_fingerprint_key(super::FingerprintKey::new(
        busbar_contract::redacted::Secret::new([7; 32]),
        "test-generation",
    ));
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

// ---- phase B assembly blockers (designer 2A-sec 15:40 B1, B2; 15:48 B4, B5, B6, P12) ----

/// The one admitted provider plane (`models`, protocol `wire`), declaring `x-api-key` as its one caller carrier.
fn caller_plane() -> crate::plane_driver::provider_catalog::ProviderPlane {
    let mut plane = crate::tests::pools_plane(crate::tests::LLM, &["wire"]);
    plane.caller_carriers = vec![busbar_ports::plane::ProtocolCallerCarrier {
        protocol: "wire".into(),
        carrier: header("x-api-key", None),
    }];
    plane
}

/// Resolve (the one function boot, `--validate` and every admin apply resolve through) a document whose
/// `pools:` block holds models `m` (provider `p`) and `n` (provider `q`) and the member sets `sets`.
fn resolve_sets(sets: &str) -> Result<(), Vec<String>> {
    let grammar = crate::tests::pools_grammar(crate::tests::LLM);
    let catalog = crate::config::providers::catalog_from_str(
        "p:\n  protocol: wire\n  base_url: https://p.example\nq:\n  protocol: wire\n  base_url: https://q.example\n",
        &grammar,
    )
    .expect("the catalog parses");
    let deploy = crate::config::deploy_from_yaml_str(
        &format!(
            "providers:\n  p: {{api_key: none}}\n  q: {{api_key: none}}\npools:\n  models:\n    m: {{provider: p}}\n    n: {{provider: q}}\n{sets}"
        ),
        &grammar,
    )
    .expect("the deployment parses");
    crate::config::resolve_with_provider_planes(&deploy, &catalog, &[caller_plane()]).map(|_| ())
}

fn refused_with(result: &Result<(), Vec<String>>, code: &str) -> bool {
    result
        .as_ref()
        .err()
        .is_some_and(|errors| errors.iter().any(|e| e.contains(code)))
}

/// B1: a Caller-source set's fallback is never an Operator set: a caller with no key, or whose members fail, is
/// never served on the operator's stored key.
#[test]
fn a_caller_set_never_falls_back_to_an_operator_set() {
    let resolved = resolve_sets(
        "  byok: {members: [m], upstream_credentials: passthrough, on_exhausted: {fallback_set: lane}}\n  lane: {members: [m]}\n",
    );
    assert!(refused_with(&resolved, "BUSBAR-3184"), "{resolved:?}");
}

/// B1: a Caller-source set's fallback is never a Caller-source set of another provider: the caller's key for
/// `p` is never sent to `q`.
#[test]
fn a_caller_set_never_falls_back_to_another_provider() {
    let resolved = resolve_sets(
        "  byok_p: {members: [m], upstream_credentials: passthrough, on_exhausted: {fallback_set: byok_q}}\n  byok_q: {members: [n], upstream_credentials: passthrough}\n",
    );
    assert!(refused_with(&resolved, "BUSBAR-3184"), "{resolved:?}");
}

/// B1: an Operator set never falls back into a Caller-source set.
#[test]
fn an_operator_set_never_falls_back_into_a_caller_set() {
    let resolved = resolve_sets(
        "  lane: {members: [m], on_exhausted: {fallback_set: byok}}\n  byok: {members: [m], upstream_credentials: passthrough}\n",
    );
    assert!(refused_with(&resolved, "BUSBAR-3184"), "{resolved:?}");
}

/// B1: the rule follows the fallback transitively: Caller -> Caller (same provider and carrier) -> Operator is
/// refused; Caller -> Caller of the same provider and carrier is admitted (the control).
#[test]
fn a_caller_fallback_is_judged_transitively_and_a_same_provider_caller_fallback_is_admitted() {
    let resolved = resolve_sets(
        "  one: {members: [m], upstream_credentials: passthrough, on_exhausted: {fallback_set: two}}\n  two: {members: [m], upstream_credentials: passthrough, on_exhausted: {fallback_set: lane}}\n  lane: {members: [m]}\n",
    );
    assert!(refused_with(&resolved, "BUSBAR-3184"), "{resolved:?}");
    let control = resolve_sets(
        "  one: {members: [m], upstream_credentials: passthrough, on_exhausted: {fallback_set: two}}\n  two: {members: [m], upstream_credentials: passthrough}\n",
    );
    assert!(control.is_ok(), "{control:?}");
}

/// B2: which instance a member gets never depends on a name race: a provider named `openai-openai-caller` (whose
/// styled binding is `openai-openai-caller-outbound`) and provider `openai`'s keyless instance (the same name)
/// are refused at assembly, never one silently replacing the other.
#[test]
fn two_instances_never_share_one_name() {
    let members = [
        member("gpt", "openai"),
        member("other", "openai-openai-caller"),
    ];
    let providers = [
        provider("openai", ProviderAuth::None, true),
        provider("openai-openai-caller", ProviderAuth::Style("bearer"), true),
    ];
    let rows = vec![("models", vec![stated("openai")])];
    let styles = styles();
    let plan = ProviderPlan {
        members: &members,
        providers: &providers,
        rows: &rows,
        styles: &styles,
        operator: &[],
    };
    let refused = bind_with_callers(&plan, &|m| m.member == "gpt")
        .err()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|t| t.contains("BUSBAR-3185") && t.contains("openai-openai-caller-outbound")),
        "{refused:?}"
    );
    // The control: without the colliding provider the caller attempt is bound to its own keyless instance.
    let alone = ProviderPlan {
        members: &members[..1],
        providers: &providers[..1],
        ..plan
    };
    let bound = bind_with_callers(&alone, &|m| m.member == "gpt").expect("no name is shared");
    assert_eq!(
        bound
            .implicit
            .iter()
            .filter(|i| &*i.name == "openai-openai-caller-outbound")
            .count(),
        1
    );
}

/// B4: a chain position reading a COOKIE consumes the head field `cookie`: a caller carrier `cookie` is then
/// refused (the gate's session cookie is never lent upstream).
#[test]
fn a_cookie_consuming_chain_refuses_a_cookie_caller_carrier() {
    let chain = [DeclaredCarrier {
        place: CarrierPlace::Cookie,
        field: "session".into(),
        scheme: None,
        proof: false,
    }];
    let consumed = crate::auth::native_data::gate_consumed(
        consumed_fields(&chain)
            .into_iter()
            .map(crate::auth::native_data::GateReader::Reads),
    );
    let consumed: Vec<&str> = consumed.iter().map(|f| &**f).collect();
    assert_eq!(
        choose_carrier(&[header("cookie", None)], &consumed),
        Err(CarrierRefusal::Consumed(vec!["cookie".into()]))
    );
}

/// B4: no plane may declare as caller carrier a field core withholds from every plane for Busbar's or a
/// proxy's own credential (`cookie`, `proxy-authorization`, the 1.5 admin carrier): refused when the plane's
/// describe is read, never left to a choice at assembly. Provider key fields stay declarable.
#[test]
fn a_plane_declaring_a_withheld_field_as_caller_carrier_is_refused_at_load() {
    // The retired operator header is withheld by the build's statement (`operator-auth retired_header`, read once by
    // the root) and by the distribution's statement (G04), made by the root at assembly: stated here as the root states them.
    crate::plane_driver::port::distribution_credentials::stated();
    let declaring = |field: &str| {
        describe_refusal(
            "models",
            &[busbar_ports::plane::ProtocolCallerCarrier {
                protocol: "wire".into(),
                carrier: header(field, None),
            }],
            &build_stated(),
        )
    };
    for field in ["cookie", "proxy-authorization", "x-admin-token", "Cookie"] {
        let refused = declaring(field);
        assert!(
            refused
                .as_deref()
                .is_some_and(|t| t.contains("BUSBAR-3186") && t.contains("models")),
            "{field}: {refused:?}"
        );
        assert!(
            crate::plane_driver::port::is_withheld_by_core(field),
            "{field} is on core's one withheld list"
        );
    }
    for field in ["x-api-key", "authorization", "x-goog-api-key"] {
        assert_eq!(declaring(field), None, "{field}");
    }
}

/// B5: what the gate of a seat consumes is ONE derivation, shared by assembly and the gate, over the seat's readers
/// (ruled 16:12). Core's ticket verifier reads `authorization`: so with the `keys` member moved to `x-busbar-key`
/// and a ticket desk on the seat, assembly never chooses `authorization` for the caller's key while a
/// Busbar-issued ticket rides the same field. The control: with no reader of it, `authorization` is free.
#[test]
fn a_seat_with_a_ticket_verifier_refuses_authorization_as_the_caller_carrier() {
    use crate::auth::native_data::GateReader;
    let free = crate::auth::native_data::gate_consumed([GateReader::Reads("x-busbar-key")]);
    let free: Vec<&str> = free.iter().map(|f| &**f).collect();
    assert_eq!(
        choose_carrier(&[header("authorization", Some("Bearer"))], &free)
            .expect("no reader of the seat reads `authorization`")
            .field(),
        "authorization"
    );
    let consumed = crate::auth::native_data::gate_consumed([
        GateReader::Reads("x-busbar-key"),
        GateReader::Authorization,
    ]);
    let consumed: Vec<&str> = consumed.iter().map(|f| &**f).collect();
    assert_eq!(
        choose_carrier(&[header("authorization", Some("Bearer"))], &consumed),
        Err(CarrierRefusal::Consumed(vec!["authorization".into()]))
    );
    assert_eq!(
        choose_carrier(&bearer_then_api_key(), &consumed)
            .expect("the next declared carrier is free")
            .field(),
        "x-api-key"
    );
}

/// B6: the grant kind `caller_credential` is core's: a plane image declaring it as one of its scope kinds
/// (so that `allowed_<term>: ["*"]` would reach every Caller-source set) is refused at load.
#[test]
fn a_plane_declaring_the_caller_credential_kind_is_refused_at_load() {
    let refused = reserved_kind_refusal("evil-plane", &["pool", CALLER_CREDENTIAL_KIND]);
    assert!(
        refused
            .as_deref()
            .is_some_and(|t| t.contains("BUSBAR-3186") && t.contains("evil-plane")),
        "{refused:?}"
    );
    assert_eq!(reserved_kind_refusal("models", &["pool"]), None);
}

/// P12: a configuration resolved with no admitted plane read judges no member set, so a caller-credential grant
/// in it is unjudged: refused, never skipped.
#[test]
fn a_resolve_with_no_plane_read_refuses_a_caller_credential_grant() {
    let grammar = crate::tests::pools_grammar(crate::tests::LLM);
    let deploy = crate::config::deploy_from_yaml_str(
        "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": { allow_caller_credential: [\"*\"] }\n",
        &grammar,
    )
    .expect("the deployment parses");
    let resolved =
        crate::config::resolve_with_provider_planes(&deploy, &Default::default(), &[]).map(|_| ());
    assert!(refused_with(&resolved, "BUSBAR-3416"), "{resolved:?}");
}

// ---- rules 1-4 at the three doors (designer 2A-sec T4) ----
#[path = "caller_source_door_tests.rs"]
mod door_tests;

/// AB1 (designer 2A-sec-B 16:20): every word a plane's describe can make a scope kind of is judged against the
/// reserved grant kind, from the ONE place the kinds are declared: a route's resource kinds too (they become
/// scope kinds of the plane's root term). A plane selecting `caller_credential` as a resource kind is refused, and
/// the word is never declared as a plane's kind whatever reached the declaration.
#[test]
fn ab1_a_plane_selecting_the_caller_credential_kind_is_refused_and_declares_nothing_of_it() {
    use crate::auth::route_record::wire::{
        AdmissionItem, CALLERS_DISTINCT, MONEY_UNIT, SCOPE_SELECTED,
    };
    use busbar_ports::plane::{route_who::PRINCIPAL, RouteInfo};
    let route = || RouteInfo {
        route: 1,
        methods: 1,
        flags: 0,
        auth: PRINCIPAL,
        pattern: "/ab1".into(),
        cred_header: None,
        resource_kinds: vec![Box::<str>::from(CALLER_CREDENTIAL_KIND)].into(),
    };
    let admission = || AdmissionItem {
        route: 1,
        scope: SCOPE_SELECTED,
        money: MONEY_UNIT,
        callers: CALLERS_DISTINCT,
        walk_kind: "",
    };
    let kinds = crate::plane_driver::port_routes::described_kinds(&[route()], &[admission()], &[]);
    let kinds: Vec<&str> = kinds.iter().map(|kind| &**kind).collect();
    assert!(
        reserved_kind_refusal("ab1-plane", &kinds).is_some_and(|t| t.contains("BUSBAR-3186")),
        "a resource kind is a scope kind: {kinds:?}"
    );
    crate::plane_driver::port_routes::declare_described_kinds(
        Some("ab1term"),
        &[route()],
        &[admission()],
        &[],
    );
    assert!(
        !crate::plane_driver::port_routes::kind_stated(CALLER_CREDENTIAL_KIND),
        "core's grant kind is never declared as a plane's"
    );
}

/// TC2/AC1 (designer 2A-sec-B 16:19, 16:20): ONE closed list of the fields no plane may declare as a caller carrier,
/// judged at load (3186): a field that frames or routes the upstream request (lending it would be request smuggling
/// by declaration), a hop-by-hop field, any proxy or forwarding field, and the fields that carry a credential to
/// Busbar. Provider key fields stay declarable.
#[test]
fn tc2_a_framing_hop_by_hop_proxy_or_forwarding_field_is_never_a_caller_carrier() {
    let declaring = |field: &str| {
        describe_refusal(
            "models",
            &[busbar_ports::plane::ProtocolCallerCarrier {
                protocol: "wire".into(),
                carrier: header(field, None),
            }],
            &build_stated(),
        )
    };
    for field in [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "te",
        "upgrade",
        "trailer",
        "keep-alive",
        "forwarded",
        "x-forwarded-for",
        "X-Forwarded-Host",
        "proxy-connection",
        "proxy-authorization",
        "cookie",
        "x-admin-token",
    ] {
        assert!(
            declaring(field).is_some_and(|t| t.contains("BUSBAR-3186")),
            "{field} is never a caller carrier"
        );
    }
    for field in ["x-api-key", "authorization", "x-goog-api-key", "api-key"] {
        assert_eq!(declaring(field), None, "{field} stays declarable");
    }
}

/// AC4 (designer 2A-sec-B 16:20): B1 never stops silently: a passthrough set whose fallback names a set that does not
/// resolve is refused here (3184), whatever other door also refuses it.
#[test]
fn ac4_a_caller_set_falling_back_to_no_set_is_refused_3184() {
    let resolved = resolve_sets(
        "  byok: {members: [m], upstream_credentials: passthrough, on_exhausted: {fallback_set: nowhere}}\n",
    );
    assert!(refused_with(&resolved, "BUSBAR-3184"), "{resolved:?}");
}

/// TC5 (designer 2A-sec-B 16:19; RC7 owed): P1 "the read key is wiped and not copied". The capture copies the
/// carrier's one line once into wiped bytes and nothing else of the head; every reading of it, by the unit and by
/// each attempt's holder of the same head, is that held line read in place (the same bytes at the same address, no
/// second copy); dropping an attempt's holder drops nothing; dropping the unit's last holder wipes the held line
/// exactly once (the wiping buffer's own drop count, `busbar_contract::secure::wipe_counts`).
#[test]
fn tc5_the_held_caller_key_is_read_in_place_never_copied_and_wiped_once() {
    use busbar_contract::secure::wipe_counts;
    let chosen = carrier("x-api-key", None);
    let (_, dropped) = wipe_counts();
    let held = AdmittedHead::capture(&[Box::from("x-api-key")], CallerUnit::default(), |keep| {
        keep("authorization", &b"Bearer bbk_busbar-virtual-key"[..]);
        keep("x-api-key", &b"sk-provider-own-key"[..]);
        keep("x-api-key", &b"sk-second-line"[..]);
        keep("content-type", &b"application/json"[..]);
    });
    let first = held.presented(&chosen).expect("the carrier's line is held");
    assert_eq!(first, b"sk-provider-own-key");
    let at = first.as_ptr();
    let attempt = held.clone();
    let again = attempt
        .presented(&chosen)
        .expect("an attempt reads the same head");
    assert_eq!(again, b"sk-provider-own-key");
    assert_eq!(
        again.as_ptr(),
        at,
        "an attempt reads the one held line in place: no copy"
    );
    assert_eq!(
        held.presented(&chosen).map(<[u8]>::as_ptr),
        Some(at),
        "a second reading is the same bytes"
    );
    assert_eq!(
        wipe_counts().1,
        dropped,
        "reading copies nothing into a wiping buffer"
    );
    drop(attempt);
    assert_eq!(
        wipe_counts().1,
        dropped,
        "an attempt's holder is the one holder: dropping it wipes nothing"
    );
    drop(held);
    assert_eq!(
        wipe_counts().1 - dropped,
        1,
        "the one held line (and nothing else of the head) is wiped once, when the unit drops it"
    );
}

/// XADMIN-TOKEN (2A-sec ruling 25 Nov 07:05): core names no plugin's credential field. The fields withheld from
/// callers for carrying a credential to Busbar are the ones an auth image states (its D_CARRIER) or the build states
/// (the retired operator header), decided at config apply: neither the closed framing list nor the BUSBAR-3186 text
/// spells the admin-tokens plugin's header.
#[test]
fn core_names_no_auth_plugins_credential_field() {
    let plugin_field = ["x-admin", "token"].join("-");
    for (file, source) in [
        (
            "auth_bindings/caller_source.rs",
            include_str!("caller_source.rs"),
        ),
        ("diagnostics/mod.rs", include_str!("../diagnostics/mod.rs")),
    ] {
        assert!(
            !source.to_ascii_lowercase().contains(&plugin_field),
            "{file} names `{plugin_field}`, a field the admin-tokens plugin and the build state"
        );
    }
}

/// XADMIN-TOKEN (2A-sec ruling 25 Nov 07:05): a credential field an auth image states (its D_CARRIER) is withheld
/// from callers like the build's retired operator header: a plane declaring it as a caller carrier is refused at load
/// (3186), whichever auth image states it, while a field no image and no build states stays declarable. Core's own
/// `authorization` stays judged per seat (B5), never refused for every plane because an image reads it.
#[test]
fn a_field_an_auth_image_states_is_withheld_from_callers() {
    let corp = [
        header("x-corp-key", None),
        header("authorization", Some("Bearer")),
    ];
    let signer = [header("x-hub-signature-256", None)];
    let stated = WithheldFromCallers::stated(
        [&corp[..], &signer[..]],
        Some(crate::plane_driver::port::distribution_credentials::retired_header()),
    )
    .expect("stated");
    let declaring = |field: &str| {
        describe_refusal(
            "models",
            &[busbar_ports::plane::ProtocolCallerCarrier {
                protocol: "wire".into(),
                carrier: header(field, None),
            }],
            &stated,
        )
    };
    for field in [
        "x-corp-key",
        "X-Corp-Key",
        "x-hub-signature-256",
        crate::plane_driver::port::distribution_credentials::retired_header(),
    ] {
        assert!(
            declaring(field).is_some_and(|t| t.contains("BUSBAR-3186") && t.contains("models")),
            "{field} is a credential field an auth image or the build states"
        );
        assert!(withheld_from_callers(field, &stated), "{field}");
    }
    for field in ["x-api-key", "authorization", "x-goog-api-key"] {
        assert_eq!(declaring(field), None, "{field} stays declarable");
    }
    assert!(
        !withheld_from_callers("x-corp-key", &build_stated()),
        "an image's field is withheld only where an admitted image states it"
    );
}

/// XADMIN-TOKEN: fail closed. A build that states no retired operator header does not start: the fields withheld
/// from callers are never decided without the build's statement, and a stated field that is not a lowercase header
/// field name is refused too.
#[test]
fn a_build_stating_no_retired_header_does_not_start() {
    let corp = [header("x-corp-key", None)];
    assert!(WithheldFromCallers::stated([&corp[..]], None).is_err());
    assert!(WithheldFromCallers::stated(std::iter::empty::<&[DeclaredCarrier]>(), None).is_err());
    assert!(WithheldFromCallers::stated([&corp[..]], Some("X-Retired")).is_err());
    assert!(WithheldFromCallers::stated([&corp[..]], Some("bad field")).is_err());
}
