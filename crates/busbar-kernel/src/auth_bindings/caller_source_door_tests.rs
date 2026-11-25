// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK-MODEL rules 1, 2, 3 (the grant's names) and 4 at the THREE DOORS (designer 2A-sec T4): one
//! document-level test per published code, BUSBAR-3413, 3414, 3415 and 3416, each read as an operator writes
//! config.yaml and judged on the REAL data chain's consumed carriers (the `keys` member's), through `--validate`
//! (`config::resolve_saying`, cli.rs), boot (`config::resolve_with_provider_planes` over the images' provider
//! planes, main.rs) and every admin apply (`config::resolve`, busbar-core-admin). Validate and apply take the
//! planes from the document's prepared read, boot from the images: each door is driven as it is called.
//!
//! The shipped plane states no D_PROTOCOL_CALLER_CARRIER until INTERFACE-MOVE row 15, so the plane here states
//! the carriers it declares for its protocol word `wire` itself.

use std::collections::HashMap;
use std::sync::Arc;

use busbar_ports::auth::{CarrierPlace, DeclaredCarrier};
use busbar_ports::plane::ProtocolCallerCarrier;

use crate::config::{self, DeployCfg, ProviderDef};
use crate::plane_driver::provider_catalog::ProviderPlane;

const SEAT: &str = "seat";

/// The open relay the 1.5.5 upgrade writes: `anonymous`, its binding holding the caller-credential grant.
const OPEN: &str = "chain: [anonymous]\nrole_bindings:\n  anonymous:\n    \"*\":\n      allow_caller_credential: [\"*\"]\n";

/// A `keys` chain: the data chain consumes `authorization` (the keys member's default carrier).
const KEYS: &str = "chain: [keys]\n";

/// One passthrough member set `byok` over model `m` of provider `a`.
const ONE_PROVIDER: &str = "providers:\n  a: {api_key: none}\npools:\n  upstream_credentials: passthrough\n  models:\n    m:\n      provider: a\n      upstream_model: wire-m\n  byok: {members: [m]}\n";

fn header(field: &str, scheme: Option<&str>) -> ProtocolCallerCarrier {
    ProtocolCallerCarrier {
        protocol: "wire".into(),
        carrier: DeclaredCarrier {
            place: CarrierPlace::Header,
            field: field.into(),
            scheme: scheme.map(Box::from),
            proof: false,
        },
    }
}

/// The seat's plane, declaring `carriers` for its protocol word `wire`.
fn planes(carriers: Vec<ProtocolCallerCarrier>) -> Vec<ProviderPlane> {
    let mut plane = crate::tests::pools_plane(SEAT, &["wire"]);
    plane.caller_carriers = carriers;
    vec![plane]
}

/// `document` with `auth` as its `auth:` block, read under the seat's grammar; `prepared`: its read is the
/// prepared read of the admitted images, holding `planes` (what validate and every apply resolve against).
fn read(
    document: &str,
    auth: &str,
    planes: &[ProviderPlane],
    prepared: bool,
) -> (DeployCfg, HashMap<String, ProviderDef>) {
    crate::config::secret::install_normal_root_metadata();
    let grammar = crate::tests::pools_grammar(SEAT);
    let defs = config::providers::catalog_from_str(
        "a:\n  protocol: wire\n  base_url: https://a.example\nb:\n  protocol: wire\n  base_url: https://b.example\n",
        &grammar,
    )
    .expect("the catalog reads");
    let mut deploy = config::deploy_from_yaml_str(document, &grammar).expect("the document reads");
    deploy.auth = Some(busbar_contract::yaml::from_str(auth).expect("the auth block reads"));
    if prepared {
        Arc::new(
            config::grammar::PreparedConfigRead::new(grammar).with_provider_planes(planes.to_vec()),
        )
        .attach(&mut deploy)
        .expect("the read is this document's");
    }
    (deploy, defs)
}

/// Every door's verdict on `deploy`, named.
fn doors(
    deploy: &DeployCfg,
    defs: &HashMap<String, ProviderDef>,
    planes: &[ProviderPlane],
) -> Vec<(&'static str, Result<(), Vec<String>>)> {
    vec![
        (
            "--validate",
            config::resolve_saying(deploy, defs).0.map(drop),
        ),
        (
            "boot",
            config::resolve_with_provider_planes(deploy, defs, planes).map(drop),
        ),
        ("admin apply", config::resolve(deploy, defs).map(drop)),
    ]
}

/// `document` under `auth`, its plane declaring `carriers`, is refused with `code` at every door.
fn refused_at_every_door(
    code: &str,
    document: &str,
    auth: &str,
    carriers: Vec<ProtocolCallerCarrier>,
) {
    let planes = planes(carriers);
    let (deploy, defs) = read(document, auth, &planes, true);
    for (door, verdict) in doors(&deploy, &defs, &planes) {
        let errors = verdict
            .err()
            .unwrap_or_else(|| panic!("{door}: the document must be refused with {code}"));
        assert!(
            errors.iter().any(|e| e.starts_with(&format!("{code}:"))),
            "{door}: refused with {code}: {errors:?}"
        );
    }
}

/// BUSBAR-3413 (rule 1): a passthrough member whose protocol declares no caller carrier.
#[test]
fn busbar_3413_a_passthrough_member_whose_protocol_declares_no_carrier_is_refused_at_every_door() {
    refused_at_every_door("BUSBAR-3413", ONE_PROVIDER, OPEN, Vec::new());
}

/// BUSBAR-3414 (rule 2, on the real chain): the protocol declares only `authorization`, which the `keys` member
/// of the data chain reads: the credential the gate consumed is never the upstream's.
#[test]
fn busbar_3414_a_passthrough_member_whose_every_carrier_the_chain_reads_is_refused_at_every_door() {
    refused_at_every_door(
        "BUSBAR-3414",
        ONE_PROVIDER,
        KEYS,
        vec![header("authorization", Some("Bearer"))],
    );
}

/// BUSBAR-3415 (rule 4): a passthrough member set over two providers.
#[test]
fn busbar_3415_a_passthrough_member_set_of_two_providers_is_refused_at_every_door() {
    refused_at_every_door(
        "BUSBAR-3415",
        "providers:\n  a: {api_key: none}\n  b: {api_key: none}\npools:\n  upstream_credentials: passthrough\n  models:\n    m:\n      provider: a\n      upstream_model: wire-m\n    n:\n      provider: b\n      upstream_model: wire-n\n  byok: {members: [m, n]}\n",
        OPEN,
        vec![header("x-api-key", None)],
    );
}

/// BUSBAR-3416 (rule 3): a caller-credential grant naming a set that is no passthrough member set (`ops` is the
/// operator's own).
#[test]
fn busbar_3416_a_grant_naming_no_passthrough_member_set_is_refused_at_every_door() {
    refused_at_every_door(
        "BUSBAR-3416",
        "providers:\n  a: {api_key: none}\npools:\n  models:\n    m:\n      provider: a\n      upstream_model: wire-m\n  ops: {members: [m]}\n",
        "chain: [keys]\nrole_bindings:\n  keys:\n    dev:\n      allow_caller_credential: [ops]\n",
        vec![header("x-api-key", None)],
    );
}

/// The control, on the real chain's consumed carriers: under `keys` (which reads `authorization`) a protocol
/// declaring `authorization` then `x-api-key` is admitted at every door, and assembly fixes `x-api-key`.
#[test]
fn the_real_chain_s_consumed_carrier_is_passed_over_at_every_door() {
    let planes = planes(vec![
        header("authorization", Some("Bearer")),
        header("x-api-key", None),
    ]);
    let (deploy, defs) = read(ONE_PROVIDER, KEYS, &planes, true);
    for (door, verdict) in doors(&deploy, &defs, &planes) {
        assert!(verdict.is_ok(), "{door}: {verdict:?}");
    }
    let resolved = config::resolve_with_provider_planes(&deploy, &defs, &planes)
        .unwrap_or_else(|errors| panic!("{errors:?}"));
    let plan = &resolved.catalogs[SEAT];
    let byok = plan.select("byok").expect("the set routes");
    let fixed: Vec<Option<&str>> = plan
        .targets()
        .iter()
        .filter(|((walk, _), _)| walk == byok)
        .map(|(_, target)| target.caller_carrier.as_ref().map(|c| c.field()))
        .collect();
    assert_eq!(
        fixed,
        [Some("x-api-key")],
        "never the gate's `authorization`"
    );
}

/// Designer 2A-sec P12 (settled here): an admin apply whose document holds no prepared read has no catalogs to
/// judge a passthrough member by; unjudged is refused, never skipped. Red until byok-assembly's P12 fix.
#[test]
fn an_apply_with_no_prepared_read_never_skips_the_caller_source_judgement() {
    let planes = planes(Vec::new());
    let (deploy, defs) = read(ONE_PROVIDER, OPEN, &planes, false);
    assert!(
        deploy.grammar.prepared().is_none(),
        "the fixture holds no prepared read"
    );
    assert!(
        config::resolve(&deploy, &defs).is_err(),
        "an apply that could not judge a passthrough member must refuse it"
    );
}

// ---- B5 as ruled (designer 2A-sec-B 16:12, 2A-sec-A 16:12): what a seat's gate consumes is read from the seat's
// real readers, once; `authorization` is consumed only where one of them reads it ----

/// B5 ruling (a), the 1.5.5 passthrough recipe: an open relay (`[anonymous]`, nothing reads a credential) whose
/// protocol declares only `Authorization: Bearer` for the caller's key is admitted at every door, and assembly fixes
/// `authorization` as the carrier: the shipped capability stays (charter rule 2).
#[test]
fn b5_the_1_5_5_recipe_names_authorization_as_the_caller_carrier_at_every_door() {
    let planes = planes(vec![header("authorization", Some("Bearer"))]);
    let (deploy, defs) = read(ONE_PROVIDER, OPEN, &planes, true);
    for (door, verdict) in doors(&deploy, &defs, &planes) {
        assert!(verdict.is_ok(), "{door}: {verdict:?}");
    }
    let resolved = config::resolve_with_provider_planes(&deploy, &defs, &planes)
        .unwrap_or_else(|errors| panic!("{errors:?}"));
    let plan = &resolved.catalogs[SEAT];
    let byok = plan.select("byok").expect("the set routes");
    let fixed: Vec<Option<&str>> = plan
        .targets()
        .iter()
        .filter(|((walk, _), _)| walk == byok)
        .map(|(_, target)| target.caller_carrier.as_ref().map(|c| c.field()))
        .collect();
    assert_eq!(fixed, [Some("authorization")], "the recipe's carrier");
}

/// B5 ruling (b): the same protocol on a seat whose gate reads `authorization` is refused 3414: the `keys` member
/// (its default carrier) and core's ticket verifier (a configured `auth.signing_key` opens a ticket desk on every
/// seat, and it reads `authorization`).
#[test]
fn b5_a_seat_whose_keys_carrier_or_ticket_verifier_reads_authorization_still_refuses_it() {
    for auth in [
        KEYS.to_owned(),
        format!("{OPEN}signing_key: {{ module: fixture-source, settings: {{ slot: SIGNING }} }}\n"),
    ] {
        refused_at_every_door(
            "BUSBAR-3414",
            ONE_PROVIDER,
            &auth,
            vec![header("authorization", Some("Bearer"))],
        );
    }
}

/// B5 ruling (c), fail closed: a data-chain position whose image declares no carrier at all may read any field
/// (a client certificate, a field it never named), so it consumes everything: a passthrough member is refused 3414
/// whatever field its protocol declares.
#[test]
fn b5_a_chain_position_declaring_no_carrier_is_refused_3414() {
    let planes = planes(vec![header("x-api-key", None)]);
    crate::config::secret::install_normal_root_metadata();
    let grammar = crate::tests::pools_grammar(SEAT);
    let defs = config::providers::catalog_from_str(
        "a:\n  protocol: wire\n  base_url: https://a.example\n",
        &grammar,
    )
    .expect("the catalog reads");
    let mut deploy = config::deploy_from_yaml_str(
        &format!("identity-providers:\n  sso: {{ module: sso }}\n{ONE_PROVIDER}"),
        &grammar,
    )
    .expect("the document reads");
    deploy.auth = Some(
        busbar_contract::yaml::from_str(
            "chain: [sso, anonymous]\nrole_bindings:\n  anonymous:\n    \"*\":\n      allow_caller_credential: [\"*\"]\n",
        )
        .expect("the auth block reads"),
    );
    let declares_nothing: config::grammar::AuthCarriers =
        Arc::new(|module: &str| (module == "sso").then(|| Box::<[DeclaredCarrier]>::from([])));
    Arc::new(
        config::grammar::PreparedConfigRead::new(grammar)
            .with_provider_planes(planes.clone())
            .with_auth_carriers(declares_nothing),
    )
    .attach(&mut deploy)
    .expect("the read is this document's");
    for (door, verdict) in doors(&deploy, &defs, &planes) {
        let errors = verdict
            .err()
            .unwrap_or_else(|| panic!("{door}: an undeclared position consumes everything"));
        assert!(
            errors.iter().any(|e| e.starts_with("BUSBAR-3414:")),
            "{door}: refused with BUSBAR-3414: {errors:?}"
        );
    }
}
