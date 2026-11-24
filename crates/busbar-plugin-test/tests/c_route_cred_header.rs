// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ROUTE-CRED-HEADER (ABI-MIN3-INTERFACE §14), 1.6.0 form: D_ROUTE_CRED_HEADER is retired. A describe that
//! states it is refused (`describe.retired`); the behaviour it protected is carried by
//! `routes.<id>.auth_instances` (§12.11; K8 + L8) and each instance's D_CARRIER: only the instances bound to a
//! route read that route's credential carrier, and core strips every declared carrier upstream.
//!
//! The arms here are the effective-chain rule at config load (`busbar_kernel::auth::route_chain`) read
//! together with the carriers the bound instances' images declare. The plane-streams image arm is on #217.
//!
//! WBS rule 10: each image arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use busbar_kernel::auth::route_chain::{effective_chain, ConfiguredAuth, RouteAuth};
use busbar_plugin_abi::auth::{self, tag as at, CarrierRec};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_plugin_loader::adapters::auth::{decode_carriers, header_carriers, refuse_retired};
use busbar_plugin_loader::adapters::plane::{decode_describe, DescribeInvalid};

/// The retired item's number (the name left the contract in 1.6.0; the number never does).
const D_ROUTE_CRED_HEADER: u16 = 0x018E;

/// The auth kind's own retired request-header item (D_CRED_HEADER, 1.6.0 D9): the number an auth image would
/// have stated a credential header under. The plane's 0x018E is not an auth number.
const D_CRED_HEADER: u16 = 0x0180;

fn names(list: &[&str]) -> Vec<Box<str>> {
    list.iter().map(|n| (*n).into()).collect()
}

/// An auth image's describe stating one header D_CARRIER per field.
fn auth_describe(fields: &[&str]) -> Reply {
    let mut r = Reply::new();
    for field in fields {
        r.put_pod_nested(
            at::D_CARRIER,
            &CarrierRec {
                place: auth::CF_HEADER,
                flags: 0,
            },
            |nested| nested.put_text(at::DC_FIELD, field),
        )
        .unwrap();
    }
    r
}

/// The header carriers an instance's image declares, as the loader reads them.
fn carriers_of(fields: &[&str]) -> Vec<Box<str>> {
    let r = auth_describe(fields);
    let declared = decode_carriers(Records::new(r.as_bytes())).expect("a valid D_CARRIER describe");
    header_carriers(&declared).into_vec()
}

fn twilio_route<'a>(auth_instances: Option<&'a [Box<str>]>) -> RouteAuth<'a> {
    RouteAuth {
        plane: "streams",
        id: "twilio",
        auth_instances,
    }
}

fn data_route<'a>(id: &'a str) -> RouteAuth<'a> {
    RouteAuth {
        plane: "streams",
        id,
        auth_instances: None,
    }
}

/// The carriers a route's chain reads: the union of the D_CARRIER header fields of the chain's instances.
fn route_carriers(chain: &[&str], images: &[(&str, Vec<Box<str>>)]) -> Vec<Box<str>> {
    let mut out: Vec<Box<str>> = Vec::new();
    for name in chain {
        let (_, carriers) = images
            .iter()
            .find(|(n, _)| n == name)
            .expect("a configured instance");
        for c in carriers {
            if !out.contains(c) {
                out.push(c.clone());
            }
        }
    }
    out
}

#[test]
fn a_describe_stating_the_retired_route_credential_header_is_refused() {
    assert!(
        p::RETIRED_TAGS.contains(&D_ROUTE_CRED_HEADER),
        "D_ROUTE_CRED_HEADER is on the plane kind's retired list"
    );
    let mut r = Reply::new();
    r.put(D_ROUTE_CRED_HEADER, b"x-twilio-signature").unwrap();
    assert_eq!(
        decode_describe(Records::new(r.as_bytes()), p::ALL, 0).unwrap_err(),
        DescribeInvalid("describe.retired"),
        "a route's credential header is never read: the bound auth instance's D_CARRIER names it"
    );
    // The same refusal holds beside a well-formed route: it is not read as what it once meant.
    let mut r = Reply::new();
    r.put_pod_tail(
        t::D_ROUTE,
        &p::RouteRec {
            route: 1,
            methods: 1 << 2,
            flags: 0,
            auth: 0,
        },
        b"/twilio",
    )
    .unwrap();
    r.put(D_ROUTE_CRED_HEADER, b"x-twilio-signature").unwrap();
    assert!(decode_describe(Records::new(r.as_bytes()), p::ALL, 0).is_err());
}

#[test]
fn an_auth_describe_stating_the_retired_route_credential_header_is_refused() {
    assert!(
        auth::RETIRED_TAGS.contains(&D_CRED_HEADER),
        "D_CRED_HEADER is on the auth kind's retired list"
    );
    let mut r = auth_describe(&["x-twilio-signature"]);
    assert!(refuse_retired(Records::new(r.as_bytes())).is_ok());
    r.put(D_CRED_HEADER, b"x-twilio-signature").unwrap();
    assert!(
        refuse_retired(Records::new(r.as_bytes())).is_err(),
        "an auth image states D_CARRIER only"
    );
}

#[test]
fn only_the_bound_instances_read_the_routes_carrier() {
    let images = [
        ("key", carriers_of(&["authorization"])),
        ("twilio", carriers_of(&["x-twilio-signature"])),
        (
            "standard-webhooks",
            carriers_of(&["webhook-signature", "webhook-id", "webhook-timestamp"]),
        ),
    ];
    let configured: Vec<ConfiguredAuth<'_>> = images
        .iter()
        .map(|(name, _)| ConfiguredAuth { name })
        .collect();
    let bound = names(&["twilio"]);

    // The twilio route binds the twilio instance: its chain reads that carrier, and only that one.
    let chain = effective_chain(twilio_route(Some(bound.as_slice())), &configured, &["key"])
        .expect("a bound chain");
    assert_eq!(chain, vec!["twilio"]);
    assert_eq!(
        route_carriers(&chain, &images),
        names(&["x-twilio-signature"]),
        "the bound instance's D_CARRIER is the route's credential carrier"
    );

    // (c) A data-chain route runs the data chain only; the twilio verifier never reaches it and its carrier
    // is never read there.
    let realtime = effective_chain(data_route("realtime"), &configured, &["key"]).unwrap();
    assert_eq!(realtime, vec!["key"]);
    let read = route_carriers(&realtime, &images);
    assert_eq!(read, names(&["authorization"]));
    assert!(
        !read.iter().any(|c| &**c == "x-twilio-signature"),
        "the twilio carrier is read only on the route that binds the twilio instance"
    );

    // Unbound, the twilio route runs the data chain: a route is never given a reader by a header it states
    // (that item is refused above), and an empty data chain leaves it with no reader at all.
    assert_eq!(
        effective_chain(twilio_route(None), &configured, &["key"]),
        Ok(vec!["key"]),
        "unbound, the twilio route runs the data chain"
    );
    assert_eq!(
        effective_chain(twilio_route(None), &configured, &[]),
        Ok(Vec::<&str>::new()),
        "no instance is chosen for a route by a carrier alone"
    );

    // Core strips every declared carrier of every admitted instance upstream: the strip set is the union.
    let mut strip: Vec<Box<str>> = Vec::new();
    for (_, carriers) in &images {
        strip.extend(carriers.iter().cloned());
    }
    for field in [
        "authorization",
        "x-twilio-signature",
        "webhook-signature",
        "webhook-id",
        "webhook-timestamp",
    ] {
        assert!(strip.iter().any(|c| &**c == field), "{field} is stripped");
    }
}

#[test]
fn auth_instances_wins_and_names_only_configured_instances() {
    let images = [
        ("key", carriers_of(&["authorization"])),
        ("twilio", carriers_of(&["x-twilio-signature"])),
    ];
    let configured: Vec<ConfiguredAuth<'_>> = images
        .iter()
        .map(|(name, _)| ConfiguredAuth { name })
        .collect();
    let listed = names(&["twilio"]);
    assert_eq!(
        effective_chain(twilio_route(Some(listed.as_slice())), &configured, &["key"]),
        Ok(vec!["twilio"])
    );
    let ordered = names(&["twilio", "key"]);
    let chain = effective_chain(twilio_route(Some(ordered.as_slice())), &configured, &[]);
    assert_eq!(chain, Ok(vec!["twilio", "key"]), "run in the listed order");
    assert_eq!(
        route_carriers(&chain.unwrap(), &images),
        names(&["x-twilio-signature", "authorization"]),
        "both bound instances' carriers are read, in the listed order"
    );
    let unknown = names(&["twilio", "nobody"]);
    assert_eq!(
        effective_chain(twilio_route(Some(unknown.as_slice())), &configured, &[]),
        Err(
            "routes.twilio.auth_instances names 'nobody', which is not a configured auth instance"
                .to_owned()
        )
    );
}

#[test]
fn a_carrier_no_instance_reads_is_no_config_fault() {
    let key = carriers_of(&["authorization"]);
    let images = [("key", key)];
    let configured = [ConfiguredAuth { name: "key" }];
    let chain = effective_chain(twilio_route(None), &configured, &["key"]);
    assert_eq!(
        chain,
        Ok(vec!["key"]),
        "a route naming no instance refuses nothing: it runs the data chain"
    );
    assert_eq!(
        route_carriers(&chain.unwrap(), &images),
        names(&["authorization"])
    );
}

#[test]
#[ignore = "owner: W2-SW-PLANE (#217) images; re-checked 2026-11-20 (NO-SKIP-AUTH): the route-scoped chain now runs on the native data path (busbar-kernel auth/native_chain.rs), and the arms above run; the image arms boot a plane and an auth instance (routes.<id>.auth_instances bound to an instance whose image declares the D_CARRIER), which are the plane-streaming and auth-webhook-signature images (plugin repos, not in this tree)"]
fn route_credential_header_core_arms() {
    todo!("owner: W2-SW-PLANE (C-ROUTE-CRED-HEADER image arms)")
}
