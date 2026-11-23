// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ROUTE-CRED-HEADER (ABI-MIN3-INTERFACE §14): D_ROUTE_CRED_HEADER routes and `routes.<id>.auth_instances`
//! (§12.11; K8 + L8). The plane-streams image arm is on #217.
//!
//! W1-K8B's arms are the effective-chain rule at config load (`busbar_kernel::auth::route_chain`): (c) which
//! instances reach the twilio route and which reach a data-chain route, (d) and (e) the two CONFIG texts. Arms
//! (a), (b), (f) and (g) need the plane-streams and auth-webhook-signature images.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use busbar_kernel::auth::route_chain::{effective_chain, ConfiguredAuth, RouteAuth};

fn headers(names: &[&str]) -> Vec<Box<str>> {
    names.iter().map(|n| (*n).into()).collect()
}

fn twilio_route<'a>(auth_instances: Option<&'a [Box<str>]>) -> RouteAuth<'a> {
    RouteAuth {
        plane: "streams",
        id: "twilio",
        cred_header: Some("x-twilio-signature"),
        auth_instances,
    }
}

#[test]
fn a_route_header_selects_no_reader_and_the_route_runs_the_data_chain() {
    let twilio = headers(&["x-twilio-signature"]);
    let standard = headers(&["webhook-signature", "webhook-id", "webhook-timestamp"]);
    let key = headers(&["authorization"]);
    let configured = [
        ConfiguredAuth {
            name: "key",
            cred_headers: &key,
        },
        ConfiguredAuth {
            name: "twilio",
            cred_headers: &twilio,
        },
        ConfiguredAuth {
            name: "standard-webhooks",
            cred_headers: &standard,
        },
    ];
    // E01: D_ROUTE_CRED_HEADER retires; a header the route states chooses no instance.
    assert_eq!(
        effective_chain(twilio_route(None), &configured, &["key"]),
        Ok(vec!["key"]),
        "unbound, the twilio route runs the data chain"
    );
    assert_eq!(
        effective_chain(twilio_route(None), &configured, &[]),
        Ok(Vec::<&str>::new()),
        "the header reader is never chosen by the header alone"
    );
    let realtime = RouteAuth {
        plane: "streams",
        id: "realtime",
        cred_header: None,
        auth_instances: None,
    };
    assert_eq!(
        effective_chain(realtime, &configured, &["key"]),
        Ok(vec!["key"]),
        "(c) a data-chain route runs the data chain only; the twilio verifier never reaches it"
    );
}

#[test]
fn auth_instances_wins_and_names_only_configured_instances() {
    let twilio = headers(&["x-twilio-signature"]);
    let key = headers(&["authorization"]);
    let configured = [
        ConfiguredAuth {
            name: "key",
            cred_headers: &key,
        },
        ConfiguredAuth {
            name: "twilio",
            cred_headers: &twilio,
        },
    ];
    let listed = headers(&["twilio"]);
    assert_eq!(
        effective_chain(twilio_route(Some(listed.as_slice())), &configured, &["key"]),
        Ok(vec!["twilio"])
    );
    let ordered = headers(&["twilio", "key"]);
    assert_eq!(
        effective_chain(twilio_route(Some(ordered.as_slice())), &configured, &[]),
        Ok(vec!["twilio", "key"]),
        "run in the listed order"
    );
    let unknown = headers(&["twilio", "nobody"]);
    assert_eq!(
        effective_chain(twilio_route(Some(unknown.as_slice())), &configured, &[]),
        Err(
            "routes.twilio.auth_instances names 'nobody', which is not a configured auth instance"
                .to_owned()
        )
    );
}

#[test]
fn a_route_header_no_instance_reads_is_no_config_fault() {
    let key = headers(&["authorization"]);
    let configured = [ConfiguredAuth {
        name: "key",
        cred_headers: &key,
    }];
    assert_eq!(
        effective_chain(twilio_route(None), &configured, &["key"]),
        Ok(vec!["key"]),
        "a header no instance reads refuses nothing: the route runs the data chain"
    );
}

#[test]
#[ignore = "owner: W2-SW-PLANE (#217) images; re-checked 2026-11-20 (NO-SKIP-AUTH): the route-scoped chain now runs on the native data path (busbar-kernel auth/native_chain.rs), and (c), (d), (e) run above; (a), (b), (f), (g) boot a plane declaring D_ROUTE_CRED_HEADER and an auth instance on that header, which are the plane-streaming and auth-webhook-signature images (plugin repos, not in this tree)"]
fn route_credential_header_core_arms() {
    todo!("owner: W2-SW-PLANE (C-ROUTE-CRED-HEADER image arms)")
}
