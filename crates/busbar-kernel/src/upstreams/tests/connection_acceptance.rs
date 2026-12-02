// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PV-2 (DESIGN-REFINE PROVIDERS question 5, LOOPBACK-PLAINTEXT): `insecure_transport` is a core connection key of
//! a library entry (`providers.<name>`) and of an inline registration. The acceptance a dial is judged by is its
//! own connection's: it reaches that connection's route, never another connection's of the same plane, and a
//! connection that states none falls back to its plane section's. It is the operator's document's alone: a
//! catalog file stating it is refused, and the plane's bag never holds it.

use std::sync::Arc;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Map, Value};
use busbar_plugin_sdk::host_side::caller::{transport_verdict, Accept, Verdict};
use busbar_plugin_sdk::need::need_flag::{TLS_NONE, TLS_REQUIRED};

use crate::config::providers::{judge_catalog_file, Library, LibraryPlane, Referrer};
use crate::plane_driver::port_egress::SeatMemberSet;
use crate::plugin_config::TrustAnchor;
use crate::upstreams::declared_tests::{secure, SonicSplit as _};
use crate::upstreams::{Declared, Upstreams};

fn declared(
    instance: &str,
    authored: &Value,
    pointers: &[&str],
    anchor: &dyn Fn(&str) -> Result<Arc<TrustAnchor>, String>,
) -> Result<Declared, Vec<String>> {
    crate::upstreams::declared(instance, &secure(authored), pointers, anchor)
}

/// The loopback mock both connections of a plane dial over plain HTTP.
const MOCK: &str = "http://127.0.0.1:9";
/// The same mock over TLS.
const MOCK_TLS: &str = "https://127.0.0.1:9";

fn anchor(_: &str) -> Result<Arc<TrustAnchor>, String> {
    Err("fixture has no trust anchor".into())
}

fn object(value: &Value) -> Map {
    value.as_object().expect("a map").clone()
}

/// One plane `p` registering `a` -> `providers.open` and `b` -> `providers.shut`, read with the admitted planes.
fn library_plane(deployed: &Value, shipped: &Value) -> Result<Declared, Vec<String>> {
    let (deployed, shipped) = (object(deployed), object(shipped));
    let library = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let plane = LibraryPlane {
        block: "p",
        protocols: &["mock-wire"],
        schema: None,
    };
    let admitted = [plane];
    let referrer = Referrer {
        registration_default: None,
        plane,
        admitted: &admitted,
    };
    let config = json!({"servers": {
        "a": {"provider": "open"},
        "b": {"provider": "shut"},
    }});
    crate::upstreams::declared_with_library(
        "p",
        &secure(&config),
        &["/servers/*"],
        &library,
        Some(&referrer),
        &busbar_contract::secret_ref::Sugars::default(),
        &anchor,
    )
}

/// Two entries at the one mock; only `open` accepts `accept`.
fn two_entries(accept: &str, url: &str) -> Value {
    json!({
        "open": {"url": url, "insecure_transport": {"accept": accept, "reason": "local mock on loopback"}},
        "shut": {"url": url},
    })
}

/// The acceptance the route of registration `name` dials under, given the unit's (its plane section's).
fn route_accept(split: &Declared, name: &str, unit: Accept) -> Accept {
    let pool = SeatMemberSet::of("p", &split.definitions).expect("the seat's pool composes");
    let member = pool
        .members
        .iter()
        .find(|member| &*member.upstream == name)
        .expect("the registration is a walked member");
    pool.routes[&member.destination].accept.unwrap_or(unit)
}

#[test]
fn an_entrys_acceptance_reaches_its_own_dial() {
    let split = library_plane(&two_entries("plaintext", MOCK), &json!({}))
        .expect("an entry's own acceptance is a core connection key");
    let a = split.definitions.get("a").expect("registration a");
    let own = a
        .insecure_transport
        .as_ref()
        .expect("a carries its entry's acceptance");
    assert_eq!(own.accept, Accept(Accept::PLAINTEXT));
    assert_eq!(&*own.reason, "local mock on loopback");
    assert_eq!(a.accept_or(Accept::default()), Accept(Accept::PLAINTEXT));
    // The walked route carries it to the dial, where it judges the plaintext URL.
    let accept = route_accept(&split, "a", Accept::default());
    assert_eq!(transport_verdict(accept, TLS_NONE, MOCK), Verdict::Plain);
    // The plane never sees or states the acceptance.
    let visible = split.visible();
    let visible = &visible["servers"]["a"];
    assert!(visible.get("insecure_transport").is_none(), "{visible}");
}

#[test]
fn an_entrys_acceptance_does_not_reach_another_entrys_dial() {
    let split = library_plane(&two_entries("plaintext", MOCK), &json!({}))
        .expect("an entry's own acceptance is a core connection key");
    let b = split.definitions.get("b").expect("registration b");
    assert!(b.insecure_transport.is_none(), "b states no acceptance");
    // b falls back to its plane section's acceptance, here none: its dial to the same mock is refused.
    let accept = route_accept(&split, "b", Accept::default());
    assert_eq!(accept, Accept::default());
    assert_eq!(transport_verdict(accept, TLS_NONE, MOCK), Verdict::Refuse);
    // A plane section's acceptance still judges a connection that states none, exactly as before.
    let section = Accept(Accept::PLAINTEXT);
    assert_eq!(route_accept(&split, "b", section), section);
}

#[test]
fn an_inline_registrations_acceptance_reaches_its_own_dial() {
    let config = json!({"servers": {
        "mock": {"url": MOCK, "insecure_transport": {"accept": ["plaintext"], "reason": "inline loopback mock"}},
        "other": {"url": MOCK},
    }});
    let split = declared("p", &config, &["/servers/*"], &anchor)
        .expect("an inline registration's acceptance is a core connection key");
    let mock = split.definitions.get("mock").expect("registration mock");
    assert_eq!(
        mock.insecure_transport.as_ref().map(|own| own.accept),
        Some(Accept(Accept::PLAINTEXT))
    );
    assert_eq!(
        transport_verdict(
            route_accept(&split, "mock", Accept::default()),
            TLS_NONE,
            MOCK
        ),
        Verdict::Plain
    );
    assert_eq!(
        transport_verdict(
            route_accept(&split, "other", Accept::default()),
            TLS_NONE,
            MOCK
        ),
        Verdict::Refuse
    );
    // Core keeps it: out of the plane's copy, back in the document on reattach.
    let visible = split.visible();
    let visible = &visible["servers"]["mock"];
    assert!(visible.get("insecure_transport").is_none(), "{visible}");
    let back = split.reattach_json(&split.visible()).expect("reattach");
    assert!(back["servers"]["mock"].get("insecure_transport").is_some());

    // A malformed one is refused BUSBAR-3163 naming the registration's path and key.
    let bad = json!({"servers": {"mock": {"url": MOCK, "insecure_transport": {"accept": "everything", "reason": "x"}}}});
    let refused = declared("p", &bad, &["/servers/*"], &anchor)
        .err()
        .expect("refused");
    assert!(
        refused.iter().any(|e| e.starts_with("BUSBAR-3163: ")
            && e.contains("servers/mock.insecure_transport.accept")),
        "{refused:?}"
    );
}

#[test]
fn a_catalog_file_acceptance_is_refused() {
    // The catalog file reader refuses it, naming the file and the key, never the value.
    let catalog = object(
        &json!({"mock": {"base_url": MOCK, "insecure_transport": {"accept": "plaintext", "reason": "r"}}}),
    );
    let refused = judge_catalog_file("providers.yaml", &catalog).expect_err("refused");
    assert!(
        refused
            .iter()
            .any(|e| e.contains("providers.yaml") && e.contains("mock.insecure_transport")),
        "{refused:?}"
    );
    // And a shipped default's acceptance never rides the operator's entry: consent is the operator's document's.
    let shipped = json!({"open": {"url": MOCK, "insecure_transport": {"accept": "plaintext", "reason": "r"}}});
    let deployed = json!({"open": {"url": MOCK}, "shut": {"url": MOCK}});
    let refused = library_plane(&deployed, &shipped).err().expect("refused");
    assert!(
        refused
            .iter()
            .any(|e| e.contains("open.insecure_transport") && e.contains("config.yaml")),
        "{refused:?}"
    );
}

#[test]
fn unverified_tls_reaches_only_its_own_dial_likewise() {
    let split = library_plane(&two_entries("unverified_tls", MOCK_TLS), &json!({}))
        .expect("unverified_tls is an acceptance word");
    let a = route_accept(&split, "a", Accept::default());
    let b = route_accept(&split, "b", Accept::default());
    assert_eq!(a, Accept(Accept::UNVERIFIED_TLS));
    assert_eq!(
        transport_verdict(a, TLS_REQUIRED, MOCK_TLS),
        Verdict::WaiveVerify
    );
    assert_eq!(
        transport_verdict(b, TLS_REQUIRED, MOCK_TLS),
        Verdict::Verify
    );
    // unverified_tls grants no plaintext.
    assert_eq!(transport_verdict(a, TLS_NONE, MOCK), Verdict::Refuse);

    // A malformed entry acceptance is refused BUSBAR-3163 naming `providers.<name>.insecure_transport`.
    let bad = json!({
        "open": {"url": MOCK_TLS, "insecure_transport": {"accept": "unverified_tls"}},
        "shut": {"url": MOCK_TLS},
    });
    let refused = library_plane(&bad, &json!({})).err().expect("refused");
    assert!(
        refused
            .iter()
            .any(|e| e.starts_with("BUSBAR-3163: providers.open.insecure_transport.reason")),
        "{refused:?}"
    );
}
