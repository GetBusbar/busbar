// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{Binder, ConfigBinder};
use std::sync::Arc;
fn binder(_: &str) -> Binder {
    Binder::new(
        Arc::new(busbar_contract::secret_ref::Sugars::default()),
        Vec::new(),
    )
}
use busbar_plugin_sdk::need::{egress, need_flag, op};
use busbar_ports::binder::NetworkEndpoint;

fn endpoint(op: u32, tls: u32, class: u32, dest: &str) -> NetworkEndpoint {
    NetworkEndpoint::new(op, tls | (class << 16), dest).expect("valid endpoint")
}

#[test]
fn direct_network_authority_is_frozen_for_one_instance_and_operation() {
    let b = binder("unused");
    for id in [7, 8] {
        b.bind(id, b"{}", &[], &[], &[], &[]).unwrap();
    }
    let e = endpoint(
        op::OPEN,
        need_flag::TLS_REQUIRED,
        egress::OPERATOR_INFRASTRUCTURE,
        "DB.internal:5432",
    );
    assert!(
        b.admit_network(7, &e).is_none(),
        "binding alone grants no network authority"
    );
    b.freeze_network(7, std::slice::from_ref(&e)).unwrap();
    b.freeze_network(8, &[]).unwrap();
    let permit = b.admit_network(7, &e).expect("exact bound endpoint");
    assert!(
        b.bind(7, b"{}", &[], &[], &[], &[]).is_err(),
        "active identity cannot be rebound in place"
    );
    assert_eq!(
        (permit.instance, permit.registration, permit.class()),
        (7, 1, egress::OPERATOR_INFRASTRUCTURE)
    );
    assert_eq!(permit.endpoint.dest.as_ref(), "db.internal:5432");
    assert!(
        b.admit_network(8, &e).is_none(),
        "another instance cannot borrow the same host"
    );
    assert!(b.admit_network(99, &e).is_none(), "unknown instance");
    assert!(
        b.freeze_network(7, &[]).is_err(),
        "the active set is immutable"
    );
    for forged in [
        endpoint(
            op::OPEN,
            need_flag::TLS_NONE,
            egress::OPERATOR_INFRASTRUCTURE,
            "db.internal:5432",
        ),
        endpoint(
            op::OPEN,
            need_flag::TLS_REQUIRED,
            egress::LOOPBACK_ALLOWED,
            "db.internal:5432",
        ),
        endpoint(
            op::FETCH,
            need_flag::TLS_REQUIRED,
            egress::OPERATOR_INFRASTRUCTURE,
            "https://db.internal:5432/path",
        ),
        endpoint(
            op::OPEN,
            need_flag::TLS_REQUIRED,
            egress::OPERATOR_INFRASTRUCTURE,
            "other.internal:5432",
        ),
    ] {
        assert!(
            b.admit_network(7, &forged).is_none(),
            "no operation/TLS/class/origin expansion"
        );
    }
    b.unbind(7);
    assert!(
        !permit.lease.live(),
        "retirement reaches held operation authority"
    );
    assert!(b.admit_network(7, &e).is_none(), "retired generation");
}

#[test]
fn network_endpoint_canonicalization_preserves_origin_and_tls_boundaries() {
    assert_eq!(
        endpoint(
            op::OPEN,
            need_flag::TLS_REQUIRED,
            egress::OPERATOR_INFRASTRUCTURE,
            "bücher.example:443"
        )
        .dest
        .as_ref(),
        "xn--bcher-kva.example:443"
    );
    let a = endpoint(
        op::FETCH,
        need_flag::TLS_REQUIRED,
        egress::OPERATOR_INFRASTRUCTURE,
        "https://EXAMPLE.org/path?query",
    );
    let b = endpoint(
        op::FETCH,
        need_flag::TLS_REQUIRED,
        egress::OPERATOR_INFRASTRUCTURE,
        "https://example.org:443/other",
    );
    assert_eq!(a, b, "FETCH authority is an origin, not a URL path");
    let long_url = format!("https://example.org/{}", "a".repeat(4096));
    assert!(
        NetworkEndpoint::new(op::FETCH, need_flag::TLS_REQUIRED, &long_url).is_none(),
        "CHECK records remain bounded"
    );
    assert_eq!(
        NetworkEndpoint::from_intent(op::FETCH, need_flag::TLS_REQUIRED, &long_url)
            .unwrap()
            .dest
            .as_ref(),
        "https://example.org:443",
        "a live path does not broaden origin authority or acquire a new path-length rule"
    );
    assert_eq!(
        endpoint(
            op::OPEN,
            need_flag::TLS_REQUIRED,
            egress::OPERATOR_INFRASTRUCTURE,
            "[2001:db8::1]:5432"
        )
        .dest
        .as_ref(),
        "[2001:db8::1]:5432"
    );
    for (op, tls, dest) in [
        (op::OPEN, need_flag::TLS_REQUIRED, "db.internal"),
        (op::OPEN, need_flag::TLS_REQUIRED, "127.1:5432"),
        (op::OPEN, need_flag::TLS_REQUIRED, "db.internal:0"),
        (
            op::FETCH,
            need_flag::TLS_REQUIRED,
            "https://user@example.org/",
        ),
        (
            op::FETCH,
            need_flag::TLS_REQUIRED,
            "https://example.org/#fragment",
        ),
        (op::FETCH, need_flag::TLS_REQUIRED, "http://example.org/"),
        (op::FETCH, need_flag::TLS_INBAND, "https://example.org/"),
    ] {
        assert!(
            NetworkEndpoint::new(op, tls | (egress::OPERATOR_INFRASTRUCTURE << 16), dest).is_none(),
            "refuse {dest}"
        );
    }
}

#[test]
fn conflicting_endpoint_constraints_refuse_the_whole_candidate() {
    let b = binder("unused");
    b.bind(7, b"{}", &[], &[], &[], &[]).unwrap();
    let a = endpoint(
        op::OPEN,
        need_flag::TLS_REQUIRED,
        egress::OPERATOR_INFRASTRUCTURE,
        "db.internal:5432",
    );
    let mut other = a.clone();
    other.flags = need_flag::TLS_NONE | (egress::OPERATOR_INFRASTRUCTURE << 16);
    assert!(b.freeze_network(7, &[a.clone(), other]).is_err());
    assert!(
        b.admit_network(7, &a).is_none(),
        "failure publishes no partial grants"
    );
    b.freeze_network(7, &[a.clone(), a.clone()]).unwrap();
    assert_eq!(
        b.admit_network(7, &a).unwrap().registration,
        1,
        "identical duplicates collapse"
    );
}

/// PLUGIN-URL-CREDENTIAL (core side): the shared endpoint judgement refuses a destination holding userinfo, or an
/// '@' after its authority would end, for every operation and at every stage: a CHECK row, the frozen set, and a
/// live intent the binder is asked to admit against an endpoint the instance did declare. A `%40` is admitted.
#[test]
fn a_destination_with_userinfo_or_a_later_at_is_never_admitted() {
    let flags = need_flag::TLS_REQUIRED | (egress::OPERATOR_INFRASTRUCTURE << 16);
    for (op, dest) in [
        (op::FETCH, "https://u:p@vault.internal/v1/"),
        (op::FETCH, "https://tok/en@vault.example/v1/"),
        (op::FETCH, "https://tok.internal/en@vault.example/v1/"),
        (op::FETCH, "https://h?x@y"),
        (op::FETCH, "https://h.internal?x@y.internal"),
        (op::FETCH, "https://h#a@b"),
        (op::OPEN, "u:p@db.internal:5432"),
        (op::OPEN, "u@db.internal:5432"),
    ] {
        assert!(NetworkEndpoint::new(op, flags, dest).is_none(), "{dest}");
        assert!(
            NetworkEndpoint::from_intent(op, flags, dest).is_none(),
            "{dest}"
        );
        assert!(
            NetworkEndpoint::canonical_set(&[NetworkEndpoint {
                op,
                flags,
                dest: dest.into(),
            }])
            .is_none(),
            "{dest}"
        );
    }

    let b = binder("unused");
    b.bind(7, b"{}", &[], &[], &[], &[]).unwrap();
    b.freeze_network(
        7,
        &[endpoint(
            op::FETCH,
            need_flag::TLS_REQUIRED,
            egress::OPERATOR_INFRASTRUCTURE,
            "https://tok.internal/",
        )],
    )
    .unwrap();
    let live = |dest: &str| NetworkEndpoint {
        op: op::FETCH,
        flags,
        dest: dest.into(),
    };
    for dest in [
        "https://tok.internal/en@vault.example/v1/",
        "https://tok.internal?x@vault.example",
        "https://u:p@tok.internal/",
    ] {
        assert!(b.admit_network(7, &live(dest)).is_none(), "{dest}");
    }
    for dest in [
        "https://tok.internal/v1/",
        "https://tok.internal/en%40vault.example/v1/",
    ] {
        assert!(b.admit_network(7, &live(dest)).is_some(), "{dest}");
    }
}

// H-MCP-AUTHZ §3.10 `private_reach`: the entry grammar, the declared-at-check rule and the lift.

use busbar_ports::binder::ReachOrigin;

fn origin(written: &str) -> ReachOrigin {
    ReachOrigin::parse(written).unwrap_or_else(|why| panic!("{written}: {why}"))
}

/// RED (malformed entries refused): an entry is an exact origin, or the loopback any-port form; every
/// other shape is refused at config, and an `http` entry names loopback alone.
#[test]
fn private_reach_entries_are_exact_origins_or_the_loopback_any_port_form() {
    for (written, authority, secure) in [
        ("https://IdP.Internal", "idp.internal:443", true),
        ("https://idp.internal:8443", "idp.internal:8443", true),
        ("HTTPS://[fd00::5]:9000", "[fd00::5]:9000", true),
        ("http://localhost:8080", "localhost:8080", false),
        ("http://127.0.0.1", "127.0.0.1:80", false),
        ("http://[::1]:7000", "[::1]:7000", false),
    ] {
        let read = origin(written);
        assert_eq!(
            (&*read.authority, read.secure, read.any_port),
            (authority, secure, false),
            "{written}"
        );
    }
    for (written, host, secure) in [
        ("http://localhost:*", "localhost", false),
        ("https://127.0.0.1:*", "127.0.0.1", true),
        ("http://[::1]:*", "[::1]", false),
    ] {
        let read = origin(written);
        assert_eq!(
            (&*read.authority, read.secure, read.any_port),
            (host, secure, true),
            "{written}"
        );
        assert_eq!(read.to_string(), written.to_ascii_lowercase());
    }
    for refused in [
        "",
        "idp.internal",
        "ftp://idp.internal",
        "https://idp.internal/",
        "https://idp.internal/token",
        "https://idp.internal?x=1",
        "https://idp.internal#f",
        "https://user:pw@idp.internal",
        "https://*.internal",
        "https://idp.internal:*",
        "https://10.0.0.1:*",
        "https://10.0.0.0/8",
        "https://10.0.0.1-10.0.0.9",
        "https://0x7f.1",
        "https://idp internal",
        "http://idp.internal",
        "http://10.0.0.5:8080",
    ] {
        assert!(
            ReachOrigin::parse(refused).is_err(),
            "{refused:?} is refused"
        );
    }
}

/// RED (undeclared authority not lifted; entry not declared at check refused): a lift is set only after
/// the freeze and only to declared origins, and marks only a permit whose located authority and secure
/// flag equal an entry, judged as operator infrastructure; any other authority keeps its stated class.
#[test]
fn a_lift_names_only_declared_origins_and_marks_only_their_permits() {
    let b = binder("unused");
    for id in [7, 8] {
        b.bind(id, b"{}", &[], &[], &[], &[]).unwrap();
    }
    let declared = [
        endpoint(
            op::FETCH,
            need_flag::TLS_REQUIRED,
            egress::PROVIDER,
            "https://as.internal.test",
        ),
        endpoint(
            op::FETCH,
            need_flag::TLS_REQUIRED,
            egress::OPEN_WEB,
            "https://member.internal.test:8443",
        ),
    ];
    let reach = [
        origin("https://as.internal.test"),
        origin("https://member.internal.test:8443"),
    ];
    assert!(
        b.lift_network(7, &reach).is_err(),
        "no lift before the check is frozen"
    );
    b.freeze_network(7, &declared).unwrap();
    b.freeze_network(8, &declared).unwrap();
    assert!(
        b.lift_network(7, &[origin("https://other.internal.test")])
            .is_err(),
        "an entry the check does not declare is refused"
    );
    assert!(
        b.lift_network(7, &[origin("https://as.internal.test:444")])
            .is_err(),
        "another port is another origin"
    );
    b.lift_network(7, &reach).expect("declared origins lift");
    let live = |class: u32, tls: u32, url: &str| {
        NetworkEndpoint::from_intent(op::FETCH, tls | (class << 16), url).expect("a live FETCH")
    };
    let lifted = b
        .admit_network(
            7,
            &live(
                egress::PROVIDER,
                need_flag::TLS_REQUIRED,
                "https://as.internal.test/token",
            ),
        )
        .expect("admitted");
    assert!(lifted.lifted);
    assert_eq!(lifted.judged_class(), egress::OPERATOR_INFRASTRUCTURE);
    assert_eq!(
        lifted.class(),
        egress::PROVIDER,
        "the stated class is kept for every other use"
    );
    let web = b
        .admit_network(
            7,
            &live(
                egress::OPEN_WEB,
                need_flag::TLS_REQUIRED,
                "https://member.internal.test:8443/.well-known/x",
            ),
        )
        .expect("admitted");
    assert!(web.lifted, "any path on a declared authority");
    for (id, class, tls, url) in [
        (
            7,
            egress::PROVIDER,
            need_flag::TLS_REQUIRED,
            "https://as.internal.test:444/token",
        ),
        (
            7,
            egress::PROVIDER,
            need_flag::TLS_REQUIRED,
            "https://other.internal.test/token",
        ),
        (
            7,
            egress::PROVIDER,
            need_flag::TLS_NONE,
            "http://as.internal.test/token",
        ),
        (
            7,
            egress::OPEN_WEB,
            need_flag::TLS_REQUIRED,
            "https://member.internal.test/x",
        ),
        (
            8,
            egress::PROVIDER,
            need_flag::TLS_REQUIRED,
            "https://as.internal.test/token",
        ),
    ] {
        let permit = b
            .admit_network(id, &live(class, tls, url))
            .expect("admitted");
        assert!(!permit.lifted, "{id} {url}");
        assert_eq!(permit.judged_class(), class, "{id} {url}");
    }
    assert!(b.lift_network(7, &reach).is_err(), "a lift is set once");
}

/// RED (plaintext only to loopback; the any-port form needs a declared target on its host): an `http`
/// lift is judged loopback-allowed, and `http://<loopback>:*` is admitted only where the check declares a
/// target on that same host, then lifts that host at any port and nothing else.
#[test]
fn the_loopback_any_port_form_needs_a_declared_target_on_that_host() {
    let b = binder("unused");
    b.bind(7, b"{}", &[], &[], &[], &[]).unwrap();
    b.freeze_network(
        7,
        &[endpoint(
            op::FETCH,
            need_flag::TLS_NONE,
            egress::PROVIDER,
            "http://localhost:5555",
        )],
    )
    .unwrap();
    assert!(
        b.lift_network(7, &[origin("http://127.0.0.1:*")]).is_err(),
        "no declared 127.0.0.1 target"
    );
    assert!(
        b.lift_network(7, &[origin("https://localhost:*")]).is_err(),
        "the declared target is plaintext"
    );
    b.lift_network(7, &[origin("http://localhost:*")])
        .expect("declared host");
    let live = |tls: u32, url: &str| {
        NetworkEndpoint::from_intent(op::FETCH, tls | (egress::PROVIDER << 16), url)
            .expect("a live FETCH")
    };
    let any = b
        .admit_network(7, &live(need_flag::TLS_NONE, "http://localhost:6001/cb"))
        .expect("admitted");
    assert!(any.lifted, "any port on the declared loopback host");
    assert_eq!(
        any.judged_class(),
        egress::LOOPBACK_ALLOWED,
        "plaintext reaches loopback alone"
    );
    for url in ["https://localhost:6001/cb", "http://127.0.0.1:6001/cb"] {
        let tls = if url.starts_with("https") {
            need_flag::TLS_REQUIRED
        } else {
            need_flag::TLS_NONE
        };
        let permit = b.admit_network(7, &live(tls, url)).expect("admitted");
        assert!(!permit.lifted, "{url}");
    }
}
