// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for operator-written private-reach endpoint authorization and settle guards.

use super::operator_hosts::{
    audit_due, judge_operator_hosts, settled_unwritten_host, AUDIT_WINDOW,
};
use super::*;
use busbar_plugin_sdk::need::need_flag::TLS_REQUIRED;
use busbar_plugin_sdk::records::{
    endpoint_purpose, EndpointPathRec, MaskRec, Records, Reply, Writer,
};
use busbar_ports::codec::endpoint_paths::{EndpointPath, Purpose};

const NAME: &str = "secret.corp";
const MODULE: &str = "acme";

fn ep(op: u32, class: u32, dest: &str) -> DeclaredEndpoint {
    DeclaredEndpoint {
        op,
        flags: TLS_REQUIRED | (class << 16),
        dest: dest.into(),
    }
}

fn tcp(class: u32, dest: &str) -> DeclaredEndpoint {
    ep(op::OPEN, class, dest)
}

fn path(purpose: Purpose, pointer: &str) -> EndpointPath {
    EndpointPath {
        purpose,
        pointer: pointer.into(),
        tokens: pointer
            .strip_prefix('/')
            .expect("a test pointer")
            .split('/')
            .map(Into::into)
            .collect(),
    }
}

fn fetch(pointers: &[&str]) -> Vec<EndpointPath> {
    pointers.iter().map(|p| path(Purpose::Fetch, p)).collect()
}

fn judge(config: &str, declared: &[DeclaredEndpoint]) -> Result<(), OpenError> {
    let paths = fetch(&[
        "/host",
        "/addr",
        "/url",
        "/dsn",
        "/address",
        "/connection/host",
    ]);
    judge_operator_hosts(NAME, MODULE, config.as_bytes(), &paths, &[], declared)
}

fn judge_at(
    config: &str,
    paths: &[EndpointPath],
    secret: &[&str],
    declared: &[DeclaredEndpoint],
) -> Result<(), OpenError> {
    judge_operator_hosts(NAME, MODULE, config.as_bytes(), paths, secret, declared)
}

fn refusal_text(r: Result<(), OpenError>, host: &str) -> String {
    match r {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, refused::R_CONFIG, "{text}");
            assert!(
                text.starts_with("BUSBAR-3164: secret.corp (module acme) declares"),
                "{text}"
            );
            assert!(
                !text.contains(host),
                "the refusal must not name the host: {text}"
            );
            text
        }
        Err(_) => panic!("refused, but not as CONFIG"),
        Ok(()) => panic!("admitted"),
    }
}

#[test]
fn a_value_outside_a_declared_endpoint_path_grants_nothing() {
    let paths = fetch(&["/url"]);
    refusal_text(
        judge_at(
            r#"{"url":"https://api.example:443","dialect":"mysql:3306"}"#,
            &paths,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "mysql:3306")],
        ),
        "mysql",
    );
    refusal_text(
        judge_at(
            r#"{"alert_email":"ops@corp.example","note":"corp.example:25"}"#,
            &paths,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "corp.example:25")],
        ),
        "corp.example",
    );
    assert!(judge_at(
        r#"{"url":"corp.example:25"}"#,
        &paths,
        &[],
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "corp.example:25")],
    )
    .is_ok());
    refusal_text(
        judge_at(
            r#"{"url":"db.internal:5432"}"#,
            &[],
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
        ),
        "db.internal",
    );
}

#[test]
fn a_browser_redirect_position_grants_no_reach() {
    let paths = [path(Purpose::BrowserRedirect, "/authorize_base")];
    refusal_text(
        judge_at(
            r#"{"authorize_base":"https://idp.internal:443"}"#,
            &paths,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "idp.internal:443")],
        ),
        "idp.internal",
    );
}

#[test]
fn a_wildcard_position_names_every_member_and_element() {
    let paths = fetch(&["/nodes/*/addr", "/pools/*"]);
    let declared = [
        tcp(egress::OPERATOR_INFRASTRUCTURE, "a.internal:6379"),
        tcp(egress::OPERATOR_INFRASTRUCTURE, "b.internal:6379"),
        tcp(egress::OPERATOR_INFRASTRUCTURE, "c.internal:6379"),
    ];
    assert!(judge_at(
        r#"{"nodes":[{"addr":"a.internal:6379"},{"addr":"b.internal:6379"}],"pools":{"x":"c.internal:6379"}}"#,
        &paths,
        &[],
        &declared,
    )
    .is_ok());
    refusal_text(
        judge_at(
            r#"{"nodes":[{"addr":{"x":"a.internal:6379"}}],"pools":{"x":"b.internal:6379","y":"c.internal:6379"}}"#,
            &paths,
            &[],
            &declared,
        ),
        "a.internal",
    );
}

#[test]
fn an_operator_endpoint_whose_host_the_settings_do_not_name_is_refused() {
    let text = refusal_text(
        judge(
            r#"{"host":"db.internal:5432"}"#,
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.9:5432")],
        ),
        "10.0.0.9",
    );
    assert!(
        text.contains("endpoint setting"),
        "the text names the rule: {text}"
    );
    assert!(
        text.contains("https://getbusbar.com/docs/1.6/errors/BUSBAR-3164"),
        "{text}"
    );
}

#[test]
fn a_loopback_class_endpoint_is_held_to_the_same_rule() {
    refusal_text(
        judge(
            r#"{"host":"db.internal:5432"}"#,
            &[tcp(egress::LOOPBACK_ALLOWED, "127.0.0.1:6379")],
        ),
        "127.0.0.1",
    );
}

#[test]
fn host_and_port_as_written_are_admitted() {
    assert!(judge(
        r#"{"addr":"db.internal:5432"}"#,
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
    )
    .is_ok());
    assert!(judge(
        r#"{"connection":{"host":"10.0.0.9:5432"}}"#,
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.9:5432")],
    )
    .is_ok());
}

#[test]
fn a_declared_endpoint_setting_without_a_port_is_refused_with_the_remedy() {
    for (written, host) in [
        (r#"{"host":"mysql"}"#, "mysql"),
        (r#"{"host":"db.internal"}"#, "db.internal"),
        (r#"{"host":"10.0.0.9"}"#, "10.0.0.9"),
        (r#"{"host":"[fd00::9]"}"#, "fd00"),
        (r#"{"address":"acme://db.internal"}"#, "db.internal"),
    ] {
        let text = refusal_text(
            judge(
                written,
                &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
            ),
            host,
        );
        assert!(text.contains("without a port"), "{written}: {text}");
        assert!(text.contains("host:port"), "{written}: the remedy: {text}");
    }
    assert!(judge(
        r#"{"host":"db.internal"}"#,
        &[tcp(egress::DEFAULT, "db.internal:5432")]
    )
    .is_ok());
}

#[test]
fn a_port_the_settings_state_must_match() {
    refusal_text(
        judge(
            r#"{"addr":"db.internal:5432"}"#,
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5433")],
        ),
        "db.internal",
    );
}

#[test]
fn a_plain_value_at_a_secret_position_does_not_count() {
    refusal_text(
        judge_at(
            r#"{"url":"db.internal:5432"}"#,
            &fetch(&["/url"]),
            &["/url"],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
        ),
        "db.internal",
    );
    refusal_text(
        judge(
            r#"{"url":{"env":"db.internal:5432"}}"#,
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
        ),
        "db.internal",
    );
}

#[test]
fn a_url_setting_counts_by_its_host_and_its_stated_or_default_port() {
    let declared = [tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")];
    assert!(judge(
        r#"{"dsn":"postgres://user@DB.Internal:5432/app"}"#,
        &declared
    )
    .is_ok());
    refusal_text(
        judge(r#"{"dsn":"postgres://db.internal/app"}"#, &declared),
        "db.internal",
    );
    refusal_text(
        judge(r#"{"dsn":"postgres://db.internal:6543/app"}"#, &declared),
        "db.internal",
    );
    let fetch_ep = [ep(
        op::FETCH,
        egress::OPERATOR_INFRASTRUCTURE,
        "https://vault.internal/v1/secret",
    )];
    assert!(judge(r#"{"address":"https://vault.internal"}"#, &fetch_ep).is_ok());
    assert!(judge(r#"{"address":"https://vault.internal:443/"}"#, &fetch_ep).is_ok());
    refusal_text(
        judge(r#"{"address":"https://vault.internal:8200"}"#, &fetch_ep),
        "vault.internal",
    );
    refusal_text(
        judge(
            r#"{"address":"https://vault.internal"}"#,
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "vault.internal:22")],
        ),
        "vault.internal",
    );
}

#[test]
fn only_the_four_web_schemes_state_a_default_port() {
    for (scheme, port) in [("http", 80), ("https", 443), ("ws", 80), ("wss", 443)] {
        let declared = [tcp(
            egress::OPERATOR_INFRASTRUCTURE,
            &format!("db.internal:{port}"),
        )];
        let config = format!(r#"{{"url":"{scheme}://db.internal/x"}}"#);
        assert!(
            judge(&config, &declared).is_ok(),
            "{scheme}:// with no port states {port}"
        );
        let upper = format!(
            r#"{{"url":"{}://db.internal/x"}}"#,
            scheme.to_ascii_uppercase()
        );
        assert!(judge(&upper, &declared).is_ok(), "{upper}");
    }
    for (scheme, port) in [
        ("postgres", 5432),
        ("postgresql", 5432),
        ("mysql", 3306),
        ("mariadb", 3306),
        ("redis", 6379),
        ("rediss", 6379),
        ("valkey", 6379),
        ("valkeys", 6379),
        ("mongodb", 27017),
        ("amqp", 5672),
        ("amqps", 5671),
        ("nats", 4222),
        ("ldap", 389),
        ("ldaps", 636),
    ] {
        let declared = [tcp(
            egress::OPERATOR_INFRASTRUCTURE,
            &format!("db.internal:{port}"),
        )];
        let config = format!(r#"{{"url":"{scheme}://db.internal/x"}}"#);
        let judged = judge(&config, &declared);
        assert!(
            judged.is_err(),
            "{scheme}:// with no port states no port, not {port}"
        );
        let text = refusal_text(judged, "db.internal");
        assert!(text.contains("without a port"), "{scheme}: {text}");
        assert!(
            text.contains("state the port"),
            "{scheme}: the remedy: {text}"
        );
        let stated = format!(r#"{{"url":"{scheme}://db.internal:{port}/x"}}"#);
        assert!(judge(&stated, &declared).is_ok(), "{stated}");
    }
}

#[test]
fn dns_names_match_case_insensitively_and_ip_literals_exactly() {
    assert!(judge(
        r#"{"host":"DB.INTERNAL.:5432"}"#,
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
    )
    .is_ok());
    refusal_text(
        judge(
            r#"{"host":"10.0.0.90:5432"}"#,
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.9:5432")],
        ),
        "10.0.0.9:",
    );
    refusal_text(
        judge(
            r#"{"host":"db.internal.example:5432"}"#,
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
        ),
        "db.internal:",
    );
}

#[test]
fn ipv6_bracket_forms_are_normalised() {
    let declared = [tcp(egress::OPERATOR_INFRASTRUCTURE, "[fd00::9]:5432")];
    for written in [
        r#"{"host":"[FD00:0::9]:5432"}"#,
        r#"{"url":"https://[fd00::9]:5432/x"}"#,
    ] {
        assert!(judge(written, &declared).is_ok(), "{written}");
    }
    refusal_text(judge(r#"{"host":"[fd00::9]:5433"}"#, &declared), "fd00");
}

#[test]
fn every_private_reach_endpoint_must_be_named() {
    refusal_text(
        judge(
            r#"{"host":"db.internal:5432"}"#,
            &[
                tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432"),
                tcp(egress::OPERATOR_INFRASTRUCTURE, "replica.internal:5432"),
            ],
        ),
        "replica",
    );
}

#[test]
fn other_classes_and_unix_sockets_are_not_judged_here() {
    for class in [egress::DEFAULT, egress::PROVIDER, egress::OPEN_WEB] {
        assert!(judge("{}", &[tcp(class, "10.0.0.9:5432")]).is_ok());
    }
    assert!(judge(
        "{}",
        &[DeclaredEndpoint {
            op: op::OPEN,
            flags: egress::OPERATOR_INFRASTRUCTURE << 16,
            dest: "unix:/run/db.sock".into(),
        }],
    )
    .is_ok());
}

#[test]
fn a_number_is_not_a_host() {
    refusal_text(
        judge(
            r#"{"host":5432,"addr":10}"#,
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.9:5432")],
        ),
        "10.0.0.9",
    );
}

#[test]
fn a_trailing_dot_is_stripped_once_on_both_sides() {
    let declared = [tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal..:5432")];
    refusal_text(
        judge(r#"{"addr":"db.internal:5432"}"#, &declared),
        "db.internal",
    );
    assert!(judge(r#"{"addr":"db.internal..:5432"}"#, &declared).is_ok());
}

#[test]
fn a_private_reach_refusal_is_audited_once_per_instance_per_window() {
    let mut audited = Vec::new();
    let t0 = std::time::Instant::now();
    assert!(audit_due(&mut audited, "store.a", t0));
    assert!(!audit_due(&mut audited, "store.a", t0 + AUDIT_WINDOW / 2));
    assert!(audit_due(&mut audited, "store.b", t0 + AUDIT_WINDOW / 2));
    assert!(audit_due(&mut audited, "store.a", t0 + AUDIT_WINDOW));
}

#[test]
fn a_settled_bag_may_not_name_a_host_the_operator_never_wrote_at_an_endpoint_position() {
    let paths = fetch(&["/url", "/host", "/nodes/*"]);
    let unwritten = |operator: &str, settled: &str| {
        let operator = SecureJson::parse(operator.as_bytes()).ok();
        let settled = SecureJson::parse_settled(settled.as_bytes()).expect("a settled bag");
        settled_unwritten_host(operator.as_ref(), &settled, &paths, &[])
    };
    for settled in [
        r#"{"host":"db.internal:5432"}"#,
        r#"{"url":"postgres://db.internal:5432/x"}"#,
        r#"{"nodes":["db.internal:5432"]}"#,
        r#"{"dialect":"10.0.0.9:22"}"#,
    ] {
        assert_eq!(
            unwritten(r#"{"host":"db.internal:5432"}"#, settled),
            None,
            "{settled}"
        );
    }
    assert_eq!(
        unwritten(
            r#"{"host":"db.internal","port":5432}"#,
            r#"{"url":"postgres://db.internal:5432"}"#
        )
        .as_deref(),
        Some("/url")
    );
    assert_eq!(
        unwritten(
            r#"{"url":"https://db.internal"}"#,
            r#"{"url":"db.internal:22"}"#
        )
        .as_deref(),
        Some("/url")
    );
    assert_eq!(
        unwritten(
            r#"{"host":"db.internal:5432"}"#,
            r#"{"url":"https://cache.internal"}"#
        )
        .as_deref(),
        Some("/url")
    );
    assert_eq!(
        unwritten(
            r#"{"note":"10.0.0.9:6379"}"#,
            r#"{"nodes":[5,"10.0.0.9:6379"]}"#
        )
        .as_deref(),
        Some("/nodes/1"),
        "an authority the operator wrote outside an endpoint position does not count"
    );
    assert_eq!(
        unwritten("not json", r#"{"url":"db.internal:5432"}"#).as_deref(),
        Some("/url")
    );
}

fn decode(
    items: &[(u32, u32, &str)],
    trust: Option<&str>,
) -> Result<Described, crate::refusal::Refusal> {
    let mut frame = Reply::new();
    frame
        .put_pod(
            tag::D_METHODS,
            &MaskRec {
                mask: busbar_plugin_sdk::kinds::store::store::REQUIRED,
            },
        )
        .unwrap();
    if let Some(trust) = trust {
        frame.put_text(tag::D_TRUST_PATH, trust).unwrap();
    }
    for (purpose, r, pointer) in items {
        frame
            .put_pod_tail(
                tag::D_ENDPOINT_PATH,
                &EndpointPathRec {
                    purpose: *purpose,
                    _r: *r,
                },
                pointer.as_bytes(),
            )
            .unwrap();
    }
    crate::chains::decode_described(KindCode::Store, Records::new(frame.as_bytes()))
}

#[test]
fn the_endpoint_path_item_is_judged_at_admission() {
    let (f, b) = (endpoint_purpose::FETCH, endpoint_purpose::BROWSER_REDIRECT);
    let good = decode(
        &[
            (f, 0, "/url"),
            (b, 0, "/authorize_base"),
            (f, 0, "/nodes/*/a~1b"),
        ],
        None,
    )
    .expect("a good declaration admits");
    let paths = good.endpoint_paths();
    assert_eq!(paths.len(), 3);
    assert_eq!(
        (paths[0].purpose, &*paths[0].pointer),
        (Purpose::Fetch, "/url")
    );
    assert_eq!(paths[1].purpose, Purpose::BrowserRedirect);
    assert_eq!(paths[1].purpose.word(), "browser-redirect");
    assert_eq!(&*paths[2].tokens[2], "a/b");
    for bad in [
        &[(3, 0, "/url")][..],
        &[(f, 1, "/url")],
        &[(f, 0, "")],
        &[(f, 0, "url")],
        &[(f, 0, "/a~2")],
        &[(f, 0, "/url"), (b, 0, "/url")],
    ] {
        assert!(decode(bad, None).is_err(), "{bad:?}");
    }
    let seventeen: Vec<String> = (0..17).map(|i| format!("/u{i}")).collect();
    let many: Vec<(u32, u32, &str)> = seventeen.iter().map(|p| (f, 0, p.as_str())).collect();
    assert!(decode(&many[..16], None).is_ok());
    assert!(decode(&many, None).is_err(), "at most 16");
    assert!(
        decode(&[(f, 0, "/tls/ca")], Some("/tls/*")).is_err(),
        "never a trust position"
    );
}

#[test]
fn an_endpoint_path_has_a_literal_head_one_wildcard_at_most_and_never_overlaps_another() {
    let (f, b) = (endpoint_purpose::FETCH, endpoint_purpose::BROWSER_REDIRECT);
    let long_ok = format!("/{}", "a".repeat(255));
    let long_bad = format!("/{}", "a".repeat(256));
    for good in [
        &[(f, 0, "/a/b/c/d/e/f/g/h")][..],
        &[(f, 0, long_ok.as_str())],
        &[(f, 0, "/nodes/*/url"), (f, 0, "/replicas/*/url")],
        &[(f, 0, "/url"), (b, 0, "/authorize_base")],
    ] {
        assert!(decode(good, None).is_ok(), "{good:?}");
    }
    for bad in [
        &[(f, 0, "/*")][..],
        &[(f, 0, "/*/url")],
        &[(f, 0, "/nodes/*/*")],
        &[(f, 0, "/a/b/c/d/e/f/g/h/i")],
        &[(f, 0, long_bad.as_str())],
        &[(f, 0, "/nodes/*"), (f, 0, "/nodes/primary")],
        &[(f, 0, "/nodes/a/url"), (b, 0, "/nodes/*/url")],
        &[(f, 0, "/conn"), (f, 0, "/conn/url")],
        &[(f, 0, "/conn/url"), (b, 0, "/conn")],
    ] {
        assert!(decode(bad, None).is_err(), "{bad:?}");
    }
}

fn decode_plane(
    public_url: &str,
    items: &[(u32, &str)],
) -> Result<Described, crate::refusal::Refusal> {
    let mut frame = Reply::new();
    frame
        .put_pod(
            tag::D_METHODS,
            &MaskRec {
                mask: busbar_plugin_sdk::kinds::plane::plane::REQUIRED,
            },
        )
        .unwrap();
    frame
        .put_text(busbar_plugin_sdk::plane::tag::D_PUBLIC_URL_PATH, public_url)
        .unwrap();
    for (purpose, pointer) in items {
        frame
            .put_pod_tail(
                tag::D_ENDPOINT_PATH,
                &EndpointPathRec {
                    purpose: *purpose,
                    _r: 0,
                },
                pointer.as_bytes(),
            )
            .unwrap();
    }
    crate::chains::decode_described(KindCode::Plane, Records::new(frame.as_bytes()))
}

#[test]
fn an_endpoint_path_overlapping_the_planes_public_url_path_is_refused_at_admission() {
    let (f, b) = (endpoint_purpose::FETCH, endpoint_purpose::BROWSER_REDIRECT);
    for (public_url, items) in [
        ("/public_url", &[(f, "/public_url")][..]),
        ("/public_url", &[(f, "/url"), (b, "/public_url")]),
        ("/endpoint/base", &[(f, "/endpoint")]),
        ("/endpoint", &[(f, "/endpoint/base/host")]),
        ("/agents/gateway", &[(f, "/agents/*")]),
    ] {
        assert!(
            decode_plane(public_url, items).is_err(),
            "{public_url} {items:?}"
        );
    }
    for (public_url, items) in [
        ("/public_url", &[(f, "/url")][..]),
        (
            "/public_url",
            &[(f, "/public_urls/*"), (b, "/authorize_base")],
        ),
        ("/endpoint/base", &[(f, "/endpoint/host")]),
    ] {
        assert!(
            decode_plane(public_url, items).is_ok(),
            "{public_url} {items:?}"
        );
    }
}

fn decode_plane_core(
    core: &[(u16, &[u8])],
    items: &[(u32, &str)],
) -> Result<Described, crate::refusal::Refusal> {
    let mut frame = Reply::new();
    frame
        .put_pod(
            tag::D_METHODS,
            &MaskRec {
                mask: busbar_plugin_sdk::kinds::plane::plane::REQUIRED,
            },
        )
        .unwrap();
    for (core_tag, pointer) in core {
        frame.put(*core_tag, pointer).unwrap();
    }
    for (purpose, pointer) in items {
        frame
            .put_pod_tail(
                tag::D_ENDPOINT_PATH,
                &EndpointPathRec {
                    purpose: *purpose,
                    _r: 0,
                },
                pointer.as_bytes(),
            )
            .unwrap();
    }
    crate::chains::decode_described(KindCode::Plane, Records::new(frame.as_bytes()))
}

#[test]
fn an_endpoint_path_overlapping_any_core_written_position_is_refused_and_an_unreadable_core_pointer_too(
) {
    use busbar_plugin_sdk::plane::tag::{
        D_CALLER_UPSTREAMS_PATH, D_PUBLIC_URL_PATH, D_ROUTE_AUTH_PATH,
    };
    let (f, b) = (endpoint_purpose::FETCH, endpoint_purpose::BROWSER_REDIRECT);
    let three: &[(u16, &[u8])] = &[
        (D_PUBLIC_URL_PATH, b"/public_url"),
        (D_CALLER_UPSTREAMS_PATH, b"/callers"),
        (D_ROUTE_AUTH_PATH, b"/route_auth"),
    ];
    for items in [
        &[(f, "/public_url")][..],
        &[(f, "/callers")],
        &[(f, "/callers/*/url")],
        &[(f, "/callers/a/token_url")],
        &[(b, "/route_auth")],
        &[(f, "/route_auth/7")],
        &[(f, "/url"), (b, "/route_auth/*/challenge")],
    ] {
        assert!(decode_plane_core(three, items).is_err(), "{items:?}");
    }
    for (core_tag, pointer, items) in [
        (D_CALLER_UPSTREAMS_PATH, "/agents", &[(f, "/agents/*")][..]),
        (D_ROUTE_AUTH_PATH, "/auth/routes", &[(b, "/auth")]),
    ] {
        assert!(
            decode_plane_core(&[(core_tag, pointer.as_bytes())], items).is_err(),
            "{pointer} {items:?}"
        );
    }
    for items in [
        &[(f, "/url")][..],
        &[(f, "/public_urls/*"), (b, "/authorize_base")],
        &[(f, "/caller"), (b, "/routes/*/url")],
    ] {
        assert!(decode_plane_core(three, items).is_ok(), "{items:?}");
    }
    for core_tag in [
        D_PUBLIC_URL_PATH,
        D_CALLER_UPSTREAMS_PATH,
        D_ROUTE_AUTH_PATH,
    ] {
        for unreadable in [&b"public_url"[..], b"", b"/a~2b", b"/\xff"] {
            assert!(
                decode_plane_core(&[(core_tag, unreadable)], &[(f, "/url")]).is_err(),
                "{core_tag:#06x} {unreadable:?}: an unreadable core pointer is refused, not dropped"
            );
        }
    }
}

fn decode_core(
    kind: KindCode,
    core: &[(u16, &[u8])],
    items: &[(u32, &str)],
) -> Result<Described, crate::refusal::Refusal> {
    let mask = match kind {
        KindCode::Export => {
            busbar_plugin_sdk::kinds::export::export::REQUIRED
                | busbar_plugin_sdk::kinds::export::export::M_RENDER
        }
        _ => busbar_plugin_sdk::kinds::plane::plane::REQUIRED,
    };
    let mut frame = Reply::new();
    frame.put_pod(tag::D_METHODS, &MaskRec { mask }).unwrap();
    for (core_tag, pointer) in core {
        frame.put(*core_tag, pointer).unwrap();
    }
    for (purpose, pointer) in items {
        frame
            .put_pod_tail(
                tag::D_ENDPOINT_PATH,
                &EndpointPathRec {
                    purpose: *purpose,
                    _r: 0,
                },
                pointer.as_bytes(),
            )
            .unwrap();
    }
    crate::chains::decode_described(kind, Records::new(frame.as_bytes()))
}

#[test]
fn admission_overlap_walks_every_core_written_position_and_the_caller_upstreams() {
    let (f, b) = (endpoint_purpose::FETCH, endpoint_purpose::BROWSER_REDIRECT);
    let mut positions: Vec<(KindCode, u16)> = CORE_WRITTEN
        .iter()
        .map(|(kind, core_tag, ..)| (*kind, *core_tag))
        .collect();
    positions.push((
        KindCode::Plane,
        busbar_plugin_sdk::plane::tag::D_CALLER_UPSTREAMS_PATH,
    ));
    assert!(positions.contains(&(
        KindCode::Export,
        busbar_plugin_sdk::export::tag::D_SCOPES_PATH
    )));
    for (kind, core_tag) in positions {
        let at: &[(u16, &[u8])] = &[(core_tag, b"/core")];
        for items in [
            &[(f, "/core")][..],
            &[(b, "/core/0/path")],
            &[(f, "/core/*/path")],
            &[(f, "/url"), (f, "/core/scope")],
        ] {
            assert!(
                decode_core(kind, at, items).is_err(),
                "{kind:?} {core_tag:#06x} {items:?}: an endpoint path overlapping a core-written position is refused"
            );
        }
        assert!(
            decode_core(kind, at, &[(f, "/url"), (b, "/cores/*")]).is_ok(),
            "{kind:?} {core_tag:#06x}: an endpoint path apart from the core-written position is admitted"
        );
        for unreadable in [&b"core"[..], b"", b"/a~2b", b"/\xff"] {
            assert!(
                decode_core(kind, &[(core_tag, unreadable)], &[(f, "/url")]).is_err(),
                "{kind:?} {core_tag:#06x} {unreadable:?}: an unreadable core pointer is refused, not dropped"
            );
        }
    }
}

#[test]
fn a_settled_bag_may_not_put_a_reference_at_a_fetch_position_the_operator_did_not() {
    let paths = fetch(&["/url", "/addr"]);
    let unwritten = |operator: &str, settled: &str| {
        let operator = SecureJson::parse(operator.as_bytes()).ok();
        let settled = SecureJson::parse_settled(settled.as_bytes()).expect("a settled bag");
        settled_unwritten_host(operator.as_ref(), &settled, &paths, &[])
    };
    assert_eq!(
        unwritten(
            r#"{"url":"https://db.internal:5432"}"#,
            r#"{"url":{"env":"OTHER_DB"}}"#
        )
        .as_deref(),
        Some("/url"),
        "a reference the operator never wrote"
    );
    assert_eq!(
        unwritten(r#"{"url":{"env":"DB_URL"}}"#, r#"{"url":{"env":"OTHER"}}"#).as_deref(),
        Some("/url"),
        "a different reference at the operator's position"
    );
    assert_eq!(
        unwritten(
            r#"{"note":{"env":"DB_URL"}}"#,
            r#"{"addr":{"env":"DB_URL"}}"#
        )
        .as_deref(),
        Some("/addr"),
        "the operator's reference outside a fetch position does not count"
    );
    for (operator, settled) in [
        (r#"{"url":{"env":"DB_URL"}}"#, r#"{"url":{"env":"DB_URL"}}"#),
        (
            r#"{"url":{"env":"DB_URL"}}"#,
            r#"{"addr":{"env":"DB_URL"}}"#,
        ),
        (r#"{"url":"db.internal:5432"}"#, r#"{"note":{"env":"X"}}"#),
    ] {
        assert_eq!(
            unwritten(operator, settled),
            None,
            "{operator} -> {settled}"
        );
    }
}

#[test]
fn a_discovered_endpoint_reaches_a_private_address_only_at_an_authority_the_operator_wrote() {
    let paths = vec![
        path(Purpose::Fetch, "/issuer"),
        path(Purpose::Fetch, "/jwks_url"),
        path(Purpose::Fetch, "/token_endpoint"),
        path(Purpose::BrowserRedirect, "/authorization_endpoint"),
    ];
    let operator = r#"{"issuer":"https://idp.corp.internal","client_id":"busbar",
        "authorization_endpoint":"https://login.corp.internal/authorize"}"#;
    let discovered = |dest: &str| {
        judge_at(
            operator,
            &paths,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, dest)],
        )
    };
    assert!(discovered("idp.corp.internal:443").is_ok());
    refusal_text(discovered("idp.corp.internal:8443"), "idp.corp.internal");
    refusal_text(discovered("keys.corp.internal:443"), "keys.corp.internal");
    refusal_text(discovered("login.corp.internal:443"), "login.corp.internal");
    assert!(judge_at(
        r#"{"issuer":"https://idp.corp.internal","jwks_url":"https://keys.corp.internal:8443/jwks"}"#,
        &paths,
        &[],
        &[
            tcp(egress::OPERATOR_INFRASTRUCTURE, "idp.corp.internal:443"),
            tcp(egress::LOOPBACK_ALLOWED, "keys.corp.internal:8443"),
        ],
    )
    .is_ok());
}

fn introduced(operator: &str, settled: &str) -> Option<String> {
    let operator = SecureJson::parse(operator.as_bytes()).ok().unwrap();
    let settled = SecureJson::parse_settled(settled.as_bytes()).ok().unwrap();
    let paths = fetch(&["/url", "/other"]);
    settled_unwritten_host(Some(&operator), &settled, &paths, &[])
}

#[test]
fn a_plane_echoing_core_public_url_at_its_public_url_position_is_not_judged() {
    for echoed in ["https://busbar.example", "https://10.0.0.9:5432"] {
        assert_eq!(
            introduced(
                r#"{"plane/settings":{"keep":42}}"#,
                &format!(r#"{{"plane/settings":{{"keep":42}},"public_url":"{echoed}"}}"#),
            ),
            None,
            "the D_PUBLIC_URL_PATH position is no fetch position: it grants no reach and is not judged"
        );
    }
}

#[test]
fn an_echoed_public_url_left_in_a_settled_bag_is_judged_like_any_other_string() {
    assert_eq!(
        introduced(
            r#"{"plane/settings":{"keep":42}}"#,
            r#"{"plane/settings":{"keep":42},"other":"https://busbar.example"}"#,
        ),
        Some("/other".to_owned()),
        "no exception for core's public_url: settle restores it away before the judge"
    );
    assert_eq!(
        introduced(
            r#"{"plane/settings":{"keep":42}}"#,
            r#"{"plane/settings":{"keep":42}}"#,
        ),
        None,
        "the echo restored away adds no host"
    );
}

#[test]
fn a_settled_new_private_host_beside_the_echoed_public_url_is_still_refused() {
    assert_eq!(
        introduced(
            r#"{"plane/settings":{"keep":42}}"#,
            r#"{"public_url":"https://busbar.example","url":"https://10.0.0.9:5432"}"#,
        ),
        Some("/url".to_owned()),
    );
    assert_eq!(
        introduced(
            r#"{"plane/settings":{"keep":42}}"#,
            r#"{"url":"https://10.0.0.9:5432"}"#,
        ),
        Some("/url".to_owned()),
        "the echo restored away, the new host is still refused"
    );
    assert_eq!(
        introduced(r#"{}"#, r#"{"other":"https://busbar.example"}"#),
        Some("/other".to_owned()),
        "core's public_url at a declared fetch position is judged like any other value"
    );
}

#[test]
fn a_comma_host_list_names_each_listed_host_at_its_own_port() {
    let paths = fetch(&["/url"]);
    let both = [
        tcp(egress::OPERATOR_INFRASTRUCTURE, "a.internal:5432"),
        tcp(egress::OPERATOR_INFRASTRUCTURE, "b.internal:5433"),
    ];
    assert!(
        judge_at(
            r#"{"url":"postgres://u@a.internal:5432,b.internal:5433/d"}"#,
            &paths,
            &[],
            &both,
        )
        .is_ok(),
        "each listed host names its own endpoint"
    );
    assert!(
        judge_at(
            r#"{"url":"postgres://a:1,b:2/d"}"#,
            &paths,
            &[],
            &[
                tcp(egress::OPERATOR_INFRASTRUCTURE, "a:1"),
                tcp(egress::OPERATOR_INFRASTRUCTURE, "b:2"),
            ],
        )
        .is_ok(),
        "a:1 and b:2 are each named"
    );
    refusal_text(
        judge_at(
            r#"{"url":"postgres://u@a.internal:5432,b.internal:5433/d"}"#,
            &paths,
            &[],
            &[
                tcp(egress::OPERATOR_INFRASTRUCTURE, "a.internal:5432"),
                tcp(egress::OPERATOR_INFRASTRUCTURE, "b.internal:5433"),
                tcp(egress::OPERATOR_INFRASTRUCTURE, "c.internal:5434"),
            ],
        ),
        "c.internal",
    );
    let text = refusal_text(
        judge_at(
            r#"{"url":"postgres://u@a.internal:5432,b.internal/d"}"#,
            &paths,
            &[],
            &both,
        ),
        "b.internal",
    );
    assert!(text.contains("without a port"), "{text}");
    for written in [
        r#"{"url":"postgres://a.internal:5432,b.internal:99999/d"}"#,
        r#"{"url":"postgres://a.internal:5432,,b.internal:5433/d"}"#,
        r#"{"url":"postgres://a.internal:5432,b.internal:5433,/d"}"#,
    ] {
        refusal_text(judge_at(written, &paths, &[], &both), "a.internal");
    }
    assert!(judge_at(
        r#"{"url":"postgres://u,x:p@a.internal:5432/d"}"#,
        &paths,
        &[],
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "a.internal:5432")],
    )
    .is_ok());
}

#[test]
fn a_settled_host_list_may_not_add_a_host_the_operators_list_lacks() {
    let paths = fetch(&["/url", "/host"]);
    let unwritten = |operator: &str, settled: &str| {
        let operator = SecureJson::parse(operator.as_bytes()).ok();
        let settled = SecureJson::parse_settled(settled.as_bytes()).expect("a settled bag");
        settled_unwritten_host(operator.as_ref(), &settled, &paths, &[])
    };
    let operator = r#"{"url":"postgres://u@a.internal:5432,b.internal:5433/d"}"#;
    for settled in [
        operator,
        r#"{"url":"postgres://u@b.internal:5433,a.internal:5432/d"}"#,
        r#"{"host":"a.internal:5432"}"#,
    ] {
        assert_eq!(unwritten(operator, settled), None, "{settled}");
    }
    assert_eq!(
        unwritten(
            operator,
            r#"{"url":"postgres://u@a.internal:5432,b.internal:5433,c.internal:5434/d"}"#
        )
        .as_deref(),
        Some("/url"),
        "a host the operator's list lacks"
    );
    assert_eq!(
        unwritten(
            r#"{"url":"postgres://u@a.internal:5432/d"}"#,
            r#"{"url":"postgres://u@a.internal:5432,b.internal:5433/d"}"#
        )
        .as_deref(),
        Some("/url"),
        "a list may not grow out of one host"
    );
}
