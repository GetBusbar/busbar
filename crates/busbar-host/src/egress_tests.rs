// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for endpoint freezing, private-reach checks, and FETCH admission ([`crate::egress`]).

use busbar_plugin_sdk::need::{egress, need_flag, op};
use busbar_plugin_sdk::net::{IpAddr, ReachOrigin};
use busbar_plugin_sdk::records::{endpoint_purpose, tag, Reply, Writer as _};

use crate::egress::{
    admitted, admitted_with_consent, authority_of, host_of, judged, lifted, operator_reach,
    transported, Accept, Check, Endpoint, Host, Reach,
};

fn reach(written: &[&str]) -> Vec<ReachOrigin> {
    let parsed = written.iter().map(|entry| ReachOrigin::parse(entry));
    parsed.collect::<Result<_, _>>().expect("exact origins")
}

fn fetch(class: u32, dest: &str) -> Endpoint {
    let flags = need_flag::TLS_REQUIRED | (class << need_flag::EGRESS_SHIFT);
    Endpoint::of(op::FETCH, flags, dest).expect("a readable endpoint")
}

#[test]
fn a_fetch_endpoint_freezes_as_its_canonical_origin() {
    let e = fetch(
        egress::OPERATOR_INFRASTRUCTURE,
        "https://IdP.Internal/token?x=1",
    );
    assert_eq!(&*e.dest, "https://idp.internal:443");
    assert!(Endpoint::of(op::FETCH, need_flag::TLS_REQUIRED, "https://u@idp:443/").is_none());
    assert!(Endpoint::of(op::FETCH, need_flag::TLS_NONE, "https://idp/").is_none());
}

#[test]
fn a_private_reach_class_reaches_only_a_frozen_endpoint() {
    let frozen = [fetch(
        egress::OPERATOR_INFRASTRUCTURE,
        "https://idp.internal:8443",
    )];
    let oi = egress::OPERATOR_INFRASTRUCTURE;
    // Without explicit instance `private_reach` consent, OPERATOR_INFRASTRUCTURE stays public-only.
    assert_eq!(
        admitted(&frozen, "https://idp.internal:8443/token", oi),
        Some(Reach::Public)
    );
    let consent = reach(&["https://idp.internal:8443"]);
    assert_eq!(
        admitted_with_consent(
            &frozen,
            "https://idp.internal:8443/token",
            oi,
            false,
            &consent
        ),
        Some(Reach::Private)
    );
    assert_eq!(
        admitted_with_consent(&frozen, "https://other.internal:8443/", oi, false, &consent),
        None
    );
    assert_eq!(
        admitted(
            &frozen,
            "https://idp.internal:8443/",
            egress::LOOPBACK_ALLOWED
        ),
        None
    );
    assert_eq!(
        admitted(&frozen, "https://api.example.com/", egress::PROVIDER),
        Some(Reach::Public)
    );
    assert_eq!(admitted(&frozen, "https://api.example.com/", 5), None);
}

#[test]
fn r1_admits_an_endpoint_only_a_written_fetch_setting_names() {
    use busbar_plugin_sdk::records::{Reply, Writer as _};
    let frozen = [fetch(
        egress::OPERATOR_INFRASTRUCTURE,
        "https://idp.internal:8443",
    )];
    let head = [endpoint_purpose::FETCH.to_le_bytes(), 0u32.to_le_bytes()].concat();
    let body = [head.as_slice(), b"/token_url"].concat();
    let mut describe = Reply::new();
    assert!(describe.put(tag::D_ENDPOINT_PATH, &body).is_ok());
    let describe = describe.as_bytes().to_vec();
    let named = br#"{"token_url":"https://idp.internal:8443/token"}"#;
    let elsewhere = br#"{"note":"https://idp.internal:8443/token"}"#;
    let portless = br#"{"token_url":"idp.internal"}"#;
    let judge = |config: &[u8]| operator_reach("x", "m", config, &describe, &frozen, false);
    assert!(judge(named).is_ok());
    assert!(judge(elsewhere).is_err_and(|t| t.starts_with("BUSBAR-3164: x (module m)")));
    assert!(judge(portless).is_err_and(|t| t.contains("at /token_url names a host without a port")));
    let noted = operator_reach("x", "m", named, &describe, &frozen, true).unwrap_or_default();
    assert_eq!(
        noted,
        ["private reach: x (module m): the setting at /token_url grants idp.internal:8443"]
    );
}

#[test]
fn a_value_names_its_hosts_as_rc1_reads_them() {
    let listed = authority_of("postgres://u@a:5432,b:5433/db", host_of).unwrap_or_default();
    assert_eq!(listed.len(), 2);
    assert_eq!(
        authority_of("https://IdP.example", host_of),
        Some(vec![(Host::Name("idp.example".into()), Some(443))])
    );
    let ten = IpAddr::V4([10, 0, 0, 9].into());
    assert_eq!(
        authority_of("10.0.0.9", host_of),
        Some(vec![(Host::Ip(ten), None)])
    );
    assert_eq!(authority_of("user@host", host_of), None);
}

fn endpoint(op_: u32, flags: u32, dest: &str) -> Vec<u8> {
    let head = [op_.to_le_bytes(), flags.to_le_bytes()].concat();
    let mut answer = Reply::new();
    assert!(answer
        .put(tag::ENDPOINT, &[head.as_slice(), dest.as_bytes()].concat())
        .is_ok());
    answer.as_bytes().to_vec()
}

fn declared(flags: u32, dest: &str) -> Vec<(u32, u32, String)> {
    vec![(op::FETCH, flags, dest.to_owned())]
}

#[test]
fn a_plaintext_endpoint_is_refused_unless_accepted_and_an_unneeded_acceptance_is_refused() {
    let none = Accept::default();
    let plaintext = Accept(Accept::PLAINTEXT);
    let http = declared(need_flag::TLS_NONE, "http://db.internal:8080/x");
    let https = declared(need_flag::TLS_REQUIRED, "https://idp.example/token");
    assert!(transported("x", "m", none, &http).is_err_and(|t| t
        .starts_with("BUSBAR-3160: x (module m) would connect to http://db.internal:8080/x")
        && t.contains("(match: db.internal, verify: pin)")));
    assert!(transported("x", "m", plaintext, &http).is_ok());
    assert!(transported("x", "m", none, &https).is_ok());
    assert!(transported("x", "m", plaintext, &https).is_err_and(|t| t.starts_with(
        "BUSBAR-3163: x (module m) sets insecure_transport, but none of its declared endpoints needs it"
    )));
    assert!(transported("x", "m", plaintext, &[]).is_ok());
    let imds = declared(need_flag::TLS_NONE, "http://169.254.169.254/latest");
    assert!(transported("x", "m", plaintext, &imds)
        .is_err_and(|t| t.starts_with("BUSBAR-3132: x (module m)")));
}

#[test]
fn a_check_answer_holding_settled_records_or_boot_lines_unstated_is_refused() {
    let check = |config: &'static [u8]| Check {
        name: "x",
        module: "m",
        accept: Accept::default(),
        config,
        describe: &[],
        defer: false,
        private_reach: &[],
    };
    let https = need_flag::TLS_REQUIRED;
    let plain = endpoint(op::FETCH, https, "https://idp.example/token");
    let frozen = judged(&plain, &check(b"{}")).map(|(frozen, _)| frozen.len());
    assert_eq!(frozen, Ok(1));
    let mut settled = Reply::new();
    assert!(settled.put(tag::CONFIG, b"{}").is_ok());
    let refused = judged(settled.as_bytes(), &check(b"{}"))
        .err()
        .unwrap_or_default();
    assert_eq!(
        refused,
        "x: the check answer holds settled records, but the image does not state FMT_CHECK_SETTLES"
    );
    let mut narrated = Reply::new();
    assert!(narrated.put(tag::BOOT_LINE, &[0; 8]).is_ok());
    let refused = judged(narrated.as_bytes(), &check(b"{}"))
        .err()
        .unwrap_or_default();
    assert_eq!(
        refused,
        "x: the answer holds boot lines, but the image does not state FMT_NARRATES"
    );
}

/// Whether `private_reach` lifts `endpoint` at all.
fn lifts(private_reach: &[ReachOrigin], endpoint: &Endpoint) -> bool {
    lifted(private_reach, endpoint).is_some()
}

#[test]
fn private_reach_lifts_only_its_own_origin() {
    let fetch = fetch(egress::OPERATOR_INFRASTRUCTURE, "https://10.0.0.5:443");
    let open = |tls: u32| {
        let flags = tls | (egress::OPERATOR_INFRASTRUCTURE << need_flag::EGRESS_SHIFT);
        Endpoint::of(op::OPEN, flags, "10.0.0.5:6379").expect("a readable endpoint")
    };
    let (plain, tls) = (open(need_flag::TLS_NONE), open(need_flag::TLS_REQUIRED));
    assert!(!lifts(&[], &plain));
    let tcp = reach(&["tcp://10.0.0.5:6379"]);
    assert!(lifts(&tcp, &plain) && lifts(&tcp, &tls));
    assert!(!lifts(&reach(&["tcp://10.0.0.5:6380"]), &plain));
    assert!(!lifts(&reach(&["https://10.0.0.5:6379"]), &tls));
    assert!(lifts(&reach(&["https://10.0.0.5"]), &fetch));
    assert!(!lifts(&reach(&["https://10.0.0.5:8443"]), &fetch));
    assert!(!lifts(&reach(&["tcp://10.0.0.5:443"]), &fetch));
}

/// An origin written on loopback reaches loopback alone, whatever private address its name resolves to.
#[test]
fn an_entry_written_on_loopback_lifts_to_loopback_alone() {
    let lifted = |entry: &str, url: &str| {
        admitted_with_consent(&[], url, egress::DEFAULT, false, &reach(&[entry]))
    };
    assert_eq!(
        lifted("https://localhost:*", "https://localhost:8443/x"),
        Some(Reach::Loopback)
    );
    assert_eq!(
        lifted("https://10.0.0.5", "https://10.0.0.5/x"),
        Some(Reach::Private)
    );
}

#[test]
fn a_private_reach_entry_the_instance_does_not_declare_is_refused_at_check() {
    let answer = endpoint(
        op::FETCH,
        need_flag::TLS_REQUIRED,
        "https://idp.internal:8443/token",
    );
    let check = |private_reach: &[ReachOrigin]| {
        judged(
            &answer,
            &Check {
                name: "x",
                module: "m",
                accept: Accept::default(),
                config: b"{}",
                describe: &[],
                defer: false,
                private_reach,
            },
        )
        .map(|(frozen, _)| frozen.len())
    };
    assert_eq!(check(&reach(&["https://idp.internal:8443"])), Ok(1));
    let refused = check(&reach(&["https://idp.internal:8443", "https://10.0.0.5"]));
    assert!(
        refused.as_ref().is_err_and(|why| why.starts_with(
            "BUSBAR-3166: x (module m) sets private_reach entry `https://10.0.0.5:443`"
        )),
        "{refused:?}"
    );
}

const CLASSES: [u32; 5] = [
    egress::DEFAULT,
    egress::PROVIDER,
    egress::OPERATOR_INFRASTRUCTURE,
    egress::OPEN_WEB,
    egress::LOOPBACK_ALLOWED,
];

#[test]
fn private_is_refused_in_every_class_without_the_operators_reach() {
    let private: IpAddr = "10.0.0.9".parse().expect("an address");
    let url = "https://10.0.0.9:8443/token";
    for class in CLASSES {
        let frozen = [fetch(class, "https://10.0.0.9:8443")];
        let reach = |lifts: &[ReachOrigin]| {
            let reach = admitted_with_consent(&frozen, url, class, false, lifts);
            reach.expect("a declared endpoint")
        };
        let refused = |reach| crate::needs::refused_address(private, reach).is_some();
        assert!(refused(reach(&[])), "class {class}");
        let lift = [ReachOrigin::parse("https://10.0.0.9:8443").expect("an exact origin")];
        assert!(!refused(reach(&lift)), "class {class}, consented");
    }
}

#[test]
fn a_configured_open_web_target_keeps_its_class_and_is_refused_a_private_address() {
    let frozen = [fetch(egress::OPEN_WEB, "https://hooks.example.com")];
    let url = "https://hooks.example.com/in";
    let reach = admitted(&frozen, url, egress::OPEN_WEB).expect("admitted");
    assert_eq!(reach, Reach::Public, "being written lifts nothing");
    let private: IpAddr = "192.168.1.4".parse().expect("an address");
    assert!(crate::needs::refused_address(private, reach).is_some());
    let infrastructure = egress::OPERATOR_INFRASTRUCTURE;
    assert_eq!(admitted(&frozen, url, infrastructure), None);
}
