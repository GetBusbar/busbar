// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-INFRASTRUCTURE R1 at the loader seam: a private-reach CHECK endpoint is admitted only when the
//! instance's operator-written settings name its host (and its port, when stated).

use super::operator_hosts::judge_operator_hosts;
use super::*;
use busbar_plugin_abi::need::need_flag::TLS_REQUIRED;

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

fn judge(config: &str, opaque: &[&str], declared: &[DeclaredEndpoint]) -> Result<(), OpenError> {
    judge_operator_hosts(NAME, MODULE, config.as_bytes(), opaque, &[], declared)
}

/// The refusal text; an admission or another error fails the test. The host is never in it.
fn refusal_text(r: Result<(), OpenError>, host: &str) -> String {
    match r {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, refused::R_CONFIG, "{text}");
            assert!(
                text.starts_with("secret.corp (module acme) declares"),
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
fn an_operator_endpoint_whose_host_the_settings_do_not_name_is_refused() {
    let text = refusal_text(
        judge(
            r#"{"host":"db.internal"}"#,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.9:5432")],
        ),
        "10.0.0.9",
    );
    assert!(text.contains("settings"), "the text names the rule: {text}");
}

#[test]
fn a_loopback_class_endpoint_is_held_to_the_same_rule() {
    refusal_text(
        judge(
            r#"{"host":"db.internal"}"#,
            &[],
            &[tcp(egress::LOOPBACK_ALLOWED, "127.0.0.1:6379")],
        ),
        "127.0.0.1",
    );
}

#[test]
fn host_and_port_as_written_are_admitted() {
    assert!(judge(
        r#"{"addr":"db.internal:5432"}"#,
        &[],
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
    )
    .is_ok());
}

#[test]
fn a_host_written_without_a_port_admits_any_port() {
    assert!(judge(
        r#"{"connection":{"host":"db.internal"}}"#,
        &[],
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
    )
    .is_ok());
}

#[test]
fn a_port_the_settings_state_must_match() {
    refusal_text(
        judge(
            r#"{"addr":"db.internal:5432"}"#,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5433")],
        ),
        "db.internal",
    );
}

#[test]
fn a_host_at_a_secret_position_does_not_count() {
    refusal_text(
        judge(
            r#"{"password":{"env":"db.internal"},"note":"x"}"#,
            &["/password"],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
        ),
        "db.internal",
    );
    refusal_text(
        judge(
            r#"{"creds":[{"token":"db.internal:5432"}]}"#,
            &["/creds/*/token"],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
        ),
        "db.internal",
    );
}

#[test]
fn a_reference_at_a_ref_position_does_not_count_but_a_plain_value_does() {
    let declared = [tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")];
    refusal_text(
        judge_operator_hosts(
            NAME,
            MODULE,
            br#"{"url":{"env":"db.internal"}}"#,
            &[],
            &["/url"],
            &declared,
        ),
        "db.internal",
    );
    assert!(judge_operator_hosts(
        NAME,
        MODULE,
        br#"{"url":"https://db.internal"}"#,
        &[],
        &["/url"],
        &declared,
    )
    .is_ok());
}

#[test]
fn a_url_setting_counts_by_its_host_and_its_stated_port() {
    let declared = [tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")];
    assert!(judge(
        r#"{"dsn":"postgres://user@DB.Internal:5432/app"}"#,
        &[],
        &declared
    )
    .is_ok());
    assert!(judge(r#"{"dsn":"postgres://db.internal/app"}"#, &[], &declared).is_ok());
    refusal_text(
        judge(
            r#"{"dsn":"postgres://db.internal:6543/app"}"#,
            &[],
            &declared,
        ),
        "db.internal",
    );
    let fetch = [ep(
        op::FETCH,
        egress::OPERATOR_INFRASTRUCTURE,
        "https://vault.internal/v1/secret",
    )];
    assert!(judge(r#"{"address":"https://vault.internal"}"#, &[], &fetch).is_ok());
    assert!(judge(r#"{"address":"https://vault.internal:443/"}"#, &[], &fetch).is_ok());
    refusal_text(
        judge(r#"{"address":"https://vault.internal:8200"}"#, &[], &fetch),
        "vault.internal",
    );
}

#[test]
fn dns_names_match_case_insensitively_and_ip_literals_exactly() {
    assert!(judge(
        r#"{"host":"DB.INTERNAL."}"#,
        &[],
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
    )
    .is_ok());
    assert!(judge(
        r#"{"host":"10.0.0.9"}"#,
        &[],
        &[tcp(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.9:5432")],
    )
    .is_ok());
    refusal_text(
        judge(
            r#"{"host":"10.0.0.90"}"#,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.9:5432")],
        ),
        "10.0.0.9:",
    );
    refusal_text(
        judge(
            r#"{"host":"db.internal.example"}"#,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "db.internal:5432")],
        ),
        "db.internal:",
    );
}

#[test]
fn ipv6_bracket_forms_are_normalised() {
    let declared = [tcp(egress::OPERATOR_INFRASTRUCTURE, "[fd00::9]:5432")];
    for written in [
        r#"{"host":"fd00::9"}"#,
        r#"{"host":"[fd00::9]"}"#,
        r#"{"host":"[FD00:0::9]:5432"}"#,
        r#"{"url":"https://[fd00::9]:5432/x"}"#,
    ] {
        assert!(judge(written, &[], &declared).is_ok(), "{written}");
    }
    refusal_text(
        judge(r#"{"host":"[fd00::9]:5433"}"#, &[], &declared),
        "fd00",
    );
}

#[test]
fn every_private_reach_endpoint_must_be_named() {
    refusal_text(
        judge(
            r#"{"primary":"db.internal:5432"}"#,
            &[],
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
        assert!(judge("{}", &[], &[tcp(class, "10.0.0.9:5432")]).is_ok());
    }
    assert!(judge(
        "{}",
        &[],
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
            r#"{"port":5432,"retries":10}"#,
            &[],
            &[tcp(egress::OPERATOR_INFRASTRUCTURE, "10.0.0.9:5432")],
        ),
        "10.0.0.9",
    );
}
