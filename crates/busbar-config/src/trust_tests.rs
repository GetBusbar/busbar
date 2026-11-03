// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for Ed25519 curve-point validation on `trust:` approval root keys.

use super::*;
use crate::load::document;

#[test]
fn a_root_key_off_the_curve_is_refused_at_load() {
    let at = "trust.agents.billing";
    let off = document(
        "root: { mechanism: jws_issuer_key, key: \"MCowBQYDK2VwAyEA//////////////////////////////////////////8=\" }\n",
    )
    .expect("a mapping");
    let refused = approval_shape(at, &off).expect_err("no curve point");
    assert!(
        refused.contains("is not an Ed25519 public key"),
        "{refused}"
    );
    let on = document(
        "root: { mechanism: jws_issuer_key, key: \"MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=\" }\n",
    )
    .expect("a mapping");
    assert!(approval_shape(at, &on).is_ok());
}

#[test]
fn mapping_command_pin_counts_as_an_authenticity_root() {
    let h = "a".repeat(64);
    let text = format!(
        "tools:\n  servers:\n    mstdio:\n      transport: stdio\n      command:\n        argv: [/bin/sh]\n        pin: {{ mechanism: local_program, key: /bin/sh }}\ntrust:\n  tools:\n    mstdio:\n      items:\n        echo: \"sha256:{h}\"\n"
    );
    let doc = document(&text).expect("doc");
    let plane = crate::Plane {
        term: "tools".into(),
        members: vec!["/servers/*".into()],
        ..crate::Plane::default()
    };
    let mut out = Vec::new();
    trust(&doc, &[plane], &mut out);
    assert!(
        out.is_empty(),
        "mapping command.pin must count as an authenticity root: {out:?}"
    );
}

#[test]
fn verify_duration_parser_accepts_valid_units_and_rejects_bad_inputs() {
    assert_eq!(parse_verify_duration_ms("0s"), Ok(0));
    assert_eq!(parse_verify_duration_ms("5s"), Ok(5_000));
    assert_eq!(parse_verify_duration_ms("2m"), Ok(120_000));
    assert_eq!(parse_verify_duration_ms("1h"), Ok(3_600_000));
    assert_eq!(parse_verify_duration_ms("1d"), Ok(86_400_000));
    for bad in ["", "5", "5ms", "-5s", "abc", "s", "999999999999999999d"] {
        assert!(
            parse_verify_duration_ms(bad).is_err(),
            "expected error for `{bad}`"
        );
    }
}

#[test]
fn verify_ttl_and_recovery_backoff_work_across_planes_and_reverify_ttl_alias_on_agents() {
    let agents = crate::Plane {
        term: "agents".into(),
        protocols: vec!["a2a".into()],
        members: vec!["/*".into()],
        can_verify_manifest: Some(true),
        ..crate::Plane::default()
    };
    let decisions_no_verify = crate::Plane {
        term: "decisions".into(),
        protocols: vec!["jev".into()],
        members: vec!["/models/*".into()],
        catalog: true,
        can_verify_manifest: Some(false),
        ..crate::Plane::default()
    };
    let decisions_with_verify = crate::Plane {
        can_verify_manifest: Some(true),
        ..decisions_no_verify.clone()
    };

    // Deprecated `reverify_ttl` on `agents.*` works, parses into verify_ttl_ms, strips from bag, and emits warning.
    let cfg = crate::load::read(
        "agents:\n  billing:\n    url: https://billing.example\n    reverify_ttl: 10s\n    recovery_backoff: 30s\n",
    )
    .expect("settles");
    assert!(cfg
        .judge_planes(std::slice::from_ref(&agents), &[])
        .is_empty());
    let walks = cfg.walks(&agents);
    assert_eq!(walks.members[0].verify_ttl_ms, Some(10_000));
    assert_eq!(walks.members[0].recovery_backoff_ms, Some(30_000));
    let bag = cfg.bag(&agents);
    assert!(
        bag.contains("reverify_ttl"),
        "non-catalog rev < 6 bag must keep reverify_ttl: {bag}"
    );
    let warns = cfg.advisories(std::slice::from_ref(&agents));
    assert!(
        warns
            .iter()
            .any(|w| w.contains("reverify_ttl") && w.contains("deprecated")),
        "expected deprecation warning: {warns:?}"
    );

    // Setting both `verify_ttl` and `reverify_ttl` on the same `agents.*` registration is refused.
    let both = crate::load::read(
        "agents:\n  billing:\n    url: https://billing.example\n    verify_ttl: 5s\n    reverify_ttl: 10s\n",
    )
    .expect("settles");
    let refused = both.judge_planes(std::slice::from_ref(&agents), &[]);
    assert!(
        refused
            .iter()
            .any(|r| r.contains("verify_ttl") && r.contains("reverify_ttl")),
        "expected conflict refusal: {refused:?}"
    );

    // Plane lacking FB_VERIFY_MANIFEST refuses both `verify_ttl` and `trust.<term>.*`.
    let h = "a".repeat(64);
    let cat_cfg = crate::load::read(&format!(
        "providers:\n  p1: {{ protocol: jev, base_url: https://risk.example }}\ndecisions:\n  models:\n    m1:\n      provider: p1\n      verify_ttl: 0s\ntrust:\n  decisions:\n    m1:\n      fingerprint: \"sha256:{h}\"\n"
    ))
    .expect("settles");
    let refused_no_cap = cat_cfg.judge_planes(&[decisions_no_verify], &[]);
    assert!(
        refused_no_cap
            .iter()
            .any(|r| r.contains("FB_VERIFY_MANIFEST")),
        "expected FB_VERIFY_MANIFEST refusal: {refused_no_cap:?}"
    );
    let ok_with_cap = cat_cfg.judge_planes(std::slice::from_ref(&decisions_with_verify), &[]);
    assert!(
        ok_with_cap.is_empty(),
        "expected admission with FB_VERIFY_MANIFEST: {ok_with_cap:?}"
    );
    let cat_walks = cat_cfg.walks(&decisions_with_verify);
    assert_eq!(cat_walks.members[0].verify_ttl_ms, Some(0));
}

#[test]
fn verify_duration_parser_rejects_multibyte_utf8_without_panicking() {
    for bad in ["5µ", "µ", "10秒", "1é"] {
        assert!(
            parse_verify_duration_ms(bad).is_err(),
            "expected Err without panic for `{bad}`"
        );
    }
}

#[test]
fn capability_check_refuses_verify_ttl_and_trust_section_independently() {
    let no_verify = crate::Plane {
        term: "decisions".into(),
        protocols: vec!["jev".into()],
        members: vec!["/models/*".into()],
        catalog: true,
        can_verify_manifest: Some(false),
        ..crate::Plane::default()
    };
    let only_ttl = crate::load::read(
        "providers:\n  p1: { protocol: jev, base_url: https://risk.example }\ndecisions:\n  models:\n    m1:\n      provider: p1\n      verify_ttl: 5s\n",
    )
    .expect("settles");
    assert!(
        only_ttl
            .judge_planes(std::slice::from_ref(&no_verify), &[])
            .iter()
            .any(|r| r.contains("FB_VERIFY_MANIFEST")),
        "verify_ttl alone must be refused without FB_VERIFY_MANIFEST"
    );

    let h = "a".repeat(64);
    let only_trust = crate::load::read(&format!(
        "providers:\n  p1: {{ protocol: jev, base_url: https://risk.example }}\ndecisions:\n  models:\n    m1:\n      provider: p1\ntrust:\n  decisions:\n    m1:\n      fingerprint: \"sha256:{h}\"\n"
    ))
    .expect("settles");
    assert!(
        only_trust.judge_planes(&[no_verify], &[]).is_empty(),
        "non-manifest trust.<term>.* remains allowed without FB_VERIFY_MANIFEST"
    );
}
