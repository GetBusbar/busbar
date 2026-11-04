// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for 1.5.5 config parity (inert limits, set-level tier default,
//! tier/tags validation, and provider health timeout/interval validation).

#[test]
fn inert_limits_warns_on_1_5_5_pool_spellings() {
    let settled = crate::load::read(
        "config_version: 1\nlimits: { pool_idle_timeout_secs: 60, pool_max_idle_per_host: 16 }\n",
    )
    .expect("settles");
    let advised = settled.advisories(&[]).join("\n");
    assert!(
        advised.contains("limits.pool_idle_timeout_secs "),
        "expected advisory for pool_idle_timeout_secs, got: {advised}"
    );
    assert!(
        advised.contains("limits.pool_max_idle_per_host "),
        "expected advisory for pool_max_idle_per_host, got: {advised}"
    );
}

#[test]
fn set_level_tier_defaults_member_tier_and_mistyped_tier_or_tags_are_refused() {
    let plane = crate::Plane {
        term: "decisions".into(),
        members: vec!["/models/*".into()],
        groups: vec!["/*".into()],
        ..crate::Plane::default()
    };
    let settled = crate::load::read(
        "\
config_version: 1
decisions:
  models:
    a: { url: \"https://a.example/x\" }
    b: { url: \"https://b.example/x\" }
  tiered:
    tier: standard
    members:
      - { model: a, tags: [fast] }
      - { model: b, tier: premium, tags: [slow] }
",
    )
    .expect("settles");
    let walks = settled.walks(&plane);
    assert_eq!(walks.set_labels.len(), 1);
    assert_eq!(walks.set_labels[0][0].tier.as_deref(), Some("standard"));
    assert_eq!(walks.set_labels[0][1].tier.as_deref(), Some("premium"));

    let bad = crate::load::read(
        "\
config_version: 1
decisions:
  models:
    a: { url: \"https://a.example/x\" }
  bad_set:
    tier: 123
    members:
      - { model: a, tags: \"not-a-list\" }
",
    )
    .expect("settles");
    let refused = bad.judge_planes(&[plane], &[]);
    assert!(
        refused.iter().any(|r| r.contains("tier")),
        "expected mistyped tier refusal, got: {refused:?}"
    );
    assert!(
        refused.iter().any(|r| r.contains("tags")),
        "expected mistyped tags refusal, got: {refused:?}"
    );
}

#[test]
fn provider_health_timeout_and_interval_reject_invalid_values() {
    let err = crate::load::read(
        "\
config_version: 1
providers:
  bad_timeout:
    protocol: anthropic
    base_url: \"https://api.example\"
    health:
      mode: active
      timeout_secs: 0
",
    )
    .expect("invalid provider settings accumulate boot refusals");
    assert!(
        err.refusals
            .iter()
            .any(|r| r.contains("providers.bad_timeout.health.timeout_secs")),
        "expected timeout_secs refusal, got: {err:?}"
    );

    let err = crate::load::read(
        "\
config_version: 1
providers:
  bad_interval:
    protocol: anthropic
    base_url: \"https://api.example\"
    health:
      mode: active
      interval_secs: \"fast\"
",
    )
    .expect("invalid provider settings accumulate boot refusals");
    assert!(
        err.refusals
            .iter()
            .any(|r| r.contains("providers.bad_interval.health.interval_secs")),
        "expected interval_secs refusal, got: {err:?}"
    );
}

#[test]
fn default_probe_timeout_secs_and_provider_subject_are_parsed() {
    let settled = crate::load::read(
        "\
config_version: 1
health:
  default_probe_timeout_secs: 9
providers:
  p1:
    protocol: anthropic
    base_url: \"https://api.example\"
    auth: jwt-bearer
    token_url: \"https://oauth2.googleapis.com/token\"
    subject: \"svc@corp.example\"
    health:
      mode: active
      interval_secs: 15
      timeout_secs: 3
",
    )
    .expect("settles");
    assert_eq!(settled.default_probe_timeout_secs(), Some(9));
    let p1 = settled
        .providers
        .iter()
        .find(|p| p.name == "p1")
        .expect("p1");
    assert_eq!(p1.subject.as_deref(), Some("svc@corp.example"));
    assert_eq!(p1.probe_timeout_secs, Some(3));
}
