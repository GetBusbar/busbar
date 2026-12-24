// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::load::read;
use crate::Plane;

fn pools_plane() -> Plane {
    Plane {
        term: "pools".to_owned(),
        protocols: vec!["openai".to_owned()],
        members: vec!["/models/*".to_owned()],
        groups: vec!["/*".to_owned()],
        catalog: true,
        ..Plane::default()
    }
}

fn config_with_hedge(hedge_yaml: &str) -> String {
    format!(
        "\
config_version: 1
listen: \"127.0.0.1:8080\"
auth:
  chain: [anonymous]
  role_bindings:
    anonymous:
      - role: all
        allowed_pools: [\"*\"]
providers:
  p1:
    protocol: openai
    base_url: \"https://example.com\"
    api_key: none
pools:
  models:
    m1:
      provider: p1
  primary:
    members: [m1]
    failover:
      max_hops: 3
      timeout_secs: 10
      hedge:
{hedge_yaml}"
    )
}

#[test]
fn failover_hedge_validation_rejects_invalid_and_accepts_valid() {
    let plane = pools_plane();

    let bad_after = read(&config_with_hedge(
        "        after_ms: 0\n        max_extra: 1\n",
    ))
    .expect("parses");
    let refusals = bad_after.judge_planes(std::slice::from_ref(&plane), &[]);
    assert!(
        refusals.iter().any(|r| r.contains("after_ms")),
        "expected after_ms refusal, got {refusals:?}"
    );

    let bad_extra = read(&config_with_hedge(
        "        after_ms: 50\n        max_extra: 9\n",
    ))
    .expect("parses");
    let refusals = bad_extra.judge_planes(std::slice::from_ref(&plane), &[]);
    assert!(
        refusals.iter().any(|r| r.contains("max_extra")),
        "expected max_extra refusal for 9, got {refusals:?}"
    );

    let max_valid = read(&config_with_hedge(
        "        after_ms: 50\n        max_extra: 8\n",
    ))
    .expect("parses");
    let refusals = max_valid.judge_planes(std::slice::from_ref(&plane), &[]);
    assert!(
        refusals.is_empty(),
        "expected max_extra: 8 to be accepted, got {refusals:?}"
    );

    let bad_status_low = read(&config_with_hedge(
        "        after_ms: 50\n        max_extra: 1\n        retry_on_status: [200]\n",
    ))
    .expect("parses");
    let refusals = bad_status_low.judge_planes(std::slice::from_ref(&plane), &[]);
    assert!(
        refusals.iter().any(|r| r.contains("retry_on_status")),
        "expected retry_on_status refusal for 200, got {refusals:?}"
    );

    let bad_status_high = read(&config_with_hedge(
        "        after_ms: 50\n        max_extra: 1\n        retry_on_status: [600]\n",
    ))
    .expect("parses");
    let refusals = bad_status_high.judge_planes(std::slice::from_ref(&plane), &[]);
    assert!(
        refusals.iter().any(|r| r.contains("retry_on_status")),
        "expected retry_on_status refusal for 600, got {refusals:?}"
    );

    let valid = read(&config_with_hedge(
        "        after_ms: 50\n        max_extra: 2\n        retry_on_status: [502, 503]\n        max_body_bytes: 65536\n",
    ))
    .expect("parses");
    let refusals = valid.judge_planes(&[plane], &[]);
    assert!(
        refusals.is_empty(),
        "expected valid hedge, got {refusals:?}"
    );
}
