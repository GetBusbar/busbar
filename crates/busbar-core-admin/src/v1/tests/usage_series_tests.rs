// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 11: the `/usage` series, its dimensions and its range rules.

use super::operations::{
    parse_utc_day, project_usage_rows_exact, project_usage_series, SeriesSpec, UsageDim,
};
use super::*;
use busbar_kernel::governance::MeteringRow;

const LANE: &str = "m-series-chat";
const PROVIDER: &str = "series-chat";
const DAY: u64 = busbar_kernel::governance::METERING_BUCKET_SECS;
const D1: u64 = 19_723 * DAY;
const D2: u64 = D1 + DAY;

fn cost() -> Arc<busbar_kernel::cost::CostBasis> {
    let rates = std::collections::BTreeMap::from([(
        LANE.to_string(),
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
        ]),
    )]);
    Arc::new(busbar_kernel::cost::CostBasis::resolve_parts(
        Some(&rates),
        0,
        &std::collections::BTreeMap::new(),
    ))
}

fn row(
    key: &str,
    group: &str,
    lane: &str,
    provider: &str,
    requests: u64,
    tokens: i128,
) -> MeteringRow {
    MeteringRow {
        pricing: None,
        scale: 0,
        usage_units: std::collections::BTreeMap::from([("input".to_string(), tokens)]),
        key_id: key.into(),
        lane: lane.into(),
        provider: provider.into(),
        requests,
        billable_requests: requests,
        key_group_at_use: group.into(),
        pricing_version: String::new(),
        priced_from_ms: 0,
    }
}

fn spec(from: u64, to: u64, group_by: &[UsageDim]) -> SeriesSpec {
    SeriesSpec {
        from,
        to,
        group_by: group_by.to_vec(),
        filters: Vec::new(),
        as_of: None,
    }
}

fn series(
    days: Vec<(u64, Vec<MeteringRow>)>,
    spec: &SeriesSpec,
) -> Result<crate::v1::contract::UsageSeries, AdminError> {
    let days = days
        .into_iter()
        .map(|(bucket, rows)| (bucket, ((rows, HashMap::new(), Vec::new()), Vec::new())))
        .collect();
    project_usage_series(cost(), None, None, DAY * 20_000, days, spec)
}

fn two_days() -> Vec<(u64, Vec<MeteringRow>)> {
    vec![
        (D1, vec![row("ka", "g1", LANE, PROVIDER, 3, 1_000)]),
        (
            D2,
            vec![
                row("kb", "g2", LANE, PROVIDER, 5, 2_000),
                row("ka", "g1", LANE, PROVIDER, 1, 500),
            ],
        ),
    ]
}

#[test]
fn usage_series_equals_daily_sum() {
    let all = series(two_days(), &spec(D1, D2, &[])).unwrap();
    assert_eq!(all.items.len(), 1);
    let (mut requests, mut spend, mut tokens) = (0u64, 0i64, Count::default());
    for (bucket, rows) in two_days() {
        let day = project_usage_rows_exact(
            cost(),
            None,
            None,
            UsageWindow {
                start: bucket,
                end: bucket + DAY,
            },
            0,
            (rows, HashMap::new(), Vec::new()),
        )
        .unwrap();
        requests += day.total.requests;
        spend += day.total.spend_micros;
        tokens = tokens
            .checked_add(day.total.classes["input"].count)
            .unwrap();
    }
    let item = &all.items[0].usage;
    assert_eq!(item.requests, requests);
    assert_eq!(item.spend_micros, Some(spend));
    assert_eq!(item.classes["input"].count, tokens);
    assert!(item.priced);
}

#[test]
fn usage_group_by_each_dim() {
    // An unqualified lane's row is read under the fallback plane; core names none of its own.
    use busbar_kernel::test_hooks::member_sets::{bind, Described};
    bind(&[Described {
        key: "series-fallback",
        fallback: true,
        root_term: "series_fallback",
        words: busbar_contract::member_set::MemberSetWords::CORE,
        scope_kinds: &[],
        member_paths: &[],
        member_set_paths: &[],
    }]);
    let rows = vec![(
        D1,
        vec![
            row("ka", "g1", LANE, PROVIDER, 1, 10),
            row("kb", "g2", LANE, PROVIDER, 1, 10),
            row("kb", "g2", "m-other", "other-prov", 1, 10),
        ],
    )];
    let by = |dim| series(rows.clone(), &spec(D1, D1, &[dim])).unwrap().items;
    assert_eq!(by(UsageDim::Key).len(), 2);
    assert_eq!(by(UsageDim::Group).len(), 2);
    assert_eq!(by(UsageDim::Member).len(), 2);
    assert_eq!(by(UsageDim::Provider).len(), 2);
    let bucket = by(UsageDim::Bucket);
    assert_eq!((bucket.len(), bucket[0].bucket_start), (1, Some(D1)));
    let keys = by(UsageDim::Key);
    assert_eq!(keys[0].key.as_deref(), Some("ka"));
    assert!(keys[0].member.is_none() && keys[0].group.is_none());
    let instance = by(UsageDim::Instance);
    assert_eq!(instance.len(), 1);
    assert!(instance[0]
        .instance
        .as_deref()
        .is_some_and(|i| !i.is_empty()));
    let kind = by(UsageDim::Kind);
    assert_eq!((kind.len(), kind[0].kind.as_deref()), (1, Some("plane")));
}

#[test]
fn usage_instance_derived_matches_metering_lane() {
    busbar_kernel::plane_driver::registry::publish_planes(&[&SERIES_PLANE]);
    let plane = busbar_kernel::plane_driver::registry::plane_decl_for(SERIES_PLANE.key)
        .expect("the non-fallback plane is registered");
    let lane = busbar_kernel::governance::metering_lane(LANE, plane.key);
    assert_ne!(lane.as_ref(), LANE, "the plane provider qualifies the lane");
    let rows = vec![(
        D1,
        vec![
            row("ka", "g1", LANE, plane.key, 1, 10),
            row("ka", "g1", LANE, PROVIDER, 1, 10),
        ],
    )];
    let items = series(rows, &spec(D1, D1, &[UsageDim::Instance]))
        .unwrap()
        .items;
    assert_eq!(items.len(), 2);
    assert!(items
        .iter()
        .any(|i| i.instance.as_deref() == Some(plane.key)));
}

#[test]
fn usage_by_key_not_truncated() {
    let rows = (0..1_001)
        .map(|n| row(&format!("k{n:05}"), "g", LANE, PROVIDER, 1, 1))
        .collect();
    let all = series(vec![(D1, rows)], &spec(D1, D1, &[UsageDim::Key])).unwrap();
    assert_eq!(all.items.len(), 1_001);
    let sorts: Vec<_> = all.items.iter().map(|i| i.sort.clone()).collect();
    let mut sorted = sorts.clone();
    sorted.sort();
    assert_eq!(sorts, sorted, "rows come in keyset order");
}

#[test]
fn usage_range_unpriced_row_not_409() {
    let rows = vec![(
        D1,
        vec![
            row("ka", "g", LANE, PROVIDER, 1, 10),
            row("ka", "g", "m-unpriced-lane", PROVIDER, 1, 10),
        ],
    )];
    let items = series(rows, &spec(D1, D1, &[UsageDim::Member]))
        .expect("a range read never refuses on an unpriced class")
        .items;
    let unpriced = items
        .iter()
        .find(|i| i.member.as_deref() == Some("m-unpriced-lane"));
    let unpriced = unpriced.expect("the unpriced model still has its row");
    assert!(!unpriced.usage.priced);
    assert_eq!(unpriced.usage.spend_micros, None);
    assert_eq!(unpriced.usage.requests, 1);
    let priced = items
        .iter()
        .find(|i| i.member.as_deref() == Some(LANE))
        .unwrap();
    assert!(priced.usage.priced && priced.usage.spend_micros.is_some());
}

#[test]
fn usage_series_filters_apply_before_grouping() {
    let mut s = spec(D1, D2, &[UsageDim::Key]);
    s.filters = vec![(UsageDim::Group, "g1".into())];
    let items = series(two_days(), &s).unwrap().items;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].usage.requests, 4);
}

#[test]
fn usage_day_parse_is_strict_utc() {
    assert_eq!(parse_utc_day("1970-01-01"), Some(0));
    assert_eq!(parse_utc_day("2024-02-29"), Some(1_709_164_800));
    assert_eq!(parse_utc_day("2023-02-29"), None);
    assert_eq!(parse_utc_day("2024-2-29"), None);
    assert_eq!(parse_utc_day("2024-13-01"), None);
    assert_eq!(parse_utc_day("1969-12-31"), None);
    assert_eq!(parse_utc_day("2024-02-29T00:00"), None);
}

fn observation_at(
    rate_time: u64,
    count: Count,
) -> busbar_kernel::persistence::observations::DatedRecord {
    busbar_kernel::persistence::observations::DatedRecord {
        principal: "ka".into(),
        group: "g1".into(),
        instance: "series-instance".into(),
        destination: "series-destination".into(),
        accounting_namespace: "series".into(),
        serving_subject: "series-subject".into(),
        rated_subject: "series-subject".into(),
        rate_time,
        classes: std::collections::BTreeMap::from([(0, "input".to_string())]),
        rates_nanos: std::collections::BTreeMap::from([(0, 0)]),
        counts: std::collections::BTreeMap::from([(0, count)]),
        spent_nanos: 0,
    }
}

/// METERING_DAY (= METERING_BUCKET_SECS) is 86_400 s: a range day `D` reads the dated
/// observations whose rate time lies in `[D, D + 86_400)`. An observation at the day's start and
/// one at its last second (`D + 86_399`) are counted; one at exactly `D + 86_400` belongs to the
/// next day and is not.
#[test]
fn a_series_day_reads_observations_up_to_metering_day_and_not_one_second_past() {
    assert_eq!(DAY, 86_400);
    let records = vec![
        observation_at(D1, Count::ONE),
        observation_at(D1 + DAY - 1, Count::ONE),
        observation_at(D1 + DAY, Count::from_integer(100).unwrap()),
    ];
    let days = vec![(
        D1,
        (
            (Vec::<MeteringRow>::new(), HashMap::new(), Vec::new()),
            records,
        ),
    )];
    let all =
        project_usage_series(cost(), None, None, DAY * 20_000, days, &spec(D1, D1, &[])).unwrap();
    assert_eq!(all.items.len(), 1);
    assert_eq!(
        all.items[0].usage.classes["input"].count,
        Count::from_integer(2).unwrap(),
        "the day holds its first and last second, not the next day's first"
    );

    let next_day_only = vec![(
        D1,
        (
            (Vec::<MeteringRow>::new(), HashMap::new(), Vec::new()),
            vec![observation_at(D1 + DAY, Count::ONE)],
        ),
    )];
    let none = project_usage_series(
        cost(),
        None,
        None,
        DAY * 20_000,
        next_day_only,
        &spec(D1, D1, &[]),
    )
    .unwrap();
    assert!(
        none.items.is_empty(),
        "an observation at D + 86_400 is not day D's"
    );
}

static SERIES_PLANE: busbar_kernel::plane_driver::registry::PlaneDecl =
    busbar_kernel::plane_driver::registry::PlaneDecl {
        declaration: busbar_kernel::plane_driver::registry::PlaneDeclaration {
            key: "series-plane",
            fallback: false,
            config_section: "series_plane",
            scope_kinds: &[],
            subject_noun: "series",
            admin_noun: "series",
            audit_kind: "series",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
            caller_credential_refusal: None,
            metric_labels: &[],
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
        },
        wire_format_names: |_| &[],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };

/// `/usage` lists each key's row up to 1000 keys: 1000 are all served, the 1001st is folded into
/// `others` with `by_key_truncated` set.
#[test]
fn by_key_cap_admits_1000_and_refuses_1001() {
    let usage_of = |keys: usize| {
        let rows = (0..keys)
            .map(|i| row(&format!("key{i:05}"), "g1", LANE, PROVIDER, 1, 10))
            .collect::<Vec<_>>();
        project_usage_rows_exact(
            cost(),
            None,
            None,
            UsageWindow {
                start: D1,
                end: D1 + DAY,
            },
            0,
            (rows, HashMap::new(), Vec::new()),
        )
        .unwrap()
    };
    let at = usage_of(1000);
    assert_eq!(at.by_key.len(), 1000);
    assert!(!at.by_key_truncated);
    assert!(at.others.is_none());
    let over = usage_of(1001);
    assert_eq!(over.by_key.len(), 1000, "no more than 1000 keys are listed");
    assert!(over.by_key_truncated, "the cap says it fired");
    assert_eq!(
        over.others
            .as_ref()
            .expect("the remainder is summed")
            .requests,
        1,
        "the 1001st key is the remainder"
    );
    assert_eq!(
        over.total.requests, 1001,
        "nothing is dropped from the total"
    );
}

/// A metering bucket is one UTC day, 86400 s: day `n` of a `YYYY-MM-DD` read starts at
/// `n * 86400`, and the next day starts exactly 86400 s later.
#[test]
fn metering_day_is_86400_seconds_and_days_start_on_it() {
    assert_eq!(busbar_kernel::governance::METERING_BUCKET_SECS, 86_400);
    assert_eq!(DAY, 86_400);
    assert_eq!(parse_utc_day("1970-01-02"), Some(86_400));
    assert_eq!(parse_utc_day("2024-01-01"), Some(1_704_067_200));
    assert_eq!(parse_utc_day("2024-01-02"), Some(1_704_067_200 + 86_400));
    assert_eq!(parse_utc_day("1970-01-01"), Some(0));
}
