// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Money custody tests: framed keys, per-node metering rows, watermarks, stall latch, and read-time pricing.

use super::*;
use crate::audit::{Ledger, Sealed, Unit};

fn cell(counter: Counter) -> Cell {
    Cell {
        day: 86_400,
        key_id: "vk_1".to_owned(),
        lane: "llm\u{1f}chat".to_owned(),
        provider: "openai".to_owned(),
        priced_from_ms: 0,
        group: "g".to_owned(),
        version: String::new(),
        counter,
    }
}

#[test]
fn framed_keys_are_rc1s() {
    assert_eq!(
        framed(b'W', &[&7u64.to_be_bytes()]),
        [b'W', 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 7]
    );
    assert_eq!(
        framed(b'P', &[b"", b"ab"]),
        [b'P', 0, 0, 0, 0, 0, 0, 0, 2, b'a', b'b']
    );
}

#[test]
fn a_metering_row_is_rc1s() {
    let input = cell(Counter::Unit("input".to_owned()));
    let key = input.key(9);
    assert_eq!(&key[..5], [b'N', 0, 0, 0, 16]);
    assert_eq!(&key[5..21], b"busbar.nodemtr1\0");
    assert_eq!(key[key.len() - 12..], [0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 9]);
    assert_eq!(Cell::parse(&key), Some((input.clone(), 9)));
    assert_eq!(Cell::parse(&input.key(0)), None, "node zero");
    assert_eq!(
        Cell::parse(
            &Cell {
                key_id: String::new(),
                ..input.clone()
            }
            .key(9)
        ),
        None,
        "no key"
    );
    let value = encode_total(&input.counter, 5);
    assert_eq!(value[..2], [1, 6]);
    assert_eq!(value[2..], 5i128.to_be_bytes());
    assert_eq!(decode_total(&input.counter, &value), Some(5));
    assert_eq!(
        decode_total(&Counter::Requests, &value),
        None,
        "the scale is the counter's"
    );
    assert_eq!(encode_total(&Counter::Requests, 1)[..2], [1, 0]);
    assert_eq!(input.member(), ("llm", "chat", "openai"));
    let unserved = Cell {
        lane: "chat".to_owned(),
        provider: "llm".to_owned(),
        ..input
    };
    assert_eq!(unserved.member(), ("llm", "chat", ""));
}

#[test]
fn the_watermark_is_rc1s() {
    let mark = Watermark {
        seq: 3,
        digest: [5; 32],
    };
    let bytes = mark.encode(9);
    assert_eq!(bytes.len(), 49);
    assert_eq!(bytes[0], 1);
    assert_eq!(bytes[1..9], 9u64.to_be_bytes());
    assert_eq!(bytes[9..17], 3u64.to_be_bytes());
    assert_eq!(Watermark::decode(9, &bytes), Some(mark));
    assert_eq!(Watermark::decode(8, &bytes), None, "another node's");
}

/// The metering cells `sealed` adds to an empty batch, unpriced and in no era.
fn cells_of(sealed: &Sealed) -> Vec<(Cell, i128)> {
    let mut batch = MeterBatch::default();
    batch.add_unit(sealed, &[], (0, "", ""), 1, true);
    assert!(batch.uses.is_empty(), "no bucket, no budget cell");
    batch.meters
}

#[test]
fn a_units_money_is_its_metering_cells() {
    let sealed = |key: Option<&str>, end: End| Sealed {
        seq: 1,
        unit: Unit {
            key: key.map(str::to_owned),
            instance: "llm".into(),
            member: Some("chat".into()),
            provider: Some("openai".into()),
            group: Some("g".to_owned()),
            arrived_ms: 86_400_000 + 5_000,
            classes: vec![("input".into(), 3_000_000), ("output".into(), 0)],
            end,
            money: true,
            ..Unit::default()
        },
        fee_count: 1,
        ..Sealed::default()
    };
    // Plane fee is one `per_request` unit on the plane's fee lane.
    let fee = Cell {
        lane: String::new(),
        provider: "llm".to_owned(),
        ..cell(Counter::Unit("per_request".to_owned()))
    };
    assert_eq!(
        cells_of(&sealed(Some("vk_1"), End::Completed)),
        vec![
            (cell(Counter::Requests), 1),
            (fee, 1_000_000),
            (cell(Counter::Unit("input".to_owned())), 3_000_000),
        ]
    );
    let mut free = sealed(Some("vk_1"), End::Completed);
    free.unit.money = false;
    assert!(cells_of(&free).is_empty(), "a route that moves no money");
    free.unit.counted = true;
    assert_eq!(
        cells_of(&free),
        vec![(cell(Counter::Requests), 1)],
        "a counted route is metered by its requests alone"
    );
    let mut unserved = sealed(Some("vk_1"), End::Completed);
    unserved.unit.provider = None;
    let on_plane = |counter| Cell {
        lane: "chat".to_owned(),
        provider: "llm".to_owned(),
        ..cell(counter)
    };
    assert_eq!(
        cells_of(&unserved),
        vec![
            (on_plane(Counter::Requests), 1),
            (
                Cell {
                    lane: String::new(),
                    ..on_plane(Counter::Unit("per_request".to_owned()))
                },
                1_000_000
            ),
            (on_plane(Counter::Unit("input".to_owned())), 3_000_000),
        ],
        "a registration is billed on its plane, with no provider"
    );
    assert!(cells_of(&sealed(None, End::Completed)).is_empty(), "no key");
    assert!(
        cells_of(&sealed(Some("vk_1"), End::Refused("budget"))).is_empty(),
        "refused"
    );
}

#[test]
fn every_nodes_rows_are_summed_per_cell() {
    let requests = cell(Counter::Requests);
    let rows = vec![
        (requests.key(1), encode_total(&requests.counter, 2)),
        (requests.key(2), encode_total(&requests.counter, -1)),
    ];
    assert_eq!(sum_rows(&rows), Ok(BTreeMap::from([(requests.clone(), 1)])));
    let corrupt = vec![(requests.key(1), vec![1, 6, 0])];
    assert!(sum_rows(&corrupt).is_err());
}

#[test]
fn the_latch_stalls_past_rc1s_limit_and_a_commit_clears_it() {
    assert_eq!((stall_limit(100), stall_limit(1_000)), (2_000, 3_000));
    let latch = Latch::default();
    assert!(!latch.stalled(1_000, 1_000_000), "off with no store");
    latch.open(0, 2_000);
    assert!(!latch.stalled(0, 10_000), "nothing unsaved");
    assert!(!latch.stalled(1_000, 3_000));
    assert!(latch.stalled(1_000, 3_001));
    assert!(
        latch.stalled_with(0, || panic!("sticky stall must not read clock")),
        "sticky stall with zero stamps stays true without reading clock"
    );
    latch.committed(4_000);
    assert!(!latch.stalled(0, 9_000));
    latch.holding(5_000);
    assert!(latch.stalled(0, 7_001), "the writer's unsaved batch");
    assert!(
        latch.stalled_with(0, || panic!("already stalled must not read clock")),
        "sticky stall stays true without reading clock"
    );
    latch.committed(8_000);
    assert!(
        !latch.stalled_with(0, || panic!("idle latch must not read clock")),
        "zero unsaved and zero held skips clock read"
    );
    let off = Latch::default();
    assert!(
        !off.stalled_with(1_000, || panic!("off latch must not read clock")),
        "inactive latch skips clock read"
    );
}

#[test]
fn hydrated_money_is_priced_at_read() {
    let cards = vec![(
        "llm".to_owned(),
        busbar_config::RateCard {
            lanes: vec![("chat".to_owned(), vec![("input".to_owned(), 2_000)])],
            fee_minor: 1,
            session_fee_minor: 0,
            invalid_fees: false,
        },
    )];
    let input = cell(Counter::Unit("input".to_owned()));
    assert_eq!(super::super::priced(&cards, &input, 3_000_000), 6_000);
    assert_eq!(
        super::super::priced(&cards, &cell(Counter::Billable), 2),
        20_000_000
    );
    assert_eq!(super::super::priced(&cards, &cell(Counter::Requests), 5), 0);
    assert_eq!(super::super::priced(&[], &input, 3_000_000), 0, "unpriced");
}

#[test]
fn a_budget_cell_is_rc1s_usage_row() {
    let input = Use {
        bucket: "g".to_owned(),
        window: 60,
        lane: "llm\u{1f}chat".to_owned(),
        counter: Counter::Unit("input".to_owned()),
        era: String::new(),
    };
    let key = input.key(9);
    assert_eq!(&key[..5], [b'N', 0, 0, 0, 16]);
    assert_eq!(&key[5..21], b"busbar.nodeuse1\0");
    assert_eq!(&key[21..26], [0, 0, 0, 1, b'g']);
    assert_eq!(Use::parse(&key), Some((input.clone(), 9)));
    assert_eq!(input.member(), ("llm", "chat"));
    let laned = Use {
        counter: Counter::Requests,
        ..input
    };
    assert_eq!(
        Use::parse(&laned.key(9)),
        None,
        "request counters are bucket-level"
    );
}

#[test]
fn a_units_budget_cells_are_its_requests_fee_and_classes_in_each_bucket() {
    let sealed = Sealed {
        seq: 1,
        unit: Unit {
            instance: "llm".into(),
            member: Some("chat".into()),
            classes: vec![("input".into(), 3_000_000)],
            money: true,
            ..Unit::default()
        },
        fee_count: 1,
        ..Sealed::default()
    };
    let cell = |lane: &str, counter| Use {
        bucket: "g".to_owned(),
        window: 60,
        lane: lane.to_owned(),
        counter,
        era: String::new(),
    };
    assert_eq!(
        uses_of(&sealed, &[("g".to_owned(), 60)]),
        vec![
            (cell("", Counter::Requests), 1),
            (
                cell("llm\u{1f}", Counter::Unit("per_request".to_owned())),
                1_000_000
            ),
            (
                cell("llm\u{1f}chat", Counter::Unit("input".to_owned())),
                3_000_000
            ),
        ]
    );
}

#[test]
fn a_fee_on_the_fee_lane_is_priced_at_the_cards_fee() {
    let cards = vec![(
        "llm".to_owned(),
        busbar_config::RateCard {
            lanes: vec![("chat".to_owned(), vec![("input".to_owned(), 2_000)])],
            fee_minor: 1,
            session_fee_minor: 0,
            invalid_fees: false,
        },
    )];
    let fee = Cell {
        lane: String::new(),
        provider: "llm".to_owned(),
        ..cell(Counter::Unit("per_request".to_owned()))
    };
    assert_eq!(super::super::priced(&cards, &fee, 2_000_000), 20_000_000);
}

#[test]
fn a_frozen_shared_metering_row_reads_as_its_cells() {
    let key = framed(
        b'M',
        &[
            b"busbar.meter.v1\0",
            &86_400u64.to_be_bytes(),
            b"vk_1",
            "llm\u{1f}chat".as_bytes(),
            b"openai",
            &0u64.to_be_bytes(),
            b"g",
            b"",
        ],
    );
    let value = br#"{"version":1,"record":{"key_id":"vk_1","lane":"llm\u001fchat","provider":"openai","requests":2,"billable_requests":1,"key_group_at_use":"g","pricing_version":"","priced_from_ms":0,"usage_units":{"input":3}}}"#;
    assert_eq!(
        shared_meter(&key, value),
        Some(vec![
            (cell(Counter::Requests), 2),
            (cell(Counter::Billable), 1),
            (cell(Counter::Unit("input".to_owned())), 3_000_000),
        ]),
        "whole units at scale 0 read as micro-units"
    );
    assert_eq!(shared_meter(&key, br#"{"version":2,"record":{}}"#), None);
    let other = br#"{"version":1,"record":{"key_id":"vk_2","requests":1}}"#;
    assert_eq!(shared_meter(&key, other), None, "a row of another key");
}

#[test]
fn a_frozen_shared_usage_row_reads_as_its_budget_cells() {
    let key = framed(b'U', &[b"busbar.usage.v1\0", b"g", &60u64.to_be_bytes()]);
    let value = br#"{"version":1,"record":{"requests":2,"billable_requests":0,"lanes":[{"scale":6,"lane":"llm\u001fchat","usage_units":{"input":5}}]}}"#;
    let cell = |lane: &str, counter| Use {
        bucket: "g".to_owned(),
        window: 60,
        lane: lane.to_owned(),
        counter,
        era: String::new(),
    };
    assert_eq!(
        shared_use(&key, value),
        Some(vec![
            (cell("", Counter::Requests), 2),
            (cell("llm\u{1f}chat", Counter::Unit("input".to_owned())), 5),
        ])
    );
    assert_eq!(shared_use(&key, b"not json"), None);
}

#[test]
fn the_horizon_never_prunes_the_lifetime_window() {
    assert_eq!(HORIZON_S, 31 * 86_400);
    assert!(!expired(0, 1_000_000));
    assert!(expired(5, 10));
    assert!(!expired(10, 10));
}

#[test]
fn a_keys_own_bucket_is_its_lifetime_window() {
    assert_eq!(
        super::super::budget_buckets(&[], None, Some("vk_1"), None, 100),
        vec![("vk_1".to_owned(), 0)]
    );
    assert!(super::super::budget_buckets(&[], None, None, None, 100).is_empty());
}

#[test]
fn a_group_bucket_id_is_rc1s() {
    assert_eq!(bucket_id("team-a", "month", None), "group:team-a@month");
    assert_eq!(
        bucket_id("team-a", "total", Some(("pool", "fast"))),
        "group:team-a@total#pool:fast"
    );
}

#[test]
fn a_group_charges_one_bucket_per_window_its_limits_count() {
    use busbar_config::{Group, Limit, Metric, Per};
    let group = Group {
        name: "g".to_owned(),
        parent: None,
        limits: vec![
            Limit::new(Metric::Requests, 5, Some(Per::Minute)),
            Limit::new(Metric::Budget, 9, Some(Per::Minute)),
            Limit::new(Metric::Budget, 100, Some(Per::Day)),
            Limit::new(Metric::Concurrent, 2, None),
        ],
    };
    // At midnight the minute and day windows share a timestamp but remain distinct buckets.
    assert_eq!(
        super::super::budget_buckets(&[group], Some("g"), Some("vk_1"), None, 86_400),
        vec![
            ("vk_1".to_owned(), 0),
            ("group:g@minute".to_owned(), 86_400),
            ("group:g@day".to_owned(), 86_400),
        ]
    );
}

#[test]
fn session_fees_write_separate_per_session_cells_and_price_at_session_fee_minor() {
    let sealed = Sealed {
        seq: 1,
        unit: Unit {
            arrived_ms: 90_000_000,
            instance: "llm".into(),
            member: Some("chat".into()),
            provider: Some("openai".into()),
            key: Some("vk_1".to_owned()),
            group: Some("g".to_owned()),
            money: true,
            status: 200,
            session_fees: 1,
            request_fees: Some(1),
            classes: vec![("input".into(), 3_000_000)],
            ..Unit::default()
        },
        fee_count: 2,
        ..Sealed::default()
    };
    let fee_cell = |unit: &str| Cell {
        lane: String::new(),
        provider: "llm".to_owned(),
        ..cell(Counter::Unit(unit.to_owned()))
    };
    let cells = cells_of(&sealed);
    assert_eq!(
        cells,
        vec![
            (cell(Counter::Requests), 1),
            (fee_cell("per_request"), 1_000_000),
            (fee_cell("per_session"), 1_000_000),
            (cell(Counter::Unit("input".to_owned())), 3_000_000),
        ]
    );
    let use_cell = |lane: &str, counter| Use {
        bucket: "g".to_owned(),
        window: 60,
        lane: lane.to_owned(),
        counter,
        era: String::new(),
    };
    let uses = uses_of(&sealed, &[("g".to_owned(), 60)]);
    assert_eq!(
        uses,
        vec![
            (use_cell("", Counter::Requests), 1),
            (
                use_cell("llm\u{1f}", Counter::Unit("per_request".to_owned())),
                1_000_000
            ),
            (
                use_cell("llm\u{1f}", Counter::Unit("per_session".to_owned())),
                1_000_000
            ),
            (
                use_cell("llm\u{1f}chat", Counter::Unit("input".to_owned())),
                3_000_000
            ),
        ]
    );
    let cards = vec![(
        "llm".to_owned(),
        busbar_config::RateCard {
            lanes: vec![("chat".to_owned(), vec![("input".to_owned(), 0)])],
            fee_minor: 1,
            session_fee_minor: 25,
            invalid_fees: false,
        },
    )];
    let meter_total: u128 = cells
        .iter()
        .map(|(c, n)| super::super::priced(&cards, c, n.unsigned_abs()))
        .sum();
    let use_total: u128 = uses
        .iter()
        .map(|(u, n)| super::super::priced_use(&cards, u, n.unsigned_abs()))
        .sum();
    assert_eq!(meter_total, 26 * super::super::NANOS_PER_MINOR);
    assert_eq!(use_total, 26 * super::super::NANOS_PER_MINOR);
}

#[test]
fn writer_evicts_committed_historical_partitions_and_inactive_windows() {
    let (store, _held) = crate::journal::fixture::store("m14-writer-evict");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("open writer");
        let old_day = 86_400u64;
        let today = 10 * 86_400u64;
        let active_win = today;
        let old_win = 2 * 86_400u64;
        let old_cell = Row::Meter(Cell {
            day: old_day,
            ..cell(Counter::Requests)
        });
        let cur_cell = Row::Meter(Cell {
            day: today,
            ..cell(Counter::Requests)
        });
        let old_use = Row::Use(Use {
            bucket: "g".into(),
            window: old_win,
            lane: String::new(),
            counter: Counter::Requests,
            era: String::new(),
        });
        let life_use = Row::Use(Use {
            bucket: "g".into(),
            window: 0,
            lane: String::new(),
            counter: Counter::Requests,
            era: String::new(),
        });
        let mut batch = BTreeMap::new();
        batch.insert(old_cell.clone(), 2);
        batch.insert(cur_cell.clone(), 3);
        batch.insert(old_use.clone(), 1);
        batch.insert(life_use.clone(), 4);
        assert_eq!(writer.tick(|| batch).await, Tick::Committed);
        let cutoff = writer.evict_inactive(today, &[active_win]);
        assert_eq!(cutoff, today);
        assert!(!writer.own.contains_key(&old_cell));
        assert!(writer.own.contains_key(&cur_cell));
        assert!(!writer.own.contains_key(&old_use));
        assert!(writer.own.contains_key(&life_use));
        let reloaded = hydrate_day(&store, old_day, 0).await.expect("reload day");
        assert_eq!(
            reloaded.get(&Cell {
                day: old_day,
                ..cell(Counter::Requests)
            }),
            Some(&2)
        );
    });
}

#[test]
fn noncanonical_partition_index_is_rejected_and_never_double_counts() {
    let day = 86_400u64;
    let canon = index_key(day);
    let val = index_value(day);
    assert_eq!(index_time(&canon, &val), Some(day));
    let extended = framed(b'P', &[&day.to_be_bytes(), b"extra"]);
    assert_eq!(
        index_time(&extended, &val),
        None,
        "index key with extra framed component must be rejected"
    );
}

#[test]
fn pending_delta_overflow_terminates_writer_instead_of_saturating() {
    let (store, _held) = crate::journal::fixture::store("money-keep-overflow");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 9).await.expect("open writer");
        let row = Row::Meter(cell(Counter::Requests));
        writer.carry.insert(row.clone(), i128::MAX - 5);
        let mut second = BTreeMap::new();
        second.insert(row.clone(), 10);
        let outcome = writer.tick(|| second).await;
        assert_eq!(
            outcome,
            Tick::Terminal,
            "overflowing pending delta must stop writer instead of saturating"
        );
        assert!(writer.is_terminal());
    });
}

#[test]
fn fix1_a_batch_whose_total_overflows_keeps_its_deltas_to_name() {
    let (store, _held) = crate::journal::fixture::store("fix1-money-total-overflow");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 9).await.expect("open writer");
        let full = Row::Meter(cell(Counter::Requests));
        let other = Row::Meter(cell(Counter::Billable));
        writer.own.insert(full.clone(), i128::MAX);
        let deltas = BTreeMap::from([(full, 1), (other, 5)]);
        let sent = deltas.clone();
        assert_eq!(writer.tick(|| sent).await, Tick::Terminal);
        assert_eq!(writer.carry, deltas, "stop names what is still carried");
    });
}

#[test]
fn fix1_an_overflowing_delta_does_not_lose_the_others_of_its_tick() {
    let (store, _held) = crate::journal::fixture::store("fix1-money-keep-others");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 9).await.expect("open writer");
        let full = Row::Meter(cell(Counter::Requests));
        let other = Row::Meter(cell(Counter::Billable));
        writer.carry.insert(full.clone(), i128::MAX - 5);
        let sent = BTreeMap::from([(full, 10), (other.clone(), 3)]);
        assert_eq!(writer.tick(|| sent).await, Tick::Terminal);
        assert_eq!(writer.carry.get(&other), Some(&3));
    });
}

#[test]
fn fix1_prune_shared_deletes_a_large_window_in_bounded_commits() {
    let (store, held) = crate::journal::fixture::store("fix1-money-prune-chunks");
    let window = 60u64;
    let namespace = partition(&SHARED_USAGE, &[&window.to_be_bytes()]);
    let value = br#"{"version":1,"record":{"requests":1,"billable_requests":0,"lanes":[]}}"#;
    crate::journal::fixture::run(async {
        let index = [(SHARED_USAGE, index_key(window), Some(index_value(window)))];
        let index = index
            .iter()
            .map(|(ns, key, value)| (*ns, key.clone(), value.as_deref()))
            .collect::<Vec<_>>();
        store.commit_raw(&[], &index).await.expect("the index row");
        let rows = (0..=CHUNK_ROWS)
            .map(|n| {
                let bucket = format!("g{n}");
                let parts: [&[u8]; 3] = [&SHARED_USAGE, bucket.as_bytes(), &window.to_be_bytes()];
                (namespace, framed(b'U', &parts), Some(value.as_slice()))
            })
            .collect::<Vec<_>>();
        for chunk in rows.chunks(64) {
            store.commit_raw(&[], chunk).await.expect("usage rows");
        }
        // The lifetime window and a window inside the horizon are current budgets.
        for live in [0, 2_000] {
            seed_shared(&store, live, value).await;
        }
        let before = crate::audit::lock(&held).generation;
        assert_eq!(
            prune_shared(&store, HORIZON_S + 1_000).await,
            Ok(CHUNK_ROWS as u64 + 1)
        );
        assert_eq!(crate::audit::lock(&held).generation - before, 2);
        let left = scan(&store, namespace, b"U").await.expect("reads");
        assert!(left.is_empty());
        for live in [0u64, 2_000] {
            let kept = partition(&SHARED_USAGE, &[&live.to_be_bytes()]);
            let kept = scan(&store, kept, b"U").await.expect("reads");
            assert_eq!(kept.len(), 1, "window {live} is never pruned");
        }
    });
}

/// One frozen shared usage row of bucket `g` in `window`, with its index row.
async fn seed_shared(store: &CoreStore, window: u64, value: &[u8]) {
    let index = index_value(window);
    let row = framed(b'U', &[&SHARED_USAGE, b"g", &window.to_be_bytes()]);
    let writes = [
        (SHARED_USAGE, index_key(window), Some(index.as_slice())),
        (
            partition(&SHARED_USAGE, &[&window.to_be_bytes()]),
            row,
            Some(value),
        ),
    ];
    store.commit_raw(&[], &writes).await.expect("a shared row");
}

#[test]
fn a_meter_batch_sums_its_units_per_cell_and_bucket() {
    let mut batch = MeterBatch::default();
    let admin = Sealed {
        unit: Unit {
            instance: Cow::Borrowed(ADMIN),
            key: Some("vk_admin".to_owned()),
            money: true,
            ..Unit::default()
        },
        fee_count: 1,
        ..Sealed::default()
    };
    let refused = Sealed {
        unit: Unit {
            instance: Cow::Borrowed("models"),
            key: Some("vk_1".to_owned()),
            end: End::Refused("denied"),
            attempts: 0,
            money: true,
            ..Unit::default()
        },
        ..Sealed::default()
    };
    let buckets = vec![("group:eng@minute".to_owned(), 1_700_000_040u64)];
    batch.add_unit(&admin, &buckets, (1000, "v1", "1699920000@v1"), 10, true);
    batch.add_unit(&refused, &buckets, (1000, "v1", "1699920000@v1"), 11, true);
    assert!(batch.meters.is_empty());
    assert!(batch.uses.is_empty());
    assert_eq!(batch.first_ms, None);

    let unit_a = Sealed {
        unit: Unit {
            instance: Cow::Borrowed("models"),
            key: Some("vk_1".to_owned()),
            group: Some("eng".to_owned()),
            member: Some(std::sync::Arc::from("gpt-4")),
            provider: Some(std::sync::Arc::from("openai")),
            arrived_ms: 1_700_000_050_000,
            money: true,
            session_fees: 1,
            classes: vec![
                (Cow::Borrowed("input_tokens"), 250),
                (Cow::Borrowed("output_tokens"), 750),
            ],
            ..Unit::default()
        },
        fee_count: 3,
        ..Sealed::default()
    };
    let era = (500u64, "v1");
    let day = (unit_a.unit.arrived_ms / 1000) / DAY_S * DAY_S;
    let era_at = format!("{day}@v1");
    batch.add_unit(&unit_a, &buckets, (era.0, era.1, &era_at), 100, true);
    batch.add_unit(&unit_a, &buckets, (era.0, era.1, &era_at), 200, false);
    assert_eq!(batch.first_ms, Some(100));

    let meter = |lane: &str, provider: &str, counter| Cell {
        day,
        key_id: "vk_1".to_owned(),
        lane: lane.to_owned(),
        provider: provider.to_owned(),
        priced_from_ms: era.0,
        group: "eng".to_owned(),
        version: era.1.to_owned(),
        counter,
    };
    let unit = |name: &str| Counter::Unit(name.to_owned());
    // Two of the three fees are per request; both units count twice in the store.
    assert_eq!(
        batch.meters,
        vec![
            (meter("models\u{1f}gpt-4", "openai", Counter::Requests), 2),
            (meter("", "models", unit("per_request")), 4_000_000),
            (meter("", "models", unit("per_session")), 2_000_000),
            (
                meter("models\u{1f}gpt-4", "openai", unit("input_tokens")),
                500
            ),
            (
                meter("models\u{1f}gpt-4", "openai", unit("output_tokens")),
                1_500
            ),
        ]
    );
    let used = |lane: &str, counter: Counter| Use {
        bucket: buckets[0].0.clone(),
        window: buckets[0].1,
        lane: lane.to_owned(),
        era: if counter == Counter::Requests {
            String::new()
        } else {
            era_at.clone()
        },
        counter,
    };
    // Only the first unit counts live: the second was counted when it ended.
    assert_eq!(
        batch.uses,
        vec![
            (used("", Counter::Requests), 2, 1),
            (
                used("models\u{1f}", unit("per_request")),
                4_000_000,
                2_000_000
            ),
            (
                used("models\u{1f}", unit("per_session")),
                2_000_000,
                1_000_000
            ),
            (used("models\u{1f}gpt-4", unit("input_tokens")), 500, 250),
            (used("models\u{1f}gpt-4", unit("output_tokens")), 1_500, 750),
        ]
    );

    let mut overflow = MeterBatch::default();
    for i in 0..MeterBatch::FLUSH_AT {
        let mut unit = unit_a.unit.clone();
        unit.key = Some(format!("vk_{i}"));
        let s = Sealed {
            unit,
            fee_count: unit_a.fee_count,
            ..Sealed::default()
        };
        overflow.add_unit(&s, &[], (0, "", ""), 300 + i as u64, true);
    }
    assert!(overflow.should_flush());
}

type Refusing = fn() -> Result<u32, busbar_plugin_sdk::fail::Fail>;

/// The store's two refusals: its database is at capacity, or it refuses the call outright.
fn full() -> Result<u32, busbar_plugin_sdk::fail::Fail> {
    Ok(busbar_plugin_sdk::store::COMMIT_CAPACITY_REFUSED)
}

fn refused_outright() -> Result<u32, busbar_plugin_sdk::fail::Fail> {
    use busbar_plugin_sdk::fail::{refused, Fail};
    Err(Fail::refused_because(refused::R_DENIED, "read-only"))
}

/// `n` metering cells of one day, each owed `delta`.
fn owed(n: u64, delta: i128) -> BTreeMap<Row, i128> {
    (0..n)
        .map(|i| {
            let row = Row::Meter(Cell {
                key_id: format!("vk_{i}"),
                ..cell(Counter::Requests)
            });
            (row, delta)
        })
        .collect()
}

#[test]
fn a_store_that_refuses_and_recovers_loses_no_money() {
    let cases: [(&str, Refusing); 2] = [
        ("money-refused-full", full),
        ("money-refused-outright", refused_outright),
    ];
    for (name, answer) in cases {
        let (store, held) = crate::journal::fixture::store(name);
        crate::journal::fixture::run(async {
            let mut writer = Writer::open(&store, 7).await.expect("open writer");
            let mut left = 60;
            crate::audit::lock(&held).on_commit = Some(Box::new(move |_| {
                left -= 1;
                (left >= 0).then(answer)
            }));
            let mut taken = Some(owed(5, 3));
            for _ in 0..400 {
                writer.tick(|| taken.take().unwrap_or_default()).await;
                if !writer.has_pending() {
                    break;
                }
            }
            assert!(!writer.is_terminal(), "{name}");
            assert!(!writer.has_pending(), "{name}: every delta is committed");
            assert!(!writer.has_unbilled(), "{name}: no cell was dropped");
            let stored = hydrate_day(&store, 86_400, 0).await.expect("reads");
            assert_eq!(stored.len(), 5, "{name}");
            assert!(stored.values().all(|n| *n == 3), "{name}: {stored:?}");
        });
    }
}

#[test]
fn a_tick_that_commits_before_it_is_deferred_reports_progress() {
    let (store, held) = crate::journal::fixture::store("money-partial-progress");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("open writer");
        writer.rows = 1;
        let mut commits = 0;
        crate::audit::lock(&held).on_commit = Some(Box::new(move |_| {
            use busbar_plugin_sdk::fail::{failed, Fail};
            commits += 1;
            (commits > 1).then(|| Err(Fail::failed_because(failed::F_UNAVAILABLE, "away")))
        }));
        assert_eq!(writer.tick(|| owed(2, 1)).await, Tick::Committed);
        assert!(writer.has_pending(), "the second batch still waits");
        assert_eq!(writer.tick(BTreeMap::new).await, Tick::Held);
    });
}

#[test]
fn a_halved_batch_grows_back_once_the_store_takes_it() {
    let (store, _held) = crate::journal::fixture::store("money-batch-regrows");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("open writer");
        writer.rows = 1;
        assert_eq!(writer.tick(|| owed(600, 1)).await, Tick::Committed);
        assert_eq!(writer.rows, CHUNK_ROWS);
    });
}

#[test]
fn a_wanted_window_is_read_without_the_partition_index() {
    let (store, _held) = crate::journal::fixture::store("money-hydrate-no-index");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("open writer");
        let used = Use {
            bucket: "g".to_owned(),
            window: 60,
            lane: String::new(),
            counter: Counter::Requests,
            era: String::new(),
        };
        let owed = BTreeMap::from([(Row::Use(used.clone()), 4)]);
        assert_eq!(writer.tick(|| owed).await, Tick::Committed);
        // An index the read depended on would stop at this row, and grow with every window ever written.
        let junk = [(USAGE, framed(b'P', &[b"junk"]), Some(&b"junk"[..]))];
        store.commit_raw(&[], &junk).await.expect("an index row");
        let (_, uses) = hydrate(&store, (0, &[60, 60, 120]), 0)
            .await
            .expect("the window reads");
        assert_eq!(uses, BTreeMap::from([(used, 4)]), "read once");
    });
}

fn used(window: u64) -> Use {
    Use {
        bucket: "g".to_owned(),
        window,
        lane: String::new(),
        counter: Counter::Requests,
        era: String::new(),
    }
}

/// Ticks `writer` until it owes nothing, or `most` times.
async fn settle(writer: &mut Writer<'_>, deltas: BTreeMap<Row, i128>, most: usize) {
    let mut taken = Some(deltas);
    for _ in 0..most {
        writer.tick(|| taken.take().unwrap_or_default()).await;
        if !writer.has_pending() {
            return;
        }
    }
}

#[test]
fn only_the_cell_a_committing_store_keeps_refusing_is_dropped() {
    let (store, held) = crate::journal::fixture::store("money-poison-cell");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("open writer");
        let deltas = owed(9, 2);
        let poison = deltas.keys().nth(4).expect("a cell").key(7);
        crate::audit::lock(&held).on_commit = Some(Box::new(move |keys: &[Vec<u8>]| {
            keys.contains(&poison).then(refused_outright)
        }));
        settle(&mut writer, deltas, 200).await;
        assert!(!writer.has_pending() && !writer.is_terminal());
        assert!(writer.has_unbilled(), "the refused cell is named");
        let stored = hydrate_day(&store, 86_400, 0).await.expect("reads");
        assert_eq!(stored.len(), 8, "every other cell is billed");
    });
}

#[test]
fn a_store_that_takes_only_the_watermark_refuses_money_not_a_cell() {
    // A full or restricted database may still take the watermark's overwrite, and no new row.
    let cases: [(&str, Refusing); 2] = [
        ("money-rows-full", full),
        ("money-rows-refused", refused_outright),
    ];
    for (name, answer) in cases {
        let (store, held) = crate::journal::fixture::store(name);
        crate::journal::fixture::run(async {
            let mut writer = Writer::open(&store, 7).await.expect("open writer");
            crate::audit::lock(&held).on_commit = Some(Box::new(move |keys: &[Vec<u8>]| {
                (keys.len() > 1).then(answer)
            }));
            let mut taken = Some(owed(3, 2));
            for _ in 0..100 {
                let tick = writer.tick(|| taken.take().unwrap_or_default()).await;
                assert_eq!(tick, Tick::Held, "{name}: no money applied");
            }
            assert!(!writer.has_unbilled(), "{name}: nothing is dropped");
            crate::audit::lock(&held).on_commit = None;
            settle(&mut writer, BTreeMap::new(), 20).await;
            assert!(!writer.has_pending() && !writer.has_unbilled(), "{name}");
            let stored = hydrate_day(&store, 86_400, 0).await.expect("reads");
            assert_eq!(stored.len(), 3, "{name}");
        });
    }
}

#[test]
fn a_refusal_of_a_batch_that_applied_adopts_it() {
    let (store, _held) = crate::journal::fixture::store("money-refused-applied");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("open writer");
        writer.carry = owed(2, 5);
        writer.held = writer.batch().expect("a batch");
        assert!(matches!(writer.send().await, Sent::Applied));
        assert_eq!(writer.refused(None).await, Tick::Committed);
        assert_eq!(writer.mark.seq, 1);
        assert!(!writer.has_pending(), "nothing is carried twice");
        assert_eq!(writer.tick(|| owed(2, 1)).await, Tick::Committed);
        let stored = hydrate_day(&store, 86_400, 0).await.expect("reads");
        assert!(stored.values().all(|n| *n == 6), "{stored:?}");
    });
}

#[test]
fn a_late_delta_adds_to_the_total_evicted_from_memory() {
    let (store, _held) = crate::journal::fixture::store("money-late-delta");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("open writer");
        let (old, window) = (Row::Meter(cell(Counter::Requests)), Row::Use(used(60)));
        let both = |n| BTreeMap::from([(old.clone(), n), (window.clone(), n)]);
        assert_eq!(writer.tick(|| both(40)).await, Tick::Committed);
        writer.evict_inactive(10 * DAY_S, &[]);
        assert!(writer.own.is_empty() && writer.indexed.is_empty());
        assert_eq!(writer.tick(|| both(2)).await, Tick::Committed);
        let (meters, uses) = hydrate(&store, (86_400, &[60]), 0).await.expect("reads");
        assert_eq!(meters.get(&cell(Counter::Requests)), Some(&42));
        assert_eq!(uses.get(&used(60)), Some(&42));
    });
}

#[test]
fn a_nodes_own_rows_are_left_out_of_its_siblings_sum() {
    let requests = cell(Counter::Requests);
    let rows = vec![
        (requests.key(7), encode_total(&requests.counter, 2)),
        (requests.key(8), encode_total(&requests.counter, 5)),
    ];
    let siblings = sum(&rows, Cell::parse, |cell| &cell.counter, 7);
    assert_eq!(siblings, Ok(BTreeMap::from([(requests, 5)])));
}

#[test]
fn node_rows_past_the_horizon_go_with_their_index_a_bounded_pass_at_a_time() {
    let (store, _held) = crate::journal::fixture::store("money-prune-nodes");
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("open writer");
        let expired = (1..=PRUNE_WINDOWS as u64 + 1).map(|n| n * 60);
        let live = [0, HORIZON_S];
        let deltas: BTreeMap<Row, i128> = expired
            .chain(live)
            .map(|window| (Row::Use(used(window)), 1))
            .chain(owed(1, 1))
            .collect();
        assert_eq!(writer.tick(|| deltas).await, Tick::Committed);
        let now = 2 * HORIZON_S;
        assert_eq!(prune_nodes(&store, now).await, Ok(true), "more may wait");
        assert_eq!(prune_nodes(&store, now).await, Ok(false));
        let index = scan(&store, USAGE, b"P").await.expect("reads");
        let left: Vec<_> = index.iter().filter_map(|(k, v)| index_time(k, v)).collect();
        assert_eq!(left, live, "lifetime and current windows stay");
        let (meters, uses) = hydrate(&store, (86_400, &[0, 60, HORIZON_S]), 0)
            .await
            .expect("reads");
        assert_eq!(uses.len(), 2);
        assert_eq!(meters.len(), 1, "metering is the operator's to retain");
    });
}

#[test]
fn the_latch_reads_the_monotonic_clock() {
    let latch = Latch::default();
    // Read against the wall clock, these stamps would be decades old.
    latch.open(mono_ms(), 60_000);
    latch.stamp(mono_ms());
    assert!(!latch.is_stalled());
    let (first, second) = (mono_ms(), mono_ms());
    assert!(second >= first);
}

/// The `/records` rows of `ended`: one unit of `instance` per end, each with one billed class.
fn recorded(ledger: &Ledger, instance: &'static str, ended: &[End]) -> String {
    for end in ended {
        ledger.seal(Unit {
            instance: instance.into(),
            classes: vec![("input".into(), 1_000_000)],
            end: *end,
            ..Unit::default()
        });
    }
    ledger.records("").expect("the records")
}

#[test]
fn a_record_of_an_unknown_instance_names_no_category() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.set_instances(vec!["llm".to_owned()]);
    let page = recorded(&ledger, "gone", &[End::Completed]);
    assert!(page.contains(r#""category":null,"kind":null"#), "{page}");
    let page = recorded(&ledger, "llm", &[End::Completed]);
    let known = r#""category":"plane","kind":"llm""#;
    assert!(page.contains(known), "{page}");
}

#[test]
fn a_record_names_the_step_and_the_side_a_refusal_is_of() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    let cases = [
        ("not_found", "route", "client"),
        ("denied", "approve", "policy"),
        ("unpriced_class", "admit", "client"),
        ("durability_unavailable", "admit", "engine"),
        ("rate_limited", "admit", "policy"),
    ];
    let ended = cases.map(|(code, ..)| End::Refused(code));
    let page = recorded(&ledger, "llm", &ended);
    for (code, stage, side) in cases {
        let reason = format!(r#"{{"stage":"{stage}","code":"{code}","class":"{side}"}}"#);
        assert!(page.contains(&reason), "{reason} is not in {page}");
    }
}

#[test]
fn a_usage_day_the_store_cannot_read_says_why() {
    let (store, _held) = crate::journal::fixture::store("usage-day-corrupt");
    let ledger = Ledger::new(Vec::new(), Vec::new());
    crate::journal::fixture::run(async {
        let day = partition(&SHARED_METERING, &[&86_400u64.to_be_bytes()]);
        let key = framed(b'M', &[&SHARED_METERING, b"cut short"]);
        let row = [(day, key, Some(&b"x"[..]))];
        store.commit_raw(&[], &row).await.expect("the row");
        let read = ledger
            .usage_query(Some(&store), "window=86400", &|_| None)
            .await;
        let why = "failed to load historical metering day: a shared ledger row does not read";
        assert_eq!(read, Err(("store_unavailable", why.to_owned())));
    });
}

#[test]
fn a_usage_row_without_a_class_names_no_classes() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.seal(Unit {
        instance: "llm".into(),
        member: Some("chat".into()),
        key: Some("vk_1".to_owned()),
        arrived_ms: 86_400_000 + 5_000,
        counted: true,
        status: 200,
        ..Unit::default()
    });
    let page = crate::journal::fixture::run(ledger.usage_query(None, "window=86400", &|_| None));
    let page = page.expect("the day");
    let total = r#""total":{"requests":1,"spend_micros":0}"#;
    assert!(page.contains(total), "{page}");
    assert!(!page.contains("classes"), "{page}");
}
