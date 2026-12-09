// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B1: the money tail's encoding is canonical, versioned and strictly decoded.

use super::*;
use crate::governance::metering_bucket;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

const NOW: u64 = 1_700_000_000;

fn dated(era: RawRateEra) -> Option<String> {
    Some(cohort_tag(BudgetEra::at(era, NOW)))
}

fn cell(bucket: &str, segment: Segment) -> CellKey {
    CellKey {
        bucket: bucket.into(),
        window: 0,
        segment,
    }
}

fn widgets(era: Option<String>) -> Segment {
    Segment::Unit {
        lane: "widget-lane".into(),
        unit: "widgets".into(),
        era,
    }
}

fn meter(key: &str, pricing: Option<&MeteringPricingV1>) -> MeterIdentity {
    MeterIdentity {
        common: (
            key.into(),
            metering_bucket(NOW),
            "widget-lane".into(),
            "widget-works".into(),
            7,
            "widget-group".into(),
            EntryId([3; 12]).metering_version(),
        ),
        role: pricing.map(MeteringPricingV1::identity),
    }
}

/// A tail with every kind of fact: requests, a dated fee, an undated fee, a fractional dated unit,
/// a refund (negative), and three metering rows (legacy, selected usage, selected fee).
fn sample() -> MoneyTail {
    let era = RawRateEra::entry(7, EntryId([3; 12]));
    let mut tail = MoneyTail::new();
    for bucket in ["group:widgets@day", "vk_widgets"] {
        tail.add_cell(cell(bucket, Segment::Requests), 1).unwrap();
        tail.add_cell(cell(bucket, Segment::Fee { era: dated(era) }), 1)
            .unwrap();
        tail.add_cell(cell(bucket, Segment::Fee { era: None }), -1)
            .unwrap();
        tail.add_cell(
            cell(bucket, widgets(dated(era))),
            Count::parse("1.000001").unwrap().micros(),
        )
        .unwrap();
    }
    tail.add_meter(
        meter("vk_widgets", None),
        MeterDelta {
            pricing: None,
            requests: 1,
            usage_units: [("widgets".into(), Count::parse("0.5").unwrap())].into(),
        },
    )
    .unwrap();
    let usage = MeteringPricingV1::SelectedUsage;
    tail.add_meter(
        meter("vk_widgets", Some(&usage)),
        MeterDelta {
            pricing: Some(usage),
            requests: 0,
            usage_units: [("gadgets".into(), Count::ONE)].into(),
        },
    )
    .unwrap();
    let fee = MeteringPricingV1::SelectedFee {
        lane: Some("widget-fees".into()),
        charged: 1,
        refunded: 0,
        unknown: 0,
    };
    tail.add_meter(
        meter("vk_widgets", Some(&fee)),
        MeterDelta {
            pricing: Some(fee),
            requests: 0,
            usage_units: BTreeMap::new(),
        },
    )
    .unwrap();
    tail
}

fn encoded(tail: &MoneyTail) -> Vec<u8> {
    let mut out = Vec::new();
    tail.encode_into(&mut out).expect("the tail encodes");
    out
}

#[test]
fn a_tail_round_trips_byte_for_byte() {
    let tail = sample();
    let bytes = encoded(&tail);
    assert_eq!(bytes[0], TAIL_VERSION);
    let decoded = MoneyTail::decode(&bytes).expect("its own encoding decodes");
    assert_eq!(decoded, tail);
    assert_eq!(encoded(&decoded), bytes, "the encoding is canonical");
    let empty = MoneyTail::new();
    assert_eq!(encoded(&empty), [TAIL_VERSION, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(MoneyTail::decode(&encoded(&empty)), Ok(empty));
}

#[test]
fn an_encoding_appends_and_a_refused_one_leaves_the_buffer_as_it_was() {
    let mut out = vec![0xAA];
    sample().encode_into(&mut out).unwrap();
    assert_eq!(out[0], 0xAA);
    assert_eq!(MoneyTail::decode(&out[1..]), Ok(sample()));

    let mut huge = MoneyTail::new();
    for n in 0..MAX_TAIL_CELLS as u64 + 1 {
        let key = CellKey {
            bucket: "group:widgets@day".into(),
            window: n,
            segment: Segment::Requests,
        };
        huge.add_cell(key, 1).unwrap();
    }
    let mut out = vec![0xBB];
    assert_eq!(huge.encode_into(&mut out), Err(TailError::TooLarge));
    assert_eq!(out, [0xBB]);
}

#[test]
fn an_unknown_version_is_refused() {
    let mut bytes = encoded(&sample());
    for version in (0..=u8::MAX).filter(|v| ![TAIL_VERSION, TAIL_VERSION_UNREAD].contains(v)) {
        bytes[0] = version;
        assert_eq!(MoneyTail::decode(&bytes), Err(TailError::Version(version)));
    }
}

#[test]
fn every_truncation_and_any_trailing_byte_is_refused() {
    let bytes = encoded(&sample());
    for end in 0..bytes.len() {
        assert_eq!(
            MoneyTail::decode(&bytes[..end]),
            Err(TailError::Truncated),
            "a tail cut at {end} of {} bytes",
            bytes.len()
        );
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(MoneyTail::decode(&longer), Err(TailError::Trailing));
}

#[test]
fn an_oversized_input_is_refused_before_it_is_read() {
    let bytes = vec![TAIL_VERSION; MAX_TAIL_BYTES + 1];
    assert_eq!(MoneyTail::decode(&bytes), Err(TailError::TooLarge));
}

#[test]
fn a_declared_count_past_its_bound_is_refused() {
    let mut bytes = vec![TAIL_VERSION];
    bytes.extend_from_slice(&(MAX_TAIL_CELLS as u32 + 1).to_be_bytes());
    assert_eq!(MoneyTail::decode(&bytes), Err(TailError::TooLarge));

    let mut bytes = vec![TAIL_VERSION, 0, 0, 0, 0];
    bytes.extend_from_slice(&(MAX_TAIL_METERS as u32 + 1).to_be_bytes());
    assert_eq!(MoneyTail::decode(&bytes), Err(TailError::TooLarge));

    let mut bytes = vec![TAIL_VERSION, 0, 0, 0, 1];
    bytes.extend_from_slice(&(MAX_TAIL_TEXT as u32 + 1).to_be_bytes());
    assert_eq!(MoneyTail::decode(&bytes), Err(TailError::TooLarge));

    let long = "w".repeat(MAX_TAIL_TEXT + 1);
    let mut tail = MoneyTail::new();
    assert_eq!(
        tail.add_cell(cell(&long, Segment::Requests), 1),
        Err(TailError::TooLarge)
    );
    assert!(tail.is_empty());
}

/// Raw cells, written in the order given, behind a version and a cell count, with no meters.
fn raw(cells: &[(&CellKey, i128)]) -> Vec<u8> {
    let mut out = vec![TAIL_VERSION];
    out.extend_from_slice(&(cells.len() as u32).to_be_bytes());
    for (key, delta) in cells {
        put_cell(&mut out, key, *delta).unwrap();
    }
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

#[test]
fn rows_out_of_order_or_repeated_are_refused() {
    let a = cell("group:a", Segment::Requests);
    let b = cell("group:b", Segment::Requests);
    assert!(MoneyTail::decode(&raw(&[(&a, 1), (&b, 1)])).is_ok());
    assert_eq!(
        MoneyTail::decode(&raw(&[(&b, 1), (&a, 1)])),
        Err(TailError::Order)
    );
    assert_eq!(
        MoneyTail::decode(&raw(&[(&a, 1), (&a, 1)])),
        Err(TailError::Order)
    );
}

#[test]
fn a_zero_delta_is_refused_on_the_wire_and_dropped_when_built() {
    let a = cell("group:a", Segment::Requests);
    assert_eq!(MoneyTail::decode(&raw(&[(&a, 0)])), Err(TailError::Zero));
    let mut tail = MoneyTail::new();
    tail.add_cell(a.clone(), 0).unwrap();
    assert!(tail.is_empty());
    tail.add_cell(a.clone(), 1).unwrap();
    tail.add_cell(a, -1).unwrap();
    assert!(
        tail.is_empty(),
        "a refund within the unit nets its cell away"
    );
}

#[test]
fn an_era_tag_must_be_a_canonical_dated_cohort() {
    let era = RawRateEra::entry(7, EntryId([3; 12]));
    let good = cell("group:a", widgets(dated(era)));
    assert!(MoneyTail::decode(&raw(&[(&good, 1)])).is_ok());
    // A legacy start written as today's tag is dated too.
    let legacy = cell(
        "group:a",
        Segment::Fee {
            era: Some("7".into()),
        },
    );
    assert!(MoneyTail::decode(&raw(&[(&legacy, 1)])).is_ok());
    for tag in ["0", "007", "", "widgets", "busbar.budget-day.v1:1:7"] {
        let bad = cell(
            "group:a",
            Segment::Fee {
                era: Some(tag.into()),
            },
        );
        assert_eq!(
            MoneyTail::decode(&raw(&[(&bad, 1)])),
            Err(TailError::Era),
            "era tag {tag:?}"
        );
        let mut tail = MoneyTail::new();
        assert_eq!(tail.add_cell(bad, 1), Err(TailError::Era), "{tag:?}");
    }
}

#[test]
fn an_unknown_tag_or_bad_text_is_refused() {
    let a = cell("group:a", Segment::Requests);
    let mut bytes = raw(&[(&a, 1)]);
    // The segment tag follows the version, the count, the bucket text and the window.
    let at = 1 + 4 + 4 + "group:a".len() + 8;
    assert_eq!(bytes[at], 0);
    bytes[at] = 9;
    assert_eq!(MoneyTail::decode(&bytes), Err(TailError::Tag(9)));

    let mut bytes = raw(&[(&a, 1)]);
    bytes[1 + 4 + 4] = 0xFF;
    assert_eq!(MoneyTail::decode(&bytes), Err(TailError::Utf8));
}

#[test]
fn a_metering_row_today_s_accumulator_refuses_is_refused() {
    let usage = MeteringPricingV1::SelectedUsage;
    let mut tail = MoneyTail::new();
    // A selected usage row counts no request.
    assert_eq!(
        tail.add_meter(
            meter("vk_widgets", Some(&usage)),
            MeterDelta {
                pricing: Some(usage.clone()),
                requests: 1,
                usage_units: [("widgets".into(), Count::ONE)].into(),
            },
        ),
        Err(TailError::Meter(CountError::Malformed))
    );
    // The role is the pricing's identity.
    assert_eq!(
        tail.add_meter(
            meter("vk_widgets", None),
            MeterDelta {
                pricing: Some(usage),
                requests: 0,
                usage_units: [("widgets".into(), Count::ONE)].into(),
            },
        ),
        Err(TailError::Meter(CountError::Malformed))
    );
    // Metering is never negative, and a row counts something.
    assert_eq!(
        tail.add_meter(
            meter("vk_widgets", None),
            MeterDelta {
                pricing: None,
                requests: 1,
                usage_units: [("widgets".into(), Count::from_micros(-1))].into(),
            },
        ),
        Err(TailError::Meter(CountError::Negative))
    );
    assert_eq!(
        tail.add_meter(meter("vk_widgets", None), MeterDelta::default()),
        Err(TailError::Zero)
    );
    assert!(tail.is_empty(), "a refused row adds nothing");
}

#[test]
fn metering_rows_of_one_identity_sum_as_today() {
    let mut tail = MoneyTail::new();
    let half = MeterDelta {
        pricing: None,
        requests: 1,
        usage_units: [("widgets".into(), Count::parse("0.5").unwrap())].into(),
    };
    tail.add_meter(meter("vk_widgets", None), half.clone())
        .unwrap();
    tail.add_meter(meter("vk_widgets", None), half.clone())
        .unwrap();
    let (_, row) = tail.meters().next().unwrap();
    assert_eq!(row.requests, 2);
    assert_eq!(row.usage_units["widgets"], Count::ONE);

    // The same sum as today's accumulator.
    let mut today = MeterCounts::from(&half);
    today.try_merge(&MeterCounts::from(&half)).unwrap();
    assert_eq!(MeterDelta::from(&today), *row);
}

#[test]
fn segments_mirror_today_s_usage_segments_one_to_one() {
    let era = RawRateEra::entry(7, EntryId([3; 12]));
    for segment in [
        Segment::Requests,
        Segment::Fee { era: None },
        Segment::Fee { era: dated(era) },
        widgets(None),
        widgets(dated(era)),
    ] {
        let today = UsageSegment::from(&segment);
        assert_eq!(Segment::from(&today), segment);
    }
    // The same order as today's segment map.
    let mut today = [
        UsageSegment::from(&widgets(dated(era))),
        UsageSegment::from(&Segment::Fee { era: None }),
        UsageSegment::Requests,
    ];
    today.sort();
    let ours: Vec<Segment> = today.iter().map(Segment::from).collect();
    assert_eq!(
        ours,
        [
            Segment::Requests,
            Segment::Fee { era: None },
            widgets(dated(era))
        ]
    );
}

fn tail_of_meters(n: usize) -> MoneyTail {
    let mut tail = MoneyTail::new();
    for i in 0..n {
        tail.add_meter(
            meter(&format!("vk_{i:03}"), None),
            MeterDelta {
                pricing: None,
                requests: 1,
                usage_units: BTreeMap::new(),
            },
        )
        .unwrap();
    }
    tail
}

/// A tail carries at most 64 metering rows: 64 encode and decode, 65 are refused on encode, and an encoding
/// that declares 65 is refused on decode.
#[test]
fn max_tail_meters_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_TAIL_METERS, 64);
    let at = tail_of_meters(64);
    let bytes = encoded(&at);
    assert_eq!(MoneyTail::decode(&bytes), Ok(at));
    let over = tail_of_meters(65);
    let mut out = vec![0xCC];
    assert_eq!(over.encode_into(&mut out), Err(TailError::TooLarge));
    assert_eq!(
        out,
        [0xCC],
        "a refused encoding leaves the buffer as it was"
    );
    // No cells: version u8, cell count u32 = 0, then the meter count u32.
    let mut forged = bytes.clone();
    forged[5..9].copy_from_slice(&65u32.to_be_bytes());
    assert_eq!(MoneyTail::decode(&forged), Err(TailError::TooLarge));
    let mut exact = bytes;
    exact[5..9].copy_from_slice(&64u32.to_be_bytes());
    assert!(MoneyTail::decode(&exact).is_ok());
}

fn meter_of_classes(n: usize) -> (MeterIdentity, MeterDelta) {
    (
        meter("vk_widgets", None),
        MeterDelta {
            pricing: None,
            requests: 1,
            usage_units: (0..n)
                .map(|i| (format!("class-{i:03}"), Count::ONE))
                .collect(),
        },
    )
}

/// One metering row carries at most 256 unit classes: 256 are admitted and round-trip, 257 are refused.
#[test]
fn max_meter_units_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_METER_UNITS, 256);
    let mut at = MoneyTail::new();
    let (identity, delta) = meter_of_classes(256);
    at.add_meter(identity, delta)
        .expect("256 classes are admitted");
    assert_eq!(MoneyTail::decode(&encoded(&at)), Ok(at));
    let mut over = MoneyTail::new();
    let (identity, delta) = meter_of_classes(257);
    assert_eq!(over.add_meter(identity, delta), Err(TailError::TooLarge));
    assert!(over.is_empty());
}

/// LIM-MAX_METER_UNITS: a metering row of exactly MAX_METER_UNITS unit classes is admitted and
/// round-trips.
#[test]
fn lim_max_meter_units_at_limit_accepted() {
    let mut at = MoneyTail::new();
    let (identity, delta) = meter_of_classes(MAX_METER_UNITS);
    at.add_meter(identity, delta)
        .expect("exactly the bound of classes is admitted");
    assert_eq!(MoneyTail::decode(&encoded(&at)), Ok(at));
}

/// LIM-MAX_METER_UNITS: a metering row of MAX_METER_UNITS + 1 unit classes is refused and the tail
/// stays empty.
#[test]
fn lim_max_meter_units_over_limit_refused() {
    let mut over = MoneyTail::new();
    let (identity, delta) = meter_of_classes(MAX_METER_UNITS + 1);
    assert_eq!(over.add_meter(identity, delta), Err(TailError::TooLarge));
    assert!(over.is_empty());
}

/// A tail whose canonical encoding is exactly `MAX_TAIL_BYTES` + `extra` bytes: 15 request cells
/// under a bucket name of `MAX_TAIL_TEXT` bytes (4 + 4096 + 8 + 1 + 16 = 4125 bytes each), then a
/// usage-unread reason that fills the rest (version 1 + cell count 4 + meter count 4 + 4).
fn tail_of_encoded_len(extra: usize) -> MoneyTail {
    const CELLS: usize = 15;
    let per_cell = 4 + MAX_TAIL_TEXT + 8 + 1 + 16;
    let fixed = 1 + 4 + CELLS * per_cell + 4 + 4;
    let bucket = "b".repeat(MAX_TAIL_TEXT);
    let mut tail = MoneyTail::new();
    for window in 0..CELLS as u64 {
        let key = CellKey {
            bucket: bucket.clone(),
            window,
            segment: Segment::Requests,
        };
        tail.add_cell(key, 1).expect("a cell within every bound");
    }
    tail.mark_unread(&"r".repeat(MAX_TAIL_BYTES + extra - fixed))
        .expect("a reason within the text bound");
    tail
}

/// LIM-MAX_TAIL_BYTES: a tail whose encoding is exactly `MAX_TAIL_BYTES` (64 KiB) encodes and
/// round-trips; one byte more is refused by the encoder (leaving the buffer as it was) and, as the
/// same well-formed bytes with a one-byte-longer reason, by the decoder before it is read.
#[test]
fn lim_max_tail_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_TAIL_BYTES, 64 * 1024);
    let at = tail_of_encoded_len(0);
    let bytes = encoded(&at);
    assert_eq!(bytes.len(), MAX_TAIL_BYTES);
    assert_eq!(MoneyTail::decode(&bytes), Ok(at));

    let over = tail_of_encoded_len(1);
    let mut out = vec![9u8];
    assert_eq!(over.encode_into(&mut out), Err(TailError::TooLarge));
    assert_eq!(out, [9u8], "a refused encoding leaves the buffer as it was");

    // The same bytes, the reason one byte longer: well-formed, but one byte past the bound.
    let reason_len = bytes.len() - 13 - 15 * (4 + MAX_TAIL_TEXT + 8 + 1 + 16);
    let prefix_at = bytes.len() - reason_len - 4;
    let mut longer = bytes;
    longer[prefix_at..prefix_at + 4].copy_from_slice(&(reason_len as u32 + 1).to_be_bytes());
    longer.push(b'r');
    assert_eq!(longer.len(), MAX_TAIL_BYTES + 1);
    assert_eq!(MoneyTail::decode(&longer), Err(TailError::TooLarge));
}
