// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B2: the outbox item. A tail beside a line round-trips through the item's encoding; a line
//! is the same bytes with or without a tail; the sealed range yields the tails of exactly its
//! lines, in order, nothing beyond them; a trailing tail-only item is never stranded.

use super::*;
use busbar_contract::count::Count;

/// A line as the core hands it over: its bytes stand for the root's `AuditInputs`.
type Line = Vec<u8>;

fn tail(bucket: &str, n: i128) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: bucket.into(),
            window: 86_400,
            segment: Segment::Unit {
                lane: "widget-lane".into(),
                unit: "widgets".into(),
                era: None,
            },
        },
        n,
    )
    .unwrap();
    tail.add_cell(
        CellKey {
            bucket: bucket.into(),
            window: 86_400,
            segment: Segment::Requests,
        },
        1,
    )
    .unwrap();
    tail
}

fn line(text: &str) -> Line {
    text.as_bytes().to_vec()
}

#[test]
fn a_tail_beside_a_line_round_trips_through_the_item() {
    let money = tail("vk_widgets", Count::parse("1.5").unwrap().micros());
    let item = OutboxItem::line_with(line("unit 1"), &money).unwrap();
    let carried = item.tail().expect("the tail rides beside the line");
    assert_eq!(carried.decode().unwrap(), money);
    let mut expected = Vec::new();
    money.encode_into(&mut expected).unwrap();
    assert_eq!(carried.as_bytes(), &expected[..], "the canonical encoding");

    let alone = OutboxItem::<Line>::tail_only(7, &money).unwrap().unwrap();
    assert_eq!(alone.tail().unwrap().decode().unwrap(), money);
    assert_eq!(alone.audit_line(), None);
    assert_eq!(alone.mono(|_| 0), 7);
}

#[test]
fn an_item_without_a_tail_is_today_s_line_byte_for_byte() {
    let today = line("the signed body of unit 1");
    let plain = OutboxItem::line(today.clone());
    assert_eq!(plain.tail(), None);
    assert_eq!(plain.audit_line(), Some(&today));
    let empty = OutboxItem::line_with(today.clone(), &MoneyTail::new()).unwrap();
    assert_eq!(empty, plain, "an empty tail rides as none");
    let with = OutboxItem::line_with(today.clone(), &tail("vk_widgets", 5)).unwrap();
    assert_eq!(
        with.audit_line(),
        Some(&today),
        "the tail never touches the line"
    );
    assert_eq!(plain.into_line(), Some(today.clone()));
    assert_eq!(with.into_line(), Some(today));
    assert_eq!(
        OutboxItem::<Line>::tail_only(1, &MoneyTail::new()).unwrap(),
        None,
        "a tail that moves nothing is no item"
    );
}

#[test]
fn the_sealed_range_yields_exactly_its_tails_in_order() {
    // line 1 (tail a), tail-only b, line 2 (no tail), line 3 (tail c), tail-only d, line 4 (tail e)
    let (a, b, c, d, e) = (
        tail("a", 1),
        tail("b", 2),
        tail("c", 3),
        tail("d", 4),
        tail("e", 5),
    );
    let items: Vec<OutboxItem<Line>> = vec![
        OutboxItem::line_with(line("1"), &a).unwrap(),
        OutboxItem::tail_only(2, &b).unwrap().unwrap(),
        OutboxItem::line(line("2")),
        OutboxItem::line_with(line("3"), &c).unwrap(),
        OutboxItem::tail_only(4, &d).unwrap().unwrap(),
        OutboxItem::line_with(line("4"), &e).unwrap(),
    ];
    let range = |lines: std::ops::Range<usize>| decode_range(&items, lines).unwrap();
    assert_eq!(range(0..1), vec![a.clone()], "line 1 only");
    assert_eq!(
        range(1..3),
        vec![b.clone(), c.clone()],
        "a tail-only item rides with the next line"
    );
    assert_eq!(range(3..4), vec![d.clone(), e.clone()]);
    assert_eq!(range(0..4), vec![a.clone(), b.clone(), c.clone(), d, e]);
    assert_eq!(
        range(1..1),
        Vec::<MoneyTail>::new(),
        "an empty range holds nothing"
    );

    // The fold of the whole range is the merge of the folds of its parts.
    let whole = fold(range(0..4).iter()).unwrap();
    let mut parts = fold(range(0..2).iter()).unwrap();
    parts.merge(&fold(range(2..4).iter()).unwrap()).unwrap();
    assert_eq!(whole, parts);
}

#[test]
fn a_trailing_tail_only_item_rides_with_the_range_that_reaches_the_last_line() {
    let (a, z) = (tail("a", 1), tail("z", 9));
    let items: Vec<OutboxItem<Line>> = vec![
        OutboxItem::line_with(line("1"), &a).unwrap(),
        OutboxItem::line(line("2")),
        OutboxItem::tail_only(9, &z).unwrap().unwrap(),
    ];
    assert_eq!(decode_range(&items, 0..1).unwrap(), vec![a.clone()]);
    assert_eq!(
        decode_range(&items, 1..2).unwrap(),
        vec![z.clone()],
        "never stranded"
    );
    assert_eq!(decode_range(&items, 0..2).unwrap(), vec![a, z.clone()]);
    // A pull of tail-only items and no line: the empty range of no lines covers them all.
    let alone: Vec<OutboxItem<Line>> = vec![OutboxItem::tail_only(1, &z).unwrap().unwrap()];
    assert_eq!(decode_range(&alone, 0..0).unwrap(), vec![z]);
    // Bounds past the lines there are are clamped.
    assert_eq!(range_tails(&items, 5..9).count(), 0);
}
