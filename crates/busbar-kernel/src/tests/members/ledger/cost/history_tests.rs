// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::fixtures::*;
use busbar_kernel_ledger::cost::{
    price, price_fail_closed, Author, History, HistorySeq, LaneClass, Posting, PriceEntryDraft,
    RateCard, Unpriceable, STANDARD_TIER_BP,
};

fn card_at(micro: f64) -> RateCard {
    RateCard::from_micro_rates([(LaneClass::new("m", INPUT), micro)], 0)
}

fn overlapping_history() -> History {
    let mut history = History::opening(card_at(1.0), 0);
    history.append(PriceEntryDraft {
        effective_from: 100,
        effective_until: None,
        rate_card: card_at(2.0),
        appended_at: 100,
        author: Author::Config { policy_epoch: 1 },
    });
    history.append(PriceEntryDraft {
        effective_from: 50,
        effective_until: Some(150),
        rate_card: card_at(3.0),
        appended_at: 900,
        author: Author::Amend {
            reason_hash: [7u8; 32],
        },
    });
    history
}

#[test]
fn appending_assigns_the_next_seq_and_rewrites_nothing() {
    let mut history = History::opening(card_at(1.0), 42);
    let snapshot_before: Vec<(HistorySeq, u64, Option<u64>, u64)> = history
        .entries()
        .iter()
        .map(|e| {
            (
                e.seq(),
                e.effective_from(),
                e.effective_until(),
                e.appended_at(),
            )
        })
        .collect();

    let seq = history.append(PriceEntryDraft {
        effective_from: 100,
        effective_until: None,
        rate_card: card_at(2.0),
        appended_at: 100,
        author: Author::Config { policy_epoch: 1 },
    });
    assert_eq!(seq, HistorySeq(1));
    assert_eq!(history.head(), Some(HistorySeq(1)));
    assert_eq!(history.len(), 2);

    let snapshot_after: Vec<(HistorySeq, u64, Option<u64>, u64)> = history.entries()[..1]
        .iter()
        .map(|e| {
            (
                e.seq(),
                e.effective_from(),
                e.effective_until(),
                e.appended_at(),
            )
        })
        .collect();
    assert_eq!(
        snapshot_before, snapshot_after,
        "the entry that was already there is untouched, including its open end"
    );
    assert_eq!(history.entries()[0].author(), &Author::Opening);

    let at_zero = history.snapshot(history.entries()[0].key());
    assert_eq!(
        price(&at_zero, &posting_at("m", 100, &[(INPUT, 1_000)]))
            .expect("entry zero is open-ended")
            .pre_tier_nanos,
        1_000_000,
    );
}

#[test]
fn an_empty_history_has_no_head_and_prices_nothing() {
    let history = History::new();
    assert_eq!(history.head(), None);
    assert!(history.is_empty());
    let posting = posting_at("m", 1_000, &[(INPUT, 1)]);
    assert_eq!(
        price(&history.current(), &posting),
        Err(Unpriceable::NoRateCardInForce { at: 1_000 })
    );
}

#[test]
fn a_snapshot_answers_the_same_way_forever() {
    let history = overlapping_history();
    let posting = posting_at("m", 120, &[(INPUT, 1_000)]);

    let at_one = history.snapshot(history.entries()[1].key());
    let at_two = history.snapshot(history.entries()[2].key());
    assert_eq!(at_one.seq(), Some(history.entries()[1].key()));
    assert_eq!(
        at_one.entries().len(),
        2,
        "a snapshot cannot see the future"
    );

    let older = price(&at_one, &posting).expect("covered");
    let newer = price(&at_two, &posting).expect("covered");
    assert_eq!(
        (older.rate_card_seq, older.pre_tier_nanos),
        (history.entries()[1].key(), 2_000_000)
    );
    assert_eq!(
        (newer.rate_card_seq, newer.pre_tier_nanos),
        (history.entries()[2].key(), 3_000_000)
    );

    assert_eq!(price(&at_one, &posting).expect("covered"), older);
}

#[test]
fn an_instant_no_entry_covers_is_a_refusal() {
    let mut history = History::new();
    history.append(PriceEntryDraft {
        effective_from: 100,
        effective_until: Some(200),
        rate_card: card_at(1.0),
        appended_at: 100,
        author: Author::Config { policy_epoch: 0 },
    });
    let view = history.current();
    assert!(view.rate_card_at(99).is_none());
    assert!(view.rate_card_at(200).is_none());
    assert!(view.rate_card_at(150).is_some());

    let posting = posting_at("m", 99, &[(INPUT, 1_000_000)]);
    assert_eq!(
        price(&view, &posting),
        Err(Unpriceable::NoRateCardInForce { at: 99 })
    );
}

#[test]
fn the_figure_a_reader_uses_is_the_lookups() {
    let history = History::opening(card_at(2.0), 0);
    let view = history.current();
    let posting = Posting::from_usage("m", &usage(&[(INPUT, 1_000)]), 0, STANDARD_TIER_BP, 0, 0);

    let honest = price(&view, &posting).expect("covered");
    assert_eq!(honest.priced_nanos, 2_000_000);
    assert_eq!(posting.priced_nanos(&view), Ok(2_000_000));
    assert_eq!(
        price(&view, &posting).expect("covered"),
        honest,
        "the lookup answers the quantities and the history, every time"
    );
}

#[test]
fn the_fail_closed_posture_refuses_an_unpriced_lane_without_a_second_arithmetic() {
    let history = History::opening(
        RateCard::from_micro_rates([(LaneClass::new("known", INPUT), 5.0)], 2),
        0,
    );
    let view = history.current();
    let posting = posting_at("mystery", 0, &[(INPUT, 1_000_000)]);

    let read = price(&view, &posting).expect("a read reports it");
    assert!(read.lane_unpriced);
    assert_eq!(
        read.pre_tier_nanos, 0,
        "the fee count is zero on this posting"
    );

    assert_eq!(
        price_fail_closed(&view, &posting),
        Err(Unpriceable::LaneUnpriced {
            rate_card_seq: history.entries()[0].key(),
            lane: busbar_contract::kept::Text::fixed("mystery"),
        })
    );

    let known = posting_at("known", 0, &[(INPUT, 1_000_000)]);
    assert_eq!(price_fail_closed(&view, &known), price(&view, &known));
}
