// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The dated history and the lookup over it: appending never rewrites, the resolution rule takes

use super::*;
use crate::cost::{Author, EntryKey, History, LaneClass, PriceEntry, PriceEntryDraft, RateCard};

/// A rate card pricing one class on one lane at a named rate.
fn rate_card_at(micro: f64) -> RateCard {
    RateCard::from_micro_rates([(LaneClass::new("m", INPUT), micro)], 0)
}

/// A history with three entries: the opening one, an ordinary edit, and a back-dated amendment that
fn overlapping_history() -> History {
    let mut history = History::opening(rate_card_at(1.0), 0);
    history.append(PriceEntryDraft {
        effective_from: 100,
        effective_until: None,
        rate_card: rate_card_at(2.0),
        appended_at: 100,
        author: Author::Config { policy_epoch: 1 },
    });
    history.append(PriceEntryDraft {
        effective_from: 50,
        effective_until: Some(150),
        rate_card: rate_card_at(3.0),
        appended_at: 900,
        author: Author::Amend {
            reason_hash: [7u8; 32],
        },
    });
    history
}

/// **THE RESOLUTION RULE.** Among the entries a snapshot can see whose interval covers an instant,
#[test]
fn card_at_resolves_overlap_by_the_highest_covering_seq() {
    let history = overlapping_history();
    let view = history.current();

    assert_eq!(
        view.rate_card_at(10).expect("covered").0,
        history.entries()[0].key()
    );

    assert_eq!(
        view.rate_card_at(60).expect("covered").0,
        history.entries()[2].key()
    );

    assert_eq!(
        view.rate_card_at(120).expect("covered").0,
        history.entries()[2].key()
    );

    assert_eq!(
        view.rate_card_at(150).expect("covered").0,
        history.entries()[1].key()
    );
    assert_eq!(
        view.rate_card_at(1_000_000).expect("covered").0,
        history.entries()[1].key()
    );

    assert_eq!(
        view.rate_card_at(49).expect("covered").0,
        history.entries()[0].key()
    );
    assert_eq!(
        view.rate_card_at(50).expect("covered").0,
        history.entries()[2].key()
    );
    assert_eq!(
        view.rate_card_at(149).expect("covered").0,
        history.entries()[2].key()
    );
}

/// The opening entry is effective from instant ZERO, which is what makes a hole impossible for a
#[test]
fn the_opening_entry_covers_every_instant_including_zero() {
    let history = History::opening(rate_card_at(1.0), 1_700_000_000_000);
    let view = history.current();
    for t in [0u64, 1, 1_700_000_000_000, u64::MAX] {
        assert_eq!(
            view.rate_card_at(t)
                .expect("the opening entry is open-ended")
                .0,
            history.entries()[0].key(),
            "instant {t} is covered"
        );
    }
    assert_eq!(history.entries()[0].author(), &Author::Opening);
    assert_eq!(
        history.entries()[0].appended_at(),
        1_700_000_000_000,
        "the seal's wall clock, which is NOT the effective instant"
    );
    assert_eq!(history.entries()[0].effective_from(), 0);
}

/// A back-dated amendment is visible AS a back-date, because the instant it prices from and the
#[test]
fn a_back_dated_entry_is_visible_as_one() {
    let history = overlapping_history();
    let config = &history.entries()[1];
    let amend = &history.entries()[2];
    assert_eq!(config.effective_from(), config.appended_at());
    assert!(amend.appended_at() > amend.effective_from());
    match amend.author() {
        Author::Amend { reason_hash } => {
            assert_eq!(reason_hash, &[7u8; 32]);
        }
        other => panic!("the amendment's author is an amendment, not {other:?}"),
    }
}

/// A snapshot above the head sees the whole history rather than refusing: the refusal for a seq
#[test]
fn a_snapshot_above_the_head_sees_the_whole_history() {
    let history = overlapping_history();
    let above = history.snapshot(EntryKey::new(u64::MAX, [u8::MAX; 8], u32::MAX));
    assert_eq!(above.entries().len(), 3);
    assert_eq!(
        above.rate_card_at(120).expect("covered").0,
        history.entries()[2].key()
    );
}

/// The current view of a history nothing has been appended to names no snapshot. Zero is the seq of
#[test]
fn the_current_view_of_an_empty_history_names_no_snapshot() {
    let empty = History::new();
    assert_eq!(empty.current().seq(), None);
    assert!(empty.current().is_empty());

    let opened = History::opening(rate_card_at(1.0), 0);
    assert_eq!(opened.current().seq(), Some(opened.entries()[0].key()));
    let history = overlapping_history();
    assert_eq!(
        history.current().seq(),
        Some(history.entries()[2].key()),
        "the current view is the head's snapshot"
    );
    assert_eq!(
        history.snapshot(history.entries()[1].key()).seq(),
        Some(history.entries()[1].key()),
        "a named snapshot keeps its entry-key boundary"
    );
}

/// **THE ONE RATE CARD A CORRECTION'S WINDOW RESOLVES TO** (#79): the entry pricing every
#[test]
fn sole_entry_over_names_the_one_entry_pricing_a_whole_window() {
    let mut history = History::opening(rate_card_at(2.0), 0);
    history.append(PriceEntryDraft {
        effective_from: 6_000,
        effective_until: None,
        rate_card: rate_card_at(3.0),
        appended_at: 6_000,
        author: Author::Config { policy_epoch: 1 },
    });
    history.append(PriceEntryDraft {
        effective_from: 10_000,
        effective_until: Some(12_000),
        rate_card: rate_card_at(4.0),
        appended_at: 20_000,
        author: Author::Amend {
            reason_hash: [0; 32],
        },
    });
    let view = history.current();
    let seq = |from, until| view.sole_entry_over(from, until).map(|e| e.key());
    assert_eq!(seq(1_000, Some(6_000)), Some(history.entries()[0].key()));
    assert_eq!(
        seq(1_000, Some(6_001)),
        None,
        "the edit at 6,000 prices part of it"
    );
    assert_eq!(seq(6_000, Some(10_000)), Some(history.entries()[1].key()));
    assert_eq!(
        seq(6_000, None),
        None,
        "the amendment prices part of an open window"
    );
    assert_eq!(seq(10_000, Some(12_000)), Some(history.entries()[2].key()));
    assert_eq!(
        seq(11_000, Some(12_001)),
        None,
        "runs past the amendment's end"
    );
    assert_eq!(seq(12_000, None), Some(history.entries()[1].key()));
    assert_eq!(
        History::new()
            .current()
            .sole_entry_over(0, None)
            .map(|e| e.key()),
        None
    );
}

/// Correction cut names a boundary inside a row.
#[test]
fn correction_cut_names_a_boundary_inside_a_row() {
    let mut history = History::opening(rate_card_at(2.0), 0);
    history.append(PriceEntryDraft {
        effective_from: 2_500,
        effective_until: None,
        rate_card: rate_card_at(3.0),
        appended_at: 2_500,
        author: Author::Config { policy_epoch: 1 },
    });
    history.append(PriceEntryDraft {
        effective_from: 3_200,
        effective_until: Some(3_600),
        rate_card: rate_card_at(4.0),
        appended_at: 4_000,
        author: Author::Amend {
            reason_hash: [0; 32],
        },
    });
    let view = history.current();
    let cut = |from, until| view.correction_cut(from, until, 5_000, 1_000);

    assert_eq!(cut(1_000, Some(2_000)), None);
    assert_eq!(cut(2_500, Some(3_000)), Some(2_500));
    assert_eq!(cut(0, None), None);

    assert_eq!(cut(1_500, Some(2_000)), Some(1_500));
    assert_eq!(cut(1_000, Some(1_500)), Some(1_500));
    assert_eq!(cut(2_700, None), Some(2_700));

    assert_eq!(cut(3_200, Some(4_000)), Some(3_200));

    assert_eq!(cut(5_200, Some(5_800)), Some(5_200));
    assert_eq!(cut(5_000, Some(6_300)), Some(6_300));
    assert_eq!(cut(5_000, Some(6_000)), None);
}

/// **AN ENTRY IS NAMED BY ITS KEY'S ID.** The id is the first 12 bytes of SHA-256 of the key, spelled
#[test]
fn entries_are_named_by_the_id_of_their_key() {
    use crate::cost::{EntryId, EntryKey};
    let key = EntryKey::new(0x0102_0304_0506_0708, [9; 8], 3);
    assert_eq!(key.t_ms(), 0x0102_0304_0506_0708);
    assert_eq!(EntryKey::parse_hex(&key.hex()), Some(key));
    let id = key.id();
    assert_eq!(id.hex().len(), 24);
    assert_eq!(EntryId::parse_hex(&id.hex()), Some(id));
    let prefix = format!("{id}{}", EntryId::SEPARATOR);
    assert_eq!(prefix.len(), 25);
    assert_eq!(
        EntryId::split_pseudo(&format!("{prefix}gpt-4o")),
        Some((id, "gpt-4o"))
    );
    assert_eq!(EntryId::split_pseudo(&prefix), Some((id, "")));
    assert_eq!(EntryId::split_pseudo("gpt-4o"), None);

    let history = overlapping_history();
    let keys: Vec<_> = history.entries().iter().map(|e| e.key()).collect();
    assert!(
        keys.windows(2).all(|w| w[0] < w[1]),
        "key order is append order"
    );
    let (at_120, rate_card) = history.entry_at(120).expect("covered");
    assert_eq!(at_120, history.entries()[2].id());
    assert_eq!(rate_card, &rate_card_at(3.0));
    assert_eq!(
        history.rate_card_of(&history.entries()[0].id()),
        Some(&rate_card_at(1.0))
    );
    assert_eq!(
        history.rate_card_of(&EntryKey::new(1, [0; 8], 0).id()),
        None
    );
}

#[test]
fn serving_entry_survives_later_config_but_accepts_a_wall_scoped_amendment() {
    use crate::cost::RawRateEra;

    let mut history = overlapping_history();
    let opening = history.entries()[0].id();
    let config = history.entries()[1].id();
    let amendment = history.entries()[2].key();
    let view = history.current();
    let seq = |id, wall_at| {
        view.rate_card_for_entry_era(id, wall_at)
            .map(|(seq, _)| seq)
    };

    assert_eq!(seq(opening, 150), Some(history.entries()[0].key()));
    assert_eq!(seq(config, 150), Some(history.entries()[1].key()));
    assert_eq!(seq(opening, 49), Some(history.entries()[0].key()));
    assert_eq!(seq(opening, 50), Some(history.entries()[2].key()));
    assert_eq!(seq(opening, 149), Some(history.entries()[2].key()));
    assert_eq!(seq(config, 120), Some(history.entries()[2].key()));

    assert_eq!(
        view.rate_card_for_raw_era(RawRateEra::legacy(0), 150)
            .map(|(seq, _)| seq),
        Some(history.entries()[1].key()),
        "an undated legacy zero proves no opening identity"
    );
    assert_eq!(
        view.rate_card_for_raw_era(RawRateEra::entry(0, opening), 150)
            .map(|(seq, _)| seq),
        Some(history.entries()[0].key())
    );
    assert!(view
        .rate_card_for_raw_era(RawRateEra::entry(100, opening), 150)
        .is_none());
    assert_eq!(
        history
            .snapshot(history.entries()[1].key())
            .rate_card_for_entry_era(opening, 120)
            .map(|(seq, _)| seq),
        Some(history.entries()[0].key()),
        "a prior snapshot cannot see the later amendment"
    );
    assert!(history
        .snapshot(history.entries()[0].key())
        .rate_card_for_entry_era(config, 150)
        .is_none());

    history.void(&amendment);
    assert_eq!(
        history
            .current()
            .rate_card_for_entry_era(opening, 120)
            .map(|(seq, _)| seq),
        Some(history.entries()[0].key()),
        "a voided amendment no longer corrects counts"
    );
    let config_key = history.entries()[1].key();
    history.void(&config_key);
    assert_eq!(
        history
            .current()
            .rate_card_for_entry_era(config, 150)
            .map(|(seq, _)| seq),
        Some(history.entries()[1].key()),
        "voiding a configuration keeps the rate card already-served counts name"
    );
}

#[test]
fn timestamp_eras_refuse_missing_or_ambiguous_original_entries() {
    use crate::cost::{EntryKey, RawRateEra};

    let mut history = overlapping_history();
    let original = history.entries()[1].id();
    assert!(history
        .current()
        .rate_card_for_config_era(99, 1_000)
        .is_none());
    assert!(history
        .current()
        .rate_card_for_entry_era(EntryKey::new(42, [1; 8], 0).id(), 1_000)
        .is_none());
    history.append(PriceEntryDraft {
        effective_from: 100,
        effective_until: None,
        rate_card: rate_card_at(4.0),
        appended_at: 1_000,
        author: Author::Config { policy_epoch: 2 },
    });
    let view = history.current();
    assert!(view.rate_card_for_config_era(100, 1_000).is_none());
    assert_eq!(
        view.rate_card_for_entry_era(original, 120)
            .map(|(seq, _)| seq),
        Some(history.entries()[2].key()),
        "a later configuration does not erase an amendment of old-entry counts"
    );
    let later = history.entries()[3].id();
    assert_eq!(
        view.rate_card_for_entry_era(later, 120).map(|(seq, _)| seq),
        Some(history.entries()[3].key()),
        "an earlier amendment does not replace a later serving configuration"
    );
    assert_eq!(
        view.rate_card_for_raw_era(RawRateEra::entry(100, original), 1_000)
            .map(|(seq, _)| seq),
        Some(history.entries()[1].key()),
        "the recorded identity disambiguates equal configuration timestamps"
    );
}

#[test]
fn metering_identity_codec_preserves_legacy_names_and_refuses_malformed_new_names() {
    use crate::cost::{EntryId, EntryKey};

    let id = EntryKey::new(42, [1; 8], 0).id();
    assert_eq!(
        EntryId::parse_metering_version(&id.metering_version()),
        Some(Some(id))
    );
    for legacy in ["", "v1", "historical-rate card", "historical-version"] {
        assert_eq!(EntryId::parse_metering_version(legacy), None);
    }
    assert_eq!(
        EntryId::parse_metering_version(EntryId::METERING_VERSION_PREFIX),
        Some(None)
    );
    assert_eq!(
        EntryId::parse_metering_version(&format!("{}bad", EntryId::METERING_VERSION_PREFIX)),
        Some(None)
    );
}

#[test]
fn a_late_peer_entry_does_not_change_a_saved_history_snapshot_identity() {
    let key = |at| EntryKey::new(at, if at == 200 { [2; 8] } else { [1; 8] }, 0);
    let draft = |at, rate| PriceEntryDraft {
        effective_from: at,
        effective_until: None,
        rate_card: rate_card_at(rate),
        appended_at: at,
        author: Author::Config { policy_epoch: at },
    };
    let mut history = History::new();
    history.insert(key(100), draft(100, 1.0));
    history.insert(key(300), draft(300, 3.0));
    let saved_as_of = history.current().seq().unwrap();
    let saved_key = history.snapshot(saved_as_of).entry_at(350).unwrap().key();
    let saved_id = history.entry(&saved_key).unwrap().id();
    assert_eq!(saved_key, key(300));
    assert!(history
        .snapshot(saved_as_of)
        .rate_card_for_entry_era(saved_id, 350)
        .is_some());

    history.insert(key(200), draft(200, 2.0));
    assert_eq!(history.current().entry_at(350).unwrap().key(), saved_key);
    assert_eq!(
        history.snapshot(saved_as_of).entry_at(350).unwrap().key(),
        saved_key,
        "the same saved as_of must continue to name the same history boundary"
    );
    assert!(history
        .snapshot(saved_as_of)
        .rate_card_for_entry_era(saved_id, 350)
        .is_some());
}

#[test]
fn a_tally_names_its_attached_entry_key_and_leaves_an_unattached_card_unbound() {
    let rate_card = rate_card_at(1.0);
    let key = EntryKey::new(300, [3; 8], 1);
    let refused = |mut tally: crate::cost::Tally<'_>| {
        tally
            .row(
                "missing",
                350,
                crate::cost::STANDARD_TIER_BP,
                [("input", crate::cost::whole(1))],
                crate::cost::whole(0),
            )
            .unwrap_err()
    };
    assert_eq!(
        refused(crate::cost::Tally::at_rate_card_seq(key, &rate_card)),
        crate::cost::MoneyError::LaneUnpriced {
            rate_card_seq: Some(key),
            lane: "missing".to_owned()
        }
    );
    assert_eq!(
        refused(crate::cost::Tally::at_rate_card(&rate_card)),
        crate::cost::MoneyError::LaneUnpriced {
            rate_card_seq: None,
            lane: "missing".to_owned()
        }
    );
}

#[test]
fn ordinary_open_ended_changes_store_one_cover_slot_each() {
    let mut cover = crate::cost::Cover::default();
    for t in 0..4096 {
        cover.add(EntryKey::new(t, [0; 8], 0), t, None);
    }
    assert_eq!(cover.open.len(), 4096);
    assert!(cover.pieces.is_empty());

    // An overlapping finite correction only cuts pieces for its own two boundaries.
    let correction = EntryKey::new(4096, [0; 8], 0);
    cover.add(correction, 5, Some(4000));
    assert_eq!(cover.pieces.len(), 2);
    assert_eq!(cover.pieces[&5], [correction]);
    assert!(cover.pieces[&4000].is_empty());
}

#[test]
fn void_finds_a_backdated_open_entry_after_the_later_start_is_removed() {
    let mut history = History::opening(rate_card_at(1.0), 0);
    for (at, from) in [(10, 10), (20, 5), (30, 10)] {
        history.append(PriceEntryDraft {
            effective_from: from,
            effective_until: None,
            rate_card: rate_card_at(2.0),
            appended_at: at,
            author: Author::Amend {
                reason_hash: [0; 32],
            },
        });
    }
    let keys: Vec<_> = history.entries().iter().map(PriceEntry::key).collect();
    let original = keys[0].id();
    assert_eq!(
        history.snapshot(keys[2]).entry_at(10).unwrap().key(),
        keys[2]
    );
    assert_eq!(history.current().entry_at(10).unwrap().key(), keys[3]);
    assert!(history.void(&keys[3]));
    assert!(history.void(&keys[1]));
    assert_eq!(history.current().entry_at(10).unwrap().key(), keys[2]);
    assert!(history.void(&keys[2]));
    let view = history.current();
    assert_eq!(view.entry_at(10).unwrap().key(), keys[0]);
    assert_eq!(
        view.rate_card_for_entry_era(original, 10).unwrap().0,
        keys[0]
    );
}

#[test]
fn void_subtracts_only_its_interval_when_a_saturated_append_reuses_a_key() {
    let key = EntryKey::new(u64::MAX, [0; 8], 1);
    let draft = |(from, until)| PriceEntryDraft {
        effective_from: from,
        effective_until: until,
        appended_at: u64::MAX,
        author: Author::Amend {
            reason_hash: [0; 32],
        },
        rate_card: rate_card_at(1.0),
    };
    for (first, second) in [
        ((10, None), (10, None)),
        ((10, None), (20, None)),
        ((10, None), (5, Some(15))),
        ((10, Some(20)), (30, None)),
    ] {
        let mut history = History::new();
        history.insert(key, draft(first));
        history.append(draft(second));
        assert_eq!(history.len(), 2);
        assert!(history.entries().iter().all(|entry| entry.key() == key));
        let selected = history.entry(&key).unwrap().clone();
        assert!(history.void(&key));
        for t in (0..=30).chain([u64::MAX]) {
            let in_union = history.entries().iter().any(|entry| entry.covers(t));
            assert_eq!(
                history.current().entry_at(t).is_some(),
                in_union && !selected.covers(t)
            );
        }
    }
}

#[test]
fn saturated_config_void_uses_the_original_amendment_boundaries() {
    let mut history = History::opening(rate_card_at(1.0), 0);
    let original = history.entries()[0].key();
    let amendment = |from| PriceEntryDraft {
        effective_from: from,
        effective_until: None,
        appended_at: from,
        author: Author::Amend {
            reason_hash: [0; 32],
        },
        rate_card: rate_card_at(2.0),
    };
    for from in [15, 25] {
        history.append(amendment(from));
        assert!(history.void(&history.head_key().unwrap()));
    }
    let key = EntryKey::new(u64::MAX, [0; 8], 4);
    history.insert(key, amendment(0));
    history.append(PriceEntryDraft {
        effective_from: 10,
        effective_until: Some(20),
        author: Author::Config { policy_epoch: 1 },
        ..amendment(10)
    });
    let voiding_config = matches!(history.entry(&key).unwrap().author(), Author::Config { .. });
    assert!(history.void(&key));
    for t in [0, 10, 14, 15, 19, 20, 24, 25, u64::MAX] {
        let expected = if voiding_config && !(15..25).contains(&t) {
            key
        } else {
            original
        };
        assert_eq!(
            history
                .current()
                .rate_card_for_entry_era(original.id(), t)
                .unwrap()
                .0,
            expected
        );
    }
}

/// A fixed-seed generator (xorshift64*), so a failing history replays exactly.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The last instant a random history names; every instant from 0 to here is judged.
const LAST_INSTANT: u64 = 320;

/// One random history: appends, ordered inserts under their own keys, and voids, with
/// overlapping, open-ended, empty and back-dated intervals. The keys it voided come back with it.
fn random_history(rng: &mut Rng) -> (History, Vec<EntryKey>) {
    let mut history = History::new();
    let mut voided = Vec::new();
    for _ in 0..rng.below(14) + 1 {
        let effective_from = if rng.below(5) == 0 { 0 } else { rng.below(200) };
        let effective_until = match rng.below(4) {
            0 => None,
            1 => Some(effective_from.saturating_sub(rng.below(3))),
            _ => Some(effective_from + 1 + rng.below(110)),
        };
        let author = match rng.below(5) {
            0 | 1 => Author::Amend {
                reason_hash: [rng.below(255) as u8; 32],
            },
            _ => Author::Config {
                policy_epoch: rng.below(4),
            },
        };
        let draft = PriceEntryDraft {
            effective_from,
            effective_until,
            rate_card: rate_card_at(rng.below(9) as f64 + 1.0),
            appended_at: rng.below(1_000),
            author,
        };
        match rng.below(10) {
            0..=5 => {
                history.append(draft);
            }
            6 | 7 => {
                let key = EntryKey::new(
                    rng.below(2_000),
                    [rng.below(4) as u8; 8],
                    rng.below(9) as u32,
                );
                history.insert(key, draft);
            }
            _ => {
                if !history.is_empty() {
                    let at = rng.below(history.len() as u64) as usize;
                    let key = history.entries()[at].key();
                    assert!(history.void(&key));
                    voided.push(key);
                }
                history.append(draft);
            }
        }
    }
    (history, voided)
}

/// TODAY'S WALK, kept here as the reference: the highest-keyed live entry of `entries` covering `t`.
fn walk_at<'e>(entries: &'e [PriceEntry], voided: &[EntryKey], t: u64) -> Option<&'e PriceEntry> {
    entries
        .iter()
        .rev()
        .find(|e| !voided.contains(&e.key()) && e.covers(t))
}

/// Today's walk for amendments: the highest-keyed live amendment written after `original` that
/// covers `t`, else `original`.
fn walk_after<'e>(
    entries: &'e [PriceEntry],
    voided: &[EntryKey],
    original: &'e PriceEntry,
    t: u64,
) -> &'e PriceEntry {
    entries
        .iter()
        .rev()
        .find(|e| {
            e.seq() > original.seq()
                && matches!(e.author(), Author::Amend { .. })
                && !voided.contains(&e.key())
                && e.covers(t)
        })
        .unwrap_or(original)
}

/// Every lookup that answers "which entry prices this instant" agrees with the walk over the
/// entries, at every instant of 1,000 random histories, for the whole history and for a view
/// pinned below its head.
#[test]
fn every_instant_of_random_histories_resolves_as_the_walk_does() {
    let mut rng = Rng(0x0C0A_57ED_1157_0B1E);
    for _ in 0..1_000 {
        let (history, voided) = random_history(&mut rng);
        let entries = history.entries();
        let pin =
            (!entries.is_empty()).then(|| entries[rng.below(entries.len() as u64) as usize].key());
        let mut views = vec![(history.current(), entries)];
        if let Some(pin) = pin {
            let seen = &entries[..entries.partition_point(|e| e.key() <= pin)];
            views.push((history.snapshot(pin), seen));
        }
        for t in 0..=LAST_INSTANT {
            let want = walk_at(entries, &voided, t);
            assert_eq!(
                history.entry_at(t).map(|(id, _)| id),
                want.map(PriceEntry::id),
                "History::entry_at({t}) of {history:?}"
            );
            for (view, seen) in &views {
                let want = walk_at(seen, &voided, t);
                assert_eq!(
                    view.rate_card_at(t).map(|(key, _)| key),
                    want.map(PriceEntry::key),
                    "rate_card_at({t}) of {view:?}"
                );
                assert_eq!(
                    view.entry_at(t).map(PriceEntry::key),
                    want.map(PriceEntry::key),
                    "entry_at({t}) of {view:?}"
                );
                for original in seen.iter() {
                    let first = seen
                        .iter()
                        .find(|e| e.id() == original.id())
                        .expect("the entry itself");
                    let want = walk_after(seen, &voided, first, t);
                    assert_eq!(
                        view.rate_card_for_entry_era(original.id(), t)
                            .map(|(key, _)| key),
                        Some(want.key()),
                        "rate_card_for_entry_era({}, {t}) of {view:?}",
                        original.id()
                    );
                }
            }
        }
    }
}

#[test]
fn empty_intervals_do_not_interrupt_the_sole_price_entry() {
    let mut history = History::opening(rate_card_at(1.0), 0);
    let opening = history.entries()[0].key();
    for end in [50, 49] {
        history.append(PriceEntryDraft {
            effective_from: 50,
            effective_until: Some(end),
            rate_card: rate_card_at(2.0),
            appended_at: 100,
            author: Author::Config { policy_epoch: 1 },
        });
    }
    let view = history.current();
    for until in [Some(100), None] {
        assert_eq!(
            view.sole_entry_over(0, until).map(PriceEntry::key),
            Some(opening)
        );
    }
}
