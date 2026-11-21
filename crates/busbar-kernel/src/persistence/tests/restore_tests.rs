// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn row(seq: u64, epoch: u64) -> WitnessRow {
    WitnessRow {
        dataset: [1; 16],
        id: [2; 16],
        seq,
        epoch,
    }
}

#[test]
fn a_store_at_or_ahead_of_the_witness_is_not_a_restore() {
    let stored = RestoreBand::default();
    assert_eq!(judge(None, None, stored, 50), (stored, None));
    assert_eq!(judge(Some(row(4, 0)), Some(4), stored, 50), (stored, None));
    // The file lags the Store when its write failed or the node died between the two writes.
    assert_eq!(judge(Some(row(4, 0)), Some(5), stored, 50), (stored, None));
}

#[test]
fn a_store_behind_the_witness_bumps_the_epoch_once() {
    let stored = RestoreBand::default();
    let (band, rewind) = judge(Some(row(9, 0)), Some(3), stored, 70);
    assert_eq!(band, RestoreBand { epoch: 1, at: 70 });
    assert_eq!(
        rewind,
        Some(Rewind {
            witnessed_seq: 9,
            witnessed_epoch: 0,
            stored_seq: 3,
            stored_epoch: 0,
            recorded_here: true,
        })
    );
    // A Store holding no mark for this witness was restored to before the witness began.
    let (band, rewind) = judge(Some(row(1, 0)), None, stored, 70);
    assert_eq!(band.epoch, 1);
    assert!(rewind.unwrap().recorded_here);
}

#[test]
fn a_restore_another_node_recorded_is_adopted_not_counted_again() {
    let recorded = RestoreBand { epoch: 2, at: 60 };
    let (band, rewind) = judge(Some(row(9, 1)), Some(3), recorded, 70);
    assert_eq!(band, recorded);
    assert!(!rewind.unwrap().recorded_here);
}

#[test]
fn a_rewound_restore_epoch_is_itself_a_restore() {
    // The mark is current but the band went back: a restore to a backup taken before an earlier
    // restore was recorded.
    let (band, rewind) = judge(
        Some(row(9, 3)),
        Some(9),
        RestoreBand { epoch: 1, at: 5 },
        70,
    );
    assert_eq!(band, RestoreBand { epoch: 4, at: 70 });
    assert!(rewind.unwrap().recorded_here);
}

#[test]
fn the_band_floors_the_generation_and_spends_older_claims() {
    assert_eq!(RestoreBand::default().generation_floor(), 0);
    assert_eq!(RestoreBand { epoch: 1, at: 9 }.generation_floor(), 1 << 40);
    assert_eq!(RestoreBand { epoch: 3, at: 9 }.generation_floor(), 3 << 40);
    assert_eq!(
        RestoreBand {
            epoch: 1 << 24,
            at: 9
        }
        .generation_floor(),
        u64::MAX
    );
    let band = RestoreBand { epoch: 1, at: 100 };
    assert!(band.may_have_spent(99));
    assert!(!band.may_have_spent(100));
    assert!(!RestoreBand::default().may_have_spent(0));
}

#[test]
fn rows_round_trip_and_damage_is_refused() {
    let band = RestoreBand { epoch: 7, at: 1234 };
    assert_eq!(
        RestoreBand::of(Some(&Secret::new(band.bytes()))).unwrap(),
        band
    );
    assert_eq!(RestoreBand::of(None).unwrap(), RestoreBand::default());
    assert!(RestoreBand::of(Some(&Secret::new(vec![0; 16]))).is_err());
    assert!(RestoreBand::of(Some(&Secret::new(vec![1; 15]))).is_err());
    let witness = row(5, 2);
    assert_eq!(WitnessRow::parse(&witness.bytes()), Some(witness));
    let mut damaged = witness.bytes();
    damaged[0] ^= 1;
    assert_eq!(WitnessRow::parse(&damaged), None);
    assert_eq!(WitnessRow::parse(&witness.bytes()[1..]), None);
}

#[test]
fn a_witness_file_is_replaced_whole_and_a_damaged_one_refuses_the_start() {
    let path = std::env::temp_dir().join(format!(
        "busbar-restore-witness-file-{}-{}",
        std::process::id(),
        crate::store::now()
    ));
    assert_eq!(load(&path).unwrap(), None);
    save(&path, row(1, 0)).unwrap();
    save(&path, row(2, 0)).unwrap();
    assert_eq!(load(&path).unwrap(), Some(row(2, 0)));
    std::fs::write(&path, b"not a witness").unwrap();
    let refused = load(&path).unwrap_err();
    assert!(refused.contains(&path.display().to_string()), "{refused}");
    std::fs::remove_file(&path).unwrap();
}
