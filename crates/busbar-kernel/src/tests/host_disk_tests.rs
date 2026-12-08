// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::kinds::codes::Outcome;
use std::path::PathBuf;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-disk-lane-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// How many archives a rename rotation keeps when the manifest declares none.
const KEEP: u32 = 9;

fn dest(path: &Path, rotate_at: Option<u64>) -> DiskDest {
    DiskDest {
        key: "path".into(),
        path: path.display().to_string().into(),
        rotate_at,
        rotate: DiskRotate::Rename { keep: KEEP },
    }
}

fn truncating(path: &Path, rotate_at: Option<u64>) -> DiskDest {
    DiskDest {
        rotate: DiskRotate::Truncate,
        ..dest(path, rotate_at)
    }
}

#[test]
fn a_due_file_truncates_in_place_under_truncate() {
    let d = dir("truncate");
    let file = d.join("log.jsonl");
    let to = truncating(&file, Some(4));
    assert!(!append(&to, b"abc\n").rotated, "an absent file is not due");
    let second = append(&to, b"def\n");
    assert_eq!((second.step, second.rotated, second.faults), (0, false, 0));
    assert_eq!(std::fs::read(&file).unwrap(), b"def\n");
    assert!(!d.join("log.jsonl.1").exists(), "no archive is written");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn appends_create_the_file_and_land_whole_in_order() {
    let d = dir("order");
    let file = d.join("log.jsonl");
    let to = dest(&file, None);
    for line in [&b"{\"a\":1}\n"[..], b"{\"b\":2}\n{\"c\":3}\n"] {
        assert_eq!(
            append(&to, line),
            DiskReport {
                step: 0,
                rotated: false,
                faults: 0,
                error: "",
            }
        );
    }
    assert_eq!(
        std::fs::read(&file).unwrap(),
        b"{\"a\":1}\n{\"b\":2}\n{\"c\":3}\n"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_unopenable_path_fails_the_open_step() {
    let d = dir("open");
    let file = d.join("missing-dir").join("log.jsonl");
    let report = append(&dest(&file, None), b"x\n");
    assert_eq!(report.step, DISK_OPEN_FAILED);
    assert!(!report.error.is_empty());
    assert!(!file.exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_due_file_rotates_by_rename_before_the_append() {
    let d = dir("rotate");
    let file = d.join("log.jsonl");
    let to = dest(&file, Some(4));
    assert!(!append(&to, b"abc\n").rotated, "an absent file is not due");
    let second = append(&to, b"def\n");
    assert!(second.rotated && second.faults == 0 && second.step == 0);
    assert_eq!(std::fs::read(&file).unwrap(), b"def\n");
    assert_eq!(std::fs::read(d.join("log.jsonl.1")).unwrap(), b"abc\n");
    let third = append(&to, b"ghi\n");
    assert!(third.rotated);
    assert_eq!(std::fs::read(d.join("log.jsonl.2")).unwrap(), b"abc\n");
    assert_eq!(std::fs::read(d.join("log.jsonl.1")).unwrap(), b"def\n");
    assert_eq!(std::fs::read(&file).unwrap(), b"ghi\n");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_due_keep_zero_destination_truncates_in_place_and_keeps_no_archive() {
    let d = dir("keep0");
    let file = d.join("log.jsonl");
    let to = DiskDest {
        rotate: DiskRotate::declared(Some(0)),
        ..dest(&file, Some(8))
    };
    let first = append(&to, b"abc\n");
    assert_eq!((first.step, first.rotated, first.faults), (0, false, 0));
    assert_eq!(append(&to, b"def\n").step, 0);
    assert_eq!(std::fs::read(&file).unwrap(), b"abc\ndef\n");
    #[cfg(unix)]
    let before = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&file).unwrap().ino()
    };
    let due = append(&to, b"ghi\n");
    assert_eq!((due.step, due.rotated, due.faults), (0, false, 0));
    assert_eq!(std::fs::read(&file).unwrap(), b"ghi\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            std::fs::metadata(&file).unwrap().ino(),
            before,
            "the live file is truncated in place, never replaced"
        );
    }
    let mut names: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["log.jsonl"], "no archive, nothing else written");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_declared_keep_maps_to_the_hosts_rotation() {
    assert_eq!(DiskRotate::declared(Some(0)), DiskRotate::Truncate);
    assert_eq!(
        DiskRotate::declared(Some(3)),
        DiskRotate::Rename { keep: 3 }
    );
    assert_eq!(DiskRotate::declared(None), DiskRotate::Truncate);
}

#[test]
fn rotation_keeps_at_most_keep_archives() {
    let d = dir("keep");
    let file = d.join("log");
    let path = file.display().to_string();
    for i in 0..5 {
        std::fs::write(&file, format!("{i}")).unwrap();
        let (renamed, faults, _) = rotate(&path, 2);
        assert!(renamed);
        assert_eq!(faults, 0);
    }
    assert_eq!(std::fs::read_to_string(format!("{path}.1")).unwrap(), "4");
    assert_eq!(std::fs::read_to_string(format!("{path}.2")).unwrap(), "3");
    assert!(!Path::new(&format!("{path}.3")).exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_rename_rotation_keeps_nine_archives_and_drops_only_the_oldest() {
    let d = dir("keep9");
    let file = d.join("log.jsonl");
    let to = DiskDest {
        rotate: DiskRotate::declared(Some(KEEP)),
        ..dest(&file, Some(3))
    };
    for i in 0..11_u8 {
        let report = append(&to, format!("{i:02}\n").as_bytes());
        assert_eq!((report.step, report.faults), (0, 0), "append {i}");
        assert_eq!(
            report.rotated,
            i > 0,
            "append {i}: every due file is rotated and reported"
        );
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "10\n");
    for n in 1..=9_u8 {
        let archived = std::fs::read_to_string(d.join(format!("log.jsonl.{n}"))).unwrap();
        assert_eq!(archived, format!("{:02}\n", 10 - n), "archive {n}");
    }
    assert!(
        !d.join("log.jsonl.10").exists(),
        "never more than nine archives: the oldest (`00`) was dropped"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_failed_rename_is_reported_and_nothing_is_truncated() {
    let d = dir("rename");
    let (renamed, faults, _) = rotate(&d.join("absent").display().to_string(), 3);
    assert!(!renamed);
    assert_eq!(faults, DISK_RENAME_FAILED);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_lane_runs_appends_in_order_and_answers_through_later() {
    let d = dir("lane");
    let file = d.join("log.jsonl");
    let lane = DiskLane::default();
    let (tx, rx) = std::sync::mpsc::channel();
    for n in 0..20 {
        let tx = tx.clone();
        let later: Later = Box::new(move |s| {
            let _ = tx.send(s);
        });
        assert!(lane
            .submit(dest(&file, None), format!("{n}\n").into_bytes(), later)
            .is_ok());
    }
    for _ in 0..20 {
        let stored = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the lane answers");
        assert_eq!(stored.outcome, Outcome::Ready);
        assert_eq!(DiskReport::of(&stored).step, 0);
    }
    let want: String = (0..20).map(|n| format!("{n}\n")).collect();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), want);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_append_whose_completion_panics_leaves_the_lane_running() {
    let d = dir("later-panic");
    let file = d.join("log.jsonl");
    let lane = DiskLane::default();
    let panicking: Later = Box::new(|_| panic!("a completion that panics"));
    assert!(lane
        .submit(dest(&file, None), b"first\n".to_vec(), panicking)
        .is_ok());
    let (tx, rx) = std::sync::mpsc::channel();
    let later: Later = Box::new(move |s| {
        let _ = tx.send(s);
    });

    let submitted = lane.submit(dest(&file, None), b"second\n".to_vec(), later);
    assert!(submitted.is_ok(), "the lane still takes appends");
    let stored = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the lane still answers after a completion panicked");
    assert_eq!(stored.outcome, Outcome::Ready);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "first\nsecond\n");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_append_completion_can_submit_another_whole_append() {
    let d = dir("reentrant-completion");
    let file = d.join("log.jsonl");
    let lane = std::sync::Arc::new(DiskLane::default());
    let inside = std::sync::Arc::clone(&lane);
    let next = dest(&file, None);
    let (answer, answered) = std::sync::mpsc::channel();
    lane.submit(
        dest(&file, None),
        b"first\n".to_vec(),
        Box::new(move |first| {
            let done = answer.clone();
            let result = inside.submit(
                next,
                b"second\n".to_vec(),
                Box::new(move |second| {
                    let _ = done.send((first.outcome, second.outcome));
                }),
            );
            assert!(result.is_ok());
        }),
    )
    .unwrap();
    assert_eq!(
        answered
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap(),
        (Outcome::Ready, Outcome::Ready)
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"first\nsecond\n");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_failed_archive_shift_preserves_lower_archives_and_appends_to_the_live_file() {
    for keep in [2, 3] {
        let d = dir("failed-shift");
        let file = d.join("log.jsonl");
        let path = file.display().to_string();
        std::fs::write(&file, b"live\n").unwrap();
        std::fs::write(format!("{path}.1"), b"previous\n").unwrap();
        // Non-empty directories make rename fail on real filesystems, without
        // permission assumptions that would disappear when tests run as root.
        for i in 2..=keep {
            let blocked = PathBuf::from(format!("{path}.{i}"));
            std::fs::create_dir(&blocked).unwrap();
            std::fs::write(blocked.join("sentinel"), b"retained").unwrap();
        }
        let to = DiskDest {
            rotate: DiskRotate::Rename { keep },
            ..dest(&file, Some(1))
        };
        let report = append(&to, b"new\n");
        assert_eq!(report.step, 0, "append still succeeds");
        assert!(!report.rotated);
        assert_eq!(
            report.faults,
            DISK_RETENTION_FAILED | DISK_SHIFT_FAILED | DISK_RENAME_FAILED
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"live\nnew\n");
        assert_eq!(std::fs::read(format!("{path}.1")).unwrap(), b"previous\n");
        for i in 2..=keep {
            assert_eq!(
                std::fs::read(format!("{path}.{i}/sentinel")).unwrap(),
                b"retained"
            );
        }
        std::fs::remove_dir_all(d).unwrap();
    }
}

/// Doctor ruling (g8 O2): the OS words of a failed rotation go to the server log only. The plugin-facing
/// receipt of an append that landed keeps an empty `error`.
#[test]
fn a_landed_append_after_a_failed_rotation_reports_no_error() {
    let d = dir("landed-error");
    let file = d.join("log");
    let path = file.display().to_string();
    std::fs::write(&file, b"live\n").unwrap();
    std::fs::write(format!("{path}.1"), b"previous\n").unwrap();
    let blocked = PathBuf::from(format!("{path}.2"));
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("sentinel"), b"retained").unwrap();
    let to = DiskDest {
        rotate: DiskRotate::Rename { keep: 2 },
        ..dest(&file, Some(1))
    };
    let report = append(&to, b"new\n");
    assert_eq!(report.step, 0, "the append landed");
    assert_ne!(report.faults, 0, "the rotation failed");
    assert_eq!(report.error, "", "the receipt carries no rotation words");
    assert_eq!(report.stored().error, "");
    let _ = std::fs::remove_dir_all(&d);
}

/// Designer 2 (g8): the OS words any disk-lane fault line carries are bounded in length (cut on a char
/// boundary) and escaped, so one fault is one log line.
#[test]
fn os_words_are_bounded_and_escaped() {
    let long = format!("{}é{}", "a".repeat(255), "b".repeat(300));
    let words = os_words(&std::io::Error::other(long));
    assert!(words.len() <= MAX_WORDS_BYTES, "bounded: {}", words.len());
    assert!(words.starts_with("aaaa"), "{words}");

    let multiline = std::io::Error::other("bad\nline\r\x1b[31mred\u{0}");
    let words = os_words(&multiline);
    assert!(
        !words.chars().any(char::is_control),
        "no control characters survive: {words:?}"
    );
    assert!(words.contains("bad\\nline\\r"), "{words}");
}

/// A rename rotation keeps at most 64 archives whatever `keep` asks: 64 are kept, a request for 65 is held to
/// 64, and 63 keeps one fewer.
#[test]
fn max_keep_in_host_disk_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_KEEP, 64);
    for (asked, kept) in [(64u32, 64u32), (65, 64), (63, 63)] {
        let d = dir(&format!("maxkeep-{asked}"));
        let file = d.join("log");
        let path = file.display().to_string();
        for i in 0..70 {
            std::fs::write(&file, format!("{i}")).unwrap();
            let (renamed, faults, _) = rotate(&path, asked);
            assert!(renamed, "rotation {i} of keep {asked}");
            assert_eq!(faults, 0);
        }
        assert_eq!(std::fs::read_to_string(format!("{path}.1")).unwrap(), "69");
        assert_eq!(
            std::fs::read_to_string(format!("{path}.{kept}")).unwrap(),
            format!("{}", 70 - kept)
        );
        assert!(
            !Path::new(&format!("{path}.{}", kept + 1)).exists(),
            "keep {asked}: no archive past {kept}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The OS words cache holds 256 distinct fault texts: the 256th new text is kept, the 257th is answered with
/// the fixed refusal words, and a text already kept is still answered as itself.
#[test]
fn max_words_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_WORDS, 256);
    let words = |i: usize| os_words(&std::io::Error::other(format!("max-words-fault-{i}")));
    for i in 0..256 {
        assert_eq!(words(i), format!("max-words-fault-{i}"), "text {i} is kept");
    }
    assert_eq!(words(256), OS_REFUSED, "the 257th distinct text is refused");
    assert_eq!(words(257), OS_REFUSED);
    assert_eq!(
        words(0),
        "max-words-fault-0",
        "a kept text is still answered"
    );
}

/// OS words are cut to exactly 256 bytes: 255 stays 255, 256 stays 256, 257 and 555 become 256.
#[test]
fn max_words_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_WORDS_BYTES, 256);
    for (given, kept) in [(255usize, 255usize), (256, 256), (257, 256), (555, 256)] {
        assert_eq!(
            bounded_words(&"w".repeat(given)).len(),
            kept,
            "{given} bytes"
        );
    }
    assert_eq!(
        os_words(&std::io::Error::other("v".repeat(555))).len(),
        256,
        "a 555-byte fault is cut to 256"
    );
}

// ---- PD-LIM2TA: host_disk MAX_KEEP at and over its boundary, against the real constant ----

/// Rotate `MAX_KEEP + 6` times asking `asked` archives; answer the highest archive number kept.
fn lim_rotated_keeping(asked: u32) -> u32 {
    let d = dir(&format!("lim-maxkeep-{asked}"));
    let file = d.join("log");
    let path = file.display().to_string();
    let rotations = MAX_KEEP + 6;
    for i in 0..rotations {
        std::fs::write(&file, format!("{i}")).unwrap();
        let (renamed, faults, _) = rotate(&path, asked);
        assert!(renamed, "rotation {i} of keep {asked}");
        assert_eq!(faults, 0);
    }
    let mut highest = 0;
    while Path::new(&format!("{path}.{}", highest + 1)).exists() {
        highest += 1;
    }
    assert_eq!(
        std::fs::read_to_string(format!("{path}.{highest}")).unwrap(),
        format!("{}", rotations - highest),
        "the oldest kept archive is the one {highest} rotations back"
    );
    let _ = std::fs::remove_dir_all(&d);
    highest
}

#[test]
fn lim_max_keep_host_disk_at_limit_accepted() {
    assert_eq!(
        lim_rotated_keeping(MAX_KEEP),
        MAX_KEEP,
        "a rotation asked to keep MAX_KEEP archives keeps all of them"
    );
}

#[test]
fn lim_max_keep_host_disk_over_limit_refused() {
    assert_eq!(
        lim_rotated_keeping(MAX_KEEP + 1),
        MAX_KEEP,
        "a rotation asked to keep one more than MAX_KEEP is held to MAX_KEEP"
    );
}
