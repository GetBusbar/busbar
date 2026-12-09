// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 5L: one holder per config directory; a dead holder's new file is swept.

use std::time::Duration;

use super::*;
use crate::scratch::Scratch;

#[test]
fn a_second_holder_waits_and_is_refused_past_the_bound() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    let held = Held::take(&path).expect("first holder");
    let refused = Held::take_within(&path, Duration::from_millis(300))
        .err()
        .expect("blocked");
    assert_eq!(refused.word(), "CONFIG");
    assert!(
        refused.to_string().contains("another busbar is upgrading"),
        "{refused}"
    );
    drop(held);
    assert!(Held::take_within(&path, Duration::from_millis(300)).is_ok());
}

#[test]
fn the_holder_sweeps_only_new_files_a_dead_holder_left() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    let keep = [
        "config.yaml.1.5.5",
        "other.yaml.busbar-new.77",
        "config.yaml.busbar-new.notes",
        "config.yaml.1.5.5.busbar-new.77.notes",
        "config.yaml.busbar-new.+77",
        "config.yaml.busbar-new.077",
        "config.yaml.busbar-new.4294967296",
    ];
    let remove = [
        "config.yaml.busbar-new.77",
        "config.yaml.catalog.busbar-new.77",
        "config.yaml.1.5.5.busbar-new.4294967295",
    ];
    for name in keep.iter().chain(&remove) {
        std::fs::write(scratch.dir().join(name), "x").unwrap();
    }
    let _held = Held::take(&path).unwrap();
    for name in keep {
        assert_eq!(std::fs::read(scratch.dir().join(name)).unwrap(), b"x");
    }
    for name in remove {
        assert!(!scratch.dir().join(name).exists());
    }
}

/// 5W's lock is config.yaml itself: a second holder waits, nothing is created beside it, and a
/// holder that waited on a file a peer then renamed over locks the new one.
#[test]
fn the_write_back_lock_is_the_config_file_and_follows_a_rename() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    let held = Held::take_config(&path).expect("first holder");
    assert!(Held::take_config_within(&path, Duration::from_millis(300)).is_err());
    assert_eq!(scratch.names(), ["config.yaml"]);
    let fresh = scratch.dir().join("config.yaml.next");
    std::fs::write(&fresh, "listen: y\n").unwrap();
    std::fs::rename(&fresh, &path).unwrap();
    let again = Held::take_config_within(&path, Duration::from_millis(300))
        .expect("the renamed-over file is a new lock");
    drop(held);
    drop(again);
    assert_eq!(scratch.names(), ["config.yaml"]);
}

/// Windows' identity (creation time, last write time, length): the file a held lock names is the
/// same while untouched, and a file renamed over config.yaml (here of the same length, so only
/// the times tell it) is another one. The pause puts the new file's write past a clock tick
/// (NTFS times move at the system clock's resolution, up to about 16 ms).
#[cfg(windows)]
#[test]
fn on_windows_a_file_renamed_over_config_yaml_is_another_identity() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    let held = Held::take_config(&path).expect("held");
    let locked = identity(&held.file.metadata().unwrap());
    assert_eq!(
        locked,
        identity(&std::fs::metadata(&path).unwrap()),
        "an untouched config.yaml is the file the lock holds"
    );
    std::thread::sleep(Duration::from_millis(100));
    let fresh = scratch.dir().join("config.yaml.next");
    std::fs::write(&fresh, "listen: y\n").unwrap();
    std::fs::rename(&fresh, &path).unwrap();
    assert_ne!(
        identity(&std::fs::metadata(&path).unwrap()),
        locked,
        "the renamed-over file is another file"
    );
    drop(held);
    assert_eq!(scratch.names(), ["config.yaml"]);
}

/// Windows: `File::try_lock` is `LockFileEx` over the whole file, and that lock is mandatory: the
/// LockFileEx documentation says a second handle, even of the locking process, cannot access the
/// locked region until it is unlocked. So a plain open-and-read of config.yaml during the lock
/// fails (the open itself is allowed by std's share mode; the read is refused with
/// ERROR_LOCK_VIOLATION; either failing proves the point, so only the failure is asserted), while
/// `Held::read_config` reads through the locking handle. That is why 5W reads that way. Released,
/// a plain read works again.
#[cfg(windows)]
#[test]
fn on_windows_only_the_held_handle_reads_config_yaml_during_the_lock() {
    use std::io::Read as _;
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    let held = Held::take_config(&path).expect("held");
    let second = std::fs::File::open(&path).and_then(|mut file| {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map(|_| bytes)
    });
    assert!(
        second.is_err(),
        "a second handle read the locked config.yaml: {second:?}"
    );
    assert_eq!(held.read_config(&path), Ok("listen: x\n".to_owned()));
    drop(held);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "listen: x\n");
}

mod limit_bounds {
    use std::time::{Duration, Instant};

    use super::super::*;
    use crate::scratch::Scratch;

    /// `Held::take` waits up to BOUND (120 s): a holder released after 2 s is waited out (the
    /// real 120 s refusal is past CI's 120 s per-test limit, so the refusal past a bound is driven
    /// through `take_within`, the function `take` calls with BOUND).
    #[test]
    fn bound_lock_holds_at_its_boundary() {
        assert_eq!(BOUND, Duration::from_secs(120));
        let scratch = Scratch::new();
        let path = scratch.config("listen: x\n");
        let held = Held::take(&path).expect("first holder");
        let started = Instant::now();
        let second = std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_secs(2));
                drop(held);
            });
            Held::take(&path)
        });
        assert!(second.is_ok(), "a holder gone within BOUND is waited out");
        assert!(started.elapsed() >= Duration::from_secs(2), "it waited");
        drop(second);
        let held = Held::take(&path).expect("holder again");
        let bound = Duration::from_millis(500);
        let started = Instant::now();
        let refused = Held::take_within(&path, bound).err().expect("blocked");
        let took = started.elapsed();
        assert_eq!(refused.word(), "CONFIG");
        assert!(took >= bound, "refused before its bound: {took:?}");
        assert!(took < bound + RETRY * 2, "retried past its bound: {took:?}");
        drop(held);
    }
}

/// LIM-RETRY: a held lock is tried again every 250 ms: a holder that lets go after 100 ms is seen at the
/// second try, 250 ms after the first.
#[test]
fn retry_is_exactly_its_published_value() {
    assert_eq!(RETRY, Duration::from_millis(250));
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    let held = Held::take(&path).expect("first holder");
    let started = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        assert!(Held::take_within(&path, Duration::from_secs(5)).is_ok());
    });
    let took = started.elapsed();
    assert!(took >= RETRY, "no retry before 250 ms: {took:?}");
    assert!(took < RETRY * 2, "the retry came at 250 ms: {took:?}");
}
