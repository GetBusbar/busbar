// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AIK-T01 (Aikido SAST "Path traversal attack possible", lifted.rs `keys`): the recovery key path
//! is operator configuration that must resolve outside the protected file's directory. The check
//! and the open must name the same file: a link swapped in at the key's name after the check must
//! never carry the read into the protected directory.

use super::{keys, open_with_keys, seal};
use std::path::{Path, PathBuf};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-lifted-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn slot(dir: &Path) -> PathBuf {
    dir.join("slot.busbar-sealed")
}

#[test]
fn the_recovery_key_loads_only_from_outside_the_protected_directory() {
    let root = scratch("place");
    let protected = root.join("protected");
    let custody = root.join("custody");
    std::fs::create_dir_all(&protected).unwrap();
    std::fs::create_dir_all(&custody).unwrap();
    let outside = custody.join("recovery");
    let inside = protected.join("recovery");
    let short = custody.join("short");
    std::fs::write(&outside, [0x55; 32]).unwrap();
    std::fs::write(&inside, [0xAA; 32]).unwrap();
    std::fs::write(&short, [0x55; 31]).unwrap();

    assert!(keys(&slot(&protected), &outside).is_ok());
    assert!(keys(&slot(&protected), &inside).is_err());
    assert!(keys(&slot(&protected), &protected.join("../protected/recovery")).is_err());
    assert!(keys(&slot(&protected), &short).is_err());
    assert!(keys(&slot(&protected), &custody).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

/// The exploit: the key name is a regular file outside the protected directory while it is
/// checked, and a link to a key inside the protected directory when it is opened. Any load that
/// yields the inside key is the traversal.
#[cfg(unix)]
#[test]
fn a_link_swapped_in_after_the_check_never_reads_the_protected_directory() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let root = scratch("swap");
    let protected = root.join("protected");
    let custody = root.join("custody");
    let elsewhere = root.join("elsewhere");
    for dir in [&protected, &custody, &elsewhere] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let inside = protected.join("planted");
    std::fs::write(&inside, [0xAA; 32]).unwrap();
    let key = custody.join("recovery");
    std::fs::write(&key, [0x55; 32]).unwrap();

    // A value only the planted (inside) key opens.
    let probe_slot = slot(&elsewhere);
    let probe = seal(&probe_slot, b"probe", &inside).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let (stop, custody, key, inside) =
            (stop.clone(), custody.clone(), key.clone(), inside.clone());
        std::thread::spawn(move || {
            let (file, link) = (custody.join(".file"), custody.join(".link"));
            while !stop.load(Ordering::Relaxed) {
                std::fs::write(&file, [0x55; 32]).unwrap();
                std::fs::rename(&file, &key).unwrap();
                std::os::unix::fs::symlink(&inside, &link).unwrap();
                std::fs::rename(&link, &key).unwrap();
            }
        })
    };

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut leaked = 0u32;
    let mut loads = 0u32;
    while Instant::now() < deadline {
        if let Ok(loaded) = keys(&slot(&protected), &key) {
            loads += 1;
            if open_with_keys(&probe_slot, probe.as_bytes(), &loaded).is_ok() {
                leaked += 1;
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        leaked, 0,
        "{leaked} of {loads} loads read the key planted in the protected directory"
    );
}

/// The protected file is itself a symlink (a mounted ConfigMap, an /etc link into a release
/// directory): a key beside its REAL target shares the protected directory and must be refused,
/// not judged against the link's directory.
#[cfg(unix)]
#[test]
fn a_key_beside_the_real_target_of_a_symlinked_protected_file_is_refused() {
    let root = scratch("linked");
    let real = root.join("real");
    let linked = root.join("linked");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::create_dir_all(&linked).unwrap();
    let real_config = real.join("config.yaml");
    std::fs::write(&real_config, "{}\n").unwrap();
    let linked_config = linked.join("config.yaml");
    std::os::unix::fs::symlink(&real_config, &linked_config).unwrap();
    let beside_target = real.join("recovery");
    std::fs::write(&beside_target, [0x55; 32]).unwrap();
    let elsewhere = root.join("custody");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let outside = elsewhere.join("recovery");
    std::fs::write(&outside, [0x55; 32]).unwrap();

    let refused = keys(&linked_config, &beside_target).is_err();
    let accepted = keys(&linked_config, &outside).is_ok();
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        refused,
        "a key beside the symlink target of the protected file is inside the protected directory"
    );
    assert!(accepted, "a key outside both directories still loads");
}

/// Both directories of a symlinked protected file are protected: a key beside the link itself is
/// refused as well as one beside its target, and a link whose target is missing is refused outright.
#[cfg(unix)]
#[test]
fn a_key_beside_the_link_of_a_symlinked_protected_file_is_refused() {
    let root = scratch("beside-link");
    let (real, linked, custody) = (root.join("real"), root.join("linked"), root.join("custody"));
    for dir in [&real, &linked, &custody] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let config = linked.join("config.yaml");
    std::fs::write(real.join("config.yaml"), "{}\n").unwrap();
    std::os::unix::fs::symlink(real.join("config.yaml"), &config).unwrap();
    let dangling = linked.join("dangling.yaml");
    std::os::unix::fs::symlink(real.join("missing.yaml"), &dangling).unwrap();
    let (beside_link, outside) = (linked.join("recovery"), custody.join("recovery"));
    std::fs::write(&beside_link, [0x55; 32]).unwrap();
    std::fs::write(&outside, [0x55; 32]).unwrap();

    let beside = keys(&config, &beside_link).is_err();
    let accepted = keys(&config, &outside).is_ok();
    let unresolved = keys(&dangling, &outside).is_err();
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        beside,
        "a key beside the link is inside a protected directory"
    );
    assert!(accepted, "a key outside both directories still loads");
    assert!(
        unresolved,
        "a protected link with no target has no directory to judge by"
    );
}

/// Every directory on the way from a linked protected file to its target is protected, not only the
/// first link's and the target's: in `a/c -> b/c -> via/c` with `via` a link to the directory `d`, a
/// key in (or under) `a`, `b` or `d` is refused. Relative targets resolve against their own link.
/// A chain that reaches no file (a loop, a missing target further on, more links than a platform
/// follows) has no directory to judge by and is refused.
#[cfg(unix)]
#[test]
fn a_key_beside_any_link_of_a_chain_to_the_protected_file_is_refused() {
    use std::os::unix::fs::symlink;

    let root = scratch("chain");
    for dir in ["a", "b/keys", "d", "custody"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join("d/c"), "{}\n").unwrap();
    symlink("d", root.join("via")).unwrap();
    symlink("../via/c", root.join("b/c")).unwrap();
    symlink("../b/c", root.join("a/c")).unwrap();
    let protected = root.join("a/c");
    let loads = |dir: &str| {
        let key = root.join(dir).join("recovery");
        std::fs::write(&key, [0x55; 32]).unwrap();
        keys(&protected, &key).is_ok()
    };

    let accepted: Vec<&str> = ["a", "b", "b/keys", "d", "via", "custody"]
        .into_iter()
        .filter(|dir| loads(dir))
        .collect();

    symlink("loop-b", root.join("a/loop-a")).unwrap();
    symlink("loop-a", root.join("a/loop-b")).unwrap();
    symlink("missing", root.join("a/dangling")).unwrap();
    symlink("dangling", root.join("a/to-dangling")).unwrap();
    std::fs::write(root.join("a/link-0"), "{}\n").unwrap();
    for n in 1..=64 {
        let link = root.join(format!("a/link-{n}"));
        symlink(format!("link-{}", n - 1), link).unwrap();
    }
    let key = root.join("custody/recovery");
    let walked: Vec<&str> = ["loop-a", "to-dangling", "link-64", "link-3"]
        .into_iter()
        .filter(|name| keys(&root.join("a").join(name), &key).is_ok())
        .collect();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(accepted, ["custody"], "directories a key loads from");
    assert_eq!(walked, ["link-3"], "protected names a key loads for");
}
