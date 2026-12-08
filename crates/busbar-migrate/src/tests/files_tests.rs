// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Step 1's in-place probes and 5b's `create_like`.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::scratch::Scratch;

#[test]
fn siblings_sit_beside_config_yaml() {
    assert_eq!(
        sibling(Path::new("/etc/busbar/config.yaml"), ".1.5.5"),
        Path::new("/etc/busbar/config.yaml.1.5.5")
    );
    assert_eq!(
        sibling(Path::new("config.yaml"), ".busbar-lock"),
        Path::new("config.yaml.busbar-lock")
    );
}

#[test]
fn the_in_place_probe_passes_in_a_writable_directory_and_leaves_nothing() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    probe_in_place(&path).expect("writable in place");
    assert_eq!(scratch.names(), ["config.yaml"]);
}

/// The mode legs are Unix-only (Windows has no mode bits: the new file takes the directory's
/// inheritable ACEs); the bytes and the per-process name hold on both.
#[test]
fn create_like_takes_the_source_mode_and_is_exclusive_per_process() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let fresh = create_like(&path, b"config_version: 1\nlisten: x\n").unwrap();
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o7777,
        0o640
    );
    assert_eq!(
        std::fs::read(&fresh).unwrap(),
        b"config_version: 1\nlisten: x\n"
    );
    assert!(fresh
        .to_string_lossy()
        .ends_with(&format!("config.yaml.busbar-new.{}", std::process::id())));
}

/// 5b (coordinator ruling on r41 5b): `config.yaml.1.5.5` is a byte copy, never a link. It has its
/// own inode and config.yaml's mode, holds the source bytes, and an in-place rewrite of config.yaml
/// (an editor that writes through the open file) leaves it unchanged. Inode, link count and mode
/// are Unix-only through std; the in-place rewrite proves the copy on Windows too (a hard link
/// would see the new bytes).
#[test]
fn the_backup_is_a_byte_copy_with_its_own_inode() {
    let scratch = Scratch::new();
    let source = "listen: x\n";
    let path = scratch.config(source);
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let backup = sibling(&path, crate::BACKUP_SUFFIX);
    keep_encrypted_backup(
        &path,
        &backup,
        source.as_bytes(),
        &crate::scratch::recovery_key(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (kept, live) = (
            std::fs::metadata(&backup).unwrap(),
            std::fs::metadata(&path).unwrap(),
        );
        assert_ne!(kept.ino(), live.ino(), "the backup has its own inode");
        assert_eq!(kept.nlink(), 1, "the backup is not a link");
        assert_eq!(kept.permissions().mode() & 0o7777, 0o640);
    }
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"config_version: 1\n"))
        .unwrap();
    assert_eq!(crate::scratch::recovered(&backup), source);
    assert_eq!(scratch.names(), ["config.yaml", "config.yaml.1.5.5"]);
}

/// `new_private` creates a new file for writing (0600 on Unix), refuses one that exists, and
/// leaves nothing else.
#[test]
fn new_private_creates_a_new_file_and_refuses_an_existing_one() {
    let scratch = Scratch::new();
    let path = scratch.dir().join("secret");
    let mut file = new_private(&path).expect("created");
    file.write_all(b"s3cr3t").unwrap();
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"s3cr3t");
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let again = new_private(&path).expect_err("O_EXCL");
    assert_eq!(again.kind(), ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&path).unwrap(), b"s3cr3t", "left as it was");
    assert_eq!(scratch.names(), ["secret"]);
}

/// Windows: `sync_directory` is a successful no-op (NTFS journals the rename; every file was
/// fsynced before it was put in place). It opens nothing, so even an absent directory is `Ok`.
#[cfg(windows)]
#[test]
fn sync_directory_is_a_successful_no_op_on_windows() {
    let scratch = Scratch::new();
    scratch.config("listen: x\n");
    sync_directory(scratch.dir()).expect("no-op");
    sync_directory(&scratch.dir().join("absent")).expect("opens nothing");
    assert_eq!(scratch.names(), ["config.yaml"]);
}

#[test]
fn existing_backup_must_match_through_eof() {
    let scratch = Scratch::new();
    let path = scratch.dir().join("config.yaml.1.5.5");
    let mut source = vec![b'x'; 16385];
    assert!(backup_absent_or_equal(&path, &source, None).is_ok());
    fs::write(&path, &source).unwrap();
    assert!(backup_absent_or_equal(&path, &source, None).is_ok());
    assert!(backup_absent_or_equal(&path, &source[..16384], None)
        .unwrap_err()
        .to_string()
        .contains("holds other bytes"));
    source.push(b'x');
    assert!(backup_absent_or_equal(&path, &source, None)
        .unwrap_err()
        .to_string()
        .contains("holds other bytes"));
    source.pop();
    source[8192] = b'y';
    assert!(backup_absent_or_equal(&path, &source, None)
        .unwrap_err()
        .to_string()
        .contains("holds other bytes"));
    let unreadable = scratch.dir().join("directory");
    fs::create_dir(&unreadable).unwrap();
    assert!(backup_absent_or_equal(&unreadable, &source, None)
        .unwrap_err()
        .to_string()
        .contains("rollback copy"));
}

#[test]
fn failed_directory_sync_reports_the_visible_replacement() {
    let scratch = Scratch::new();
    let config = scratch.config("original");
    let fresh = scratch.dir().join("next");
    fs::write(&fresh, "replacement").unwrap();
    let refusal = replace_and_sync(&fresh, &config, |dir| {
        assert_eq!(dir, scratch.dir());
        Err(std::io::Error::other("fixture sync failure"))
    })
    .unwrap_err()
    .to_string();
    assert_eq!(fs::read_to_string(&config).unwrap(), "replacement");
    assert!(refusal.contains("was replaced"));
    assert!(refusal.contains("replacement durability is unconfirmed"));
    assert!(refusal.contains("fixture sync failure"));
}

#[test]
fn rollback_envelope_authenticates_before_restoring_the_legacy_config() {
    let deployment = crate::scratch::Scratch::new();
    let custody = crate::scratch::Scratch::new();
    let config = deployment.config("store: {module: sqlite}\n");
    let backup = crate::backup_path(&config);
    let key = custody.dir().join("recovery.key");
    std::fs::write(&key, [41_u8; 32]).unwrap();
    let wrong = custody.dir().join("other.key");
    std::fs::write(&wrong, [42_u8; 32]).unwrap();

    let marker = format!("fixture-only-{}", std::process::id());
    let legacy =
        format!("store: {{module: sqlite}}\nproviders:\n  example:\n    api_key: {marker}\n");
    std::fs::write(&config, &legacy).unwrap();
    crate::files::keep_encrypted_backup(&config, &backup, legacy.as_bytes(), &key).unwrap();
    let migrated = "config_version: 1\nstore: {module: sqlite}\n";
    std::fs::write(&config, migrated).unwrap();
    let sealed = std::fs::read(&backup).unwrap();
    assert!(sealed.starts_with(b"\0busbar-config-rollback-v1\0v1:aead:"));
    assert!(!sealed
        .windows(marker.len())
        .any(|part| part == marker.as_bytes()));
    assert!(crate::restore_original(&config, &wrong).is_err());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), migrated);
    crate::restore_original(&config, &key).unwrap();
    assert_eq!(std::fs::read_to_string(&config).unwrap(), legacy);
    assert_eq!(std::fs::read(&backup).unwrap(), sealed);
}

/// LIM-MAX_CONFIG_BYTES: a config.yaml of exactly MAX_CONFIG_BYTES bytes is read.
#[test]
fn lim_max_config_bytes_at_limit_accepted() {
    let scratch = Scratch::new();
    let path = scratch.dir().join("config-at.yaml");
    let size = usize::try_from(crate::MAX_CONFIG_BYTES).expect("fits");
    std::fs::write(&path, vec![b'a'; size]).expect("written");
    let read = read_bounded(&path);
    assert!(read.is_ok(), "a config of exactly the bound is read");
    assert_eq!(read.map(|text| text.len()).ok(), Some(size));
}

/// LIM-MAX_CONFIG_BYTES: a config.yaml one byte over MAX_CONFIG_BYTES is refused.
#[test]
fn lim_max_config_bytes_over_limit_refused() {
    let scratch = Scratch::new();
    let path = scratch.dir().join("config-over.yaml");
    let size = usize::try_from(crate::MAX_CONFIG_BYTES).expect("fits") + 1;
    std::fs::write(&path, vec![b'a'; size]).expect("written");
    match read_bounded(&path) {
        Err(crate::Refusal::Config(message)) => assert!(
            message.contains("larger than"),
            "the refusal names the size bound: {message}"
        ),
        other => panic!("a config one byte over the bound is refused, got {other:?}"),
    }
}
