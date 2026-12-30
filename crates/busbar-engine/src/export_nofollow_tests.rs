// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export log's open flags against the running kernel. CI runs these on macOS and, through `LINUX_TESTS` in
//! `ci/engine-crates.env`, on Linux arm64. No other unix: FreeBSD and NetBSD number a refused link differently.

use std::os::unix::fs::{symlink, PermissionsExt as _};
use std::path::PathBuf;

use super::*;

/// An empty directory of this test's own.
fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-nofollow-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

/// The OS error number an open failed with, `None` when it succeeded.
fn os_error<T>(opened: std::io::Result<T>) -> Option<i32> {
    opened.err().and_then(|e| e.raw_os_error())
}

#[test]
fn an_unaligned_line_is_appended_to_an_owner_only_file() {
    let dir = scratch("append");
    let dest = ExportDest {
        path: dir.join("requests.jsonl"),
        rotate_mb: 0,
        keep_files: 1,
    };
    append_to_dest(&dest, b"{\"ok\":1}", false).expect("first line");
    append_to_dest(&dest, b"{\"ok\":2}", true).expect("durable line");
    let text = std::fs::read_to_string(&dest.path).expect("the log");
    let meta = std::fs::metadata(&dest.path).expect("the log");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(text, "{\"ok\":1}\n{\"ok\":2}\n");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

/// `log_file_options` goes to the kernel without `open_log_file`'s own check, as in a race with a planted link.
#[test]
fn the_kernel_refuses_a_link_at_the_log_path() {
    let dir = scratch("link");
    let target = dir.join("target");
    let link = dir.join("link");
    let looped = dir.join("loop");
    std::fs::write(&target, b"keep\n").expect("target");
    symlink(&target, &link).expect("link");
    symlink(&looped, &looped).expect("loop");
    // ELOOP as this platform numbers it: any other error is not a symlink refusal.
    let eloop = os_error(std::fs::read(&looped));
    let refused = os_error(log_file_options().open(&link));
    let checked = open_log_file(&link).map_err(|e| e.kind());
    let text = std::fs::read_to_string(&target).expect("target");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(eloop.is_some());
    assert_eq!(refused, eloop);
    assert_eq!(checked.err(), Some(std::io::ErrorKind::InvalidInput));
    assert_eq!(text, "keep\n");
}
