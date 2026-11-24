// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 5L, the config directory lock (MIGRATE-ON-BOOT §A3 5L): `<config>.busbar-lock` (0600, never
//! removed, never read for content) held with `File::try_lock` (exclusive; flock on Linux and
//! macOS, released by the kernel when the holder dies), retried every 250 ms for at most 120 s.
//! Two busbars upgrading one directory serialise here; the second re-reads the stamp and finds the
//! peer's work. Holding it, a dead holder's leftover temporaries are removed.
//!
//! Windows: `File::try_lock` is `LockFileEx` over the whole file, also released when the holder
//! dies. That lock is mandatory: no other handle, of this process either, reads a locked file, so
//! 5W reads config.yaml through the held handle ([`Held::read_config`]).

use std::fs::{self, File, OpenOptions, TryLockError};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::files::sibling;
use crate::Refusal;

const RETRY: Duration = Duration::from_millis(250);
const BOUND: Duration = Duration::from_secs(120);

/// Leftovers only a dead holder leaves: a new file is written only under the lock, so no live
/// process owns one while this one holds it. (Step 1's probes run unlocked; each process removes
/// its own, by pid, before it probes.) The backup's byte copy is written the same way, beside it.
const LEFTOVERS: [&str; 3] = [".busbar-new.", ".1.5.5.busbar-new.", ".catalog.busbar-new."];

/// The held lock; dropping it releases the lock.
pub(crate) struct Held {
    file: File,
}

impl Held {
    pub(crate) fn take(config: &Path) -> Result<Self, Refusal> {
        Self::take_within(config, BOUND)
    }

    pub(crate) fn take_within(config: &Path, bound: Duration) -> Result<Self, Refusal> {
        let path = sibling(config, ".busbar-lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        // 0600 on Unix. Windows has no mode bits: the lock file (empty, never read) takes the
        // inheritable ACEs of config.yaml's directory.
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(&path).map_err(|error| {
            Refusal::Config(format!(
                "cannot open the upgrade lock {}: {error}; nothing was written",
                path.display()
            ))
        })?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if started.elapsed() < bound => {
                    std::thread::sleep(RETRY);
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(Refusal::Config(format!(
                        "another busbar is upgrading this config directory ({}); if none is, \
                         stop every busbar and boot again; nothing was written",
                        path.display()
                    )));
                }
                Err(TryLockError::Error(error)) => {
                    return Err(Refusal::Config(format!(
                        "cannot lock {} ({error}); the one-time upgrade needs a filesystem with \
                         file locks for config.yaml's directory; nothing was written",
                        path.display()
                    )));
                }
            }
        }
        sweep(config);
        Ok(Self { file })
    }

    /// 5W's lock: config.yaml itself, never a new file beside it. A stamped boot (or a reload)
    /// that writes its settled settings back changes only config.yaml's bytes and adds nothing to
    /// the operator's directory, which may hold nothing a node did not author (no data dir, no
    /// state file). The write-back replaces config.yaml by rename, so a holder that waited on the
    /// file it opened checks that the path still names that file once locked, and locks again
    /// when a peer renamed a new one over it: every write-back serialises on the file current
    /// when it re-reads it. Same bound and retry as [`Held::take`].
    pub(crate) fn take_config(config: &Path) -> Result<Self, Refusal> {
        Self::take_config_within(config, BOUND)
    }

    pub(crate) fn take_config_within(config: &Path, bound: Duration) -> Result<Self, Refusal> {
        let started = Instant::now();
        loop {
            // Read-write where the mode allows (an NFS flock is a POSIX lock, which needs it),
            // else read-only; neither creates nor truncates.
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(config)
                .or_else(|error| match error.kind() {
                    std::io::ErrorKind::PermissionDenied => File::open(config),
                    _ => Err(error),
                })
                .map_err(|error| {
                    Refusal::Config(format!(
                        "cannot open {} to lock it: {error}; nothing was written",
                        config.display()
                    ))
                })?;
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) if started.elapsed() < bound => {
                    std::thread::sleep(RETRY);
                    continue;
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(Refusal::Config(format!(
                        "another busbar is writing {}; if none is, stop every busbar and boot \
                         again; nothing was written",
                        config.display()
                    )));
                }
                Err(TryLockError::Error(error)) => {
                    return Err(Refusal::Config(format!(
                        "cannot lock {} ({error}); writing it back needs a filesystem with file \
                         locks; nothing was written",
                        config.display()
                    )));
                }
            }
            let held = file.metadata().map(|m| identity(&m));
            let named = fs::metadata(config).map(|m| identity(&m));
            match (held, named) {
                (Ok(held), Ok(named)) if held == named => return Ok(Self { file }),
                (Ok(_), Ok(_)) if started.elapsed() < bound => {}
                (Ok(_), Ok(_)) => {
                    return Err(Refusal::Config(format!(
                        "{} kept being replaced while this busbar waited to write it; nothing \
                         was written",
                        config.display()
                    )));
                }
                (Err(error), _) | (_, Err(error)) => {
                    return Err(Refusal::Config(format!(
                        "cannot stat {} ({error}); nothing was written",
                        config.display()
                    )));
                }
            }
        }
    }

    /// config.yaml's bytes, read through the handle [`Held::take_config`] locked (at offset 0:
    /// locking reads nothing). On Unix the lock is advisory and the path names this file (checked
    /// when it was taken); on Windows the lock is mandatory and a second handle could not read it.
    pub(crate) fn read_config(&self, config: &Path) -> Result<String, Refusal> {
        crate::files::read_bounded_from(&self.file, config)
    }
}

/// What tells the file a path names now from the one a handle holds: device and inode.
#[cfg(unix)]
fn identity(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

/// Windows has no inode through std (`file_index` is unstable): creation time, last write time
/// and length. A file renamed over config.yaml was written after the one it replaces, so its last
/// write time differs even when NTFS tunnelling hands it the old creation time.
#[cfg(windows)]
fn identity(meta: &fs::Metadata) -> (u64, u64, u64) {
    use std::os::windows::fs::MetadataExt;
    (
        meta.creation_time(),
        meta.last_write_time(),
        meta.file_size(),
    )
}

/// Remove a dead holder's temporaries beside config.yaml.
fn sweep(config: &Path) {
    let (Some(dir), Some(name)) = (config.parent(), config.file_name()) else {
        return;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let name = name.as_encoded_bytes();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file = entry.file_name();
        let leftover = file
            .as_encoded_bytes()
            .strip_prefix(name)
            .is_some_and(|rest| {
                LEFTOVERS.iter().any(|tail| {
                    rest.strip_prefix(tail.as_bytes())
                        .and_then(|suffix| std::str::from_utf8(suffix).ok())
                        .is_some_and(crate::files::temporary_pid)
                })
            });
        if leftover {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
#[path = "tests/lock_tests.rs"]
mod tests;
