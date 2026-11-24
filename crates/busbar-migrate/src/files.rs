// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The file side of step 1's probes and step 5's write (MIGRATE-ON-BOOT §A3 1, 5b, 5d): bounded
//! reads, the in-place probes, `create_like` (a new file with the source's mode and owner), the
//! backup copy and the fsynced rename. Temporary names are per process and `O_EXCL`.
//!
//! Windows (a shipped target) has no mode bits, numeric owner, device number or directory fsync
//! through std: each Unix-only step below is `cfg(unix)` and says what stands in for it there.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::{Refusal, MAX_CONFIG_BYTES};

/// `<file><suffix>` beside `file`.
pub(crate) fn sibling(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    file.with_file_name(name)
}

fn directory(file: &Path) -> PathBuf {
    match file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn io_refusal(path: &Path, what: &str, error: &std::io::Error) -> Refusal {
    Refusal::Config(format!(
        "{what} {}: {error}; nothing was written",
        path.display()
    ))
}

pub(crate) fn read_bounded(path: &Path) -> Result<String, Refusal> {
    let file = File::open(path).map_err(|error| io_refusal(path, "cannot read", &error))?;
    read_bounded_from(&file, path)
}

/// [`read_bounded`] through a handle already open on `path` (at offset 0).
pub(crate) fn read_bounded_from(file: &File, path: &Path) -> Result<String, Refusal> {
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| io_refusal(path, "cannot read", &error))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
        return Err(Refusal::Config(format!(
            "{} is larger than {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| Refusal::Config(format!("{} is not UTF-8 text", path.display())))
}

/// Step 1's probes, before anything else runs (§A3 1, "writable first" and "same mount"):
/// config.yaml opens for writing (no create, no truncate, closed at once), and in its directory a
/// probe file can be created `O_EXCL`, renamed, and config.yaml hard-linked, on the same device.
/// Every probe name is removed again; nothing else is touched.
pub(crate) fn probe_in_place(config: &Path) -> Result<(), Refusal> {
    let read_only = |error: &std::io::Error| {
        Refusal::Config(format!(
            "{} predates 1.6.0 and is read-only ({error}); the one-time upgrade rewrites it. Boot \
             this deployment once with its config directory writable, in place and in its own \
             environment (the same BUSBAR_CONFIG_OVERLAY, the same paths), then make it \
             read-only again",
            config.display()
        ))
    };
    OpenOptions::new()
        .write(true)
        .open(config)
        .map_err(|error| read_only(&error))?;
    let single_file = |why: &str| {
        Refusal::Config(format!(
            "{} is mounted as a single file (or its directory cannot link/rename it: {why}); the \
             one-time upgrade replaces it by rename and keeps config.yaml.1.5.5 beside it. Mount \
             the config directory instead (for example `-v $PWD/busbar:/etc/busbar`), boot once, \
             then you may mount it read-only again",
            config.display()
        ))
    };
    // Windows has no device number through std: a config.yaml on another volume than its directory
    // fails the hard-link probe below (ERROR_NOT_SAME_DEVICE), refused in the same words.
    #[cfg(unix)]
    {
        let dir = directory(config);
        let file_dev = fs::metadata(config)
            .map_err(|error| io_refusal(config, "cannot stat", &error))?
            .dev();
        let dir_dev = fs::metadata(&dir)
            .map_err(|error| io_refusal(&dir, "cannot stat", &error))?
            .dev();
        if file_dev != dir_dev {
            return Err(single_file("it is on another device than its directory"));
        }
    }
    let pid = std::process::id();
    let one = sibling(config, &format!(".busbar-probe.{pid}"));
    let two = sibling(config, &format!(".busbar-probe2.{pid}"));
    let three = sibling(config, &format!(".busbar-probe3.{pid}"));
    for leftover in [&one, &two, &three] {
        let _ = fs::remove_file(leftover);
    }
    let outcome = (|| -> Result<(), Refusal> {
        new_private(&one).map_err(|error| match error.kind() {
            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => read_only(&error),
            _ => single_file(&error.to_string()),
        })?;
        fs::rename(&one, &two).map_err(|error| single_file(&error.to_string()))?;
        fs::hard_link(config, &three).map_err(|error| single_file(&error.to_string()))?;
        Ok(())
    })();
    for probe in [&one, &two, &three] {
        let _ = fs::remove_file(probe);
    }
    outcome
}

/// 5R's precondition: a backup already present must hold exactly the source bytes (a crash after
/// 5b's link); one with other bytes is refused, nothing written.
pub(crate) fn backup_absent_or_equal(backup: &Path, source: &[u8]) -> Result<(), Refusal> {
    if absent_or_matches(backup, source)
        .map_err(|error| io_refusal(backup, "cannot read", &error))?
    {
        return Ok(());
    }
    Err(Refusal::Config(format!(
        "{} is present and holds other bytes than config.yaml; it is the 1.5.5 backup this \
         upgrade keeps. Move it away (it may be an earlier rollback's copy), then boot again; \
         nothing was written",
        backup.display()
    )))
}

/// Compare only as far as the first difference or one byte past the bounded source.
pub(crate) fn absent_or_matches(backup: &Path, source: &[u8]) -> std::io::Result<bool> {
    let mut file = match File::open(backup) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    let mut remaining = source;
    let mut chunk = [0u8; 8192];
    loop {
        // One byte past the source suffices to detect a longer backup.
        let limit = chunk.len().min(remaining.len().saturating_add(1));
        let read = match file.read(&mut chunk[..limit]) {
            Ok(n) => n,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if read == 0 {
            return Ok(remaining.is_empty());
        }
        let Some(tail) = remaining.strip_prefix(&chunk[..read]) else {
            return Ok(false);
        };
        remaining = tail;
    }
}

/// The spelling emitted by `std::process::id()` in a migration temporary name.
pub(crate) fn temporary_pid(text: &str) -> bool {
    matches!(text.as_bytes().first(), Some(b'1'..=b'9')) && text.parse::<u32>().is_ok()
}

/// 5b: write `bytes` to `<config>.busbar-new.<pid>` (`O_EXCL`), with config.yaml's permission bits
/// (set by `fchmod`, not left to the umask) and, where this process may, its owner; fsynced.
pub(crate) fn create_like(config: &Path, bytes: &[u8]) -> Result<PathBuf, Refusal> {
    create_like_at(config, config, bytes)
}

/// 5a2 and 5b: write `bytes` to `<target>.busbar-new.<pid>` (`O_EXCL`) with `like`'s permission
/// bits (set by `fchmod`, not left to the umask) and, where this process may, its owner; fsynced.
/// The caller renames it over `target`.
pub(crate) fn create_like_at(like: &Path, target: &Path, bytes: &[u8]) -> Result<PathBuf, Refusal> {
    let source = fs::metadata(like).map_err(|error| io_refusal(like, "cannot stat", &error))?;
    // Windows: no mode bits or numeric owner to copy. The new file is created in `target`'s
    // directory (config.yaml's own) and takes that directory's inheritable ACEs, which is what
    // protects it there; an explicit ACE set on `like` alone is not carried over.
    #[cfg(not(unix))]
    let _ = &source;
    let fresh = sibling(target, &format!(".busbar-new.{}", std::process::id()));
    let _ = fs::remove_file(&fresh);
    let written = (|| -> Result<(), Refusal> {
        let mut file =
            new_private(&fresh).map_err(|error| io_refusal(&fresh, "cannot create", &error))?;
        #[cfg(unix)]
        {
            let mode = source.permissions().mode() & 0o7777;
            file.set_permissions(fs::Permissions::from_mode(mode))
                .map_err(|error| io_refusal(&fresh, "cannot set the mode of", &error))?;
            // Another owner's file stays this process's when it may not hand it over; the mode is kept.
            let _ = std::os::unix::fs::fchown(&file, Some(source.uid()), Some(source.gid()));
            let set = file
                .metadata()
                .map_err(|error| io_refusal(&fresh, "cannot stat", &error))?
                .permissions()
                .mode()
                & 0o7777;
            if set != mode {
                return Err(Refusal::Config(format!(
                    "{} did not take the mode {mode:o} of {} (it has {set:o}); the upgrade keeps \
                     the source's mode. Nothing was renamed",
                    fresh.display(),
                    like.display()
                )));
            }
        }
        file.write_all(bytes)
            .map_err(|error| io_refusal(&fresh, "cannot write", &error))?;
        file.sync_all()
            .map_err(|error| io_refusal(&fresh, "cannot fsync", &error))?;
        Ok(())
    })();
    match written {
        Ok(()) => Ok(fresh),
        Err(refusal) => {
            let _ = fs::remove_file(&fresh);
            Err(refusal)
        }
    }
}

/// 5b: keep the source bytes as `config.yaml.1.5.5`, a byte copy (its own inode, so no later
/// in-place rewrite of config.yaml can reach the rollback copy): written with config.yaml's mode
/// and owner and fsynced through [`create_like_at`], then linked into place without replacing
/// anything, and the directory fsynced, all before the stamped file is renamed over config.yaml.
/// A backup already present was checked equal by 5R and is kept.
pub(crate) fn keep_backup(config: &Path, backup: &Path, bytes: &[u8]) -> Result<(), Refusal> {
    let copy = create_like_at(config, backup, bytes)?;
    let backup_link = fs::hard_link(&copy, backup);
    let _ = fs::remove_file(&copy);
    match backup_link {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            backup_absent_or_equal(backup, bytes)?;
        }
        Err(error) => return Err(io_refusal(backup, "cannot keep the backup", &error)),
    }
    let dir = directory(backup);
    sync_directory(&dir).map_err(|error| {
        Refusal::Config(format!(
            "backup {} is present, but cannot fsync {}: {error}; backup durability is unconfirmed",
            backup.display(),
            dir.display()
        ))
    })
}

/// 5d: rename the new file over config.yaml, then fsync the directory.
pub(crate) fn replace(fresh: &Path, config: &Path) -> Result<(), Refusal> {
    replace_and_sync(fresh, config, sync_directory)
}

fn replace_and_sync(
    fresh: &Path,
    config: &Path,
    sync: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<(), Refusal> {
    if let Err(error) = fs::rename(fresh, config) {
        let _ = fs::remove_file(fresh);
        return Err(io_refusal(config, "cannot replace", &error));
    }
    let dir = directory(config);
    sync(&dir).map_err(|error| {
        Refusal::Config(format!(
            "{} was replaced, but cannot fsync {}: {error}; replacement durability is unconfirmed",
            config.display(),
            dir.display()
        ))
    })
}

/// `O_EXCL` create of a new file for writing, 0600 on Unix. Windows has no mode bits: the file
/// takes the inheritable ACEs of the directory it is created in, which is what protects it there.
pub(crate) fn new_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

/// fsync `dir`, so a rename or link in it is durable.
#[cfg(unix)]
pub(crate) fn sync_directory(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Windows has no directory fsync through std (a directory opens only with backup semantics, and
/// `FlushFileBuffers` needs write access to it): NTFS journals the rename or link itself, and every
/// file put in place here was fsynced (`sync_all`) before it was renamed or linked. Nothing to do.
#[cfg(not(unix))]
pub(crate) fn sync_directory(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
#[path = "tests/files_tests.rs"]
mod tests;
