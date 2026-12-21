// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Durable atomic file publish (`temp -> write -> flush -> fsync(file) -> rename -> fsync(parent)`)
//! and directory durability choke point, enforced by `structure-lint` (`A-persistence`).
//! Temps are created `O_EXCL` after unlinking stale names and cleaned up by an RAII guard on error.

use std::io;
use std::path::Path;

pub(crate) use crate::off_path::durable_documents as documents;

pub use documents::{
    inspect_document, recover_document, replace_document, DocumentInspection, DocumentReplace,
};

/// Options for [`write_with`].
#[derive(Clone, Copy, Default)]
pub struct DurableOpts {
    /// Unix file mode set at open (no `chmod` TOCTOU window). `None` uses OS/umask default.
    /// No-op on Windows: confidentiality there inherits the parent directory ACL.
    pub mode: Option<u32>,
}

pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_with(path, bytes, DurableOpts::default())
}

pub(crate) fn holding_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(crate) fn sync_holding_dir(path: &Path) -> io::Result<()> {
    match sync_dir(holding_dir(path)) {
        Err(e) if fsync_unsupported(&e) => Ok(()),
        other => other,
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    crate::durable::hooks::parent_fsync(dir)?;
    #[cfg(unix)]
    {
        // Caller-owned parent directory, never untrusted input.
        busbar_contract::confined_path::TrustedPath::internal(dir)
            .open_dir()?
            .sync_all()
    }

    #[cfg(not(unix))]
    {
        let _no_barrier = dir;
        Ok(())
    }
}

fn fsync_unsupported(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
    )
}

pub fn remove(path: &Path) -> io::Result<()> {
    std::fs::remove_file(path)?;
    sync_holding_dir(path)
}

/// Create `path` and missing ancestors, syncing each new directory's parent.
pub fn create_dir_all(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    // Single stat avoids a TOCTOU race between `is_dir` and `exists`.
    match std::fs::metadata(path) {
        Ok(found) if found.is_dir() => return Ok(()),
        Ok(_) => return Err(crate::cold::durable::not_a_directory(path)),
        Err(_) => {}
    }
    if let Some(parent) = path.parent().filter(|parent| !parent.exists()) {
        create_dir_all(parent)?;
    }
    match std::fs::create_dir(path) {
        Ok(()) => sync_holding_dir(path),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            Err(crate::cold::durable::not_a_directory(path))
        }
        Err(e) => Err(e),
    }
}

pub fn write_with(path: &Path, bytes: &[u8], opts: DurableOpts) -> io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = holding_dir(path);
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "durable::write: path has no file name",
        )
    })?;
    let mut tmp_name = std::ffi::OsString::with_capacity(file_name.len() + 32);
    tmp_name.push(".");
    tmp_name.push(file_name);
    {
        use std::fmt::Write as _;
        write!(
            tmp_name,
            ".{}-{}.tmp",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
        .expect("writing to an OsString cannot fail");
    }
    let tmp = parent.join(tmp_name);

    #[cfg(test)]
    crate::durable::hooks::plant_decoy_if_armed(&tmp);

    struct TmpGuard<'a> {
        tmp: &'a Path,
        armed: bool,
    }
    impl Drop for TmpGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = std::fs::remove_file(self.tmp);
            }
        }
    }
    let mut guard = TmpGuard {
        tmp: &tmp,
        armed: true,
    };

    {
        let mut open_opts = std::fs::OpenOptions::new();
        open_opts.write(true);
        // Unlink any stale temp or planted symlink before `O_CREAT | O_EXCL` so we never follow a link.
        let _ = std::fs::remove_file(&tmp);
        open_opts.create_new(true);
        #[cfg(unix)]
        if let Some(m) = opts.mode {
            use std::os::unix::fs::OpenOptionsExt as _;
            open_opts.mode(m);
        }
        #[cfg(not(unix))]
        let _mode_is_unix_only = opts;
        fault_point!(FaultStep::Create);
        let mut f = open_opts.open(&tmp)?;
        fault_point!(FaultStep::Write);
        f.write_all(bytes)?;
        fault_point!(FaultStep::Flush);
        f.flush()?;
        fault_point!(FaultStep::Fsync);
        f.sync_all()?;
    }
    fault_point!(FaultStep::Rename);
    std::fs::rename(&tmp, path)?;
    guard.armed = false;

    sync_holding_dir(path)
}

#[cfg(test)]
macro_rules! fault_point {
    ($step:expr) => {
        if let Some(err) = crate::durable::hooks::fault_take_if($step) {
            return Err(err);
        }
    };
}
#[cfg(not(test))]
macro_rules! fault_point {
    ($step:expr) => {};
}
use fault_point;

#[cfg(test)]
use crate::durable::hooks::FaultStep;

#[cfg(test)]
#[path = "tests/durable_hooks.rs"]
pub(crate) mod hooks;

#[cfg(test)]
#[path = "tests/durable_tests.rs"]
mod tests;
