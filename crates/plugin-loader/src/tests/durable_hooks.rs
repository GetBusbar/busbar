// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::cell::{Cell, RefCell};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FaultStep {
    Create,
    Write,
    Flush,
    Fsync,
    Rename,
    DirSync,
}

thread_local! {
    /// One-shot `(step, raw_os_errno)` fault injected on the next matching step on this thread.
    static FAULT_INJECT: RefCell<Option<(FaultStep, i32)>> = const { RefCell::new(None) };
    static PARENT_FSYNCS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    static PLANT_DECOY: Cell<bool> = const { Cell::new(false) };
    #[cfg(unix)]
    static PLANT_LINK: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

pub(crate) fn fault_arm(step: FaultStep, errno: i32) {
    FAULT_INJECT.with(|c| *c.borrow_mut() = Some((step, errno)));
}

pub(crate) fn fault_reset() {
    FAULT_INJECT.with(|c| *c.borrow_mut() = None);
    PARENT_FSYNCS.with(|c| c.borrow_mut().clear());
}

pub(crate) fn fault_take_if(step: FaultStep) -> Option<io::Error> {
    FAULT_INJECT.with(|c| {
        let mut slot = c.borrow_mut();
        match *slot {
            Some((s, errno)) if s == step => {
                *slot = None;
                Some(io::Error::from_raw_os_error(errno))
            }
            _ => None,
        }
    })
}

pub(crate) fn parent_fsync(parent: &Path) -> io::Result<()> {
    PARENT_FSYNCS.with(|c| c.borrow_mut().push(parent.to_path_buf()));
    match fault_take_if(FaultStep::DirSync) {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub(crate) fn parent_fsynced() -> Option<PathBuf> {
    PARENT_FSYNCS.with(|c| c.borrow().last().cloned())
}

pub(crate) fn parents_fsynced() -> Vec<PathBuf> {
    PARENT_FSYNCS.with(|c| c.borrow().clone())
}

pub(crate) fn plant_decoy_arm() {
    PLANT_DECOY.with(|c| c.set(true));
}

#[cfg(unix)]
pub(crate) fn plant_link_arm(target: &Path) {
    PLANT_LINK.with(|c| *c.borrow_mut() = Some(target.to_path_buf()));
}

pub(crate) fn plant_decoy_if_armed(tmp: &Path) {
    if PLANT_DECOY.with(|c| c.replace(false)) {
        let _ = std::fs::write(tmp, b"leftover from a crashed run");
    }
    #[cfg(unix)]
    if let Some(target) = PLANT_LINK.with(|c| c.borrow_mut().take()) {
        let _ = std::os::unix::fs::symlink(target, tmp);
    }
}
