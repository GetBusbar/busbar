// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code of `crate::ffi_thread`.

use std::sync::mpsc::sync_channel;
use std::sync::Mutex;

use crate::ffi_thread::{worker, Job, Lease, Pool};

/// Grow the FFI pool by one permanent worker, named for the process's thread list, and lease it:
/// reached only when no worker is idle (the routed crossings are lifecycle ones, never a
/// request's).
#[cold]
pub(crate) fn grow(pool: &'static Mutex<Pool>) -> Lease {
    let (tx, rx) = sync_channel::<Job>(0);
    std::thread::Builder::new()
        .name("busbar-plugin-ffi".to_owned())
        .spawn(move || worker(&rx))
        .expect("spawn a plugin FFI worker thread");
    let mut p = pool.lock().unwrap_or_else(|p| p.into_inner());
    p.all.push(tx.clone());
    Lease {
        pool,
        idx: p.all.len() - 1,
        tx,
    }
}
