// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Runs plugin lifecycle FFI crossings on permanent worker threads that never exit.
//!
//! A plugin cdylib statically links its own Rust `std`, whose TLS destructors register
//! `pthread_key_create` callbacks inside the plugin image. Unmapping via `dlclose` leaves a
//! dangling callback pointer if any thread that armed a key later exits; `RTLD_NODELETE` cannot be
//! used because glibc matches `/proc/self/fd/N` by name string on fd reuse.
//!
//! Routing load/unload and lifecycle slots (`dlopen`, `dlclose`, `busbar_plugin_door`, `validate`,
//! `open`, `refresh`, `retire`, `close`, `ready`, `check`, `locate`) onto permanent workers avoids
//! retiring threads that touched plugin TLS. Per-request ops stay inline for latency; a third-party
//! plugin that first arms a TLS destructor on a request path (e.g. a thread-caching allocator) is a
//! known residual.

use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Mutex, OnceLock};

pub(crate) use busbar_ffi::os::worker::Job;

pub(crate) struct Workers {
    pub(crate) all: Vec<SyncSender<Job>>,
    idle: Vec<usize>,
}

impl Workers {
    const fn empty() -> Self {
        Self {
            all: Vec::new(),
            idle: Vec::new(),
        }
    }
}

fn workers() -> &'static Mutex<Workers> {
    static WORKERS: OnceLock<Mutex<Workers>> = OnceLock::new();
    WORKERS.get_or_init(|| Mutex::new(Workers::empty()))
}

std::thread_local! {
    static PERMANENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn on_permanent_worker() -> bool {
    PERMANENT.with(std::cell::Cell::get)
}

#[track_caller]
pub(crate) fn debug_assert_permanent(what: &str) {
    debug_assert!(
        on_permanent_worker(),
        "{what} entered plugin code on thread {:?}, which is not a permanent FFI worker",
        std::thread::current().name()
    );
}

pub(crate) fn worker(rx: &Receiver<Job>) {
    PERMANENT.with(|p| p.set(true));
    while let Ok(job) = rx.recv() {
        job.run();
    }
}

pub(crate) struct Lease {
    pub(crate) workers: &'static Mutex<Workers>,
    pub(crate) idx: usize,
    pub(crate) tx: SyncSender<Job>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.workers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .idle
            .push(self.idx);
    }
}

fn acquire(workers: &'static Mutex<Workers>) -> Lease {
    {
        let mut p = workers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(idx) = p.idle.pop() {
            return Lease {
                workers,
                tx: p.all[idx].clone(),
                idx,
            };
        }
    }
    crate::cold::ffi_thread::grow(workers)
}

pub(crate) fn on_plugin_thread<F: FnOnce() -> R + Send, R: Send>(f: F) -> std::thread::Result<R> {
    on_plugin_thread_in(workers(), f)
}

fn on_plugin_thread_in<F: FnOnce() -> R + Send, R: Send>(
    workers: &'static Mutex<Workers>,
    f: F,
) -> std::thread::Result<R> {
    let lease = acquire(workers);
    let answer = busbar_ffi::os::worker::run_on(
        |job| {
            lease
                .tx
                .send(job)
                .expect("a plugin FFI worker never exits, so its receiver is always live");
        },
        f,
    );
    drop(lease);
    answer
}

#[cfg(test)]
#[path = "tests/ffi_thread_tests.rs"]
mod tests;
