// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A synchronous hand-off of a borrowing closure to another thread (busbar-plugin-loader `ffi_thread`: plugin
//! code that may arm a plugin-side TLS destructor runs on a permanent worker, never on a thread that retires).
//!
//! [`run_on`] gives a closure that borrows the caller's stack (`&str`s, raw plugin handles: neither `'static` nor
//! `Send`) to whatever thread runs the [`Job`] it hands out, and blocks until that thread has run it. No safe API
//! does this across a long-lived worker: `std::thread::scope` joins the threads it spawns, and a permanent worker is
//! never joined; a channel of `Box<dyn FnOnce() + Send + 'static>` refuses the borrowing, non-`Send` closure.
//!
//! `unsafe` here: the job's type-erased trampoline (fn-pointer type and its definition), its one call, its slot
//! view, and `Send` for `Job`.

use std::sync::mpsc::{SyncSender, sync_channel};

/// One closure handed to another thread by [`run_on`]. Run it with [`Job::run`], exactly once (it is consumed);
/// dropping it unrun makes `run_on` answer the hand-off's failure. It holds no `'static` data: [`run_on`] does not
/// return while a `Job` it made is alive.
pub struct Job {
    run: unsafe fn(*mut ()),
    data: *mut (),
    done: SyncSender<()>,
}

// SAFETY: `data` points at a slot on the stack of the thread blocked in `run_on`, and `run` is the trampoline
// monomorphised for it. Neither is `Send` in general (the closure may capture raw plugin handles and `&str`s).
// Sending the job is sound only because of the rendezvous in `run_on`: it hands the job out and then BLOCKS on
// `done` until the job has run (`done` is sent after the call returns) or has been dropped unrun (the sender
// disconnects), so the slot is never dropped, moved or observed concurrently while another thread holds the
// pointer. That is `std::thread::scope`'s argument with the join replaced by the `done` rendezvous.
unsafe impl Send for Job {}

impl Job {
    /// Runs the job's closure on this thread (a panic in it is caught and handed back to `run_on`'s caller), then
    /// tells `run_on` it has finished.
    pub fn run(self) {
        // SAFETY: `run` and `data` come from the same `Job`, made by `run_on` for the slot `data` points at; that
        // `run_on` is blocked on `done` (sent only below, after the call), so the slot is alive and nothing else
        // touches it; `self` is consumed, so the trampoline runs at most once per slot.
        unsafe { (self.run)(self.data) };
        let _ = self.done.send(());
    }
}

/// The caller's closure and, once run, its answer.
struct Slot<F, R> {
    f: Option<F>,
    r: Option<std::thread::Result<R>>,
}

/// # Safety
/// `p` points at a live `Slot<F, R>` no other thread touches for the call.
unsafe fn trampoline<F: FnOnce() -> R, R>(p: *mut ()) {
    // SAFETY: the caller's contract: `p` is the `Slot<F, R>` `run_on` made, alive and touched by no one else
    // until `done` is sent.
    let slot = unsafe { &mut *p.cast::<Slot<F, R>>() };
    if let Some(f) = slot.f.take() {
        slot.r = Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
    }
}

/// Hands `f` to `send` as a [`Job`] and blocks until the thread that runs it has finished: the answer, or the
/// panic it raised. `send` passes the job on (a channel to a worker that calls [`Job::run`]); a job dropped unrun
/// (the worker gone) is a hand-off failure, answered as `Err` like a panic.
pub fn run_on<F: FnOnce() -> R, R>(send: impl FnOnce(Job), f: F) -> std::thread::Result<R> {
    let mut slot = Slot {
        f: Some(f),
        r: None,
    };
    let (done_tx, done_rx) = sync_channel::<()>(1);
    send(Job {
        run: trampoline::<F, R>,
        data: (&raw mut slot).cast(),
        done: done_tx,
    });
    // Ok: the job ran and finished. Err: every sender is gone, so the job was dropped unrun. Either way no other
    // thread holds the slot any longer.
    let _ = done_rx.recv();
    slot.r.take().unwrap_or_else(|| {
        Err(Box::new("the job was dropped unrun") as Box<dyn std::any::Any + Send>)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::sync_channel;

    use super::{Job, run_on};

    /// The closure borrows the caller's stack, runs on another thread exactly once, and its answer comes back.
    #[test]
    fn a_borrowing_closure_runs_on_the_worker_and_answers() {
        let (tx, rx) = sync_channel::<Job>(0);
        let worker = std::thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                job.run();
            }
        });
        let name = String::from("borrowed");
        let here = std::thread::current().id();
        for _ in 0..3 {
            let (len, there) = run_on(
                |job| tx.send(job).expect("worker alive"),
                || (name.len(), std::thread::current().id()),
            )
            .expect("no panic");
            assert_eq!(len, 8);
            assert_ne!(there, here, "the closure ran on the worker");
        }
        drop(tx);
        worker.join().expect("worker");
    }

    /// A panic in the closure is caught on the worker and handed back; the worker keeps serving.
    #[test]
    fn a_panic_comes_back_as_err() {
        let (tx, rx) = sync_channel::<Job>(0);
        let worker = std::thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                job.run();
            }
        });
        let failed = run_on(
            |job| tx.send(job).expect("worker alive"),
            || panic!("inside"),
        );
        assert!(failed.is_err());
        assert_eq!(
            run_on(|job| tx.send(job).expect("worker alive"), || 7).ok(),
            Some(7)
        );
        drop(tx);
        worker.join().expect("worker");
    }

    /// A job dropped unrun (the worker gone) is an `Err`, never a read of the closure's answer.
    #[test]
    fn a_job_dropped_unrun_is_err() {
        let answer = run_on(drop, || 1);
        assert!(answer.is_err());
    }
}
