// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Synchronous hand-off of a borrowing closure to a long-lived worker thread.

use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

/// Type-erased borrowing closure queued for execution by [`run_on`].
pub struct Job {
    run: unsafe fn(*mut ()),
    data: *mut (),
    done: SyncSender<()>,
}

// SAFETY: `run_on`, the only constructor, requires `F: Send` and `R: Send`, and blocks on `done` (on
// return and on unwind) until `Job::run` finishes or the `Job` is dropped unrun, so the stack slot at
// `data` remains live and exclusively owned by this `Job` across the transfer.
unsafe impl Send for Job {}

impl Job {
    /// Executes the closure (catching panics) and unblocks the waiting [`run_on`] caller.
    pub fn run(self) {
        // SAFETY: `data` points to `run_on`'s live stack `Slot`, exclusively owned until `done` is sent.
        unsafe { (self.run)(self.data) };
        let _ = self.done.send(());
    }
}

struct Slot<F, R> {
    f: Option<F>,
    r: Option<std::thread::Result<R>>,
}

/// # Safety
/// `p` must point to an exclusively borrowed, live `Slot<F, R>`.
unsafe fn trampoline<F: FnOnce() -> R, R>(p: *mut ()) {
    // SAFETY: caller guarantees `p` is an exclusively owned, live `Slot<F, R>`.
    let slot = unsafe { &mut *p.cast::<Slot<F, R>>() };
    if let Some(f) = slot.f.take() {
        slot.r = Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
    }
}

/// Waits on drop until the worker finishes or drops the `Job`, so an unwind cannot skip the wait.
struct Completion(Receiver<()>);

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.0.recv();
    }
}

/// Dispatches `f` via `send` and blocks until execution completes or the `Job` is dropped unrun,
/// even when `send` unwinds.
///
/// `f` may borrow from the caller, but it and its result cross threads, so both must be `Send`:
///
/// ```compile_fail,E0277
/// let shared = std::rc::Rc::new(1);
/// let _ = busbar_ffi::os::worker::run_on(drop, || drop(shared));
/// ```
///
/// ```compile_fail,E0277
/// let _ = busbar_ffi::os::worker::run_on(drop, || std::rc::Rc::new(1));
/// ```
pub fn run_on<F: FnOnce() -> R + Send, R: Send>(
    send: impl FnOnce(Job),
    f: F,
) -> std::thread::Result<R> {
    let mut slot = Slot {
        f: Some(f),
        r: None,
    };
    let (done_tx, done_rx) = sync_channel::<()>(1);
    // Declared after `slot`, so an unwind out of `send` waits here before `slot` is destroyed.
    let completion = Completion(done_rx);
    send(Job {
        run: trampoline::<F, R>,
        data: (&raw mut slot).cast(),
        done: done_tx,
    });
    // Blocks until the worker finishes or drops `done_tx`, ensuring `slot` is no longer aliased.
    drop(completion);
    slot.r.take().unwrap_or_else(|| {
        Err(Box::new("the job was dropped unrun") as Box<dyn std::any::Any + Send>)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    use std::time::Duration;

    use super::{Job, run_on};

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

    #[test]
    fn a_job_dropped_unrun_is_err() {
        let answer = run_on(drop, || 1);
        assert!(answer.is_err());
    }

    #[test]
    fn an_unwinding_dispatch_waits_for_its_outstanding_job() {
        let (job_tx, job_rx) = sync_channel::<Job>(1);
        let (unwound_tx, unwound_rx) = sync_channel::<Option<&'static str>>(1);
        let caller = std::thread::spawn(move || {
            let dispatch = std::panic::AssertUnwindSafe(|| {
                run_on(
                    |job| {
                        job_tx.send(job).expect("receiver alive");
                        panic!("dispatch blew up");
                    },
                    || (),
                )
            });
            let payload = std::panic::catch_unwind(dispatch).expect_err("the dispatch panicked");
            let message = payload.downcast_ref::<&'static str>().copied();
            unwound_tx.send(message).expect("test alive");
        });
        let job = job_rx.recv().expect("the job was handed off");
        let early = unwound_rx.recv_timeout(Duration::from_secs(1));
        // Dropped, never run: without the wait its slot is already gone.
        drop(job);
        assert_eq!(
            early,
            Err(RecvTimeoutError::Timeout),
            "the caller unwound past a slot its outstanding job still points to"
        );
        assert_eq!(unwound_rx.recv(), Ok(Some("dispatch blew up")));
        caller.join().expect("caller");
    }
}
