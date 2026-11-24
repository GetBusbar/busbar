// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Phase synchronization for benchmark workers that may fail to start, return early, or panic.

use std::panic;
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;

/// Release all workers at the end of each phase, or as soon as one cannot participate.
pub struct PhaseBarrier {
    workers: usize,
    state: Mutex<PhaseState>,
    changed: Condvar,
}

#[derive(Default)]
struct PhaseState {
    arrived: usize,
    generation: usize,
    cancelled: bool,
}

impl PhaseBarrier {
    fn new(workers: usize) -> Self {
        Self {
            workers,
            state: Mutex::default(),
            changed: Condvar::new(),
        }
    }

    /// Return `None` when the worker should exit because startup or a peer failed.
    pub fn wait(&self) -> Option<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.cancelled {
            return None;
        }

        let generation = state.generation;
        state.arrived += 1;
        if state.arrived == self.workers {
            state.arrived = 0;
            state.generation = generation.wrapping_add(1);
            self.changed.notify_all();
        } else {
            state = self
                .changed
                .wait_while(state, |state| {
                    !state.cancelled && state.generation == generation
                })
                .unwrap_or_else(PoisonError::into_inner);
        }
        (!state.cancelled).then_some(())
    }

    fn cancel(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.cancelled = true;
        self.changed.notify_all();
    }

    fn cancel_on_panic<T>(&self, run: impl FnOnce() -> T) -> T {
        let _cancel = CancelOnPanic(self);
        run()
    }

    fn scope<'env, T>(
        &'env self,
        run: impl for<'scope> FnOnce(&'scope thread::Scope<'scope, 'env>) -> T,
    ) -> T {
        // Cancel inside the scope so its automatic joins can finish even on a partial startup.
        thread::scope(|scope| self.cancel_on_panic(|| run(scope)))
    }
}

struct CancelOnPanic<'a>(&'a PhaseBarrier);

impl Drop for CancelOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.cancel();
        }
    }
}

/// Run scoped workers that call `phases.wait()?` at each rendezvous and return `Some` on success.
pub fn run_workers<T: Send>(
    count: usize,
    worker: impl Fn(usize, &PhaseBarrier) -> Option<T> + Sync,
) -> Vec<T> {
    let phases = PhaseBarrier::new(count);
    phases.scope(|scope| {
        let workers: Vec<_> = (0..count)
            .map(|index| {
                let (phases, worker) = (&phases, &worker);
                thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        let result = phases.cancel_on_panic(|| worker(index, phases));
                        if result.is_none() {
                            phases.cancel();
                        }
                        result
                    })
                    .unwrap_or_else(|error| {
                        panic!("could not spawn benchmark worker {index}: {error}")
                    })
            })
            .collect();
        workers
            .into_iter()
            .filter_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|payload| panic::resume_unwind(payload))
            })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(10);

    #[test]
    fn workers_rendezvous_across_multiple_phases() {
        assert_finishes(|| {
            let arrivals = [const { AtomicUsize::new(0) }; 4];
            let finished = run_workers(3, |index, phases| {
                for phase in &arrivals {
                    phase.fetch_add(1, Ordering::Relaxed);
                    phases.wait()?;
                    assert_eq!(phase.load(Ordering::Relaxed), 3);
                }
                Some(index)
            });
            assert_eq!(finished, [0, 1, 2]);
        });
    }

    #[test]
    fn partial_startup_releases_a_waiting_worker() {
        assert_finishes(|| {
            let phases = PhaseBarrier::new(2);
            let cancelled = AtomicBool::new(false);
            let failure = panic::catch_unwind(|| {
                phases.scope(|scope| {
                    scope.spawn(|| {
                        cancelled.store(phases.wait().is_none(), Ordering::Relaxed);
                    });
                    wait_for_arrival(&phases);
                    panic!("simulated worker spawn failure");
                });
            })
            .unwrap_err();
            assert!(cancelled.into_inner());
            assert_eq!(
                failure.downcast_ref::<&str>(),
                Some(&"simulated worker spawn failure")
            );
        });
    }

    #[test]
    fn worker_returning_none_releases_a_waiting_peer() {
        assert_finishes(|| {
            let finished = run_workers(2, |index, phases| {
                phases.wait()?;
                if index == 1 {
                    wait_for_arrival(phases);
                    return None::<()>;
                }
                assert!(phases.wait().is_none());
                assert!(phases.wait().is_none());
                None
            });
            assert!(finished.is_empty());
        });
    }

    #[test]
    fn worker_panic_releases_peers_and_preserves_the_payload() {
        assert_finishes(|| {
            let cancelled = AtomicBool::new(false);
            let failure = panic::catch_unwind(|| {
                run_workers(2, |index, phases| {
                    phases.wait()?;
                    if index == 1 {
                        wait_for_arrival(phases);
                        panic!("simulated worker failure");
                    }
                    cancelled.store(
                        phases.wait().is_none() && phases.wait().is_none(),
                        Ordering::Relaxed,
                    );
                    None::<()>
                })
            })
            .unwrap_err();
            assert!(cancelled.into_inner());
            assert_eq!(
                failure.downcast_ref::<&str>(),
                Some(&"simulated worker failure")
            );
        });
    }

    fn wait_for_arrival(phases: &PhaseBarrier) {
        let deadline = Instant::now() + TIMEOUT;
        while phases.state.lock().unwrap().arrived != 1 {
            assert!(Instant::now() < deadline, "peer did not reach the barrier");
            thread::yield_now();
        }
    }

    fn assert_finishes(test: impl FnOnce() + panic::UnwindSafe + Send + 'static) {
        let (send, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = send.send(panic::catch_unwind(test));
        });
        result
            .recv_timeout(TIMEOUT)
            .expect("benchmark workers did not finish")
            .unwrap_or_else(|payload| panic::resume_unwind(payload));
        worker.join().unwrap();
    }
}
