// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE EXIT PATH (FIRST-START-TAKEOVER §2.7). A process that owns an unpublished first start
//! and leaves on purpose (a boot refusal, a signal before the listener, a one-shot command, the
//! end of `main`) first retires its own writer row, bounded and best-effort, so the next start of
//! the dataset takes over at once instead of waiting out the stall window. Only exits that run no
//! code (crash, SIGKILL, OOM, panic, hang) pay the window. A clippy rule keeps every other exit
//! call out of this crate.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use busbar_kernel::diagnostics::{FIRST_START_EXIT_RETIRED, FIRST_START_EXIT_RETIRE_FAILED};
use busbar_kernel::persistence::facade::CoreStore;
use busbar_kernel::persistence::first_start::{Abandoned, FirstStart};
use busbar_kernel::persistence::startup::{writer_hex, FIRST_START_STALL, READY_STEP};

static FIRST_START: OnceLock<Arc<FirstStart>> = OnceLock::new();

/// The longest an exit waits for the store to confirm the hand-over.
pub const EXIT_RETIRE_BUDGET: Duration = Duration::from_secs(5);

/// The status of an exit on SIGTERM, SIGINT, Ctrl+Break or a console close: 128 + SIGTERM.
pub(crate) const EXIT_SIGNALLED: i32 = 143;

/// Right after Store admission: arm the exit path if this process owns a first start.
pub fn arm(store: &CoreStore) {
    if let Some(first_start) = store.first_start() {
        let _ = FIRST_START.set(first_start);
    }
}

/// Set by the first hand-over of the armed first start: it runs once per process.
static HANDED_OVER: AtomicBool = AtomicBool::new(false);

/// Set by the first caller of [`exit`]: the process leaves once, from one thread.
static EXITING: AtomicBool = AtomicBool::new(false);

/// Exit with `code`, handing an unpublished first start over first. Several threads can refuse the
/// boot at the same moment (each data worker that fails to bind); `std::process::exit` is not safe
/// to run from two threads at once, so the first caller exits and the others wait for it to end
/// the process.
pub fn exit(code: i32) -> ! {
    if EXITING.swap(true, Ordering::SeqCst) {
        loop {
            std::thread::park();
        }
    }
    hand_over_armed();
    #[expect(
        clippy::disallowed_methods,
        reason = "the sole exit call, after unpublished first-start custody is handed over"
    )]
    std::process::exit(code);
}

/// Before the migrate-on-boot seam re-executes this process onto the upgraded config.yaml
/// (MIGRATE-ON-BOOT r42 §3 step 5): an exec leaves this image on purpose, so an armed first start
/// is handed over exactly as [`exit`] hands it over, and the new image takes over at once instead
/// of waiting out the stall window.
pub(crate) fn hand_over_before_exec() {
    hand_over_armed();
}

/// A one-shot command that returns out of `run` (a `--principal-transition` action that does not
/// serve) hands the armed first start over here, while its Store is still open. Once `run`
/// returns, the Store, its native instance and the control runtime are gone, and the retire that
/// [`exit`] would drive at the end of `main` cannot reach the backend: the writer row stays
/// admitted and the next start of the dataset waits out the stall window.
pub(crate) fn hand_over_before_return() {
    hand_over_armed();
}

/// Hand the armed first start over, once: a later exit finds it already handed over and does not
/// drive the retire again against a Store that may be closed by then.
fn hand_over_armed() {
    if let Some(first_start) = FIRST_START.get() {
        if !HANDED_OVER.swap(true, Ordering::SeqCst) {
            hand_over(first_start);
        }
    }
}

/// THE ONE EXEC (FIRST-START-TAKEOVER §2.9 (d)): replace this image with `command`. Its one caller,
/// the migrate-on-boot re-exec, reaches it through `migrate::restart`, which has already handed an
/// armed first start over ([`hand_over_before_exec`]) while the store was open, then closed every
/// instance. Returns only the failure.
#[cfg(unix)]
pub(crate) fn exec(command: &mut std::process::Command) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    #[expect(
        clippy::disallowed_methods,
        reason = "the sole exec call; its caller hands over first-start custody and closes instances before replacing the process"
    )]
    command.exec()
}

/// Windows has no exec: run `command` as a child on this console (stdio inherited, handles not:
/// std creates them non-inheritable), wait for it, and leave with its exit status through
/// [`exit`] (the first start was already handed over, so it is not driven again). This process
/// holds no instance while it waits.
///
/// The child never outlives this process: it runs in a kill-on-close Job whose only handle this
/// process holds (`child_job::run_tied`), so a supervisor that stops this PID, the Windows process viewer or any
/// TerminateProcess ends the child too, listeners and all. And this process does not leave before
/// the child: while it waits, every console control event (Ctrl+C, Ctrl+Break, close, logoff,
/// shutdown) is held by a listener here and never acted on, and the signal exit
/// ([`exit_on_signal`]) stands down, so the child, which receives the same event on the same
/// console, drains and exits first, and this process then exits with the child's status.
#[cfg(windows)]
pub(crate) fn exec(command: &mut std::process::Command) -> std::io::Error {
    let _held = hold_console_events();
    WAITING_ON_CHILD.store(true, Ordering::SeqCst);
    match busbar_core_connector::child_job::run_tied(command) {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(error) => {
            WAITING_ON_CHILD.store(false, Ordering::SeqCst);
            std::io::Error::other(format!(
                "the restarted busbar could not be run tied to this process in a kill-on-close \
                 Job Object ({error:?})"
            ))
        }
    }
}

/// Set while a Windows [`exec`] waits on its child: a console control event then ends the child
/// first, and this process leaves after it with the child's status, not 143.
#[cfg(windows)]
static WAITING_ON_CHILD: AtomicBool = AtomicBool::new(false);

/// A listener for each console control event, held (never polled) while [`exec`] waits. tokio's
/// console handler answers Ctrl+C and Ctrl+Break as handled while one of their listeners lives,
/// and holds close, logoff and shutdown without returning (returning would end this process at
/// once), so the default handler never ends this process before the child. A listener that cannot
/// be installed is skipped: its event behaves as before.
#[cfg(windows)]
fn hold_console_events() -> impl Sized {
    use tokio::signal::windows;
    (
        windows::ctrl_c().ok(),
        windows::ctrl_break().ok(),
        windows::ctrl_close().ok(),
        windows::ctrl_logoff().ok(),
        windows::ctrl_shutdown().ok(),
    )
}

type SignalAction = Box<dyn FnOnce() + Send>;

/// The first statement of `run`: until the listener's own handler owns signals, SIGTERM, SIGINT,
/// Ctrl+Break and a console close exit through [`exit`] (status 143), so an armed owner hands over.
/// Send the serving action on the handoff to retain the original signal subscription. On Windows,
/// while [`exec`] waits on its child, the signal is left to the child and this process does not
/// exit.
pub(crate) fn exit_on_signal() -> tokio::sync::oneshot::Sender<SignalAction> {
    exit_on(crate::shutdown_signal(), |code| {
        #[cfg(windows)]
        if WAITING_ON_CHILD.load(Ordering::SeqCst) {
            return;
        }
        exit(code)
    })
}

fn exit_on<S, L>(signal: S, leave: L) -> tokio::sync::oneshot::Sender<SignalAction>
where
    S: Future<Output = ()> + Send + 'static,
    L: FnOnce(i32) + Send + 'static,
{
    let (handoff, released) = tokio::sync::oneshot::channel::<SignalAction>();
    tokio::spawn(async move {
        tokio::pin!(signal);
        tokio::select! {
            biased;
            action = released => {
                if let Ok(action) = action {
                    signal.await;
                    action();
                }
            }
            () = &mut signal => leave(EXIT_SIGNALLED),
        }
    });
    handoff
}

/// Retire `first_start`'s writer (bounded) and report the outcome on this thread.
fn hand_over(first_start: &Arc<FirstStart>) {
    report(first_start, retire_on_exit(first_start.clone()));
}

/// What the hand-over did, or why it did not finish.
enum Outcome {
    Done(Abandoned),
    Failed(String),
}

/// Drive `abandon` on a helper thread with its own runtime (the dying thread may be inside the
/// control runtime and cannot drive async work), bounded by [`EXIT_RETIRE_BUDGET`].
fn retire_on_exit(first_start: Arc<FirstStart>) -> Outcome {
    let (sent, received) = std::sync::mpsc::channel();
    let helper = std::thread::Builder::new()
        .name("busbar-exit-retire".into())
        .spawn(move || {
            let outcome = match busbar_kernel::rt::current_thread().enable_all().build() {
                Ok(runtime) => runtime.block_on(async {
                    match tokio::time::timeout(EXIT_RETIRE_BUDGET, first_start.abandon()).await {
                        Ok(Ok(abandoned)) => Outcome::Done(abandoned),
                        Ok(Err(error)) => Outcome::Failed(format!("refused: {error:?}")),
                        Err(_) => Outcome::Failed("the store did not answer in time".into()),
                    }
                }),
                Err(error) => Outcome::Failed(format!("no runtime: {error}")),
            };
            let _ = sent.send(outcome);
        });
    match helper {
        Ok(_) => received
            .recv_timeout(EXIT_RETIRE_BUDGET + Duration::from_secs(1))
            .unwrap_or_else(|_| Outcome::Failed("the store did not answer in time".into())),
        Err(error) => Outcome::Failed(format!("no helper thread: {error}")),
    }
}

/// Emitted on the exiting thread, outside any runtime, after the helper joined.
fn report(first_start: &FirstStart, outcome: Outcome) {
    let writer = writer_hex(&first_start.owner());
    match outcome {
        Outcome::Done(Abandoned::Retired) => tracing::info!(
            diag = %FIRST_START_EXIT_RETIRED.banner(),
            writer = %writer,
            "first start handed over on exit: writer {writer} retired; the next start of this \
             dataset takes over at once"
        ),
        Outcome::Done(Abandoned::Published | Abandoned::NotAdmitted) => {}
        Outcome::Done(Abandoned::Unconfirmed) => failed(&writer, "outcome unknown"),
        Outcome::Failed(reason) => failed(&writer, &reason),
    }
}

fn failed(writer: &str, reason: &str) {
    tracing::warn!(
        diag = %FIRST_START_EXIT_RETIRE_FAILED.banner(),
        writer = %writer,
        reason = %reason,
        "first start not handed over ({reason}); the next start of this dataset waits up to {} s, \
         plus {} s per plane already done",
        FIRST_START_STALL.as_secs(),
        READY_STEP.as_secs(),
    );
}

/// A test's first step when it needs a dropped-in plugin library (`test_host::needs_dropped_in_plugins`): where
/// the platform cannot load one the test ends here, through this module's [`exit`], handed to the test host,
/// so the loader has no exit of its own.
#[cfg(test)]
pub(crate) fn needs_dropped_in_plugins(needs: &str) {
    busbar_plugin_loader::test_host::hand_in_exit(exit);
    busbar_plugin_loader::test_host::needs_dropped_in_plugins(needs);
}

#[cfg(test)]
#[path = "tests/exit.rs"]
mod tests;
