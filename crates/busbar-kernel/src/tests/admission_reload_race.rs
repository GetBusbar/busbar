// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! (a) The admission gate under reload: many admissions run while generations are published, and
//! each is judged under exactly one generation.
//!
//! What [`AppHandle::admit_current`] gives every request, checked here from inside its decision:
//! - the generation the request holds is the serving one for the WHOLE decision (no publication
//!   lands between the gate's generation check and the end of `authorize`);
//! - everything a publication writes before it stores the generation is that generation's while
//!   the decision runs: the shared `config_generation` cell (every route's chain epoch is judged
//!   against it), the process's installed limits (`publish_limits`), and the role-binding key the
//!   request is admitted as (`App::bound_key`, from the generation's own bindings), never a mix;
//! - no admission after a publication is judged under the generation it replaced. "After" is
//!   exact: an `admit_current` call that starts once the publishing `swap_with_commit` has
//!   returned (its `current.store` and the release of the admission gate both happened before
//!   the call, ordered here through `published`). Such a call is either judged under that
//!   generation or a later one, or, holding an older one, refused as `StaleGeneration`.
//! - no decision panics while generations are published continuously: a pass may read a mixed
//!   state before it is discarded, so nothing in an `authorize` closure may assume two shared fields
//!   agree; any panic in a reader thread fails the fixture (the scope re-raises it).
//!
//! The publications and the installed limits are process-wide, so the fixture runs alone in its
//! own child process.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use crate::state::{AdmissionRefusal, App, AppHandle, InvocationId};

const CHILD: &str = "BUSBAR_ADMISSION_RELOAD_RACE_CHILD";
const WITNESS: &str = "admission reload race fixture completed";
/// Generations published after the first.
const GENERATIONS: u64 = 64;
/// Set in the fixture's child to run it with the admission gate removed.
const GATE_REMOVED: &str = "BUSBAR_ADMISSION_GATE_REMOVED";
/// Generations published when the gate is removed.
const REMOVED_GENERATIONS: u64 = 1024;
/// Threads admitting requests while they are published.
const READERS: u64 = 6;

/// A generation's tag: stated in its limits, its bindings' group and the epoch it publishes.
fn tag_of(app: &App) -> u64 {
    app.limits
        .as_ref()
        .expect("every fixture generation states its limits")
        .key_gauge_limit as u64
}

fn group_of(tag: u64) -> String {
    format!("g{tag}")
}

fn generation(base: &App, tag: u64) -> Arc<App> {
    let mut next = base.clone();
    next.limits = Some(crate::config::LimitsResolved {
        key_gauge_limit: tag as usize,
        ..Default::default()
    });
    next.rebind(BTreeMap::from([(
        crate::auth::native_chain::ANONYMOUS.into(),
        BTreeMap::from([(
            crate::config::auth::UNGOVERNED_ROLE.into(),
            crate::config::RoleBindingCfg {
                group: Some(group_of(tag)),
                admin_scope: None,
                verbs: None,
                plane_grants: BTreeMap::new(),
                allow_caller_credential: Vec::new(),
            },
        )]),
    )]));
    Arc::new(next)
}

/// Publish `next` as epoch `tag`, as a confirmed reload does: the shared generation cell, the
/// limits and the App all change at the one publication point.
async fn publish(live: &AppHandle, next: Arc<App>, tag: u64) {
    let _application = live.application.lock().await;
    let next = live
        .swap_with_commit(next, None, Some(tag), || Ok(None), &mut false)
        .expect("a fixture generation publishes");
    live.finish_apply(&next).await;
}

/// Everything the decision reads must be the held generation's, while it runs.
fn judge(live: &AppHandle, app: &App) -> Result<(), &'static str> {
    let tag = tag_of(app);
    if !std::ptr::eq(&*live.load(), app) {
        return Err("a publication landed inside the decision");
    }
    if app.config_generation.load(Ordering::Acquire) != tag {
        return Err("the shared generation cell is another generation's");
    }
    let installed = crate::config::limits::installed().map(|limits| limits.key_gauge_limit as u64);
    if installed != Some(tag) {
        return Err("the installed limits are another generation's");
    }
    let key = app
        .bound_key(
            crate::auth::native_chain::ANONYMOUS,
            "anonymous",
            std::iter::empty::<&str>,
        )
        .ok_or("the generation's bindings bind the anonymous principal")?;
    if key.group.as_deref() != Some(group_of(tag).as_str()) {
        return Err("the role-binding key is another generation's");
    }
    Ok(())
}

fn invocation(id: u64) -> InvocationId {
    InvocationId::from_request_id(std::num::NonZeroU64::new(id).expect("ids start at 1"))
}

#[test]
fn every_admission_during_reloads_is_judged_under_one_generation_and_never_a_replaced_one() {
    if std::env::var_os(CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the reload race in its own process");
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains(WITNESS),
            "reload race fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    // Run with the gate removed (only by `the_reload_race_fixture_fails_with_the_gate_removed`):
    // more publications, so a tear the gate would have prevented is all but certain to be seen.
    let removed = std::env::var_os(GATE_REMOVED).is_some();
    if removed {
        crate::state::admission_gate::REMOVED.store(true, Ordering::SeqCst);
    }
    let generations = if removed {
        REMOVED_GENERATIONS
    } else {
        GENERATIONS
    };
    let base = crate::inbound::native::tests::app();
    let first = generation(&base, 0);
    assert_eq!(first.config_generation.load(Ordering::Acquire), 0);
    first.publish_limits();
    let next: Vec<Arc<App>> = (1..=generations)
        .map(|tag| generation(&base, tag))
        .collect();
    let live = AppHandle::new(first);

    // The highest tag whose publication has returned.
    let published = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    let admitted = AtomicU64::new(0);
    let refused_stale = AtomicU64::new(0);

    std::thread::scope(|scope| {
        for reader in 0..READERS {
            let (live, published, done) = (&live, &published, &done);
            let (admitted, refused_stale) = (&admitted, &refused_stale);
            scope.spawn(move || {
                let mut id = reader * 100_000_000 + 1;
                while !done.load(Ordering::Acquire) {
                    let floor = published.load(Ordering::Acquire);
                    let held = live.load();
                    match live.admit_current(&held, invocation(id), |app| judge(live, app)) {
                        Ok(lease) => {
                            assert!(Arc::ptr_eq(lease.generation(), &held));
                            let tag = tag_of(lease.generation());
                            assert!(
                                tag >= floor,
                                "admitted under generation {tag} after generation {floor} was \
                                 published"
                            );
                            admitted.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(AdmissionRefusal::StaleGeneration) => {
                            assert!(
                                tag_of(&live.load()) > tag_of(&held),
                                "refused as stale while its generation still serves"
                            );
                            refused_stale.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(AdmissionRefusal::Policy(why)) => {
                            panic!("a torn admission (generation {}): {why}", tag_of(&held))
                        }
                    }
                    id += 1;
                }
            });
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the publisher's runtime");
        runtime.block_on(async {
            let mut id = 900_000_000_000;
            for (tag, next) in (1..=generations).zip(next) {
                let replaced = live.load();
                publish(&live, next, tag).await;
                published.store(tag, Ordering::Release);
                // A request still holding the generation this publication replaced, admitted
                // after it: refused, never judged under the replaced generation.
                id += 1;
                assert!(matches!(
                    live.admit_current(&replaced, invocation(id), |_| Ok::<(), &str>(())),
                    Err(AdmissionRefusal::StaleGeneration)
                ));
                // A request starting now is judged under this generation.
                id += 1;
                let now = live.load();
                assert_eq!(tag_of(&now), tag);
                let lease = live
                    .admit_current(&now, invocation(id), |app| judge(&live, app))
                    .expect("admitted under the generation just published");
                assert_eq!(tag_of(lease.generation()), tag);
                std::thread::yield_now();
            }
        });
        done.store(true, Ordering::Release);
    });

    assert!(
        admitted.load(Ordering::Relaxed) > 0,
        "the readers admitted requests"
    );
    println!(
        "admitted={} refused_stale={}",
        admitted.load(Ordering::Relaxed),
        refused_stale.load(Ordering::Relaxed)
    );
    println!("{WITNESS}");
}

const STARVATION_CHILD: &str = "BUSBAR_ADMISSION_WRITER_STARVATION_CHILD";
const STARVATION_WITNESS: &str = "admission writer starvation fixture completed";
/// Threads admitting continuously while generations are published.
const ADMITTING: u64 = 32;
/// Generations published while they admit.
const PUBLICATIONS: u64 = 16;
/// The longest one publication may take while the admissions run. A publication that waits for
/// the gate behind an endless stream of admissions never finishes, so any bound shows it.
const PUBLICATION_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// Condition 3: a publication (a reload, a revocation's config apply) is never starved by
/// admissions. 32 threads admit continuously, each decision lasting a while, so
/// that some admission is deciding at every instant: a gate that made a publication wait for the
/// admissions deciding (or let new ones in past it) would keep it out for as long as they arrive.
/// Each of the 16 publications must complete within [`PUBLICATION_BOUND`]. The test is the same on
/// every target: the preference must be the gate's own, not the platform lock's.
#[test]
fn a_publication_completes_within_a_bound_while_32_threads_admit_continuously() {
    use std::time::{Duration, Instant};
    if std::env::var_os(STARVATION_CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(STARVATION_CHILD, "1")
            .output()
            .expect("run the starvation fixture in its own process");
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(STARVATION_WITNESS),
            "writer starvation fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let base = crate::inbound::native::tests::app();
    let first = generation(&base, 0);
    first.publish_limits();
    let next: Vec<Arc<App>> = (1..=PUBLICATIONS)
        .map(|tag| generation(&base, tag))
        .collect();
    let live = AppHandle::new(first);
    let done = AtomicBool::new(false);
    let admitted = AtomicU64::new(0);
    let (took_tx, took_rx) = std::sync::mpsc::channel::<(u64, Duration)>();

    let outcome = std::thread::scope(|scope| {
        let (live, done, admitted) = (&live, &done, &admitted);
        for reader in 0..ADMITTING {
            scope.spawn(move || {
                let mut id = reader * 100_000_000 + 1;
                while !done.load(Ordering::Acquire) {
                    let held = live.load();
                    let _ = live.admit_current(&held, invocation(id), |_| {
                        let until = Instant::now() + Duration::from_micros(200);
                        while Instant::now() < until {
                            std::hint::spin_loop();
                        }
                        Ok::<(), ()>(())
                    });
                    admitted.fetch_add(1, Ordering::Relaxed);
                    id += 1;
                }
            });
        }
        scope.spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the publisher's runtime");
            runtime.block_on(async {
                for (tag, next) in (1..=PUBLICATIONS).zip(next) {
                    // Let the admissions fill the gate before each publication asks for it.
                    let floor = admitted.load(Ordering::Relaxed);
                    while admitted.load(Ordering::Relaxed) < floor + ADMITTING
                        && !done.load(Ordering::Acquire)
                    {
                        std::thread::yield_now();
                    }
                    let started = Instant::now();
                    publish(live, next, tag).await;
                    if took_tx.send((tag, started.elapsed())).is_err() {
                        return;
                    }
                }
            });
        });
        let mut outcome = Ok(Duration::ZERO);
        for _ in 1..=PUBLICATIONS {
            match took_rx.recv_timeout(PUBLICATION_BOUND) {
                Ok((tag, took)) if took > PUBLICATION_BOUND => {
                    outcome = Err(format!("publication {tag} took {took:?}"));
                    break;
                }
                Ok((_, took)) => {
                    outcome = outcome.map(|longest: Duration| longest.max(took));
                }
                Err(_) => {
                    outcome = Err(format!(
                        "a publication did not complete within {PUBLICATION_BOUND:?} while \
                         {ADMITTING} threads admitted: starved by admissions"
                    ));
                    break;
                }
            }
        }
        // Stop the admissions either way, so a starved publication finishes and the scope joins.
        done.store(true, Ordering::Release);
        outcome
    });
    let longest = outcome.unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        tag_of(&live.load()),
        PUBLICATIONS,
        "every publication landed"
    );
    assert!(admitted.load(Ordering::Relaxed) > 0);
    println!(
        "admitted={} longest publication={longest:?}",
        admitted.load(Ordering::Relaxed)
    );
    println!("{STARVATION_WITNESS}");
}

const TORN_CHILD: &str = "BUSBAR_ADMISSION_TORN_PUBLICATION_CHILD";
const TORN_WITNESS: &str = "admission torn publication fixture completed";

/// Condition 4: a publication that panics inside its exclusive section, after it has written the
/// shared generation cell (and the limits) and before it stores the App, leaves admissions
/// REFUSED as stale: never judged on the half-published generation, neither by a request holding
/// the generation still stored nor by one holding the generation that was never stored. The next
/// publication that completes serves again.
#[test]
fn a_publication_panicking_between_the_generation_cell_and_the_store_leaves_admissions_refused() {
    if std::env::var_os(TORN_CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(TORN_CHILD, "1")
            .output()
            .expect("run the torn publication fixture in its own process");
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(TORN_WITNESS),
            "torn publication fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the publisher's runtime");
    let base = crate::inbound::native::tests::app();
    let first = generation(&base, 0);
    first.publish_limits();
    let live = AppHandle::new(first);
    runtime.block_on(publish(&live, generation(&base, 1), 1));
    let stored = live.load();
    assert_eq!(tag_of(&stored), 1);

    // Generation 2 panics between the cell store and the App store.
    let half = generation(&base, 2);
    crate::state::PANIC_BEFORE_STORE.with(|armed| armed.set(true));
    let mut published = false;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        live.swap_with_commit(
            Arc::clone(&half),
            None,
            Some(2),
            || Ok(None),
            &mut published,
        )
    }));
    assert!(panicked.is_err(), "the injected panic fired");
    assert!(
        !published,
        "the half publication never reported itself published"
    );
    assert!(
        Arc::ptr_eq(&live.load(), &stored),
        "the App was never stored"
    );
    assert_eq!(
        stored.config_generation.load(Ordering::Acquire),
        2,
        "the generation cell was written: the generation is half published"
    );

    let mut id = 1;
    for (holding, what) in [
        (&stored, "the still-stored generation"),
        (&half, "the half one"),
    ] {
        for _ in 0..3 {
            id += 1;
            match live.admit_current(holding, invocation(id), |app| judge(&live, app)) {
                Err(AdmissionRefusal::StaleGeneration) => {}
                Err(AdmissionRefusal::Policy(why)) => {
                    panic!("an admission holding {what} was judged on a half publication: {why}")
                }
                Ok(_) => panic!("an admission holding {what} was admitted on a half publication"),
            }
        }
    }

    // A later publication that completes serves again, judged under its own generation.
    runtime.block_on(publish(&live, generation(&base, 3), 3));
    let now = live.load();
    assert_eq!(tag_of(&now), 3);
    id += 1;
    let lease = live
        .admit_current(&now, invocation(id), |app| judge(&live, app))
        .unwrap_or_else(|_| panic!("admitted under the generation published after the half one"));
    assert_eq!(tag_of(lease.generation()), 3);
    println!("{TORN_WITNESS}");
}

/// A test hook slot of `state` or its admission gate: run once, on this thread.
type Hook = std::cell::RefCell<Option<Box<dyn FnOnce()>>>;

/// Arm `slot` on this thread with `hook`.
fn arm(slot: &'static std::thread::LocalKey<Hook>, hook: impl FnOnce() + 'static) {
    let hook: Box<dyn FnOnce()> = Box::new(hook);
    slot.with(|armed| *armed.borrow_mut() = Some(hook));
}

const MID_SECTION_CHILD: &str = "BUSBAR_ADMISSION_STALE_MID_SECTION_CHILD";
const MID_SECTION_WITNESS: &str = "admission stale refusal mid-section fixture completed";

/// The interleaving the reload race fixture met at random in loops 40563 and 40568
/// (`refused as stale while its generation still serves`), forced: an admission's `begin` returns
/// with no section open; a publication then opens its section and raises `torn`, and holds the
/// section before it stores the App while the admission reads `torn`. The generation the admission
/// holds still serves, so that read is no verdict: the decision is made again once the section
/// ends (the admission waits for it), and is then refused stale because its generation was
/// replaced, never while `load` still returns the generation it holds.
#[test]
fn an_admission_reading_torn_inside_a_later_section_is_not_refused_while_its_generation_serves() {
    if std::env::var_os(MID_SECTION_CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(MID_SECTION_CHILD, "1")
            .output()
            .expect("run the mid-section fixture in its own process");
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(MID_SECTION_WITNESS),
            "mid-section fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let base = crate::inbound::native::tests::app();
    let first = generation(&base, 0);
    first.publish_limits();
    let next = generation(&base, 1);
    let live = AppHandle::new(first);
    let held = live.load();

    // admission -> publisher: `begin` returned (no section open), publish now.
    let (begun_tx, begun_rx) = std::sync::mpsc::channel::<()>();
    // publisher -> admission: the section is open and `torn` raised; the App is not stored.
    let (torn_tx, torn_rx) = std::sync::mpsc::channel::<()>();
    // admission -> publisher: end the section (the admission waits for it, or has returned).
    let (end_tx, end_rx) = std::sync::mpsc::channel::<()>();

    std::thread::scope(|scope| {
        let live = &live;
        scope.spawn(move || {
            begun_rx
                .recv()
                .expect("the admission's begin returned before the publication");
            arm(&crate::state::INSIDE_NEXT_SECTION, move || {
                torn_tx
                    .send(())
                    .expect("the admission waits for the raised torn");
                // Every sender dropped (the admission thread ended) also ends the section.
                let _ = end_rx.recv();
            });
            let mut published = false;
            live.swap_with_commit(next, None, Some(1), || Ok(None), &mut published)
                .expect("generation 1 publishes");
            assert!(published, "generation 1 was published whole");
        });

        let held = &held;
        scope.spawn(move || {
            arm(&crate::state::AFTER_NEXT_BEGIN, move || {
                begun_tx
                    .send(())
                    .expect("the publisher waits for the admission's begin");
                torn_rx
                    .recv()
                    .expect("the publication raised torn inside its section");
            });
            let waiting = end_tx.clone();
            arm(
                &crate::state::admission_gate::ON_NEXT_OPEN_SECTION,
                move || {
                    let _ = waiting.send(());
                },
            );
            let verdict = live.admit_current(held, invocation(1), |_| Ok::<(), &str>(()));
            // What serves at the verdict, read before the section is let end.
            let serving = tag_of(&live.load());
            let waited = crate::state::admission_gate::ON_NEXT_OPEN_SECTION
                .with(|hook| hook.borrow_mut().take().is_none());
            let _ = end_tx.send(());
            match verdict {
                Err(AdmissionRefusal::StaleGeneration) => {
                    assert!(
                        serving > tag_of(held),
                        "refused as stale while its generation still serves"
                    );
                }
                Err(AdmissionRefusal::Policy(why)) => {
                    panic!("a torn admission (generation {}): {why}", tag_of(held))
                }
                Ok(_) => panic!("admitted under generation 0 after generation 1 was published"),
            }
            assert!(
                waited,
                "the admission waited for the publication section it overlapped"
            );
        });
    });

    assert_eq!(tag_of(&live.load()), 1, "generation 1 serves");
    println!("{MID_SECTION_WITNESS}");
}

/// Condition 7: the reload race fixture proves something only if it fails without the gate. This
/// runs it, in one CI run beside the gated one, with the gate REMOVED
/// (`admission_gate::REMOVED`: admissions and publications no longer exclude each other) and
/// requires it to FAIL on one of its race assertions: a decision that saw a publication land inside
/// it or another generation's cell, limits or key (`a torn admission`), an admission judged under
/// a replaced generation, or one refused while its generation still served (the half-publication
/// refusal seen from outside the gate).
#[test]
fn the_reload_race_fixture_fails_with_the_gate_removed() {
    const RACE: &str =
        "every_admission_during_reloads_is_judged_under_one_generation_and_never_a_replaced_one";
    const CAUGHT: [&str; 3] = [
        "a torn admission",
        "after generation",
        "refused as stale while its generation still serves",
    ];
    let module = module_path!()
        .split_once("::")
        .map_or(module_path!(), |(_, path)| path);
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", &format!("{module}::{RACE}"), "--nocapture"])
        .env(CHILD, "1")
        .env(GATE_REMOVED, "1")
        .output()
        .expect("run the reload race with the gate removed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("running 1 test"),
        "the race fixture was not the test run: {stdout}"
    );
    assert!(
        !output.status.success() && !stdout.contains(WITNESS),
        "the reload race fixture PASSED with the admission gate removed, so it proves nothing \
         about the gate:\n{stdout}\n{stderr}"
    );
    assert!(
        CAUGHT
            .iter()
            .any(|caught| stdout.contains(caught) || stderr.contains(caught)),
        "the fixture failed without the gate, but not on a race assertion:\n{stdout}\n{stderr}"
    );
}
