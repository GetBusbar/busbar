// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SLOW-STORE-STALL: a reload-class disk read's typed half ([`DiskRead::typed_prepared`]: the
//! documents re-read, the deployment and providers catalog typed under the read's grammar) is
//! synchronous work. M4 (02ec42de85) moved the read's two candidate parses and the build's
//! validation off the runtime worker but left this half on it: on a one-worker runtime every other
//! task stalled for the whole typed parse (the 221 ms gap of
//! `slow_store_read_does_not_stall_the_executor`, CI 40817, `disk.typed`).
//!
//! The read's documents are reached through [`RootRules::held_document`], the one hook inside the
//! typed half a test can slow down: it spends `READ_COST` of blocking work and records how far a
//! 5 ms ticker task advanced while it ran. A held worker ticks 0 times; a free one about 30.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::secure::SecureString;
use busbar_kernel::appbuild::{
    read_config_documents, read_disk_candidate, DocumentPatchLoad, RootRules,
};
use busbar_kernel::config::{EnvSubst, RootCfg};

/// The stand-in for a heavy document's read and typed parse: blocking, non-yielding work.
const READ_COST: Duration = Duration::from_millis(150);
/// The ticker's period while the typed half runs.
const TICK: Duration = Duration::from_millis(5);
/// A free worker ticks about 30 times in `READ_COST`; a held one ticks 0 times. 10 leaves room for
/// a loaded debug runner without letting a held worker pass.
const MIN_TICKS_INSIDE: u64 = 10;

/// A locked deployment: the read returns after its candidate parse with no Store overlay to reopen,
/// so the typed half is the only stretch left.
const DEPLOYMENT: &str =
    "providers: {}\nconfig: {locked: true}\nstore:\n  module: memory\n  settings: {}\n";

/// Rules that read every file, and, once armed, spend `READ_COST` blocking inside each document
/// read, recording the fewest ticks the ticker made during one.
struct SlowRead {
    armed: AtomicBool,
    ticks: Arc<AtomicU64>,
    reads: AtomicU64,
    fewest_inside: AtomicU64,
}

impl RootRules for SlowRead {
    fn check(&self, _: &RootCfg) -> Result<(), String> {
        Ok(())
    }

    fn held_document(&self, _path: &Path) -> Option<SecureString> {
        if self.armed.load(Ordering::SeqCst) {
            let before = self.ticks.load(Ordering::SeqCst);
            std::thread::sleep(READ_COST);
            let inside = self.ticks.load(Ordering::SeqCst) - before;
            self.fewest_inside.fetch_min(inside, Ordering::SeqCst);
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        None
    }
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-disk-read-typed-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_disk_reads_typed_half_runs_off_the_only_worker() {
    let dir = scratch("off-worker");
    let config = dir.join("config.yaml");
    std::fs::write(&config, DEPLOYMENT).expect("config");

    let stop = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicU64::new(0));
    let ticker = {
        let (stop, ticks) = (Arc::clone(&stop), Arc::clone(&ticks));
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(TICK).await;
                ticks.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    let rules = Arc::new(SlowRead {
        armed: AtomicBool::new(false),
        ticks: Arc::clone(&ticks),
        reads: AtomicU64::new(0),
        fewest_inside: AtomicU64::new(u64::MAX),
    });

    // Spawned, so the read is polled on the runtime's only worker (the test body runs on the
    // runner's own thread, which is not a worker).
    let read = {
        let (rules, config) = (Arc::clone(&rules), config.clone());
        tokio::spawn(async move {
            let prepared = Arc::new(
                read_config_documents(
                    &config,
                    None,
                    false,
                    EnvSubst::Strict,
                    &*rules,
                    DocumentPatchLoad {
                        patch: None,
                        providers_patch: None,
                        admission: None,
                    },
                )?
                .own_read()?,
            );
            let read = read_disk_candidate(
                &config,
                None,
                EnvSubst::Strict,
                &*rules,
                Err("a locked deployment reopens no Store overlay".to_owned()),
                prepared.grammar(),
            )
            .await?;
            assert!(read.candidate.locked, "the fixture deployment is locked");
            // Only the typed half is slowed: the candidate read above ran unslowed.
            rules.armed.store(true, Ordering::SeqCst);
            read.typed_prepared(&config, None, EnvSubst::Strict, &*rules, prepared)
                .map(|_| ())
        })
    };
    let read = read.await.expect("the read task joins");
    stop.store(true, Ordering::SeqCst);
    ticker.await.expect("the ticker joins");

    read.expect("the locked deployment reads and types");
    let reads = rules.reads.load(Ordering::SeqCst);
    assert!(
        reads >= 1,
        "the typed half must have gone through the slowed document read it is measuring"
    );
    let inside = rules.fewest_inside.load(Ordering::SeqCst);
    assert!(
        inside >= MIN_TICKS_INSIDE,
        "EXECUTOR STALLED: the {}ms ticker advanced only {inside} times during {}ms of \
         synchronous document read inside DiskRead::typed_prepared (at least {MIN_TICKS_INSIDE} \
         required; {reads} read(s)). The disk read's typed half ran on the runtime's only worker: \
         it must hand the worker off while it reads and types the documents.",
        TICK.as_millis(),
        READ_COST.as_millis(),
    );
    let _ = std::fs::remove_dir_all(&dir);
}
