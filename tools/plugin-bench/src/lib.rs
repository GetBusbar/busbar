// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **busbar-plugin-bench**: load ONE plugin and hammer its kind slots, with no gateway in the way.
//!
//! The plugin is a native image, admitted and opened exactly as core does it (`busbar-plugin-loader`'s
//! `admit` and instance registry). No sealing, journal, HTTP or router runs on the measured path.
//!
//! It REPORTS and never gates: ns p50/p99 per op, allocations and bytes per op (the counting
//! allocator), RSS after 10k/100k/1M calls, the p50 per op-index window (state growth), and the
//! off-CPU share under N threads (lock waits park a thread; the share of wall time not on a CPU is
//! the measurable stand-in for lock-wait time). See the README for the command a plugin repo runs.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod alloc;
mod report;
pub mod stats;
mod store;

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub use alloc::CountingAlloc;
use stats::{OpStats, Recorder};

/// A bench binary's whole `main`: install the counting allocator and run the bench over the `--plugin` path.
#[macro_export]
macro_rules! bench_main {
    () => {
        #[global_allocator]
        static BENCH_ALLOC: $crate::CountingAlloc = $crate::CountingAlloc;
        fn main() {
            std::process::exit($crate::run());
        }
    };
}

/// Where the plugin comes from.
#[derive(Clone)]
pub enum Target {
    /// A dropped-in native image.
    Dropped(PathBuf),
}

impl Target {
    fn label(&self) -> String {
        match self {
            Target::Dropped(p) => p.display().to_string(),
        }
    }
}

/// The run's settings, from the command line.
#[derive(Clone)]
pub struct Config {
    pub kind: String,
    pub ops: u64,
    pub threads: Vec<usize>,
    pub budget: Duration,
    pub json: Option<PathBuf>,
    pub only: Vec<String>,
    pub settings: Option<Vec<u8>>,
}

const USAGE: &str = "\
busbar-plugin-bench: load ONE busbar plugin and hammer it (report only, never a gate)

USAGE:
  busbar-plugin-bench --kind store --plugin <path/to/libX.{so,dylib}> [options]

OPTIONS:
  --plugin <path>        a dropped-in native image (required)
  --kind <kind>          store
  --ops <n>              calls per op (default 1000000, split over the threads)
  --threads <list>       thread counts to run, e.g. 1,4 (default 1,4)
  --budget-secs <s>      wall budget per scenario and thread count (default 10); a run that hits
                         it reports how many calls it made
  --only <a,b>           run only scenarios whose name contains one of these
  --json <path>          machine-readable output (default target/plugin-bench/<kind>.json)
  --settings <file>      the instance settings JSON (default: the kind's built-in fixture)
";

fn parse(args: &[String]) -> Result<(Config, Option<PathBuf>), String> {
    let mut cfg = Config {
        kind: String::new(),
        ops: 1_000_000,
        threads: vec![1, 4],
        budget: Duration::from_secs(10),
        json: None,
        only: Vec::new(),
        settings: None,
    };
    let mut plugin = None;
    let mut it = args.iter();
    let list = |v: &str| -> Result<Vec<usize>, String> {
        v.split(',')
            .map(|x| {
                x.trim()
                    .parse()
                    .map_err(|_| format!("not a number list: {v}"))
            })
            .collect()
    };
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        match a.as_str() {
            "-h" | "--help" => return Err(String::new()),
            "--plugin" => plugin = Some(PathBuf::from(val()?)),
            "--kind" => cfg.kind = val()?,
            "--ops" => cfg.ops = val()?.parse().map_err(|_| "--ops: not a number")?,
            "--threads" => cfg.threads = list(&val()?)?,
            "--budget-secs" => {
                cfg.budget = Duration::from_secs_f64(
                    val()?.parse().map_err(|_| "--budget-secs: not a number")?,
                );
            }
            "--only" => cfg.only = val()?.split(',').map(str::to_string).collect(),
            "--json" => cfg.json = Some(PathBuf::from(val()?)),
            "--settings" => {
                let p = val()?;
                cfg.settings = Some(std::fs::read(&p).map_err(|e| format!("{p}: {e}"))?);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if cfg.kind.is_empty() {
        return Err("--kind is required".into());
    }
    if cfg.threads.is_empty() || cfg.threads.contains(&0) || cfg.ops == 0 {
        return Err("--threads and --ops must be positive".into());
    }
    Ok((cfg, plugin))
}

/// Run the bench from the process arguments; the exit code (0 unless the run could not start or a
/// plugin answered something a workload cannot continue from). Never a performance gate.
#[must_use]
pub fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cfg, plugin) = match parse(&args) {
        Ok(v) => v,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}\n");
            }
            eprint!("{USAGE}");
            return 2;
        }
    };
    let target = match plugin {
        Some(p) => Target::Dropped(std::fs::canonicalize(&p).unwrap_or(p)),
        None => {
            eprintln!("error: --plugin is required\n");
            eprint!("{USAGE}");
            return 2;
        }
    };
    match run_with(&cfg, &target) {
        Ok(failed) => i32::from(failed),
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// One workload over one opened instance: a unit of work is one or more timed crossings.
pub(crate) trait Scenario {
    /// Do one unit of work, timing each crossing through `rec`.
    fn unit(&mut self, rec: &mut Recorder) -> Result<(), String>;
}

/// How a thread builds its scenario (given its thread index).
pub(crate) type Make = Box<dyn Fn(usize) -> Result<Box<dyn Scenario>, String> + Send + Sync>;

/// A named workload: its op names, the op whose count ends it, and how a thread builds it.
pub(crate) struct Spec {
    pub name: String,
    pub ops: Vec<&'static str>,
    pub primary: usize,
    pub make: Make,
}

/// One scenario at one thread count, merged over its threads.
pub(crate) struct Outcome {
    pub scenario: String,
    pub threads: usize,
    pub ops: Vec<(&'static str, OpStats)>,
    pub wall: Duration,
    pub off_cpu: Option<f64>,
    pub rss_start: u64,
    pub stopped_by_budget: bool,
    pub error: Option<String>,
}

fn run_with(cfg: &Config, target: &Target) -> Result<bool, String> {
    let counting = alloc::installed();
    let specs = match cfg.kind.as_str() {
        "store" => store::specs(cfg, target)?,
        other => {
            return Err(format!(
                "kind {other:?} has no workload yet (see the README)"
            ))
        }
    };
    let specs: Vec<Spec> = specs
        .into_iter()
        .filter(|s| cfg.only.is_empty() || cfg.only.iter().any(|o| s.name.contains(o.as_str())))
        .collect();
    let mut outcomes = Vec::new();
    let mut failed = false;
    for spec in &specs {
        for &threads in &cfg.threads {
            let o = run_spec(cfg, spec, threads);
            failed |= o.error.is_some();
            report::line(&o);
            outcomes.push(o);
        }
    }
    let json = cfg
        .json
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("target/plugin-bench/{}.json", cfg.kind)));
    report::table(&outcomes, counting, target);
    report::write_json(&json, cfg, target, counting, &outcomes)?;
    println!("\nmachine-readable: {}", json.display());
    Ok(failed)
}

fn run_spec(cfg: &Config, spec: &Spec, threads: usize) -> Outcome {
    let per_thread = cfg.ops.div_ceil(threads as u64);
    let rss_start = stats::rss_bytes();
    let (results, wall) = std::thread::scope(|scope| {
        let (ready, prepared) = mpsc::channel::<()>();
        let mut workers = Vec::with_capacity(threads);
        let mut starters = Vec::with_capacity(threads);
        for t in 0..threads {
            let ready = ready.clone();
            let (start, signal) = mpsc::channel();
            starters.push(start);
            workers.push(std::thread::Builder::new().spawn_scoped(scope, move || {
                let mut scenario = (spec.make)(t)?;
                // Setup failure or unwind also drops this sender. The coordinator waits for
                // every sender to drop, so a missing worker cannot strand its peers.
                drop(ready);
                let deadline = signal
                    .recv()
                    .map_err(|_| "benchmark start cancelled".to_string())?;
                let mut rec = Recorder::new(
                    spec.ops.len(),
                    spec.primary,
                    per_thread,
                    deadline,
                    threads as u64,
                    t == 0,
                );
                let cpu0 = stats::thread_cpu_ns();
                let mut error = None;
                while !rec.done() {
                    if let Err(reason) = scenario.unit(&mut rec) {
                        error = Some(reason);
                        break;
                    }
                }
                let cpu1 = stats::thread_cpu_ns();
                let cpu = (cpu0 != 0 && cpu1 >= cpu0).then(|| cpu1 - cpu0);
                Ok((rec, cpu, error))
            }));
        }
        drop(ready);
        // Each worker owns one sender until its setup finishes.
        let _ = prepared.recv();
        let start = Instant::now();
        let deadline = start + cfg.budget;
        for worker in starters {
            let _ = worker.send(deadline);
        }
        let results: Vec<Result<_, String>> = workers
            .into_iter()
            .map(|worker| {
                worker
                    .map_err(|e| format!("could not spawn benchmark worker: {e}"))?
                    .join()
                    .unwrap_or_else(|_| Err("a bench thread panicked".into()))
            })
            .collect();
        (results, start.elapsed())
    });
    let mut merged: Vec<(&'static str, OpStats)> =
        spec.ops.iter().map(|&n| (n, OpStats::default())).collect();
    let mut error = None;
    let mut stopped_by_budget = false;
    let mut cpu = Some(0u64);
    for r in results {
        match r {
            Ok((rec, worker_cpu, failure)) => {
                cpu = cpu.zip(worker_cpu).map(|(total, worker)| total + worker);
                error = error.or(failure);
                stopped_by_budget |= rec.stopped_by_budget;
                for (m, s) in merged.iter_mut().zip(rec.ops.iter()) {
                    m.1.merge(s);
                }
            }
            Err(e) => {
                cpu = None;
                error = error.or(Some(e));
            }
        }
    }
    let busy = wall.as_nanos() as f64 * threads as f64;
    Outcome {
        scenario: spec.name.clone(),
        threads,
        ops: merged,
        wall,
        off_cpu: cpu
            .filter(|_| busy > 0.0)
            .map(|cpu| (1.0 - cpu as f64 / busy).clamp(0.0, 1.0)),
        rss_start,
        stopped_by_budget,
        error,
    }
}

pub(crate) fn block<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a setup runtime")
        .block_on(f)
}

#[cfg(test)]
mod worker_tests {
    use super::*;

    struct Sample;
    impl Scenario for Sample {
        fn unit(&mut self, rec: &mut Recorder) -> Result<(), String> {
            rec.time(0, || ());
            Err("fixture error".to_owned())
        }
    }

    #[test]
    fn failed_setup_releases_peers_and_operation_errors_keep_samples() {
        let cfg = Config {
            kind: "fixture".into(),
            ops: 10,
            threads: vec![2],
            budget: Duration::from_secs(10),
            json: None,
            only: vec![],
            settings: None,
        };
        let spec = Spec {
            name: "fixture".into(),
            ops: vec!["sample"],
            primary: 0,
            make: Box::new(|index| {
                if index == 0 {
                    panic!("fixture setup panic");
                }
                Ok(Box::new(Sample))
            }),
        };
        let outcome = run_spec(&cfg, &spec, 2);
        assert!(outcome.error.is_some());
        assert_eq!(outcome.ops[0].1.all.n, 1);
    }
}
