// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! busbar-system-hammer: drive a real busbar binary through every plane and plugin kind and
//! report what it costs. A report, not a gate, except for the exit status: any FAILED case exits
//! [`EXIT_CASE_FAILED`] after the report is written (the PGO/BOLT training workload must not pass on a
//! binary that refuses every scenario; rehearsal 38643 job 142203 trained on 16 boot refusals and went green).
//! A gateway that runs out of room (one capacity 503 is enough, [`capacity`]) fails its case and ends the run there.
//!
//! ```text
//! cargo run -p busbar-system-hammer --release -- --bin <busbar> --suite default
//! cargo run -p busbar-system-hammer --release -- --bin <busbar> --scenario <name> --long
//! cargo run -p busbar-system-hammer --release -- selftest
//! cargo run -p busbar-system-hammer --release -- --list
//! ```

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod capacity;
#[cfg(test)]
mod capacity_tests;
mod drain;
mod driver;
mod failure_drain;
mod gateway;
mod idp_tokens;
mod mock;
mod pgo_tsv;
mod procstat;
mod report;
mod run;
mod scenario;
mod search;
mod sign;

use driver::{Plan, Proto, Req, Shape};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The exit status of a run in which any case FAILED (its report is still written first). 1 is a report that could
/// not be written, 2 a usage or input error.
const EXIT_CASE_FAILED: i32 = 3;

/// The cases of a run that FAILED (not ok, not skipped for a missing input), as `scenario/case: note` lines.
fn failed_cases(results: &[run::CaseResult]) -> Vec<String> {
    results
        .iter()
        .filter(|r| r.status == "failed")
        .map(|r| {
            format!(
                "{}/{}: {}",
                r.scenario,
                r.case,
                r.note.as_deref().unwrap_or("")
            )
        })
        .collect()
}

const USAGE: &str = "\
busbar-system-hammer: load the whole busbar gateway (real binary, real plugins) and report.

USAGE:
  busbar-system-hammer --bin <busbar> [--suite <name>] [--scenario <name|file>]...
                       [--long] [--out <dir>] [--label <text>] [--busbar-sha <sha>]
                       [--plugins-dir <dir>] [--scenarios <dir>] [--work <dir>] [--keep-work]
                       [--driver-threads N] [--mock-threads N] [--no-ceiling]
                       [--pgo-tsv <dir>]
  busbar-system-hammer selftest [--seconds N] [--concurrency N] [--proto h1|h2c]
                       [--driver-threads N] [--mock-threads N]
  busbar-system-hammer --list

  --suite        a suite of scenarios/suites.yaml (default: default)
  --scenario     run these scenarios instead of a suite (repeatable)
  --long         60 s load windows, 30 s post-load settle (default: short 4 s windows)
  --drain        First workload of llm-openai-hot / plane-mcp: steady, burst, continuing-load recovery
  --audit-pressure  One real OpenAI gateway at 80,000 arrivals/s, including 60 measured completion windows
  --out          where the JSON report goes (default: ./hammer-reports)
  --plugins-dir  plugin tarballs for scenarios that load dynamic plugins (else they are skipped)
  --busbar-sha   the busbar source commit, when the binary's build-info cannot say
  --pgo-tsv      D9 mixed PGO run: write plane-requests.tsv, slot-runs.tsv, skipped.tsv and boots.tsv there (busbar-release pgo-mix check)
";

struct Args {
    bin: Option<PathBuf>,
    suite: String,
    scenarios: Vec<String>,
    long: bool,
    drain: bool,
    pressure: bool,
    out: PathBuf,
    label: String,
    sha: Option<String>,
    plugins_dir: Option<PathBuf>,
    pgo_tsv: Option<PathBuf>,
    scenarios_dir: PathBuf,
    work: PathBuf,
    keep_work: bool,
    driver_threads: usize,
    mock_threads: usize,
    ceiling: bool,
    selftest: bool,
    list: bool,
    seconds: f64,
    concurrency: usize,
    proto: Proto,
}

fn text(value: std::ffi::OsString) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| "option requires Unicode text".into())
}

fn parse() -> Result<Args, String> {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    let quarter = (cpus / 4).clamp(2, 8);
    let mut a = Args {
        bin: None,
        suite: "default".into(),
        scenarios: Vec::new(),
        long: false,
        drain: false,
        pressure: false,
        out: PathBuf::from("hammer-reports"),
        label: String::new(),
        sha: None,
        plugins_dir: None,
        pgo_tsv: None,
        scenarios_dir: scenario::scenarios_dir(),
        work: std::env::temp_dir().join(format!("busbar-system-hammer-{}", std::process::id())),
        keep_work: false,
        driver_threads: quarter,
        mock_threads: quarter,
        ceiling: true,
        selftest: false,
        list: false,
        seconds: 5.0,
        concurrency: 128,
        proto: Proto::H1,
    };
    let mut it = std::env::args_os().skip(1);
    while let Some(arg) = it.next() {
        let mut val = || it.next().ok_or(format!("{arg:?} needs a value"));
        match arg.to_str().ok_or("non-Unicode option name")? {
            "selftest" => a.selftest = true,
            "--list" => a.list = true,
            "--bin" => a.bin = Some(PathBuf::from(val()?)),
            "--suite" => a.suite = text(val()?)?,
            "--scenario" => a.scenarios.push(text(val()?)?),
            "--long" => a.long = true,
            "--drain" => a.drain = true,
            "--audit-pressure" => a.pressure = true,
            "--out" => a.out = PathBuf::from(val()?),
            "--label" => a.label = text(val()?)?,
            "--busbar-sha" => a.sha = Some(text(val()?)?),
            "--plugins-dir" => a.plugins_dir = Some(PathBuf::from(val()?)),
            "--pgo-tsv" => a.pgo_tsv = Some(PathBuf::from(val()?)),
            "--scenarios" => a.scenarios_dir = PathBuf::from(val()?),
            "--work" => a.work = PathBuf::from(val()?),
            "--keep-work" => a.keep_work = true,
            "--no-ceiling" => a.ceiling = false,
            "--driver-threads" => {
                a.driver_threads = text(val()?)?.parse().map_err(|_| "--driver-threads N")?
            }
            "--mock-threads" => {
                a.mock_threads = text(val()?)?.parse().map_err(|_| "--mock-threads N")?
            }
            "--seconds" => a.seconds = parse_seconds(&text(val()?)?)?,
            "--concurrency" => {
                a.concurrency = text(val()?)?.parse().map_err(|_| "--concurrency N")?
            }
            "--proto" => {
                a.proto = match text(val()?)?.as_str() {
                    "h1" => Proto::H1,
                    "h2c" => Proto::H2c,
                    p => return Err(format!("--proto {p}: h1 or h2c")),
                }
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    if a.pressure && (a.drain || a.selftest || a.list || a.scenarios != ["llm-openai-hot"]) {
        return Err("--audit-pressure requires only --scenario llm-openai-hot".into());
    }
    Ok(a)
}

/// `--seconds N`: the selftest's measured window.
fn parse_seconds(v: &str) -> Result<f64, String> {
    let s: f64 = v.parse().map_err(|_| "--seconds N".to_string())?;
    // Positive, finite and within `Duration` (which `from_secs_f64` would otherwise panic on).
    if s > 0.0 && Duration::try_from_secs_f64(s).is_ok() {
        Ok(s)
    } else {
        Err(format!("--seconds {v}: a positive number of seconds"))
    }
}

/// Stage both reports, then publish fresh flat names without replacing a prior run.
fn write_report(
    out: &Path,
    stem: &str,
    json: &str,
    table: &str,
) -> Result<(PathBuf, PathBuf), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let (staging, json_path, txt_path) = loop {
        let suffix = format!(
            "{stem}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let json_path = out.join(format!("{suffix}.json"));
        let txt_path = out.join(format!("{suffix}.txt"));
        if json_path.try_exists().map_err(|e| e.to_string())?
            || txt_path.try_exists().map_err(|e| e.to_string())?
        {
            continue;
        }
        let staging = out.join(format!(".{suffix}.partial"));
        match std::fs::create_dir(&staging) {
            Ok(()) => break (staging, json_path, txt_path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", staging.display())),
        }
    };
    let result = (|| -> std::io::Result<()> {
        for (name, bytes) in [
            ("report.json", json.as_bytes()),
            ("report.txt", table.as_bytes()),
        ] {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(staging.join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        // Hard links publish each complete file without clobbering an existing entry. Both are
        // staged before publication; the first owned link is rolled back if the second fails.
        publish_pair(&staging, &json_path, &txt_path)?;
        #[cfg(unix)]
        std::fs::File::open(out)?.sync_all()?;
        Ok(())
    })();
    if let Err(e) = std::fs::remove_dir_all(&staging) {
        eprintln!("report staging retained at {}: {e}", staging.display());
    }
    result.map_err(|e| format!("report {} and {}: {e}; a complete published pair may have unconfirmed directory durability", json_path.display(), txt_path.display()))?;
    Ok((json_path, txt_path))
}

fn publish_pair(staging: &Path, json: &Path, text: &Path) -> std::io::Result<()> {
    std::fs::hard_link(staging.join("report.json"), json)?;
    if let Err(error) = std::fs::hard_link(staging.join("report.txt"), text) {
        if let Err(cleanup) = std::fs::remove_file(json) {
            eprintln!(
                "incomplete report link retained at {}: {cleanup}",
                json.display()
            );
        }
        return Err(error);
    }
    Ok(())
}

fn driver_rt(threads: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads.max(1))
        .thread_name("hammer-driver")
        .enable_all()
        .build()
        .expect("driver runtime")
}

/// Drive the in-process echo far end: the driver's own ceiling on this box with this thread
/// budget (the mocks get the same threads they get in a real run).
fn ceiling(
    rt: &tokio::runtime::Runtime,
    mock_threads: usize,
    proto: Proto,
    concurrency: usize,
    seconds: f64,
) -> report::DriverCeiling {
    let m = mock::Mock::start(mock::MockConfig::default(), mock_threads).expect("echo mock");
    let req = Req {
        method: http::Method::GET,
        path: "/__echo".into(),
        headers: Vec::new(),
        body: bytes::Bytes::new(),
        expect_status: 200,
        expect_contains: None,
        form_begin: None,
        weight: 1,
        sign: None,
    };
    let plan = Plan {
        addr: m.addr,
        proto,
        reqs: vec![req],
        shape: Shape::Closed { concurrency },
        start: Instant::now() + Duration::from_millis(50),
        warmup: Duration::from_secs_f64(0.5),
        measure: Duration::from_secs_f64(seconds),
        timeout: Duration::from_secs(10),
        h2_inflight: 64,
    };
    let (out, _) = rt.block_on(driver::run(plan));
    report::DriverCeiling {
        rps: out.rps(),
        p50_us: driver::pct_us(&out.latency, 0.5),
        p99_us: driver::pct_us(&out.latency, 0.99),
        concurrency,
    }
}

/// Takes the work root for this run. The hammer deletes it when done, so it
/// must only ever delete a directory it created itself.
fn claim_work(dir: &std::path::Path) -> Result<PathBuf, String> {
    if let Some(p) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    std::fs::create_dir(dir).map_err(|e| {
        format!(
            "--work {}: {e}; the hammer deletes its work dir, so it must not already exist",
            dir.display()
        )
    })?;
    std::fs::canonicalize(dir).map_err(|e| {
        format!(
            "created work directory {} but cannot resolve it: {e}",
            dir.display()
        )
    })
}

fn main() {
    let mut a = match parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    if a.list {
        let suites = match scenario::load_suites(&a.scenarios_dir) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        };
        for (k, v) in &suites {
            println!("suite {k}: {}", v.join(" "));
        }
        let names = match scenario::all_names(&a.scenarios_dir) {
            Ok(names) => names,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        };
        let mut unreadable = false;
        for n in names {
            match scenario::load(&a.scenarios_dir, &n) {
                Ok(s) => println!("{n:<28} [{}] {}", s.group, s.description),
                Err(e) => {
                    unreadable = true;
                    println!("{n:<28} UNREADABLE {e}");
                }
            }
        }
        if unreadable {
            std::process::exit(2);
        }
        return;
    }
    let rt = driver_rt(a.driver_threads);
    if a.selftest {
        let proto = a.proto;
        let c = ceiling(&rt, a.mock_threads, proto, a.concurrency, a.seconds);
        println!(
                "selftest {proto:?} c={} driver_threads={} mock_threads={}: {:.0} rps, p50 {:.1} us, p99 {:.1} us",
                c.concurrency, a.driver_threads, a.mock_threads, c.rps, c.p50_us, c.p99_us
        );
        return;
    }
    let Some(bin) = a.bin.clone() else {
        eprintln!("--bin <busbar> is required\n\n{USAGE}");
        std::process::exit(2);
    };
    let bin = std::fs::canonicalize(&bin).unwrap_or(bin);
    let Some(version) = gateway::version(&bin) else {
        eprintln!("{}: --version did not answer", bin.display());
        std::process::exit(2);
    };
    let names = if a.scenarios.is_empty() {
        match scenario::load_suites(&a.scenarios_dir).map(|s| s.get(&a.suite).cloned()) {
            Ok(Some(v)) => v,
            Ok(None) => {
                eprintln!("no suite {} in scenarios/suites.yaml", a.suite);
                std::process::exit(2);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
    } else {
        a.scenarios.clone()
    };
    let suite_name = if a.scenarios.is_empty() {
        a.suite.clone()
    } else {
        format!("scenarios: {}", a.scenarios.join(","))
    };
    let started = Instant::now();
    let started_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let driver_ceiling = a
        .ceiling
        .then(|| ceiling(&rt, a.mock_threads, Proto::H1, 64, 2.0));
    if let Some(c) = driver_ceiling {
        eprintln!("driver ceiling: {:.0} rps (echo, c=64, h1)", c.rps);
    }
    a.work = match claim_work(&a.work) {
        Ok(work) => work,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let env = run::Env {
        bin: bin.clone(),
        version,
        windows: if a.long {
            run::Windows::long()
        } else {
            run::Windows::short()
        },
        plugins_dir: a.plugins_dir.clone(),
        work_root: a.work.clone(),
        mock_threads: a.mock_threads,
        rt,
        keep_work: a.keep_work,
        drain: a.drain || a.pressure,
        pressure: a.pressure,
    };
    let mut results = Vec::new();
    let mut ran: Vec<(Vec<String>, bool)> = Vec::new();
    let mut boots: Vec<pgo_tsv::Boot> = Vec::new();
    for n in &names {
        eprintln!("scenario {n}");
        let s = match scenario::load(&a.scenarios_dir, n) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("  {e}");
                results.push(run::CaseResult {
                    scenario: n.clone(),
                    case: "-".into(),
                    status: "failed".into(),
                    note: Some(format!("unreadable scenario: {e}")),
                    ..Default::default()
                });
                continue;
            }
        };
        boots.push(pgo_tsv::Boot {
            scenario: s.name.clone(),
            plugins: s.plugins.clone(),
            start_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
        let rs = run::run_scenario(&env, &s, &mut |m| eprintln!("{m}"));
        ran.push((
            s.plugins.clone(),
            !rs.is_empty() && rs.iter().all(|r| r.status == "ok"),
        ));
        for r in &rs {
            if r.status == "ok" {
                eprintln!(
                    "  {}: {:.0} rps p50 {:.0} us p99 {:.0} us cpu {} us/req errors {}",
                    r.case,
                    r.rps,
                    r.latency_us.p50,
                    r.latency_us.p99,
                    r.cpu_us_per_req.map_or("-".into(), |v| format!("{v:.0}")),
                    r.errors.values().sum::<u64>()
                );
            } else {
                eprintln!(
                    "  {} {}: {}",
                    r.case,
                    r.status,
                    r.note.as_deref().unwrap_or("")
                );
            }
            if let Some(e) = &r.first_error {
                eprintln!(
                    "    first error: {}",
                    e.chars().take(300).collect::<String>()
                );
            }
            if let Some(evidence) = &r.failure_drain {
                if let Ok(json) = serde_json::to_string(evidence) {
                    eprintln!("    failure audit snapshot: {json}");
                }
            }
            for sample in r.status_samples.values() {
                eprintln!("    response sample: {sample}");
            }
        }
        let full = rs.iter().any(|r| r.saturated);
        results.extend(rs);
        if full {
            eprintln!("  the gateway ran out of room: no further scenario is run");
            break;
        }
    }
    if !a.keep_work {
        if let Err(e) = std::fs::remove_dir_all(&a.work) {
            eprintln!("work directory retained at {}: {e}", a.work.display());
        }
    }
    let label = if a.label.is_empty() {
        format!("busbar {}.{}.{}", version.0, version.1, version.2)
    } else {
        a.label.clone()
    };
    let rep = report::RunReport {
        program: "busbar-system-hammer",
        program_version: env!("CARGO_PKG_VERSION"),
        hammer_git_sha: report::hammer_git_sha(),
        started_unix,
        label,
        suite: suite_name,
        long: a.long,
        windows: env.windows,
        host: report::Host::detect(),
        binary: report::BinaryInfo::of(&bin, a.sha.as_deref()),
        driver_threads: a.driver_threads,
        mock_threads: a.mock_threads,
        driver_ceiling,
        wall_seconds: started.elapsed().as_secs_f64(),
        results,
    };
    let table = report::table(&rep);
    // A closed stdout must not prevent durable report publication.
    use std::io::Write as _;
    if let Err(e) = std::io::stdout().lock().write_all(table.as_bytes()) {
        eprintln!("stdout: {e}");
    }
    let stem = format!(
        "hammer-{}-{}-{}",
        rep.started_unix,
        report::stem_part(&rep.binary.version, 64),
        report::stem_part(&rep.binary.git_sha, 10)
    );
    match serde_json::to_string_pretty(&rep) {
        Ok(j) => match write_report(&a.out, &stem, &j, &table) {
            Ok((json_path, txt_path)) => {
                eprintln!("report: {} and {}", json_path.display(), txt_path.display())
            }
            Err(e) => {
                eprintln!("report: {e}");
                std::process::exit(1);
            }
        },
        Err(e) => {
            eprintln!("report: {e}");
            std::process::exit(1);
        }
    }
    if let Some(dir) = &a.pgo_tsv {
        if let Err(e) = pgo_tsv::write(dir, &rep.results, &ran)
            .and_then(|()| pgo_tsv::write_runs(dir, &rep.results, &boots))
        {
            eprintln!("pgo-tsv: {e}");
            std::process::exit(1);
        }
        eprintln!(
            "pgo-tsv: {}/plane-requests.tsv, slot-runs.tsv, skipped.tsv and boots.tsv",
            dir.display()
        );
    }
    let failed = failed_cases(&rep.results);
    if !failed.is_empty() {
        eprintln!(
            "busbar-system-hammer: {} of {} cases FAILED (exit {EXIT_CASE_FAILED}):",
            failed.len(),
            rep.results.len()
        );
        for f in &failed {
            eprintln!("  {}", f.chars().take(300).collect::<String>());
        }
        std::process::exit(EXIT_CASE_FAILED);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Duration::from_secs_f64` panics on these; the argument parser refuses them instead.
    #[test]
    fn seconds_that_are_not_a_positive_finite_duration_are_refused() {
        for bad in ["-1", "NaN", "inf", "-inf", "0", "1e300"] {
            assert!(parse_seconds(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_seconds("2.5"), Ok(2.5));
    }

    /// RELBIN: a FAILED case makes the run fail (exit 3 after the report); ok and skipped (a missing --plugins-dir)
    /// cases do not. Rehearsal 38643 job 142203: every pgo scenario failed at boot and the run exited 0.
    #[test]
    fn a_failed_case_fails_the_run_and_a_skipped_one_does_not() {
        let case = |scenario: &str, status: &str, note: Option<&str>| run::CaseResult {
            scenario: scenario.into(),
            case: "-".into(),
            status: status.into(),
            note: note.map(str::to_owned),
            ..Default::default()
        };
        let green = [
            case("llm-core", "ok", None),
            case("store-plugins", "skipped", Some("no --plugins-dir")),
        ];
        assert!(failed_cases(&green).is_empty());
        let red = [
            case("llm-core", "ok", None),
            case("auth", "failed", Some("boot: busbar exited during boot")),
        ];
        assert_eq!(
            failed_cases(&red),
            ["auth/-: boot: busbar exited during boot"]
        );
        assert_ne!(EXIT_CASE_FAILED, 0);
        assert_ne!(EXIT_CASE_FAILED, 1);
        assert_ne!(EXIT_CASE_FAILED, 2);
    }

    /// A report that cannot be written is an error (and a non-zero exit), never "report: <path>".
    #[test]
    fn a_report_that_cannot_be_written_is_an_error() {
        let base = std::env::temp_dir().join(format!("hammer-report-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("a-file");
        std::fs::write(&file, b"x").unwrap();
        let r = write_report(&file.join("out"), "stem", "{}", "table");
        let _ = std::fs::remove_dir_all(&base);
        assert!(r.is_err(), "{r:?}");
    }

    #[test]
    fn refuses_existing_work_dir_and_keeps_its_contents() {
        let d = std::env::temp_dir().join(format!("hammer-claim-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("keep"), b"x").unwrap();
        assert!(claim_work(&d).is_err());
        assert!(d.join("keep").exists());
        let fresh = d.join("fresh");
        assert!(claim_work(&fresh).is_ok() && fresh.is_dir());
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[test]
    fn reports_with_the_same_stem_keep_distinct_complete_pairs() {
        let root = std::env::temp_dir().join(format!("hammer-pairs-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let first = write_report(&root, "same", "first json", "first table").unwrap();
        let second = write_report(&root, "same", "second json", "second table").unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read_to_string(first.0).unwrap(), "first json");
        assert_eq!(std::fs::read_to_string(first.1).unwrap(), "first table");
        assert_eq!(std::fs::read_to_string(second.0).unwrap(), "second json");
        assert_eq!(std::fs::read_to_string(second.1).unwrap(), "second table");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn second_report_publication_failure_preserves_the_existing_entry() {
        let root =
            std::env::temp_dir().join(format!("hammer-publish-failure-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let staging = root.join("staging");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("report.json"), "new json").unwrap();
        std::fs::write(staging.join("report.txt"), "new table").unwrap();
        let json = root.join("report.json");
        let text = root.join("report.txt");
        std::fs::write(&text, "previous table").unwrap();
        assert!(publish_pair(&staging, &json, &text).is_err());
        assert!(!json.exists());
        assert_eq!(std::fs::read_to_string(text).unwrap(), "previous table");
        std::fs::remove_dir_all(root).unwrap();
    }

    /// D9 `--pgo-tsv`: plane-requests.tsv counts the answered requests of the ok cases per plane: a `plane-<name>` scenario
    /// in its plane, admin-ops in none, every other scenario in the request relay.
    #[test]
    fn requests_are_counted_per_plane_over_ok_cases() {
        let case = |scenario: &str, status: &str, ok: u64| run::CaseResult {
            scenario: scenario.into(),
            status: status.into(),
            ok,
            ..Default::default()
        };
        let results = [
            case("llm-core", "ok", 900),
            case("store-postgres", "ok", 100),
            case("plane-mcp", "ok", 300),
            case("plane-decisions", "failed", 50),
            case("admin-ops", "ok", 70),
        ];
        let planes = pgo_tsv::plane_requests(&results);
        assert_eq!(planes.get("relay"), Some(&1000));
        assert_eq!(planes.get("mcp"), Some(&300));
        assert_eq!(planes.get("decisions"), None);
        assert_eq!(pgo_tsv::render(&planes), "mcp\t300\nrelay\t1000\n");
    }

    /// D9 `--pgo-tsv`: slot-runs.tsv counts a plugin's scenario only when every case of it was ok.
    #[test]
    fn a_plugin_counts_only_scenarios_that_passed() {
        let ran = vec![
            (vec!["busbar-store-postgres".to_owned()], true),
            (
                vec![
                    "busbar-store-postgres".to_owned(),
                    "busbar-export-file".to_owned(),
                ],
                false,
            ),
        ];
        let slots = pgo_tsv::slot_runs(&ran);
        assert_eq!(slots.get("busbar-store-postgres"), Some(&1));
        assert_eq!(slots.get("busbar-export-file"), Some(&0));
    }

    /// D9 `--pgo-tsv <dir>`: both tables are written into the dir (created if missing), as busbar-release pgo-mix check reads them.
    #[test]
    fn pgo_tsv_writes_both_tables_into_the_dir() {
        let root = std::env::temp_dir().join(format!("hammer-pgo-tsv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("pgo");
        let results = [run::CaseResult {
            scenario: "plane-a2a".into(),
            status: "ok".into(),
            ok: 40,
            ..Default::default()
        }];
        let ran = vec![(vec!["busbar-store-sqlite".to_owned()], true)];
        let written = pgo_tsv::write(&dir, &results, &ran);
        let planes = std::fs::read_to_string(dir.join("plane-requests.tsv"));
        let slots = std::fs::read_to_string(dir.join("slot-runs.tsv"));
        let _ = std::fs::remove_dir_all(&root);
        assert!(written.is_ok(), "{written:?}");
        assert_eq!(planes.unwrap(), "a2a\t40\n");
        assert_eq!(slots.unwrap(), "busbar-store-sqlite\t1\n");
    }

    /// D9 `--pgo-tsv <dir>`: skipped.tsv (every scenario the run skipped, and why) and boots.tsv (each boot: the
    /// scenario, its plugin set, when it started in the run, its spawn-to-ready time and its outcome), so the PGO
    /// check can judge what the training covered. Each starts with its header row.
    #[test]
    fn pgo_tsv_writes_the_skipped_and_boots_tables() {
        let root = std::env::temp_dir().join(format!("hammer-pgo-runs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("pgo");
        let result =
            |scenario: &str, status: &str, boot_ms: f64, note: Option<&str>| run::CaseResult {
                scenario: scenario.into(),
                case: if boot_ms > 0.0 { "c1" } else { "-" }.into(),
                status: status.into(),
                boot_ms,
                note: note.map(str::to_owned),
                ..Default::default()
            };
        let results = [
            result("llm-core", "ok", 412.4, None),
            result("store-postgres", "ok", 980.0, None),
            result(
                "store-postgres",
                "failed",
                980.0,
                Some("lost\tanswers\nsecond line"),
            ),
            result("hooks", "failed", 0.0, Some("boot: exited 1")),
            result(
                "export-file",
                "skipped",
                0.0,
                Some("needs --plugins-dir for dynamic plugins"),
            ),
        ];
        let boot = |scenario: &str, plugins: &[&str], start_ms: u64| pgo_tsv::Boot {
            scenario: scenario.into(),
            plugins: plugins.iter().map(|p| (*p).to_owned()).collect(),
            start_ms,
        };
        let boots = [
            boot("llm-core", &[], 0),
            boot(
                "store-postgres",
                &["busbar-store-postgres", "busbar-export-file"],
                5100,
            ),
            boot("hooks", &[], 9000),
            boot("export-file", &["busbar-export-file"], 9500),
        ];
        let written = pgo_tsv::write_runs(&dir, &results, &boots);
        let skipped = std::fs::read_to_string(dir.join("skipped.tsv"));
        let booted = std::fs::read_to_string(dir.join("boots.tsv"));
        let _ = std::fs::remove_dir_all(&root);
        assert!(written.is_ok(), "{written:?}");
        assert_eq!(
            skipped.unwrap(),
            "scenario\twhy\nexport-file\tneeds --plugins-dir for dynamic plugins\n"
        );
        assert_eq!(
            booted.unwrap(),
            "scenario\tplugins\tstart_ms\tboot_ms\toutcome\tnote\n\
             llm-core\t-\t0\t412\tok\t-\n\
             store-postgres\tbusbar-store-postgres,busbar-export-file\t5100\t980\tfailed\tlost answers\n\
             hooks\t-\t9000\t-\tboot-failed\tboot: exited 1\n"
        );
    }
}
