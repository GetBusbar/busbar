// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLUGIN CONFORMANCE RUNNER (SDK-CRATE-DESIGN §5): the engine's kind suites, built from the same sha and the
//! same loader and admission code as `busbar`, run against a plugin's built library. A plugin repository's CI
//! job, and any third party, runs:
//!
//! ```text
//! busbar-plugin-conformance --image <lib.so|lib.dylib> --kind <kind> --cases testing/conformance/cases.toml --out <dir>
//! ```
//!
//! The image is admitted through the real loader (stamp, fingerprints, contract numbers, kind revision,
//! `former_names`; trust is this image only), then every case of the cases file runs, each in its own process:
//! describe facts, settings opens and refusals, the kind suite, migrations. It writes `<dir>/verdict.json`
//! (`busbar.conformance.verdict/1`, suite `kind-<kind>`) and `<dir>/report.txt`, and exits 0 only when every
//! case passed and the kind suite was met (a `[[<kind>]]` case; for an auth image that declares login and no verify,
//! a `[[login]]` case that completes a login); 1 when a case failed, the suite was not met or the cases file is
//! wrong; 2 when it was called wrongly or cannot write `--out`. Off Linux, `--wipe-proved-elsewhere` defers every
//! wipe observation to the Linux leg (reported in the report and the verdict, not run); on Linux it is refused
//! (exit 1). The cases file is data only (format `busbar.conformance.cases/1`); `CASES-FORMAT.md` in this crate is
//! its reference.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod cases;
mod echo;
mod image;
mod jwt;
mod mint;
mod node;
mod relay;
mod run;
mod scenario;
mod verdict;

use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: busbar-plugin-conformance --image <plugin library> --kind <store|secret|auth|hook|export|plane|transport> --cases <cases.toml> --out <dir> [--wipe-proved-elsewhere]\n  --wipe-proved-elsewhere  off Linux only: defer every wipe observation to the Linux leg (reported, not run); refused on Linux";

/// The switch that defers wipe observations off Linux.
const WIPE_ELSEWHERE: &str = "--wipe-proved-elsewhere";

/// How much of a case's output the report keeps (its tail).
const KEEP: usize = 16 * 1024;

struct Args {
    image: PathBuf,
    kind: String,
    cases: PathBuf,
    out: Option<PathBuf>,
    /// Internal: run this one case in this process (the parent's per-case child).
    case: Option<String>,
    /// `--wipe-proved-elsewhere`: wipe observations are deferred to the Linux leg (never on Linux).
    wipe_proved_elsewhere: bool,
}

fn args(mut raw: impl Iterator<Item = OsString>) -> Result<Args, String> {
    let (mut image, mut kind, mut cases, mut out, mut case) = (None, None, None, None, None);
    let mut wipe_proved_elsewhere = false;
    while let Some(arg) = raw.next() {
        let arg = arg
            .into_string()
            .map_err(|a| format!("{} is not UTF-8", a.to_string_lossy()))?;
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(OsString::from(v))),
            _ => (arg, None),
        };
        if flag == WIPE_ELSEWHERE {
            if inline.is_some() {
                return Err(format!("{WIPE_ELSEWHERE} takes no value"));
            }
            if wipe_proved_elsewhere {
                return Err(format!("{WIPE_ELSEWHERE} is given twice"));
            }
            wipe_proved_elsewhere = true;
            continue;
        }
        let slot = match flag.as_str() {
            "--image" => &mut image,
            "--kind" => &mut kind,
            "--cases" => &mut cases,
            "--out" => &mut out,
            "--case" => &mut case,
            "-h" | "--help" => return Err("help".to_owned()),
            other => return Err(format!("unknown argument `{other}`")),
        };
        let value = match inline {
            Some(v) => v,
            None => raw.next().ok_or_else(|| format!("{flag} needs a value"))?,
        };
        if slot.replace(value).is_some() {
            return Err(format!("{flag} is given twice"));
        }
    }
    let need = |v: Option<OsString>, flag: &str| v.ok_or_else(|| format!("{flag} is required"));
    let kind = need(kind, "--kind")?
        .into_string()
        .map_err(|_| "--kind is not UTF-8".to_owned())?;
    let case = case
        .map(|c| {
            c.into_string()
                .map_err(|_| "--case is not UTF-8".to_owned())
        })
        .transpose()?;
    let out = out.map(PathBuf::from);
    if case.is_none() && out.is_none() {
        return Err("--out is required".to_owned());
    }
    Ok(Args {
        image: PathBuf::from(need(image, "--image")?),
        kind,
        cases: PathBuf::from(need(cases, "--cases")?),
        out,
        case,
        wipe_proved_elsewhere,
    })
}

fn main() -> ExitCode {
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    if raw.first().is_some_and(|a| a == "ws-client") {
        return match scenario::ws_client(&raw[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("busbar-plugin-conformance ws-client: {why}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(target) = raw
        .first()
        .and_then(|arg| arg.to_str())
        .filter(|arg| matches!(*arg, "ws-target" | "transport-target"))
    {
        let run = if target == "transport-target" {
            relay::target
        } else {
            scenario::ws_target
        };
        let rest: Option<Vec<String>> = raw[1..]
            .iter()
            .map(|a| a.to_str().map(str::to_owned))
            .collect();
        return match rest
            .ok_or_else(|| format!("{target} arguments are UTF-8"))
            .and_then(|rest| run(&rest))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("busbar-plugin-conformance {target}: {why}");
                ExitCode::FAILURE
            }
        };
    }
    let args = match args(raw.into_iter()) {
        Ok(args) => args,
        Err(e) if e == "help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("busbar-plugin-conformance: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = wipe_deferral_allowed(args.wipe_proved_elsewhere, cfg!(target_os = "linux")) {
        eprintln!("busbar-plugin-conformance: {e}\n{USAGE}");
        return ExitCode::from(1);
    }
    match (&args.case, &args.out) {
        (Some(id), _) => one(&args, id),
        (None, Some(out)) => all(&args, out),
        (None, None) => ExitCode::from(2),
    }
}

/// `--wipe-proved-elsewhere` is refused on Linux: the Linux leg is where every wipe proof runs, so it never defers one.
fn wipe_deferral_allowed(wipe_proved_elsewhere: bool, linux: bool) -> Result<(), String> {
    if wipe_proved_elsewhere && linux {
        return Err(format!(
            "{WIPE_ELSEWHERE} is refused on Linux: this leg proves every wipe observation"
        ));
    }
    Ok(())
}

/// The run-level fault when the kind suite is not met: no `[[<kind>]]` case, or, for a login-only auth file, no
/// `[[login]]` case that completes a login.
fn suite_unmet(cases: &cases::Cases) -> Option<String> {
    if !cases.suites.is_empty() {
        return None;
    }
    if cases::login_only(cases) {
        if cases.more.login.iter().any(cases::more::Login::completes) {
            return None;
        }
        return Some(
            "the cases file states no [[auth]] case and no [[login]] case completes a login: the auth suite must run at \
             least once (an image that declares login and no verify meets it with a [[login]] case that completes a \
             login; any other image needs an [[auth]] case)"
                .to_owned(),
        );
    }
    Some(format!(
        "the cases file states no [[{}]] case: the {} suite must run at least once",
        cases.kind, cases.kind
    ))
}

/// The child: one case, in this process. Facts go to stdout; a failure's reason too, then exit 1.
fn one(args: &Args, id: &str) -> ExitCode {
    let parsed = std::fs::read_to_string(&args.cases)
        .map_err(|e| format!("{}: {e}", args.cases.display()))
        .and_then(|text| cases::parse(&text, &args.kind).map_err(|e| e.to_string()));
    let result = parsed.and_then(|cases| {
        run::case(
            &cases,
            id,
            &args.image,
            &args.cases,
            args.wipe_proved_elsewhere,
        )
    });
    match result {
        Ok(facts) => {
            for fact in facts {
                println!("{fact}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{e}");
            ExitCode::from(1)
        }
    }
}

/// The parent: every case of the file, each in a child of this binary, then the verdict.
fn all(args: &Args, out: &Path) -> ExitCode {
    if let Err(e) = std::fs::create_dir_all(out) {
        eprintln!(
            "busbar-plugin-conformance: cannot create {}: {e}",
            out.display()
        );
        return ExitCode::from(2);
    }
    let image_sha256 = std::fs::read(&args.image)
        .ok()
        .map(|bytes| busbar_plugin_loader::sign::sha256_hex(&bytes));
    let mut run = verdict::Run {
        kind: &args.kind,
        image: &args.image,
        image_sha256,
        cases: &args.cases,
        note: None,
        wipe_proved_elsewhere: args.wipe_proved_elsewhere,
        deferred: Vec::new(),
    };
    let parsed = std::fs::read_to_string(&args.cases)
        .map_err(|e| {
            format!(
                "the cases file {} cannot be read: {e}",
                args.cases.display()
            )
        })
        .and_then(|text| {
            cases::parse(&text, &args.kind)
                .map_err(|e| format!("the cases file {} is wrong: {e}", args.cases.display()))
        });
    let (outcomes, problem) = match parsed {
        Err(problem) => (Vec::new(), Some(problem)),
        Ok(cases) => {
            let problem = suite_unmet(&cases);
            if problem.is_none() && cases::login_only(&cases) {
                run.note = Some(
                    "the auth suite is met by the [[login]] cases: case login-only proves the image declares login and no verify"
                        .to_owned(),
                );
            }
            if args.wipe_proved_elsewhere {
                run.deferred = cases::wipe_case_ids(&cases);
            }
            (every_case(args, &cases), problem)
        }
    };
    for o in &outcomes {
        eprintln!("{:?} {} {}", o.status, o.id, o.name);
    }
    match verdict::write(out, &run, &outcomes, problem.as_deref()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            if let Some(p) = &problem {
                eprintln!("busbar-plugin-conformance: {p}");
            }
            eprintln!(
                "busbar-plugin-conformance: FAIL, see {}",
                out.join("report.txt").display()
            );
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!(
                "busbar-plugin-conformance: cannot write to {}: {e}",
                out.display()
            );
            ExitCode::from(2)
        }
    }
}

fn every_case(args: &Args, cases: &cases::Cases) -> Vec<verdict::Outcome> {
    // Every `{env:NAME}` value the file reads, so no case output ever shows it (longest first).
    let mut secrets: Vec<(String, String)> = cases
        .env
        .iter()
        .filter_map(|name| {
            let value = std::env::var(name).ok().filter(|v| !v.is_empty())?;
            Some((value, format!("{{env:{name}}}")))
        })
        .collect();
    secrets.sort_by_key(|(value, _)| std::cmp::Reverse(value.len()));
    let redact = |text: String| {
        secrets.iter().fold(text, |text, (value, name)| {
            text.replace(value.as_str(), name)
        })
    };
    let budget = Duration::from_secs(cases.timeout_s);
    let mut outcomes: Vec<verdict::Outcome> = Vec::new();
    for (id, name) in cases::case_ids(cases) {
        let admitted = outcomes
            .first()
            .is_none_or(|admit| admit.status == verdict::Status::Pass);
        if !admitted {
            outcomes.push(verdict::Outcome {
                id,
                name,
                status: verdict::Status::NotRun,
                secs: 0.0,
                detail: "not run: the image did not admit".to_owned(),
            });
            continue;
        }
        let started = Instant::now();
        let (status, detail) = match child(args, &id, budget) {
            Ok((true, text)) => (verdict::Status::Pass, tail(&redact(text), KEEP)),
            Ok((false, text)) => (verdict::Status::Fail, tail(&redact(text), KEEP)),
            Err(e) => (verdict::Status::Fail, redact(e)),
        };
        outcomes.push(verdict::Outcome {
            id,
            name,
            status,
            secs: started.elapsed().as_secs_f64(),
            detail,
        });
    }
    outcomes
}

/// This binary, to re-run as a case child. On Linux `/proc/self/exe` is the running image itself, so whatever
/// sits at the installed path by the time a case starts is never what runs; elsewhere, the path the OS reports.
#[cfg(target_os = "linux")]
fn this_binary() -> Result<PathBuf, String> {
    Ok(PathBuf::from("/proc/self/exe"))
}

/// This binary, to re-run as a case child: the path the OS reports (no `/proc/self/exe` here).
#[cfg(not(target_os = "linux"))]
fn this_binary() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))
}

/// Run case `id` in a child of this binary within `budget`: whether it passed, and the tail of its output.
fn child(args: &Args, id: &str, budget: Duration) -> Result<(bool, String), String> {
    let mut command = Command::new(this_binary()?);
    command
        .arg("--image")
        .arg(&args.image)
        .arg("--kind")
        .arg(&args.kind)
        .arg("--cases")
        .arg(&args.cases)
        .arg("--case")
        .arg(id);
    if args.wipe_proved_elsewhere {
        command.arg(WIPE_ELSEWHERE);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start the case: {e}"))?;
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                // A read error ends the capture; the exit status still judges the case.
                if pipe.read_to_end(&mut bytes).is_err() {
                    bytes.extend_from_slice(b"\n[output capture ended early]\n");
                }
            }
            bytes
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let deadline = Instant::now() + budget;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => break None,
            // The child polls at a coarse step: it is a process exit, not a race.
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => return Err(format!("cannot wait for the case: {e}")),
        }
    };
    let timed_out = status.is_none();
    if timed_out {
        child
            .kill()
            .map_err(|e| format!("the case overran {budget:?} and cannot be stopped: {e}"))?;
        child
            .wait()
            .map_err(|e| format!("the case overran {budget:?}: {e}"))?;
    }
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    let mut text = String::from_utf8_lossy(&stdout).into_owned();
    let err = String::from_utf8_lossy(&stderr);
    if !err.trim().is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&err);
    }
    // Whole: the caller redacts `{env:NAME}` values first, then keeps the tail.
    let text = text.trim_end().to_owned();
    match status {
        None => Ok((false, format!("{text}\ntimed out after {budget:?}"))),
        Some(status) if status.success() => Ok((true, text)),
        Some(status) => Ok((false, format!("{text}\n({status})"))),
    }
}

fn tail(text: &str, keep: usize) -> String {
    if text.len() <= keep {
        return text.to_owned();
    }
    let mut from = text.len() - keep;
    while !text.is_char_boundary(from) {
        from += 1;
    }
    format!("[... {from} bytes]\n{}", &text[from..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(list: &[&str]) -> Result<Args, String> {
        args(list.iter().map(OsString::from))
    }

    #[test]
    fn the_four_flags_are_the_whole_contract() {
        let a = parse(&[
            "--image", "lib.so", "--kind", "store", "--cases", "c.toml", "--out", "o",
        ])
        .expect("args");
        assert_eq!(a.image, PathBuf::from("lib.so"));
        assert_eq!(a.kind, "store");
        assert_eq!(a.out, Some(PathBuf::from("o")));
        assert!(a.case.is_none());
        assert!(parse(&[
            "--image=lib.so",
            "--kind=store",
            "--cases=c.toml",
            "--out=o"
        ])
        .is_ok());
        assert!(parse(&["--image", "lib.so", "--kind", "store", "--cases", "c.toml"]).is_err());
        assert!(parse(&[
            "--image", "a", "--image", "b", "--kind", "k", "--cases", "c", "--out", "o"
        ])
        .is_err());
        assert!(parse(&["--imgae", "a"]).is_err());
    }

    #[test]
    fn wipe_proved_elsewhere_is_a_bare_switch() {
        let base = [
            "--image", "l", "--kind", "export", "--cases", "c", "--out", "o",
        ];
        let with = |extra: &[&str]| {
            let mut list = base.to_vec();
            list.extend_from_slice(extra);
            parse(&list)
        };
        assert!(with(&["--wipe-proved-elsewhere"]).is_ok());
        assert!(with(&["--wipe-proved-elsewhere=yes"]).is_err());
        assert!(with(&["--wipe-proved-elsewhere", "--wipe-proved-elsewhere"]).is_err());
        assert!(
            with(&["--wipe-proved-elsewhere"])
                .expect("args")
                .wipe_proved_elsewhere
        );
        assert!(!with(&[]).expect("args").wipe_proved_elsewhere);
    }

    #[test]
    fn wipe_proved_elsewhere_is_refused_on_linux_only() {
        assert!(wipe_deferral_allowed(true, true).is_err());
        assert!(wipe_deferral_allowed(true, false).is_ok());
        assert!(wipe_deferral_allowed(false, true).is_ok());
        assert!(wipe_deferral_allowed(false, false).is_ok());
    }

    #[test]
    fn a_tail_keeps_the_end() {
        assert_eq!(tail("abc", 10), "abc");
        assert!(tail("abcdef", 2).ends_with("ef"));
    }
}
