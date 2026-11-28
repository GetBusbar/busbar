// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a run writes to `--out`: `verdict.json` in the existing `busbar.conformance.verdict/1` schema (the fields
//! `testing/conformance/run.sh` judges: `schema`, `suite`, `status`, `armed`, and the optional `standard`,
//! `spec_version`, `reason`), with suite id `kind-<kind>`, plus the run's facts `host_os` (the OS the runner ran
//! on), `wipe_proved_elsewhere` (whether `--wipe-proved-elsewhere` was given) and `deferred` (one
//! `{ case, observation: "wipe", reason: "deferred: proved on the Linux leg" }` per case whose wipe observation that
//! switch deferred); and `report.txt`, one block per case.

use std::path::Path;

use crate::node::json_string;

pub const SCHEMA: &str = "busbar.conformance.verdict/1";

/// What a wipe observation deferred by `--wipe-proved-elsewhere` is reported as.
pub const DEFERRED: &str = "deferred: proved on the Linux leg";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Pass,
    Fail,
    NotRun,
}

impl Status {
    fn word(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::NotRun => "NOT RUN",
        }
    }
}

pub struct Outcome {
    pub id: String,
    pub name: String,
    pub status: Status,
    pub secs: f64,
    pub detail: String,
}

/// The run's header lines for the report.
pub struct Run<'a> {
    pub kind: &'a str,
    pub image: &'a Path,
    pub image_sha256: Option<String>,
    pub cases: &'a Path,
    /// A fact about how the kind suite was met that the verdict's reason and the report carry.
    pub note: Option<String>,
    /// `--wipe-proved-elsewhere` was given: every wipe observation of this run is deferred to the Linux leg.
    pub wipe_proved_elsewhere: bool,
    /// The ids of the cases whose wipe observation was deferred (each still ran every other assertion).
    pub deferred: Vec<String>,
}

/// Write `verdict.json` and `report.txt` under `out`; `problem` is a run-level fault (an unreadable cases
/// file, no suite case). Returns whether the run passed.
///
/// # Errors
/// A write error.
pub fn write(
    out: &Path,
    run: &Run<'_>,
    outcomes: &[Outcome],
    problem: Option<&str>,
) -> std::io::Result<bool> {
    let count = |s: Status| outcomes.iter().filter(|o| o.status == s).count();
    let (passed, failed, not_run) = (
        count(Status::Pass),
        count(Status::Fail),
        count(Status::NotRun),
    );
    let pass = problem.is_none() && failed == 0 && not_run == 0 && passed > 0;
    let reason = match problem {
        Some(p) => p.to_owned(),
        None if pass => match &run.note {
            Some(note) => format!("{passed} of {passed} cases passed; {note}"),
            None => format!("{passed} of {passed} cases passed"),
        },
        None => {
            let failing: Vec<&str> = outcomes
                .iter()
                .filter(|o| o.status != Status::Pass)
                .map(|o| o.name.as_str())
                .collect();
            let mut text = format!(
                "{failed} failed, {not_run} not run, {passed} passed: {}",
                failing.join("; ")
            );
            if text.len() > 900 {
                let mut cut = 900;
                while !text.is_char_boundary(cut) {
                    cut -= 1;
                }
                text.truncate(cut);
                text.push_str(" ...");
            }
            text
        }
    };
    let reason = if run.deferred.is_empty() {
        reason
    } else {
        format!(
            "{reason}; {} wipe observation(s) {DEFERRED}",
            run.deferred.len()
        )
    };
    let deferred: Vec<String> = run
        .deferred
        .iter()
        .map(|id| {
            format!(
                "{{\"case\":{},\"observation\":\"wipe\",\"reason\":{}}}",
                json_string(id),
                json_string(DEFERRED)
            )
        })
        .collect();
    let verdict = format!(
        "{{\"schema\":{},\"suite\":{},\"status\":{},\"armed\":true,\"standard\":{},\"spec_version\":{},\"reason\":{},\"host_os\":{},\"wipe_proved_elsewhere\":{},\"deferred\":[{}]}}\n",
        json_string(SCHEMA),
        json_string(&format!("kind-{}", run.kind)),
        json_string(if pass { "pass" } else { "fail" }),
        json_string(&format!("busbar plugin {} kind suite", run.kind)),
        json_string(crate::cases::FORMAT),
        json_string(&reason),
        json_string(std::env::consts::OS),
        run.wipe_proved_elsewhere,
        deferred.join(","),
    );
    let mut report = format!(
        "busbar-plugin-conformance {} kind {}\nimage {}{}\ncases {}\n\n",
        env!("CARGO_PKG_VERSION"),
        run.kind,
        run.image.display(),
        run.image_sha256
            .as_deref()
            .map(|s| format!(" (sha256 {s})"))
            .unwrap_or_default(),
        run.cases.display(),
    );
    if let Some(p) = problem {
        report.push_str(&format!("RUN FAULT {p}\n\n"));
    }
    if let Some(note) = &run.note {
        report.push_str(&format!("NOTE {note}\n\n"));
    }
    if run.wipe_proved_elsewhere {
        report.push_str(&format!(
            "WIPE --wipe-proved-elsewhere: every wipe observation is {DEFERRED} (not run on this host)\n\n"
        ));
    }
    for o in outcomes {
        report.push_str(&format!(
            "{:<7} {:<12} {} ({:.1}s)\n",
            o.status.word(),
            o.id,
            o.name,
            o.secs
        ));
        if run.deferred.contains(&o.id) {
            report.push_str(&format!("        wipe: {DEFERRED}\n"));
        }
        for line in o.detail.lines() {
            report.push_str("        ");
            report.push_str(line);
            report.push('\n');
        }
    }
    report.push_str(&format!(
        "\nresult: {} ({passed} passed, {failed} failed, {not_run} not run)\n",
        if pass { "PASS" } else { "FAIL" }
    ));
    std::fs::write(out.join("verdict.json"), verdict)?;
    std::fs::write(out.join("report.txt"), report)?;
    Ok(pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(status: Status) -> Outcome {
        Outcome {
            id: "admit".to_owned(),
            name: "admission".to_owned(),
            status,
            secs: 0.0,
            detail: String::new(),
        }
    }

    #[test]
    fn a_pass_needs_every_case_and_no_fault() {
        let dir = std::env::temp_dir().join(format!(
            "busbar-plugin-conformance-verdict-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let run = Run {
            kind: "secret",
            image: Path::new("lib.so"),
            image_sha256: None,
            cases: Path::new("cases.toml"),
            note: None,
            wipe_proved_elsewhere: false,
            deferred: Vec::new(),
        };
        assert!(write(&dir, &run, &[outcome(Status::Pass)], None).expect("write"));
        let text = std::fs::read_to_string(dir.join("verdict.json")).expect("verdict");
        assert!(text.starts_with(
            r#"{"schema":"busbar.conformance.verdict/1","suite":"kind-secret","status":"pass","armed":true,"#
        ));
        assert!(!write(
            &dir,
            &run,
            &[outcome(Status::Pass), outcome(Status::Fail)],
            None
        )
        .expect("write"));
        assert!(!write(&dir, &run, &[outcome(Status::NotRun)], None).expect("write"));
        assert!(
            !write(&dir, &run, &[outcome(Status::Pass)], Some("no suite case")).expect("write")
        );
        assert!(!write(&dir, &run, &[], None).expect("write"));
        let text = std::fs::read_to_string(dir.join("verdict.json")).expect("verdict");
        assert!(text.contains(r#""status":"fail""#), "{text}");
        assert!(
            text.contains(r#""wipe_proved_elsewhere":false,"deferred":[]}"#),
            "{text}"
        );
        let deferring = Run {
            wipe_proved_elsewhere: true,
            deferred: vec!["open.0".to_owned()],
            ..run
        };
        assert!(write(&dir, &deferring, &[outcome(Status::Pass)], None).expect("write"));
        let text = std::fs::read_to_string(dir.join("verdict.json")).expect("verdict");
        assert!(
            text.contains(r#""wipe_proved_elsewhere":true,"deferred":[{"case":"open.0","observation":"wipe","reason":"deferred: proved on the Linux leg"}]}"#),
            "{text}"
        );
        std::fs::remove_dir_all(&dir).expect("clean");
    }
}
