// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `abi-canon`: the canonical contract text of the plugin ABI.
//!
//! ```text
//! abi-canon render [--repo <dir>] [--rev <sha>] [--out <dir>]   the text (stdout), or one file per section
//!                                                               plus canonical.txt and fingerprints.txt
//! abi-canon diff [--repo <dir>] --rev <old> --rev <new>         the text diff of two engine shas
//! abi-canon diff <old canonical.txt> <new canonical.txt>        the text diff of two renderings
//! abi-canon check [--repo <dir>]                                the sdk's include/busbar/*.h == the rendering
//! abi-canon write [--repo <dir>]                                writes the rendering into include/busbar/
//! abi-canon classify [--repo <dir>] [--rev <base> --rev <head>]  the ABI lock (R1): include/busbar/ against the
//!                                                               frozen abi/base/, or two engine shas
//! ```
//! Exit 0: done (diff: no change; check: equal; classify: no finding); 1: a difference or a finding; 2: usage or
//! read error.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::path::PathBuf;
use std::process::ExitCode;

use busbar_abi_canon::{
    classify::{classify, sections_in_dir},
    diff::diff,
    fp, from_dir, from_rev, joined, sdk_dir, section_file, stale, Section,
};

struct Args {
    repo: PathBuf,
    revs: Vec<String>,
    out: Option<PathBuf>,
    files: Vec<PathBuf>,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args {
        repo: PathBuf::from("."),
        revs: Vec::new(),
        out: None,
        files: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let value = |i: usize| {
            args.get(i + 1)
                .cloned()
                .ok_or_else(|| format!("{} needs a value", args[i]))
        };
        match args[i].as_str() {
            "--repo" => a.repo = PathBuf::from(value(i)?),
            "--rev" => a.revs.push(value(i)?),
            "--out" => a.out = Some(PathBuf::from(value(i)?)),
            other if other.starts_with("--") => return Err(format!("unknown flag {other}")),
            other => {
                a.files.push(PathBuf::from(other));
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    Ok(a)
}

fn sections(a: &Args, rev: Option<&str>) -> Result<Vec<Section>, String> {
    match rev {
        Some(r) => from_rev(&a.repo, r),
        None => from_dir(&a.repo),
    }
}

fn fingerprints(s: &[Section]) -> String {
    s.iter()
        .map(|sec| format!("{} 0x{:016x}\n", sec.name, fp(&sec.text)))
        .collect()
}

fn run(argv: &[String]) -> Result<bool, String> {
    let (cmd, rest) = argv
        .split_first()
        .ok_or("usage: abi-canon render|diff|check|write|classify [..]")?;
    let a = parse(rest)?;
    match cmd.as_str() {
        "render" => {
            let s = sections(&a, a.revs.first().map(String::as_str))?;
            match &a.out {
                None => print!("{}", joined(&s)),
                Some(dir) => {
                    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                    for sec in &s {
                        std::fs::write(dir.join(format!("{}.h", sec.name)), &sec.text)
                            .map_err(|e| e.to_string())?;
                    }
                    std::fs::write(dir.join("canonical.txt"), joined(&s))
                        .map_err(|e| e.to_string())?;
                    std::fs::write(dir.join("fingerprints.txt"), fingerprints(&s))
                        .map_err(|e| e.to_string())?;
                }
            }
            Ok(true)
        }
        "diff" => {
            let (old, new) = match (a.revs.as_slice(), a.files.as_slice()) {
                ([o, n], []) => (
                    joined(&sections(&a, Some(o))?),
                    joined(&sections(&a, Some(n))?),
                ),
                ([], [o, n]) => (
                    std::fs::read_to_string(o).map_err(|e| format!("{}: {e}", o.display()))?,
                    std::fs::read_to_string(n).map_err(|e| format!("{}: {e}", n.display()))?,
                ),
                _ => return Err("diff takes two --rev or two files".into()),
            };
            let d = diff(&old, &new);
            print!("{d}");
            Ok(d.is_empty())
        }
        "check" | "write" => {
            let s = sections(&a, None)?;
            let dir = sdk_dir(&a.repo);
            let mut equal = true;
            for sec in &s {
                let path = dir.join(section_file(&sec.name));
                if cmd == "write" {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    std::fs::write(&path, &sec.text).map_err(|e| e.to_string())?;
                    continue;
                }
                let have = std::fs::read_to_string(&path).unwrap_or_default();
                if have != sec.text {
                    equal = false;
                    println!("{} differs from the rendering:", path.display());
                    print!("{}", diff(&have, &sec.text));
                }
            }
            for name in stale(&s, &sections_in_dir(&dir.join("include/busbar"))?) {
                let path = dir.join(section_file(&name));
                if cmd == "write" {
                    std::fs::remove_file(&path).map_err(|e| e.to_string())?;
                } else {
                    equal = false;
                    println!("{} is no section of the rendering", path.display());
                }
            }
            print!("{}", fingerprints(&s));
            Ok(equal)
        }
        "classify" => {
            let (base, head) = match a.revs.as_slice() {
                [] => {
                    let dir = sdk_dir(&a.repo);
                    (
                        sections_in_dir(&dir.join("abi/base"))?,
                        sections_in_dir(&dir.join("include/busbar"))?,
                    )
                }
                [b, h] => (sections(&a, Some(b))?, sections(&a, Some(h))?),
                _ => return Err("classify takes no --rev or two".into()),
            };
            let verdict = classify(&base, &head);
            for line in &verdict.report {
                println!("report: {line}");
            }
            for line in &verdict.findings {
                println!("FINDING: {line}");
            }
            Ok(verdict.findings.is_empty())
        }
        other => Err(format!("unknown command {other}")),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("abi-canon: {e}");
            ExitCode::from(2)
        }
    }
}
