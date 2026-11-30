// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A test that runs cargo finds it through the `CARGO` variable of its own run (cargo and nextest
//! set it), never only through the path compiled into the test binary. CI builds the test binaries
//! once and runs them on other hosts from a nextest archive (busbar-ci BUILD-ONCE): the build
//! host's cargo path does not exist on every runner (busbar-ci !246 proof p57948, job 237012: ten
//! tests failed with "run cargo metadata: Os { code: 2, kind: NotFound }"). A line that names the
//! compiled path must read the run-time variable first, on the same line.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != ".git" {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_cargo_spawn_reads_the_run_time_cargo_first() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // Built at run time so this file does not match its own search.
    let compiled = format!("env!(\"{}\")", "CARGO");
    let run_time = format!("var_os(\"{}\")", "CARGO");
    let mut files = Vec::new();
    for top in ["crates", "tools", "dist"] {
        rust_files(&root.join(top), &mut files);
    }
    let mut offenders: Vec<String> = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        for (index, line) in text.lines().enumerate() {
            if line.contains(&compiled) && !line.contains(&run_time) {
                let name = path
                    .strip_prefix(&root)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                offenders.push(format!("{name}:{}", index + 1));
            }
        }
    }
    offenders.sort();
    assert!(
        offenders.is_empty(),
        "these lines run the compiled cargo path only; read std::env::var_os(\"CARGO\") first, \
         falling back to the compiled path:\n{}",
        offenders.join("\n")
    );
}
