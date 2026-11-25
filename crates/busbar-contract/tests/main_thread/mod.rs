// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `main` of a `harness = false` allocation-count test binary. Its counts are `stats_alloc`'s,
//! process-wide, so its tests run here, on the main thread, with no other thread in the process:
//! libtest would run each on a spawned thread while its own main thread blocks in `rx.recv()`, whose
//! waiter registration allocates inside the measured window (loop 40829 counted 5 for 1).
//!
//! It speaks the slice of libtest's command line that nextest and `cargo test` use: `--list`
//! prints `<name>: test` per test (none with `--ignored`: no test here is ignored); a run takes name
//! filters (substrings, whole names with `--exact`) and `--skip`, and ignores every other flag.

/// Run (or list) the binary's tests, one after another on this thread.
pub fn run(tests: &[(&str, fn())]) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().any(|arg| arg == name);
    let exact = flag("--exact");
    let mut filters: Vec<&str> = Vec::new();
    let mut skips: Vec<&str> = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--skip" => skips.extend(rest.next().map(String::as_str)),
            "--format" | "--test-threads" | "--logfile" | "--color" | "-Z" => {
                rest.next();
            }
            option if option.starts_with('-') => {}
            filter => filters.push(filter),
        }
    }
    let matches = |name: &str, pattern: &str| {
        if exact {
            name == pattern
        } else {
            name.contains(pattern)
        }
    };
    let chosen = tests.iter().filter(|(name, _)| {
        !flag("--ignored")
            && (filters.is_empty() || filters.iter().any(|filter| matches(name, filter)))
            && !skips.iter().any(|skip| matches(name, skip))
    });
    if flag("--list") {
        for (name, _) in chosen {
            println!("{name}: test");
        }
        return;
    }
    for (name, test) in chosen {
        test();
        println!("test {name} ... ok");
    }
}
