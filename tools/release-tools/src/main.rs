// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `cargo-capture --directory DIR [--] build --locked ...`: see the `cargo_capture` module of this package's library.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(flag), Some(directory)) = (args.next(), args.next()) else {
        eprintln!("usage: cargo-capture --directory DIR [--] build --locked ...");
        return ExitCode::from(2);
    };
    if flag != "--directory" {
        eprintln!("usage: cargo-capture --directory DIR [--] build --locked ...");
        return ExitCode::from(2);
    }
    let mut command: Vec<String> = args.collect();
    if command.first().is_some_and(|word| word == "--") {
        command.remove(0);
    }
    match busbar_release_tools::cargo_capture::capture(&PathBuf::from(directory), &command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            eprintln!("cargo-capture: refused ({refusal})");
            ExitCode::FAILURE
        }
    }
}
