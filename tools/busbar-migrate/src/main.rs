// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `busbar-migrate`: standalone 1.5.5 -> 1.6.0 config.yaml migrator and rollback CLI.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage: busbar-migrate [--config-only] <config.yaml>\n       \
         busbar-migrate --restore <config.yaml>"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
        return if args.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("busbar-migrate {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let mut restore = false;
    let mut config_only = false;
    let mut target: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(arg) = args.get(i).map(String::as_str) else {
            break;
        };
        match arg {
            "--restore" => restore = true,
            "--config-only" => config_only = true,
            "--config" | "-c" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("[error] --config requires a path");
                    return ExitCode::from(2);
                };
                target = Some(PathBuf::from(path));
            }
            other if other.starts_with('-') => {
                eprintln!("[error] unknown option: {other}");
                usage();
                return ExitCode::from(2);
            }
            path => target = Some(PathBuf::from(path)),
        }
        i += 1;
    }
    let Some(path) = target else {
        usage();
        return ExitCode::from(2);
    };
    if restore {
        match busbar_migrate::restore_file(&path) {
            Ok(()) => {
                println!("restored {}", path.display());
                ExitCode::SUCCESS
            }
            Err(refusal) => {
                eprintln!("[error] {refusal}");
                ExitCode::FAILURE
            }
        }
    } else {
        match busbar_migrate::migrate_file(&path, config_only) {
            Ok((busbar_migrate::stamp::Wrote::Stamped, report)) => {
                for line in report {
                    eprintln!("WARN {line}");
                }
                println!("migrated {}", path.display());
                ExitCode::SUCCESS
            }
            Ok((busbar_migrate::stamp::Wrote::Nothing, _)) => {
                println!("already stamped {}", path.display());
                ExitCode::SUCCESS
            }
            Err(refusal) => {
                eprintln!("[error] {refusal}");
                ExitCode::FAILURE
            }
        }
    }
}
