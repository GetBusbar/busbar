// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `busbar-migrate`: standalone 1.5.5 -> 1.6.0 config.yaml migrator and rollback CLI.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage: busbar-migrate [--config-only] <config.yaml>\n       \
         busbar-migrate --store <config.yaml>\n       \
         busbar-migrate --restore <config.yaml>"
    );
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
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
    let mut store = false;
    let mut config_only = false;
    let mut target: Option<PathBuf> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let path = match arg.to_str() {
            Some("--restore") => {
                restore = true;
                continue;
            }
            Some("--store") => {
                store = true;
                continue;
            }
            Some("--config-only") => {
                config_only = true;
                continue;
            }
            Some("--config" | "-c") => {
                let Some(path) = args.next() else {
                    eprintln!("[error] --config requires a path");
                    return ExitCode::from(2);
                };
                path
            }
            Some(other) if other.starts_with('-') => {
                eprintln!("[error] unknown option: {other}");
                usage();
                return ExitCode::from(2);
            }
            // A path, which need not be UTF-8.
            _ => arg,
        };
        if target.replace(PathBuf::from(path)).is_some() {
            eprintln!("[error] only one config path may be given");
            usage();
            return ExitCode::from(2);
        }
    }
    let Some(path) = target else {
        usage();
        return ExitCode::from(2);
    };
    if (restore && store) || (store && config_only) {
        eprintln!("[error] --store cannot be combined with --restore or --config-only");
        usage();
        return ExitCode::from(2);
    }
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
    } else if store {
        match busbar_migrate::migrate_store(&path) {
            Ok(Some(report)) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Ok(None) => {
                println!("no 1.5.5 records to import for {}", path.display());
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
