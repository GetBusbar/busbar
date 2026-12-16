// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unbundled `busbar` binary (rc3): every plugin arrives dropped into `plugins/`.

#![forbid(unsafe_code)]

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::process::ExitCode;

include!(concat!(env!("OUT_DIR"), "/linked.rs"));

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let hooks = busbar_core::MigrationHooks {
        plan: busbar_migrate::plan_file,
        write_back: busbar_migrate::write_back_file,
        restore: busbar_migrate::restore_file,
    };
    busbar_core::main(LINKED, BUILD, &args, hooks)
}
