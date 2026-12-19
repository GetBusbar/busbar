// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unbundled `busbar` binary (rc3): every plugin arrives dropped into `plugins/`.

#![forbid(unsafe_code)]

#[cfg(target_env = "msvc")]
use std::alloc::System as Backing;
#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc as Backing;

/// Every freed block is zeroed before the backing allocator gets it back (busbar_ffi::zero_alloc).
#[global_allocator]
static GLOBAL: busbar_ffi::Zeroizing<Backing> = busbar_ffi::Zeroizing::new(Backing);

include!(concat!(env!("OUT_DIR"), "/linked.rs"));

fn main() -> std::process::ExitCode {
    let rest = std::env::args_os().skip(1);
    let args: Vec<String> = rest.map(|a| a.to_string_lossy().into_owned()).collect();
    let hooks = busbar_core::MigrationHooks {
        plan: busbar_migrate::plan_file,
        write_back: busbar_migrate::write_back_file,
        restore: busbar_migrate::restore_file,
    };
    busbar_core::main(LINKED, BUILD, &args, hooks)
}
