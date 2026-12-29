// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unbundled `busbar` binary (rc3): every plugin arrives dropped into `plugins/`.

#![forbid(unsafe_code)]

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(target_env = "msvc")]
#[global_allocator]
static GLOBAL: std::alloc::System = std::alloc::System;

include!(concat!(env!("OUT_DIR"), "/linked.rs"));

fn main() -> std::process::ExitCode {
    let rest = std::env::args_os().skip(1);
    // Never a lossy copy: a path with its bytes replaced names another file.
    let Ok(args) = rest.map(|a| a.into_string()).collect::<Result<Vec<_>, _>>() else {
        let line = "[error] BUSBAR-9102: arguments must be valid UTF-8; try 'busbar --help'\n";
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
        return std::process::ExitCode::from(2);
    };
    busbar::main(LINKED, BUILD, &args)
}
