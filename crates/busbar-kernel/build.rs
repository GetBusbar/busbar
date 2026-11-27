// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit-test shards (RAM-IS-A-BUG: the lib test was one rustc holding the whole crate and every unit
//! test module, the largest unit of the engine CI). Each unit-test module carries
//! `#[cfg(busbar_unit_tests = "<shard>")]` beneath its `#[cfg(test)]`:
//! - `a`: `plane_driver`;
//! - `b`: `governance`, `persistence`, `off_path`;
//! - `c`: the crate-root modules (their `src/tests/` files) and `config`;
//! - `d`: every other module;
//! - `fixtures`: the test modules other shards' tests use (`crate::tests`, the host-record and price
//!   backends, the native-admission app, ...). They compile in every shard; each of their own tests
//!   carries its home shard, so it runs once.
//!
//! `BUSBAR_KERNEL_TEST_SHARD` unset or empty compiles every shard (a local `cargo test` is unchanged);
//! `a`, `b,c`, ... compile those; `none` compiles no unit test (a workspace run whose kernel unit tests
//! run as shards). Changing it rebuilds this crate and its dependents only, never its dependencies.
//! The loom cfg flag (a `busbar_loom_` cfg, which CI job `loom` sets in RUSTFLAGS) compiles no unit
//! test: the loom tests only.
//!
//! No `rerun-if-changed` line: cargo rebuilds and reruns a build script whenever its own source
//! changes, and the env line below already stops the default rerun on any package file change. A
//! RUSTFLAGS change (the loom cfg) rebuilds the script, so it reruns (the loom job has its own
//! target directory and passes no `--target`).

const SHARDS: [&str; 4] = ["a", "b", "c", "d"];

/// The prefix cargo gives the env var of a `busbar_loom_` cfg (`--cfg busbar_loom_<name>`).
const LOOM_CFG_ENV: &str = "CARGO_CFG_BUSBAR_LOOM_";

fn main() {
    println!("cargo:rerun-if-env-changed=BUSBAR_KERNEL_TEST_SHARD");
    if std::env::vars_os().any(|(key, _)| {
        key.to_str()
            .is_some_and(|key| key.starts_with(LOOM_CFG_ENV))
    }) {
        return;
    }
    let selected = std::env::var("BUSBAR_KERNEL_TEST_SHARD").unwrap_or_default();
    let selected = selected.trim();
    let mut any = false;
    for shard in SHARDS {
        if selected.is_empty() || selected.split(',').any(|s| s.trim() == shard) {
            println!("cargo:rustc-cfg=busbar_unit_tests=\"{shard}\"");
            any = true;
        }
    }
    if any {
        println!("cargo:rustc-cfg=busbar_unit_tests=\"fixtures\"");
    }
}
