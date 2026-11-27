// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLUGIN CONFORMANCE RUNNER (SDK-CRATE-DESIGN §5). Red first: the contract's tests (`tests/cli.rs`) land
//! before the runner, so this binary only refuses.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

fn main() -> std::process::ExitCode {
    eprintln!("busbar-plugin-conformance: the runner is not built yet");
    std::process::ExitCode::from(2)
}
