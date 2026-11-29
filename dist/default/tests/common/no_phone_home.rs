// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// The same fixtures serve ordinary distro tests and the standalone Kata proof.
// Keep plugin loaders and their generated build-script sources out of this closure.

#[path = "boot.rs"]
pub mod boot;
#[path = "process_wait.rs"]
pub mod lines;
#[path = "http_io.rs"]
pub mod upstream;
#[path = "window.rs"]
mod window;
pub use window::loop_window_s;
