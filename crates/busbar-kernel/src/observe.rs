// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// The labels core writes on every plugin metric (IF §12.17), defined with the recorder.
pub use busbar_ports::metric::{INSTANCE_LABEL, KIND_LABEL};

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/observe_tests.rs"]
mod tests;
