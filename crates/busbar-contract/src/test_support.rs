// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test support that names no door: the metrics fixtures shared by core and exporter conformance
//! witnesses. Moved out of the old plugin interface folder `abi/` (`abi::sdk::test_support`), whose
//! path only re-exports it until `abi/` is deleted. Test-only: it rides `test-support`.

pub mod metrics;
