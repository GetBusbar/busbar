// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Raw usage and metering recovery's legacy value tests. The recovery custody itself runs off the
//! request path in `crate::off_path::governance::raw_recovery` (D4 deletes both); its per-request
//! reader of fee transfers went with the fee-debt observer (D3).

#[cfg(test)]
use super::recovery::RecoveryState;
#[cfg(test)]
use super::*;

#[cfg(test)]
#[path = "tests/raw_recovery_tests.rs"]
mod legacy_value_tests;
