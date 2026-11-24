// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MIN-3 plugin interface benches (ABI-MIN3-INTERFACE §6.5, §14, §16). Each named bench is one file under
//! `benches/` and registered in the manifest. B-SLOTS, B-OPEN and B-SYNC run measurements.
//! B-CHAIN, B-STORE-LANE and B-HOLD are registered placeholders.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub mod workers;
