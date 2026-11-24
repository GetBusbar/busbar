// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Legacy memory-ABI types, rendering and compatibility helpers for the retained Statement format.
//! The native plugin interface and its record-based protocol live in the `busbar-plugin-abi` crate.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod host;
pub mod sdk;

pub mod auth;
pub mod export;
pub mod hook;
pub mod mechanism;
pub mod plane;
pub mod secret;
pub mod transport;
pub mod versions;

/// Kind-neutral immutable units and exact factual reports.
pub mod measurement;
