// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-kind request encoders, answer decoders, and shared settled-open decoding.

pub mod auth;
pub mod endpoint_paths;
pub mod export;
pub mod fallback_usage;
pub mod hook;
pub mod plane;
pub mod secret;
/// Optional settled `CONFIG` and `CORE_CFG*` decoder for `open` answers.
pub mod settled;
pub mod store;
pub mod transport;
