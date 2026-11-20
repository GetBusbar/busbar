// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The seven kinds (IF §8), one file each. Each file holds its kind trait and the kind module of the same name.

pub mod auth;
pub mod export;
pub mod hook;
pub mod plane;
pub mod secret;
pub mod store;
pub mod transport;

#[cfg(test)]
mod tests;
