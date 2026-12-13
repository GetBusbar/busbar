// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3: every plugin image and OS resource, over the frozen plugin ABI (RC3-DESIGN §1.1, budget 7,500). The ABI
//! and its host side are `busbar-plugin-sdk`'s, reused byte-identical; this crate adds only what is core's.

#![forbid(unsafe_code)]

pub mod carriers;
pub mod crypto;
pub mod egress;
#[cfg(test)]
#[path = "egress_tests.rs"]
mod egress_tests;
pub mod image;
mod instance;
pub mod kinds;
pub mod mint;
pub mod needs;
pub mod rt;
pub mod store;
pub mod tls;

pub use image::{admit, Declared, Image, Linked, HOST};

/// Publishes the process-wide 16-byte deployment identity into the plugin host vtable once at boot.
pub fn set_deployment(id: [u8; 16]) {
    busbar_plugin_sdk::host_side::host_vt::set_deployment(id);
}
