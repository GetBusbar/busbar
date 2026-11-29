// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Feature `os`: core's calls that no safe API covers (owner ruling, SDK-CRATE-DESIGN §10: all of core's
//! `unsafe` lives in this crate). Each module states why no safe crate does it, and every block carries its
//! SAFETY proof and a test.
//!
//! - `worker`: the synchronous hand-off of a borrowing closure to a permanent worker thread (the plugin loader's
//!   `ffi_thread`).
//! - `mac_acl` (macOS): a file's extended ACL as text (the loader's document publication).
//! - `win_file` (Windows): file identity, security descriptors and the handle-based rename (the same).
//! - `win_job` (Windows): the kill-on-close Job a helper process runs in, and its private directory (the
//!   connector's `child_job`).

#[cfg(target_os = "macos")]
pub mod mac_acl;
#[cfg(windows)]
pub mod win_file;
#[cfg(windows)]
pub mod win_job;
pub mod worker;
