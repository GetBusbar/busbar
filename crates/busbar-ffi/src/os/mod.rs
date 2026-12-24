// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Platform-specific OS wrappers that require `unsafe` (`linux_mem`, `worker`, `mac_acl`, `win_file`, `win_job`).

#[cfg(any(target_os = "linux", test))]
pub mod linux_mem;
#[cfg(target_os = "macos")]
pub mod mac_acl;
#[cfg(windows)]
pub mod win_file;
#[cfg(windows)]
pub mod win_job;
pub mod worker;

macro_rules! os_one { ($($i:item)*) => { $($i)* }; }
os_one! {
    /// Advises the OS to drop clean, immutable, boot-only file-backed executable/RO pages (Linux only; 0 elsewhere).
    pub fn release_boot_pages() -> usize { #[cfg(target_os = "linux")] { linux_mem::release_boot_pages() } #[cfg(not(target_os = "linux"))] { 0 } }
}
