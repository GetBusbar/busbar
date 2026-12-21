// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Platform-specific OS wrappers that require `unsafe` (`worker`, `mac_acl`, `win_file`, `win_job`).

#[cfg(target_os = "macos")]
pub mod mac_acl;
#[cfg(windows)]
pub mod win_file;
#[cfg(windows)]
pub mod win_job;
pub mod worker;
