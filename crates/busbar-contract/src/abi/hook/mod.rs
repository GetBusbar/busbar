// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook kind's ABI version. The hook interface itself is `busbar_plugin_abi::hook`.

/// The hook kind's ABI version: v1.5.5 shipped `1`, so 1.6.0 ships `2`.
pub const ABI_VERSION: u32 = super::versions::HOOK.raw();
