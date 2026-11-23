// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![allow(dead_code)]

mod ref_export_pull;
use ref_export_pull::PLUGIN;
busbar_plugin_abi::export!(PLUGIN);
