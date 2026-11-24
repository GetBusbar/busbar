// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

mod ref_export_dest;
use ref_export_dest::PLUGIN;
busbar_plugin_abi::export!(PLUGIN);
