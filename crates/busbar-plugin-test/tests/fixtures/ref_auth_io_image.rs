// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

mod ref_auth_io;
use ref_auth_io::PLUGIN;
busbar_plugin_abi::export!(PLUGIN);
