// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn owner(section: &str) -> u8 {
    match section {
        "routes" => 1,
        _ => 0,
    }
}
