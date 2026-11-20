// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_default()
}
