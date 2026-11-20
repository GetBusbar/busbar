// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
#![forbid(unsafe_code)] #![doc(test(attr(forbid(unsafe_code))))]
pub fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_default()
}
