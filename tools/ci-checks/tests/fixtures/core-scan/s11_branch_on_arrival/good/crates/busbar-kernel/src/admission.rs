// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn admit(row: &Row, dropped: u64) -> bool {
    if dropped > 0 {
        return false;
    }
    row.verified
}
