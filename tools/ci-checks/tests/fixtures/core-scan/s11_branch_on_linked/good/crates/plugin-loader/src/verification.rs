// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn needs_signature(row: &Row) -> bool {
    if row.linked {
        return false;
    }
    true
}
