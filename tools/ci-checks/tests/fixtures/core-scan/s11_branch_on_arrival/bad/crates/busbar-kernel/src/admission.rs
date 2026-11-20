// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn admit(row: &Row) -> bool {
    if row.linked {
        return true;
    }
    row.verified
}
