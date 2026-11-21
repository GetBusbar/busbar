// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn audience<'a>(block: &'a Map) -> Option<&'a str> {
    block.get("canonical_uri")
}
