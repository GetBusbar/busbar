// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn audience<'a>(routes: &'a Routes, id: &str) -> Option<&'a str> {
    routes.audience(id)
}
