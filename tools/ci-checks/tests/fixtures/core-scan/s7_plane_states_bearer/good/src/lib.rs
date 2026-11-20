// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub const ROOT_TERM: &str = "tools";

pub fn caller(req: &PlaneReq) -> u32 {
    req.route
}
