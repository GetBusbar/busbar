// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// The caller class of one route: core binds its auth instances and checks the audience (D6).
pub const D_ROUTE_CALLER: u16 = 0x01A2;
pub const RETIRED_VALUES: &[(&str, u32)] = &[("AUTH_PRINCIPAL", 1)];

kind! {
    tags { D_ROUTE_CALLER }
    retired { D_ROUTE_CHALLENGE = 0x019B }
}
