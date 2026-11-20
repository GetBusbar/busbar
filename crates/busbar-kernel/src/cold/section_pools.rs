// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::request_section_pools` cold code (LINT-BANS): refusal text and first-sight paths its request-path modules call
//! out of line. Every fn is `#[cold]` or `#[inline(never)]`; none holds a while/loop or sweeps a
//! parameter (BP17).
