// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// THE KERNEL'S FROZEN 1.5.5 CUSTOMER TEXT (designer 1, BOUNDARY-DESIGN-GROUPS G10, PM R2): words
// 1.5.5 shipped in operator-visible refusals, kept byte for byte because the shadow-oracle golden
// (testing/shadow-oracle/golden/1.5.5) pins them. This file is data, not code: it holds only
// `const NAME: &str = "text";` items, `include!`d once by hooks/strategy.rs. The core-boundary
// checker exempts exactly this path from S2 (tools/ci-checks boundary.rs `FROZEN_TEXT_HOME`) and
// refuses any other item here. Changing a value is a customer-visible change, never a cleanup.

/// The operator noun for a member set's ordering strategy in the refusal words (1.5.5).
pub(crate) const FROZEN_STRATEGY_NOUN: &str = "ranking strategy";
