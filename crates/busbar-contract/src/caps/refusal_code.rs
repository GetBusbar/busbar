// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WIRE REFUSAL CODES: the number the kernel hands a plane for a refusal reason. The number crosses the plane
//! ABI, so it is the sdk's (`codes::refusal`, one alphabet); the reason vocabulary it is derived from
//! ([`ReasonCode`](super::ReasonCode)) and which reason core refuses with stay core's.

pub use busbar_plugin_sdk::codes::refusal::RefusalCode;
