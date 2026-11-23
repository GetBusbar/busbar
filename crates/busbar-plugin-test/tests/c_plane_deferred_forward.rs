// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PLANE-DEFERRED-FORWARD (ABI-MIN3-INTERFACE §14): The deferred FORWARD after LOOKUP(LK_CALLER) and its FAULT
//! arms (round 18). The arm for a plane plugin runs in that plugin's repo.
//!
//! The arm runs at busbar-kernel `plane_driver/tests/port_session_tests.rs::{c_plane_deferred_forward_beside_an_intent_is_a_fault, c_plane_deferred_forward_up_new_before_any_forward_is_a_fault}` beside that file's other FORWARD FAULT arms, and the LOOKUP(LK_CALLER) flow at `plane_driver/tests/authenticated_route_tests.rs`.
