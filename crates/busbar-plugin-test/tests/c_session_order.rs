// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-SESSION-ORDER (ABI-MIN3-INTERFACE §14): A plane session with WAKE_AT: the timer piece and a client piece are
//! delivered in turn, never interleaved.
//!
//! The arm runs at busbar-kernel `plane_driver/tests/port_duplex_tests.rs::c_session_order_timer_and_client_pieces_are_delivered_in_turn`.
