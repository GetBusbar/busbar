// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-GRPC-DEADLINE (ABI-MIN3-INTERFACE §14): H_BUDGET_NS and H_BODY_LEN on the client E_HEAD (round 22). The
//! transport-grpc arm (`grpc-timeout` from H_BUDGET_NS, outside every signed set) and transport-http's
//! `content-length` / chunked framing run in their repos (P arms).
//!
//! The core arm runs in busbar-core-connector beside the dial that writes the head (`NativeConnection`, its
//! framer scripted through `TransportConn::lean`; this crate cannot reach a dialled connection's session):
//!
//! - `budget_and_body_length_on_the_client_head`:
//!   `busbar_core_connector::conns::native_dial::tests::driven::the_client_head_ends_in_the_budget_then_the_body_length`
//!   (the E_HEAD ends in H_BUDGET_NS then, with a fixed body, H_BODY_LEN; the budget is what remains of the
//!   request's deadline as the head goes, never above it; no deadline and a streamed body state neither).
