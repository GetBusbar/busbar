// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-TRANSPORT-REFUSE (ABI-MIN3-INTERFACE §14): `emit(E_REFUSE)` before and after E_HEAD; the pre-101 arm (round
//! 13). Each framer's byte-equal arm (transport-grpc `grpc-status` 8, transport-http's 429, transport-ws close
//! 1008) runs in its repo.
//!
//! The core arms run where core refuses, beside the framed session and the upgrade route:
//!
//! - `e_refuse_before_and_after_the_head`: busbar-core-connector
//!   `conns::framed_stream::session::tests::core_refuses_a_stream_with_e_refuse_status_and_the_head_sent_flag`
//!   (`emit(stream, E_REFUSE, 429 | E_REFUSE_HEAD_SENT, "budget")` after the head, `503` with no flag before it, a
//!   status outside 400..=599 never sent) and `a_held_stream_takes_no_emit_but_a_reset_or_a_refusal`.
//! - `pre_101_refusals_on_an_upgrade_route`: busbar (root) `root::listener_native::upgrade::tests::`
//!   `a_request_that_does_not_ask_to_switch_is_refused_400_whatever_the_listener_has`,
//!   `with_no_websocket_transport_an_upgrade_is_refused_501` and
//!   `an_upgrade_on_a_later_request_of_its_connection_is_refused_before_any_101`, and busbar-default
//!   (`tests/e2e_websocket_upgrade.rs`, the transport-http and transport-ws images)
//!   `a_provider_that_cannot_be_dialled_is_an_http_error_and_never_a_101` and
//!   `a_key_over_its_budget_is_refused_before_any_101_and_the_provider_is_never_dialled`: a plain status response
//!   with its body, and no close frame before a 101.
