// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-TRANSPORT-CLOSE (ABI-MIN3-INTERFACE §14): E_CLOSE on drain, revoke and timeout; no E_CLOSE after CLOSE, EOF
//! or a lost socket (C1 + K8). Each framer's arm (transport-ws close codes 1012/1008/1013, transport-webrtc's final
//! close datagrams) runs in its repo. CR_CAPACITY_EXHAUSTED is retired (busbar-plugin-abi transport.rs, Transport
//! 2.0: the engine's reasons are CR_NORMAL, CR_DRAIN, CR_REVOKED and CR_TIMEOUT; ABI numbers are never reused).
//!
//! The core arms run where core decides a close, beside the framed session and the listener that drive it:
//!
//! - busbar-core-connector `conns::framed_stream::session::tests::`: `e_close_is_sent_exactly_once_by_core`
//!   (`emit(0, E_CLOSE, CR_DRAIN)` once, its answer written, never twice),
//!   `no_e_close_after_close_eof_a_lost_socket_or_quarantine` (counted: none after the framer's CLOSE, EOF, a lost
//!   socket or to a quarantined instance), `core_close_writes_the_goodbye_before_the_connection_closes`,
//!   `the_framer_s_close_ends_the_session_with_no_e_close`, `peer_eof_with_nothing_left_ends_the_session_with_no_e_close`,
//!   `a_core_drain_close_to_a_stopped_reader_is_bounded_by_the_drain_grace`, `e_close_never_goes_through_emit`.
//! - busbar (root) `root::listener_native::serving::tests::`: `a_connection_ended_by_a_passed_deadline_reports_cr_timeout`
//!   and `an_upgraded_session_at_its_planes_ceiling_is_closed_cr_timeout` (CR_TIMEOUT).
//! - busbar-default `revoked_session_ends` (`tests/e2e_websocket_upgrade.rs`, the transport-ws image): a revoked
//!   key's live session is ended CR_REVOKED.
