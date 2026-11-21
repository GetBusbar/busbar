// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-TRANSPORT-BACKPRESSURE (ABI-MIN3-INTERFACE §14): STREAM_FULL/STREAM_WRITABLE, the stall deadline and the conn
//! staying up (C1 + L9). Each framer's arm (transport-http h2, transport-grpc, transport-webrtc's data channel:
//! its own window mark and queue bound, and gRPC `grpc-status` 8 for a stall cut before the head) runs in its repo.
//!
//! The core arms run in busbar-core-connector beside the framed session that holds a full stream (`TransportConn`,
//! its framer scripted; this crate cannot reach a session's driver), as
//! `busbar_core_connector::conns::framed_stream::session::tests::<arm>`:
//!
//! - `a_full_stream_is_not_pulled_while_its_sibling_completes`: STREAM_FULL holds its stream (no `emit`, its feed
//!   not pulled) while a sibling on the same conn completes; STREAM_WRITABLE releases it and it completes.
//! - `a_stalled_stream_is_reset_and_the_conn_stays_up` and
//!   `a_stalled_stream_is_reset_with_reset_stalled_and_its_siblings_untouched`: never granted room, the stream ends
//!   at `stream_stall_ms` with `emit(E_RESET, RESET_STALLED)`, the conn stays up;
//!   `the_stall_deadline_is_armed_once_at_the_first_stream_full`.
//! - `stream_full_holds_the_emits_own_stream`, `stream_full_for_another_stream_is_a_grammar_breach`,
//!   `stream_full_outside_an_emit_answer_is_a_grammar_breach`, `stream_writable_only_answers_ingest_or_timer`,
//!   `stream_writable_releases_a_held_stream_and_is_ignored_for_one_not_held`,
//!   `a_held_stream_takes_no_emit_but_a_reset_or_a_refusal`: the grammar of the two answers.
//! - The byte-stream arms (HTTP/1.1, WebSocket: core stops at socket writability):
//!   `a_peer_that_stops_reading_is_closed_at_the_write_timeout`,
//!   `partial_socket_writes_resume_the_run_where_the_socket_stopped`.
