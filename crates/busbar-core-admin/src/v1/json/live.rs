// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `GET /audit/stream` and `GET /records/stream` (owner rule 41): the admin audit log and the
//! per-unit records as live `text/event-stream` answers. This module names and documents them; the
//! node that holds the chains routes and serves them (the composition root mounts both inside the
//! admin router's authentication). The admin chain judges the caller before either handler runs,
//! with the grant of the read each stream follows (`get_audit`, `get_records`): a stream is never
//! wider than its read.

/// The admin path of the audit log's stream, relative to the admin prefix.
pub const AUDIT_STREAM: &str = "/audit/stream";
/// The admin path of the records' stream, relative to the admin prefix.
pub const RECORDS_STREAM: &str = "/records/stream";

/// Each stream's absolute path and the read whose grant admits it: the stream is authorized as
/// exactly that read, by name, so no grant reaches a stream that does not reach its read.
pub const STREAM_READS: [(&str, &str); 2] = [
    ("/api/v1/admin/audit/stream", "/api/v1/admin/audit"),
    ("/api/v1/admin/records/stream", "/api/v1/admin/records"),
];

/// The reason a stream’s closing `close` event gives. Each reason ends only that stream. A caller
/// can resume with `Last-Event-ID` while its position is retained. After `cursor_expired`, a new
/// stream can read retained events, but events that have aged out are unavailable.
pub const CLOSE_REASONS: [(&str, &str); 4] = [
    (
        "slow_reader",
        "the reader took no event for the stream's longest wait while one page was queued ahead \
         of it",
    ),
    (
        "draining",
        "the node is shutting down; reconnect to it, or to another node",
    ),
    (
        "unavailable",
        "the chain did not answer; reconnect to read on from the last event",
    ),
    (
        "cursor_expired",
        "the stream's position is no longer retained; the events after it are lost",
    ),
];
