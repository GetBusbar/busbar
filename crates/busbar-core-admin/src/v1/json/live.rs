// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `GET /audit/stream` and `GET /records/stream` (owner rule 41): the admin audit log and the
//! per-unit records as live `text/event-stream` answers. This module routes and documents them; the
//! node that holds the chains serves them ([`LiveSource`], supplied by the composition root as a
//! request extension). The admin chain judges the caller before either handler runs, with the grant
//! of the read each stream follows (`get_audit`, `get_records`): a stream is never wider than its
//! read.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::Extension;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;

use super::err_json;
use crate::v1::contract::AdminError;

/// The admin path of the audit log's stream, relative to the admin prefix.
pub const AUDIT_STREAM: &str = "/audit/stream";
/// The admin path of the records' stream, relative to the admin prefix.
pub const RECORDS_STREAM: &str = "/records/stream";

/// The absolute path of each stream and the read whose grant admits it: the stream is authorized as
/// exactly that read, by name, so no grant reaches a stream that does not reach its read.
pub const STREAM_READS: [(&str, &str); 2] = [
    ("/api/v1/admin/audit/stream", "/api/v1/admin/audit"),
    ("/api/v1/admin/records/stream", "/api/v1/admin/records"),
];

/// Which stream a request opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveStream {
    /// The admin audit log (`GET /audit`), one chain in `seq` order.
    Audit,
    /// The per-unit records (`GET /records`), in chain position order.
    Records,
}

/// The `reason` the closing `close` event of a stream names, and what it means. Each ends that
/// stream only: the caller reconnects with `Last-Event-ID` and misses nothing.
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

/// What serves both live answers: the node that holds the audit log and the sealed records.
pub trait LiveSource: Send + Sync {
    /// Answer one stream request from the query of its target and its headers (`Last-Event-ID`).
    fn open(
        &self,
        stream: LiveStream,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> Pin<Box<dyn Future<Output = Response> + Send + 'static>>;
}

/// The request extension the composition root lays over the admin router.
#[derive(Clone)]
pub struct Live(pub Arc<dyn LiveSource>);

async fn open(
    stream: LiveStream,
    live: Option<Extension<Live>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    match live {
        Some(Extension(Live(live))) => live.open(stream, uri.query(), &headers).await,
        // Documented on the operation itself, as a kernel verb's answers are: no taxonomy row.
        None => super::untagged(err_json(&AdminError::not_found(
            "live stream: this node binds no audit chain",
        ))),
    }
}

pub(crate) async fn audit_stream(
    live: Option<Extension<Live>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    open(LiveStream::Audit, live, uri, headers).await
}

pub(crate) async fn records_stream(
    live: Option<Extension<Live>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    open(LiveStream::Records, live, uri, headers).await
}
