// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NODE'S LIVE ROUTES (owner rule 41): `GET /audit/stream` serves the rows `GET /audit` serves
//! and `GET /records/stream` the records `GET /records` serves, each as a `text/event-stream`
//! answer that follows its chain as it grows. The admin chain has judged the caller with the read's
//! own grant before this runs.
//!
//! Each event's `id` is the position the stream resumes strictly after, so a reader that
//! reconnects with `Last-Event-ID` misses nothing and repeats nothing.
//!
//! Each connection owns one producer task and one bounded queue, allocated when the stream opens
//! and released when it ends: at most one page of frames, plus the closing event, ever waits for
//! the reader. A reader that takes nothing for the feed's longest wait while that page is full is
//! slow: the producer queues the closing `close` event (`reason: slow_reader`) and ends, and the
//! reader resumes from the last event it took. The same closing event ends the stream when the
//! node starts to drain (`draining`), when the chain does not answer (`unavailable`), or when the
//! position of the stream is no longer retained (`cursor_expired`). Nothing is registered
//! anywhere: a stream is its task, its queue and its body.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::Instant;

use axum::extract::Extension;
use axum::http::{header, HeaderMap, HeaderValue, Uri};
use axum::response::Response;
use busbar_contract::json::{self, Value};
use busbar_core_admin::v1::contract::{AdminError, LIST_LIMIT_DEFAULT, LIST_LIMIT_MAX};
use busbar_core_admin::v1::json::live::CLOSE_REASONS;
use busbar_core_admin::v1::records::RECORDS_WAIT_MAX_SECS;
use busbar_kernel::audit::auditlog::{AuditQuery, AuditReadError, AUDIT_LOG};
use busbar_kernel::audit_ring::AuditPosition;
use busbar_kernel::governance::drain::ShutdownIntent;
use bytes::Bytes;
use tokio::sync::{mpsc, watch};

use super::records::{self, Cursor};
use super::{AuditView, PlaneLookup};
use crate::root::durability::records_pulse;

/// How long a stream waits for its next event before it writes a keepalive comment, and how long
/// it waits for the reader to take a frame while a whole page is queued before it judges the
/// reader slow: the records feed's longest wait (`GET /records?wait=`, `GET /audit?wait=`).
pub(crate) const WAIT: Duration = Duration::from_secs(RECORDS_WAIT_MAX_SECS);

/// How often an idle audit stream reads the log again: a row another node appended pulses no
/// notification on this one, so the stream re-reads at least this often, as `GET /audit?wait=`
/// does.
const AUDIT_REREAD: Duration = Duration::from_secs(1);

/// How long the audit feed waits for a wake before it reads again: what is left of its wait, but
/// never more than `AUDIT_REREAD`.
fn reread_wait(left: Duration) -> Duration {
    left.min(AUDIT_REREAD)
}

/// The comment line an idle stream writes, so the connection and every proxy on it stay open.
const KEEPALIVE: &[u8] = b": keepalive\n\n";

/// The header a reconnecting reader names its last event by (WHATWG HTML server-sent events).
const LAST_EVENT_ID: &str = "last-event-id";

/// One event: the position it resumes after, its name, and its data (compact JSON, one line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    pub(crate) id: String,
    pub(crate) name: &'static str,
    pub(crate) data: Vec<u8>,
}

/// Why a stream ended: the `reason` of its closing event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    SlowReader,
    Draining,
    Unavailable,
    Expired,
}

impl End {
    fn reason(self) -> &'static str {
        match self {
            End::SlowReader => "slow_reader",
            End::Draining => "draining",
            End::Unavailable => "unavailable",
            End::Expired => "cursor_expired",
        }
    }
}

/// What a stream reads from: the events after its position, oldest first.
#[async_trait::async_trait]
pub(crate) trait Feed: Send + 'static {
    /// The next events, at most one page; waits up to `wait` for one and answers none when none
    /// came.
    async fn next(&mut self, wait: Duration) -> Result<Vec<Event>, End>;
}

fn event_frame(event: &Event) -> Bytes {
    let mut out = Vec::with_capacity(event.id.len() + event.name.len() + event.data.len() + 24);
    out.extend_from_slice(b"id: ");
    out.extend_from_slice(event.id.as_bytes());
    out.extend_from_slice(b"\nevent: ");
    out.extend_from_slice(event.name.as_bytes());
    out.extend_from_slice(b"\ndata: ");
    out.extend_from_slice(&event.data);
    out.extend_from_slice(b"\n\n");
    Bytes::from(out)
}

fn close_frame(end: End) -> Bytes {
    let reason = end.reason();
    let message = CLOSE_REASONS
        .iter()
        .find(|(name, _)| *name == reason)
        .map_or("", |(_, why)| *why);
    let data = json::to_vec(&json::json!({"reason": reason, "message": message}))
        .unwrap_or_else(|_| format!("{{\"reason\":\"{reason}\",\"message\":\"\"}}").into_bytes());
    let mut out = Vec::with_capacity(data.len() + 24);
    out.extend_from_slice(b"event: close\ndata: ");
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\n\n");
    Bytes::from(out)
}

/// Completes once the node has been asked to shut down; never without a shutdown input.
async fn draining(drain: &mut Option<watch::Receiver<ShutdownIntent>>) {
    match drain {
        // A dropped sender is a process past its shutdown: drain as well.
        Some(drain) => {
            let _ = drain
                .wait_for(|intent| *intent != ShutdownIntent::Serving)
                .await;
        }
        None => std::future::pending().await,
    }
}

enum Offered {
    Sent,
    Slow,
    Gone,
    Draining,
}

/// Queue one frame, keeping one slot free for the closing event: a frame is queued only when two
/// slots are free, so the closing event always fits. A reader that frees no slot for `stall` is
/// slow.
async fn offer(
    queue: &mpsc::Sender<Bytes>,
    frame: Bytes,
    stall: Duration,
    drain: &mut Option<watch::Receiver<ShutdownIntent>>,
) -> Offered {
    tokio::select! {
        biased;
        () = draining(drain) => Offered::Draining,
        reserved = tokio::time::timeout(stall, queue.reserve_many(2)) => match reserved {
            Ok(Ok(mut permits)) => {
                if let Some(permit) = permits.next() {
                    permit.send(frame);
                }
                Offered::Sent
            }
            Ok(Err(_)) => Offered::Gone,
            Err(_) => Offered::Slow,
        },
    }
}

/// THE PRODUCER: read the feed, queue its frames, end with the closing event. Returns at once when
/// the reader is gone (its body dropped the queue's receiver).
pub(crate) async fn pump(
    mut feed: impl Feed,
    queue: mpsc::Sender<Bytes>,
    stall: Duration,
    mut drain: Option<watch::Receiver<ShutdownIntent>>,
) {
    enum Step {
        Drain,
        Gone,
        Read(Result<Vec<Event>, End>),
    }
    let end = 'stream: loop {
        let step = tokio::select! {
            biased;
            () = draining(&mut drain) => Step::Drain,
            () = queue.closed() => Step::Gone,
            batch = feed.next(stall) => Step::Read(batch),
        };
        let batch = match step {
            Step::Drain => break 'stream End::Draining,
            Step::Gone => return,
            Step::Read(batch) => batch,
        };
        let frames: Vec<Bytes> = match batch {
            Err(end) => break 'stream end,
            Ok(events) if events.is_empty() => vec![Bytes::from_static(KEEPALIVE)],
            Ok(events) => events.iter().map(event_frame).collect(),
        };
        for frame in frames {
            match offer(&queue, frame, stall, &mut drain).await {
                Offered::Sent => {}
                Offered::Gone => return,
                Offered::Slow => break 'stream End::SlowReader,
                Offered::Draining => break 'stream End::Draining,
            }
        }
    };
    // `offer` left a slot free: the closing event is queued behind what the reader has not read.
    let _ = queue.try_send(close_frame(end));
}

/// The answer's body: the frames the producer queued, in order, then the end.
struct Frames(mpsc::Receiver<Bytes>);

impl http_body::Body for Frames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|frame| frame.map(|bytes| Ok(http_body::Frame::data(bytes))))
    }
}

/// Open one stream over `feed` with room for `page` frames ahead of the reader: its producer is
/// spawned and its answer returned.
pub(crate) fn stream_answer(
    feed: impl Feed,
    page: usize,
    stall: Duration,
    drain: Option<watch::Receiver<ShutdownIntent>>,
) -> Response {
    // One page, and the one slot the closing event is kept.
    let (queue, frames) = mpsc::channel(page.max(1) + 1);
    tokio::spawn(pump(feed, queue, stall, drain));
    let mut response = Response::new(axum::body::Body::new(Frames(frames)));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn refused(status: u16, reason: Option<&str>, message: &str, details: &Value) -> Response {
    busbar_kernel::admin::gate::admin_error_envelope_with(
        status,
        "invalid_request",
        reason,
        message,
        details,
    )
}

/// The `Last-Event-ID` sent, capped at the longest id a stream hands out (an audit event id is a
/// full cursor, at most `KEY_MAX`): a longer one is refused unread, as a malformed id.
fn last_event_id(headers: &HeaderMap) -> Result<Option<String>, Box<Response>> {
    match headers.get(LAST_EVENT_ID) {
        None => Ok(None),
        Some(value) if value.len() > busbar_kernel::audit::cursor::KEY_MAX => {
            Err(Box::new(refused(
                400,
                Some("malformed_cursor"),
                "the `Last-Event-ID` is not an event id of this stream",
                &json::json!({}),
            )))
        }
        Some(value) => value.to_str().map(|id| Some(id.to_owned())).map_err(|_| {
            Box::new(refused(
                400,
                Some("malformed_cursor"),
                "the `Last-Event-ID` is not an event id of this stream",
                &json::json!({}),
            ))
        }),
    }
}

/// A stream that ends before its first event, with `end`.
struct Ended(Option<End>);

#[async_trait::async_trait]
impl Feed for Ended {
    async fn next(&mut self, _wait: Duration) -> Result<Vec<Event>, End> {
        Err(self.0.take().unwrap_or(End::Unavailable))
    }
}

// ------------------------------------------------------------------------------------------------
// GET /records/stream
// ------------------------------------------------------------------------------------------------

/// The records feed: `GET /records`' scan, from the position after the last event served.
pub(crate) struct RecordsFeed {
    view: Arc<dyn AuditView>,
    planes: PlaneLookup,
    query: records::Query,
    node: u64,
    next: u64,
    /// The page the open read already scanned, served first.
    opened: Vec<Event>,
}

impl RecordsFeed {
    fn events(
        &self,
        items: Vec<(
            busbar_core_admin::v1::records::UnitRecord,
            Option<records::Priceable>,
        )>,
    ) -> Vec<Event> {
        records::priced(items)
            .into_iter()
            .filter_map(|unit| {
                let seq = unit.seq.parse::<u64>().ok()?;
                let data = json::to_vec(&unit).ok()?;
                Some(Event {
                    id: Cursor {
                        node: self.node,
                        next: seq.saturating_add(1),
                    }
                    .encode(),
                    name: "record",
                    data,
                })
            })
            .collect()
    }
}

#[async_trait::async_trait]
impl Feed for RecordsFeed {
    async fn next(&mut self, wait: Duration) -> Result<Vec<Event>, End> {
        if !self.opened.is_empty() {
            return Ok(std::mem::take(&mut self.opened));
        }
        let deadline = Instant::now() + wait;
        loop {
            // Armed before the scan, so a unit sealed between the scan and the wait wakes it.
            let mut pulse = std::pin::pin!(records_pulse().notified());
            let _ = pulse.as_mut().enable();
            let head = records::bounds(&*self.view).1;
            let scanned = records::scan(&*self.view, &*self.planes, &self.query, self.next, head)
                .await
                .map_err(|()| End::Unavailable)?;
            if scanned.expired(&*self.view, self.next).is_some() {
                return Err(End::Expired);
            }
            self.next = self.next.max(scanned.next);
            if !scanned.items.is_empty() {
                return Ok(self.events(scanned.items));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(Vec::new());
            }
            if self.next >= head {
                let _ = tokio::time::timeout(left, pulse).await;
            }
        }
    }
}

/// `GET /records/stream`: the query `GET /records` takes (its `cursor` is where to start when no
/// `Last-Event-ID` is sent; `wait` belongs to the stream and is refused), refused as `GET /records`
/// refuses it.
pub(crate) async fn records_stream(
    view: Arc<dyn AuditView>,
    planes: PlaneLookup,
    query: Option<&str>,
    headers: &HeaderMap,
    stall: Duration,
    drain: Option<watch::Receiver<ShutdownIntent>>,
) -> Response {
    let target = format!("?{}", query.unwrap_or(""));
    let query = match records::parse_query(&target) {
        Ok(query) => query,
        Err(why) => return refused(400, None, why, &json::json!({})),
    };
    if query.wait != 0 {
        return refused(
            400,
            None,
            "`wait` is not a stream parameter: the stream waits for each record itself",
            &json::json!({}),
        );
    }
    let last = match last_event_id(headers) {
        Ok(last) => last,
        Err(refusal) => return *refusal,
    };
    let (node, head) = records::bounds(&*view);
    let cursor = match last
        .as_deref()
        .or(query.cursor.as_deref())
        .map(Cursor::decode)
    {
        None => None,
        Some(None) => {
            return refused(
                400,
                Some("malformed_cursor"),
                "the `Last-Event-ID` (or `cursor`) is not a records position",
                &json::json!({}),
            )
        }
        Some(Some(cursor)) if cursor.node != node => {
            return refused(
                400,
                Some("cursor_mismatch"),
                "the position was issued by another node; stream that node's records from it",
                &json::json!({"cursor_node_id": records::node_id(cursor.node)}),
            )
        }
        Some(Some(cursor)) => Some(cursor),
    };
    let start = match (cursor, query.from_ms) {
        (Some(cursor), _) => cursor.next,
        (None, Some(from_ms)) => match records::seek(&*view, from_ms, head).await {
            Ok(start) => start,
            Err(()) => {
                return stream_answer(Ended(Some(End::Unavailable)), query.limit, stall, drain)
            }
        },
        (None, None) => 1,
    };
    let page = query.limit;
    let Ok(scanned) = records::scan(&*view, &*planes, &query, start, head).await else {
        return stream_answer(Ended(Some(End::Unavailable)), page, stall, drain);
    };
    if let Some(cursor) = cursor {
        if let Some(first) = scanned.expired(&*view, cursor.next) {
            let oldest = Cursor { node, next: first }.encode();
            return busbar_kernel::admin::gate::admin_error_envelope_with(
                410,
                "invalid_request",
                Some("cursor_expired"),
                "the position of the stream is no longer retained",
                &json::json!({"oldest_available": oldest}),
            );
        }
    }
    let mut feed = RecordsFeed {
        view,
        planes,
        query,
        node,
        next: scanned.next.max(start),
        opened: Vec::new(),
    };
    feed.opened = feed.events(scanned.items);
    stream_answer(feed, page, stall, drain)
}

// ------------------------------------------------------------------------------------------------
// GET /audit/stream
// ------------------------------------------------------------------------------------------------

/// The reader scope an audit event id is tagged for: the stream, its chain and its filters. An id
/// minted for one chain's stream, or under other `action`, `resource`, `severity`, `kind` or
/// `instance` filters, is refused by another's (Designer 2A 14:22): its evidence speaks of the rows
/// those filters read.
fn stream_scope(
    chain: &str,
    actions: &[String],
    resource: Option<&str>,
    severity: Option<&str>,
    kind: Option<&str>,
    instance: Option<&str>,
) -> String {
    let filters = json::json!([actions, resource, severity, kind, instance]);
    format!("audit-stream.{chain}\n{filters}")
}

/// `410 cursor_expired`: resume the stream of `scope` from `restart`, named by a tagged v1 id like
/// every other id this stream hands out.
fn audit_restart(restart: &AuditPosition, scope: &str) -> Response {
    let Some(id) = restart.mint(scope) else {
        return busbar_kernel::admin::gate::admin_error_envelope_with(
            503,
            "unavailable",
            None,
            "the audit stream is unavailable",
            &json::json!({}),
        );
    };
    busbar_kernel::admin::gate::admin_error_envelope_with(
        410,
        "invalid_request",
        Some("cursor_expired"),
        "the `Last-Event-ID` is older than the rows still held; resume from `oldest_available`",
        &json::json!({ "oldest_available": id }),
    )
}

/// The audit feed: `GET /audit`'s ascending keyset read of one chain, after the last row served.
pub(crate) struct AuditFeed {
    chain: String,
    actions: Vec<String>,
    resource: Option<String>,
    severity: Option<String>,
    kind: Option<String>,
    instance: Option<String>,
    limit: usize,
    after: Option<AuditPosition>,
    opened: Vec<Event>,
}

impl AuditFeed {
    /// The reader scope this stream's event ids are tagged for ([`stream_scope`]).
    fn scope(&self) -> String {
        stream_scope(
            &self.chain,
            &self.actions,
            self.resource.as_deref(),
            self.severity.as_deref(),
            self.kind.as_deref(),
            self.instance.as_deref(),
        )
    }

    /// One read strictly after the feed's position: its events, or `None` when nothing matched.
    async fn read(&mut self) -> Result<Option<Vec<Event>>, AuditReadError> {
        let actions: Vec<&str> = self.actions.iter().map(String::as_str).collect();
        let query = AuditQuery {
            after: self.after.clone(),
            descending: false,
            limit: self.limit,
            actions: &actions,
            resource: self.resource.as_deref(),
            severity: self.severity.as_deref(),
            kind: self.kind.as_deref(),
            instance: self.instance.as_deref(),
            chain: Some(&self.chain),
        };
        let page = AUDIT_LOG.list_after_store(&query).await?;
        if page.items.is_empty() {
            // A feed moves past everything it scanned, so the next read never repeats a row.
            if let Some(scanned) = page.scanned_to {
                self.after = Some(scanned);
            }
            return Ok(None);
        }
        let scope = self.scope();
        let mut events = Vec::with_capacity(page.items.len());
        for (entry, at) in page.items.iter().zip(&page.positions) {
            // Every event id is a tagged v1 cursor; one that cannot be minted ends the stream
            // (Unavailable) rather than name an event by something a reconnect would refuse.
            let id = at.mint(&scope).ok_or(AuditReadError::Unavailable)?;
            if let Ok(data) = json::to_vec(entry) {
                events.push(Event {
                    id,
                    name: "audit",
                    data,
                });
            }
        }
        if let Some(last) = page.positions.last() {
            self.after = Some(last.clone());
        }
        Ok(Some(events))
    }
}

#[async_trait::async_trait]
impl Feed for AuditFeed {
    async fn next(&mut self, wait: Duration) -> Result<Vec<Event>, End> {
        if !self.opened.is_empty() {
            return Ok(std::mem::take(&mut self.opened));
        }
        let deadline = Instant::now() + wait;
        loop {
            // Armed before the read, so a row appended between the read and the wait wakes it.
            let notified = AUDIT_LOG.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if let Some(events) = self.read().await.map_err(|error| match error {
                AuditReadError::Expired(_) => End::Expired,
                AuditReadError::Unavailable | AuditReadError::Unshared => End::Unavailable,
            })? {
                return Ok(events);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(Vec::new());
            }
            let _ = tokio::time::timeout(reread_wait(left), notified).await;
        }
    }
}

/// The names `GET /audit/stream` takes, each once.
const AUDIT_PARAMETERS: [&str; 7] = [
    "chain", "action", "resource", "severity", "kind", "instance", "limit",
];

/// `GET /audit/stream`: `GET /audit`'s filters over one chain (this node's own unless `chain`
/// names another). An unknown or repeated parameter, or a value that does not parse, is refused:
/// a mistyped filter must not widen a stream.
/// `principal` (the presenting one) is the subject of the audit row a forged event id writes.
pub(crate) async fn audit_stream(
    principal: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    stall: Duration,
    drain: Option<watch::Receiver<ShutdownIntent>>,
) -> Response {
    let invalid = |what: &str| {
        refused(
            400,
            Some("invalid_query_value"),
            &format!("invalid `{what}`"),
            &json::json!({}),
        )
    };
    let uri = match format!("/?{}", query.unwrap_or("")).parse::<axum::http::Uri>() {
        Ok(uri) => uri,
        Err(_) => return invalid("query"),
    };
    let Ok(axum::extract::Query(pairs)) =
        axum::extract::Query::<Vec<(String, String)>>::try_from_uri(&uri)
    else {
        return invalid("query");
    };
    let mut given = std::collections::BTreeMap::new();
    for (name, value) in pairs {
        if !AUDIT_PARAMETERS.contains(&name.as_str()) {
            return invalid(&format!("{name}: no such parameter"));
        }
        if given.insert(name.clone(), value).is_some() {
            return invalid(&format!("{name}: given twice"));
        }
    }
    let severity = match given.remove("severity") {
        None => None,
        Some(s) if busbar_kernel::audit_ring::SEVERITIES.contains(&s.as_str()) => Some(s),
        Some(_) => return invalid("severity: expected info|warning|error"),
    };
    let limit = match given.remove("limit") {
        None => LIST_LIMIT_DEFAULT,
        Some(n) => match n.parse::<usize>() {
            Ok(n) if (1..=LIST_LIMIT_MAX).contains(&n) => n,
            _ => return invalid(&format!("limit: expected 1..{LIST_LIMIT_MAX}")),
        },
    };
    let chain = match given.remove("chain") {
        None => busbar_kernel::audit::auditlog::own_chain(),
        Some(chain) if chain.is_empty() => return invalid("chain: expected a node id or `admin`"),
        Some(chain) => chain,
    };
    let last = match last_event_id(headers) {
        Ok(last) => last,
        Err(refusal) => return *refusal,
    };
    let mut feed = AuditFeed {
        chain,
        actions: given
            .remove("action")
            .map(|csv| {
                csv.split(',')
                    .map(str::trim)
                    .filter(|action| !action.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        resource: given.remove("resource"),
        severity,
        kind: given.remove("kind"),
        instance: given.remove("instance"),
        limit,
        after: None,
        opened: Vec::new(),
    };
    let scope = feed.scope();
    let chain = feed.chain.clone();
    feed.after = match last
        .as_deref()
        .map(|key| AuditPosition::parse_in(key, &scope))
    {
        None => None,
        // One cursor format: an id of an untagged (pre-release) form is never read; the stream restarts.
        Some(None) if last.as_deref().is_some_and(AuditPosition::is_legacy_key) => {
            // A restart is a cursor too: none is minted where it would not verify on every node
            // that serves (Designer 2A 15:10 row 4).
            match AUDIT_LOG.cursor_key_shared().await {
                Ok(()) => {}
                Err(AuditReadError::Unshared) => return unshared_stream(),
                Err(_) => return stream_answer(Ended(Some(End::Unavailable)), limit, stall, drain),
            }
            let start = AuditPosition {
                chain: chain.clone(),
                ..AuditPosition::walk_start()
            };
            return audit_restart(&start, &scope);
        }
        Some(None) => {
            // A forged or edited id is counted and audited as `GET /audit` does a cursor.
            if let Some(key) = last.as_deref() {
                AuditPosition::note_refused(key, &scope, principal);
            }
            return refused(
                400,
                Some("malformed_cursor"),
                "the `Last-Event-ID` is not an audit position",
                &json::json!({}),
            );
        }
        Some(Some(at)) if at.chain != chain => {
            return refused(
                400,
                Some("cursor_mismatch"),
                "the `Last-Event-ID` is a position of another chain than the stream reads",
                &json::json!({}),
            )
        }
        Some(Some(at)) => Some(at),
    };
    match feed.read().await {
        Err(AuditReadError::Unavailable) => {
            return stream_answer(Ended(Some(End::Unavailable)), limit, stall, drain)
        }
        Err(AuditReadError::Expired(restart)) => return audit_restart(&restart, &scope),
        // No key every node shares: no event id this stream hands out would verify on another node.
        Err(AuditReadError::Unshared) => return unshared_stream(),
        Ok(events) => feed.opened = events.unwrap_or_default(),
    }
    stream_answer(feed, limit, stall, drain)
}

/// `409 cursor_key_unshared`: more than one node serves and no `auth.signing_key` is configured,
/// so no event id (a restart included) this stream would hand out verifies on another node.
fn unshared_stream() -> Response {
    busbar_kernel::admin::gate::admin_error_envelope_with(
        409,
        "conflict",
        Some("cursor_key_unshared"),
        "more than one node serves and no `auth.signing_key` is configured, so an audit event id minted on one node is refused by the others; configure the same `auth.signing_key` on every node",
        &json::json!({}),
    )
}

// ------------------------------------------------------------------------------------------------
// The node's live routes
// ------------------------------------------------------------------------------------------------

/// The node's two live routes, over its own sealed chain and the plane declarations it serves: the
/// request extension [`super::mount_node`] lays over the admin router.
#[derive(Clone)]
pub(crate) struct NodeLive {
    audit: Arc<dyn AuditView>,
    planes: PlaneLookup,
}

/// This node's streams, served by the routes [`admin_dispatch_layer`] mounts.
pub(crate) fn node_live(audit: Arc<dyn AuditView>, planes: PlaneLookup) -> NodeLive {
    NodeLive { audit, planes }
}

/// The admin router's composition layer: mounts both streams inside its authentication and
/// inbound admission, so the admin chain judges each caller with the grant of the read the stream
/// follows (`STREAM_READS`) before a handler runs, then prepares dispatch as every listener does.
pub(crate) fn admin_dispatch_layer(
    router: axum::Router<Arc<busbar_kernel::state::AppHandle>>,
) -> axum::Router<Arc<busbar_kernel::state::AppHandle>> {
    use busbar_contract::surface::ADMIN_PREFIX;
    use busbar_core_admin::v1::json::live::{AUDIT_STREAM, RECORDS_STREAM};
    crate::root::listener::deferred_dispatch_layer(
        router
            .route(
                &format!("{ADMIN_PREFIX}{AUDIT_STREAM}"),
                axum::routing::get(serve_audit),
            )
            .route(
                &format!("{ADMIN_PREFIX}{RECORDS_STREAM}"),
                axum::routing::get(serve_records),
            ),
    )
}

/// The answer on a router whose node binds no chain (no money book, so no [`NodeLive`]).
fn no_chain() -> Response {
    busbar_core_admin::v1::json::err_json(&AdminError::not_found(
        "live stream: this node binds no audit chain",
    ))
}

async fn serve_audit(
    live: Option<Extension<NodeLive>>,
    principal: Option<Extension<busbar_kernel::auth::AuthPrincipal>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if live.is_none() {
        return no_chain();
    }
    // The presenting principal is the subject of a refused event id's audit row.
    let principal = principal.map_or_else(String::new, |p| p.0.actor_id().to_string());
    let drain = busbar_core_admin::restart::shutdown_requests();
    audit_stream(&principal, uri.query(), &headers, WAIT, drain).await
}

async fn serve_records(
    live: Option<Extension<NodeLive>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let Some(Extension(NodeLive { audit, planes })) = live else {
        return no_chain();
    };
    let drain = busbar_core_admin::restart::shutdown_requests();
    records_stream(audit, planes, uri.query(), &headers, WAIT, drain).await
}

#[cfg(test)]
#[path = "tests/live_audit_cursor_tests.rs"]
mod live_audit_cursor_tests;

#[cfg(test)]
#[path = "tests/audit_reread.rs"]
mod audit_reread_tests;
