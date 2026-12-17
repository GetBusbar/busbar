// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The live event streams (rc1's `GET /audit/stream` and `/records/stream`): a long-lived `text/event-stream`
//! answer serving every row its read serves, oldest first, from the reader's `Last-Event-ID` on, then each row as
//! it is appended. Each event is its `id`, its name and one `data` line of compact JSON; with nothing to send for
//! 30 seconds the stream writes a `:` comment line. The stream ends when the caller goes away, or with a `close`
//! event when the node drains.

use std::fmt::Write as _;
use std::time::Duration;

use busbar_engine::Node;
use busbar_host::carriers::{self, Respond};
use busbar_plugin_sdk::records::{tag as g, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport as t;

use crate::Answer;

/// How often the stream looks for new rows.
const POLL: Duration = Duration::from_millis(100);
/// Polls with nothing sent before a `:` comment line (30 seconds).
const IDLE_POLLS: u32 = 300;
/// The most rows one look sends.
const PAGE: usize = 32;

/// What a stream serves, and from where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Feed {
    /// The admin chain's rows past `after` its read's filters (`query`) admit.
    Audit { query: String, after: u64 },
    /// The sealed records from position `from` on.
    Records { from: u64 },
    /// Not a stream: one `GET /audit/range` page, read asynchronously (it may scan the journal) and answered whole
    /// (`crate::usage::range`).
    Range { query: String },
    /// Not a stream: one `GET /records?wait=N` long-poll page (`crate::usage::records_wait`).
    RecordsWait { query: String, wait_secs: u64 },
}

/// The answer to opening the stream at `route` (below the mount), when it is one: the stream, or the refusal of a
/// `Last-Event-ID` that names no position.
pub(crate) fn open(node: &Node, route: &str, query: &str, resume: Option<&str>) -> Option<Answer> {
    let malformed = || Answer::refuse(400, "malformed_cursor", "invalid pagination cursor");
    let feed = match route {
        "/audit/stream" => match resume.map(busbar_engine::audit::audit_position) {
            Some(None) => return Some(malformed()),
            after => Feed::Audit {
                query: query.to_owned(),
                after: after.flatten().unwrap_or(0),
            },
        },
        "/records/stream" => {
            let cur = resume.or_else(|| crate::query_param(query, "cursor"));
            let from = match cur.map(|c| node.ledger().record_position(c)).transpose() {
                Ok(n) => n.unwrap_or(1),
                Err(("cursor_mismatch", _)) if resume.is_some() => 1,
                Err((r, m)) => return Some(Answer::bad(r, m)),
            };
            Feed::Records { from }
        }
        _ => return None,
    };
    Some(Answer::streamed(feed))
}

/// Serves `feed` to `out` until the caller goes away or the node drains; `id` is the answer's request id.
pub(crate) async fn serve<R: Respond>(node: &Node, feed: Feed, id: &str, out: &mut R) {
    // The head is framed (and its buffer dropped) before the first await.
    let opened = {
        let mut head = Reply::new();
        let status = U32Rec { value: 200, _r: 0 };
        let headed = head
            .put_pod(g::H_STATUS, &status)
            .and_then(|()| head.put_pair(g::PAIR, "content-type", b"text/event-stream"))
            .and_then(|()| head.put_pair(g::PAIR, "cache-control", b"no-cache"))
            .and_then(|()| head.put_pair(g::PAIR, "x-request-id", id.as_bytes()));
        headed.is_ok() && out.emit(t::E_HEAD, 0, &[head.as_bytes()]).is_ok()
    };
    if !opened {
        out.cut();
        return;
    }
    let (mut feed, mut idle) = (feed, 0u32);
    loop {
        if node.probe("GET", "/readyz") != Some((200, "ok")) {
            let close = "event: close\ndata: {\"reason\":\"draining\"}\n\n";
            let _ = out.emit(t::E_BODY | t::E_END, 0, &[close.as_bytes(), &[]]);
            let _ = out.flush().await;
            return;
        }
        let (name, rows) = match &mut feed {
            Feed::Audit { query, after } => {
                let rows = node.ledger().audit_from(query, *after, PAGE);
                if let Some((at, _, _)) = rows.last() {
                    *after = *at;
                }
                ("audit", rows)
            }
            Feed::Records { from } => {
                let rows = node.ledger().records_from(*from, PAGE);
                if let Some((at, _, _)) = rows.last() {
                    *from = *at;
                }
                ("record", rows)
            }
            // Answered whole before any stream opens (`crate::usage::range`, `crate::usage::records_wait`).
            Feed::Range { .. } | Feed::RecordsWait { .. } => return,
        };
        let mut text = String::new();
        for (_, event, data) in &rows {
            let _ = write!(text, "id: {event}\nevent: {name}\ndata: {data}\n\n");
        }
        if text.is_empty() {
            idle += 1;
            if idle >= IDLE_POLLS {
                text.push_str(":\n\n");
            }
        }
        if !text.is_empty() {
            idle = 0;
            let sent = out.emit(t::E_BODY, 0, &[text.as_bytes()]);
            if sent.is_err() || out.flush().await.is_err() {
                return;
            }
        }
        if rows.is_empty() {
            carriers::sleep(POLL).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_stream_checks_the_node_before_opening() {
        let node = Node::default();
        let route = "/records/stream";
        let id = "rc1.0000000000000001.1";
        let answer = open(&node, route, &format!("cursor={id}"), None).expect("stream route");
        assert_eq!(answer.status, 400);
        assert_eq!(
            answer.refusal.as_ref().map(|r| r.0),
            Some("cursor_mismatch")
        );
        assert!(answer.stream.is_none());
        let reconnect = open(&node, route, "", Some(id)).expect("stream route");
        assert!(reconnect.stream.is_some());
    }
}
