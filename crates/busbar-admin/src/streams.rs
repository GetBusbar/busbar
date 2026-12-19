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
    Audit {
        query: String,
        after: u64,
        limit: usize,
    },
    /// The sealed records matching `query` from position `from` on.
    Records {
        query: String,
        from: u64,
        limit: usize,
    },
    /// Not a stream: one `GET /audit/range` page, read asynchronously (it may scan the journal) and answered whole
    /// (`crate::usage::range`).
    Range { query: String },
    /// Not a stream: one `GET /records?wait=N` long-poll page (`crate::usage::records_wait`).
    RecordsWait { query: String, wait_secs: u64 },
    /// Not a stream: one `GET /audit?wait=N` long-poll page (`crate::usage::audit_wait`).
    AuditWait { query: String, wait_secs: u64 },
}

fn expired_answer(oldest: &str) -> Answer {
    Answer::refuse_details(
        410,
        "cursor_expired",
        "stream position is no longer retained",
        format!(r#"{{"oldest_available":{}}}"#, crate::quote(oldest)),
    )
}

/// The answer to opening the stream at `route` (below the mount), when it is one: the stream, or the refusal of a
/// `Last-Event-ID` or query that is malformed or expired.
pub(crate) fn open(node: &Node, route: &str, query: &str, resume: Option<&str>) -> Option<Answer> {
    let malformed = || Answer::refuse(400, "malformed_cursor", "invalid pagination cursor");
    let feed = match route {
        "/audit/stream" => {
            let asked = match resume.map(busbar_engine::audit::audit_position) {
                Some(None) => return Some(malformed()),
                Some(Some(pos)) => Some(pos),
                None => None,
            };
            let mut limit = 200usize;
            for part in query.split('&').filter(|p| !p.is_empty()) {
                let Some((k, v)) = part.split_once('=') else {
                    return Some(Answer::bad("invalid_query_value", "malformed query parameter"));
                };
                match k {
                    "limit" => {
                        limit = match v.parse::<usize>().ok().filter(|n| (1..=1000).contains(n)) {
                            Some(n) => n,
                            None => {
                                return Some(Answer::bad("invalid_query_value", "invalid `limit`"));
                            }
                        };
                    }
                    "chain" | "action" | "resource" | "severity" | "kind" | "instance" => {}
                    _ => {
                        return Some(Answer::bad(
                            "invalid_query_value",
                            format!("unknown stream query parameter `{k}`"),
                        ));
                    }
                }
            }
            let after = match node.ledger().audit_check(asked) {
                Ok(n) => n,
                Err(("cursor_expired", oldest)) => return Some(expired_answer(&oldest)),
                Err((_, msg)) => return Some(Answer::refuse(503, "store_unavailable", msg)),
            };
            Feed::Audit {
                query: query.to_owned(),
                after,
                limit,
            }
        }
        "/records/stream" => {
            let limit = match node.ledger().validate_records_query(query, false) {
                Ok(l) => l,
                Err((r, m)) => return Some(Answer::bad(r, m)),
            };
            let cur = resume.or_else(|| crate::query_param(query, "cursor"));
            let asked = match cur.map(|c| node.ledger().record_position(c)).transpose() {
                Ok(n) => n,
                Err((r, m)) => return Some(Answer::bad(r, m)),
            };
            let from = match node.ledger().records_check(asked) {
                Ok(n) => n,
                Err((_, oldest)) => return Some(expired_answer(&oldest)),
            };
            Feed::Records {
                query: query.to_owned(),
                from,
                limit,
            }
        }
        _ => return None,
    };
    Some(Answer::streamed(feed))
}

async fn close_stream<R: Respond>(out: &mut R, reason: &str, message: Option<&str>) {
    let body = match message {
        Some(m) => format!(
            "event: close\ndata: {{\"reason\":{},\"message\":{}}}\n\n",
            crate::quote(reason),
            crate::quote(m)
        ),
        None => format!("event: close\ndata: {{\"reason\":{}}}\n\n", crate::quote(reason)),
    };
    let _ = out.emit(t::E_BODY | t::E_END, 0, &[body.as_bytes(), &[]]);
    let _ = out.flush().await;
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
        if node.is_stopping() {
            close_stream(out, "draining", Some("node is shutting down")).await;
            return;
        }
        let (name, rows) = match &mut feed {
            Feed::Audit {
                query,
                after,
                limit,
            } => {
                let batch = PAGE.min(*limit);
                match node.ledger().audit_from(query, *after, batch) {
                    Ok(rows) => {
                        if let Some((at, _, _)) = rows.last() {
                            *after = *at;
                        }
                        ("audit", rows)
                    }
                    Err(("cursor_expired", oldest)) => {
                        let msg = format!("position no longer retained (oldest: {oldest})");
                        close_stream(out, "cursor_expired", Some(&msg)).await;
                        return;
                    }
                    Err((_, msg)) => {
                        close_stream(out, "unavailable", Some(&msg)).await;
                        return;
                    }
                }
            }
            Feed::Records { query, from, limit } => {
                let batch = PAGE.min(*limit);
                match node.ledger().records_from(query, *from, batch) {
                    Ok(rows) => {
                        if let Some((at, _, _)) = rows.last() {
                            *from = *at;
                        }
                        ("record", rows)
                    }
                    Err(("cursor_expired", oldest)) => {
                        let msg = format!("position no longer retained (oldest: {oldest})");
                        close_stream(out, "cursor_expired", Some(&msg)).await;
                        return;
                    }
                    Err((_, msg)) => {
                        close_stream(out, "unavailable", Some(&msg)).await;
                        return;
                    }
                }
            }
            // Answered whole before any stream opens (`crate::usage::range`, `records_wait`, `audit_wait`).
            Feed::Range { .. } | Feed::RecordsWait { .. } | Feed::AuditWait { .. } => return,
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
        assert_eq!(reconnect.status, 400);
        assert_eq!(
            reconnect.refusal.as_ref().map(|r| r.0),
            Some("cursor_mismatch")
        );
        assert!(reconnect.stream.is_none());
    }

    #[test]
    fn records_stream_applies_filters_and_checks_retained_history() {
        use busbar_engine::audit::{End, Unit};
        let node = Node::default();
        for i in 1..=2_050 {
            node.ledger().seal(Unit {
                instance: "llm".into(),
                provider: Some(if i % 2 == 0 { "openai" } else { "anthropic" }.into()),
                arrived_ms: i,
                request_id: i,
                end: End::Completed,
                ..Unit::default()
            });
        }
        let open_res = open(&node, "/records/stream", "provider=openai", None).expect("open");
        let feed = open_res.stream.expect("stream feed");
        #[derive(Default)]
        struct Cap {
            chunks: Vec<String>,
        }
        impl Respond for Cap {
            fn emit(&mut self, _: u32, _: u32, parts: &[&[u8]]) -> Result<(), String> {
                if !self.chunks.is_empty() {
                    for p in parts {
                        self.chunks.push(String::from_utf8_lossy(p).into_owned());
                    }
                    return Err("stop".into());
                }
                self.chunks.push(String::new());
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
        }
        let rt = busbar_host::rt::current_thread().expect("rt");
        let mut cap = Cap::default();
        rt.block_on(serve(&node, *feed, "r_1", &mut cap));
        let sent = cap.chunks.concat();
        assert!(sent.contains(r#""provider":"openai""#), "{sent}");
        assert!(!sent.contains(r#""provider":"anthropic""#), "{sent}");

        let sample = node.ledger().records("limit=1").expect("sample");
        let cur = sample
            .split(r#""next_cursor":""#)
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("next_cursor");
        let node_prefix = cur.rsplit_once('.').expect("node prefix").0;
        let expired = open(&node, "/records/stream", "", Some(&format!("{node_prefix}.1")))
            .expect("expired check");
        assert_eq!(expired.status, 410, "{expired:?}");
    }

    #[test]
    fn streams_close_with_draining_only_when_node_is_stopping() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let node = Node::default();
        assert!(!node.is_stopping());
        node.stop();
        assert!(node.is_stopping());
        #[derive(Default)]
        struct DrainCap {
            seen: Vec<String>,
        }
        impl Respond for DrainCap {
            fn emit(&mut self, _: u32, _: u32, parts: &[&[u8]]) -> Result<(), String> {
                for p in parts {
                    self.seen.push(String::from_utf8_lossy(p).into_owned());
                }
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
        }
        let open_res = open(&node, "/audit/stream", "", None).expect("open");
        let feed = open_res.stream.expect("feed");
        let mut cap = DrainCap::default();
        rt.block_on(serve(&node, *feed, "r_stop", &mut cap));
        let out = cap.seen.concat();
        assert!(out.contains(r#""reason":"draining""#), "{out}");
    }
}
