// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Live `text/event-stream` feeds for `GET /audit/stream` and `GET /records/stream`.
//!
//! Emits compact JSON rows oldest-first from `Last-Event-ID`, sends a `:` keepalive after 30s idle,
//! and closes with a `close` event when the node drains.

use std::fmt::Write as _;
use std::time::Duration;

use busbar_engine::audit::RecordErr;
use busbar_engine::{impl_one, Node};
use busbar_host::carriers::{self, Respond};
use busbar_plugin_sdk::records::{tag as g, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport as t;

use crate::Answer;

const POLL: Duration = Duration::from_millis(100);
/// Idle polls before writing a `:` keepalive comment (30s at 100ms poll interval).
const IDLE_POLLS: u32 = 300;
/// Slow-reader flush deadline before disconnecting.
const SLOW_READER_DUE: Duration = Duration::from_secs(30);
const PAGE: usize = 32;
/// How long a stream serves before its caller's authority is judged again.
const STANDING_DUE: Duration = Duration::from_secs(2);

/// Whether a stream's caller still holds the read it opened, else the closing reason and message.
pub(crate) type Stands<'a> = dyn Fn() -> Result<(), (&'static str, &'static str)> + 'a;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Feed {
    Audit {
        query: String,
        after: u64,
        limit: usize,
    },
    Records {
        query: String,
        from: u64,
        limit: usize,
    },
}

impl_one! {
    fn expired_answer(oldest: &str) -> Answer { Answer::refuse_details(410, "cursor_expired", "stream position is no longer retained", format!(r#"{{"oldest_available":{}}}"#, crate::quote(oldest))) }
pub(crate) async fn open(node: &Node, route: &str, query: &str, resume_raw: Option<&[u8]>) -> Option<Answer> {
    if !matches!(route, "/audit/stream" | "/records/stream") { return None; }
    let resume = match resume_raw {
        Some(b) => match std::str::from_utf8(b) {
            Ok(s) => Some(s),
            Err(_) => return Some(Answer::bad("malformed_cursor", "Last-Event-ID must be valid UTF-8")),
        },
        None => None,
    };
    let feed = match route {
        "/audit/stream" => {
            let (limit, chain) = match node.ledger().validate_audit_stream_query(query) { Ok(v) => v, Err((r, m)) => return Some(Answer::bad(r, m)) };
            let after = match node.ledger().audit_stream_open_async(chain.as_deref(), resume).await {
                Ok(n) => n,
                Err(("cursor_key_unshared", msg)) => return Some(Answer::conflict("cursor_key_unshared", msg)),
                Err(("cursor_expired", oldest)) => return Some(expired_answer(&oldest)),
                Err((code @ ("malformed_cursor" | "cursor_mismatch"), msg)) => return Some(Answer::bad(code, msg)),
                Err((_, msg)) => return Some(Answer::refuse(503, "store_unavailable", msg)),
            };
            Feed::Audit { query: query.to_owned(), after, limit }
        }
        "/records/stream" => {
            let (limit, q_cur, from_ms) = match node.ledger().validate_records_stream_query(query) { Ok(v) => v, Err(e) => return Some(crate::usage::record_err_answer(e)) };
            let asked = match resume.map(|r| node.ledger().record_position_checked(r)).transpose() { Ok(Some(pos)) => Some(pos), Ok(None) => q_cur, Err(e) => return Some(crate::usage::record_err_answer(e)) };
            let from = match node.ledger().records_stream_start(asked, from_ms) { Ok(n) => n, Err(e) => return Some(crate::usage::record_err_answer(e)) };
            Feed::Records { query: query.to_owned(), from, limit }
        }
        _ => return None,
    };
    Some(Answer::streamed(feed))
}

async fn close_stream<R: Respond>(out: &mut R, reason: &str, message: Option<&str>) {
    let body = match message {
        Some(m) => format!("event: close\ndata: {{\"reason\":{},\"message\":{}}}\n\n", crate::quote(reason), crate::quote(m)),
        None => format!("event: close\ndata: {{\"reason\":{}}}\n\n", crate::quote(reason)),
    };
    let _ = out.emit(t::E_BODY | t::E_END, 0, &[body.as_bytes(), &[]]);
    let _ = carriers::within(Duration::from_secs(5), out.flush()).await;
}

/// Streams `feed` to `out` until the client disconnects, its credential stops standing or the node drains.
pub(crate) async fn serve<R: Respond>(node: &Node, feed: Feed, id: &str, stands: &Stands<'_>, out: &mut R) {
    let opened = {
        let mut head = Reply::new();
        let status = U32Rec { value: 200, _r: 0 };
        head.put_pod(g::H_STATUS, &status)
            .and_then(|()| head.put_pair(g::PAIR, "content-type", b"text/event-stream"))
            .and_then(|()| head.put_pair(g::PAIR, "cache-control", b"no-store"))
            .and_then(|()| head.put_pair(g::PAIR, "x-request-id", id.as_bytes()))
            .is_ok()
            && out.emit(t::E_HEAD, 0, &[head.as_bytes()]).is_ok()
    };
    if !opened { out.cut(); return; }
    // Flush SSE response headers immediately so idle TLS streams do not wait 30s for the first keepalive.
    if !matches!(carriers::within(Duration::from_secs(5), out.flush()).await, Some(Ok(()))) { out.cut(); return; }
    let (mut feed, mut idle) = (feed, 0u32);
    let mut judged = std::time::Instant::now();
    loop {
        if node.is_stopping() { close_stream(out, "draining", Some("node is shutting down")).await; return; }
        if judged.elapsed() >= STANDING_DUE {
            if let Err((reason, message)) = stands() { close_stream(out, reason, Some(message)).await; return; }
            judged = std::time::Instant::now();
        }
        let (name, res, cur) = match &mut feed {
            Feed::Audit { query, after, limit } => ("audit", node.ledger().audit_from_scanned_async(query, *after, PAGE.min(*limit)).await, after),
            Feed::Records { query, from, limit } => ("record", node.ledger().records_from_scanned(query, *from, PAGE.min(*limit)).map_err(RecordErr::into_pair), from),
        };
        let rows = match res {
            Ok((last_scanned, rows)) => { *cur = last_scanned; rows }
            Err(("cursor_expired", oldest)) => { let msg = format!("position no longer retained (oldest: {oldest})"); close_stream(out, "cursor_expired", Some(&msg)).await; return; }
            Err((_, msg)) => { close_stream(out, "unavailable", Some(&msg)).await; return; }
        };
        let mut text = String::new();
        for (_, event, data) in &rows { let _ = write!(text, "id: {event}\nevent: {name}\ndata: {data}\n\n"); }
        if text.is_empty() { idle += 1; if idle >= IDLE_POLLS { text.push_str(":\n\n"); } }
        if !text.is_empty() {
            idle = 0;
            if out.emit(t::E_BODY, 0, &[text.as_bytes()]).is_err() { return; }
            match carriers::within(SLOW_READER_DUE, out.flush()).await {
                Some(Ok(())) => {}
                Some(Err(_)) => return,
                None => {
                    close_stream(out, "slow_reader", Some("reader did not consume queued stream events within 30s")).await;
                    out.cut();
                    return;
                }
            }
        }
        if rows.is_empty() {
            carriers::sleep(POLL).await;
        }
    }
}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_sync(node: &Node, route: &str, query: &str, resume: Option<&[u8]>) -> Option<Answer> {
        let rt = busbar_host::rt::current_thread().expect("rt");
        rt.block_on(open(node, route, query, resume))
    }

    #[test]
    fn records_stream_checks_the_node_before_opening() {
        let node = Node::default();
        let route = "/records/stream";
        let id = "rc1.0000000000000001.1";
        let answer = open_sync(&node, route, &format!("cursor={id}"), None).expect("stream route");
        assert_eq!(answer.status, 400);
        assert_eq!(
            answer.refusal.as_ref().map(|r| r.0),
            Some("cursor_mismatch")
        );
        assert!(answer.stream.is_none());
        let reconnect = open_sync(&node, route, "", Some(id.as_bytes())).expect("stream route");
        assert_eq!(reconnect.status, 400);
        assert_eq!(
            reconnect.refusal.as_ref().map(|r| r.0),
            Some("cursor_mismatch")
        );
        assert!(reconnect.stream.is_none());
        // Non-UTF-8 Last-Event-ID must be rejected as 400 malformed_cursor, never ignored.
        for r in ["/audit/stream", "/records/stream"] {
            let bad_utf8 = open_sync(&node, r, "", Some(&[0xff, 0xfe])).expect("stream route");
            assert_eq!(bad_utf8.status, 400, "route {r}");
            assert_eq!(
                bad_utf8.refusal.as_ref().map(|x| x.0),
                Some("malformed_cursor")
            );
            assert!(bad_utf8.stream.is_none());
        }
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
        let open_res = open_sync(&node, "/records/stream", "provider=openai", None).expect("open");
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
        rt.block_on(serve(&node, *feed, "r_1", &|| Ok(()), &mut cap));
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
        let expired = open_sync(
            &node,
            "/records/stream",
            "",
            Some(format!("{node_prefix}.1").as_bytes()),
        )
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
        let open_res = open_sync(&node, "/audit/stream", "", None).expect("open");
        let feed = open_res.stream.expect("feed");
        let mut cap = DrainCap::default();
        rt.block_on(serve(&node, *feed, "r_stop", &|| Ok(()), &mut cap));
        let out = cap.seen.concat();
        assert!(out.contains(r#""reason":"draining""#), "{out}");
    }
}
