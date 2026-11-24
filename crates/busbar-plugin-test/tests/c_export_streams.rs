// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-EXPORT-STREAMS (ABI-MIN3-INTERFACE §14): Export streams (round 28). (a)'s one-definition source check is
//! W1-X1's job.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use busbar_contract::export_stream::ExportStream;
use busbar_plugin_abi::kinds::export::export::{
    tag, FB_SPAN_RECORDS, M_DELIVER, STREAM_CONTENT, STREAM_COSTS, STREAM_COUNT, STREAM_EVENTS,
    STREAM_IDENTITY, STREAM_LOGS, STREAM_METRICS, STREAM_REQUEST_CONTENT, STREAM_RESPONSE_CONTENT,
    STREAM_ROUTING, STREAM_TRACES,
};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_plugin_loader::adapters::export::decode_describe;

#[test]
fn the_const_block_matches_export_stream() {
    let pairs = [
        (STREAM_METRICS, ExportStream::Metrics),
        (STREAM_LOGS, ExportStream::Logs),
        (STREAM_TRACES, ExportStream::Traces),
        (STREAM_COSTS, ExportStream::Costs),
        (STREAM_ROUTING, ExportStream::Rulings),
        (STREAM_EVENTS, ExportStream::Events),
        (STREAM_IDENTITY, ExportStream::Identity),
        (STREAM_REQUEST_CONTENT, ExportStream::ReservedRequest),
        (STREAM_RESPONSE_CONTENT, ExportStream::ReservedResponse),
        (STREAM_CONTENT, ExportStream::Content),
    ];
    for (id, stream) in pairs {
        assert_eq!(id, stream as u32);
        assert_eq!(ExportStream::ALL[id as usize], stream);
    }
    assert_eq!(ExportStream::ALL.len(), STREAM_COUNT as usize);
}

/// REQUEST_CONTENT (7) and RESPONSE_CONTENT (8) are reserved, never produced (the config-load refusal of a
/// subscription to either is busbar-kernel's `producerless_stream_is_a_loud_config_error`). They keep
/// their numbers and tokens, CONTENT stays 9 after them, and an image that names them in D_STREAMS
/// still decodes: they are still in the 1.6.0 interface.
#[test]
fn request_and_response_content_are_reserved_numbers() {
    assert_eq!((STREAM_REQUEST_CONTENT, STREAM_RESPONSE_CONTENT), (7, 8));
    assert_eq!((STREAM_CONTENT, STREAM_COUNT), (9, 10));
    for (id, token) in [
        (STREAM_REQUEST_CONTENT, "request_content"),
        (STREAM_RESPONSE_CONTENT, "response_content"),
    ] {
        let stream = ExportStream::ALL[id as usize];
        assert_eq!(stream.as_token(), token);
        assert_eq!(ExportStream::from_token(token), Some(stream));
    }
    let w = describe(&[&[STREAM_REQUEST_CONTENT as u8, STREAM_RESPONSE_CONTENT as u8]]);
    let streams = decode_describe(Records::new(w.as_bytes()), M_DELIVER, 0)
        .unwrap()
        .streams;
    assert_eq!(
        streams,
        (1 << STREAM_REQUEST_CONTENT) | (1 << STREAM_RESPONSE_CONTENT)
    );
}

fn describe(bodies: &[&[u8]]) -> Reply {
    let mut w = Reply::new();
    for body in bodies {
        w.put(tag::D_STREAMS, body).unwrap();
    }
    w
}

#[test]
fn bad_d_streams_bodies_are_describe_invalid() {
    let run = |w: &Reply, facts: u64| decode_describe(Records::new(w.as_bytes()), M_DELIVER, facts);
    // The good one: {LOGS, EVENTS} is a mask of exactly those two bits.
    let ok = run(&describe(&[&[1, 5]]), 0).unwrap();
    assert_eq!(ok.streams, (1 << STREAM_LOGS) | (1 << STREAM_EVENTS));
    // No D_STREAMS at all declares none.
    assert_eq!(run(&Reply::new(), 0).unwrap().streams, 0);
    // Empty, a repeated id, a descending pair, an id >= 10, 11 bytes, two D_STREAMS records.
    let eleven: Vec<u8> = (0..=10).collect();
    for bad in [
        describe(&[&[]]),
        describe(&[&[1, 1]]),
        describe(&[&[5, 1]]),
        describe(&[&[10]]),
        describe(&[&eleven]),
        describe(&[&[1], &[5]]),
    ] {
        assert!(run(&bad, 0).is_err());
    }
    // FB_SPAN_RECORDS needs STREAM_TRACES (C-SPAN-RECORDS (a)).
    assert!(run(&describe(&[&[1]]), FB_SPAN_RECORDS).is_err());
    assert!(
        run(&describe(&[&[1, 2]]), FB_SPAN_RECORDS)
            .unwrap()
            .span_records
    );
}

/// Core routes a line only to an instance that declared its stream: the declared ones reach the port tagged
/// with their stream id; an undeclared one (and an id past STREAM_COUNT) is shed, never delivered, and counted
/// nowhere as custody.
#[test]
fn stream_routing_and_refusals() {
    use crate::export_door::{next, open, send, Disk, Double};
    use busbar_contract::export_calls::Delivered as Queued;
    use std::sync::Arc;
    use std::time::Duration;

    let (port, rx) = Double::new(&[STREAM_LOGS, STREAM_EVENTS], false, None);
    let door = open("c-streams", port, Arc::new(Disk::default()));
    assert_eq!(door.streams(), &[STREAM_LOGS as u8, STREAM_EVENTS as u8]);
    for stream in [STREAM_LOGS, STREAM_EVENTS] {
        send(&door, stream, "{}");
        assert_eq!(next(&rx).stream, stream);
    }
    for undeclared in [STREAM_METRICS, STREAM_TRACES, STREAM_CONTENT, STREAM_COUNT] {
        assert_eq!(
            door.deliver(undeclared as u8, b"{}".to_vec(), Box::new(())),
            Queued::Shed,
            "stream {undeclared} is not declared"
        );
    }
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    assert_eq!(door.custody_total(STREAM_METRICS, 1), 0);
}
