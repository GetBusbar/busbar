// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-EXPORT-STREAMS (ABI-MIN3-INTERFACE §14): Export streams (round 28). (a)'s one-definition source check is
//! W1-X1's job.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use busbar_contract::export_stream::ExportStream;
use busbar_plugin_loader::adapters::export::decode_describe;
use busbar_plugin_sdk::kinds::export::export::{
    tag, FB_SPAN_RECORDS, M_DELIVER, RETIRED_STREAMS, STREAM_CONTENT, STREAM_COSTS, STREAM_COUNT,
    STREAM_EVENTS, STREAM_IDENTITY, STREAM_LOGS, STREAM_METRICS, STREAM_ROUTING, STREAM_TRACES,
};
use busbar_plugin_sdk::records::{Records, Reply, Writer};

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
        (STREAM_CONTENT, ExportStream::Content),
    ];
    for (id, stream) in pairs {
        assert_eq!(id, stream as u32);
        assert_eq!(ExportStream::from_id(id), Some(stream));
    }
    assert_eq!(ExportStream::ALL.len(), pairs.len());
    assert_eq!(RETIRED_STREAMS, &[7, 8]);
    for id in RETIRED_STREAMS {
        assert_eq!(ExportStream::from_id(*id), None);
    }
    assert_eq!(
        ExportStream::ALL.len() + RETIRED_STREAMS.len(),
        STREAM_COUNT as usize
    );
}

/// F10 (PM ruling): the 1.5.5 content streams 7 and 8 (`prompts`, `completions`; 1.6.0 development's
/// `request_content`, `response_content`) are deleted from the interface. Their numbers are retired in the
/// export kind and never reused: CONTENT stays 9 and STREAM_COUNT 10, no token names 7 or 8, and an image
/// that names either in D_STREAMS is DescribeInvalid, alone or beside a live id.
#[test]
fn the_retired_content_ids_are_never_declared() {
    assert_eq!((STREAM_CONTENT, STREAM_COUNT), (9, 10));
    for token in [
        "request_content",
        "response_content",
        "prompts",
        "completions",
    ] {
        assert_eq!(ExportStream::from_token(token), None, "{token}");
    }
    assert!(ExportStream::ALL
        .iter()
        .all(|stream| !matches!(*stream as u8, 7 | 8)));
    let run = |w: &Reply| decode_describe(Records::new(w.as_bytes()), M_DELIVER, 0);
    for bad in [
        describe(&[&[7]]),
        describe(&[&[8]]),
        describe(&[&[7, 8]]),
        describe(&[&[1, 7]]),
        describe(&[&[6, 8, 9]]),
        describe(&[&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]]),
    ] {
        assert!(run(&bad).is_err(), "a retired stream id decodes");
    }
    let live = run(&describe(&[&[0, 1, 2, 3, 4, 5, 6, 9]]))
        .unwrap()
        .streams;
    assert_eq!(live, 0b10_0111_1111);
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
