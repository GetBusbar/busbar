// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
use busbar_plugin_sdk::records::{Records, U32Rec};

#[tokio::test]
async fn native_http_response_uses_funded_records_and_a_streaming_body_window() {
    let budget = ProcessAdmission::with_limits(2, 4 * 1024 * 1024, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let source = request.storage();
    let mut response =
        axum::response::Response::new(axum::body::Body::from(vec![9; PLAINTEXT_WINDOW + 7]));
    response
        .headers_mut()
        .append("x-order", "one".parse().unwrap());
    response
        .headers_mut()
        .append("x-order", "two".parse().unwrap());
    let mut pieces = ResponsePieces::new(response, source).unwrap();
    let head = pieces.next().await.unwrap().unwrap();
    assert_eq!(head.piece, busbar_plugin_sdk::transport::E_HEAD);
    let mut records = Records::new(head.bytes.as_slice());
    assert_eq!(
        records
            .next()
            .unwrap()
            .unwrap()
            .pod::<U32Rec>()
            .unwrap()
            .value,
        200
    );
    assert_eq!(
        records.next().unwrap().unwrap().pair().unwrap(),
        ("x-order", &b"one"[..])
    );
    assert_eq!(
        records.next().unwrap().unwrap().pair().unwrap(),
        ("x-order", &b"two"[..])
    );
    drop(head);
    assert_eq!(budget.used(), (0, 0));
    let first = pieces.next().await.unwrap().unwrap();
    assert_eq!(first.bytes.len(), PLAINTEXT_WINDOW);
    assert_eq!(budget.used().0, PLAINTEXT_WINDOW);
    drop(first);
    let last = pieces.next().await.unwrap().unwrap();
    assert_eq!(last.bytes.as_slice(), &[9; 7]);
    drop(last);
    assert!(!pieces.eof());
    assert!(pieces.next().await.unwrap().is_none());
    assert!(pieces.eof());
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn native_http_record_encoding_refuses_before_allocating_uncharged_backing() {
    let budget = ProcessAdmission::with_limits(1, 15, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let response = axum::response::Response::new(axum::body::Body::empty());
    assert!(ResponsePieces::new(response, request.storage()).is_err());
    assert_eq!(budget.used(), (0, 0));
    // Status alone needs one padded canonical 16-byte record.
    assert_eq!(
        quote_records(Some(200), &axum::http::HeaderMap::new()).unwrap(),
        16
    );
}

#[tokio::test]
async fn native_http_body_error_never_becomes_reader_eof() {
    let budget = ProcessAdmission::with_limits(1, 1024, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let failed = futures::stream::iter([Err::<Bytes, _>(std::io::Error::from(
        std::io::ErrorKind::ConnectionReset,
    ))]);
    let response = Response::new(Body::from_stream(failed));
    let mut pieces = ResponsePieces::new(response, request.storage()).unwrap();
    drop(pieces.next().await.unwrap().unwrap());
    assert!(matches!(pieces.next().await, Err(InputError::Body(_))));
    assert!(!pieces.eof());
    assert!(pieces.next().await.is_err());
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn funded_fixed_encoding_abandons_partial_records_on_error_or_unwind() {
    let budget = ProcessAdmission::with_limits(1, 1024, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    assert!(Payload::encode(&request.storage(), 32, |writer| {
        writer.put_text(tag::TEXT, "secret")?;
        Err(busbar_plugin_sdk::records::Full)
    })
    .is_err());
    assert_eq!(budget.used(), (0, 0));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = Payload::encode(&request.storage(), 32, |writer| {
            writer.put_text(tag::TEXT, "secret")?;
            std::panic::panic_any(())
        });
    }));
    assert!(caught.is_err());
    assert_eq!(budget.used(), (0, 0));
}

/// PLAINTEXT_WINDOW is 256 KiB (262144): a response body streams in parts of at most that many
/// bytes, so one of exactly 262144 bytes is a single part and one of 262145 bytes is a part of
/// 262144 followed by a part of one byte; and the encoded head records of a response are refused
/// past that size, accepted at exactly it.
#[tokio::test]
async fn plaintext_window_holds_at_its_boundary() {
    assert_eq!(PLAINTEXT_WINDOW, 262_144);
    let budget = ProcessAdmission::with_limits(2, 4 * 1024 * 1024, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let response = axum::response::Response::new(axum::body::Body::from(vec![5; 262_144]));
    let mut pieces = ResponsePieces::new(response, request.storage()).unwrap();
    let head = pieces.next().await.unwrap().unwrap();
    assert_eq!(head.piece, busbar_plugin_sdk::transport::E_HEAD);
    drop(head);
    let only = pieces.next().await.unwrap().unwrap();
    assert_eq!(
        only.bytes.len(),
        262_144,
        "a body of exactly the window is one part"
    );
    drop(only);
    assert!(pieces.next().await.unwrap().is_none());
    drop(pieces);

    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let response = axum::response::Response::new(axum::body::Body::from(vec![5; 262_145]));
    let mut pieces = ResponsePieces::new(response, request.storage()).unwrap();
    drop(pieces.next().await.unwrap().unwrap());
    let first = pieces.next().await.unwrap().unwrap();
    assert_eq!(first.bytes.len(), 262_144, "a part is at most the window");
    drop(first);
    let second = pieces.next().await.unwrap().unwrap();
    assert_eq!(
        second.bytes.len(),
        1,
        "the byte past the window is the next part"
    );
    drop(second);
    assert!(pieces.next().await.unwrap().is_none());

    // The head records: one header line grown until the records total exactly the window.
    let fields = |value: usize| {
        let mut fields = HeaderMap::new();
        fields.insert(
            "x-a",
            axum::http::HeaderValue::from_bytes(&vec![b'a'; value]).unwrap(),
        );
        fields
    };
    let mut value = 262_144;
    while quote_records(None, &fields(value)).is_err() {
        value -= 1;
    }
    assert_eq!(
        quote_records(None, &fields(value)).unwrap(),
        262_144,
        "head records totalling exactly the window are accepted"
    );
    let mut over = value + 1;
    while quote_records(None, &fields(over)).is_ok() {
        over += 1;
    }
    assert!(
        matches!(
            quote_records(None, &fields(over)),
            Err(InputError::Capacity)
        ),
        "head records past the window are refused"
    );
    assert!(over - value <= 8, "the very next record size up is refused");
}
