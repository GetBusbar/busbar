// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Known wire captures for the loopback far end's verifier. OpenSSL HMAC/SHA-256
//! and zlib CRC-32 produced these bytes independently of the plugin and verifier.

use super::{End, Stream, SIGNING};

const OPEN: &str = "0000005a00000043f8541829103a6368756e6b2d7369676e617475726506002068c2c0db138374199f9110fed027d94769e7aa1bb81afa7a6c2c2daa7772f461053a6461746508000001a1fdfa46006f70656e696e67a2bc697c";
const QUEUED: &str = "0000005900000043bff462f9103a6368756e6b2d7369676e6174757265060020ca243c01056366ff2d2e4b06305f581b1e60f47d03a392ec19dcb31be969b2bc053a6461746508000001a1fdfa4600717565756564c29807e9";
const CALLER: &str = "0000005900000043bff462f9103a6368756e6b2d7369676e6174757265060020fbc7bc9bac6c3eb3c71c69b6b96484cf785e5956138d8f2ccc40e0385570e73c053a6461746508000001a1fdfa460063616c6c6572c3862dff";
const LAST: &str = "0000005300000043f5447a58103a6368756e6b2d7369676e6174757265060020d390e08c7d7cb610bddbac498a12568ade0ef1a27b606ea2f830f84668a4aeb1053a6461746508000001a1fdfa46008cc7fe12";
const PAYLOADS: &[&[u8]] = &[b"opening", b"queued", b"caller"];

fn head() -> http::request::Parts {
    http::Request::post("https://localhost/stream")
        .header("x-amz-date", "20261121T120000Z")
        .header("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-EVENTS")
        .header(
            "authorization",
            concat!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261121/us-east-1/fixture/aws4_request, ",
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date, ",
                "Signature=e0037e4ba38c987be3c81083656b237335c8cd6ff81e9f6f55a0e498c358c523"
            ),
        )
        .body(())
        .unwrap()
        .into_parts()
        .0
}

fn wire(frames: &[&str]) -> Vec<u8> {
    hex::decode(frames.concat()).unwrap()
}

#[test]
fn an_orderly_end_and_a_cut_have_distinct_authenticated_bodies() {
    let stream = Stream::from_head(&head(), SIGNING).unwrap();
    let ended = wire(&[OPEN, QUEUED, CALLER, LAST]);
    let cut = wire(&[OPEN, QUEUED, CALLER]);
    assert!(stream.verify(&ended, PAYLOADS, End::Orderly).is_ok());
    assert!(stream.verify(&cut, PAYLOADS, End::Cut).is_ok());
    assert!(stream.verify(&ended, PAYLOADS, End::Cut).is_err());
    assert!(stream.verify(&cut, PAYLOADS, End::Orderly).is_err());
    assert!(stream
        .verify(&ended[..ended.len() - 1], PAYLOADS, End::Orderly)
        .is_err());
}

#[test]
fn both_crcs_and_the_chain_from_the_received_request_are_checked() {
    let stream = Stream::from_head(&head(), SIGNING).unwrap();
    // Keep the outer CRC valid so that only the prelude check catches this mutation.
    let mut opening = wire(&[OPEN]);
    opening[8] ^= 1;
    let crc_at = opening.len() - 4;
    let crc = crate::e2e_support::xdialect::crc32(&opening[..crc_at]);
    opening[crc_at..].copy_from_slice(&crc.to_be_bytes());
    assert_eq!(
        stream.verify(&opening, &[b"opening"], End::Cut),
        Err("prelude CRC")
    );

    let mut last = wire(&[OPEN, QUEUED, CALLER, LAST]);
    *last.last_mut().unwrap() ^= 1;
    assert_eq!(
        stream.verify(&last, PAYLOADS, End::Orderly),
        Err("message CRC")
    );

    // Alter only the signed empty terminator and give it a valid message CRC.
    let mut bad_last = wire(&[LAST]);
    let signature_at = 12 + b"\x10:chunk-signature\x06\x00\x20".len();
    bad_last[signature_at] ^= 1;
    let crc_at = bad_last.len() - 4;
    let crc = crate::e2e_support::xdialect::crc32(&bad_last[..crc_at]);
    bad_last[crc_at..].copy_from_slice(&crc.to_be_bytes());
    let mut forged = wire(&[OPEN, QUEUED, CALLER]);
    forged.extend_from_slice(&bad_last);
    assert_eq!(
        stream.verify(&forged, PAYLOADS, End::Orderly),
        Err("chunk signature")
    );

    // Removing the queued frame leaves all CRCs and expected payloads intact.
    assert_eq!(
        stream.verify(
            &wire(&[OPEN, CALLER, LAST]),
            &[b"opening", b"caller"],
            End::Orderly
        ),
        Err("chunk signature")
    );

    let mut changed = head();
    changed.method = http::Method::PUT;
    assert!(Stream::from_head(&changed, SIGNING).is_err());
}
