// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The ports' published declaration bounds, at their boundaries.

use busbar_plugin_sdk::records::metric::MX_COUNTER;
use busbar_plugin_sdk::records::{endpoint_purpose, tag, RecErr};
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::codec::endpoint_paths::{
    decode_endpoint_paths, ENDPOINT_PATH_BYTES_MAX, ENDPOINT_PATH_TOKENS_MAX,
};
use busbar_ports::metric::{DeclareError, MetricDecl, Recorder};

/// One D_ENDPOINT_PATH item body: the purpose, a zero `_r`, then the pointer.
fn body(pointer: &str) -> Vec<u8> {
    let mut body = endpoint_purpose::FETCH.to_ne_bytes().to_vec();
    body.extend_from_slice(&0u32.to_ne_bytes());
    body.extend_from_slice(pointer.as_bytes());
    body
}

fn decoded(pointer: &str) -> Result<usize, RecErr> {
    let body = body(pointer);
    decode_endpoint_paths([(tag::D_ENDPOINT_PATH, body.as_slice())]).map(|paths| paths.len())
}

/// LIM-ENDPOINT_PATH_TOKENS_MAX: a declared endpoint pointer of 8 tokens is admitted, 9 is refused.
#[test]
fn endpoint_path_tokens_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(ENDPOINT_PATH_TOKENS_MAX, 8);
    assert_eq!(decoded("/a/b/c/d/e/f/g/h").ok(), Some(1));
    assert!(matches!(decoded("/a/b/c/d/e/f/g/h/i"), Err(RecErr::Size)));
}

/// LIM-ENDPOINT_PATH_BYTES_MAX: a declared endpoint pointer of 256 bytes is admitted, 257 is refused.
#[test]
fn endpoint_path_bytes_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(ENDPOINT_PATH_BYTES_MAX, 256);
    let pointer = |len: usize| format!("/{}", "a".repeat(len - 1));
    assert_eq!(pointer(256).len(), 256);
    assert_eq!(decoded(&pointer(256)).ok(), Some(1));
    assert!(matches!(decoded(&pointer(257)), Err(RecErr::Size)));
}

/// LIM-MAX_LABEL_KEYS: a metric declaring 8 label keys is admitted, 9 is refused as a label-count error.
#[test]
fn max_label_keys_admits_n_and_refuses_n_plus_one() {
    const KEYS: [&str; 9] = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    let declare = |count: usize| {
        let recorder = Recorder::new(|_, _, _| {});
        let metric = MetricDecl {
            id: 1,
            kind: MX_COUNTER,
            name: "reads",
            label_keys: &KEYS[..count],
        };
        recorder
            .declare(KindCode::Hook, "limits", &[metric])
            .map(|_| ())
    };
    assert_eq!(declare(8), Ok(()));
    assert_eq!(declare(9), Err(DeclareError::LabelCount));
}
