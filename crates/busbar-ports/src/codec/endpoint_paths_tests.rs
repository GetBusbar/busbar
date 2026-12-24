// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `D_ENDPOINT_PATH` admission against the module's own `D_TRUST_PATH` positions.

use super::*;

fn endpoint(pointer: &str) -> (u16, Vec<u8>) {
    let head = [endpoint_purpose::FETCH.to_le_bytes(), 0u32.to_le_bytes()].concat();
    (
        generic::D_ENDPOINT_PATH,
        [head.as_slice(), pointer.as_bytes()].concat(),
    )
}

fn decoded(items: &[(u16, Vec<u8>)]) -> Result<usize, RecErr> {
    decode_endpoint_paths(items.iter().map(|(tag, body)| (*tag, body.as_slice())))
        .map(|paths| paths.len())
}

#[test]
fn an_endpoint_path_at_above_or_under_a_trust_path_is_refused() {
    for (trust, path) in [
        ("/tls", "/tls"),
        ("/tls", "/tls/url"),
        ("/tls/ca", "/tls"),
        ("/peers/*/tls", "/peers/a/tls/url"),
    ] {
        let trust_item = (generic::D_TRUST_PATH, trust.as_bytes().to_vec());
        assert!(
            matches!(decoded(&[trust_item, endpoint(path)]), Err(RecErr::Size)),
            "trust {trust}, endpoint {path}"
        );
    }
    let trust_item = (generic::D_TRUST_PATH, b"/tls/ca".to_vec());
    assert!(matches!(
        decoded(&[trust_item, endpoint("/url"), endpoint("/tls/url")]),
        Ok(2)
    ));
}

#[test]
fn a_malformed_trust_path_is_refused_even_with_no_endpoint_path() {
    let trust = |body: &[u8]| (generic::D_TRUST_PATH, body.to_vec());
    assert!(matches!(decoded(&[trust(b"/\xff")]), Err(RecErr::Utf8)));
    assert!(matches!(decoded(&[trust(b"tls")]), Err(RecErr::Size)));
    assert!(matches!(decoded(&[trust(b"/tls~2")]), Err(RecErr::Size)));
}
