// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-account slot token's room ([`TOKEN_ROOM`]) at its published value.

use super::*;

#[test]
fn token_room_admits_n_and_refuses_n_plus_one() {
    assert_eq!(TOKEN_ROOM, 128);
    // `<fingerprint>/<slot>`: a 126-byte fingerprint, `/` and a one-digit slot spell 128 bytes.
    let fits = "f".repeat(126);
    let token = Token::new(&fits, 7).expect("a 128-byte token is spelled");
    assert_eq!(token.as_str().len(), 128);
    assert_eq!(token.as_str(), format!("{fits}/7"));
    let over = "f".repeat(127);
    assert_eq!(
        Token::new(&over, 7).err(),
        Some(StoreUnavailable),
        "a 129-byte token is refused as the store failing (fail closed), never truncated"
    );
}
