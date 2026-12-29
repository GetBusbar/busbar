// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The DTLS 1.3 record number mask (RFC 9147 section 4.2.3): the ChaCha20 one of RFC 9001 section
//! 5.4.4, and never a made-up one. A mask of zeros sends the sequence number in the clear.

use busbar_crypto::dtls::dtls_provider;

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn the_chacha20_mask_is_rfc_9001_appendix_a5s() {
    let provider = dtls_provider().expect("the software backend provides DTLS");
    let [suite] = provider.dtls13_cipher_suites else {
        panic!("the backend offers one DTLS 1.3 suite");
    };
    let key: [u8; 32] = bytes("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
    let sample: [u8; 16] = bytes("5e5cd55c41f69080575d7999c25a5bfb");
    let mask = suite.encrypt_sn(&key, &sample);
    assert_eq!(mask[..5], bytes::<5>("aefefe7d03"));
}

#[test]
fn a_key_that_makes_no_mask_is_never_answered_with_one() {
    let provider = dtls_provider().expect("the software backend provides DTLS");
    for suite in provider.dtls13_cipher_suites {
        let short = vec![7_u8; suite.key_len() - 1];
        let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            suite.encrypt_sn(&short, &[9; 16])
        }));
        assert!(made.is_err(), "{:?} answered {made:?}", suite.suite());
    }
}
