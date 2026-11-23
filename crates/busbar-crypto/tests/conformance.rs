// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CRYPTO-SEAM §6 T2: the conformance suite against whichever backend is linked.

use busbar_contract::crypto::conformance as c;

#[test]
fn backend_identity_and_self_test() {
    c::backend_const();
}

#[test]
fn hashes_and_audit_link() {
    c::hash();
}

#[test]
fn hmac_known_answers() {
    c::hmac();
}

#[test]
fn hmac_over_parts_is_the_mac_of_the_concatenation_at_every_cut() {
    c::hmac_parts();
}

#[test]
fn kdf_known_answers() {
    c::kdf();
}

#[test]
fn random_draws_differ() {
    c::rng();
}

#[test]
fn aead_and_aes_block_known_answers() {
    c::aead();
}

#[test]
fn signature_known_answers_and_signer_seam() {
    c::signatures();
}

#[test]
fn legacy_known_answers() {
    c::legacy_algs();
}

#[test]
fn host_alg_table_known_answers() {
    c::host_algs();
}

#[test]
fn tls_handshake_through_the_facade() {
    c::tls_handshake();
}

#[test]
fn software_backend_provides_everything() {
    assert_eq!(busbar_contract::crypto::BACKEND, "software");
    // The software backend admits external-crypto plugins (`supports` answers from the const).
    assert!(busbar_contract::crypto::supports("EXTERNAL_PLUGINS"));
    for name in busbar_contract::crypto::alg::ALL {
        assert!(busbar_contract::crypto::supports(name), "{name}");
    }
    assert_eq!(
        busbar_contract::crypto::link::RECIPE,
        "busbar.audit.link.v1"
    );
}

/// PBKDF2-HMAC-SHA512 through the facade: the published vectors, the long-input and 1,000-iteration
/// ones, the prefix property and the 1..=64 output bound. The software backend answers every vector,
/// including the three outside SP 800-132 (site 9 is never refused here).
#[test]
fn pbkdf2_sha512_known_answers() {
    c::pbkdf2_sha512_known_answers();
    assert!(
        !c::refusals().contains(&9),
        "the software backend answers PBKDF2-HMAC-SHA512 outside SP 800-132"
    );
}

/// O5LOGON's shapes through the facade on the software backend: the session-key derivation (a
/// 128-byte hex password, a 16-byte salt, 3 iterations, 32 bytes) and the password key (4096
/// iterations, 64 bytes) answer; the 32-byte output is the 64-byte block's prefix.
#[test]
fn pbkdf2_sha512_o5logon_shapes() {
    use busbar_contract::crypto::pbkdf2_hmac_sha512;
    let mut combo = [0_u8; 32];
    pbkdf2_hmac_sha512(&[0x41; 128], &[0; 16], 3, &mut combo).expect("3 iterations");
    let mut block = [0_u8; 64];
    pbkdf2_hmac_sha512(&[0x41; 128], &[0; 16], 3, &mut block).expect("one block");
    assert_eq!(combo[..], block[..32]);
    assert_ne!(combo, [0_u8; 32]);
    pbkdf2_hmac_sha512(b"password", &[0; 16], 4096, &mut block).expect("4096 iterations");
}

/// AES-256-CBC, NIST SP 800-38A F.2.5 and F.2.6, both directions.
#[test]
fn aes_cbc_sp800_38a_known_answers() {
    c::aes_cbc_sp800_38a_known_answers();
}

/// AES-CBC refuses empty and misaligned input, every key that is not 32 bytes and a mismatched
/// output, as `Invalid`.
#[test]
fn aes_cbc_refusals() {
    c::aes_cbc_refusals();
}
