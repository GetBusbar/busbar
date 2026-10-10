// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-session DTLS certificate (`dtls_self_signed`) keeps the shape rcgen's default
//! parameters gave it, whatever writes its DER (DEPENDENCY HEALTH, 7 Dec 2026: the backend writes it
//! on `der` and signs on AWS-LC, no rcgen). Read back with x509-cert under its RFC 5280 profile (it
//! refuses a serial over 20 bytes and a validity time in the wrong encoding):
//! - X.509 v3, ecdsa-with-SHA256 (parameters absent) inside and outside the TBS;
//! - serial: the first 20 bytes of SHA-256 of the subject's P-256 point, top bit clear;
//! - issuer = subject = one RDN, CN UTF8String "rcgen self signed cert";
//! - valid from 1975-01-01 00:00:00Z (UTCTime) to 4096-01-01 00:00:00Z (GeneralizedTime);
//! - key: id-ecPublicKey on prime256v1, an uncompressed 65-byte point; no unique ids, no extensions;
//! - the signature verifies over the TBS under that key, and the DER is canonical (re-encodes to
//!   the same bytes), so its SHA-256 fingerprint is the one a peer computes;
//! - each call is a fresh key: two certificates differ, and so do their fingerprints;
//! - as the oracle (`testing::cert`): its default-parameter certificate over the
//!   same P-256 point, issued under the same name, has a TBS byte-identical to ours.

use busbar_crypto::dtls::dtls_self_signed;
use busbar_crypto::testing::cert;
use x509_cert::der::{Decode, Encode};
use x509_cert::{Certificate, Version};

/// ecdsa-with-SHA256, DER.
const ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// The issuer and subject: SEQUENCE { SET { SEQUENCE { id-at-commonName, UTF8String } } }.
fn name() -> Vec<u8> {
    let cn = b"rcgen self signed cert";
    let mut out = vec![
        0x30, 0x21, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    ];
    out.push(u8::try_from(cn.len()).expect("short name"));
    out.extend_from_slice(cn);
    out
}

/// SEQUENCE { UTCTime 750101000000Z, GeneralizedTime 40960101000000Z }.
fn validity() -> Vec<u8> {
    let mut out = vec![0x30, 0x20, 0x17, 0x0d];
    out.extend_from_slice(b"750101000000Z");
    out.extend_from_slice(&[0x18, 0x0f]);
    out.extend_from_slice(b"40960101000000Z");
    out
}

/// SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING (0 unused) 04 || x || y }.
const SPKI_HEAD: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[test]
fn dtls_certificate_keeps_its_shape() {
    let cert = dtls_self_signed().expect("a DTLS certificate");
    let der = cert.der();
    let parsed = Certificate::from_der(der).expect("an RFC 5280 certificate");
    assert_eq!(
        parsed.to_der().expect("re-encode"),
        der,
        "canonical DER, byte for byte"
    );
    let tbs = parsed.tbs_certificate();
    assert_eq!(tbs.version(), Version::V3);

    for alg in [tbs.signature(), parsed.signature_algorithm()] {
        assert_eq!(
            alg.to_der().expect("alg"),
            [&[0x30, 0x0a][..], ECDSA_WITH_SHA256].concat()
        );
        assert!(
            alg.parameters.is_none(),
            "ecdsa-with-SHA256 takes no parameters"
        );
    }

    assert_eq!(tbs.issuer().to_der().expect("issuer"), name());
    assert_eq!(tbs.subject().to_der().expect("subject"), name());
    assert_eq!(tbs.validity().to_der().expect("validity"), validity());
    assert!(tbs.issuer_unique_id().is_none() && tbs.subject_unique_id().is_none());
    assert!(
        tbs.extensions().is_none(),
        "no extensions (no SAN, no basicConstraints)"
    );

    let spki = tbs.subject_public_key_info().to_der().expect("spki");
    assert_eq!(&spki[..SPKI_HEAD.len()], SPKI_HEAD, "a P-256 key");
    let point = &spki[SPKI_HEAD.len()..];
    assert_eq!(point.len(), 65);
    assert_eq!(point[0], 0x04, "uncompressed");

    let mut serial = busbar_crypto::sha256(point)[..20].to_vec();
    serial[0] &= 0x7f;
    // As unsigned integers: DER drops leading zero bytes and adds one before a set top bit.
    let magnitude = |b: &[u8]| {
        b.iter()
            .skip_while(|x| **x == 0)
            .copied()
            .collect::<Vec<u8>>()
    };
    assert_eq!(
        magnitude(tbs.serial_number().as_bytes()),
        magnitude(&serial)
    );

    let tbs_der = tbs.to_der().expect("tbs");
    // SEQUENCE header, then [0] EXPLICIT INTEGER 2 (v3).
    let body = if tbs_der[1] < 0x80 {
        2
    } else {
        2 + usize::from(tbs_der[1] & 0x7f)
    };
    assert_eq!(&tbs_der[body..body + 5], &[0xa0, 0x03, 0x02, 0x01, 0x02]);
    assert_eq!(parsed.signature().unused_bits(), 0);
    busbar_crypto::ecdsa_p256::verify_asn1(point, &tbs_der, parsed.signature().raw_bytes())
        .expect("self-signed under its own key");
}

#[test]
fn each_dtls_certificate_is_a_fresh_key() {
    let one = dtls_self_signed().expect("first");
    let two = dtls_self_signed().expect("second");
    assert_ne!(one.der(), two.der());
    assert_ne!(
        busbar_crypto::sha256(one.der()),
        busbar_crypto::sha256(two.der()),
        "the fingerprint a peer pins differs per certificate"
    );
    assert_ne!(
        one.handle(),
        two.handle(),
        "each key parks under its own handle"
    );
}

/// Test builder view of a P-256 point: its key-derived serial and SPKI come from these bytes alone.
struct Point<'a>(&'a [u8]);

impl cert::PublicKeyData for Point<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static cert::SignatureAlgorithm {
        &cert::PKCS_ECDSA_P256_SHA256
    }
}

#[test]
fn dtls_certificate_tbs_matches_testing_cert() {
    let dtls_cert = dtls_self_signed().expect("a DTLS certificate");
    let ours = Certificate::from_der(dtls_cert.der()).expect("ours");
    let spki = ours
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("spki");
    let point = &spki[SPKI_HEAD.len()..];

    // Default parameters, issued under the same name by another P-256 key: the TBS holds
    // no issuer key material, so only the outer signature can differ.
    let params = cert::CertificateParams::new(Vec::<String>::new()).expect("params");
    let other = cert::KeyPair::generate().expect("an issuer key");
    let issuer = cert::Issuer::from_params(&params, &other);
    let theirs = params
        .signed_by(&Point(point), &issuer)
        .expect("testing::cert certificate");
    let theirs = Certificate::from_der(theirs.der()).expect("theirs");
    assert_eq!(
        ours.tbs_certificate().to_der().expect("our tbs"),
        theirs.tbs_certificate().to_der().expect("their tbs"),
        "the TBS testing::cert writes for the same key, byte for byte"
    );
}
