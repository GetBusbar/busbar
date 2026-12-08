// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row "SECURE / keying": a real DTLS handshake between two associations on the facade's provider, and every
//! refusal (each security rule its own test; ported from the old association's tests with their assertions).

use super::*;
use crate::datagram::framer_tests::{poll_far, FarCert};
use std::time::Duration;

/// Two associations wired to each other, as two sessions' verified paths.
struct Pair {
    c: DtlsAssociation,
    s: DtlsAssociation,
    /// Every step each side produced that was not a record for the other.
    c_seen: Vec<SecureStep>,
    s_seen: Vec<SecureStep>,
    /// The client's and the server's host certificates.
    c_host: DtlsHostCert,
    s_host: DtlsHostCert,
    now: Instant,
}

fn sha256_of(host: &DtlsHostCert) -> PeerDigest {
    PeerDigest {
        alg: FP_SHA256,
        digest: crypto::sha256(host.cert.der()).to_vec(),
    }
}

/// A client and a server, each told the other's SHA-256 digest; `tamper_server_view_of_client` flips a bit
/// of the digest the server is told, `tamper_client_view_of_server` of the one the client is told.
fn pair_with(tamper_server_view_of_client: bool, tamper_client_view_of_server: bool) -> Pair {
    let c_host = DtlsHostCert::fresh().unwrap();
    let s_host = DtlsHostCert::fresh().unwrap();
    let now = Instant::now();
    let mut c_digest = sha256_of(&c_host);
    if tamper_server_view_of_client {
        c_digest.digest[0] ^= 1;
    }
    let mut s_digest = sha256_of(&s_host);
    if tamper_client_view_of_server {
        s_digest.digest[0] ^= 1;
    }
    let c = c_host.secure(SecureRole::Client, s_digest, now).unwrap();
    let s = s_host.secure(SecureRole::Server, c_digest, now).unwrap();
    Pair {
        c,
        s,
        c_seen: vec![],
        s_seen: vec![],
        c_host,
        s_host,
        now,
    }
}

fn pair(tamper_server_view_of_client: bool) -> Pair {
    pair_with(tamper_server_view_of_client, false)
}

impl Pair {
    /// `rounds` ticks of 10 ms: each side's timer, then every record carried to the other until both are quiet.
    fn pump(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.now += Duration::from_millis(10);
            let (mut c_out, mut s_out) = (Vec::new(), Vec::new());
            self.c.timeout(self.now, &mut c_out);
            self.s.timeout(self.now, &mut s_out);
            self.carry(&mut c_out, &mut s_out);
        }
    }

    fn carry(&mut self, c_out: &mut Vec<SecureStep>, s_out: &mut Vec<SecureStep>) {
        while !(c_out.is_empty() && s_out.is_empty()) {
            let (mut to_c, mut to_s) = (Vec::new(), Vec::new());
            for step in c_out.drain(..) {
                match step {
                    SecureStep::Send(r) => to_s.push(r),
                    other => self.c_seen.push(other),
                }
            }
            for step in s_out.drain(..) {
                match step {
                    SecureStep::Send(r) => to_c.push(r),
                    other => self.s_seen.push(other),
                }
            }
            for r in to_s {
                self.s.input(&r, self.now, s_out);
            }
            for r in to_c {
                self.c.input(&r, self.now, c_out);
            }
        }
    }

    /// Seal on the client and the server, then carry the records.
    fn seal_both(&mut self, from_c: &[u8], from_s: &[u8]) {
        let (mut c_out, mut s_out) = (Vec::new(), Vec::new());
        self.c.seal(from_c, &mut c_out).unwrap();
        self.s.seal(from_s, &mut s_out).unwrap();
        self.carry(&mut c_out, &mut s_out);
    }
}

fn keyed(seen: &[SecureStep]) -> Option<&Keying> {
    seen.iter().find_map(|u| match u {
        SecureStep::Keyed(k) => Some(k),
        _ => None,
    })
}

fn failed(seen: &[SecureStep]) -> Option<&'static str> {
    seen.iter().find_map(|u| match u {
        SecureStep::Failed(r) => Some(*r),
        _ => None,
    })
}

fn opened(seen: &[SecureStep]) -> bool {
    seen.iter().any(|u| matches!(u, SecureStep::Opened(_)))
}

#[test]
fn handshake_on_the_provider_exports_one_gcm_keying_and_carries_application_data_both_ways() {
    let mut t = pair(false);
    t.pump(50);
    assert_eq!(failed(&t.c_seen), None, "{:?}", t.c_seen);
    assert_eq!(failed(&t.s_seen), None, "{:?}", t.s_seen);
    let (ck, sk) = (keyed(&t.c_seen).unwrap(), keyed(&t.s_seen).unwrap());
    assert_eq!(ck.profile, sk.profile);
    assert!(
        ck.profile == PROFILE_AEAD_AES_128_GCM || ck.profile == PROFILE_AEAD_AES_256_GCM,
        "an AEAD-GCM profile: {}",
        ck.profile
    );
    assert_eq!(
        &ck.material[..],
        &sk.material[..],
        "one exporter, both ends"
    );
    assert!(!ck.material.is_empty());
    assert_eq!(
        t.c_seen
            .iter()
            .filter(|u| matches!(u, SecureStep::Keyed(_)))
            .count(),
        1,
        "keyed exactly once"
    );

    t.seal_both(b"data from the client", b"data from the server");
    assert!(t
        .s_seen
        .iter()
        .any(|u| matches!(u, SecureStep::Opened(d) if d == b"data from the client")));
    assert!(t
        .c_seen
        .iter()
        .any(|u| matches!(u, SecureStep::Opened(d) if d == b"data from the server")));
}

#[test]
fn red_a_far_certificate_not_matching_the_stated_digest_exports_nothing_and_fails() {
    let mut t = pair(true);
    t.pump(50);
    assert_eq!(failed(&t.s_seen), Some(FINGERPRINT_MISMATCH));
    assert!(
        keyed(&t.s_seen).is_none(),
        "no keying material was exported"
    );
    assert!(!opened(&t.s_seen), "no application data was opened");
    let mut out = Vec::new();
    assert!(t.s.seal(b"x", &mut out).is_err());
    assert!(out.is_empty(), "a failed association sends nothing");
    assert_eq!(t.s.deadline(), None, "a failed association owes no timer");
    t.s.input(&[22, 254, 253, 0, 0], t.now, &mut out);
    t.s.timeout(t.now + Duration::from_secs(60), &mut out);
    assert!(out.is_empty(), "a failed association answers nothing");
}

/// The same rule from the other end: the client is told a digest the server's certificate does not have.
#[test]
fn red_a_server_certificate_not_matching_the_stated_digest_exports_nothing_and_fails() {
    let mut t = pair_with(false, true);
    t.pump(50);
    assert_eq!(failed(&t.c_seen), Some(FINGERPRINT_MISMATCH));
    assert!(
        keyed(&t.c_seen).is_none(),
        "no keying material was exported"
    );
    assert!(!opened(&t.c_seen), "no application data was opened");
    assert!(
        keyed(&t.s_seen).is_none(),
        "the far end never finished either"
    );
}

/// RFC 8122 names sha-1, the ABI does not (FP_*: SHA-256/384/512 only). The far end's real certificate
/// stated by its sha-1 digest is refused under every code, and no handshake exists; a digest of the wrong
/// length for its code is refused; the same certificate stated by its SHA-256 is accepted and keys.
#[test]
fn red_a_sha1_digest_is_refused_under_every_code_and_starts_no_handshake() {
    let c_host = DtlsHostCert::fresh().unwrap();
    let s_host = DtlsHostCert::fresh().unwrap();
    let now = Instant::now();
    let sha1 = crypto::legacy::sha1(c_host.cert.der()).unwrap();
    for alg in 0..=FP_SHA512 + 1 {
        let refused = s_host.secure(
            SecureRole::Server,
            PeerDigest {
                alg,
                digest: sha1.to_vec(),
            },
            now,
        );
        assert_eq!(
            refused.err(),
            Some(DIGEST_REFUSED),
            "a sha-1 digest under code {alg} is refused"
        );
    }
    let sha256 = crypto::sha256(c_host.cert.der()).to_vec();
    for alg in [0, FP_SHA384, FP_SHA512, FP_SHA512 + 1, u32::MAX] {
        let refused = s_host.secure(
            SecureRole::Server,
            PeerDigest {
                alg,
                digest: sha256.clone(),
            },
            now,
        );
        assert_eq!(
            refused.err(),
            Some(DIGEST_REFUSED),
            "a 32-byte digest under code {alg} is refused"
        );
    }
    let empty = s_host.secure(
        SecureRole::Server,
        PeerDigest {
            alg: FP_SHA256,
            digest: Vec::new(),
        },
        now,
    );
    assert_eq!(empty.err(), Some(DIGEST_REFUSED));

    let mut t = pair(false);
    t.pump(50);
    assert!(keyed(&t.s_seen).is_some(), "the SHA-256 digest keys");
}

/// SHA-384 and SHA-512 digests are checked under their own hash and key.
#[test]
fn sha384_and_sha512_digests_key() {
    for alg in [FP_SHA384, FP_SHA512] {
        let c_host = DtlsHostCert::fresh().unwrap();
        let s_host = DtlsHostCert::fresh().unwrap();
        let now = Instant::now();
        let of = |h: &DtlsHostCert| match alg {
            FP_SHA384 => crypto::sha384(h.cert.der()).to_vec(),
            _ => crypto::sha512(h.cert.der()).to_vec(),
        };
        let c = c_host
            .secure(
                SecureRole::Client,
                PeerDigest {
                    alg,
                    digest: of(&s_host),
                },
                now,
            )
            .unwrap();
        let s = s_host
            .secure(
                SecureRole::Server,
                PeerDigest {
                    alg,
                    digest: of(&c_host),
                },
                now,
            )
            .unwrap();
        let mut t = Pair {
            c,
            s,
            c_seen: vec![],
            s_seen: vec![],
            c_host,
            s_host,
            now,
        };
        t.pump(50);
        assert!(
            keyed(&t.c_seen).is_some() && keyed(&t.s_seen).is_some(),
            "alg {alg}"
        );
    }
}

#[test]
fn red_the_aes_counter_mode_profile_is_refused() {
    let host = DtlsHostCert::fresh().unwrap();
    let now = Instant::now();
    let peer = sha256_of(&host);
    let mut a = DtlsAssociation::new(&host, SecureRole::Server, peer.clone(), now).unwrap();
    let mut out = Vec::new();
    a.keyed(&[9_u8; 60], EngineProfile::AES128_CM_SHA1_80, &mut out, 0);
    assert!(
        matches!(out.as_slice(), [SecureStep::Failed(r)] if *r == PROFILE_REFUSED),
        "{out:?}"
    );
    assert!(
        keyed(&out).is_none(),
        "nothing exported for a refused profile"
    );
    assert_eq!(a.deadline(), None);

    for (profile, number, len) in [
        (
            EngineProfile::AEAD_AES_128_GCM,
            PROFILE_AEAD_AES_128_GCM,
            56,
        ),
        (
            EngineProfile::AEAD_AES_256_GCM,
            PROFILE_AEAD_AES_256_GCM,
            88,
        ),
    ] {
        let mut fresh = DtlsAssociation::new(&host, SecureRole::Server, peer.clone(), now).unwrap();
        let mut out = Vec::new();
        fresh.keyed(&vec![9_u8; len], profile, &mut out, 0);
        assert!(
            matches!(out.as_slice(), [SecureStep::Keyed(Keying { profile: p, .. })] if *p == number),
            "{out:?}"
        );
    }
    assert_eq!(PROFILE_AEAD_AES_128_GCM, 7);
    assert_eq!(PROFILE_AEAD_AES_256_GCM, 8);
}

#[test]
fn the_host_cert_shows_only_its_fingerprint_and_the_engine_never_holds_the_key() {
    let cert = DtlsHostCert::fresh().unwrap();
    let fingerprint = crypto::sha256(cert.cert.der());
    let text = cert.fingerprint_text();
    let hex = text.strip_prefix("sha-256 ").expect("sha-256 prefix");
    let pairs: Vec<&str> = hex.split(':').collect();
    assert_eq!(pairs.len(), 32, "{text}");
    for (pair, byte) in pairs.iter().zip(fingerprint.iter()) {
        assert_eq!(*pair, format!("{byte:02X}"), "{text}");
    }
    let shown = format!("{cert:?}");
    assert!(shown.contains(text), "{shown}");
    assert!(
        !shown.contains("key") && !shown.contains("handle"),
        "{shown}"
    );

    let handed = cert.engine_certificate();
    assert_eq!(handed.certificate, cert.cert.der());
    assert!(
        handed.private_key.starts_with(b"busbar-dtls-key-handle:"),
        "a handle, not key bytes"
    );
}

#[test]
fn red_the_key_provider_refuses_raw_key_bytes() {
    let provider = || crypto::dtls::dtls_provider().unwrap();
    let pkcs8 = crypto::ecdsa_p256::generate_pkcs8().unwrap();
    assert!(provider().key_provider.load_private_key(&pkcs8).is_err());
    let cert = DtlsHostCert::fresh().unwrap();
    let handle = cert.engine_certificate().private_key;
    assert!(provider().key_provider.load_private_key(&handle).is_ok());
    drop(cert);
    assert!(
        provider().key_provider.load_private_key(&handle).is_err(),
        "a dropped certificate's handle resolves to nothing"
    );
}

#[test]
fn red_keying_material_is_redacted_in_debug_and_held_in_a_zeroing_buffer() {
    let k = Keying {
        profile: PROFILE_AEAD_AES_128_GCM,
        material: busbar_contract::secure::SecureVec::from(vec![0xAB; 56]),
    };
    let step = SecureStep::Keyed(k);
    let debug = format!("{step:?}");
    assert!(
        !debug.contains("171")
            && !debug.contains("ab")
            && !debug.contains("AB")
            && !debug.contains("0xab"),
        "keying material leaked in Debug output: {debug}"
    );

    // The exported material is a SecureVec (wiped when dropped), built from the engine's export.
    let host = DtlsHostCert::fresh().unwrap();
    let mut a =
        DtlsAssociation::new(&host, SecureRole::Server, sha256_of(&host), Instant::now()).unwrap();
    let mut out = Vec::new();
    a.keyed(&[0xCD_u8; 56], EngineProfile::AEAD_AES_128_GCM, &mut out, 0);
    let Some(SecureStep::Keyed(Keying { material, .. })) = out.first() else {
        panic!("{out:?}");
    };
    let material: &busbar_contract::secure::SecureVec = material;
    assert_eq!(&material[..], &[0xCD_u8; 56][..]);
    let debug = format!("{out:?}");
    assert!(
        !debug.contains("205") && !debug.contains("CD") && !debug.contains("cd"),
        "{debug}"
    );
}

#[test]
fn the_process_host_certificate_is_minted_once() {
    let a = DtlsHostCert::mint().unwrap();
    let b = DtlsHostCert::mint().unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(a.fingerprint_text(), b.fingerprint_text());
}

#[test]
fn nothing_seals_before_the_handshake_finished() {
    let mut t = pair(false);
    let mut out = Vec::new();
    assert!(t.c.seal(b"early", &mut out).is_err());
    assert!(out.is_empty());
    t.pump(50);
    assert!(keyed(&t.c_seen).is_some());
    let _ = (&t.c_host, &t.s_host);
}

/// With the facade's `dtls` feature (on in this test graph) the facade's provider passes through as the
/// engine's type: a type split (two dimpl copies) would answer unavailable for every association.
#[test]
fn the_facade_provider_is_the_engine_provider_when_the_facade_has_dtls() {
    assert!(engine_provider().is_ok());
}

/// Row S5: a handshake whose far end never answers ends at the association's own deadline (the engine's
/// whole-handshake timeout, 40 s): `DTLS_FAILED`, then no deadline, for either role.
#[test]
fn s5_a_handshake_that_never_completes_fails_at_its_own_deadline() {
    for role in [SecureRole::Client, SecureRole::Server] {
        let host = DtlsHostCert::fresh().unwrap();
        let far = DtlsHostCert::fresh().unwrap();
        let t0 = Instant::now();
        let limit = t0 + Duration::from_secs(40);
        let mut a = host.secure(role, sha256_of(&far), t0).unwrap();
        let mut failed_at = None;
        for _ in 0..10_000 {
            let Some(due) = a.deadline() else {
                break;
            };
            assert!(
                due <= limit,
                "{role:?}: a deadline past the handshake limit"
            );
            let mut out = Vec::new();
            a.timeout(due, &mut out);
            assert!(keyed(&out).is_none() && !opened(&out));
            if let Some(reason) = failed(&out) {
                assert_eq!(reason, DTLS_FAILED, "{role:?}");
                failed_at = Some(due);
                break;
            }
        }
        let at = failed_at.unwrap_or_else(|| panic!("{role:?}: the handshake never failed"));
        assert!(at <= limit);
        assert_eq!(a.deadline(), None, "{role:?}: nothing more is owed");
    }
}

/// One association in `role`, told `cert`'s own digest, carried to and from a far endpoint that presents `cert`:
/// the association and every step it produced that was not a record.
fn meet(role: SecureRole, cert: &FarCert) -> (DtlsAssociation, Vec<SecureStep>) {
    let host = DtlsHostCert::fresh().unwrap();
    let t0 = Instant::now();
    let peer = PeerDigest {
        alg: FP_SHA256,
        digest: cert.digest().to_vec(),
    };
    let mut near = host.secure(role, peer, t0).unwrap();
    let mut far = cert.endpoint(role == SecureRole::Server, t0);
    let mut seen = Vec::new();
    for tick in 1..=50 {
        let now = t0 + Duration::from_millis(10 * tick);
        let mut out = Vec::new();
        near.timeout(now, &mut out);
        far.handle_timeout(now).expect("the far end's clock");
        // Each tick carries at most 64 exchanges: a pair that never falls quiet still ends.
        for _ in 0..64 {
            let mut quiet = true;
            for step in out.drain(..) {
                match step {
                    SecureStep::Send(record) => {
                        quiet = false;
                        far.handle_packet(&record)
                            .expect("a record the far end takes");
                    }
                    other => seen.push(other),
                }
            }
            for record in poll_far(&mut far).0 {
                quiet = false;
                near.input(&record, now, &mut out);
            }
            if quiet {
                break;
            }
        }
    }
    (near, seen)
}

/// A far certificate larger than this host takes is refused by name (`peer_cert_too_large`) in either role,
/// even when its digest is the stated one: nothing is keyed or opened, and the association is spent.
#[test]
fn a_large_peer_certificate_is_refused_cleanly() {
    for role in [SecureRole::Client, SecureRole::Server] {
        let (_, seen) = meet(role, &FarCert::plain());
        assert_eq!(failed(&seen), None, "{role:?}: {seen:?}");
        assert!(keyed(&seen).is_some(), "{role:?}: a plain certificate keys");

        let (mut near, seen) = meet(role, &FarCert::large());
        assert!(
            matches!(seen.as_slice(), [SecureStep::Failed("peer_cert_too_large")]),
            "{role:?}: one failure and nothing keyed or opened: {seen:?}"
        );
        assert_eq!(near.deadline(), None, "{role:?}: no timer is owed");
        let mut out = Vec::new();
        assert_eq!(
            near.seal(b"x", &mut out),
            Err("peer_cert_too_large"),
            "{role:?}"
        );
        near.timeout(Instant::now() + Duration::from_secs(60), &mut out);
        assert!(out.is_empty(), "{role:?}: nothing more is said: {out:?}");
    }
}

/// The limit is on the far certificate's DER: 2,048 bytes still complete the handshake and key, 2,049 are
/// refused by name (`peer_cert_too_large`), in either role, with nothing keyed or opened.
#[test]
fn a_peer_certificate_of_2048_bytes_is_taken_and_of_2049_is_refused_by_name() {
    for role in [SecureRole::Client, SecureRole::Server] {
        let (_, seen) = meet(role, &FarCert::of_len(2048));
        assert_eq!(failed(&seen), None, "{role:?}: {seen:?}");
        assert!(keyed(&seen).is_some(), "{role:?}: 2,048 bytes key");

        let (mut near, seen) = meet(role, &FarCert::of_len(2049));
        assert!(
            matches!(seen.as_slice(), [SecureStep::Failed("peer_cert_too_large")]),
            "{role:?}: one named failure and nothing keyed or opened: {seen:?}"
        );
        let mut out = Vec::new();
        assert_eq!(
            near.seal(b"x", &mut out),
            Err("peer_cert_too_large"),
            "{role:?}"
        );
    }
}
