// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The outbound half of connection security: each trust setting is proven by a real client

use super::*;
use crate::tls::Tls;
use busbar_contract::crypto::testing::rcgen;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_util::compat::TokioAsyncReadCompatExt;

/// The default trust is genuinely nothing decided — the whole basis for the byte-identity claim.
#[test]
fn a_default_egress_trust_is_unset() {
    assert!(EgressTrust::default().is_unset());
    assert!(EgressTrust {
        extra_anchors: Vec::new(),
        pinned_public_keys: Vec::new(),
        client_identity: None,
    }
    .is_unset());
}

/// A hand-built DER certificate whose SubjectPublicKeyInfo is the seventh TBS member: the walk lands
#[test]
fn the_key_info_walk_lands_on_the_key() {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        assert!(content.len() < 0x80, "short-form only in this fixture");
        let mut v = vec![tag, content.len() as u8];
        v.extend_from_slice(content);
        v
    }
    let serial = tlv(0x02, &[1]);
    let sig = tlv(0x30, &[]);
    let issuer = tlv(0x30, &[]);
    let validity = tlv(0x30, &[]);
    let subject = tlv(0x30, &[]);
    let key_info = tlv(0x30, &[0xAA, 0xBB, 0xCC]);
    let mut tbs_contents = Vec::new();
    for part in [&serial, &sig, &issuer, &validity, &subject, &key_info] {
        tbs_contents.extend_from_slice(part);
    }
    let tbs = tlv(0x30, &tbs_contents);
    let cert = tlv(0x30, &tbs);
    let found = subject_public_key_info(&cert).expect("the walk reaches the key");
    assert_eq!(
        found,
        key_info.as_slice(),
        "the whole key-info element, header included"
    );
}

/// Non-DER and truncated inputs produce no pin rather than a wrong one.
#[test]
fn the_key_info_walk_refuses_what_is_not_a_certificate() {
    assert!(subject_public_key_info(&[]).is_none());
    assert!(subject_public_key_info(&[0x30, 0x80]).is_none());
    assert!(subject_public_key_info(&[0x02, 0x01, 0x01]).is_none());
}

/// A CA and a leaf it signs for `sans`: (ca_der, leaf_chain_der, leaf_key_der).
fn ca_and_leaf(sans: &[&str]) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    use busbar_contract::crypto::testing::rcgen::{CertificateParams, IsCa, Issuer, KeyPair};
    let ca_kp = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let issuer = Issuer::from_params(&ca_params, ca_kp);
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf_params =
        CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_kp, &issuer).unwrap();
    let key = PrivateKeyDer::from_pem_slice(leaf_kp.serialize_pem().as_bytes()).unwrap();
    (
        ca_cert.der().to_vec(),
        vec![leaf_cert.der().to_vec()],
        key.secret_der().to_vec(),
    )
}

/// A server for `chain`/`key`, requiring a client certificate under `client_ca` when one is given.
fn server(chain: &[Vec<u8>], key: &[u8], client_ca: Option<&[u8]>) -> Tls {
    let certs: Vec<CertificateDer<'static>> =
        chain.iter().cloned().map(CertificateDer::from).collect();
    let key = PrivateKeyDer::try_from(key.to_vec()).unwrap();
    let verifier = client_ca.map(|ca| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.to_vec())).unwrap();
        crypto_tls::client_verifier(Arc::new(roots), |b| b).unwrap()
    });
    let config = crypto_tls::server_config(|builder| {
        let builder = match verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        crate::off_path::tls::select_server_output(builder.with_single_cert(certs, key)?)
    })
    .unwrap();
    Tls::new(config)
}

/// Dial `server` through a [`TlsDial`] built from `trust`, offering `name`, and exchange one
async fn dial(server: Tls, trust: &EgressTrust, name: &str) -> Result<(), String> {
    dial_config(
        server,
        build_client_config(trust).expect("a usable client config"),
        name,
    )
    .await
}

async fn dial_config(server: Tls, config: rustls::ClientConfig, name: &str) -> Result<(), String> {
    let (server_io, client_io) = tokio::io::duplex(8192);
    let serving = tokio::spawn(async move {
        let raw: Box<dyn RawIo> = Box::new(TokioAsyncReadCompatExt::compat(server_io));
        let mut secured = server
            .wrap(crate::raw_progress::test_io(
                raw,
                crate::tls::tests::storage(),
            ))
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4];
        futures::io::AsyncReadExt::read_exact(&mut secured, &mut buf)
            .await
            .map_err(|e| e.to_string())?;
        futures::io::AsyncWriteExt::write_all(&mut secured, b"pong")
            .await
            .map_err(|e| e.to_string())?;
        futures::io::AsyncWriteExt::flush(&mut secured)
            .await
            .map_err(|e| e.to_string())
    });

    let dial = TlsDial::new(
        Arc::new(config),
        ServerName::try_from(name.to_string()).unwrap(),
    );
    let raw: Box<dyn RawIo> = Box::new(TokioAsyncReadCompatExt::compat(client_io));
    let client = async {
        let mut secured = dial
            .wrap(crate::raw_progress::test_io(
                raw,
                crate::tls::tests::storage(),
            ))
            .await
            .map_err(|e| e.to_string())?;
        futures::io::AsyncWriteExt::write_all(&mut secured, b"ping")
            .await
            .map_err(|e| e.to_string())?;
        futures::io::AsyncWriteExt::flush(&mut secured)
            .await
            .map_err(|e| e.to_string())?;
        let mut got = [0u8; 4];
        futures::io::AsyncReadExt::read_exact(&mut secured, &mut got)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(&got, b"pong");
        Ok::<(), String>(())
    };
    let client_result = client.await;
    let server_result = serving.await.unwrap();
    client_result.and(server_result)
}

/// The SHA-256 of `leaf`'s whole SubjectPublicKeyInfo — the form an SPKI pin is written in.
fn pin_of(leaf: &[u8]) -> [u8; 32] {
    busbar_contract::crypto::sha256(subject_public_key_info(leaf).unwrap())
}

/// An extra trust anchor is what lets a dial reach a peer whose chain the platform roots do not
#[tokio::test]
async fn an_extra_anchor_is_what_lets_a_dial_trust_a_private_ca() {
    let (ca, chain, key) = ca_and_leaf(&["upstream.test"]);
    dial(
        server(&chain, &key, None),
        &EgressTrust::default(),
        "upstream.test",
    )
    .await
    .expect_err("the platform roots alone do not cover a private CA");

    let trust = EgressTrust {
        extra_anchors: vec![ca],
        ..EgressTrust::default()
    };
    dial(server(&chain, &key, None), &trust, "upstream.test")
        .await
        .expect("the anchor the host added covers the peer's chain");
}

/// A pin is layered OVER chain verification: the peer whose key hashes to the pin is reached, and a
#[tokio::test]
async fn a_pinned_dial_reaches_only_the_pinned_key() {
    let (ca, chain, key) = ca_and_leaf(&["upstream.test"]);
    let pinned = EgressTrust {
        extra_anchors: vec![ca.clone()],
        pinned_public_keys: vec![pin_of(&chain[0])],
        client_identity: None,
    };
    dial(server(&chain, &key, None), &pinned, "upstream.test")
        .await
        .expect("the pinned key is reached");

    let other = EgressTrust {
        extra_anchors: vec![ca],
        pinned_public_keys: vec![[0u8; 32]],
        client_identity: None,
    };
    let err = dial(server(&chain, &key, None), &other, "upstream.test")
        .await
        .expect_err("a valid chain under a key nobody pinned is refused");
    assert!(
        err.contains("not one this destination is pinned to"),
        "the dial failed for the wrong reason: {err}"
    );
}

/// A client identity is presented for a mutual handshake: a server that requires a certificate
#[tokio::test]
async fn a_client_identity_is_presented_to_a_mutual_peer() {
    let (server_ca, server_chain, server_key) = ca_and_leaf(&["upstream.test"]);
    let (client_ca, client_chain, client_key) = ca_and_leaf(&["busbar-client"]);

    let anonymous = EgressTrust {
        extra_anchors: vec![server_ca.clone()],
        ..EgressTrust::default()
    };
    dial(
        server(&server_chain, &server_key, Some(&client_ca)),
        &anonymous,
        "upstream.test",
    )
    .await
    .expect_err("a mutual peer refuses a dial that presents no certificate");

    let identified = EgressTrust {
        extra_anchors: vec![server_ca],
        pinned_public_keys: Vec::new(),
        client_identity: Some(busbar_contract::transport::trust::ClientIdentity {
            cert_chain: client_chain,
            private_key: client_key.into(),
        }),
    };
    dial(
        server(&server_chain, &server_key, Some(&client_ca)),
        &identified,
        "upstream.test",
    )
    .await
    .expect("the identity the host configured is presented and accepted");
}

/// RED: a client identity whose key does not parse refuses, where it once fell
#[test]
fn a_client_identity_that_does_not_parse_is_refused() {
    let (_, chain, _) = ca_and_leaf(&["busbar-client"]);
    let bad = EgressTrust {
        client_identity: Some(busbar_contract::transport::trust::ClientIdentity {
            cert_chain: chain,
            private_key: b"not a private key".to_vec().into(),
        }),
        ..EgressTrust::default()
    };
    assert!(matches!(
        build_client_config(&bad),
        Err(BadClientIdentity(_))
    ));
}

/// A self-signed certificate over `kp` naming `names`.
fn cert_over(kp: &rcgen::KeyPair, names: &[&str]) -> Vec<u8> {
    rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_string()).collect::<Vec<_>>())
        .expect("params")
        .self_signed(kp)
        .expect("self-signed")
        .der()
        .to_vec()
}

/// WHY THE PIN IS ON THE KEY AND NOT ON THE CERTIFICATE: a renewal re-issues the certificate and
#[test]
fn two_certificates_over_the_same_key_pin_identically_and_a_new_key_does_not() {
    let kp = rcgen::KeyPair::generate().expect("key");
    let first = cert_over(&kp, &["agent.vendor.test"]);
    let second = cert_over(&kp, &["agent.vendor.test", "other.test"]);
    assert_ne!(first, second, "the two certificates must genuinely differ");
    let pin = peer_key_pin(&first).expect("a pin");
    assert_eq!(
        peer_key_pin(&second).expect("a pin"),
        pin,
        "a renewal keeps the key, so it must keep the pin"
    );
    let other = cert_over(
        &rcgen::KeyPair::generate().expect("key"),
        &["agent.vendor.test"],
    );
    assert_ne!(
        peer_key_pin(&other).expect("a pin"),
        pin,
        "a different key must be a different pin"
    );
}

/// A truncated certificate refuses rather than hashing whatever the walk reached: every proper
#[test]
fn a_truncated_certificate_refuses_rather_than_hashing_whatever_it_reached() {
    let cert = cert_over(
        &rcgen::KeyPair::generate().expect("key"),
        &["agent.vendor.test"],
    );
    assert!(peer_key_pin(&cert).is_some(), "the whole certificate pins");
    for cut in 0..cert.len() {
        assert_eq!(
            peer_key_pin(&cert[..cut]),
            None,
            "{cut} bytes of a certificate is not a certificate"
        );
    }
}

/// BER admits several spellings of one length. A parser that accepted them would let an upstream
#[test]
fn every_ber_length_form_that_gives_one_certificate_a_second_encoding_is_refused() {
    for (bytes, why) in [
        (vec![0x30u8, 0x80, 0x00, 0x00], "an indefinite length"),
        (
            vec![0x30, 0x82, 0x00, 0x04, 0x30, 0x02, 0x05, 0x00],
            "a length with a leading zero octet",
        ),
        (
            vec![0x30, 0x81, 0x02, 0x30, 0x00],
            "a long-form length that the short form would have carried",
        ),
        (
            vec![0x30, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05],
            "a length wider than four octets",
        ),
    ] {
        assert_eq!(peer_key_pin(&bytes), None, "{why} must be refused");
        assert!(subject_public_key_info(&bytes).is_none(), "{why}");
    }
}

/// A destination's client identity crosses the seam with its key REDACTED: the identity prints the
#[test]
fn a_sealed_identity_keeps_its_key_redacted_until_the_seal_parses_it() {
    use busbar_contract::transport::trust::{Anchors, ClientIdentity};
    let (_, chain, key) = ca_and_leaf(&["busbar-client"]);
    let identity = ClientIdentity {
        cert_chain: chain.clone(),
        private_key: key.clone().into(),
    };
    let printed = format!("{identity:?}");
    assert!(printed.contains("<redacted>"), "{printed}");
    assert!(
        !printed.contains(&format!("{key:?}")),
        "the key's bytes leaked into the identity's text: {printed}"
    );
    let base = build_client_config(&EgressTrust::default()).expect("the base config");
    let sealed = seal(
        Some(&base),
        &Anchors {
            extra_anchors: Vec::new(),
            key_pin: None,
            client_identity: Some(identity),
            private_reach: false,
        },
    )
    .expect("the redacted key parses at the seal");
    assert!(sealed.identity.is_some(), "the sealed identity presents");

    let bad = Anchors {
        extra_anchors: Vec::new(),
        key_pin: None,
        client_identity: Some(ClientIdentity {
            cert_chain: chain,
            private_key: b"not a private key".to_vec().into(),
        }),
        private_reach: false,
    };
    assert!(matches!(
        seal(Some(&base), &bad),
        Err(BadAnchors::Identity(BadClientIdentity(_)))
    ));
}

/// Member roots extend the effective policy without bypassing its pins or client identity.
#[tokio::test]
async fn member_ca_preserves_effective_pins_identity_and_retained_policy() {
    use busbar_contract::transport::trust::{Anchors, ClientIdentity};
    let (base_ca, base_chain, base_key) = ca_and_leaf(&["base.test"]);
    let (member_ca, member_chain, member_key) = ca_and_leaf(&["member.test"]);
    let (client_ca, client_chain, client_key) = ca_and_leaf(&["client.test"]);
    let policy = EgressTrust {
        extra_anchors: vec![base_ca],
        pinned_public_keys: vec![pin_of(&base_chain[0]), pin_of(&member_chain[0])],
        client_identity: Some(ClientIdentity {
            cert_chain: client_chain,
            private_key: client_key.into(),
        }),
    };
    let base = build_client_config(&policy).unwrap();
    let anchors = Anchors {
        extra_anchors: vec![member_ca],
        ..Default::default()
    };
    assert!(
        seal(Some(&base), &anchors).is_err(),
        "opaque policy must fail closed"
    );
    let sealed = seal_with_policy(Some(&base), Some(&policy), &anchors).unwrap();
    let extended = sealed.tls.as_ref().unwrap();
    assert!(dial_config(
        server(&member_chain, &member_key, Some(&client_ca)),
        (**extended).clone(),
        "member.test"
    )
    .await
    .is_ok());
    assert!(dial_config(
        server(&base_chain, &base_key, Some(&client_ca)),
        (**extended).clone(),
        "base.test"
    )
    .await
    .is_ok());
    assert!(
        dial_config(
            server(&member_chain, &member_key, None),
            base.clone(),
            "member.test"
        )
        .await
        .is_err(),
        "retained base does not gain member roots"
    );
    assert!(dial_config(
        server(&member_chain, &member_key, None),
        (**extended).clone(),
        "wrong.test"
    )
    .await
    .is_err());
    let wrong_pin = EgressTrust {
        pinned_public_keys: vec![[0; 32]],
        ..policy
    };
    let refused = rebase(&sealed, Some(&wrong_pin)).unwrap();
    let reused = rebase(&sealed, Some(&wrong_pin)).unwrap();
    assert!(
        Arc::ptr_eq(&refused, &reused),
        "unchanged effective policy retains pooled seal identity"
    );
    assert!(dial_config(
        server(&member_chain, &member_key, None),
        (**refused.tls.as_ref().unwrap()).clone(),
        "member.test"
    )
    .await
    .is_err());
    let malformed = Anchors {
        extra_anchors: vec![vec![1, 2, 3]],
        ..Default::default()
    };
    assert!(seal_with_policy(Some(&base), Some(&wrong_pin), &malformed).is_err());
}

/// PUSH-CORE (owner ruling via PM): a push pinned to an operator CA (`agents.push.ca`) trusts ONLY that CA. A peer
/// whose chain the host's trust would otherwise accept (here: its CA added as an extra anchor, as a public root or
/// the outbound trust store would) is refused under the pin; the pinned CA's own peer is reached.
#[tokio::test]
async fn a_ca_pinned_dial_refuses_a_chain_the_host_would_otherwise_trust() {
    let (pinned_ca, pinned_chain, pinned_key) = ca_and_leaf(&["hook.test"]);
    let (other_ca, other_chain, other_key) = ca_and_leaf(&["hook.test"]);
    let host_trust = EgressTrust {
        extra_anchors: vec![other_ca],
        ..EgressTrust::default()
    };
    dial(
        server(&other_chain, &other_key, None),
        &host_trust,
        "hook.test",
    )
    .await
    .expect("control: the host's own trust accepts the other CA's peer");
    let pinned = || {
        crate::off_path::tls::pinned_roots_config(std::slice::from_ref(&pinned_ca))
            .expect("a usable pinned config")
    };
    dial_config(
        server(&other_chain, &other_key, None),
        pinned(),
        "hook.test",
    )
    .await
    .expect_err("under the pin, a chain to any other root is refused, never trusted on top");
    dial_config(
        server(&pinned_chain, &pinned_key, None),
        pinned(),
        "hook.test",
    )
    .await
    .expect("the pinned CA's own peer is reached");
    assert!(
        crate::off_path::tls::pinned_roots_config(&[]).is_err(),
        "no pinned root is never the public roots"
    );
}
