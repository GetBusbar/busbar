// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A TLS 1.2 listener built through the facade with a P-256 key signs its ServerKeyExchange with
//! whichever SHA-256, SHA-384 or SHA-512 ECDSA scheme the client offers: in TLS 1.2 an ECDSA
//! scheme names only the hash, never the curve (RFC 5246 7.4.1.4.1, RFC 8422 5.10). TLSfuzzer
//! test-ecdsa-sig-flexibility "connect with sha384+ecdsa only" / "sha512+ecdsa only" against
//! transport-http (p76349 job 319717: the handshake ended with no ServerKeyExchange). A client
//! offering only SHA-1 or SHA-224 with ECDSA is still refused (RFC 9155).

use std::sync::{Arc, Mutex};

use busbar_contract::crypto::tls;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, ServerConfig, ServerConnection,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

/// The fixture leaf's key is P-256.
fn listener() -> Arc<ServerConfig> {
    tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![CertificateDer::from(LEAF), CertificateDer::from(CA)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY)),
        )
    })
    .expect("server config")
}

/// Offers exactly one signature scheme; records the scheme of the ServerKeyExchange and checks
/// its signature with the facade's TLS 1.2 verifier when `verify` is set.
#[derive(Debug)]
struct OneScheme {
    scheme: SignatureScheme,
    verify: bool,
    seen: Mutex<Option<SignatureScheme>>,
}

impl ServerCertVerifier for OneScheme {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        *self.seen.lock().expect("seen") = Some(dss.scheme);
        if self.verify {
            tls::verify_tls12_signature(message, cert, dss)
        } else {
            Ok(HandshakeSignatureValid::assertion())
        }
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("this client speaks TLS 1.2 only".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![self.scheme]
    }
}

/// A TLS 1.2 handshake whose client offers only `scheme`. Ok: the scheme the ServerKeyExchange
/// named once both sides finished; Err: the first error either side reported.
fn handshake(scheme: SignatureScheme, verify: bool) -> Result<SignatureScheme, Error> {
    let server_config = listener();
    let verifier = Arc::new(OneScheme {
        scheme,
        verify,
        seen: Mutex::new(None),
    });
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(server_config.crypto_provider().clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("TLS 1.2")
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth(),
    );
    let name = ServerName::try_from("localhost").expect("name");
    let mut client = ClientConnection::new(client_config, name).expect("client");
    let mut server = ServerConnection::new(server_config).expect("server");
    for _ in 0..20 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).expect("client write");
        }
        server.read_tls(&mut &buf[..]).expect("server read");
        server.process_new_packets()?;
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).expect("server write");
        }
        client.read_tls(&mut &buf[..]).expect("client read");
        client.process_new_packets()?;
        if !client.is_handshaking() && !server.is_handshaking() {
            let seen = *verifier.seen.lock().expect("seen");
            return seen.ok_or_else(|| Error::General("no ServerKeyExchange".into()));
        }
    }
    Err(Error::General("the handshake did not finish".into()))
}

#[test]
fn the_keys_own_scheme_signs_the_server_key_exchange() {
    assert_eq!(
        handshake(SignatureScheme::ECDSA_NISTP256_SHA256, true),
        Ok(SignatureScheme::ECDSA_NISTP256_SHA256)
    );
}

#[test]
fn a_p256_key_signs_with_sha384_ecdsa_when_that_is_all_the_client_offers() {
    // The facade's verifier checks ECDSA_NISTP384_SHA384 against a P-256 key as P-256 with SHA-384.
    assert_eq!(
        handshake(SignatureScheme::ECDSA_NISTP384_SHA384, true),
        Ok(SignatureScheme::ECDSA_NISTP384_SHA384)
    );
}

#[test]
fn a_p256_key_signs_with_sha512_ecdsa_when_that_is_all_the_client_offers() {
    assert_eq!(
        handshake(SignatureScheme::ECDSA_NISTP521_SHA512, false),
        Ok(SignatureScheme::ECDSA_NISTP521_SHA512)
    );
}

#[test]
fn sha1_and_sha224_ecdsa_alone_are_still_refused() {
    for scheme in [
        SignatureScheme::ECDSA_SHA1_Legacy,
        SignatureScheme::Unknown(0x0303), // ecdsa_sha224 (RFC 9155)
    ] {
        assert!(
            handshake(scheme, false).is_err(),
            "{scheme:?} alone must not complete a handshake"
        );
    }
}
