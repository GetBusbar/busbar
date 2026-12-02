// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade answers a client TLS 1.3 CertificateVerify whose
//! signature scheme does not fit the client certificate's key with illegal_parameter, and one
//! whose signature does not verify with decrypt_error (transport-http conformance, W-RUSTLS-B:
//! TLSfuzzer test-tls13-{ecdsa,eddsa,mldsa}-in-certificate-verify "... is refused" /
//! "advertised as ..."; RFC 8446 4.2.3 and 4.4.3).
//!
//! The fixture leaf is server-auth only, so the listener's client verifier accepts any client
//! certificate and checks the CertificateVerify with the facade's `verify_tls13_signature`.

use std::sync::Arc;

use busbar_contract::crypto::tls;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::client::ResolvesClientCert;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    AlertDescription, ClientConnection, DigitallySignedStruct, DistinguishedName, Error,
    ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

fn chain() -> Vec<CertificateDer<'static>> {
    vec![CertificateDer::from(LEAF), CertificateDer::from(CA)]
}

fn key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY))
}

/// Takes any client certificate; checks the CertificateVerify signature as the facade does.
#[derive(Debug)]
struct AnyClientCertificate;

impl ClientCertVerifier for AnyClientCertificate {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls::verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls::verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        tls::signature_algorithms().supported_schemes()
    }
}

fn listener() -> Arc<ServerConfig> {
    tls::server_config(|b| {
        b.with_client_cert_verifier(Arc::new(AnyClientCertificate))
            .with_single_cert(chain(), key())
    })
    .expect("server config")
}

/// The leaf's key, signing with the scheme it chooses but naming `label` (when set) in the
/// CertificateVerify, and flipping the signature's last byte when `corrupt`.
#[derive(Debug)]
struct RelabelledKey {
    inner: Arc<dyn SigningKey>,
    label: Option<SignatureScheme>,
    corrupt: bool,
}

impl SigningKey for RelabelledKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let inner = self.inner.choose_scheme(offered)?;
        Some(Box::new(RelabelledSigner {
            label: self.label.unwrap_or(inner.scheme()),
            inner,
            corrupt: self.corrupt,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }
}

#[derive(Debug)]
struct RelabelledSigner {
    inner: Box<dyn Signer>,
    label: SignatureScheme,
    corrupt: bool,
}

impl Signer for RelabelledSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut signature = self.inner.sign(message)?;
        if self.corrupt {
            if let Some(last) = signature.last_mut() {
                *last ^= 0x01;
            }
        }
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        self.label
    }
}

#[derive(Debug)]
struct FixedClientCert(Arc<CertifiedKey>);

impl ResolvesClientCert for FixedClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A TLS 1.3 handshake with the leaf as client certificate, its CertificateVerify relabelled /
/// corrupted as `RelabelledKey` says. Returns the alert the client receives from the listener.
fn client_cert_verify_alert(label: Option<SignatureScheme>, corrupt: bool) -> AlertDescription {
    let server_config = listener();
    let inner = server_config
        .crypto_provider()
        .key_provider
        .load_private_key(key())
        .expect("leaf key");
    let certified = Arc::new(CertifiedKey::new(
        chain(),
        Arc::new(RelabelledKey {
            inner,
            label,
            corrupt,
        }),
    ));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA)).unwrap();
    let verifier = tls::server_verifier(Arc::new(roots)).unwrap();
    let client_config = tls::client_config(|b| {
        Ok(b.with_webpki_verifier(verifier)
            .with_client_cert_resolver(Arc::new(FixedClientCert(certified))))
    })
    .unwrap();

    let name = ServerName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(client_config, name).unwrap();
    let mut server = ServerConnection::new(server_config).unwrap();
    for _ in 0..20 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        server.read_tls(&mut &buf[..]).unwrap();
        let refused = server.process_new_packets().is_err();
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        client.read_tls(&mut &buf[..]).unwrap();
        match client.process_new_packets() {
            Err(Error::AlertReceived(alert)) => return alert,
            Err(e) => panic!("the client failed first: {e:?}"),
            Ok(_) => assert!(!refused, "the server refused without an alert"),
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    panic!("the listener took the CertificateVerify");
}

#[test]
fn a_certificate_verify_scheme_that_does_not_fit_the_key_is_an_illegal_parameter() {
    // RFC 8446 4.2.3 / 4.4.3: the P-256 leaf's CertificateVerify named as another curve's or
    // another key type's scheme.
    for label in [
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::ED25519,
    ] {
        assert_eq!(
            client_cert_verify_alert(Some(label), false),
            AlertDescription::IllegalParameter,
            "{label:?}"
        );
    }
}

#[test]
fn a_certificate_verify_that_does_not_verify_is_a_decrypt_error() {
    // The control: the right scheme, a corrupted signature (RFC 8446 6.2 decrypt_error).
    assert_eq!(
        client_cert_verify_alert(None, true),
        AlertDescription::DecryptError
    );
}
