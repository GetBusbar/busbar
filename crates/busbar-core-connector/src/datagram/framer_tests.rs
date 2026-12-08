// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The real transport sessions the datagram tests' scripted transports hand back from `begin`: one linked
//! MIN-3 framer (busbar-plugin-test's dial fixture, the `plugin!` image the plugin bench drives too), admitted
//! and opened once per test process through the loader's test support. A scripted transport answers every call
//! itself and never calls the framer; its session is real so that a datagram session holds what it holds in
//! production, the transport port and a `TransportSession` of it. Beside them, the far DTLS ends the datagram tests
//! meet ([`FarCert`]): real endpoints on the facade's provider that present a certificate the test chooses.

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use busbar_contract::crypto::{self, testing::rcgen};
use busbar_plugin_loader::test_host::{self, NativeTransports};
use busbar_plugin_sdk::transport as wire;
use busbar_ports::transport::{ConnIn, TransportOut, TransportPort, TransportSession};
use x509_cert::der::Decode as _;

#[path = "../../../busbar-plugin-test/tests/fixtures/min3_transport.rs"]
mod min3_transport;

/// The process's one open instance of the fixture framer (its registry and runtime are kept for the process).
fn framer() -> &'static Arc<dyn TransportPort> {
    static FRAMER: OnceLock<Arc<dyn TransportPort>> = OnceLock::new();
    FRAMER.get_or_init(|| {
        // Its own thread and runtime: a caller may be inside a runtime already, where blocking on another panics.
        std::thread::spawn(|| {
            let admitted = test_host::admit_linked(&min3_transport::PLUGIN)
                .expect("the fixture framer admits");
            let transports: &'static NativeTransports = Box::leak(Box::new(
                NativeTransports::plain(admitted).expect("one registry over the fixture framer"),
            ));
            let runtime: &'static tokio::runtime::Runtime = Box::leak(Box::new(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime for the open"),
            ));
            runtime
                .block_on(transports.open("datagram-tests"))
                .expect("the fixture framer opens")
        })
        .join()
        .expect("the fixture framer opened")
    })
}

/// A real session of the fixture framer, begun as core begins a dialled conn (the framer begins client conns
/// only; what it answers, its SESSION record, is not read here).
pub(crate) fn session() -> TransportSession {
    let conn = ConnIn {
        role: wire::ROLE_CLIENT,
        flags: 0,
        alpn: "",
        sni: "",
        peer: "192.0.2.1:50000",
        local: "192.0.2.2:8443",
        tls_peer_cert: &[],
        leftover: &[],
        head: &[],
        local_fingerprint: "",
        mono_ns: 1,
    };
    framer()
        .begin(&conn, &mut |_: TransportOut<'_>| {})
        .expect("the fixture framer begins a session")
}

/// rcgen's view of a P-256 point.
struct Point<'a>(&'a [u8]);

impl rcgen::PublicKeyData for Point<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// A far end's certificate and the backend-held key it names (the key is forgotten when this is dropped).
pub(crate) struct FarCert {
    key: crypto::dtls::DtlsCert,
    der: Vec<u8>,
}

impl FarCert {
    /// The certificate the facade mints.
    pub(crate) fn plain() -> FarCert {
        let key = crypto::dtls::dtls_self_signed().expect("the facade states DTLS");
        let der = key.der().to_vec();
        FarCert { key, der }
    }

    /// A valid certificate over a facade-minted key whose 100 DNS names take its DER past 2,048 bytes.
    pub(crate) fn large() -> FarCert {
        let FarCert { key, der } = FarCert::plain();
        let own = x509_cert::Certificate::from_der(&der).expect("the facade's certificate");
        let point = own
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes();
        let names: Vec<String> = (0..100)
            .map(|n| format!("name-{n:03}.far-end.example"))
            .collect();
        let params = rcgen::CertificateParams::new(names).expect("certificate parameters");
        let issuer_key = rcgen::KeyPair::generate().expect("an issuer key");
        let issuer = rcgen::Issuer::from_params(&params, &issuer_key);
        let der = params
            .signed_by(&Point(point), &issuer)
            .expect("a certificate")
            .der()
            .to_vec();
        assert!(der.len() > 2048, "{} bytes of DER", der.len());
        FarCert { key, der }
    }

    /// A valid certificate over a facade-minted key whose DER is exactly `target` bytes: DNS names like
    /// [`FarCert::large`]'s, their count and last length chosen until the (randomly sized) signature lets the
    /// total land on `target`.
    pub(crate) fn of_len(target: usize) -> FarCert {
        let FarCert { key, der } = FarCert::plain();
        let own = x509_cert::Certificate::from_der(&der).expect("the facade's certificate");
        let point = own
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes();
        // `budget` is the bytes the DNS names take in the certificate: a 24-character name takes 26, a
        // k-character one k + 2. It is corrected by what the last certificate missed `target` by (the
        // signature's DER size varies from key to key) until one lands exactly.
        let mut budget = 1700_usize;
        for _ in 0..1000 {
            let (mut whole, mut rest) = (budget / 26, budget % 26);
            if (1..3).contains(&rest) {
                whole -= 1;
                rest += 26;
            }
            let mut names: Vec<String> = (0..whole)
                .map(|n| format!("name-{n:03}.far-end.example"))
                .collect();
            if rest > 0 {
                names.push("x".repeat(rest - 2));
            }
            let params = rcgen::CertificateParams::new(names).expect("certificate parameters");
            let issuer_key = rcgen::KeyPair::generate().expect("an issuer key");
            let issuer = rcgen::Issuer::from_params(&params, &issuer_key);
            let der = params
                .signed_by(&Point(point), &issuer)
                .expect("a certificate")
                .der()
                .to_vec();
            if der.len() == target {
                return FarCert { key, der };
            }
            budget = (budget + target).saturating_sub(der.len());
        }
        panic!("no certificate of {target} bytes of DER");
    }

    /// The certificate's SHA-256, as a session states it.
    pub(crate) fn digest(&self) -> [u8; 32] {
        crypto::sha256(&self.der)
    }

    /// A started DTLS 1.2 endpoint that presents this certificate.
    pub(crate) fn endpoint(&self, client: bool, now: Instant) -> dimpl::Dtls {
        let config = dimpl::Config::builder()
            .with_crypto_provider(crypto::dtls::dtls_provider().expect("the facade states DTLS"))
            .require_client_certificate(true)
            .build()
            .expect("a config on the facade's provider");
        let certificate = dimpl::DtlsCertificate {
            certificate: self.der.clone(),
            private_key: self.key.handle().to_vec(),
        };
        let mut dtls = dimpl::Dtls::new_12(Arc::new(config), certificate, now);
        dtls.set_active(client);
        dtls.handle_timeout(now).expect("the far end starts");
        dtls
    }
}

/// Everything a far endpoint owes now: its records, and whether its handshake finished in this poll.
pub(crate) fn poll_far(dtls: &mut dimpl::Dtls) -> (Vec<Vec<u8>>, bool) {
    let mut buf = vec![0_u8; 16_384];
    let (mut records, mut connected) = (Vec::new(), false);
    loop {
        match dtls.poll_output(&mut buf) {
            dimpl::Output::Packet(record) => records.push(record.to_vec()),
            dimpl::Output::Connected => connected = true,
            dimpl::Output::Timeout(_) => return (records, connected),
            dimpl::Output::BufferTooSmall { needed } => panic!("a far output of {needed} bytes"),
            _ => {}
        }
    }
}
