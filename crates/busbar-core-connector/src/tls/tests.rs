// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for the core-side connection-security seam.

use super::*;
use busbar_contract::crypto::testing::rcgen;
use busbar_kernel::config::secret::SecretResolver;
use busbar_kernel::config::SecretRef;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::compat::TokioAsyncReadCompatExt;

/// The carrier a test server accepts: one end of an in-memory duplex, observed as a raw carrier.
type Duplex = crate::raw_progress::TestCarrier<tokio_util::compat::Compat<tokio::io::DuplexStream>>;

/// Generate a self-signed server cert for `localhost`. Returns (cert_pem, key_pem).
fn gen_self_signed() -> (String, String) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    (cert.pem(), signing_key.serialize_pem())
}

// Fixture materials are bound to opaque references. No source plugin is interpreted here.
struct TlsFixture {
    config: TlsCfg,
    bindings: Vec<(
        String,
        busbar_contract::plugin_settings::Settings,
        Result<busbar_kernel::config::secret::Held, String>,
    )>,
}
impl std::ops::Deref for TlsFixture {
    type Target = TlsCfg;
    fn deref(&self) -> &TlsCfg {
        &self.config
    }
}
impl TlsFixture {
    fn new(
        cert: Result<&str, &str>,
        key: Result<&str, &str>,
        ca: Option<Result<&str, &str>>,
    ) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut bindings = Vec::new();
        let mut bind = |role: &str, value: Result<&str, &str>| {
            let module = format!("test-tls-{id}-{role}");
            let settings: busbar_contract::plugin_settings::Settings =
                busbar_contract::json::parse_str(r#"{"descriptor":"PRIVATE_FIXTURE_DESCRIPTOR"}"#)
                    .unwrap();
            bindings.push((
                module.clone(),
                settings.clone(),
                value
                    .map(|s| busbar_kernel::config::secret::Held::new(s.as_bytes().to_vec()))
                    .map_err(str::to_owned),
            ));
            SecretRef::Source(busbar_contract::secret_ref::SourceReference { module, settings })
        };
        let config = TlsCfg {
            cert: bind("cert", cert),
            key: bind("key", key),
            client_ca: ca.map(|v| bind("ca", v)),
            client_auth: Default::default(),
        };
        Self { config, bindings }
    }
}
/// A bound fixture's `Err` is refused as `ERROR_KIND_INTERNAL`; a reference no fixture binds is
/// refused as `ERROR_KIND_NOT_FOUND`. The resolver relays only the class, never this text (SA-14),
/// so the class is what tells the two apart in an error.
fn fixture_resolver(tls: &TlsFixture) -> SecretResolver {
    use busbar_contract::secret::codes::{ERROR_KIND_INTERNAL, ERROR_KIND_NOT_FOUND};
    let bindings = tls.bindings.clone();
    SecretResolver::with_scoped_plugin(Box::new(move |module, settings, _| {
        match bindings
            .iter()
            .find(|(name, bound, _)| name == module && bound == settings)
        {
            Some((_, _, value)) => {
                value
                    .clone()
                    .map_err(|text| busbar_contract::secret::SecretRefused {
                        error_kind: ERROR_KIND_INTERNAL,
                        text,
                    })
            }
            None => Err(busbar_contract::secret::SecretRefused {
                error_kind: ERROR_KIND_NOT_FOUND,
                text: "unbound TLS fixture reference".into(),
            }),
        }
    }))
}
fn valid_tls_cfg() -> (TlsFixture, String) {
    let (cert, key) = gen_self_signed();
    (tls_cfg_from(&cert, &key, None), cert)
}

#[test]
fn pem_fixtures_are_explicitly_bound_without_an_ambient_source() {
    use busbar_contract::secret::SecretResolve;
    let (tls, _) = valid_tls_cfg();
    let resolver = fixture_resolver(&tls);
    build_server_config(&tls, &resolver).expect("the admitted PEM pair builds");
    let (other, _) = valid_tls_cfg();
    let error = resolver
        .resolve(&other.cert)
        .expect_err("another fixture is not admitted");
    assert!(error.contains(&other.cert.describe()), "{error}");
    assert!(
        error.contains(busbar_contract::secret::SecretRefused::class_text(
            busbar_contract::secret::codes::ERROR_KIND_NOT_FOUND
        )),
        "an unbound reference is refused as not found: {error}"
    );
    assert!(
        !error.contains("unbound TLS fixture reference"),
        "the source's own refusal text is never relayed (SA-14): {error}"
    );
    let mut wrong_module = tls.cert.clone();
    let SecretRef::Source(source) = &mut wrong_module else {
        unreachable!()
    };
    source.module = "unbound-source".into();
    assert!(resolver.resolve(&wrong_module).is_err());
    assert!(build_server_config(&tls, &SecretResolver::builtins_only()).is_err());
}

/// TLS is the default of the seam: a binding with no `tls:` config is refused, never handed a
/// plaintext wrap. A listener serves in the clear only through the root listener gate's explicit,
/// audited acceptance (`busbar_kernel::config::listener_acceptance`), never by omission here.
#[test]
fn prepare_without_tls_refuses_rather_than_serving_plaintext() {
    let resolver = SecretResolver::builtins_only();
    for capable in [true, false] {
        match prepare::<Duplex>("no-tls-binding", None, &resolver, capable) {
            Ok(_) => panic!("a binding with no TLS config was handed a plaintext wrap"),
            Err(e) => {
                let shown = e.to_string();
                assert!(shown.contains("no-tls-binding"), "{shown}");
                assert!(shown.contains("insecure_transport"), "{shown}");
            }
        }
        assert!(
            prepare_for_alpn::<Duplex>(
                "no-tls-binding",
                None,
                &resolver,
                capable,
                &[b"h2".as_slice()]
            )
            .is_err(),
            "the ALPN entry point holds the same default"
        );
    }
}

/// [`build_server_config`] builds a working `rustls::ServerConfig` from the operator's `tls:`
#[tokio::test]
async fn build_server_config_and_prepare_build_from_operator_config() {
    let (tls, _cert_pem) = valid_tls_cfg();
    let resolver = fixture_resolver(&tls);

    let config = build_server_config(&tls, &resolver).expect("valid self-signed cert/key");
    assert_eq!(
        config.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        "a TLS listener offers h2 then http/1.1 (owner ruling Q137, 2026-10-04)"
    );

    let security = prepare::<Duplex>("tls-binding", Some(&tls), &resolver, true)
        .expect("a capable transport + valid material must build the TLS wrap");

    drop(security);
}

#[test]
fn supplier_server_alpn_offer_is_preserved() {
    let (tls, _) = valid_tls_cfg();
    let resolver = fixture_resolver(&tls);
    for offer in [
        &[&b"http/1.1"[..]][..],
        &[&b"custom"[..], &b"h2"[..]][..],
        &[],
    ] {
        let config = crate::off_path::tls::build_server_config_for_alpn(
            "supplier-listener",
            &tls,
            &resolver,
            offer,
        )
        .expect("valid listener material");
        assert_eq!(
            config.alpn_protocols,
            offer.iter().map(|p| p.to_vec()).collect::<Vec<_>>()
        );
        prepare_for_alpn::<Duplex>("supplier-listener", Some(&tls), &resolver, true, offer)
            .expect("supplier offer must prepare");
    }
}

/// A syntactically invalid PEM cert errors with the cert named, not a panic — moved here verbatim
#[test]
fn malformed_cert_errors_clearly() {
    let (_c, key_pem) = gen_self_signed();
    let tls = tls_cfg_from("-----BEGIN CERTIFICATE-----\nnot base64\n", &key_pem, None);
    let err =
        build_server_config(&tls, &fixture_resolver(&tls)).expect_err("malformed cert must error");
    assert!(err.contains("cert"), "error must reference the cert: {err}");
}

/// An unavailable cert source errors naming the cert, its source and the refusal's class, rather
/// than panicking. The source's own refusal text is never relayed (SA-14).
#[test]
fn unavailable_cert_source_errors_clearly() {
    let tls = TlsFixture::new(
        Err("fixture cert unavailable"),
        Err("fixture key unavailable"),
        None,
    );
    let err = build_server_config(&tls, &fixture_resolver(&tls))
        .expect_err("unavailable cert source must error");
    assert!(
        err.contains("cert")
            && err.contains(&tls.cert.describe())
            && err.contains(busbar_contract::secret::SecretRefused::class_text(
                busbar_contract::secret::codes::ERROR_KIND_INTERNAL
            )),
        "error must identify the unavailable source and its refusal class: {err}"
    );
    assert!(
        !err.contains("fixture cert unavailable"),
        "the source's own refusal text is never relayed (SA-14): {err}"
    );
}

/// FAIL CLOSED: a `TLS`-configured binding handed to a transport that has not declared
#[tokio::test]
async fn prepare_fails_closed_when_transport_is_incapable() {
    let (tls, _cert_pem) = valid_tls_cfg();
    let resolver = fixture_resolver(&tls);

    let err = match prepare::<Duplex>("incapable-binding", Some(&tls), &resolver, false) {
        Ok(_) => panic!("an incapable transport must never receive a TLS wrap"),
        Err(e) => e,
    };
    assert_eq!(
        err,
        FailClosed::IncapableTransport {
            label: "incapable-binding".to_string()
        }
    );
}

/// FAIL CLOSED: a `TLS`-configured binding whose cert cannot be resolved must never fall back to
#[tokio::test]
async fn prepare_fails_closed_on_missing_cert() {
    let tls = TlsFixture::new(
        Err("fixture cert unavailable"),
        Err("fixture key unavailable"),
        None,
    );
    let resolver = fixture_resolver(&tls);

    let err = match prepare::<Duplex>("missing-cert-binding", Some(&tls), &resolver, true) {
        Ok(_) => panic!("a binding whose TLS material cannot be resolved must not come up"),
        Err(e) => e,
    };
    assert!(
        matches!(err, FailClosed::MaterialUnavailable { .. }),
        "expected MaterialUnavailable, got {err:?}"
    );
}

/// The TLS wrap really does run a rustls handshake and carry bytes over it — not just build a
#[tokio::test]
async fn tls_wrap_completes_a_real_handshake_and_carries_bytes() {
    let (tls, cert_pem) = valid_tls_cfg();
    let resolver = fixture_resolver(&tls);
    let security = prepare::<Duplex>("tls-binding", Some(&tls), &resolver, true)
        .expect("valid TLS config with a capable transport");

    let (server_io, client_io) = tokio::io::duplex(4096);

    let server_task = tokio::spawn(async move {
        let raw = TokioAsyncReadCompatExt::compat(server_io);
        let mut wrapped = security
            .wrap(crate::raw_progress::test_io(
                raw,
                crate::tls::tests::storage(),
            ))
            .await
            .expect("server handshake must succeed");
        let mut buf = [0u8; 5];
        futures::io::AsyncReadExt::read_exact(&mut wrapped, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"hello");
        futures::io::AsyncWriteExt::write_all(&mut wrapped, b"world")
            .await
            .unwrap();
        futures::io::AsyncWriteExt::flush(&mut wrapped)
            .await
            .unwrap();
    });

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client_config = std::sync::Arc::unwrap_or_clone(
        busbar_contract::crypto::tls::client_config(|b| {
            Ok(b.with_root_certificates(roots).with_no_client_auth())
        })
        .unwrap(),
    );
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_config));
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut client_stream = connector.connect(server_name, client_io).await.unwrap();

    client_stream.write_all(b"hello").await.unwrap();
    client_stream.flush().await.unwrap();
    let mut got = [0u8; 5];
    client_stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"world");

    server_task.await.unwrap();
}

/// Generate a CA and a leaf it signs for `sans`. Returns (ca_pem, leaf_cert_pem, leaf_key_pem).
fn gen_ca_and_leaf(sans: Vec<String>) -> (String, String, String) {
    use busbar_contract::crypto::testing::rcgen::{CertificateParams, IsCa, Issuer, KeyPair};
    let ca_kp = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let issuer = Issuer::from_params(&ca_params, ca_kp);
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(sans).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_kp, &issuer).unwrap();
    (ca_cert.pem(), leaf_cert.pem(), leaf_kp.serialize_pem())
}

/// TLS materials held by the neutral fixture resolver.
fn tls_cfg_from(cert: &str, key: &str, ca: Option<&str>) -> TlsFixture {
    TlsFixture::new(Ok(cert), Ok(key), ca.map(Ok))
}

/// A root store trusting exactly the certificates in `pem`.
fn roots_of(pem: &str) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    roots
}

/// The leaf DER of a PEM chain.
fn leaf_der(pem: &str) -> Vec<u8> {
    rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .expect("a certificate")
        .unwrap()
        .as_ref()
        .to_vec()
}

/// Pump one handshake round trip between `client` and `server` over in-memory buffers, surfacing
fn pump(
    client: &mut rustls::ClientConnection,
    server: &mut rustls::ServerConnection,
) -> Result<(), rustls::Error> {
    let mut to_server = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut to_server).unwrap();
    }
    let mut from_client = to_server.as_slice();
    while !from_client.is_empty() {
        server.read_tls(&mut from_client).unwrap();
        server.process_new_packets()?;
    }
    let mut to_client = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut to_client).unwrap();
    }
    let mut from_server = to_client.as_slice();
    while !from_server.is_empty() {
        client.read_tls(&mut from_server).unwrap();
        client.process_new_packets()?;
    }
    Ok(())
}

/// Drive a full handshake between `client_cfg` and `server_cfg`, offering `name` (an IP address
fn handshake(
    server_cfg: Arc<ServerConfig>,
    client_cfg: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
) -> Result<(rustls::ClientConnection, rustls::ServerConnection), rustls::Error> {
    let mut client = rustls::ClientConnection::new(client_cfg, name).unwrap();
    let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
    for _ in 0..16 {
        pump(&mut client, &mut server)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok((client, server));
        }
    }
    panic!("the handshake neither completed nor failed");
}

/// A client trusting exactly `ca_pem`, presenting no certificate.
fn anonymous_client(ca_pem: &str) -> Arc<rustls::ClientConfig> {
    busbar_contract::crypto::tls::client_config(|b| {
        Ok(b.with_root_certificates(roots_of(ca_pem))
            .with_no_client_auth())
    })
    .unwrap()
}

/// The listener has a key because this crate built one from the operator's config, and a real
#[test]
fn the_config_built_from_the_tls_block_serves_a_real_handshake_and_carries_bytes() {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_pem = cert.pem();
    let tls = tls_cfg_from(&cert_pem, &signing_key.serialize_pem(), None);
    let server_cfg =
        build_server_config(&tls, &fixture_resolver(&tls)).expect("a valid pair builds");

    let (mut client, mut server) = handshake(
        server_cfg,
        anonymous_client(&cert_pem),
        rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
    )
    .expect("a client trusting the configured certificate completes the handshake");

    let payload = b"served under the key the tls: block names";
    std::io::Write::write_all(&mut server.writer(), payload).unwrap();
    pump(&mut client, &mut server).unwrap();
    let mut got = vec![0u8; payload.len()];
    std::io::Read::read_exact(&mut client.reader(), &mut got).unwrap();
    assert_eq!(got.as_slice(), payload);
}

/// The client-cert verifier is the DIFFERENCE a `client_ca` makes, and the only way to see it is to
#[test]
fn only_the_mutual_tls_config_refuses_a_client_that_offers_no_certificate() {
    let (server_ca_pem, server_cert_pem, server_key_pem) =
        gen_ca_and_leaf(vec!["localhost".into()]);
    let (client_ca_pem, _client_leaf_pem, _client_key_pem) =
        gen_ca_and_leaf(vec!["busbar-client".into()]);
    let localhost = || rustls::pki_types::ServerName::try_from("localhost").unwrap();

    let tls = tls_cfg_from(&server_cert_pem, &server_key_pem, None);
    let server_only = build_server_config(&tls, &fixture_resolver(&tls)).unwrap();
    handshake(server_only, anonymous_client(&server_ca_pem), localhost())
        .expect("server-only TLS asks a client for nothing and completes");

    let tls = tls_cfg_from(&server_cert_pem, &server_key_pem, Some(&client_ca_pem));
    let mutual = build_server_config(&tls, &fixture_resolver(&tls)).unwrap();
    let err = handshake(mutual, anonymous_client(&server_ca_pem), localhost())
        .map(|_| ())
        .expect_err("mutual TLS means the client MUST present a certificate");
    assert!(
        matches!(err, rustls::Error::NoCertificatesPresented),
        "the handshake failed for the wrong reason: {err:?}"
    );
}

/// The fixture `fixture` with the `client_auth` mode `mode` written into its `tls:` block, parsed
/// from YAML exactly as an operator's file is. `mode: None` writes no `client_auth` key at all.
fn with_client_auth(fixture: TlsFixture, mode: Option<&str>) -> TlsFixture {
    let reference = |module: &str| {
        format!("{{ module: {module}, settings: {{ descriptor: PRIVATE_FIXTURE_DESCRIPTOR }} }}")
    };
    let mut yaml = format!(
        "cert: {}\nkey: {}\n",
        reference(&fixture.bindings[0].0),
        reference(&fixture.bindings[1].0)
    );
    if let Some(ca) = fixture.bindings.get(2) {
        yaml.push_str(&format!("client_ca: {}\n", reference(&ca.0)));
    }
    if let Some(mode) = mode {
        yaml.push_str(&format!("client_auth: {mode}\n"));
    }
    let config = busbar_contract::yaml::from_str::<TlsCfg>(&yaml)
        .unwrap_or_else(|e| panic!("the tls block parses: {e}\n{yaml}"));
    TlsFixture {
        config,
        bindings: fixture.bindings,
    }
}

/// `client_auth: optional` asks for a client certificate and verifies one that is offered, but lets
/// a client with none complete the handshake. A presented certificate is still checked against the
/// `client_ca`: one from another CA is refused.
#[test]
fn optional_client_auth_admits_an_anonymous_client_and_still_verifies_a_presented_certificate() {
    let (server_ca_pem, server_cert_pem, server_key_pem) =
        gen_ca_and_leaf(vec!["localhost".into()]);
    let (client_ca_pem, client_leaf_pem, client_key_pem) =
        gen_ca_and_leaf(vec!["busbar-client".into()]);
    let (_other_ca_pem, stranger_leaf_pem, stranger_key_pem) =
        gen_ca_and_leaf(vec!["busbar-client".into()]);
    let localhost = || rustls::pki_types::ServerName::try_from("localhost").unwrap();

    let tls = with_client_auth(
        tls_cfg_from(&server_cert_pem, &server_key_pem, Some(&client_ca_pem)),
        Some("optional"),
    );
    let config = build_server_config(&tls, &fixture_resolver(&tls)).unwrap();

    handshake(
        config.clone(),
        anonymous_client(&server_ca_pem),
        localhost(),
    )
    .expect("optional client auth admits a client that offers no certificate");
    let (_, server) = handshake(
        config.clone(),
        mtls_client(&server_ca_pem, &client_leaf_pem, &client_key_pem),
        localhost(),
    )
    .expect("optional client auth admits a certificate that chains to the client CA");
    assert_eq!(
        server.peer_certificates().map(|chain| chain.len()),
        Some(1),
        "the verified certificate is kept"
    );
    handshake(
        config,
        mtls_client(&server_ca_pem, &stranger_leaf_pem, &stranger_key_pem),
        localhost(),
    )
    .map(|_| ())
    .expect_err("a presented certificate that does not chain to the client CA is refused");
}

/// Required is the mode a `client_ca` gives when nothing else is said, and the one `client_auth:
/// required` names: both refuse a client that offers no certificate.
#[test]
fn required_client_auth_is_the_default_and_refuses_an_anonymous_client() {
    let (server_ca_pem, server_cert_pem, server_key_pem) =
        gen_ca_and_leaf(vec!["localhost".into()]);
    let (client_ca_pem, _client_leaf_pem, _client_key_pem) =
        gen_ca_and_leaf(vec!["busbar-client".into()]);
    let localhost = || rustls::pki_types::ServerName::try_from("localhost").unwrap();

    for mode in [None, Some("required")] {
        let tls = with_client_auth(
            tls_cfg_from(&server_cert_pem, &server_key_pem, Some(&client_ca_pem)),
            mode,
        );
        let config = build_server_config(&tls, &fixture_resolver(&tls)).unwrap();
        let err = handshake(config, anonymous_client(&server_ca_pem), localhost())
            .map(|_| ())
            .expect_err(
                "a client_ca without `optional` means the client MUST present a certificate",
            );
        assert!(
            matches!(err, rustls::Error::NoCertificatesPresented),
            "{mode:?}: the handshake failed for the wrong reason: {err:?}"
        );
    }
}

/// `optional` softens a client-certificate check, so without a `client_ca` there is no check to
/// soften: the block is refused, naming both keys, rather than quietly serving server-only TLS.
#[test]
fn optional_client_auth_without_a_client_ca_is_refused() {
    let (cert_pem, key_pem) = gen_self_signed();
    let tls = with_client_auth(tls_cfg_from(&cert_pem, &key_pem, None), Some("optional"));
    let err = build_server_config(&tls, &fixture_resolver(&tls))
        .expect_err("optional client auth with no client_ca is refused");
    assert!(err.contains("client_auth"), "{err}");
    assert!(err.contains("client_ca"), "{err}");
}

/// The mutual-TLS listener THROUGH THE WRAP: `prepare` hands back the `Tls` wrap for a `tls:` block
#[tokio::test]
async fn the_tls_wrap_serves_a_client_whose_certificate_chains_to_the_client_ca() {
    let (server_ca_pem, server_cert_pem, server_key_pem) =
        gen_ca_and_leaf(vec!["localhost".into()]);
    let (client_ca_pem, client_leaf_pem, client_key_pem) =
        gen_ca_and_leaf(vec!["busbar-client".into()]);
    let tls = tls_cfg_from(&server_cert_pem, &server_key_pem, Some(&client_ca_pem));
    let security = prepare::<Duplex>("mtls-binding", Some(&tls), &fixture_resolver(&tls), true)
        .expect("valid mutual TLS config with a capable transport");

    let expected_peer = leaf_der(&client_leaf_pem);
    let (server_io, client_io) = tokio::io::duplex(8192);
    let server_task = tokio::spawn(async move {
        let raw = TokioAsyncReadCompatExt::compat(server_io);
        let mut wrapped = security
            .wrap(crate::raw_progress::test_io(
                raw,
                crate::tls::tests::storage(),
            ))
            .await
            .expect("a client whose certificate chains to the client CA is served");
        assert_eq!(wrapped.peer_certificate.as_ref(), expected_peer.as_slice());
        let mut buf = [0u8; 4];
        futures::io::AsyncReadExt::read_exact(&mut wrapped, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"ping");
        futures::io::AsyncWriteExt::write_all(&mut wrapped, b"pong")
            .await
            .unwrap();
        futures::io::AsyncWriteExt::flush(&mut wrapped)
            .await
            .unwrap();
    });

    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(client_leaf_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(client_key_pem.as_bytes()).unwrap();
    let client_config = std::sync::Arc::unwrap_or_clone(
        busbar_contract::crypto::tls::client_config(|b| {
            b.with_root_certificates(roots_of(&server_ca_pem))
                .with_client_auth_cert(chain, key)
        })
        .unwrap(),
    );
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let mut client = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            client_io,
        )
        .await
        .expect("the mutual handshake completes");
    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let mut got = [0u8; 4];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"pong");
    server_task.await.unwrap();
}

/// What one served mutual-TLS accept left with the caller, measured while it is still held.
struct HeldAccept {
    alpn: usize,
    sni: usize,
    certificate: Vec<u8>,
    charged: usize,
}

/// A client trusting `server_ca_pem` and presenting `leaf_pem` under `key_pem`.
fn mtls_client(server_ca_pem: &str, leaf_pem: &str, key_pem: &str) -> Arc<rustls::ClientConfig> {
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(leaf_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    busbar_contract::crypto::tls::client_config(|b| {
        b.with_root_certificates(roots_of(server_ca_pem))
            .with_client_auth_cert(chain, key)
    })
    .unwrap()
}

/// One accept through `security` on a connection account of `budget`. The client stays open
/// until the server side has answered; only the server side's outcome is returned.
async fn mtls_accept_on(
    security: &Arc<Security<Duplex>>,
    client: &Arc<rustls::ClientConfig>,
    budget: &Arc<busbar_kernel::limits::process_admission::ProcessAdmission>,
) -> std::io::Result<HeldAccept> {
    use busbar_kernel::limits::process_admission::AdmissionClass;
    let (server_io, client_io) = tokio::io::duplex(8192);
    let security = security.clone();
    let storage = budget.connection_storage(AdmissionClass::Data);
    let account = budget.clone();
    let server = tokio::spawn(async move {
        let raw = TokioAsyncReadCompatExt::compat(server_io);
        let wrapped = security
            .wrap(crate::raw_progress::test_io(raw, storage))
            .await?;
        let charged = account.used().0;
        let handshake = wrapped
            .tls_handshake
            .as_ref()
            .expect("a TLS accept records its handshake");
        Ok::<_, std::io::Error>(HeldAccept {
            alpn: handshake.alpn().map_or(0, <[u8]>::len),
            sni: handshake.server_name().map_or(0, str::len),
            certificate: wrapped.peer_certificate.to_vec(),
            charged,
        })
    });
    let connector = tokio_rustls::TlsConnector::from(client.clone());
    let client = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            client_io,
        )
        .await;
    let served = server.await.unwrap();
    drop(client);
    served
}

/// The client's certificate is identity evidence a peer brings before any request: the wrap holds
/// it only in storage charged to the connection's account, reserved before the bytes are held.
/// A certificate the account cannot fund fails the accept the way an unfunded handshake capture
/// does, and leaves nothing charged.
#[tokio::test]
async fn the_mtls_wrap_charges_the_client_certificate_before_holding_it() {
    use busbar_kernel::limits::process_admission::ProcessAdmission;
    let (server_ca_pem, server_cert_pem, server_key_pem) =
        gen_ca_and_leaf(vec!["localhost".into()]);
    let (client_ca_pem, client_leaf_pem, client_key_pem) =
        gen_ca_and_leaf(vec!["busbar-client".into()]);
    let tls = tls_cfg_from(&server_cert_pem, &server_key_pem, Some(&client_ca_pem));
    let config = build_server_config(&tls, &fixture_resolver(&tls)).unwrap();
    let quote = busbar_contract::crypto::tls::write_progress::server_plan(&config).unwrap();
    let plan = quote.requested_bytes();
    // The output part is held from before the handshake until it completes, then returned: an
    // accepted connection rests holding only the fixed part and its facts.
    let output =
        busbar_contract::crypto::tls::write_progress::output_backing_bytes(&quote).unwrap();
    let security: Arc<Security<Duplex>> = Arc::new(Tls::new(config));
    let client = mtls_client(&server_ca_pem, &client_leaf_pem, &client_key_pem);
    let leaf = leaf_der(&client_leaf_pem);

    let ample = ProcessAdmission::with_limits(1, 1 << 20, 0);
    let held = mtls_accept_on(&security, &client, &ample)
        .await
        .expect("an account with room serves the accept");
    assert_eq!(held.certificate, leaf, "the leaf the handshake verified");
    // At the handshake's end the whole plan and the facts are held at once: the room it needs.
    let expected = plan + held.alpn + held.sni + leaf.len();
    assert_eq!(
        held.charged,
        expected - output,
        "charged while held: output plan {plan} less its output part {output} + ALPN {} + SNI {} \
         + certificate {}",
        held.alpn,
        held.sni,
        leaf.len()
    );
    assert_eq!(
        ample.used(),
        (0, 0),
        "all of it is released with the connection"
    );

    let limit = |bytes: usize| u32::try_from(bytes).unwrap();
    let short = ProcessAdmission::with_limits(1, limit(expected - 1), 0);
    let refused = match mtls_accept_on(&security, &client, &short).await {
        Ok(_) => panic!("an account one byte short of the certificate must refuse the accept"),
        Err(refused) => refused,
    };
    assert!(
        refused
            .get_ref()
            .is_some_and(|inner| inner.is::<busbar_contract::storage::StorageDenied>()),
        "refused as a storage denial: {refused:?}"
    );
    assert_eq!(
        short.used(),
        (0, 0),
        "a refused accept leaves nothing charged"
    );

    let exact = ProcessAdmission::with_limits(1, limit(expected), 0);
    mtls_accept_on(&security, &client, &exact)
        .await
        .expect("an account with exactly the certificate's room serves the accept");
}

/// A client CA that resolves to bytes with no certificate in it — an operator who pointed the
#[test]
fn a_client_ca_with_no_certificates_in_it_is_refused() {
    let (cert_pem, key_pem) = gen_self_signed();

    let tls = tls_cfg_from(&cert_pem, &key_pem, Some(&key_pem));
    let err = build_server_config(&tls, &fixture_resolver(&tls)).unwrap_err();
    assert!(err.contains("client_ca"), "{err}");
    assert!(err.contains("no CA certificates"), "{err}");
}

/// A certificate and a key that are not a pair are refused, naming both sources.
#[test]
fn mismatched_cert_and_key_pair_is_refused() {
    let (cert_pem, _key_pem) = gen_self_signed();
    let (_other_cert_pem, other_key_pem) = gen_self_signed();
    let tls = tls_cfg_from(&cert_pem, &other_key_pem, None);
    let err = build_server_config(&tls, &fixture_resolver(&tls)).unwrap_err();
    assert!(err.contains("not a valid pair"), "{err}");
}

/// A cert source with no certificate in it is refused with a clear message rather than an empty,
#[test]
fn empty_cert_chain_is_refused() {
    let (_cert_pem, key_pem) = gen_self_signed();
    let tls = tls_cfg_from("not a pem cert", &key_pem, None);
    let err = build_server_config(&tls, &fixture_resolver(&tls)).unwrap_err();
    assert!(err.contains("contains no certificates"), "{err}");
}

/// Which certificate a client that offers `name` is served, as the client saw it.
fn served_leaf(server_cfg: &Arc<ServerConfig>, name: &str) -> Vec<u8> {
    let (client, _server) = handshake(
        Arc::clone(server_cfg),
        accept_any_server_cert(),
        rustls::pki_types::ServerName::try_from(name.to_string()).unwrap(),
    )
    .expect("the handshake completes");
    client
        .peer_certificates()
        .expect("the client sees the server's certificate")[0]
        .as_ref()
        .to_vec()
}

/// A permissive verifier that only lets the chain parse — no root, no name check — for the two
/// cells below, where the client deliberately offers a name the certificate does not carry. What
/// they check is which certificate the listener SERVED, read off the client's view of the peer.
#[derive(Debug)]
struct AcceptAnyServerCert;
impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        busbar_contract::crypto::tls::signature_algorithms().supported_schemes()
    }
}

fn accept_any_server_cert() -> Arc<rustls::ClientConfig> {
    busbar_contract::crypto::tls::client_config(|b| {
        Ok(b.dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
            .with_no_client_auth())
    })
    .unwrap()
}

/// A client offering no SNI (a dial to a bare address offers none) is served the configured
#[test]
fn any_offered_name_or_none_is_served_the_configured_certificate() {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["configured.example".to_string()]).unwrap();
    let cert_pem = cert.pem();
    let tls = tls_cfg_from(&cert_pem, &signing_key.serialize_pem(), None);
    let server_cfg = build_server_config(&tls, &fixture_resolver(&tls)).unwrap();
    let configured = leaf_der(&cert_pem);

    assert_eq!(
        served_leaf(&server_cfg, "127.0.0.1"),
        configured,
        "no SNI offered: the configured certificate is served"
    );
    assert_eq!(
        served_leaf(&server_cfg, "nobody-configured-this.example"),
        configured,
        "an unknown name: the configured certificate is served, not a refusal"
    );
}

/// A client offering exactly `protocols` over ALPN, trusting exactly `ca_pem`.
fn offering(ca_pem: &str, protocols: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut config = std::sync::Arc::unwrap_or_clone(
        busbar_contract::crypto::tls::client_config(|b| {
            Ok(b.with_root_certificates(roots_of(ca_pem))
                .with_no_client_auth())
        })
        .unwrap(),
    );
    config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

/// The listener's config, built from the `tls:` block, negotiates `h2` with a client that offers it
#[test]
fn a_tls_listener_negotiates_h2_when_offered_and_http1_when_only_that_is_offered() {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.pem();
    let tls = tls_cfg_from(&cert_pem, &signing_key.serialize_pem(), None);
    let server_cfg = build_server_config(&tls, &fixture_resolver(&tls)).unwrap();
    let negotiated = |protocols: &[&[u8]]| {
        let (client, server) = handshake(
            Arc::clone(&server_cfg),
            offering(&cert_pem, protocols),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .expect("the handshake completes");
        assert_eq!(client.alpn_protocol(), server.alpn_protocol());
        server.alpn_protocol().map(<[u8]>::to_vec)
    };
    assert_eq!(
        negotiated(&[b"h2", b"http/1.1"]),
        Some(b"h2".to_vec()),
        "a client offering h2 speaks HTTP/2 over TLS (owner ruling Q137)"
    );
    assert_eq!(negotiated(&[b"h2"]), Some(b"h2".to_vec()));
    assert_eq!(
        negotiated(&[b"http/1.1"]),
        Some(b"http/1.1".to_vec()),
        "a client offering only http/1.1 is served HTTP/1.1, as in 1.5.5"
    );
    assert_eq!(
        negotiated(&[]),
        None,
        "a client offering no ALPN negotiates none"
    );
}

/// Drive the `Tls` wrap with a real client offering `protocols`, send `sent` once the handshake is
async fn wrap_and_read(
    protocols: &[&[u8]],
    sent: &'static [u8],
    want: usize,
) -> std::io::Result<Vec<u8>> {
    let (ca_pem, cert_pem, key_pem) = gen_ca_and_leaf(vec!["localhost".into()]);
    let tls = tls_cfg_from(&cert_pem, &key_pem, None);
    let security = prepare::<Duplex>("alpn-binding", Some(&tls), &fixture_resolver(&tls), true)
        .expect("valid TLS config with a capable transport");
    let (server_io, client_io) = tokio::io::duplex(8192);
    let server_task = tokio::spawn(async move {
        let raw = TokioAsyncReadCompatExt::compat(server_io);
        let mut wrapped = security
            .wrap(crate::raw_progress::test_io(
                raw,
                crate::tls::tests::storage(),
            ))
            .await?;
        let mut got = vec![0u8; want];
        futures::io::AsyncReadExt::read_exact(&mut wrapped, &mut got).await?;
        Ok::<_, std::io::Error>(got)
    });
    let connector = tokio_rustls::TlsConnector::from(offering(&ca_pem, protocols));
    let mut client = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            client_io,
        )
        .await
        .expect("the handshake completes");
    client.write_all(sent).await.unwrap();
    client.flush().await.unwrap();
    let served = server_task.await.unwrap();
    drop(client);
    served
}

/// The HTTP/2 connection preface (RFC 9113 §3.4) and the SETTINGS frame header a client sends after it.
const PREFACE_AND_SETTINGS: &[u8] =
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// h2spec http2/3.5/2 sends this instead of the preface.
const INVALID_PREFACE: &[u8] = b"INVALID CONNECTION PREFACE\r\n\r\n";

/// On an ALPN `h2` connection the preface and every byte after it reach the server unchanged.
#[tokio::test]
async fn an_h2_connection_that_opens_with_the_preface_is_served_its_bytes_unchanged() {
    let got = wrap_and_read(
        &[b"h2", b"http/1.1"],
        PREFACE_AND_SETTINGS,
        PREFACE_AND_SETTINGS.len(),
    )
    .await
    .expect("a correct preface is served");
    assert_eq!(got, PREFACE_AND_SETTINGS);
}

/// On an ALPN `h2` connection anything but the preface is a connection error (RFC 9113 §3.4): the
#[tokio::test]
async fn an_h2_connection_that_does_not_open_with_the_preface_is_closed() {
    for sent in [INVALID_PREFACE, &b"GET / HTTP/1.1\r\nhost: x\r\n\r\n"[..]] {
        let err = wrap_and_read(&[b"h2"], sent, sent.len())
            .await
            .expect_err("a known-h2 connection without the preface is not served");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    }
}

/// On an `http/1.1` connection (and one with no ALPN) the first bytes are not screened here: an
#[tokio::test]
async fn an_http1_connection_is_handed_its_bytes_unscreened() {
    for protocols in [&[&b"http/1.1"[..]][..], &[]] {
        let got = wrap_and_read(protocols, INVALID_PREFACE, INVALID_PREFACE.len())
            .await
            .expect("an HTTP/1 connection's bytes are the HTTP/1 server's to judge");
        assert_eq!(got, INVALID_PREFACE);
    }
}

/// A 2048-bit RSA key in PKCS#1 form (`BEGIN RSA PRIVATE KEY`) and its self-signed `localhost`
const PKCS1_KEY: &str = concat!(
    r#"
-----BEGIN RSA "#,
    r#"PRIVATE KEY-----
MIIEpAIBAAKCAQEAs9oZ0in3QFiWrn6yJWWSIzADITGmavfgWaH3H6iZ6Ot9ac5Z
mDqjP3gjFxAoyxAr1FfqsLP+rDkvnP9pu3N8gc8+dZbF1eUqG+8sybOMynzt5ZOV
vcaYEfZByugaq3ICJPqiJZ6CKfB8B3raNru+llshBUncgbuegQjGWa/3SO6Ekqf/
IAwPwaVH9489maeqzYjSYqkVdP3RYOBXfmAcPhWX805LCsdscuu7/ccCD9dRptET
WC5nl26afZ4g4qsdAg0aQ4SLXiLECMy+k1hor855pkQEia+fzCj/Tebvpmok3qT1
xImL33hgdIYGD5Lucnz4+c2THOpuMO2Q6IdJdQIDAQABAoIBAACttRSI6/ewYMiN
PMHDsjOOisU1PpwzxAb/oqHxaiCxnFRxqnr1v0BCXnT6MoYsJl7o+oy+ByqRoVS0
n58WvxMpB2pXw5GmGPJ/dRHgeH77YUl7xIA1Yo7bCG5cgDXdOoIlTHlXWGfbtSA1
EX7BCSeahWnPre/TyjfNG1NRgt2WITf3lBzHIbqv2TGjJeJ+SpNi0JfxBLDCPJo8
rZCadDnlPBE/skhd9xmF86pS0akY0sv9tKASbwecKdC5HrFU+f6AkUbnrB7qAOlj
BS8lVHFH7LerHH8jjNsvZi4x0bT/MGM4WiElPFgElaFadJ+B+4Wo0nsRvBoxUePY
qm47AfsCgYEA7kH8CDiP/0jw1r1YiHPfN3PTw2QGun8VbRN8SatzPbdwdVZMlvyQ
8xIGncD0bI4EmyCPVB7yfpL7xdzRXA2j5WrDhDcny+9yy4T5gKi9Ot3m9cq1SNXH
8lM2hRDTWcfl4obajqGAwV24WOKy5fX4TILMNYnP/HAA6/ffMFHMc/cCgYEAwT6z
QVD2uy30BURWu9tKUQQG748LfulGyM5lBx3X+lKepdammzg7s3bt5V5gzimNTA8c
GkhvxtYw4VuzsZYyubEHdS5Ai/+iXLKEo1nIZGwbMMKWlBmioKXImzHMO18uYaOQ
F57uNlhQ342YKnHMVIeYJWwozUODAEk0Db36+vMCgYBkvwITd9dr2yv7oZUOHfEF
QbUJqgIuWg51UQf9HsJcFnU3KIa6UZH5NmYVzsGMJYFNFzeEGpHvc7eCsxzUD/B9
0edawPfTBC1GYbQe8zsQ6UQAKvb9FWi2zvj+y16TWDOc1ekU5rXLDhYlf7amBpw3
vhcbjGqmE7ZQEUAO7ofFgQKBgQC7RiBB9EyoKWiKkifb9jCXQufV0TK60yeeAyc1
Nl7QYLEO1m6vjleNHHyABG6cXPhp9VquvfRVJc5JF62VNJIEEuO/VAuJoTufygFw
rNnfOEVBg9KZxB4uwXsfq6rY/uzcAr7ppUQFtqDphTcqKw5x/NYdriv8gKi75jVj
+/D2sQKBgQCIfxSmQXNqJnY0Zu/zCXPpqSX0T4nwGr9RO7JtHnttLkOzi7RNskMj
XzNgxXGrqXQeVdQYkRInAd66oZ1GK9Loi1aS2ub+Z8aam8tPoPI2NAkPyELegsKb
Uf7KmswvCv4AmC0Gsu4UkU9y5awTSarcGLhLFEjOwR1BEHa4F8ns/g==
-----END RSA PRIVATE KEY-----
"#
);

const PKCS1_CERT: &str = r#"
-----BEGIN CERTIFICATE-----
MIIDADCCAeigAwIBAgIUdbNCjZ6s73xWu8PxqXRgWkB7akEwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTAyOTA0NTYxNloYDzIxMjYx
MDA1MDQ1NjE2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQCz2hnSKfdAWJaufrIlZZIjMAMhMaZq9+BZofcfqJno
631pzlmYOqM/eCMXECjLECvUV+qws/6sOS+c/2m7c3yBzz51lsXV5Sob7yzJs4zK
fO3lk5W9xpgR9kHK6BqrcgIk+qIlnoIp8HwHeto2u76WWyEFSdyBu56BCMZZr/dI
7oSSp/8gDA/BpUf3jz2Zp6rNiNJiqRV0/dFg4Fd+YBw+FZfzTksKx2xy67v9xwIP
11Gm0RNYLmeXbpp9niDiqx0CDRpDhIteIsQIzL6TWGivznmmRASJr5/MKP9N5u+m
aiTepPXEiYvfeGB0hgYPku5yfPj5zZMc6m4w7ZDoh0l1AgMBAAGjSDBGMB0GA1Ud
DgQWBBRwt7BE9RfnoqgHERHu60zOVZKA4zAPBgNVHRMBAf8EBTADAQH/MBQGA1Ud
EQQNMAuCCWxvY2FsaG9zdDANBgkqhkiG9w0BAQsFAAOCAQEAIvuAoxcIUawWG+om
rwIOR3MXtc3wuh3ewVfXa2fRKnc7XZhVqDQC41GdOPW09N9B1H6Lpr09sZzNFor+
GbS9vYXghECueG7TqKRsvwTiD0mMMSwBlhEeovEVJqRmDnhkdIwW4iCLGfW+RRJm
Zw9Cyky2T3KzThMxkn0uB2IIJYIU5fB2Fo0HsO4Mw49VFqMfdZjO86B5UsJ8cxh2
uQ5ft4Z1e8ynzVSyGl9TqYoKHT5Uhhq+j6lrh2PZQrH5sgP51kZlONxWbg5KW5La
aQkjH8c7ybL8SH2LZI+KowOXUAXnmQs3OLX5So7zDHex4jrhMmPXlljc9AomCERc
6bzYUA==
-----END CERTIFICATE-----
"#;

/// A P-256 key in SEC1 form (`BEGIN EC PRIVATE KEY`, `openssl ecparam -genkey -noout`) and its self-signed
const SEC1_KEY: &str = concat!(
    r#"
-----BEGIN EC "#,
    r#"PRIVATE KEY-----
MHcCAQEEIGSc6UoTXkJyPydWn7C2uys0D6/ygo6kL2PMn3GfkwYxoAoGCCqGSM49
AwEHoUQDQgAENek//8jDylYZw2mFD0SmSZWIuzfP/GuX4eV5xiZ7mML+yc5l9i2U
lM9zpJwtJ7LAsfn18wWrEtoT4nlpikBYhQ==
-----END EC PRIVATE KEY-----
"#
);

const SEC1_CERT: &str = r#"
-----BEGIN CERTIFICATE-----
MIIBdDCCARqgAwIBAgIUHcSILYitnuK4r3xpF84yvDppL6swCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTAyOTA0NTYxNloYDzIxMjYxMDA1
MDQ1NjE2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQ16T//yMPKVhnDaYUPRKZJlYi7N8/8a5fh5XnGJnuYwv7JzmX2LZSU
z3OknC0nssCx+fXzBasS2hPieWmKQFiFo0gwRjAdBgNVHQ4EFgQUzgCZYkr3/wU5
Ol5myjruBu14DlAwDwYDVR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhv
c3QwCgYIKoZIzj0EAwIDSAAwRQIhALd6awZGREb16KeTvlnLwZ9GxMfqeYfGyVc/
T2oQ/ubQAiBqi7uw7oUthq1/KJLtHYXa4UfAUmO9ZL2ZlSaJfVniUA==
-----END CERTIFICATE-----
"#;

/// PKCS#1 (RSA) and SEC1 (EC) keys build a server config, and the config serves the certificate
#[test]
fn pkcs1_and_sec1_keys_build_a_server_config() {
    assert!(
        PKCS1_KEY.contains("BEGIN RSA PRIVATE KEY"),
        "fixture is PKCS#1"
    );
    assert!(SEC1_KEY.contains("BEGIN EC PRIVATE KEY"), "fixture is SEC1");
    for (what, cert, key) in [
        ("PKCS#1", PKCS1_CERT.trim(), PKCS1_KEY.trim()),
        ("SEC1", SEC1_CERT.trim(), SEC1_KEY.trim()),
    ] {
        let tls = tls_cfg_from(cert, key, None);
        let server_cfg = build_server_config(&tls, &fixture_resolver(&tls))
            .unwrap_or_else(|e| panic!("a {what} key must build a server config: {e}"));
        assert_eq!(
            served_leaf(&server_cfg, "localhost"),
            leaf_der(cert),
            "{what}: the config serves the certificate its key belongs to"
        );
    }
}

/// A refused key or client CA names its public source without exposing settings or material.
#[test]
fn a_bad_key_or_client_ca_names_its_source_and_never_settings_or_bytes() {
    use base64::Engine;
    const MARKER: &str = "SECRETMARKERBYTES-0123456789";
    let b64 = base64::engine::general_purpose::STANDARD.encode(MARKER);
    let section = |label: &str, body: &str| {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    };
    let (cert_pem, key_pem) = gen_self_signed();

    let mut cases: Vec<(&str, TlsFixture, String)> = Vec::new();
    for (label, body) in [
        ("PRIVATE KEY", b64.as_str()),
        ("PRIVATE KEY", MARKER),
        ("RSA PRIVATE KEY", b64.as_str()),
        ("EC PRIVATE KEY", b64.as_str()),
        ("CERTIFICATE", b64.as_str()),
    ] {
        let tls = tls_cfg_from(&cert_pem, &section(label, body), None);
        let source = tls.key.describe();
        cases.push(("key", tls, source));
    }
    for (label, body) in [("CERTIFICATE", b64.as_str()), ("PRIVATE KEY", b64.as_str())] {
        let tls = tls_cfg_from(&cert_pem, &key_pem, Some(&section(label, body)));
        let source = tls.client_ca.as_ref().unwrap().describe();
        cases.push(("client_ca", tls, source));
    }
    for (field, tls, source) in cases {
        let err = build_server_config(&tls, &fixture_resolver(&tls))
            .expect_err("a bad key or client CA is refused");
        assert!(
            err.contains(field),
            "{field}: the error names the field: {err}"
        );
        assert!(
            err.contains(&source),
            "{field}: the error names the source {source}: {err}"
        );
        assert!(
            !err.contains("PRIVATE_FIXTURE_DESCRIPTOR"),
            "{field}: settings echoed: {err}"
        );
        assert!(!err.contains(MARKER), "{field}: raw bytes echoed: {err}");
        assert!(!err.contains(&b64), "{field}: encoded bytes echoed: {err}");
    }
}

// A real process account supplies the fixture's pre-request connection source.
pub(super) fn storage() -> busbar_contract::storage::StorageSource {
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    ProcessAdmission::new(0).connection_storage(AdmissionClass::Data)
}

/// SECRETS-AUDIT SA-4: a listener key and a client identity's key leave no copy once dropped. The
/// client identity's DER is the one parse, moved into the identity's wiping holder (no second
/// `to_vec` copy, no unwiped `PrivateKeyDer`); a listener key read before the binding is refused
/// (an unreadable `client_ca`) is wiped on that exit. Linux only (A23).
#[test]
fn a_listener_or_client_identity_key_leaves_no_copy_once_dropped() {
    use base64::Engine as _;
    use busbar_contract::canary_scan::WipeProof;

    /// A PEM private-key section whose DER is the proof's payload (PEM decoding does not judge the
    /// DER), so the decoded key carries the canary and the PEM text does not.
    fn key_pem(proof: &WipeProof) -> String {
        let payload = proof.payload();
        let b64 = base64::engine::general_purpose::STANDARD.encode(payload.as_slice());
        format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
    }
    let (cert, _) = gen_self_signed();

    let proof = WipeProof::new();
    {
        let tls = tls_cfg_from(&cert, &key_pem(&proof), None);
        let resolver = fixture_resolver(&tls);
        let identity =
            client_identity(&resolver, &tls.cert, &tls.key).expect("the identity is read");
        assert!(!identity
            .private_key
            .expose(&busbar_kernel::seal::lend())
            .is_empty());
        drop(identity);
    }
    proof.assert_absent("a client identity's key and every parse of it");

    let proof = WipeProof::new();
    {
        let tls = tls_cfg_from(&cert, &key_pem(&proof), Some("not a CA bundle"));
        let resolver = fixture_resolver(&tls);
        let err = build_server_config(&tls, &resolver).expect_err("the client_ca is refused");
        assert!(err.contains("client_ca"), "{err}");
    }
    proof.assert_absent("a listener key read before the binding is refused");
}

/// A client trusting exactly `ca_pem` that speaks only `version`, on the facade's own provider.
fn client_speaking(
    ca_pem: &str,
    version: &'static rustls::SupportedProtocolVersion,
) -> Arc<rustls::ClientConfig> {
    let facade = anonymous_client(ca_pem);
    let config = rustls::ClientConfig::builder_with_provider(facade.crypto_provider().clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots_of(ca_pem))
        .with_no_client_auth();
    Arc::new(config)
}

/// Connect once and drain the server's post-handshake messages (TLS 1.3 NewSessionTicket), then
/// say how the client connected.
fn connect_kind(
    server_cfg: &Arc<ServerConfig>,
    client_cfg: &Arc<rustls::ClientConfig>,
) -> rustls::HandshakeKind {
    let (mut client, mut server) = handshake(
        Arc::clone(server_cfg),
        Arc::clone(client_cfg),
        rustls::pki_types::ServerName::try_from("localhost").unwrap(),
    )
    .expect("the handshake completes");
    pump(&mut client, &mut server).unwrap();
    client.handshake_kind().expect("the handshake finished")
}

/// TRANSPORT-TLS T1 (LINT-RULES R56/R57): a listener's binding issues session tickets under its OWN
/// `ListenerTickets` (per-listener key domain, the 6 h age the facade enforces and advertises,
/// key-failure WARN). The production path (`off_path::tls::prepare`, once per binding) installs
/// them: a TLS 1.2 client is sent a `session_ticket` and a TLS 1.3 client a stateless PSK ticket,
/// each resumes on that listener with no server-side session store, and a ticket another binding
/// sealed opens nothing here, even from the same `tls:` block.
#[test]
fn a_tls_listener_issues_and_resumes_its_own_session_tickets() {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.pem();
    let tls = tls_cfg_from(&cert_pem, &signing_key.serialize_pem(), None);
    let resolver = fixture_resolver(&tls);
    let binding = |label: &str| {
        let built = crate::off_path::tls::prepare(label, Some(&tls), &resolver, true)
            .expect("a capable transport + valid material builds the TLS wrap");
        // Stateless only: with no session store, only a ticket can resume.
        let mut config = ServerConfig::clone(&built.config);
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        (built.config, Arc::new(config))
    };
    let (data_built, data) = binding("data");
    let (_, admin) = binding("admin");
    assert!(
        data_built.ticketer.enabled(),
        "the listener's config carries a ticketer (TRANSPORT-TLS T1)"
    );
    assert_eq!(
        u64::from(data_built.ticketer.lifetime()),
        busbar_contract::crypto::tls::TICKET_MAX_AGE.as_secs(),
        "the advertised ticket lifetime is the ListenerTickets age the facade enforces"
    );
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let client = client_speaking(&cert_pem, version);
        assert_eq!(connect_kind(&data, &client), rustls::HandshakeKind::Full);
        assert_eq!(
            connect_kind(&data, &client),
            rustls::HandshakeKind::Resumed,
            "{version:?}: the listener's ticket resumes on that listener"
        );
        assert_eq!(
            connect_kind(&admin, &client),
            rustls::HandshakeKind::Full,
            "{version:?}: another binding's ticket opens nothing (R56: one key domain per listener)"
        );
    }
}
