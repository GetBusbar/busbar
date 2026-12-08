// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-FETCH-LIVE: a plugin's FETCH to a case's loopback origin leaves the test host for a real server through the
//! engine's own FETCH transport (`busbar_plugin_test::live_fetch`, busbar-plugin-conformance `needs.fetch_live`),
//! with the trust anchor core bound for the plugin's `$trust` handle; and core's REAL config binder refuses a token
//! written inline as a literal before any FETCH. The other side is the reference caller
//! (`fixtures/ref_trust_fetch.rs`), shaped as busbar-secret-vault's read.
//!
//! What is proven here:
//! - with the server's private CA at the plugin's D_TRUST_PATH, the FETCH verifies the server, sends the token core
//!   resolved and hands the plugin the server's answer;
//! - without it, the same FETCH fails TLS against the public roots and the server never sees a request;
//! - a live origin is a loopback IP literal with its port and nothing else, and a URL is live or scripted, never
//!   both;
//! - a token written as a literal string is refused by core's binder (`busbar_kernel::plugin_config::Binder`), the
//!   literal is in no refusal text, and nothing was fetched.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_contract::plugin_settings::sugar_words::REWRITE_SUGAR;
use busbar_contract::secret_ref::Sugars;
use busbar_kernel::plugin_config::Binder;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::live_fetch::LiveFetch;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::binder::ConfigBinder;
use busbar_ports::CallCx;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ref_trust_fetch;

/// The token custody resolves for `/token`; the server answers only a request that carries it.
const TOKEN: &[u8] = b"s.live-fixture-token-4b1d";
/// What the server answers a request that carries the token.
const ANSWER: &[u8] = b"live-kv2-value";

fn cx() -> CallCx {
    CallCx {
        request_id: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        stack: Default::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

/// A self-signed certificate for `127.0.0.1` (its own root) and its key, both PEM.
fn certificate() -> (String, String) {
    let busbar_contract::crypto::testing::rcgen::CertifiedKey { cert, signing_key } =
        busbar_contract::crypto::testing::rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".into(),
            "localhost".into(),
        ])
        .expect("a test certificate");
    (cert.pem(), signing_key.serialize_pem())
}

/// The requests the server read in full, and how many carried the token.
#[derive(Default)]
struct Heard {
    requests: AtomicUsize,
    with_token: AtomicUsize,
}

/// One HTTPS server on 127.0.0.1 serving `pem`/`key` on its own thread and runtime (the harness's runtime runs only
/// inside its calls): it answers every request `200` with [`ANSWER`] when the request carries [`TOKEN`] as
/// `x-fixture-token`, else `403`.
fn serve(pem: &str, key: &str) -> (std::net::SocketAddr, Arc<Heard>) {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let chain = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("the certificate");
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("the key");
    let config = busbar_contract::crypto::tls::server_config(move |builder| {
        builder.with_no_client_auth().with_single_cert(chain, key)
    })
    .expect("a server config");
    let heard = Arc::new(Heard::default());
    let counted = Arc::clone(&heard);
    let (bound, addr) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a server runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("a loopback listener");
            bound
                .send(listener.local_addr().expect("its address"))
                .expect("the test waits for the address");
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
                let heard = Arc::clone(&counted);
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut request = Vec::new();
                    let mut bytes = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut bytes).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&bytes[..n]),
                        }
                    }
                    heard.requests.fetch_add(1, Ordering::SeqCst);
                    let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    let token = format!(
                        "x-fixture-token: {}\r\n",
                        String::from_utf8_lossy(TOKEN).to_ascii_lowercase()
                    );
                    let reply = if text.contains(&token) {
                        heard.with_token.fetch_add(1, Ordering::SeqCst);
                        [
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                ANSWER.len()
                            )
                            .into_bytes(),
                            ANSWER.to_vec(),
                        ]
                        .concat()
                    } else {
                        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_vec()
                    };
                    let _ = stream.write_all(&reply).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
    });
    (addr.recv().expect("the server's address"), heard)
}

/// The reference's settings: the server's origin, a token reference and, when given, the CA PEM at `/ca`.
fn settings(addr: std::net::SocketAddr, ca: Option<&str>) -> Vec<u8> {
    let ca = ca.map_or(String::new(), |pem| {
        format!(r#","ca":"{}""#, pem.replace('\n', "\\n"))
    });
    format!(
        r#"{{"addr":"https://{addr}","token":{{"module":"fixture-source","settings":{{"name":"t"}}}}{ca}}}"#
    )
    .into_bytes()
}

/// FakeNeeds that resolve `/token` and carry every FETCH to `addr` over the live target.
fn live_needs(addr: std::net::SocketAddr) -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret("/token", TOKEN);
    let live = LiveFetch::new(&[format!("https://{addr}")]).expect("a loopback origin");
    needs
        .with_live_fetch(live)
        .expect("no scripted FETCH overlaps it")
}

#[test]
fn a_live_fetch_verifies_the_server_by_the_bound_anchor_and_answers_its_body() {
    let (pem, key) = certificate();
    let (addr, heard) = serve(&pem, &key);
    let h = Harness::admit(ref_trust_fetch::PLUGIN.plugin(), live_needs(addr))
        .expect("the reference is admitted");
    let port = h
        .open_secret("trust-fetch", &settings(addr, Some(&pem)))
        .expect("opens with the CA bound");
    let answer = h
        .block_on(port.resolve(cx(), br#"{"path":"/v1/secret/data/live"}"#))
        .expect("the live FETCH answers");
    assert_eq!(answer.value.as_slice(), ANSWER);
    assert_eq!(heard.requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        heard.with_token.load(Ordering::SeqCst),
        1,
        "the token custody resolved reached the server"
    );
    let seen = h.seen();
    assert_eq!(seen.len(), 1);
    let url = format!("https://{addr}/v1/secret/data/live");
    assert_eq!(
        (seen[0].op, seen[0].dest.as_str(), seen[0].tls),
        ("fetch", url.as_str(), true)
    );
}

#[test]
fn without_the_anchor_the_live_fetch_fails_tls_and_the_server_hears_nothing() {
    let (pem, key) = certificate();
    let (addr, heard) = serve(&pem, &key);
    let h = Harness::admit(ref_trust_fetch::PLUGIN.plugin(), live_needs(addr))
        .expect("the reference is admitted");
    let port = h
        .open_secret("trust-fetch", &settings(addr, None))
        .expect("opens with no CA");
    let answer = h.block_on(port.resolve(cx(), br#"{"path":"/v1/secret/data/live"}"#));
    assert!(
        answer.is_err(),
        "a server no bound anchor or public root vouches for is never trusted"
    );
    assert_eq!(
        heard.requests.load(Ordering::SeqCst),
        0,
        "no request crossed a failed handshake"
    );
}

#[test]
fn a_live_origin_is_a_loopback_ip_literal_with_its_port() {
    for good in [
        "https://127.0.0.1:8200",
        "http://127.0.0.1:8200/",
        "https://[::1]:8200",
    ] {
        assert!(
            LiveFetch::new(&[good.to_owned()]).is_ok(),
            "{good} is a live origin"
        );
    }
    for bad in [
        "https://vault.example:8200",
        "https://10.0.0.7:8200",
        "https://127.0.0.1",
        "https://127.0.0.1:0",
        "https://127.0.0.1:8200/v1",
        "ftp://127.0.0.1:8200",
        "127.0.0.1:8200",
        "https://user@127.0.0.1:8200",
    ] {
        assert!(
            LiveFetch::new(&[bad.to_owned()]).is_err(),
            "{bad} is not a live origin"
        );
    }
    assert!(LiveFetch::new(&[]).is_err(), "at least one origin");
    assert!(
        LiveFetch::new(&[
            "https://127.0.0.1:8200".to_owned(),
            "https://127.0.0.1:8200/".to_owned()
        ])
        .is_err(),
        "an origin is stated once"
    );
    let live = LiveFetch::new(&["https://127.0.0.1:8200".to_owned()]).expect("an origin");
    assert!(live.carries("https://127.0.0.1:8200/v1/secret/data/x?version=2"));
    assert!(!live.carries("http://127.0.0.1:8200/v1/secret/data/x"));
    assert!(!live.carries("https://127.0.0.1:8201/v1/secret/data/x"));
    assert!(!live.carries("https://localhost:8200/v1/secret/data/x"));
    let mut scripted = FakeNeeds::new();
    scripted.fetch(
        "GET",
        "https://127.0.0.1:8200/v1/secret/data/x",
        200,
        &[],
        b"{}",
    );
    assert!(
        scripted.with_live_fetch(live).is_err(),
        "a URL is live or scripted, never both"
    );
}

fn core_binder() -> Arc<dyn ConfigBinder> {
    let mut sugars = Sugars::default();
    sugars
        .declare(
            "busbar-secret-env",
            &[(REWRITE_SUGAR, "env".into(), "name".into())],
        )
        .expect("one shorthand");
    Arc::new(Binder::new(Arc::new(sugars), Vec::new()))
}

#[test]
fn an_inline_literal_token_is_refused_by_cores_binder_before_any_fetch() {
    const LITERAL: &str = "s.inline-literal-token-9e2a";
    let mut needs = FakeNeeds::new();
    needs.fetch(
        "GET",
        "https://127.0.0.1:8200/v1/secret/data/x",
        200,
        &[],
        b"{}",
    );
    let h = Harness::admit_with_binder(ref_trust_fetch::PLUGIN.plugin(), needs, core_binder())
        .expect("the reference is admitted");
    let refused = h.open_secret(
        "trust-fetch",
        format!(r#"{{"addr":"https://127.0.0.1:8200","token":"{LITERAL}"}}"#).as_bytes(),
    );
    let Err(refused) = refused else {
        panic!("a literal token at the D_SECRET_PATH opens");
    };
    let text = format!("{refused:?}");
    assert!(
        !text.contains(LITERAL) && !text.contains("9e2a"),
        "the refusal echoes the literal: {text}"
    );
    assert!(
        text.contains("/token is not a secret reference"),
        "the refusal names the setting: {text}"
    );
    for refusal in h.refusals() {
        assert!(
            !refusal.contains(LITERAL),
            "a noted refusal echoes the literal"
        );
    }
    assert!(h.seen().is_empty(), "nothing was fetched");
    assert!(h.needs().fetched().is_empty(), "no request was made");
}
