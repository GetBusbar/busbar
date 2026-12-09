// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The production Need I/O on loopback listeners in this process: plaintext and TLS dials, reads
//! and writes under their deadlines, the pooled-conn health check, STARTTLS, and the trust the
//! client config is built from.

use std::net::SocketAddr;
use std::sync::Arc;

use busbar_contract::crypto::testing::rcgen;
use busbar_contract::secure::SecureVec;
use busbar_kernel::plugin_config::TrustAnchor;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;

const BUDGET: Duration = Duration::from_secs(5);

/// Assert the fixed echo even when the stream returns it over several reads.
async fn assert_hello_echo(io: &ConnectorIo, conn: &mut Stream) {
    let expected = b"hello";
    let deadline = std::time::Instant::now() + BUDGET;
    let mut buf = [0u8; 16];
    let mut read = 0;
    while read < expected.len() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(!remaining.is_zero(), "the echo exceeded its read budget");
        let n = io
            .read(conn, &mut buf[read..], remaining)
            .await
            .expect("read the echo within its budget");
        assert_ne!(n, 0, "the peer closed before sending the whole echo");
        read += n;
    }
    assert_eq!(&buf[..read], expected);
}

async fn listener() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}

fn plain(addrs: &[SocketAddr]) -> Dial<'_> {
    Dial {
        instance: 7,
        dest: "upstream.test:443",
        route: super::super::judge::Route {
            addrs: addrs.to_vec(),
            tunnel: None,
        },
        unix: None,
        tls: None,
        timeout: BUDGET,
    }
}

/// A CA and an acceptor for a leaf it signs for `sans`, offering ALPN `h2`.
fn tls_server(sans: &[&str]) -> (Vec<u8>, TlsAcceptor) {
    use busbar_contract::crypto::testing::rcgen::{CertificateParams, IsCa, Issuer, KeyPair};
    let ca_kp = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let issuer = Issuer::from_params(&ca_params, ca_kp);
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()).unwrap();
    let leaf = leaf_params.signed_by(&leaf_kp, &issuer).unwrap();
    let key = PrivateKeyDer::from_pem_slice(leaf_kp.serialize_pem().as_bytes()).unwrap();
    let chain = vec![CertificateDer::from(leaf.der().to_vec())];
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(chain, key)
    })
    .unwrap();
    let mut config = Arc::unwrap_or_clone(config);
    config.alpn_protocols = vec![b"h2".to_vec()];
    (ca_cert.der().to_vec(), TlsAcceptor::from(Arc::new(config)))
}

fn anchor(ca: Vec<u8>) -> Arc<TrustAnchor> {
    Arc::new(TrustAnchor {
        der: vec![ca],
        sha256: [7; 32],
    })
}

fn plan<'a>(sni: &'a str, trust: Option<Arc<TrustAnchor>>, waive: bool) -> TlsPlan<'a> {
    TlsPlan {
        sni,
        alpn: "h2",
        trust,
        cert: None,
        waive,
    }
}

/// Echo five bytes over TLS, then hang up.
fn serve_tls_echo(l: TcpListener, acceptor: TlsAcceptor) {
    tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let Ok(mut s) = acceptor.accept(s).await else {
            return;
        };
        let mut b = [0u8; 5];
        if s.read_exact(&mut b).await.is_ok() {
            let _ = s.write_all(&b).await;
            let _ = s.flush().await;
        }
    });
}

#[tokio::test]
async fn a_plain_dial_writes_and_reads_what_a_loopback_peer_echoes() {
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
    });
    let io = test_io();
    let addrs = [addr];
    let mut d = io.dial(plain(&addrs)).await.unwrap();
    assert_eq!(&*d.alpn, "");
    assert!(!d.resumed);
    assert_eq!(io.write(&mut d.conn, b"hello", BUDGET).await, Ok(5));
    assert_hello_echo(&io, &mut d.conn).await;
}

#[tokio::test]
async fn a_dial_nobody_answers_is_unavailable() {
    let (l, addr) = listener().await;
    drop(l);
    let io = test_io();
    let addrs = [addr];
    assert_eq!(
        io.dial(plain(&addrs)).await.err(),
        Some(NeedErr::Unavailable)
    );
}

#[tokio::test]
async fn the_next_admitted_address_is_tried_when_the_first_refuses() {
    let (dead, gone) = listener().await;
    drop(dead);
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let _held = l.accept().await.unwrap();
        tokio::time::sleep(BUDGET).await;
    });
    let io = test_io();
    let addrs = [gone, addr];
    assert!(io.dial(plain(&addrs)).await.is_ok());
}

#[tokio::test]
async fn a_dial_with_nowhere_to_go_is_invalid() {
    let io = test_io();
    assert_eq!(io.dial(plain(&[])).await.err(), Some(NeedErr::Invalid));
}

#[tokio::test]
async fn a_read_the_peer_never_answers_times_out() {
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let _held = l.accept().await.unwrap();
        tokio::time::sleep(BUDGET).await;
    });
    let io = test_io();
    let addrs = [addr];
    let mut d = io.dial(plain(&addrs)).await.unwrap();
    let mut buf = [0u8; 8];
    let got = io
        .read(&mut d.conn, &mut buf, Duration::from_millis(50))
        .await;
    assert_eq!(got, Err(NeedErr::Timeout));
}

#[tokio::test]
async fn a_peer_that_hangs_up_reads_as_end_of_stream() {
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        drop(l.accept().await.unwrap());
    });
    let io = test_io();
    let addrs = [addr];
    let mut d = io.dial(plain(&addrs)).await.unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(io.read(&mut d.conn, &mut buf, BUDGET).await, Ok(0));
}

#[tokio::test]
async fn a_conn_is_healthy_only_while_idle_and_open() {
    let (l, addr) = listener().await;
    let (go, wake) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = wake.await;
        s.write_all(b"x").await.unwrap();
        // Then hold it open until the test is done with it.
        tokio::time::sleep(BUDGET).await;
    });
    let io = test_io();
    let addrs = [addr];
    let d = io.dial(plain(&addrs)).await.unwrap();
    assert!(
        io.healthy(&d.conn),
        "a fresh conn with nothing waiting is good"
    );
    go.send(()).unwrap();
    let mut spent = 0;
    while io.healthy(&d.conn) {
        spent += 1;
        assert!(spent < 400, "the unread byte never showed");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_conn_the_peer_closed_is_not_healthy() {
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        drop(l.accept().await.unwrap());
    });
    let io = test_io();
    let addrs = [addr];
    let d = io.dial(plain(&addrs)).await.unwrap();
    let mut spent = 0;
    while io.healthy(&d.conn) {
        spent += 1;
        assert!(spent < 400, "the close never showed");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_tls_dial_trusts_the_anchor_the_need_binds_and_negotiates_its_alpn() {
    let (ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let mut d = io
        .dial(Dial {
            instance: 7,
            dest: "upstream.test:443",
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("upstream.test", Some(anchor(ca)), false)),
            timeout: BUDGET,
        })
        .await
        .unwrap();
    assert_eq!(&*d.alpn, "h2");
    assert_eq!(io.write(&mut d.conn, b"hello", BUDGET).await, Ok(5));
    assert_hello_echo(&io, &mut d.conn).await;
}

#[tokio::test]
async fn a_tls_dial_without_the_anchor_does_not_trust_a_private_ca() {
    let (_ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let got = io
        .dial(Dial {
            instance: 7,
            dest: "upstream.test:443",
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("upstream.test", None, false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(got.err(), Some(NeedErr::Tls));
}

#[tokio::test]
async fn a_tls_dial_is_verified_against_the_name_it_asked_for() {
    let (ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let got = io
        .dial(Dial {
            instance: 7,
            dest: "upstream.test:443",
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("other.test", Some(anchor(ca)), false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(got.err(), Some(NeedErr::Tls));
}

#[tokio::test]
async fn only_a_held_accept_waives_verification() {
    let (_ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let mut d = io
        .dial(Dial {
            instance: 7,
            dest: "upstream.test:443",
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("elsewhere.test", None, true)),
            timeout: BUDGET,
        })
        .await
        .unwrap();
    assert_eq!(io.write(&mut d.conn, b"hello", BUDGET).await, Ok(5));
}

#[tokio::test]
async fn a_peer_that_hangs_up_mid_handshake_is_closed_not_a_tls_failure() {
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut hello = [0u8; 64];
        let _ = s.read(&mut hello).await;
        drop(s);
    });
    let io = test_io();
    let addrs = [addr];
    let got = io
        .dial(Dial {
            instance: 7,
            dest: "upstream.test:443",
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("upstream.test", None, false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(got.err(), Some(NeedErr::Closed));
    let observed = io.state.observations.drain();
    assert!(
        !observed
            .facts
            .iter()
            .any(|fact| fact.outcome == super::super::observations::Outcome::Tls),
        "a hang-up during the handshake is no TLS-failure observation"
    );
}

/// BUSBAR-5047 is a verification failure's line only: a far end that hangs up mid-handshake is a
/// dropped connection, and writes no 5047 line and no `egress.tls_verification_failed` record.
#[tokio::test]
async fn a_hang_up_mid_handshake_writes_no_5047() {
    crate::conns::egress_audit::capture::install();
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut hello = [0u8; 64];
        let _ = s.read(&mut hello).await;
        drop(s);
    });
    let io = test_io();
    let addrs = [addr];
    let dest = "hang-up-5047.test:443";
    let got = io
        .dial(Dial {
            instance: 7,
            dest,
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("hang-up-5047.test", None, false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(got.err(), Some(NeedErr::Closed));
    assert_eq!(
        crate::conns::egress_audit::capture::of(dest),
        Vec::new(),
        "a hang-up is no verification failure"
    );
}

/// BUSBAR-5047 on the need path (docs/diagnostics.md): a far end whose certificate chains to no root the
/// need trusts is refused as a TLS failure, and the refusal writes one coded line naming the dialled host,
/// no matched `advanced.tls.destinations` entry, the bundled roots and never a certificate body.
#[tokio::test]
async fn a_need_dial_to_an_untrusted_certificate_writes_5047() {
    crate::conns::egress_audit::capture::install();
    let (_ca, acceptor) = tls_server(&["untrusted-5047.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    // Its own host: the per-host limiter is process-wide, and no other test dials this one.
    let dest = "untrusted-5047.test:443";
    let got = io
        .dial(Dial {
            instance: 7,
            dest,
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("untrusted-5047.test", None, false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(got.err(), Some(NeedErr::Tls), "a private CA is not trusted");

    let host = crate::conns::egress_audit::shown(dest);
    let lines = crate::conns::egress_audit::capture::of(host);
    assert_eq!(lines.len(), 1, "one BUSBAR-5047 line for {host}: {lines:?}");
    let line = &lines[0];
    assert_eq!(line.matched, "-", "no destination entry matched");
    assert_eq!(line.anchors, "roots", "no operator anchor is in force");
    assert!(!line.reason.is_empty(), "the line states why: {line:?}");
    for body in ["BEGIN CERTIFICATE", "MII"] {
        assert!(
            !line.reason.contains(body) && !line.message.contains(body),
            "no certificate body is written: {line:?}"
        );
    }
}
/// BUSBAR-5047 on the need path, the name-mismatch case: a far end whose certificate chains to the anchor
/// the need trusts but names another host is refused as a TLS failure and writes one coded line for the
/// dialled host (the downcast of the connector's wrapped rustls error), never a certificate body.
#[tokio::test]
async fn a_need_dial_to_a_certificate_naming_another_host_writes_5047() {
    crate::conns::egress_audit::capture::install();
    let (ca, acceptor) = tls_server(&["elsewhere-5047.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let dest = "mismatch-5047.test:443";
    let got = io
        .dial(Dial {
            instance: 7,
            dest,
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("mismatch-5047.test", Some(anchor(ca)), false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(
        got.err(),
        Some(NeedErr::Tls),
        "a certificate for another host"
    );

    let host = crate::conns::egress_audit::shown(dest);
    let lines = crate::conns::egress_audit::capture::of(host);
    assert_eq!(lines.len(), 1, "one BUSBAR-5047 line for {host}: {lines:?}");
    assert!(
        !lines[0].reason.is_empty(),
        "the line states why: {:?}",
        lines[0]
    );
    for body in ["BEGIN CERTIFICATE", "MII"] {
        assert!(
            !lines[0].reason.contains(body) && !lines[0].message.contains(body),
            "no certificate body is written: {:?}",
            lines[0]
        );
    }
}

/// C5-TLS-5047 REVIEW binding test 3: the need path's refused handshake (a private CA the need does not
/// trust) leaves exactly ONE durable `egress.tls_verification_failed` row in the admin audit ring, outcome
/// rejected, principal system, trigger `unknown_issuer`, naming the dialled `host:port` and the need's own store
/// (no matched entry, the bundled roots).
#[tokio::test]
async fn a_need_dial_to_an_untrusted_certificate_leaves_one_durable_5047_row() {
    crate::conns::egress_audit::capture::install();
    crate::conns::egress_audit::capture::ring().await;
    let (_ca, acceptor) = tls_server(&["row-5047.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let dest = "row-5047.test:443";
    let got = io
        .dial(Dial {
            instance: 7,
            dest,
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("row-5047.test", None, false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(got.err(), Some(NeedErr::Tls), "a private CA is not trusted");

    let host = crate::conns::egress_audit::shown(dest);
    let rows = crate::conns::egress_audit::capture::rows(host).await;
    assert_eq!(rows.len(), 1, "one durable row for {host}: {rows:?}");
    let row = &rows[0];
    assert_eq!(row.outcome, "rejected");
    assert_eq!(row.principal, "system");
    assert_eq!(
        row.resource,
        format!("dest:{host}:trigger=unknown_issuer:matched=-:anchors=roots:suppressed=0")
    );
}

/// C5 REVIEW (designer 2, 13:05) point 3: the row names the trust that JUDGED the dial. A need dial judged
/// under the need's own anchor (the only root it trusts, rule 37) is refused `unknown_issuer` and its one
/// durable row names that anchor's fingerprint, never the network store's bundled roots.
#[tokio::test]
async fn a_need_dial_under_its_own_anchor_names_that_anchor_on_its_5047_row() {
    crate::conns::egress_audit::capture::install();
    crate::conns::egress_audit::capture::ring().await;
    let (_served_ca, acceptor) = tls_server(&["own-anchor-5047.test"]);
    let (other_ca, _) = tls_server(&["own-anchor-5047.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let dest = "own-anchor-5047.test:443";
    let got = io
        .dial(Dial {
            instance: 7,
            dest,
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("own-anchor-5047.test", Some(anchor(other_ca)), false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(
        got.err(),
        Some(NeedErr::Tls),
        "another CA is not the need's anchor"
    );

    let host = crate::conns::egress_audit::shown(dest);
    let rows = crate::conns::egress_audit::capture::rows(host).await;
    assert_eq!(rows.len(), 1, "one durable row for {host}: {rows:?}");
    assert_eq!(
        rows[0].resource,
        format!(
            "dest:{host}:trigger=unknown_issuer:matched=-:anchors=sha256:{}:suppressed=0",
            "07".repeat(32)
        ),
        "the row names the need's own anchor, the trust that judged the dial"
    );
}

#[tokio::test]
async fn a_peer_that_does_not_speak_tls_is_a_tls_failure() {
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        tokio::time::sleep(BUDGET).await;
    });
    let io = test_io();
    let addrs = [addr];
    let got = io
        .dial(Dial {
            instance: 7,
            dest: "upstream.test:443",
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("upstream.test", None, false)),
            timeout: BUDGET,
        })
        .await;
    assert_eq!(got.err(), Some(NeedErr::Tls));
}

#[tokio::test]
async fn starttls_upgrades_the_plain_conn_in_place() {
    let (ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let d = io.dial(plain(&addrs)).await.unwrap();
    let mut up = io
        .upgrade(
            d.conn,
            plan("upstream.test", Some(anchor(ca)), false),
            BUDGET,
        )
        .await
        .unwrap();
    assert_eq!(&*up.alpn, "h2");
    assert_eq!(io.write(&mut up.conn, b"hello", BUDGET).await, Ok(5));
    assert_hello_echo(&io, &mut up.conn).await;
}

#[tokio::test]
async fn a_conn_that_is_already_tls_cannot_be_upgraded_again() {
    let (ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let secured = io
        .dial(Dial {
            instance: 7,
            dest: "upstream.test:443",
            route: super::super::judge::Route {
                addrs: addrs.to_vec(),
                tunnel: None,
            },
            unix: None,
            tls: Some(plan("upstream.test", Some(anchor(ca.clone())), false)),
            timeout: BUDGET,
        })
        .await
        .unwrap();
    let again = io
        .upgrade(
            secured.conn,
            plan("upstream.test", Some(anchor(ca)), false),
            BUDGET,
        )
        .await;
    assert_eq!(again.err(), Some(NeedErr::Invalid));
}

#[test]
fn a_waiver_with_a_client_certificate_is_refused_not_silently_anonymous() {
    let mut p = plan("upstream.test", None, true);
    p.cert = Some(Arc::new(SecureVec::from(&b"not a pem"[..])));
    assert_eq!(
        test_configs().get("upstream.test", &p, &[]).err(),
        Some(NeedErr::Invalid)
    );
}

#[test]
fn a_client_certificate_that_does_not_parse_is_invalid() {
    let mut p = plan("upstream.test", None, false);
    p.cert = Some(Arc::new(SecureVec::from(&b"not a pem"[..])));
    assert_eq!(
        test_configs().get("upstream.test", &p, &[]).err(),
        Some(NeedErr::Invalid)
    );
}

#[test]
fn a_config_is_built_once_per_trust_and_alpn() {
    let configs = test_configs();
    let p = plan("upstream.test", None, false);
    let alpn = [b"h2".to_vec()];
    let first = configs.get("upstream.test", &p, &alpn).unwrap();
    assert!(Arc::ptr_eq(
        &first,
        &configs.get("upstream.test", &p, &alpn).unwrap()
    ));
    assert_eq!(first.alpn_protocols, vec![b"h2".to_vec()]);
    let other = configs.get("upstream.test", &p, &[]).unwrap();
    assert!(!Arc::ptr_eq(&first, &other));
    assert!(other.alpn_protocols.is_empty());
}

fn test_configs() -> Configs {
    Configs::new(Arc::new(
        crate::tls::store::TrustStore::build(
            &Default::default(),
            std::time::SystemTime::now(),
            &|_| None,
        )
        .expect("test trust"),
    ))
}

#[test]
fn ordered_alpn_protocol_boundaries_never_alias_in_native_cache() {
    let configs = test_configs();
    let p = plan("upstream.test", None, false);
    let first = configs
        .get("upstream.test", &p, &[b"ab".to_vec(), b"c".to_vec()])
        .unwrap();
    let second = configs
        .get("upstream.test", &p, &[b"a".to_vec(), b"bc".to_vec()])
        .unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(second.alpn_protocols, [b"a".to_vec(), b"bc".to_vec()]);
}

fn operator_io(ca: &[u8]) -> ConnectorIo {
    use base64::Engine as _;
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(ca)
    );
    let cfg = busbar_contract::yaml::from_str(&format!(
        "roots: none\ndestinations:\n  - match: upstream.test\n    trust_anchors: [{pem:?}]\n"
    ))
    .expect("TLS config");
    let trust = Arc::new(
        crate::tls::store::TrustStore::build(&cfg, std::time::SystemTime::now(), &|_| None)
            .expect("operator CA"),
    );
    super::super::network::BootstrapConnector::new(super::super::network::NetworkInputs {
        runtime: tokio::runtime::Handle::current(),
        guard: crate::guard::Guard::default().freeze(),
        resolver: Arc::new(crate::guard::SystemResolver),
        trust,
        proxy: None,
        resolution: busbar_kernel::config::tls::ProxyResolution::Local,
        observations: Arc::default(),
    })
    .io()
}

#[tokio::test]
async fn configured_operator_trust_carries_native_open_write_read_by_logical_host() {
    let (ca, acceptor) = tls_server(&["separate-sni.test"]);
    let (l, addr) = listener().await;
    let (unmatched_listener, unmatched_addr) = listener().await;
    serve_tls_echo(unmatched_listener, acceptor.clone());
    serve_tls_echo(l, acceptor);
    let io = operator_io(&ca);
    let addrs = [addr];
    let mut dial = plain(&addrs);
    dial.tls = Some(plan("separate-sni.test", None, false));
    let mut held = io
        .dial(dial)
        .await
        .expect("configured operator CA without instance roots");
    assert_eq!(io.write(&mut held.conn, b"store", BUDGET).await.unwrap(), 5);
    let mut bytes = [0; 5];
    let mut read = 0;
    while read < bytes.len() {
        let n = io
            .read(&mut held.conn, &mut bytes[read..], BUDGET)
            .await
            .unwrap();
        assert_ne!(n, 0, "TLS peer ended before the command echo");
        read += n;
    }
    assert_eq!(&bytes, b"store");
    let unmatched_addrs = [unmatched_addr];
    let mut unmatched = plain(&unmatched_addrs);
    unmatched.dest = "unconfigured.test:443";
    unmatched.tls = Some(plan("separate-sni.test", None, false));
    assert_eq!(
        io.dial(unmatched).await.err(),
        Some(NeedErr::Tls),
        "offered SNI never selects the logical host's policy"
    );
    let observed = io.state.observations.drain();
    assert!(observed
        .facts
        .iter()
        .any(|fact| fact.owner == Some(7)
            && fact.outcome == super::super::observations::Outcome::Tls));
}

#[tokio::test]
async fn native_proxy_open_preserves_tunnel_prefix_and_confines_credentials() {
    let (listener, addr) = listener().await;
    let task = tokio::spawn(async move {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            peer.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"CONNECT 93.184.216.34:1234 HTTP/1.1\r\n"));
        assert!(String::from_utf8(head)
            .unwrap()
            .contains("Proxy-Authorization: Basic proxy-only"));
        peer.write_all(b"HTTP/1.1 200 Connected\r\n\r\ngreeting")
            .await
            .unwrap();
        let mut request = [0; 4];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(
            &request, b"ping",
            "proxy credential is not written into origin protocol"
        );
        peer.write_all(&request).await.unwrap();
    });
    let io = test_io();
    let route = super::super::judge::Route {
        addrs: vec![addr],
        tunnel: Some(super::super::judge::Tunnel {
            hop: Arc::new(crate::proxy::ProxyHop::new(
                addr.ip().to_string(),
                addr.port(),
                Some("Basic proxy-only".into()),
            )),
            target: "93.184.216.34:1234".into(),
        }),
    };
    let mut held = io
        .dial(Dial {
            instance: 7,
            dest: "origin.example:1234",
            route,
            unix: None,
            tls: None,
            timeout: BUDGET,
        })
        .await
        .unwrap();
    let mut greeting = [0; 8];
    let mut read = 0;
    while read < greeting.len() {
        read += io
            .read(&mut held.conn, &mut greeting[read..], BUDGET)
            .await
            .unwrap();
    }
    assert_eq!(&greeting, b"greeting");
    io.write(&mut held.conn, b"ping", BUDGET).await.unwrap();
    let mut reply = [0; 4];
    let mut read = 0;
    while read < reply.len() {
        read += io
            .read(&mut held.conn, &mut reply[read..], BUDGET)
            .await
            .unwrap();
    }
    assert_eq!(&reply, b"ping");
    task.await.unwrap();
}

#[tokio::test]
async fn proxied_ip_literal_verifies_the_origin_address_without_sni() {
    let (ca, acceptor) = tls_server(&["93.184.216.34"]);
    let (listener, addr) = listener().await;
    let task = tokio::spawn(async move {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            peer.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        peer.write_all(b"HTTP/1.1 200 Connected\r\n\r\n")
            .await
            .unwrap();
        let mut tls = acceptor
            .accept(peer)
            .await
            .expect("origin certificate through proxy");
        let mut command = [0; 5];
        tls.read_exact(&mut command).await.unwrap();
        assert_eq!(&command, b"hello");
    });
    let io = test_io();
    let route = super::super::judge::Route {
        addrs: vec![addr],
        tunnel: Some(super::super::judge::Tunnel {
            hop: Arc::new(crate::proxy::ProxyHop::new(
                addr.ip().to_string(),
                addr.port(),
                None,
            )),
            target: "93.184.216.34:443".into(),
        }),
    };
    let mut held = io
        .dial(Dial {
            instance: 7,
            dest: "93.184.216.34:443",
            route,
            unix: None,
            tls: Some(plan("", Some(anchor(ca)), false)),
            timeout: BUDGET,
        })
        .await
        .expect("verification uses logical origin IP, not the proxy socket peer");
    io.write(&mut held.conn, b"hello", BUDGET).await.unwrap();
    task.await.unwrap();
}

/// A CA whose key is `ca_alg` and an acceptor for an `upstream.test` leaf it signed, offering ALPN
/// `h2`: (ca_der, leaf_der, acceptor). The leaf's signature hash is the CA key's.
fn tls_server_signed_with(
    ca_alg: &'static rcgen::SignatureAlgorithm,
) -> (Vec<u8>, Vec<u8>, TlsAcceptor) {
    use busbar_contract::crypto::testing::rcgen::{CertificateParams, IsCa, Issuer, KeyPair};
    let ca_kp = KeyPair::generate_for(ca_alg).unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let issuer = Issuer::from_params(&ca_params, ca_kp);
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["upstream.test".to_owned()])
        .unwrap()
        .signed_by(&leaf_kp, &issuer)
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(leaf_kp.serialize_pem().as_bytes()).unwrap();
    let chain = vec![CertificateDer::from(leaf.der().to_vec())];
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(chain, key)
    })
    .unwrap();
    let mut config = Arc::unwrap_or_clone(config);
    config.alpn_protocols = vec![b"h2".to_vec()];
    (
        ca_cert.der().to_vec(),
        leaf.der().to_vec(),
        TlsAcceptor::from(Arc::new(config)),
    )
}

/// STARTTLS over a plain conn, then the upgraded conn's channel binding.
async fn upgraded_binding(
    ca: Vec<u8>,
    acceptor: TlsAcceptor,
) -> crate::tls::client::EndPointBinding {
    let (l, addr) = listener().await;
    serve_tls_echo(l, acceptor);
    let io = test_io();
    let addrs = [addr];
    let d = io.dial(plain(&addrs)).await.unwrap();
    assert!(
        d.channel_binding.is_empty(),
        "in the clear: nothing to bind"
    );
    let mut up = io
        .upgrade(
            d.conn,
            plan("upstream.test", Some(anchor(ca)), false),
            BUDGET,
        )
        .await
        .unwrap();
    assert_eq!(io.write(&mut up.conn, b"hello", BUDGET).await, Ok(5));
    up.channel_binding
}

/// The Need path's STARTTLS hands the plugin the far end's certificate hash for channel binding
/// (RFC 5929 section 4.1 `tls-server-end-point`): SHA-256 of the leaf's DER for a certificate signed
/// with SHA-256.
#[tokio::test]
async fn starttls_upgrades_the_stream_mid_way_and_its_facts_carry_the_peer_cert_hash() {
    let (ca, leaf, acceptor) = tls_server_signed_with(&rcgen::PKCS_ECDSA_P256_SHA256);
    let bound = upgraded_binding(ca, acceptor).await;
    assert_eq!(&*bound, &busbar_contract::crypto::sha256(&leaf)[..]);
}

/// The channel-binding hash follows the certificate's signature hash: SHA-384 for a far end whose
/// certificate is signed `ecdsa-with-SHA384`, never a SHA-256 the plugin's peer would not compute.
#[tokio::test]
async fn a_sha384_signed_far_end_binds_with_sha384() {
    let (ca, leaf, acceptor) = tls_server_signed_with(&rcgen::PKCS_ECDSA_P384_SHA384);
    let bound = upgraded_binding(ca, acceptor).await;
    assert_eq!(bound.len(), 48);
    assert_eq!(&*bound, &busbar_contract::crypto::sha384(&leaf)[..]);
}

/// BUSBAR-6014: the TLS name a plugin offers (the SNI and the name verified) must be the dialled
/// host when the dial names a host, compared as the guard maps names (case, a trailing dot, IDNA); a
/// dial to an IP literal may offer any name (libpq `hostaddr` + `host`). The handler applies it
/// before the pool, DNS and the dial (native_need_authority_tests: denied, nothing reached).
#[test]
fn an_offered_name_must_be_the_dialled_host_unless_the_dial_is_an_ip_literal() {
    use crate::need::offered_name_admitted;
    for (dest, offered) in [
        ("db.internal:5432", "db.internal"),
        ("DB.Internal.:5432", "db.internal"),
        ("db.internal:5432", "DB.INTERNAL."),
        ("bücher.example:443", "xn--bcher-kva.example"),
        ("127.0.0.1:5432", "db.internal"),
        ("[::1]:5432", "db.internal"),
        ("10.0.0.5:6379", "cache.internal"),
    ] {
        assert!(
            offered_name_admitted(dest, offered),
            "{dest} offering {offered}"
        );
    }
    for (dest, offered) in [
        ("prod-db.internal:5432", "lab.internal"),
        ("db.internal:5432", "db.internal.evil.test"),
        ("db.internal:5432", "10.0.0.5"),
        ("db.internal:5432", ""),
        ("db.internal:5432", "%zz"),
        ("10.0.0.5:6379", ""),
    ] {
        assert!(
            !offered_name_admitted(dest, offered),
            "{dest} offering {offered}"
        );
    }
}

/// What a far end in the clear sends where only the upgraded stream may speak (a STARTTLS
/// injection): it must never reach the caller as post-upgrade data.
const FORGED: &[u8] = b"+OK forged in the clear\r\n";

/// A far end that reads `STARTTLS\n` in the clear and answers `OK\n` with [`FORGED`] behind it, in
/// the same segment (`gap` None) or as a segment of its own `gap` later, then speaks TLS.
async fn injecting_far_end(l: TcpListener, acceptor: TlsAcceptor, gap: Option<Duration>) {
    let (mut s, _) = l.accept().await.unwrap();
    let mut asked = [0_u8; 9];
    if s.read_exact(&mut asked).await.is_err() || &asked != b"STARTTLS\n" {
        return;
    }
    match gap {
        None => s.write_all(&[&b"OK\n"[..], FORGED].concat()).await.unwrap(),
        Some(gap) => {
            s.write_all(b"OK\n").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(gap).await;
            s.write_all(FORGED).await.unwrap();
        }
    }
    s.flush().await.unwrap();
    if let Ok(mut s) = acceptor.accept(s).await {
        let mut b = [0u8; 5];
        if s.read_exact(&mut b).await.is_ok() {
            let _ = s.write_all(&b).await;
            let _ = s.flush().await;
        }
    }
}

/// Wait until clear bytes sit unread on `conn` (buffered by the conn or parked on the line).
async fn until_unread(io: &ConnectorIo, conn: &Stream) {
    let mut spent = 0;
    while io.healthy(conn) {
        spent += 1;
        assert!(spent < 400, "the clear bytes never arrived");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// STARTTLS injection, pipelined: the far end's clear `OK\n` and [`FORGED`] come in one segment and
/// the plugin reads only the three bytes it asked for; and a tunnel prefix (the bytes a proxy sent
/// behind its CONNECT answer, held in `Net::prefix`). The upgrade over unread clear bytes fails and
/// the conn is gone with it: the forged bytes never come back as post-upgrade data.
#[tokio::test]
async fn an_upgrade_over_a_short_reads_unread_rest_is_refused_and_the_stream_fails() {
    // Pipelined behind the clear answer.
    let (ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    let far = tokio::spawn(injecting_far_end(l, acceptor, None));
    let io = test_io();
    let addrs = [addr];
    let mut d = io.dial(plain(&addrs)).await.unwrap();
    assert_eq!(io.write(&mut d.conn, b"STARTTLS\n", BUDGET).await, Ok(9));
    let mut ok = [0u8; 3];
    let mut read = 0;
    while read < ok.len() {
        let n = io.read(&mut d.conn, &mut ok[read..], BUDGET).await.unwrap();
        assert_ne!(n, 0, "the far end hung up before its clear answer");
        read += n;
    }
    assert_eq!(&ok, b"OK\n");
    until_unread(&io, &d.conn).await;
    let up = io
        .upgrade(
            d.conn,
            plan("upstream.test", Some(anchor(ca)), false),
            BUDGET,
        )
        .await;
    assert_eq!(
        up.err(),
        Some(NeedErr::Tls),
        "no upgrade over clear bytes still unread"
    );
    let _ = far.await;

    // Held as a tunnel prefix behind the proxy's CONNECT answer.
    let (ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    let proxy = tokio::spawn(async move {
        let (mut peer, _) = l.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            peer.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        peer.write_all(&[&b"HTTP/1.1 200 Connected\r\n\r\n"[..], FORGED].concat())
            .await
            .unwrap();
        peer.flush().await.unwrap();
        let _ = acceptor.accept(peer).await;
    });
    let route = super::super::judge::Route {
        addrs: vec![addr],
        tunnel: Some(super::super::judge::Tunnel {
            hop: Arc::new(crate::proxy::ProxyHop::new(
                addr.ip().to_string(),
                addr.port(),
                None,
            )),
            target: "93.184.216.34:443".into(),
        }),
    };
    let d = io
        .dial(Dial {
            instance: 7,
            dest: "upstream.test:443",
            route,
            unix: None,
            tls: None,
            timeout: BUDGET,
        })
        .await
        .unwrap();
    until_unread(&io, &d.conn).await;
    let up = io
        .upgrade(
            d.conn,
            plan("upstream.test", Some(anchor(ca)), false),
            BUDGET,
        )
        .await;
    assert_eq!(
        up.err(),
        Some(NeedErr::Tls),
        "a tunnel prefix is clear bytes too: no upgrade over it"
    );
    let _ = proxy.await;
}

/// STARTTLS injection, parked: [`FORGED`] arrives as a segment of its own after the clear `OK\n`
/// was read whole. The upgrade over the parked piece fails and the conn is gone with it.
#[tokio::test]
async fn an_upgrade_over_a_piece_parked_on_the_line_is_refused_and_the_stream_fails() {
    let (ca, acceptor) = tls_server(&["upstream.test"]);
    let (l, addr) = listener().await;
    let far = tokio::spawn(injecting_far_end(
        l,
        acceptor,
        Some(Duration::from_millis(200)),
    ));
    let io = test_io();
    let addrs = [addr];
    let mut d = io.dial(plain(&addrs)).await.unwrap();
    assert_eq!(io.write(&mut d.conn, b"STARTTLS\n", BUDGET).await, Ok(9));
    let mut ok = [0u8; 16];
    let n = io.read(&mut d.conn, &mut ok, BUDGET).await.unwrap();
    assert_eq!(&ok[..n], b"OK\n", "the clear answer came alone");
    until_unread(&io, &d.conn).await;
    let up = io
        .upgrade(
            d.conn,
            plan("upstream.test", Some(anchor(ca)), false),
            BUDGET,
        )
        .await;
    assert_eq!(
        up.err(),
        Some(NeedErr::Tls),
        "a parked clear piece is still unread: no upgrade over it"
    );
    let _ = far.await;
}

/// The upgrade's handshake is bounded by the caller's timeout (need/net.rs `upgrade(.., timeout)`):
/// a far end that accepts TCP and never answers TLS ends `Timeout` at that bound, whichever it is.
#[tokio::test]
async fn security_upgrade_inherits_the_declared_or_per_open_timeout() {
    for bound in [Duration::from_millis(100), Duration::from_millis(400)] {
        let (l, addr) = listener().await;
        let held = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            tokio::time::sleep(BUDGET).await;
            drop(s);
        });
        let io = test_io();
        let addrs = [addr];
        let d = io.dial(plain(&addrs)).await.unwrap();
        let began = std::time::Instant::now();
        let up = tokio::time::timeout(
            BUDGET,
            io.upgrade(d.conn, plan("upstream.test", None, false), bound),
        )
        .await
        .expect("the caller's bound ends the handshake, not the test's");
        let took = began.elapsed();
        assert_eq!(up.err(), Some(NeedErr::Timeout), "{bound:?}");
        assert!(
            took >= bound,
            "ended at {took:?}, before its bound {bound:?}"
        );
        assert!(
            took < bound + Duration::from_secs(2),
            "ended at {took:?}, long past its bound {bound:?}"
        );
        held.abort();
    }
}

// RESOLUTION AND UNIX-DOMAIN FAR ENDS (P095-36): the production resolver and a real unix listener.

/// PROOF-093-B:145 (cut/TESTS.tsv:330): with the production (system) resolver, `localhost` resolves,
/// every address it answers is judged in the loopback-allowed class (the same name is refused in the
/// default class, which refuses private addresses), and the admitted addresses are dialled.
#[tokio::test]
async fn a_need_dials_localhost_through_the_system_resolver() {
    use busbar_plugin_sdk::need::egress::{DEFAULT, LOOPBACK_ALLOWED};
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
    });
    let judge = super::super::judge::Judge::new(
        crate::guard::Guard::default(),
        crate::guard::SystemResolver,
    );
    assert_eq!(
        judge.dial("localhost", addr.port(), DEFAULT, (7, 0)).await,
        Err(NeedErr::Denied),
        "the default class refuses a loopback name"
    );
    assert_eq!(
        judge
            .dial("localhost", addr.port(), LOOPBACK_ALLOWED, (7, 0))
            .await,
        Err(NeedErr::Denied),
        "the loopback-allowed class alone refuses a loopback name: the reach is the operator's"
    );
    let addrs = judge
        .plan(
            "localhost",
            addr.port(),
            LOOPBACK_ALLOWED,
            true,
            false,
            (7, 0),
        )
        .await
        .expect("localhost resolves and is admitted in the loopback-allowed class under the reach")
        .addrs;
    assert!(
        !addrs.is_empty()
            && addrs
                .iter()
                .all(|at| at.ip().is_loopback() && at.port() == addr.port()),
        "the system resolver's answer for localhost: {addrs:?}"
    );
    let dest = format!("localhost:{}", addr.port());
    let io = test_io();
    let mut d = io
        .dial(Dial {
            instance: 7,
            dest: &dest,
            route: super::super::judge::Route {
                addrs,
                tunnel: None,
            },
            unix: None,
            tls: None,
            timeout: BUDGET,
        })
        .await
        .expect("an admitted localhost address is dialled");
    assert_eq!(io.write(&mut d.conn, b"hello", BUDGET).await, Ok(5));
    assert_hello_echo(&io, &mut d.conn).await;
}

/// A unix-socket path of this process's own, unique per call, under the system's temporary
/// directory; the file is removed when it is let go of.
#[cfg(unix)]
struct SocketPath(std::path::PathBuf);

#[cfg(unix)]
impl SocketPath {
    fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(
            std::env::temp_dir().join(format!("busbar-need-{tag}-{}-{n}.sock", std::process::id())),
        )
    }

    /// The need's dest: `unix:` and the path.
    fn dest(&self) -> String {
        format!("unix:{}", self.0.display())
    }
}

#[cfg(unix)]
impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The unix Need dial of `dest` as the handler makes it: rules (1) to (3) passed for an
/// operator-infrastructure need in plaintext (`accept: plaintext`, TLS_NONE), no address route.
#[cfg(unix)]
fn unix_dial(dest: &str) -> Dial<'_> {
    use busbar_plugin_sdk::host_side::needs::TlsMode;
    use busbar_plugin_sdk::need::egress::OPERATOR_INFRASTRUCTURE;
    let path = super::super::unix::unix_rules(dest, &TlsMode::None, OPERATOR_INFRASTRUCTURE)
        .expect("an operator-infrastructure plaintext unix need is admitted");
    Dial {
        instance: 7,
        dest,
        route: super::super::judge::Route {
            addrs: Vec::new(),
            tunnel: None,
        },
        unix: Some(path),
        tls: None,
        timeout: BUDGET,
    }
}

/// PROOF-093-B:163 (cut/TESTS.tsv:348): a Need dial with `unix: Some(path)` (operator
/// infrastructure, plaintext accepted) reaches a real unix-domain listener and round-trips.
#[cfg(unix)]
#[tokio::test]
async fn an_operator_infrastructure_need_reaches_a_unix_domain_far_end() {
    let path = SocketPath::new("far-end");
    let l = tokio::net::UnixListener::bind(&path.0).expect("a unix-domain far end");
    let far = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
        b
    });
    let dest = path.dest();
    let io = test_io();
    let mut d = io
        .dial(unix_dial(&dest))
        .await
        .expect("the unix socket is reached");
    assert_eq!(&*d.alpn, "", "plaintext: nothing negotiated");
    assert!(
        d.channel_binding.is_empty(),
        "plaintext: no channel binding"
    );
    assert_eq!(io.write(&mut d.conn, b"hello", BUDGET).await, Ok(5));
    assert_hello_echo(&io, &mut d.conn).await;
    assert_eq!(
        &far.await.unwrap(),
        b"hello",
        "the far end read what was sent"
    );
}

/// PROOF-093-B:167 (cut/TESTS.tsv:352): a unix Need dial to a path no listener is bound at answers
/// an error at the open (nothing to connect to: `Unavailable`), never a conn.
#[cfg(unix)]
#[tokio::test]
async fn no_socket_at_the_path_is_refused() {
    let path = SocketPath::new("absent");
    let dest = path.dest();
    assert!(!path.0.exists(), "nothing is bound at {dest}");
    let io = test_io();
    assert_eq!(
        io.dial(unix_dial(&dest)).await.err(),
        Some(NeedErr::Unavailable)
    );
    // A path whose socket file outlived its listener is no listener either.
    let stale = SocketPath::new("stale");
    drop(std::os::unix::net::UnixListener::bind(&stale.0).expect("a listener, let go at once"));
    assert!(
        stale.0.exists(),
        "the socket file stays behind its listener"
    );
    let dest = stale.dest();
    assert_eq!(
        io.dial(unix_dial(&dest)).await.err(),
        Some(NeedErr::Unavailable)
    );
}

/// The published trust-sweep interval is 3 600 s: an owner's hourly maintenance has not swept one second
/// before the hour (an anchor that expired since boot still serves its destination at 3 599 s) and has at
/// exactly 3 600 s (the anchor is withdrawn and the destination refused).
#[tokio::test(start_paused = true)]
async fn sweep_every_is_exactly_its_published_value() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    assert_eq!(crate::tls::store::SWEEP_EVERY, Duration::from_secs(3_600));
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Sweep CA");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let pem = params.self_signed(&key).expect("self-signed").pem();
    let cfg = busbar_contract::yaml::from_str(&format!(
        "roots: none\ndestinations:\n  - match: upstream.test\n    trust_anchors: [{pem:?}]\n"
    ))
    .expect("TLS config");
    // Valid at boot (2020-06-01), long expired by the wall clock the sweep reads.
    let booted = UNIX_EPOCH + Duration::from_secs(1_590_969_600);
    let trust = Arc::new(
        crate::tls::store::TrustStore::build(&cfg, booted, &|_| None).expect("valid at boot"),
    );
    let start = tokio::time::Instant::now();
    let owner =
        super::super::network::BootstrapConnector::new(super::super::network::NetworkInputs {
            runtime: tokio::runtime::Handle::current(),
            guard: crate::guard::Guard::default().freeze(),
            resolver: Arc::new(crate::guard::SystemResolver),
            trust: Arc::clone(&trust),
            proxy: None,
            resolution: busbar_kernel::config::tls::ProxyResolution::Local,
            observations: Arc::default(),
        });
    tokio::task::yield_now().await;
    assert!(SystemTime::now() > UNIX_EPOCH + Duration::from_secs(1_609_459_200));
    tokio::time::sleep(Duration::from_secs(3_599)).await;
    assert!(
        trust.config_for("upstream.test").is_ok(),
        "one second before the hour nothing was swept"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut withdrawn = false;
    for _ in 0..1_000 {
        if matches!(
            trust.config_for("upstream.test"),
            Err(crate::tls::store::TrustRefusal::Withdrawn(_))
        ) {
            withdrawn = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        withdrawn,
        "at exactly the hour the sweep withdrew the anchor"
    );
    assert_eq!(start.elapsed(), Duration::from_secs(3_600));
    drop(owner);
}
