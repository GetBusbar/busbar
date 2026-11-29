// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Support for the witness tests (`tests/witness_member_sets.rs`, `tests/witness_declared_words.rs`;
//! GENERIC-MEMBERS section 5): the witness plane dropped into the real binary, its loopback trucks, the
//! operator's `fleet:` block and one haul as a caller sends it. The witness plane
//! (`crates/busbar-plugin-test/tests/fixtures/witness_plane.rs`, staged as a signed archive) owns the root
//! term `fleet`, registers its members at `/trucks/*` and its member sets at `/convoys/*`, names its scope
//! kind `convoy`, its nouns convoy/convoys/truck/trucks, its capacity `axles` and its own member key
//! `cargo`. Nothing in core names any of those words; every fact a test asserts crossed a socket.
//!
//! Harness notes, stated so nothing here pretends:
//! - Every truck is a loopback HTTP/1.1-over-TLS far end answering `POST /deliver`; the plane turns its status into
//!   the attempt verdict (200 serves, 503 retry, 500 hard) and names the serving truck in the client's body.
//! - A key is granted convoys under the plane's generated grant field `allowed_fleet` (`allowed_<root
//!   term>`): it grants the route's walk kind `fleet` and the plane's checked kind `convoy`.
//! - Every truck serves TLS under its own CA, stated as its `tls.trust`: the `trust.fleet` approval of its
//!   exchange needs an authenticity root (BUSBAR-9007 refuses items approved at an unpinned member).

use std::io::Write as _;
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::json::json;

use crate::common;
use crate::e2e_support::{bearer, send, Deployment, Key, Node, Reply};

/// The variable `busbar-ci-checks test-libs` names the witness plane image by (its `witness-plane` row).
pub const WITNESS_IMAGE: &str = "BUSBAR_TEST_WITNESS_PLANE_CDYLIB";

/// The plane's one route and the headers it reads (the witness plane's own vocabulary).
pub const ROUTE: &str = "/fleet";
pub const CONVOY_HEADER: &str = "x-witness-convoy";
/// The truck reply header that raises the `axles` need for later trucks.
pub const AXLES_HEADER: &str = "x-witness-axles";
/// The request header the plane reads its sticky-routing key from (it states it as `W_STICKY`).
pub const STICKY_HEADER: &str = "x-witness-sticky";
/// The one exchange the plane opens on a truck, as the operator's approval names it.
pub const EXCHANGE: &str = "deliver";
/// A loopback URL no test dials (the refused deployments).
pub const NOWHERE: &str = "http://127.0.0.1:9";

/// The approved digest of [`EXCHANGE`]: the request line the plane opens it with, under SHA-256.
pub fn exchange_digest() -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    h.update(b"POST /deliver");
    format!("sha256:{}", hex::encode(h.finish()))
}

/// What one truck answers next.
#[derive(Clone)]
struct Script {
    status: u16,
    axles: Option<u64>,
    hold: Duration,
}

/// A truck: a loopback TLS far end answering `POST /deliver` as scripted, counting the deliveries it received.
/// Its certificate is issued by its own CA, which the operator states as the truck's `tls.trust`: that is the
/// authenticity root the `trust.fleet` approval of its exchange stands on (an unrooted member approves nothing).
pub struct Truck {
    port: u16,
    ca_pem: String,
    script: Arc<Mutex<Script>>,
    hits: Arc<AtomicUsize>,
}

/// A server configuration for `127.0.0.1` issued by a fresh CA, and that CA's PEM.
fn truck_tls() -> (Arc<rustls::ServerConfig>, String) {
    use busbar_contract::crypto::testing::rcgen;
    let ca_key = rcgen::KeyPair::generate().expect("the truck CA key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("CA parameters");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("the truck CA");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().expect("the truck leaf key");
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .expect("the truck's IP SAN")
        .signed_by(&leaf_key, &issuer)
        .expect("the truck leaf");
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
                .expect("the truck leaf key DER"),
        )
    })
    .expect("the truck TLS configuration");
    (config, ca.pem())
}

impl Truck {
    pub fn start(status: u16) -> Truck {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a truck");
        let port = listener.local_addr().expect("its address").port();
        let (config, ca_pem) = truck_tls();
        let script = Arc::new(Mutex::new(Script {
            status,
            axles: None,
            hold: Duration::ZERO,
        }));
        let hits = Arc::new(AtomicUsize::new(0));
        let (scripted, counted) = (Arc::clone(&script), Arc::clone(&hits));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (scripted, counted, config) = (
                    Arc::clone(&scripted),
                    Arc::clone(&counted),
                    Arc::clone(&config),
                );
                std::thread::spawn(move || {
                    let mut conn = conn;
                    if conn
                        .set_read_timeout(Some(Duration::from_secs(20)))
                        .is_err()
                        || conn
                            .set_write_timeout(Some(Duration::from_secs(20)))
                            .is_err()
                    {
                        return;
                    }
                    let Ok(mut session) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    if session.complete_io(&mut conn).is_err() {
                        return;
                    }
                    let mut tls = rustls::StreamOwned::new(session, conn);
                    let Some((head, _)) = common::upstream::read_request_io(&mut tls) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or("");
                    if line.starts_with("POST ") && line.contains("/deliver") {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    let now = scripted.lock().expect("the script").clone();
                    std::thread::sleep(now.hold);
                    let marker = now
                        .axles
                        .map_or_else(String::new, |n| format!("{AXLES_HEADER}: {n}\r\n"));
                    let _ = write!(
                        tls,
                        "HTTP/1.1 {} OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\
                         {marker}connection: close\r\n\r\n{{}}",
                        now.status
                    );
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        Truck {
            port,
            ca_pem,
            script,
            hits,
        }
    }

    pub fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    /// The truck's registration lines rooting it (six-space indented, as [`fleet`] takes a truck's extra
    /// lines): its CA as `tls.trust`.
    pub fn rooted(&self) -> String {
        let ca =
            busbar_contract::json::to_string(&self.ca_pem).expect("a YAML-compatible PEM string");
        format!("      tls: {{ trust: {ca} }}\n")
    }

    /// Every later delivery is answered with `status`.
    pub fn answer(&self, status: u16) {
        self.script.lock().expect("the script").status = status;
    }

    /// Every later reply carries the marker raising the need to `axles`.
    pub fn mark(&self, axles: u64) {
        self.script.lock().expect("the script").axles = Some(axles);
    }

    /// Every later delivery is held this long before it is answered.
    pub fn hold(&self, hold: Duration) {
        self.script.lock().expect("the script").hold = hold;
    }

    /// How many deliveries this truck received.
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// The operator's `fleet:` block and its `trust.fleet` approvals: each truck `(name, url, extra lines)` (extra
/// lines indented six spaces), then `convoys` as written (each convoy indented four spaces).
pub fn fleet(trucks: &[(&str, String, &str)], convoys: &str) -> String {
    let mut block = String::from(
        "fleet:\n  insecure_transport: { accept: plaintext, reason: \"loopback witness trucks\" }\n  \
         trucks:\n",
    );
    for (name, url, extra) in trucks {
        block.push_str(&format!(
            "    {name}:\n      url: \"{url}\"\n      allow_private: true\n{extra}"
        ));
    }
    block.push_str("  convoys:\n");
    block.push_str(convoys);
    if !block.ends_with('\n') {
        block.push('\n');
    }
    // Every configured truck is a trust-book counterparty, as every plane's member is.
    block.push_str("trust:\n  fleet:\n");
    let digest = exchange_digest();
    for (name, _, _) in trucks {
        block.push_str(&format!(
            "    {name}:\n      items:\n        {EXCHANGE}: \"{digest}\"\n"
        ));
    }
    block
}

/// A deployment with the witness plane dropped in. A runner that does not provide it fails here, never later.
pub fn witness(tag: &str) -> Deployment {
    busbar_plugin_loader::test_host::needs_dropped_in_plugins(WITNESS_IMAGE);
    std::env::var_os(WITNESS_IMAGE)
        .unwrap_or_else(|| panic!("busbar-ci-checks test-libs must provide {WITNESS_IMAGE}"));
    // DIAG-38790: the request path at debug, so a haul the node refuses or leaves unanswered says why in
    // the node log the harness prints (run 38790: every haul refused, render fallback, no answer head).
    Deployment::new(tag)
        .staged_image("plane", WITNESS_IMAGE)
        .section(
            "log: info,busbar_kernel::plane_driver=debug,busbar_kernel::auth=debug,busbar::root=debug\n",
        )
}

/// Boot the witness plane on these trucks and convoys (and any further top-level YAML).
pub fn boot(tag: &str, trucks: &[(&str, &Truck)], convoys: &str, rest: &str) -> Node {
    let rooted: Vec<(&str, String, String)> = trucks
        .iter()
        .map(|(name, truck)| (*name, truck.url(), truck.rooted()))
        .collect();
    let trucks: Vec<(&str, String, &str)> = rooted
        .iter()
        .map(|(name, url, root)| (*name, url.clone(), root.as_str()))
        .collect();
    let mut deployment = witness(tag).section(&fleet(&trucks, convoys));
    if !rest.is_empty() {
        deployment = deployment.section(rest);
    }
    deployment.boot()
}

/// A key granted these convoys under the plane's generated grant field.
pub fn hauler(node: &Node, name: &str, convoys: &[&str]) -> Key {
    node.mint(&json!({ "name": name, "allowed_fleet": convoys }))
}

/// One haul on `convoy`, with any further request headers.
pub fn haul(port: u16, token: &str, convoy: &str, extra: &[(&str, &str)]) -> Reply {
    let authorization = bearer(token);
    let mut headers = vec![
        ("Authorization", authorization.as_str()),
        ("Content-Type", "application/json"),
        (CONVOY_HEADER, convoy),
    ];
    headers.extend_from_slice(extra);
    send(port, "POST", ROUTE, &headers, b"{}")
}

/// The truck that served a haul (the plane's body), asserting it was served.
pub fn served_by(reply: &Reply) -> String {
    assert_eq!(
        reply.status,
        200,
        "the haul is served: {} {}",
        reply.status,
        reply.text()
    );
    reply.text()
}
