// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A kept-alive connection is never stalled behind a delayed ACK. 1.5.5 set TCP_NODELAY on every
//! accepted connection, plain and TLS. Without it an answer that leaves in two small segments waits for
//! the ACK of the first, and a client with nothing more to send delays that ACK by Linux's minimum of
//! 40 ms (`TCP_DELACK_MIN`, HZ/25): every kept-alive request and every TLS exchange takes about 44 ms.
//!
//! The real binary, a std client that sets TCP_NODELAY itself, 50 sequential `GET /healthz` on one
//! kept-alive connection, each answer read whole before the next request. The median round trip of
//! requests 2..50 is under half the delayed-ACK minimum: that bound tells a stalled exchange from a
//! healthy one without measuring speed. Over TLS, the first request on the new connection (handshake
//! included) is held to the same bound.
//!
//! SPEED: 200 sequential kept-alive `GET /healthz` on the plain listener have a median round trip
//! under 500 us. v1.5.5 measures 39-63 us for the same exchange on the perf machine; the bound leaves
//! an order of magnitude for a loaded build machine and still tells an answer that leaves in one write
//! with no hand-over from one that waits between "answer ready" and "written".

use crate::common;
use crate::e2e_support;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use e2e_support::{dechunk, Deployment, ADMIN_TOKEN};

/// The sequential requests on one kept-alive connection.
const REQUESTS: usize = 50;

/// Half of Linux's 40 ms delayed-ACK minimum (`TCP_DELACK_MIN`, HZ/25).
const STALL_BOUND: Duration = Duration::from_millis(20);

/// The sequential requests the speed case times on one kept-alive connection.
const SPEED_REQUESTS: usize = 200;

/// The speed case's bound on the median kept-alive round trip (this suite's number: v1.5.5 measures
/// 39-63 us on the perf machine; an order of magnitude is left for a loaded build machine).
const SPEED_BOUND: Duration = Duration::from_micros(500);

/// One kept-alive health probe (HTTP/1.1 keeps the connection by default).
const HEALTHZ: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

/// The SHA-256 of [`ADMIN_TOKEN`], the admin-tokens plugin's `settings: {sha256}` (as `e2e_support`
/// configures every node it boots).
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[test]
fn e2e_keepalive_latency_plain_kept_alive_requests_are_not_stalled() {
    let node = Deployment::new("keepalive-plain").boot();
    let trips = round_trips(REQUESTS, || client(node.data));
    let median = median_after_first(&trips);
    report("plain", &trips, median);
    assert!(
        median < STALL_BOUND,
        "the median round trip of kept-alive requests 2..{REQUESTS} is {median:?}, not under \
         {STALL_BOUND:?}: each answer waits for a delayed ACK (all: {trips:?})"
    );
}

// PERF-CAP: the median kept-alive round trip of requests 2..200 under 500 us. A wall-clock
// cap, so non-gating (owner decision 3a): measured by the median, in perf-caps, against the
// opt-level-3 `perf` build. The two stall checks beside it stay gating: opt-level does not make a
// 40 ms delayed-ACK stall.
#[test]
fn e2e_keepalive_latency_plain_kept_alive_round_trip_is_fast() {
    let node = Deployment::new("keepalive-speed").boot();
    let trips = round_trips(SPEED_REQUESTS, || client(node.data));
    let median = median_after_first(&trips);
    report("plain speed", &trips, median);
    let mut sorted = trips[1..].to_vec();
    sorted.sort();
    assert!(
        median < SPEED_BOUND,
        "the median round trip of kept-alive requests 2..{SPEED_REQUESTS} is {median:?}, not under \
         {SPEED_BOUND:?} (fastest {:?}, slowest {:?})",
        sorted[0],
        sorted[sorted.len() - 1]
    );
}

#[test]
fn e2e_keepalive_latency_tls_kept_alive_requests_are_not_stalled() {
    let node = TlsNode::boot();
    let trips = round_trips(REQUESTS, || node.connect());
    let median = median_after_first(&trips);
    report("tls", &trips, median);
    assert!(
        trips[0] < STALL_BOUND,
        "the first request on a new TLS connection, handshake included, took {:?}, not under \
         {STALL_BOUND:?} (all: {trips:?})",
        trips[0]
    );
    assert!(
        median < STALL_BOUND,
        "the median round trip of kept-alive TLS requests 2..{REQUESTS} is {median:?}, not under \
         {STALL_BOUND:?}: each answer waits for a delayed ACK (all: {trips:?})"
    );
}

/// A loopback client of the node's data listener, with TCP_NODELAY set on its own side.
fn client(port: u16) -> TcpStream {
    let stream = TcpStream::connect((LOOPBACK, port)).expect("connect to the node");
    stream.set_nodelay(true).expect("the client's TCP_NODELAY");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    stream
}

/// The round trips of `requests` sequential `GET /healthz` on the one connection `open` makes, the
/// first including the connect (and any handshake). One clock reading per request: a round trip ends at
/// the next request's reading, the last at one reading after it.
fn round_trips<S: Read + Write>(requests: usize, open: impl FnOnce() -> S) -> Vec<Duration> {
    let mut stamps = Vec::with_capacity(requests + 1);
    stamps.push(Instant::now());
    let mut conn = open();
    for n in 0..requests {
        if n > 0 {
            stamps.push(Instant::now());
        }
        conn.write_all(HEALTHZ).expect("send the request");
        conn.flush().expect("flush the request");
        let status = answer(&mut conn);
        assert_eq!(
            status,
            200,
            "request {} of {requests} is answered 200",
            n + 1
        );
    }
    stamps.push(Instant::now());
    stamps.windows(2).map(|pair| pair[1] - pair[0]).collect()
}

/// The median of every round trip but the first.
fn median_after_first(trips: &[Duration]) -> Duration {
    let mut kept = trips[1..].to_vec();
    kept.sort();
    kept[kept.len() / 2]
}

/// One line on the test's stderr, written past the harness's capture, so a passing run states its
/// readings too.
fn report(wire: &str, trips: &[Duration], median: Duration) {
    let _ = writeln!(
        std::io::stderr(),
        "e2e_keepalive_latency {wire}: first {:?}, median of requests 2..{} {median:?}",
        trips[0],
        trips.len()
    );
}

/// Read one whole answer off a kept-alive connection; its status.
fn answer(conn: &mut impl Read) -> u16 {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        let n = conn.read(&mut buf).expect("the node answers");
        assert!(
            n > 0,
            "the node closed a kept-alive connection mid-answer: {:?}",
            String::from_utf8_lossy(&raw)
        );
        raw.extend_from_slice(&buf[..n]);
        if let Some(status) = whole(&raw) {
            return status;
        }
    }
}

/// The status of `raw` once it holds one whole answer, framed by its length or by chunks.
fn whole(raw: &[u8]) -> Option<u16> {
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let rest = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("the answer has a status line: {head}"));
    let (mut length, mut chunked) = (None, false);
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(
                value
                    .parse::<usize>()
                    .unwrap_or_else(|_| panic!("a numeric content-length: {head}")),
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.eq_ignore_ascii_case("chunked")
        {
            chunked = true;
        }
    }
    let done = if chunked {
        dechunk(rest).is_ok() && rest.ends_with(b"\r\n\r\n")
    } else {
        let length = length
            .unwrap_or_else(|| panic!("a kept-alive answer states its length or chunks: {head}"));
        rest.len() >= length
    };
    done.then_some(status)
}

/// A node whose data listener terminates TLS (`tls:`), its CA trusted by the client.
struct TlsNode {
    node: common::boot::Reap,
    dir: PathBuf,
    data: u16,
    config: Arc<rustls::ClientConfig>,
}

impl Drop for TlsNode {
    fn drop(&mut self) {
        let _ = self.node.kill();
        let _ = self.node.wait();
        if std::thread::panicking() {
            eprintln!("--- the node's log:\n{}", log(&self.dir));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl TlsNode {
    /// Write the deployment, start the real binary on it and wait until its TLS data listener answers.
    fn boot() -> TlsNode {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "busbar-e2e-keepalive-tls-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos()),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("the deployment's directory");
        let (ca, leaf, key) = ca_and_leaf();
        std::fs::write(dir.join("cert.pem"), leaf).expect("write the certificate");
        std::fs::write(dir.join("key.pem"), key).expect("write the key");
        std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
        let signing = common::chat_spend::signing_key(&dir);
        let (data, admin) = (common::boot::free_port(), common::boot::free_port());
        let config = dir.join("config.yaml");
        std::fs::write(
            &config,
            format!(
                r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
tls:
  cert: {{ file: "{cert}" }}
  key: {{ file: "{key}" }}
store: {{module: memory}}
public_url: "https://127.0.0.1:{data}"
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{ADMIN_TOKEN_SHA256}" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers: {{}}
"#,
                cert = dir.join("cert.pem").display(),
                key = dir.join("key.pem").display(),
                signing = signing.display(),
            ),
        )
        .expect("write config.yaml");
        let out = std::fs::File::create(dir.join("node.log")).expect("the node's log");
        let child = Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", &config)
            .env_remove("BUSBAR_PROVIDERS")
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out)
            .spawn()
            .expect("spawn busbar");
        let mut node = TlsNode {
            node: common::boot::Reap(child),
            dir,
            data,
            config: trusting(&ca),
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = node.node.try_wait().expect("try_wait") {
                panic!("busbar exited before serving ({status:?})");
            }
            if common::boot::log_shows_data_and_admin_listening(&log(&node.dir))
                && node.healthz_answers()
            {
                return node;
            }
            assert!(Instant::now() < deadline, "busbar never served over TLS");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A new TLS connection to the data listener (its handshake runs on the first write).
    fn connect(&self) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        self.over(client(self.data))
    }

    /// TLS over `tcp`, a connection to the data listener.
    fn over(&self, tcp: TcpStream) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        let tls = rustls::ClientConnection::new(
            Arc::clone(&self.config),
            rustls::pki_types::ServerName::from(LOOPBACK),
        )
        .expect("a TLS client connection");
        rustls::StreamOwned::new(tls, tcp)
    }

    /// Whether the TLS data listener answers a health probe 200 yet.
    fn healthz_answers(&self) -> bool {
        let Ok(tcp) = TcpStream::connect((LOOPBACK, self.data)) else {
            return false;
        };
        if tcp.set_read_timeout(Some(Duration::from_secs(5))).is_err() {
            return false;
        }
        let mut conn = self.over(tcp);
        if conn
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .is_err()
        {
            return false;
        }
        let mut raw = Vec::new();
        let _ = conn.read_to_end(&mut raw);
        raw.starts_with(b"HTTP/1.1 200")
    }
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("node.log")).unwrap_or_default()
}

/// A CA and a leaf for 127.0.0.1 it signed: (CA PEM, leaf PEM, leaf key PEM).
fn ca_and_leaf() -> (String, String, String) {
    use busbar_contract::crypto::testing::cert;
    let ca_key = cert::KeyPair::generate().expect("a CA key");
    let mut ca_params = cert::CertificateParams::new(Vec::new()).expect("CA parameters");
    ca_params.is_ca = cert::IsCa::Ca(cert::BasicConstraints::Unconstrained);
    let ca_pem = ca_params.self_signed(&ca_key).expect("the CA").pem();
    let issuer = cert::Issuer::from_params(&ca_params, ca_key);
    let leaf_key = cert::KeyPair::generate().expect("a leaf key");
    let leaf = cert::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("leaf parameters")
        .signed_by(&leaf_key, &issuer)
        .expect("the leaf");
    (ca_pem, leaf.pem(), leaf_key.serialize_pem())
}

/// A TLS client config trusting `ca_pem`, built through the crypto facade.
fn trusting(ca_pem: &str) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::{pem::PemObject as _, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.expect("CA PEM")).expect("a root");
    }
    busbar_contract::crypto::tls::client_config(|builder| {
        Ok(builder.with_root_certificates(roots).with_no_client_auth())
    })
    .expect("a client config")
}
