// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An idle kept-alive connection holds no request, so it holds no request or answer storage: only its
//! socket, its TLS state and a fixed small record. v1.5.5 held 1,986 bytes per idle plain connection
//! (perf-bar `hold`, 2,000 connections) and held 2,000 idle TLS connections (9,467 bytes each).
//!
//! The real binary, read from the outside: the node's resident size (`VmRSS` of `/proc/<pid>/status`)
//! before and after 500 plain kept-alive connections were accepted, and again after each made one
//! `GET /healthz` and was left idle past the housekeeping tick that takes back idle storage. Each
//! reading, per connection, is at most v1.5.5's measured 1,986 bytes plus [`MARGIN`]: a connection that
//! served a request and went idle holds no more than one that never did. Then 2,000 idle TLS
//! connections, each handshaken and left idle for 2 s: every one is still open and answers one
//! request, and idle they add at most v1.5.5's measured 9,467 bytes each plus [`MARGIN`].
//!
//! The v1.5.5 figures are perf-bar `hold` on the perf machine (`pass1/EARLY-PERF.tsv`, rows "memory
//! per idle connection" and "memory per idle TLS connection").
//!
//! Each case runs in a child of this test binary under a raised open-files limit (the node is that
//! child's child and inherits it), as `cap_perf_streams_2000` does.

#![cfg(target_os = "linux")]

use crate::common;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Idle plain connections held for the memory reading.
const PLAIN_CONNECTIONS: u64 = 500;

/// Idle TLS connections held (perf-bar's `hold` count).
const TLS_CONNECTIONS: usize = 2000;

/// Idle plain connections held at once with no `max_conns` set: what v1.5.5 held (perf-bar
/// `hold`, 10,000 connections, `PT2-BASELINE.md`).
const HELD_CONNECTIONS: usize = 10_000;

/// Of the [`HELD_CONNECTIONS`], every this-many-th one (and the last) is asked one request once all
/// are held: one past any per-listener cap is closed unanswered or never admitted.
const HELD_PROBE_EVERY: usize = 100;

/// v1.5.5's resident bytes per idle plain connection (perf-bar `hold`, 2,000 connections).
const V155_PLAIN_IDLE: u64 = 1986;

/// v1.5.5's resident bytes per idle TLS connection (perf-bar `hold` over TLS, 2,000 connections).
const V155_TLS_IDLE: u64 = 9467;

/// What a reading may exceed v1.5.5's figure by, per connection: a quarter page, for reading the
/// resident size of this test's debug build where v1.5.5's figure is perf-bar's release build.
const MARGIN: u64 = 1024;

/// What one idle plain connection may add to the node's resident size.
const PER_IDLE_CONNECTION_BOUND: u64 = V155_PLAIN_IDLE + MARGIN;

/// What one idle TLS connection may add to the node's resident size.
const PER_IDLE_TLS_CONNECTION_BOUND: u64 = V155_TLS_IDLE + MARGIN;

/// How long the plain connections are left idle after their request before the reading: two of the
/// housekeeping tick's longest period (`advanced.usage_flush_interval_ms` is clamped to 1,000 ms; idle
/// storage goes one to two ticks after its connection goes quiet), and the second the reading had.
const PLAIN_IDLE: Duration = Duration::from_secs(3);

/// How long the TLS connections are left idle before each is asked once.
const TLS_IDLE: Duration = Duration::from_secs(2);

/// Requests that warm the node before the first reading (perf-bar warms with 200).
const WARM_REQUESTS: usize = 200;

/// The open-files limit the child asks for: two descriptors per connection (client and node) and room.
const OPEN_FILES: u64 = 32_768;

/// The node's allocator configuration (jemalloc, prefixed `_RJEM_`): freed pages go back at once.
/// At its exit the allocator states what it allocated (`stats_print`): its totals (allocated,
/// active, resident, the threads' caches) and each size class it served (how many allocations, how
/// many still held), merged over its arenas (`stats_print_opts`: no configuration dump, no
/// per-arena, destroyed, mutex, extent or hpa tables). A failing reading is said with it, so the
/// size class an accepted connection takes is read, not guessed.
const ALLOCATOR_CONF: (&str, &str) = (
    "_RJEM_MALLOC_CONF",
    "dirty_decay_ms:0,muzzy_decay_ms:0,stats_print:true,stats_print_opts:gdaxeh",
);

/// Where the allocator's exit statement begins in the node's log (jemalloc's own heading).
const ALLOCATOR_STATS: &str = "___ Begin jemalloc statistics ___";

/// How long the node is given to stop on SIGTERM (and state its allocator at exit) before it is
/// killed: the drain wait `boot_lines_neutrality` gives the same binary.
const STOP_GRACE: Duration = Duration::from_secs(60);

/// Set in the child: the name of the case it runs.
const CHILD: &str = "BUSBAR_E2E_IDLE_CONNECTION_MEMORY_CHILD";

/// One kept-alive health probe (HTTP/1.1 keeps the connection by default).
const HEALTHZ: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

/// The SHA-256 of the admin token below, the admin-tokens plugin's `settings: {sha256}`.
const ADMIN_TOKEN: &str = "e2e-listener-admin";
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// PERF-CAP: resident bytes per idle plain connection (ci/perf-cap-tests.txt).
#[test]
fn e2e_idle_connection_memory_plain_idle_connection_holds_what_v155_held() {
    in_child(
        "e2e_idle_connection_memory_plain_idle_connection_holds_what_v155_held",
        TLS_CONNECTIONS,
        plain_idle_connections,
    );
}

#[test]
fn e2e_idle_connection_memory_tls_idle_connections_are_held_and_answer() {
    in_child(
        "e2e_idle_connection_memory_tls_idle_connections_are_held_and_answer",
        TLS_CONNECTIONS,
        tls_idle_connections,
    );
}

// PERF-3: an unset max_conns holds what v1.5.5 held (10,000 idle keep-alive connections), past
// 1.6.0's former fixed cap of 1,024 per listener.
#[test]
fn e2e_idle_connection_memory_ten_thousand_idle_connections_are_held_and_answer() {
    in_child(
        "e2e_idle_connection_memory_ten_thousand_idle_connections_are_held_and_answer",
        HELD_CONNECTIONS,
        many_idle_connections,
    );
}

/// Run `body` in a child of this test binary under a raised open-files limit; the parent states the
/// child's output past the harness's capture, so a passing run states its readings too.
fn in_child(name: &str, connections: usize, body: fn()) {
    if std::env::var(CHILD).is_ok_and(|case| case == name) {
        body();
        return;
    }
    let exe = std::env::current_exe().expect("the test binary");
    let script = format!(
        "ulimit -n {OPEN_FILES} 2>/dev/null || ulimit -n \"$(ulimit -Hn)\"; \
         n=\"$(ulimit -n)\"; \
         if [ \"$n\" != unlimited ] && [ \"$n\" -lt {need} ]; then \
           echo \"e2e_idle_connection_memory: this host allows $n open files, the case needs {need}\" >&2; exit 3; \
         fi; \
         exec \"$0\" --exact e2e_idle_connection_memory::{name} --nocapture",
        need = connections * 2 + 512
    );
    let out = Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg(&exe)
        .env(CHILD, name)
        .output()
        .expect("run the case under a raised open-files limit");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = writeln!(std::io::stderr(), "--- {name}:\n{text}");
    assert!(
        out.status.success() && text.contains("1 passed"),
        "the case failed (status {:?}):\n{text}",
        out.status
    );
}

/// 500 plain kept-alive connections, accepted, then one `GET /healthz` each and left idle: what they
/// add to the node's resident size, per connection, at both readings, is at most v1.5.5's figure plus
/// [`MARGIN`].
fn plain_idle_connections() {
    let node = Node::boot(false);
    node.warm();
    std::thread::sleep(Duration::from_millis(500));
    let before = node.resident();
    let before_split = node.split();
    let mut held = Vec::new();
    for _ in 0..PLAIN_CONNECTIONS {
        held.push(client(node.data));
    }
    // The node accepts and begins each connection on its own time: give it that before reading.
    std::thread::sleep(Duration::from_millis(500));
    let accepted = node.resident();
    let accepted_split = node.split();
    for (n, conn) in held.iter_mut().enumerate() {
        conn.write_all(HEALTHZ).expect("send the request");
        let status = answer(conn);
        assert_eq!(status, 200, "connection {n} is answered 200");
    }
    std::thread::sleep(PLAIN_IDLE);
    let after = node.resident();
    let after_split = node.split();
    // Two more readings, said with the others (no bound is read from them): a second request on
    // each connection, idle again, says whether what the first left is a one-time growth or grows
    // with each request; the connections closed says whether the growth is held by them or left
    // in the node when they are gone.
    for (n, conn) in held.iter_mut().enumerate() {
        conn.write_all(HEALTHZ).expect("send the second request");
        let status = answer(conn);
        assert_eq!(status, 200, "connection {n} is answered 200 again");
    }
    std::thread::sleep(PLAIN_IDLE);
    let again = node.resident();
    let again_split = node.split();
    drop(held);
    std::thread::sleep(PLAIN_IDLE);
    let closed = node.resident();
    let closed_split = node.split();
    let per_accepted = accepted.saturating_sub(before) / PLAIN_CONNECTIONS;
    let per_idle = after.saturating_sub(before) / PLAIN_CONNECTIONS;
    let readings = format!(
        "resident before {before} B ({before_split}), after accepting {PLAIN_CONNECTIONS} \
         connections {accepted} B ({accepted_split}), after one request on each, idle \
         {PLAIN_IDLE:?}, {after} B ({after_split}), after a second request on each, idle \
         {PLAIN_IDLE:?}, {again} B ({again_split}), {PLAIN_IDLE:?} after all closed {closed} B \
         ({closed_split})"
    );
    let _ = writeln!(
        std::io::stderr(),
        "e2e_idle_connection_memory plain: {readings}: {per_accepted} B per accepted connection, \
         {per_idle} B per idle connection; bound {PER_IDLE_CONNECTION_BOUND} B, v1.5.5 \
         {V155_PLAIN_IDLE} B"
    );
    assert!(
        per_accepted <= PER_IDLE_CONNECTION_BOUND,
        "an accepted connection with no request adds {per_accepted} B to the node's resident size, \
         over {PER_IDLE_CONNECTION_BOUND} B (v1.5.5: {V155_PLAIN_IDLE} B): it reserves storage at \
         accept; {readings}"
    );
    assert!(
        per_idle <= PER_IDLE_CONNECTION_BOUND,
        "an idle kept-alive connection adds {per_idle} B to the node's resident size, over \
         {PER_IDLE_CONNECTION_BOUND} B (v1.5.5: {V155_PLAIN_IDLE} B): it keeps request or answer \
         storage while idle (at accept, before any request: {per_accepted} B); {readings}"
    );
}

/// [`HELD_CONNECTIONS`] plain kept-alive connections held at once on a listener with no `max_conns`:
/// every one is admitted (none is closed past a cap), and a sample of them, the last included,
/// answers one `GET /healthz` 200.
fn many_idle_connections() {
    let node = Node::boot(false);
    let mut held = Vec::with_capacity(HELD_CONNECTIONS);
    for n in 0..HELD_CONNECTIONS {
        match TcpStream::connect((LOOPBACK, node.data)) {
            Ok(conn) => held.push(conn),
            Err(error) => panic!("connection {n} of {HELD_CONNECTIONS} could not connect: {error}"),
        }
    }
    // The node accepts each connection on its own time: give it that before asking.
    std::thread::sleep(Duration::from_secs(1));
    let mut probes: Vec<usize> = (0..HELD_CONNECTIONS).step_by(HELD_PROBE_EVERY).collect();
    probes.push(HELD_CONNECTIONS - 1);
    let mut unanswered = Vec::new();
    for &n in &probes {
        let conn = &mut held[n];
        conn.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("a read timeout");
        let asked = conn.write_all(HEALTHZ).map(|()| try_answer(conn));
        match asked {
            Ok(Ok(200)) => {}
            Ok(Ok(status)) => unanswered.push((n, format!("answered {status}"))),
            Ok(Err(error)) | Err(error) => unanswered.push((n, error.to_string())),
        }
        // A capped listener fails every probe past its cap: five say it, the rest only take time.
        if unanswered.len() >= 5 {
            break;
        }
    }
    let log = node.log();
    let capped = log
        .lines()
        .filter(|line| line.contains("past the listener's cap"))
        .count();
    let _ = writeln!(
        std::io::stderr(),
        "e2e_idle_connection_memory held: {HELD_CONNECTIONS} connections, {} probes, unanswered \
         {unanswered:?}, {capped} cap lines in the node's log",
        probes.len()
    );
    assert!(
        unanswered.is_empty() && capped == 0,
        "of {HELD_CONNECTIONS} idle connections held at once (v1.5.5 held them all) the probes \
         {unanswered:?} were not answered and the node said {capped} times that it closed one \
         past its cap"
    );
    drop(held);
}

/// 2,000 TLS connections, handshaken and left idle for 2 s: every one is still open and answers one
/// `GET /healthz` 200, and idle each added at most v1.5.5's figure plus [`MARGIN`].
fn tls_idle_connections() {
    let node = Node::boot(true);
    let config = node
        .client_config
        .clone()
        .expect("a TLS node's client config");
    node.warm();
    std::thread::sleep(Duration::from_millis(500));
    let before = node.resident();
    let before_split = node.split();
    let mut held = Vec::with_capacity(TLS_CONNECTIONS);
    let mut refused = Vec::new();
    for n in 0..TLS_CONNECTIONS {
        let mut conn = tls_over(&config, client(node.data));
        let mut shaken = Ok(());
        while conn.conn.is_handshaking() {
            if let Err(error) = conn.conn.complete_io(&mut conn.sock) {
                shaken = Err(error);
                break;
            }
        }
        match shaken {
            Ok(()) => held.push((n, conn)),
            Err(error) => refused.push((n, error.to_string())),
        }
    }
    std::thread::sleep(TLS_IDLE);
    let idle = node.resident();
    let idle_split = node.split();
    let mut unanswered = Vec::new();
    for (n, conn) in &mut held {
        let asked = conn.write_all(HEALTHZ).and_then(|()| conn.flush());
        match asked.map(|()| try_answer(conn)) {
            Ok(Ok(200)) => {}
            Ok(Ok(status)) => unanswered.push((*n, format!("answered {status}"))),
            Ok(Err(error)) | Err(error) => unanswered.push((*n, error.to_string())),
        }
    }
    let answered = held.len() - unanswered.len();
    let per_idle = idle.saturating_sub(before) / held.len().max(1) as u64;
    let handshaken = held.len();
    // Two more readings, said with the others (no bound is read from them): the connections idle
    // again after their request, and the connections closed (whether the growth is held by them or
    // left in the node when they are gone).
    std::thread::sleep(PLAIN_IDLE);
    let served = node.resident();
    let served_split = node.split();
    drop(held);
    std::thread::sleep(PLAIN_IDLE);
    let closed = node.resident();
    let closed_split = node.split();
    let log = node.log();
    let ended: Vec<&str> = log
        .lines()
        .filter(|line| {
            line.contains("WARN") || line.contains("ERROR") || line.contains("connection")
        })
        .collect();
    let _ = writeln!(
        std::io::stderr(),
        "e2e_idle_connection_memory tls: {TLS_CONNECTIONS} connections, {handshaken} handshaken, {} \
         refused at the handshake, {answered} answered 200 after {TLS_IDLE:?} idle; resident before \
         {before} B, idle {idle} B ({per_idle} B per idle connection; bound \
         {PER_IDLE_TLS_CONNECTION_BOUND} B, v1.5.5 {V155_TLS_IDLE} B)\nfirst refusals: \
         {:?}\nfirst unanswered: {:?}\nthe node's warning lines ({} in all, the first 20):\n{}",
        refused.len(),
        refused.iter().take(5).collect::<Vec<_>>(),
        unanswered.iter().take(5).collect::<Vec<_>>(),
        ended.len(),
        ended.iter().take(20).copied().collect::<Vec<_>>().join("\n")
    );
    assert!(
        refused.is_empty() && unanswered.is_empty(),
        "of {TLS_CONNECTIONS} idle TLS connections {} were refused at the handshake and {} did not \
         answer after {TLS_IDLE:?} idle (v1.5.5 holds all of them)",
        refused.len(),
        unanswered.len()
    );
    assert!(
        per_idle <= PER_IDLE_TLS_CONNECTION_BOUND,
        "an idle TLS connection adds {per_idle} B to the node's resident size, over \
         {PER_IDLE_TLS_CONNECTION_BOUND} B (v1.5.5: {V155_TLS_IDLE} B); resident before {before} B \
         ({before_split}), with {handshaken} idle TLS connections {idle} B ({idle_split}), after \
         one request on each, idle {PLAIN_IDLE:?}, {served} B ({served_split}), {PLAIN_IDLE:?} \
         after all closed {closed} B ({closed_split})"
    );
}

/// A loopback client of the node's data listener, TCP_NODELAY on its own side.
fn client(port: u16) -> TcpStream {
    let stream = TcpStream::connect((LOOPBACK, port)).expect("connect to the node");
    stream.set_nodelay(true).expect("the client's TCP_NODELAY");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    stream
}

/// TLS over `tcp`, a connection to the data listener.
fn tls_over(
    config: &Arc<rustls::ClientConfig>,
    tcp: TcpStream,
) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    let tls = rustls::ClientConnection::new(
        Arc::clone(config),
        rustls::pki_types::ServerName::from(LOOPBACK),
    )
    .expect("a TLS client connection");
    rustls::StreamOwned::new(tls, tcp)
}

/// Read one whole answer off a kept-alive connection; its status.
fn answer(conn: &mut impl Read) -> u16 {
    try_answer(conn).expect("the node answers whole")
}

/// Read one whole answer off a kept-alive connection; its status, or why there was none.
fn try_answer(conn: &mut impl Read) -> std::io::Result<u16> {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        let n = conn.read(&mut buf)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "the node closed the connection: {:?}",
                    String::from_utf8_lossy(&raw)
                ),
            ));
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(status) = whole(&raw) {
            return Ok(status);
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
            length = value.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.eq_ignore_ascii_case("chunked")
        {
            chunked = true;
        }
    }
    let done = if chunked {
        rest.ends_with(b"0\r\n\r\n")
    } else {
        rest.len()
            >= length.unwrap_or_else(|| panic!("a kept-alive answer states its length: {head}"))
    };
    done.then_some(status)
}

/// The node under test: the real binary on a deployment of its own, plain or TLS.
struct Node {
    node: common::boot::Reap,
    dir: PathBuf,
    data: u16,
    /// A client config trusting the node's CA (a TLS node).
    client_config: Option<Arc<rustls::ClientConfig>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        // Asked to stop, the node ends through its own exit, where its allocator states what it
        // allocated ([`ALLOCATOR_CONF`]); one that does not stop in time is killed.
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(self.node.id().to_string())
            .status();
        let until = Instant::now() + STOP_GRACE;
        while Instant::now() < until && matches!(self.node.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.node.kill();
        let _ = self.node.wait();
        if std::thread::panicking() {
            // The allocator's statement first, said short: it is what the failing reading is made
            // of, and a failing test's saved output keeps only its first lines.
            let log = self.log();
            let (log, stats) = log.split_at(log.find(ALLOCATOR_STATS).unwrap_or(log.len()));
            eprintln!(
                "--- the node's allocator at exit: {}\n--- the node's log:\n{log}",
                allocator_summary(stats)
            );
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    /// Write the deployment, start the real binary on it and wait until its data listener answers.
    fn boot(tls: bool) -> Node {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "busbar-e2e-idle-memory-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos()),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("the deployment's directory");
        std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
        let signing = common::chat_spend::signing_key(&dir);
        let (data, admin) = (common::boot::free_port(), common::boot::free_port());
        let (wire, client_config) = if tls {
            let (ca, leaf, key) = ca_and_leaf();
            std::fs::write(dir.join("cert.pem"), leaf).expect("write the certificate");
            std::fs::write(dir.join("key.pem"), key).expect("write the key");
            (
                format!(
                    "tls:\n  cert: {{ file: \"{}\" }}\n  key: {{ file: \"{}\" }}\npublic_url: \
                     \"https://127.0.0.1:{data}\"\n",
                    dir.join("cert.pem").display(),
                    dir.join("key.pem").display()
                ),
                Some(trusting(&ca)),
            )
        } else {
            (
                format!(
                    "listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test \
                     node\" }}\npublic_url: \"http://127.0.0.1:{data}\"\n"
                ),
                None,
            )
        };
        let config = dir.join("config.yaml");
        std::fs::write(
            &config,
            format!(
                r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
{wire}store: {{module: memory}}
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
                signing = signing.display(),
            ),
        )
        .expect("write config.yaml");
        let out = std::fs::File::create(dir.join("node.log")).expect("the node's log");
        let child = Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", &config)
            // The workspace's test environment turns the allocator's decay off (`.cargo/config.toml`
            // `_RJEM_MALLOC_CONF`, for the wipe proofs that read freed memory back), and the node
            // would inherit it: then no freed page is ever given back and its resident size is the
            // heap's high-water mark, not what its connections hold. The node here gives freed pages
            // back at once, so each reading is what is held.
            .env(ALLOCATOR_CONF.0, ALLOCATOR_CONF.1)
            .env_remove("BUSBAR_PROVIDERS")
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out)
            .spawn()
            .expect("spawn busbar");
        let mut node = Node {
            node: common::boot::Reap(child),
            dir,
            data,
            client_config,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = node.node.try_wait().expect("try_wait") {
                panic!("busbar exited before serving ({status:?})");
            }
            if common::boot::log_shows_data_and_admin_listening(&node.log())
                && node.one_request().is_ok_and(|status| status == 200)
            {
                return node;
            }
            assert!(Instant::now() < deadline, "busbar never served");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// One `GET /healthz` on a new connection of its own; its status.
    fn one_request(&self) -> std::io::Result<u16> {
        let tcp = TcpStream::connect((LOOPBACK, self.data))?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        match &self.client_config {
            None => {
                let mut conn = tcp;
                conn.write_all(HEALTHZ)?;
                try_answer(&mut conn)
            }
            Some(config) => {
                let mut conn = tls_over(config, tcp);
                conn.write_all(HEALTHZ)?;
                conn.flush()?;
                try_answer(&mut conn)
            }
        }
    }

    /// [`WARM_REQUESTS`] requests, ten on each of twenty connections, so what the node makes once
    /// (its first answers, its allocator's caches) is made before the first reading.
    fn warm(&self) {
        for _ in 0..WARM_REQUESTS / 10 {
            let tcp = client(self.data);
            match &self.client_config {
                None => {
                    let mut conn = tcp;
                    for _ in 0..10 {
                        conn.write_all(HEALTHZ).expect("a warm request");
                        assert_eq!(answer(&mut conn), 200, "a warm request is answered 200");
                    }
                }
                Some(config) => {
                    let mut conn = tls_over(config, tcp);
                    for _ in 0..10 {
                        conn.write_all(HEALTHZ).expect("a warm request");
                        conn.flush().expect("flush a warm request");
                        assert_eq!(answer(&mut conn), 200, "a warm request is answered 200");
                    }
                }
            }
        }
    }

    /// The node's resident size in bytes (`VmRSS` of `/proc/<pid>/status`, stated in kB).
    fn resident(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.node.id()))
            .expect("the node's /proc status");
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .and_then(|value| {
                value
                    .trim()
                    .trim_end_matches("kB")
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .map(|kb| kb * 1024)
            .expect("VmRSS in the node's /proc status")
    }

    /// What the resident size is made of, as `/proc/<pid>/status` states it (`RssAnon`: the heap and
    /// the thread stacks; `RssFile`: the mapped binary's pages; `Threads`): which kind of storage a
    /// reading's growth is, said with the reading.
    fn split(&self) -> String {
        let status =
            std::fs::read_to_string(format!("/proc/{}/status", self.node.id())).unwrap_or_default();
        ["RssAnon:", "RssFile:", "RssShmem:", "Threads:"]
            .into_iter()
            .map(|field| {
                let value = status
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .map_or("?", str::trim);
                format!("{field} {value}")
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn log(&self) -> String {
        log(&self.dir)
    }
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("node.log")).unwrap_or_default()
}

/// The merged arenas' totals jemalloc's statement states (bytes), said with the per-class table.
const ALLOCATOR_TOTALS: [&str; 8] = [
    "small:",
    "large:",
    "active:",
    "resident:",
    "retained:",
    "metadata:",
    "tcache_bytes:",
    "tcache_stashed_bytes:",
];

/// jemalloc's exit statement ([`ALLOCATOR_CONF`]) in a few lines: its `Allocated:` line, the merged
/// arenas' totals ([`ALLOCATOR_TOTALS`]), and one `size:allocated/nmalloc/held` per size class that
/// served anything (small classes: `curregs` held; large: `curlextents`). A class whose `nmalloc`
/// is about the connections' count times k is what each connection takes; one still `held` about
/// the connections' count at exit is kept after they are gone.
fn allocator_summary(stats: &str) -> String {
    if stats.is_empty() {
        return "no statement (the node did not exit through its own exit)".to_owned();
    }
    let mut totals: Vec<String> = Vec::new();
    let mut classes: Vec<String> = Vec::new();
    // Where size, allocated, nmalloc and held sit in a table's row (its header names them).
    let mut columns: Option<[usize; 4]> = None;
    for line in stats.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(&first) = words.first() else {
            columns = None;
            continue;
        };
        if first == "Allocated:" {
            totals.push(line.trim().to_owned());
            continue;
        }
        let table = match (first, words.get(1)) {
            ("bins:", Some(&"size")) => Some("curregs"),
            ("large:", Some(&"size")) => Some("curlextents"),
            _ => None,
        };
        if let Some(held) = table {
            // A row has no heading word: each column sits one to the left of its name.
            let at = |name: &str| {
                words
                    .iter()
                    .position(|word| *word == name)
                    .and_then(|i| i.checked_sub(1))
            };
            columns = match (at("size"), at("allocated"), at("nmalloc"), at(held)) {
                (Some(size), Some(allocated), Some(nmalloc), Some(held)) => {
                    Some([size, allocated, nmalloc, held])
                }
                _ => None,
            };
            continue;
        }
        if let Some(row) = columns {
            if first.parse::<u64>().is_ok() {
                let [size, allocated, nmalloc, held] = row.map(|i| *words.get(i).unwrap_or(&"?"));
                if nmalloc != "0" {
                    classes.push(format!("{size}:{allocated}/{nmalloc}/{held}"));
                }
                continue;
            }
            if first == "---" {
                continue;
            }
            columns = None;
        }
        if ALLOCATOR_TOTALS.contains(&first)
            && words.get(1).is_some_and(|word| word.parse::<u64>().is_ok())
        {
            totals.push(format!("{first} {}", words.get(1).unwrap_or(&"?")));
        }
    }
    format!(
        "{}\nsize classes served (size:allocated/nmalloc/held): {}",
        totals.join(", "),
        classes.join(" ")
    )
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
